"""Core channel server (stage 0, step A). Platform-independent.

The transport is defined by the Listener / Connection interface. The concrete implementation
(Windows: named pipe with SID check) is step B.

Rules:
- a connection from a SID not in allowed_sids is refused, the refusal is logged,
  the server keeps running (does not crash);
- a frame error or a broken connection closes only that connection;
- an exception in a command handler turns into an ERROR frame, the server keeps running;
- stop only on the SHUTDOWN command (after the reply) or on an external stop();
- one_request_per_connection=True (window pipe): one request per connection.
  After the first reply (RESPONSE or ERROR) the connection
  is closed, other frames of the same connection are not parsed. Off by default:
  the connection is served until the client closes it.

Threads:
- the accept thread (serve) only accepts connections: each one gets its own thread
  (daemon), and accepting returns to accept() at once. A hung SID check of one client
  does not delay accepting the others;
- the connection thread checks the SID (conn.peer_sid(); the timeout and leak accounting live in the
  transport, windows_pipe.peer_sid), on refusal it logs the refusal, otherwise it serves the connection,
  and in any case closes the connection itself (exactly once);
- allowed connections (frames and handler) are served one at a time, under a lock:
  the handler is never called from two threads at once. After the server
  stops, connections are not served, only closed;
- SHUTDOWN from a connection: the connection thread sets the stop flag and closes the listener
  so that the accept thread leaves accept(); on exit serve waits for connection threads no longer
  than CONNECTION_JOIN_S, then returns (threads are daemons, we do not wait for them forever).
"""

import logging
import threading
import time

from . import frames

CMD_STATUS = "STATUS"
CMD_SHUTDOWN = "SHUTDOWN"
DEFAULT_COMMANDS = frozenset({CMD_STATUS, CMD_SHUTDOWN})

# How long serve() waits in total for connection threads on exit, s. Less than
# process.SERVE_JOIN_S (2.0): the channel process waits for serve to exit without a warning.
# If not finished, the thread stays (daemon): the SID check in it is bounded by its own transport
# timeout, serving by the connection's read and write timeouts.
CONNECTION_JOIN_S = 1.5

log = logging.getLogger("channel.server")


class ListenerClosed(Exception):
    """Listener closed: accept() will return no more connections. The server ends its loop."""


class Connection:
    """Connection interface. The implementation is replaced in tests and in the Windows transport."""

    def recv_bytes(self) -> bytes:
        """Returns the next chunk of data; b'' means the connection is closed."""
        raise NotImplementedError

    def send_bytes(self, data: bytes) -> None:
        raise NotImplementedError

    def peer_sid(self):
        """Client SID (string) or None if it cannot be determined."""
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError


class Listener:
    """Connection accepting interface."""

    def accept(self) -> Connection:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError


class Server:
    def __init__(self, listener: Listener, allowed_sids, handler, commands=DEFAULT_COMMANDS,
                 *, one_request_per_connection=False):
        """handler(cmd, args) -> (result_dict, shutdown_flag). Called only for commands in commands.

        one_request_per_connection: close the connection after the first reply (window pipe).
        """
        self._listener = listener
        self._allowed = frozenset(allowed_sids)
        self._handler = handler
        self._commands = frozenset(commands)
        self._one_request = bool(one_request_per_connection)
        self._stop = threading.Event()  # read by the accept thread, set by stop() and connection threads
        self._serve_lock = threading.Lock()  # allowed connections are served one at a time
        self._threads_lock = threading.Lock()
        self._threads = set()  # live connection threads (under _threads_lock)

    def stop(self) -> None:
        self._stop.set()

    def serve(self) -> None:
        """Main loop. Returns on SHUTDOWN or stop(). Errors of individual connections do not escape.

        The accept thread does not wait for the SID check: each connection goes to its own thread.
        """
        try:
            while not self._stop.is_set():
                try:
                    conn = self._listener.accept()
                except ListenerClosed:
                    break
                except Exception:  # noqa: BLE001 - accepting must not bring the server down
                    log.exception("connection accept error; continuing")
                    continue
                self._start_connection_thread(conn)
        finally:
            self._join_connection_threads()
            # Connections whose SID check finishes later are not served: the server has exited.
            self._stop.set()

    def _start_connection_thread(self, conn: Connection) -> None:
        thread = threading.Thread(target=self._connection_thread, args=(conn,),
                                  name="channel-conn", daemon=True)
        with self._threads_lock:
            self._threads.add(thread)
        try:
            thread.start()
        except Exception:  # noqa: BLE001 - the thread did not start: close the connection here
            with self._threads_lock:
                self._threads.discard(thread)
            log.exception("unhandled connection error; connection closed, the server continues")
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                log.exception("connection close error")

    def _join_connection_threads(self) -> None:
        """Wait for connection threads no longer than CONNECTION_JOIN_S in total."""
        with self._threads_lock:
            threads = list(self._threads)
        deadline = time.monotonic() + CONNECTION_JOIN_S
        for thread in threads:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            thread.join(remaining)

    def _connection_thread(self, conn: Connection) -> None:
        """Connection thread: SID check, serving, closing (exactly once, here)."""
        keep_running = True
        try:
            keep_running = self._check_and_serve(conn)
        except Exception:  # noqa: BLE001
            log.exception("unhandled connection error; connection closed, the server continues")
            keep_running = True
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                log.exception("connection close error")
            try:
                if not keep_running:
                    self._request_stop()
            finally:
                with self._threads_lock:
                    self._threads.discard(threading.current_thread())

    def _check_and_serve(self, conn: Connection) -> bool:
        """SID check (timeout and leaks are in the transport), then serving under the lock."""
        if self._stop.is_set():
            return True
        sid = conn.peer_sid()
        if sid is None or sid not in self._allowed:
            log.warning("client refusal: SID is not in the allowed list")
            return True
        with self._serve_lock:
            if self._stop.is_set():
                return True  # the server stopped while the check was running: do not serve
            return self._serve_connection(conn)

    def _request_stop(self) -> None:
        """Stop on a command from a connection: flag and closing the listener (wakes accept())."""
        self._stop.set()
        try:
            self._listener.close()
        except Exception:  # noqa: BLE001
            log.exception("listener close error")

    def _serve_connection(self, conn: Connection) -> bool:
        """Serve a connection whose SID is already checked. False - the client asks to stop the server."""
        decoder = frames.Decoder()
        while True:
            data = conn.recv_bytes()
            if not data:
                return True
            try:
                incoming = decoder.feed(data)
            except frames.FrameError as exc:
                log.warning("frame error, connection closed: %s", exc)
                return True
            for frame_type, payload in incoming:
                if frame_type != frames.T_REQUEST:
                    log.warning("unexpected frame type %#x, connection closed", frame_type)
                    return True
                cmd = payload.get("cmd")
                args = payload.get("args", {})
                if cmd not in self._commands:
                    self._send(conn, frames.T_ERROR, {"cmd": cmd, "error": "unknown_command"})
                    if self._one_request:
                        return True
                    continue
                try:
                    result, shutdown = self._handler(cmd, args)
                except Exception as exc:  # noqa: BLE001 - a command error does not bring the server down
                    log.exception("command handler error %s", cmd)
                    self._send(conn, frames.T_ERROR, {"cmd": cmd, "error": "handler_failed", "detail": type(exc).__name__})
                    if self._one_request:
                        return True
                    continue
                self._send(conn, frames.T_RESPONSE, {"cmd": cmd, "result": result})
                if shutdown or cmd == CMD_SHUTDOWN:
                    return False
                if self._one_request:
                    return True

    @staticmethod
    def _send(conn: Connection, frame_type: int, payload: dict) -> None:
        conn.send_bytes(frames.encode(frame_type, payload))
