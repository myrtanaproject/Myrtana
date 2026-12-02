"""Command protocol of the window and the core over local_ipc (package D, step 3).

The message is JSON in UTF-8: request {"cmd": "...", ...arguments}, response {"ok": true, ...} or
{"ok": false, "code": "..."}. Error texts in the response contain no internal details: only the code.

Command handlers run in the thread that serves the channel (serve). Accesses to the node storage
go through node_layer.NodeLayer.run: they run in the node thread (node-owner), not in the channel thread.
"""

import json
import queue
import threading
import time

import local_ipc as li

MAX_REQUEST = 64 * 1024


class CoreError(Exception):
    """Command error on the client side. code is the code from the core response."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def encode(obj) -> bytes:
    data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(data) > MAX_REQUEST:
        raise li.LocalIPCError("message exceeds the limit")
    return data


def decode(data: bytes) -> dict:
    if len(data) > MAX_REQUEST:
        raise ValueError("message too large")
    obj = json.loads(data.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("object expected")
    return obj


class Peer:
    """Connection information for the role check: role (if the connection knows it) and peer_sid.
    The repr has no values (SID does not go into logs or error texts)."""

    __slots__ = ("role", "peer_sid")

    def __init__(self, role=None, peer_sid=None):
        self.role = role
        self.peer_sid = peer_sid

    def __repr__(self):
        return "Peer(role=%s, sid=%s)" % (self.role is not None, self.peer_sid is not None)

    __str__ = __repr__


def peer_of(conn):
    """Peer of the connection: attribute role (if present) and peer_sid (method LocalConnection.peer_sid()
    or attribute). Read errors — None in the corresponding field."""
    role = getattr(conn, "role", None)
    if callable(role):
        try:
            role = role()
        except Exception:  # noqa: BLE001
            role = None
    if not isinstance(role, str):
        role = None
    try:
        sid = getattr(conn, "peer_sid", None)
        if callable(sid):
            sid = sid()
    except Exception:  # noqa: BLE001
        sid = None
    if not isinstance(sid, str):
        sid = None
    return Peer(role=role, peer_sid=sid)


class Dispatcher:
    """Command table: name -> function(**arguments) -> dict without the ok field (the dispatcher adds it).

    A handler with the attribute core_wants_peer=True receives the connection information (Peer or None)
    as the first positional argument; the others are as before, only the request arguments."""

    def __init__(self, handlers):
        self._handlers = dict(handlers)

    def handle(self, data: bytes, peer=None) -> bytes:
        try:
            req = decode(data)
        except (ValueError, UnicodeDecodeError):
            return encode({"ok": False, "code": "BAD_REQUEST"})
        cmd = req.pop("cmd", None)
        fn = self._handlers.get(cmd) if isinstance(cmd, str) else None
        if fn is None:
            return encode({"ok": False, "code": "UNKNOWN_CMD"})
        try:
            if getattr(fn, "core_wants_peer", False) is True:
                result = fn(peer, **req)
            else:
                result = fn(**req)
        except TypeError:
            return encode({"ok": False, "code": "BAD_ARG"})
        except CoreError as e:
            return encode({"ok": False, "code": e.code})
        except Exception:  # noqa: BLE001
            # Internal failure: only the code goes into the response, without the exception text (it could carry data).
            return encode({"ok": False, "code": "INTERNAL"})
        out = {"ok": True}
        out.update(result or {})
        try:
            return encode(out)
        except li.LocalIPCError:  # response over the limit: a code instead of a message
            return encode({"ok": False, "code": "INTERNAL"})


# Pre-audit L9: connections are served one at a time; an idle connection is dropped when another
# client has been waiting, so that one client cannot hold the core forever. A lone idle connection
# (the window keeps one open for the whole session) is never dropped.
CORE_IPC_IDLE_TIMEOUT_S = 30     # s, idle wait for the next request while another client waits
CORE_IPC_MAX_WAITING = 4         # accepted clients waiting for their turn; extra ones are closed
CORE_IPC_ABORT_RETRY_S = 0.1     # s, the period of repeated abort attempts on an idle connection
CORE_IPC_WATCH_PERIOD_S = 0.5    # s, the upper bound of the idle watchdog polling period


def _abort_connection(conn) -> None:
    """Unblock a recv_bytes waiting in another thread: conn.abort() if the transport has it,
    otherwise conn.close(). Errors are ignored (the serving thread closes the connection)."""
    fn = getattr(conn, "abort", None)
    try:
        if callable(fn):
            fn()
        else:
            conn.close()
    except Exception:  # noqa: BLE001
        pass


class _IdleWatchdog:
    """Drops a connection that waits for a request longer than idle_timeout while others_waiting()
    is true. Only the wait for a request counts: a running command is never interrupted."""

    def __init__(self, conn, idle_timeout, others_waiting):
        self._conn = conn
        self._idle = float(idle_timeout)
        self._others_waiting = others_waiting
        self._lock = threading.Lock()
        self._in_recv = False
        self._since = 0.0
        self._stop = threading.Event()
        self.fired = False
        self._thread = threading.Thread(target=self._run, name="core-ipc-idle", daemon=True)

    def start(self):
        self._thread.start()

    def enter_recv(self):
        with self._lock:
            self._in_recv = True
            self._since = time.monotonic()

    def leave_recv(self):
        with self._lock:
            self._in_recv = False

    def stop(self):
        self._stop.set()
        self._thread.join(5)

    def _idle_expired(self):
        with self._lock:
            return self._in_recv and time.monotonic() - self._since >= self._idle

    def _run(self):
        period = min(CORE_IPC_WATCH_PERIOD_S, self._idle / 4)
        while not self._stop.wait(period):
            try:
                waiting = bool(self._others_waiting())
            except Exception:  # noqa: BLE001
                waiting = False
            if not waiting or not self._idle_expired():
                continue
            self.fired = True
            # Repeat: the serving thread may be between the abort check and the blocking read.
            while not self._stop.is_set():
                with self._lock:
                    if not self._in_recv:
                        break
                _abort_connection(self._conn)
                self._stop.wait(CORE_IPC_ABORT_RETRY_S)
            return


def serve_connection(conn, dispatcher: Dispatcher, idle_timeout=None,
                     others_waiting=None) -> None:
    """Serve one connection until it is closed. Connection information is passed to dispatcher.handle
    (peer_of: role, if present, and peer_sid).

    idle_timeout and others_waiting() (L9, both set): the connection is dropped if it waits for a
    request longer than idle_timeout seconds while others_waiting() is true."""
    peer = peer_of(conn)
    watchdog = None
    if idle_timeout is not None and others_waiting is not None:
        watchdog = _IdleWatchdog(conn, idle_timeout, others_waiting)
        watchdog.start()
    try:
        while True:
            if watchdog is not None:
                watchdog.enter_recv()
            try:
                data = conn.recv_bytes()
            except li.LocalIPCError:
                return
            except Exception:  # noqa: BLE001
                if watchdog is not None and watchdog.fired:
                    return  # the transport failed because the idle connection was aborted
                raise
            finally:
                if watchdog is not None:
                    watchdog.leave_recv()
            try:
                conn.send_bytes(dispatcher.handle(data, peer=peer))
            except li.LocalIPCError:
                return  # the client closed the channel before the response: the core keeps working
    finally:
        if watchdog is not None:
            watchdog.stop()


def serve(listener, dispatcher: Dispatcher, idle_timeout=CORE_IPC_IDLE_TIMEOUT_S,
          max_waiting=CORE_IPC_MAX_WAITING) -> None:
    """Serve connections one at a time until the receiver is closed (listener.close()).

    L9: a separate thread accepts the next clients (at most max_waiting wait for their turn, extra
    ones are closed at once); the current connection is dropped after idle_timeout seconds of waiting
    for a request if another client is waiting. idle_timeout=None — no idle limit."""
    waiting = queue.Queue()
    count_lock = threading.Lock()
    pending = [0]       # accepted connections in the queue (without the end marker)
    end = object()

    def accept_loop():
        while True:
            try:
                conn = listener.accept()
            except li.LocalIPCError:
                waiting.put((end, None))
                return
            except BaseException as e:  # noqa: BLE001 — re-raised in serve
                waiting.put((end, e))
                return
            with count_lock:
                full = pending[0] >= max_waiting
                if not full:
                    pending[0] += 1
            if full:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass
                continue
            waiting.put((conn, None))

    def others_waiting():
        with count_lock:
            return pending[0] > 0

    acceptor = threading.Thread(target=accept_loop, name="core-ipc-accept", daemon=True)
    acceptor.start()
    while True:
        conn, err = waiting.get()
        if conn is end:
            acceptor.join(5)
            if err is not None:
                raise err
            return
        with count_lock:
            pending[0] -= 1
        try:
            serve_connection(conn, dispatcher, idle_timeout,
                             others_waiting if idle_timeout is not None else None)
        finally:
            conn.close()


class CoreClientConnection:
    """Client side: command call and response parsing."""

    def __init__(self, conn):
        self._conn = conn

    def call(self, cmd: str, **args) -> dict:
        self._conn.send_bytes(encode(dict(args, cmd=cmd)))
        reply = decode(self._conn.recv_bytes())
        if not reply.get("ok"):
            raise CoreError(str(reply.get("code", "INTERNAL")))
        return reply

    def server_pid(self):
        """The process identifier of the channel server, if the transport knows it; otherwise None."""
        fn = getattr(self._conn, "server_pid", None)
        return fn() if callable(fn) else None

    def close(self) -> None:
        self._conn.close()
