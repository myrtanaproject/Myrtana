"""The transport of packets over the Tor onion services (stage 2, the statement of 2026-11-22).

A frame: the length of the packet, 4 bytes BE, then the bytes of the packet. The length of the packet is not more than
MAX_PACKET = wire.ACK_LEN_WITH_BLOCK (3749, ACK_BUNDLE with the bundle block) and not less than the minimum for the type
(per transport.peek_type). A violation — a disconnect without parsing.

  * OnionListener — a local socket 127.0.0.1:<a free port>; each accepted packet is given to the external callback
    route(packet) -> bytes | None (a wrapper over Link.route); the reply, if any, goes back as a frame. The connections are read in their own threads, but
    route is executed only in one owning thread of the listener (onion-owner): SQLite forbids using a connection from a foreign thread,
    therefore the store of the node is created and closed in the same thread through OnionListener.run_owner. The publication — through TorNode.publish
    (ADD_ONION with the key from the master seed; the check of the address against derive — inside TorNode).
  * OnionSender — SOCKS5 by hand (RFC 1928, without authentication, CONNECT by domain name)
    to the SOCKS port of Tor; then the frame and the wait for the reply frame or the closing
    no longer than L_MAX.
  * SocksTor — a separate tor process with a SocksPort (the client side). tor_control.TorNode
    sets SocksPort 0 and is not changed; for sending this second process is started.

Invariants: the addresses, keys, IKs and Contact_IDs do not get into the module's log and into the exception texts.
The module does not open keys.sqlite.
"""

import concurrent.futures
import logging
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time

import transport
import wire
import tor_control
import tor_bridges

__all__ = [
    "L_MAX", "MAX_PACKET", "MIN_LEN", "HEADER_LEN", "TransportError", "FrameError",
    "encode_frame", "read_frame", "OnionListener", "OnionSender", "SocksTor",
]

L_MAX = 120                      # s, docs\\protocol-v2.md (the constant L_max)
MAX_PACKET = wire.ACK_LEN_WITH_BLOCK   # 3749
HEADER_LEN = 4
VIRTUAL_PORT = tor_control.VIRTUAL_PORT  # 80

# The minimum length of a packet by type (the exact lengths are checked by the wire parsers).
MIN_LEN = {
    wire.T_DATA_ENVELOPE: wire.ENVELOPE_MIN_LEN,
    wire.T_REQ_BUNDLE: wire.REQ_BUNDLE_LEN,
    wire.T_RES_BUNDLE: wire.RES_BUNDLE_LEN,
    wire.T_ACK_BUNDLE: wire.ACK_LEN_NO_BLOCK,
    wire.T_REQ_CONTACT: wire.REQ_CONTACT_LEN,
    wire.T_RES_CONTACT: wire.RES_CONTACT_LEN,
}
MIN_LEN.update(wire.ERR_LEN)
assert set(MIN_LEN) == set(transport.ALLOWED_TYPES)

_log = logging.getLogger("myrtana.onion")

# The diagnostic log of the frames of the listener (OnionListener.frame_log).
FRAME_LOG_MAX = 200
_TYPE_NAMES = {v: k for k, v in vars(wire).items()
               if k.startswith("T_") and isinstance(v, int)}

# Per-connection limits of the incoming listener (pre-audit M4). They bound how long one peer can
# hold a connection slot; on any excess the connection is closed (the frames themselves are unchanged).
LISTENER_MAX_CONN_LIFETIME_S = 60   # s, the maximum total duration of one incoming connection
LISTENER_MAX_FRAMES_PER_CONN = 32   # the maximum number of frames served on one connection
LISTENER_IDLE_TIMEOUT_S = 10        # s, the maximum idle wait for the next frame after a served one


def _type_name(packet: bytes) -> str:
    if len(packet) < 2:
        return "?"
    t = packet[1]
    return _TYPE_NAMES.get(t, f"0x{t:02x}")


def _enum_name(v):
    if v is None:
        return None
    return getattr(v, "name", None) or type(v).__name__


_ONION_RE = re.compile(r"^[a-z2-7]{56}$")

_SOCKS_REPLY = {
    0x01: "general SOCKS failure",
    0x02: "connection not allowed by the rules",
    0x03: "network unreachable",
    0x04: "host unreachable",
    0x05: "connection refused",
    0x06: "TTL expired",
    0x07: "command not supported",
    0x08: "address type not supported",
    # the extended Tor codes (ExtendedErrors) for the onion services
    0xF0: "onion service descriptor not found",
    0xF1: "onion service descriptor is invalid",
    0xF2: "could not reach the onion service rendezvous point",
    0xF3: "onion service rendezvous point failure",
    0xF4: "onion service client authorization required",
    0xF5: "onion service client authorization is wrong",
    0xF6: "invalid onion service address",
    0xF7: "onion service introduction timeout",
}


# The stages of reading the reply of the Tor SOCKS port — for the text of TransportError (_recv_exact).
_SOCKS_HELLO = "greeting reply"
_SOCKS_CONNECT = "CONNECT reply"


class TransportError(Exception):
    """A transport error. The text contains no addresses, keys and packet contents."""


class FrameError(TransportError):
    """A frame violates the restrictions: the connection is closed without parsing the packet."""


class _RouteTimeout(TransportError):
    """route in the owning thread did not finish within route_timeout."""


# --- frame ---------------------------------------------------------------------

def _check_head(length: int, head: bytes) -> None:
    """The check of the length and of the first two bytes (version, type) before reading the rest."""
    t = transport.peek_type(head)
    if t is None:
        raise FrameError("frame: unknown packet version or type")
    if length < MIN_LEN[t]:
        raise FrameError("frame: packet shorter than the minimum for the type")


def encode_frame(packet: bytes) -> bytes:
    """4 bytes of length BE + the packet. A packet outside the restrictions — FrameError."""
    if not isinstance(packet, (bytes, bytearray)):
        raise FrameError("frame: packet must be bytes")
    n = len(packet)
    if n > MAX_PACKET:
        raise FrameError("frame: packet larger than the maximum")
    if n < 2:
        raise FrameError("frame: packet shorter than the header")
    _check_head(n, bytes(packet[:2]))
    return struct.pack(">I", n) + bytes(packet)


def _recv_exact(sock, n: int, deadline: "float | None", allow_eof: bool = False,
                socks_stage: "str | None" = None):
    """Exactly n bytes before the deadline (time.monotonic). EOF at the start with allow_eof — None.

    socks_stage — the reading of the reply of the Tor SOCKS port (not of a frame): the error texts name the SOCKS
    stage ("the reply to the greeting", "the reply to CONNECT"). The behaviour is the same, only the text of TransportError changes."""
    if socks_stage is None:
        t_timeout = "frame read timeout"
        t_oserror = "connection lost while reading"
        t_eof = "connection lost in the middle of a frame"
    else:
        t_timeout = f"SOCKS: timeout {socks_stage}"
        t_oserror = f"SOCKS: connection lost while reading {socks_stage}"
        t_eof = f"SOCKS: Tor closed the connection before {socks_stage}"
    buf = bytearray()
    while len(buf) < n:
        if deadline is not None:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TransportError(t_timeout)
            sock.settimeout(left)
        try:
            chunk = sock.recv(n - len(buf))
        except socket.timeout:
            raise TransportError(t_timeout) from None
        except OSError:
            raise TransportError(t_oserror) from None
        if not chunk:
            if allow_eof and not buf:
                return None
            raise TransportError(t_eof)
        buf += chunk
    return bytes(buf)


def read_frame(sock, timeout: "float | None" = L_MAX) -> "bytes | None":
    """Read one frame. None — the connection was closed cleanly at the frame boundary.

    FrameError — the length is more than MAX_PACKET, an unknown type, a packet shorter than the minimum
    for the type (the remainder is not read). TransportError — a timeout of the whole frame or a break.
"""
    deadline = None if timeout is None else time.monotonic() + timeout
    return _read_frame_until(sock, deadline, deadline)


def _read_frame_until(sock, header_deadline: "float | None",
                      frame_deadline: "float | None") -> "bytes | None":
    """read_frame with separate deadlines (time.monotonic): header_deadline bounds the wait for the
    4-byte length header, frame_deadline bounds the whole frame. Same checks and errors as read_frame."""
    deadline = frame_deadline
    hdr = _recv_exact(sock, HEADER_LEN, header_deadline, allow_eof=True)
    if hdr is None:
        return None
    (n,) = struct.unpack(">I", hdr)
    if n > MAX_PACKET:
        raise FrameError("frame: length larger than the maximum")
    if n < 2:
        raise FrameError("frame: packet shorter than the header")
    head = _recv_exact(sock, 2, deadline)
    _check_head(n, head)
    rest = _recv_exact(sock, n - 2, deadline)
    return head + rest


def _close(sock) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


# --- reception --------------------------------------------------------------------

class OnionListener:
    """A local listener of frames on 127.0.0.1. Use as a context manager.

    route(packet) -> bytes | None: the external handler (a wrapper over Link.route with
    system_time and the packing of the Decision into reply bytes). An exception in route, a reply that is not bytes or
    a reply outside the frame restrictions — the connection is closed, the listener keeps working.

    Threads. The connections are accepted and read in the threads onion-accept / onion-conn, but
    EACH call of route is executed in one owning thread of the listener (onion-owner,
    ThreadPoolExecutor(max_workers=1)); the packets of different connections are processed in turn.
    The wait for the result of route — no longer than route_timeout (L_MAX); on an excess the connection is closed
    (in frame_log the reason "ROUTE_TIMEOUT").

    Per-connection limits (M4): a connection lives at most max_conn_lifetime seconds in total, serves
    at most max_frames frames, and after a served frame waits at most idle_timeout seconds for the
    next frame header; on any excess the connection is closed and the slot is released.

    The contract of the store: sqlite3 does not allow using a connection outside the thread where it was
    created. Therefore the creation of KeyStore/Link (and of the other objects of the node that route uses) — through
    run_owner; otherwise SQLite could not work from the thread of route.
    The closing of the store is also in the owning thread: stop(finalize=store.close) or
    run_owner(store.close) before stop(). The order: OnionListener(route) -> run_owner(create the node) -> start() -> ... -> stop(finalize=close the store).
"""

    def __init__(self, route, read_timeout: float = L_MAX, max_connections: int = 32,
                 host: str = "127.0.0.1", port: int = 0, route_timeout: float = L_MAX,
                 max_conn_lifetime: float = LISTENER_MAX_CONN_LIFETIME_S,
                 max_frames: int = LISTENER_MAX_FRAMES_PER_CONN,
                 idle_timeout: float = LISTENER_IDLE_TIMEOUT_S):
        if not callable(route):
            raise TypeError("route: a function is required")
        if read_timeout is None or read_timeout <= 0:
            raise ValueError("read_timeout: a positive number of seconds")
        if route_timeout is None or not 0 < route_timeout <= L_MAX:
            raise ValueError("route_timeout: a positive number of seconds not greater than L_MAX")
        if max_conn_lifetime is None or max_conn_lifetime <= 0:
            raise ValueError("max_conn_lifetime: a positive number of seconds")
        if isinstance(max_frames, bool) or not isinstance(max_frames, int) or max_frames < 1:
            raise ValueError("max_frames: a positive integer")
        if idle_timeout is None or idle_timeout <= 0:
            raise ValueError("idle_timeout: a positive number of seconds")
        self._route = route
        self._timeout = float(read_timeout)
        self._max_lifetime = float(max_conn_lifetime)
        self._max_frames = max_frames
        self._idle_timeout = float(idle_timeout)
        self._route_timeout = float(route_timeout)
        # The owning thread: created at the first task, lives until stop().
        self._owner_ident = None
        self._owner = concurrent.futures.ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="onion-owner",
            initializer=self._owner_init)
        self._closed = False
        self._conn_threads = set()
        self._slots = threading.BoundedSemaphore(max_connections)
        self._host = host
        self._want_port = port
        self._sock = None
        self._thread = None
        self._stop = threading.Event()
        self._conns = set()
        self._lock = threading.Lock()
        self.port = None
        # counters for the tests (without addresses and content)
        self.stats = {"accepted": 0, "frames": 0, "replies": 0, "dropped": 0}
        # diagnostics: the last FRAME_LOG_MAX frames (without msg_id, IK, nonce, content)
        self._flog = []
        self._flog_lock = threading.Lock()
        self._flog_seq = 0

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.stop()
        return False

    # --- the owning thread ---

    def _owner_init(self) -> None:
        self._owner_ident = threading.get_ident()

    def in_owner(self) -> bool:
        """True if called from the owning thread of the listener."""
        return self._owner_ident is not None and threading.get_ident() == self._owner_ident

    def run_owner(self, fn, *args, **kwargs):
        """Execute fn(*args, **kwargs) in the owning thread (the same one where route runs) and return the
        result; an exception of fn is raised to the caller.

        The creation of KeyStore/Link of Bob (and the closing of the store) — through run_owner; otherwise SQLite
        cannot work from the thread of route. A call from the owning thread itself is executed
        at once (without the queue, otherwise a deadlock). After stop() — TransportError.
"""
        if self.in_owner():
            return fn(*args, **kwargs)
        try:
            fut = self._owner.submit(fn, *args, **kwargs)
        except RuntimeError:
            raise TransportError("the listener's owning thread has stopped") from None
        return fut.result()

    def _route_owned(self, packet):
        # Executed in the owning thread. After stop() the packets from the queue are not processed
        # (the store could already have been closed through finalize).
        if self._stop.is_set():
            raise TransportError("listener stopped")
        return self._route(packet)

    def _call_route(self, packet):
        """route(packet) in the owning thread; the wait no longer than route_timeout."""
        try:
            fut = self._owner.submit(self._route_owned, packet)
        except RuntimeError:
            raise TransportError("the listener's owning thread has stopped") from None
        try:
            return fut.result(timeout=self._route_timeout)
        except concurrent.futures.TimeoutError:
            fut.cancel()
            raise _RouteTimeout("packet processing did not finish in time") from None
        except concurrent.futures.CancelledError:
            raise TransportError("packet processing cancelled on stop") from None

    def start(self) -> int:
        if self._closed:
            raise TransportError("listener stopped for good; a new one is needed")
        if self._sock is not None:
            raise TransportError("listener is already running")
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind((self._host, self._want_port))
            s.listen(16)
            s.settimeout(0.5)
        except OSError:
            s.close()
            raise TransportError("could not open the local listening port") from None
        self._sock = s
        self.port = s.getsockname()[1]
        self._stop.clear()
        self._thread = threading.Thread(target=self._accept_loop, name="onion-accept",
                                        daemon=True)
        self._thread.start()
        _log.info("onion: listener started")
        return self.port

    def publish(self, tor_node, virtual_port: int = VIRTUAL_PORT) -> str:
        """ADD_ONION through TorNode: the virtual port -> 127.0.0.1:<port of the listener>.

        Returns the service id without '.onion' (the check against derive — in TorNode.publish).
        The address is not logged.
"""
        if self.port is None:
            raise TransportError("listener is not running")
        try:
            return tor_node.publish({virtual_port: f"127.0.0.1:{self.port}"})
        except tor_control.TorError:
            raise
        except Exception:
            raise TransportError("onion service publication failed") from None

    def stop(self, finalize=None) -> None:
        """Stop the reception, then the owning thread (shutdown(wait=True)).

        finalize — a function without arguments (for example store.close), executed in the
        owning thread after the reception is stopped and before the thread is stopped: so the store is closed in the same thread
        where it was created. An exception of finalize is raised after the thread is stopped. A repeated stop() is safe (finalize is then not called).
        Do not call it from the owning thread (otherwise shutdown(wait=True) would wait for itself).
"""
        if self.in_owner():
            raise TransportError("stop() must not be called from the owning thread")
        self._stop.set()
        if self._sock is not None:
            _close(self._sock)
            self._sock = None
        with self._lock:
            conns = list(self._conns)
        for c in conns:
            _close(c)
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        if self._closed:
            return
        self._closed = True
        err = None
        try:
            if finalize is not None:
                try:
                    self.run_owner(finalize)
                except Exception as e:  # noqa: BLE001
                    err = e
        finally:
            self._owner.shutdown(wait=True, cancel_futures=True)
            with self._lock:
                threads = list(self._conn_threads)
            deadline = time.monotonic() + 5
            for t in threads:
                t.join(timeout=max(0.0, deadline - time.monotonic()))
            _log.info("onion: listener stopped")
        if err is not None:
            raise err

    close = stop

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            sock = self._sock
            if sock is None:
                return
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    return
                continue
            if not self._slots.acquire(blocking=False):
                self.stats["dropped"] += 1
                _close(conn)
                continue
            self.stats["accepted"] += 1
            t = threading.Thread(target=self._serve, args=(conn,), name="onion-conn",
                                 daemon=True)
            with self._lock:
                self._conns.add(conn)
                self._conn_threads.add(t)
            t.start()

    def _serve(self, conn) -> None:
        # M4: the hard deadline of the whole connection, the frame counter and the idle wait.
        hard_deadline = time.monotonic() + self._max_lifetime
        served = 0
        try:
            while not self._stop.is_set():
                if served >= self._max_frames:
                    _log.info("onion: frame limit per connection reached, connection closed")
                    return
                now = time.monotonic()
                if now >= hard_deadline:
                    self.stats["dropped"] += 1
                    _log.info("onion: connection lifetime exceeded, connection closed")
                    return
                frame_deadline = min(now + self._timeout, hard_deadline)
                header_deadline = frame_deadline
                if served > 0:
                    header_deadline = min(frame_deadline, now + self._idle_timeout)
                try:
                    packet = _read_frame_until(conn, header_deadline, frame_deadline)
                except TransportError:
                    self.stats["dropped"] += 1
                    _log.info("onion: frame rejected, connection closed")
                    return
                if packet is None:
                    return
                served += 1
                self.stats["frames"] += 1
                ptype = _type_name(packet)
                try:
                    reply = self._call_route(packet)
                except _RouteTimeout:
                    self._frame_record(ptype, None, "ROUTE_TIMEOUT", None)
                    self.stats["dropped"] += 1
                    _log.info("onion: packet processing did not finish in time, connection closed")
                    return
                except Exception:
                    self._frame_record(ptype, None, "ROUTE_EXCEPTION", None)
                    self.stats["dropped"] += 1
                    _log.info("onion: packet processing error, connection closed")
                    return
                self._frame_record(ptype, _enum_name(getattr(reply, "action", None)),
                                   _enum_name(getattr(reply, "reason", None)), reply)
                if reply is None:
                    continue
                try:
                    frame = encode_frame(reply)
                    left = hard_deadline - time.monotonic()
                    if left <= 0:
                        raise TransportError("connection lifetime exceeded")
                    conn.settimeout(min(self._timeout, left))
                    conn.sendall(frame)
                except (TransportError, OSError):
                    self.stats["dropped"] += 1
                    _log.info("onion: response not sent, connection closed")
                    return
                self.stats["replies"] += 1
        finally:
            with self._lock:
                self._conns.discard(conn)
                self._conn_threads.discard(threading.current_thread())
            _close(conn)
            self._slots.release()

    def _frame_record(self, ptype, action, reason, reply) -> None:
        is_bytes = isinstance(reply, (bytes, bytearray))
        reply_len = len(reply) if is_bytes else 0
        with self._flog_lock:
            self._flog_seq += 1
            seq = self._flog_seq
            rec = (seq, ptype, action, reason, is_bytes, reply_len)
            self._flog.append(rec)
            if len(self._flog) > FRAME_LOG_MAX:
                del self._flog[:-FRAME_LOG_MAX]
        # No per-message tag (msg_tag) anywhere -
        # neither in the INFO log nor in frame_log(), so records about the same message
        # cannot be linked by a message identifier. Only seq/type/action/reason/reply.
        _log.info("onion: frame #%d type=%s action=%s reason=%s reply=%s/%d",
                  seq, ptype, action, reason, is_bytes, reply_len)

    def frame_log(self) -> list:
        """A copy of the frame log: [(seq, type, action, reason, replied, reply_len)].

        seq — the sequence number of the frame in the listener (from 1); type — the name of wire.T_* or 0x..;
        action/reason — the .name fields of the route result, if it has them (otherwise None; on an exception of route — None,
        "ROUTE_EXCEPTION"; on an excess of route_timeout — None, "ROUTE_TIMEOUT"); replied — route returned bytes; reply_len — their length.
"""
        with self._flog_lock:
            return list(self._flog)


# --- sending -----------------------------------------------------------------

def _onion_host(address: str) -> bytes:
    if not isinstance(address, str):
        raise TransportError("contact address: expected a str")
    a = address.strip().lower()
    if a.endswith(".onion"):
        a = a[: -len(".onion")]
    if not _ONION_RE.match(a):
        raise TransportError("contact address: invalid onion v3 format")
    return (a + ".onion").encode("ascii")


class OnionSender:
    """Sending a frame to an onion address through the SOCKS5 port of Tor (by hand, RFC 1928)."""

    def __init__(self, socks_port: int, socks_host: str = "127.0.0.1",
                 timeout: float = L_MAX):
        if timeout is None or timeout <= 0:
            raise ValueError("timeout: a positive number of seconds")
        self._host = socks_host
        self._port = int(socks_port)
        self._timeout = float(timeout)

    def _socks_connect(self, host: bytes, port: int, deadline: float):
        left = deadline - time.monotonic()
        if left <= 0:
            raise TransportError("connection timeout")
        try:
            s = socket.create_connection((self._host, self._port), timeout=left)
        except socket.timeout:
            raise TransportError("timeout connecting to the Tor SOCKS port") from None
        except OSError:
            raise TransportError("Tor SOCKS port unavailable") from None
        try:
            self._send(s, b"\x05\x01\x00", deadline)
            rep = _recv_exact(s, 2, deadline, socks_stage=_SOCKS_HELLO)
            if rep[0] != 0x05 or rep[1] != 0x00:
                raise TransportError("SOCKS: the server did not accept the no-authentication method")
            req = (b"\x05\x01\x00\x03" + bytes([len(host)]) + host
                   + struct.pack(">H", port))
            self._send(s, req, deadline)
            head = _recv_exact(s, 4, deadline, socks_stage=_SOCKS_CONNECT)
            if head[0] != 0x05:
                raise TransportError("SOCKS: invalid reply version")
            if head[1] != 0x00:
                text = _SOCKS_REPLY.get(head[1], "unknown code")
                raise TransportError(f"SOCKS: CONNECT refused (0x{head[1]:02x}: {text})")
            atyp = head[3]
            if atyp == 0x01:
                skip = 4
            elif atyp == 0x04:
                skip = 16
            elif atyp == 0x03:
                skip = _recv_exact(s, 1, deadline, socks_stage=_SOCKS_CONNECT)[0]
            else:
                raise TransportError("SOCKS: invalid address type in the reply")
            _recv_exact(s, skip + 2, deadline, socks_stage=_SOCKS_CONNECT)
            return s
        except BaseException:
            _close(s)
            raise

    @staticmethod
    def _send(sock, data: bytes, deadline: float) -> None:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TransportError("send timeout")
        sock.settimeout(left)
        try:
            sock.sendall(data)
        except socket.timeout:
            raise TransportError("send timeout") from None
        except OSError:
            raise TransportError("connection lost while sending") from None

    def send(self, onion_address: str, packet: bytes,
             port: int = VIRTUAL_PORT) -> "bytes | None":
        """Send a packet as a frame. The reply packet or None (closed without a reply).

        Everything (SOCKS, sending, waiting for the reply) — no longer than timeout (L_MAX).
        Errors — TransportError without the address in the text.
"""
        host = _onion_host(onion_address)
        frame = encode_frame(packet)
        deadline = time.monotonic() + self._timeout
        s = self._socks_connect(host, port, deadline)
        try:
            # Without shutdown(SHUT_WR): Tor does not keep half-closed streams (END would close
            # the reverse direction too, and the reply would be lost).
            self._send(s, frame, deadline)
            left = deadline - time.monotonic()
            if left <= 0:
                raise TransportError("timeout waiting for a reply")
            reply = read_frame(s, left)
            _log.info("onion: frame sent")
            return reply
        finally:
            _close(s)


# --- the client tor with a SocksPort -----------------------------------------------

def _free_port() -> int:
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
    finally:
        s.close()


class SocksTor:
    """A separate tor process with only a SocksPort (the client for OnionSender).

    tor_control.TorNode is not changed (there SocksPort 0). For delivery over the onion the Tor network
    is needed: network=True -> DisableNetwork 0. DataDirectory — a temporary folder, deleted at stop().
"""

    def __init__(self, network: bool = True, startup_timeout: float = 60, control: bool = False):
        """control=True — only for the tests: the control port on 127.0.0.1 (random, authentication
        by cookie), so that the test subscribes to HS_DESC of the client. In the production code control=False:
        ControlPort 0, there is no extra port in the application."""
        self._network = network
        self._timeout = startup_timeout
        self._control = control
        self._proc = None
        self._dir = None
        self._bridges = None
        self._ctl = None
        self.socks_port = None
        self.control_port = None

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.stop()
        return False

    def start(self) -> int:
        path = tor_control.tor_path()
        if not tor_control.version_ok(tor_control.tor_version(path)):
            raise tor_control.TorError("Tor version is below the minimum 0.4.9.16")
        # Bridges (obfs4) — only with MYRTANA_BRIDGES and the network; otherwise the torrc is as before.
        bridges = tor_bridges.bridge_config() if self._network else None
        self._bridges = bridges
        self._dir = tempfile.mkdtemp(prefix="myrt_socks_")
        try:
            # the torrc is ASCII: a non-ASCII %TEMP% (Cyrillic profile) -> the 8.3 name of the same directory
            tdir = tor_bridges.torrc_dir(self._dir)
        except tor_control.TorError:
            self.stop()
            raise
        port = _free_port()
        if self._control:
            self.control_port = _free_port()
            control_lines = (f"ControlPort 127.0.0.1:{self.control_port}\n"
                             "CookieAuthentication 1\n")
        else:
            control_lines = "ControlPort 0\n"
        torrc = os.path.join(tdir, "torrc")
        with open(torrc, "w", encoding="ascii") as f:
            f.write(
                f"DataDirectory {os.path.join(tdir, 'data')}\n"
                f"SocksPort 127.0.0.1:{port}\n"
                f"{control_lines}"
                f"DisableNetwork {0 if self._network else 1}\n"
                f"Log notice file {os.path.join(tdir, 'tor.log')}\n"
            )
            if bridges is not None:
                f.write(bridges.text)
        # no console window for tor.exe (the packaged app has no console; a console
        # child of a windowed parent would open a visible window). Log goes to the torrc file.
        self._proc = subprocess.Popen([path, "-f", torrc],
                                      stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL,
                                      cwd=bridges.cwd if bridges is not None else None,
                                      creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if bridges is not None:
            _log.info("onion: bridges enabled (%d)", bridges.count)
        deadline = time.monotonic() + self._timeout
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                if self._proc.poll() is not None or time.monotonic() > deadline:
                    self.stop()
                    raise TransportError("tor did not open the SOCKS port")
                time.sleep(0.25)
        # the port from _free_port may have been taken by a foreign process before tor started:
        # frames are sent only to a SOCKS port held by our tor process (Windows: the TCP table)
        try:
            tor_control.check_port_owner(port, self._proc.pid)
        except tor_control.TorError:
            self.stop()
            raise TransportError("the SOCKS port is held by another process") from None
        self.socks_port = port
        if self._control:
            self._connect_control()
        _log.info("onion: client tor started")
        return port

    def _connect_control(self) -> None:
        """Only with control=True: wait for the control port, authenticate only by SAFECOOKIE
        with the cookie of our DataDirectory (tor_control.authenticate_safecookie).

        The port is checked by an ordinary socket (in a with, it closes itself); the Controller is created once.
"""
        from stem.control import Controller
        deadline = time.monotonic() + self._timeout
        while True:
            try:
                with socket.create_connection(("127.0.0.1", self.control_port), timeout=1):
                    pass
                tor_control.check_port_owner(self.control_port, self._proc.pid)
                self._ctl = Controller.from_port(port=self.control_port)
                break
            except tor_control.TorError:
                self.stop()
                raise TransportError("the control port is held by another process") from None
            except Exception:  # noqa: BLE001
                if self._proc.poll() is not None or time.monotonic() > deadline:
                    self.stop()
                    raise TransportError("tor did not open the control port")
                time.sleep(0.25)
        try:
            tor_control.authenticate_safecookie(
                self._ctl, os.path.join(self._dir, "data", tor_control.COOKIE_FILE),
                timeout=max(1.0, deadline - time.monotonic()))
        except tor_control.TorError:
            self.stop()
            raise TransportError("tor control port: SAFECOOKIE authentication failed") from None

    def wait_bootstrapped(self, timeout: float = 120) -> bool:
        """True if 'Bootstrapped 100%' appeared in the Tor log within timeout seconds.

        False — there is no Tor network (or it is unavailable): the integration test must be
        skipped with a clear reason.
"""
        if not self._network:
            return False
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if "Bootstrapped 100%" in self.log_text():
                return True
            if self._proc is None or self._proc.poll() is not None:
                return False
            time.sleep(0.5)
        return False

    def sender(self, timeout: float = L_MAX) -> OnionSender:
        if self.socks_port is None:
            raise TransportError("client tor is not running")
        return OnionSender(self.socks_port, timeout=timeout)

    def log_text(self) -> str:
        path = os.path.join(self._dir, "tor.log") if self._dir else None
        if not path or not os.path.exists(path):
            return ""
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
        if self._bridges is not None:
            text = tor_bridges.scrub_log(text, self._bridges.bridges)
        return text

    def stop(self) -> None:
        if self._ctl is not None:
            try:
                self._ctl.close()
            except Exception:  # noqa: BLE001
                pass
            self._ctl = None
        if self._proc is not None:
            self._proc.kill()
            try:
                self._proc.wait(timeout=30)
            except Exception:
                pass
            self._proc = None
        if self._dir is not None:
            shutil.rmtree(self._dir, ignore_errors=True)
            self._dir = None
        self.socks_port = None
        self.control_port = None
