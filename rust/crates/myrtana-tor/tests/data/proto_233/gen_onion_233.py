"""Generator of py_onion_233.json (task 233, stages 6.3-6.5 of the Rust port): the Python reference
of the onion transport (frames, listener, SOCKS5 sender, TorNode secrets) including runs over a
REAL Tor (tor.exe 0.4.9.x, the real Tor network).

Run (from any directory outside crypto\\v2):
  set MYRTANA_TOR_PATH=C:\\...\\tor.exe
  python -B -I gen_onion_233.py <crypto\\v2 directory> <output>
with PYTHONDONTWRITEBYTECODE=1. The modules of crypto\\v2 are imported unchanged; nothing is
written next to them. Without MYRTANA_TOR_PATH the script stops (no reference without real Tor).

Determinism: the output is the same bytes on every run. The real-Tor scenarios use random keys
(as the Python tests do), so their records hold only values that do not depend on the keys:
types, lengths, decision names, counters, flags. Never an onion address, key or cookie: the only
address-derived value is a SHA-256 of the address of a FIXED SYNTHETIC seed (offline node,
nothing is published to the network). The synthetic address of the SOCKS tests is
"abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx".

Format: as py_ref_232.json: a JSON array of flat objects, one field per line, fields always in
FIELDS order (id, kind, a..h). Every value of a..h is null or a string of lowercase hex of the
UTF-8 bytes of a text (numbers and flags are decimal texts, "1"/"0" for booleans) or of raw bytes;
id and kind are plain ASCII. REQ / RES are nettest_b2_onion.REQ / RES: REQ_CONTACT (version 2,
type 4, the rest 0x11) and RES_CONTACT (type 5, the rest 0x22). Records, by `kind`:

  info      a=tor version "A,B,C,D", b=L_MAX, c=MAX_PACKET, d=HEADER_LEN, e=VIRTUAL_PORT,
            f=LISTENER_MAX_CONN_LIFETIME_S, g=LISTENER_MAX_FRAMES_PER_CONN, h=LISTENER_IDLE_TIMEOUT_S
  minlen    a=packet type (decimal), b=MIN_LEN[type] (decimal)
  socksrep  a=reply code (decimal), b=text of _SOCKS_REPLY (or "unknown code")
  frame_enc a=packet head (2 bytes) | null (not bytes), b=total packet length (decimal) | null,
            c=fill byte (the rest of the packet), d=SHA-256 of the frame | null, e=error class |
            null, f=error text | null  (the packet is a=head + c*(b-2))
  frame_read a=name, b=raw bytes on the wire, c=timeout in s ("" = no data timeout case) ,
            d=outcome "packet" | "none" | "error", e=SHA-256 of the packet | error class,
            f=error text | null
  socks     a=mode, b=address sent, c=port, d=outcome ("reply" | "none" | "error"),
            e=reply packet | error class, f=error text | null, g=greeting bytes the server saw |
            null, h=CONNECT request the server saw | null  (+ the packet seen is in the next
            record's `socks_pkt`)
  socks_pkt a=mode, b=packet the fake server received | null
  addr      a=address (text) | null, b=error text | null
  listener  a=scenario, b=wire bytes sent (hex of a summary, see the generator), c=outcome,
            d=route calls (decimal), e="accepted;frames;replies;dropped" (decimal, "-" = not stable),
            f=frame_log rows "seq type action reason replied reply_len" joined by "\\n"
  lctor     a=case, b=exception class, c=text
  tor_keys  a=SHA-256 of the offline synthetic node address, b=the address of a second node of the
            same seed is equal ("1"), c=publish() returned the address ("1"), d=_keys is None after
            stop ("1"), e=every secret byte is zero after stop ("1"), f=error text of start()
            without a seed, g=error text of start() with a foreign seed, h=restart with the seed
            and publish give the same address ("1")
  tor_deliver a=request (REQ), b=reply (RES), c=what the listener saw = REQ ("1"), d=stats
            "accepted>=1;frames>=1;replies>=1;0" as 1/0, e=frame_log rows, f=address is v3 format ("1"),
            g=no onion address in the node and client log ("1"), h=attempts>=1 ("1")
  tor_env   a=reply type, b=reply length, c=Bob decisions joined by ";" "action/reason/ack",
            d=Alice decision "action/reason", e=outbound status after ACK, f=frame_log rows,
            g=the envelope had IS_EPOCH_INIT ("1"), h=plaintext found at Bob ("1")
  tor_err   a=scenario, b=reply type, c=reply length, d=Bob decision "action/reason",
            e=Alice decision "action/reason", f=retry_after_s | null, g=request state after
            ("open" | "cancelled"), h=frame_log rows
"""
import hashlib
import json
import os
import socket
import struct
import sys
import threading
import time

V2 = sys.argv[1]
OUT = sys.argv[2]
sys.path.insert(0, V2)

if not os.environ.get("MYRTANA_TOR_PATH", "").strip():
    sys.exit("MYRTANA_TOR_PATH is not set: the reference needs a real Tor")

import onion_transport as ot  # noqa: E402
import tor_control  # noqa: E402
import wire  # noqa: E402
import nettest_b2_onion as tbo  # noqa: E402
import nettest_err_onion as teo  # noqa: E402
import protocol_a as pa  # noqa: E402
import wire_verify as wv  # noqa: E402

FIELDS = ["id", "kind", "a", "b", "c", "d", "e", "f", "g", "h"]
RECORDS = []
COUNT = {}
REQ, RES = tbo.REQ, tbo.RES
FAKE_ADDR = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx"


def h(x):
    if x is None:
        return None
    if isinstance(x, bool):
        x = "1" if x else "0"
    if isinstance(x, int):
        x = str(x)
    if isinstance(x, str):
        x = x.encode("utf-8")
    return bytes(x).hex()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def rec(kind, **kw):
    n = COUNT.get(kind, 0)
    COUNT[kind] = n + 1
    r = {"id": "%s-%02d" % (kind, n), "kind": kind}
    for f in FIELDS[2:]:
        r[f] = h(kw.get(f))
    RECORDS.append(r)


def say(msg):
    print(msg, flush=True)


# ---------------------------------------------------------------- constants
ver = tor_control.tor_version()
rec("info", a=",".join(str(v) for v in ver), b=ot.L_MAX, c=ot.MAX_PACKET, d=ot.HEADER_LEN,
    e=ot.VIRTUAL_PORT, f=ot.LISTENER_MAX_CONN_LIFETIME_S, g=ot.LISTENER_MAX_FRAMES_PER_CONN,
    h=ot.LISTENER_IDLE_TIMEOUT_S)
for t in sorted(ot.MIN_LEN):
    rec("minlen", a=t, b=ot.MIN_LEN[t])
for c in sorted(ot._SOCKS_REPLY):
    rec("socksrep", a=c, b=ot._SOCKS_REPLY[c])

# ---------------------------------------------------------------- frame encode
HEAD_REQ = bytes([wire.VER, wire.T_REQ_CONTACT])
HEAD_ACK = bytes([wire.VER, wire.T_ACK_BUNDLE])


def enc_case(head, n, fill):
    if head is None:
        try:
            ot.encode_frame("text")
        except ot.TransportError as e:
            rec("frame_enc", a=None, b=None, c=fill, e=type(e).__name__, f=str(e))
        return
    pkt = head + bytes([fill]) * (n - 2) if n >= 2 else head[:n]
    try:
        f = ot.encode_frame(pkt)
        rec("frame_enc", a=head, b=n, c=bytes([fill]), d=sha(f))
    except ot.TransportError as e:
        rec("frame_enc", a=head, b=n, c=bytes([fill]), e=type(e).__name__, f=str(e))


enc_case(HEAD_REQ, wire.REQ_CONTACT_LEN, 0x11)
enc_case(HEAD_REQ, wire.REQ_CONTACT_LEN - 1, 0x11)
enc_case(HEAD_REQ, wire.REQ_CONTACT_LEN + 1, 0x11)
enc_case(HEAD_ACK, ot.MAX_PACKET, 0)
enc_case(HEAD_ACK, ot.MAX_PACKET + 1, 0)
enc_case(HEAD_ACK, wire.ACK_LEN_NO_BLOCK, 0)
enc_case(HEAD_ACK, wire.ACK_LEN_NO_BLOCK - 1, 0)
enc_case(b"\xff\xff", 10, 0)
enc_case(b"\x02\x00", 10, 0)
enc_case(HEAD_REQ, 2, 0)
enc_case(HEAD_REQ[:1], 1, 0)
enc_case(HEAD_REQ[:0], 0, 0)
enc_case(None, None, 0)
bad_ver = bytes([wire.VER ^ 0x01, wire.T_REQ_CONTACT])
enc_case(bad_ver, wire.REQ_CONTACT_LEN, 0)
for t in sorted(ot.MIN_LEN):
    enc_case(bytes([wire.VER, t]), ot.MIN_LEN[t], 0x5A)
    enc_case(bytes([wire.VER, t]), ot.MIN_LEN[t] - 1, 0x5A)

# ---------------------------------------------------------------- frame read
def read_case(name, raw, timeout=2.0, close=True):
    a, b = socket.socketpair()
    try:
        if raw:
            a.sendall(raw)
        if close:
            a.shutdown(socket.SHUT_WR)
        try:
            r = ot.read_frame(b, timeout)
            if r is None:
                rec("frame_read", a=name, b=raw, c=str(timeout), d="none")
            else:
                rec("frame_read", a=name, b=raw, c=str(timeout), d="packet", e=sha(r))
        except ot.TransportError as e:
            rec("frame_read", a=name, b=raw, c=str(timeout), d="error", e=type(e).__name__,
                f=str(e))
    finally:
        a.close()
        b.close()


f_ok = ot.encode_frame(REQ)
read_case("ok", f_ok)
read_case("empty-eof", b"")
read_case("two-bytes-eof", b"\x00\x00")
read_case("header-only-eof", f_ok[:4])
read_case("head-only-eof", f_ok[:6])
read_case("body-truncated-eof", f_ok[:-1])
read_case("len-3750", struct.pack(">I", ot.MAX_PACKET + 1))
read_case("len-ffffffff", struct.pack(">I", 0xFFFFFFFF))
read_case("len-0", struct.pack(">I", 0))
read_case("len-1", struct.pack(">I", 1) + b"\x02")
read_case("unknown-type", struct.pack(">I", 2) + b"\xff\xff")
read_case("below-min", struct.pack(">I", 50) + REQ[:50])
read_case("timeout-no-data", b"", timeout=0.3, close=False)
read_case("timeout-partial", f_ok[:10], timeout=0.3, close=False)
read_case("trailing-ignored", f_ok + b"\x00\x00")

# ---------------------------------------------------------------- SOCKS sender
class FakeSocks(threading.Thread):
    def __init__(self, mode, rep=0x00):
        super().__init__(daemon=True)
        self.mode, self.rep = mode, rep
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.srv.settimeout(15)
        self.port = self.srv.getsockname()[1]
        self.greeting = self.connect_req = self.packet = None

    @staticmethod
    def _exact(c, n):
        buf = b""
        while len(buf) < n:
            ch = c.recv(n - len(buf))
            if not ch:
                raise EOFError
            buf += ch
        return buf

    def run(self):
        m = self.mode
        try:
            c, _ = self.srv.accept()
            c.settimeout(15)
            with c:
                self.greeting = self._exact(c, 3)
                if m == "hello_eof":
                    return
                if m == "hello_silent":
                    time.sleep(2.5)
                    return
                if m == "hello_badmethod":
                    c.sendall(b"\x05\xff")
                    return
                if m == "hello_badver":
                    c.sendall(b"\x04\x00")
                    return
                if m == "hello_partial":
                    c.sendall(b"\x05")
                    return
                c.sendall(b"\x05\x00")
                head = self._exact(c, 5)
                self.connect_req = head + self._exact(c, head[4] + 2)
                if m == "connect_eof":
                    return
                if m == "connect_silent":
                    time.sleep(2.5)
                    return
                if m == "connect_badver":
                    c.sendall(b"\x04\x00\x00\x01" + b"\x00" * 6)
                    return
                if m == "bad_atyp":
                    c.sendall(b"\x05\x00\x00\x09" + b"\x00" * 6)
                    return
                if m == "connect_partial":
                    c.sendall(b"\x05\x00")
                    return
                if m == "rep":
                    c.sendall(bytes([5, self.rep, 0, 1]) + b"\x00" * 6)
                    return
                if m == "atyp_domain":
                    c.sendall(b"\x05\x00\x00\x03\x03abc\x00\x00")
                elif m == "atyp_ipv6":
                    c.sendall(b"\x05\x00\x00\x04" + b"\x00" * 18)
                elif m == "atyp_trunc":
                    c.sendall(b"\x05\x00\x00\x01\x00\x00")
                    return
                else:
                    c.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
                self.packet = ot.read_frame(c, 5)
                if m == "reply_eof":
                    return
                if m == "reply_big":
                    c.sendall(struct.pack(">I", ot.MAX_PACKET + 1))
                elif m == "reply_trunc":
                    c.sendall(ot.encode_frame(RES)[:20])
                elif m == "reply_silent":
                    time.sleep(2.5)
                else:
                    c.sendall(ot.encode_frame(RES))
                time.sleep(0.3)
        except Exception:  # noqa: BLE001
            pass
        finally:
            self.srv.close()


def socks_case(mode, rep=0x00, addr=FAKE_ADDR, port=ot.VIRTUAL_PORT, timeout=10, pkt=REQ,
               label=None):
    fake = FakeSocks(mode, rep)
    fake.start()
    sender = ot.OnionSender(fake.port, timeout=timeout)
    try:
        r = sender.send(addr, pkt, port=port)
        res = ("reply", r.hex()) if r is not None else ("none", None)
    except ot.TransportError as e:
        res = ("error", type(e).__name__, str(e))
    fake.join(8)
    name = label or (mode if mode != "rep" else "rep-%02x" % rep)
    if res[0] == "error":
        rec("socks", a=name, b=addr, c=port, d="error", e=res[1], f=res[2],
            g=fake.greeting, h=fake.connect_req)
    else:
        rec("socks", a=name, b=addr, c=port, d=res[0], e=bytes.fromhex(res[1]) if res[1] else None,
            g=fake.greeting, h=fake.connect_req)
    rec("socks_pkt", a=name, b=fake.packet)


socks_case("ok")
socks_case("ok", addr=FAKE_ADDR.upper() + ".ONION", port=8080, label="ok-upper-port8080")
socks_case("ok", addr="  " + FAKE_ADDR + ".onion ", label="ok-spaces")
socks_case("atyp_domain")
socks_case("atyp_ipv6")
for code in sorted(ot._SOCKS_REPLY) + [0x00 + 0x09, 0x0A, 0x7F, 0xF8, 0xFF]:
    socks_case("rep", rep=code)
for mode in ("hello_eof", "hello_badmethod", "hello_badver", "hello_partial", "connect_eof",
             "connect_badver", "bad_atyp", "connect_partial", "atyp_trunc", "reply_eof",
             "reply_big", "reply_trunc"):
    socks_case(mode)
for mode in ("hello_silent", "connect_silent", "reply_silent"):
    socks_case(mode, timeout=1)
# the packet is validated before the network
socks_case("ok", pkt=b"\x02\x03" + b"\x00" * 4000, label="pre-oversized")
socks_case("ok", pkt=REQ[:-1], label="pre-short")

# unreachable SOCKS port
_s = socket.socket()
_s.bind(("127.0.0.1", 0))
_p = _s.getsockname()[1]
_s.close()
try:
    ot.OnionSender(_p, timeout=3).send(FAKE_ADDR, REQ)
    rec("socks", a="unreachable", d="reply")
except ot.TransportError as e:
    rec("socks", a="unreachable", b=FAKE_ADDR, c=80, d="error", e=type(e).__name__, f=str(e))
try:
    ot.OnionSender(1, timeout=0)
except ValueError as e:
    rec("lctor", a="sender-timeout-0", b=type(e).__name__, c=str(e))

# addresses
for a in ["short.onion", "a" * 16, "a" * 55, "a" * 57, "1" * 56,
          "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvw!", "", "z" * 56, None, 5,
          FAKE_ADDR, FAKE_ADDR.upper(), FAKE_ADDR + ".onion", " " + FAKE_ADDR + " ",
          FAKE_ADDR + ".ONION", FAKE_ADDR + ".onion.onion", "." + FAKE_ADDR]:
    try:
        r = ot._onion_host(a)
        rec("addr", a=a if isinstance(a, str) else None, b=None, c=r.decode("ascii"))
    except ot.TransportError as e:
        rec("addr", a=a if isinstance(a, str) else None, b=str(e))

# ---------------------------------------------------------------- listener
def route_const(p):
    return RES


def lcase(name, route, scenario, **kw):
    """scenario(lst, conn_factory) -> outcome text; the stats are read after stop()."""
    calls = []

    def wrapped(p):
        calls.append(p)
        return route(p)

    lst = ot.OnionListener(wrapped, **kw)
    lst.start()
    conns = []

    def connect():
        s = socket.create_connection(("127.0.0.1", lst.port), timeout=5)
        conns.append(s)
        return s

    try:
        outcome, stable = scenario(lst, connect)
    finally:
        for s in conns:
            try:
                s.close()
            except OSError:
                pass
        lst.stop()
    st = lst.stats
    stats = "%d;%d;%d;%d" % (st["accepted"], st["frames"], st["replies"], st["dropped"])
    if not stable:
        stats = "%d;%d;%d;-" % (st["accepted"], st["frames"], st["replies"])
    fl = "\n".join("%d %s %s %s %s %d" % r for r in lst.frame_log())
    rec("listener", a=name, b=None, c=outcome, d=len(calls), e=stats, f=fl)


def closed(s, wait=6.0):
    s.settimeout(wait)
    try:
        return s.recv(1) == b""
    except socket.timeout:
        return False
    except OSError:
        return True


def rt(connect):
    s = connect()
    s.sendall(ot.encode_frame(REQ))
    return ot.read_frame(s, 5)


def sc_basic(lst, connect):
    return "reply:" + rt(connect).hex(), True


def sc_none(lst, connect):
    s = connect()
    s.sendall(ot.encode_frame(REQ))
    s.settimeout(0.7)
    try:
        s.recv(1)
        return "data", True
    except socket.timeout:
        return "silent", True


def sc_raw(raw, then_roundtrip=True):
    def f(lst, connect):
        s = connect()
        s.sendall(raw)
        out = "closed" if closed(s) else "open"
        if then_roundtrip:
            out += "+" + ("reply" if rt(connect) == RES else "noreply")
        return out, True
    return f


def sc_multi(lst, connect):
    s = connect()
    out = []
    for _ in range(3):
        s.sendall(ot.encode_frame(REQ))
        out.append(ot.read_frame(s, 5) == RES)
    return "replies:%s" % ",".join("1" if x else "0" for x in out), True


def sc_two_in_one(lst, connect):
    s = connect()
    s.sendall(ot.encode_frame(REQ) * 2)
    return "replies:%d" % sum(1 for _ in range(2) if ot.read_frame(s, 5) == RES), True


def sc_maxconn(lst, connect):
    c1, c2 = connect(), connect()
    for c in (c1, c2):
        c.sendall(ot.encode_frame(REQ))
        ot.read_frame(c, 5)
    c3 = connect()
    try:
        c3.sendall(ot.encode_frame(REQ))
    except OSError:
        pass
    out = "third-closed" if closed(c3) else "third-open"
    c1.close()
    deadline = time.monotonic() + 10
    reply = None
    while time.monotonic() < deadline and reply is None:
        try:
            reply = rt(connect)
        except (ot.TransportError, OSError):
            time.sleep(0.1)
    return out + "+" + ("reply" if reply == RES else "noreply") + ";dropped>=1:" + (
        "1" if lst.stats["dropped"] >= 1 else "0"), False


def sc_frame_limit(lst, connect):
    s = connect()
    got = 0
    for _ in range(3):
        try:
            s.sendall(ot.encode_frame(REQ))
            if ot.read_frame(s, 3) == RES:
                got += 1
        except (ot.TransportError, OSError):
            break
    return "replies:%d;closed:%s" % (got, "1" if closed(s) else "0"), True


def sc_idle(lst, connect):
    s = connect()
    s.sendall(ot.encode_frame(REQ))
    got = ot.read_frame(s, 3) == RES
    return "reply:%s;closed-by-idle:%s" % ("1" if got else "0", "1" if closed(s, 6) else "0"), True


def sc_lifetime(lst, connect):
    s = connect()
    s.sendall(ot.encode_frame(REQ))
    got = ot.read_frame(s, 3) == RES
    return "reply:%s;closed-by-lifetime:%s" % ("1" if got else "0", "1" if closed(s, 6) else "0"), True


def sc_partial_header(lst, connect):
    s = connect()
    s.sendall(b"\x00\x00")
    return "closed" if closed(s, 8) else "open", True


big = bytes([wire.VER, wire.T_ACK_BUNDLE]) + b"\x00" * ot.MAX_PACKET
state = {"n": 0}


def route_exc_first(p):
    state["n"] += 1
    if state["n"] == 1:
        raise RuntimeError("handler failure")
    return RES


def route_str_first(p):
    state["n"] += 1
    return "string" if state["n"] == 1 else RES


lcase("basic", route_const, sc_basic)
lcase("route-none", lambda p: None, sc_none)
lcase("len-3750", route_const, sc_raw(struct.pack(">I", ot.MAX_PACKET + 1)))
lcase("len-ffffffff", route_const, sc_raw(struct.pack(">I", 0xFFFFFFFF)))
lcase("unknown-type-2", route_const, sc_raw(struct.pack(">I", 2) + b"\xff\xff"))
lcase("below-min", route_const, sc_raw(struct.pack(">I", 50) + REQ[:50], False))
lcase("len-0", route_const, sc_raw(struct.pack(">I", 0), False))
state["n"] = 0
lcase("route-exception", route_exc_first, sc_raw(ot.encode_frame(REQ)))
state["n"] = 0
lcase("reply-not-bytes", route_str_first, sc_raw(ot.encode_frame(REQ)))
lcase("reply-too-large", lambda p: big, sc_raw(ot.encode_frame(REQ), False))
lcase("multi-frame", route_const, sc_multi)
lcase("two-in-one", route_const, sc_two_in_one)
lcase("max-connections-2", route_const, sc_maxconn, max_connections=2)
lcase("max-frames-2", route_const, sc_frame_limit, max_frames=2)
lcase("idle-1s", route_const, sc_idle, idle_timeout=1)
lcase("lifetime-1s", route_const, sc_lifetime, max_conn_lifetime=1)
lcase("partial-header-timeout-1s", route_const, sc_partial_header, read_timeout=1)

for name, fn in [
    ("route-str", lambda: ot.OnionListener("x")),
    ("read-timeout-0", lambda: ot.OnionListener(route_const, read_timeout=0)),
    ("read-timeout-none", lambda: ot.OnionListener(route_const, read_timeout=None)),
    ("route-timeout-0", lambda: ot.OnionListener(route_const, route_timeout=0)),
    ("route-timeout-over", lambda: ot.OnionListener(route_const, route_timeout=ot.L_MAX + 1)),
    ("lifetime-0", lambda: ot.OnionListener(route_const, max_conn_lifetime=0)),
    ("max-frames-0", lambda: ot.OnionListener(route_const, max_frames=0)),
    ("max-frames-bool", lambda: ot.OnionListener(route_const, max_frames=True)),
    ("idle-0", lambda: ot.OnionListener(route_const, idle_timeout=0)),
]:
    try:
        fn()
        rec("lctor", a=name, b="-", c="accepted")
    except (TypeError, ValueError) as e:
        rec("lctor", a=name, b=type(e).__name__, c=str(e))

# listener life cycle texts
lst = ot.OnionListener(route_const)
try:
    lst.publish(None)
except ot.TransportError as e:
    rec("lctor", a="publish-before-start", b=type(e).__name__, c=str(e))
lst.start()
try:
    lst.start()
except ot.TransportError as e:
    rec("lctor", a="start-twice", b=type(e).__name__, c=str(e))
lst.stop()
lst.stop()
try:
    lst.start()
except ot.TransportError as e:
    rec("lctor", a="start-after-stop", b=type(e).__name__, c=str(e))
try:
    lst.run_owner(lambda: 1)
except ot.TransportError as e:
    rec("lctor", a="run-owner-after-stop", b=type(e).__name__, c=str(e))
try:
    ot.SocksTor().sender()
except ot.TransportError as e:
    rec("lctor", a="sender-before-start", b=type(e).__name__, c=str(e))

# ---------------------------------------------------------------- TorNode secrets (offline real tor)
SEED = hashlib.sha512(b"myrtana-233-synthetic-seed").digest()
OTHER = hashlib.sha512(b"myrtana-233-other-seed").digest()
node = tor_control.TorNode(SEED, network=False)
addr0 = node._onion_address
same = tor_control.TorNode(SEED, network=False)._onion_address == addr0
secret_refs = [node._keys.onion_expanded_secret, node._keys.onion_seed]
node.start()
pub = node.publish()
published_ok = (pub + ".onion") == addr0
node.stop()
none_after = node._keys is None
zeros = all(not any(r) for r in secret_refs)
try:
    node.start()
    e1 = "started"
except tor_control.TorError as e:
    e1 = str(e)
try:
    node.start(master_seed=OTHER)
    e2 = "started"
except tor_control.TorError as e:
    e2 = str(e)
node.start(master_seed=SEED)
pub2 = node.publish()
again = (pub2 + ".onion") == addr0
node.stop()
rec("tor_keys", a=sha(addr0.encode()), b=same, c=published_ok, d=none_after, e=zeros, f=e1,
    g=e2, h=again)
say("tor_keys done")


# ---------------------------------------------------------------- real Tor scenarios
def flog(lst):
    return "\n".join("%d %s %s %s %s %d" % r for r in lst.frame_log())


def send_retry(client, addr, packet, ctx_decisions=None, window=240):
    sender = client.sender(timeout=60)
    before = len(ctx_decisions) if ctx_decisions is not None else 0
    attempts = 0
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        attempts += 1
        try:
            r = sender.send(addr, packet)
            if r is not None:
                return r, attempts
        except ot.TransportError:
            pass
        if ctx_decisions is not None and len(ctx_decisions) > before:
            break
        time.sleep(15)
    raise SystemExit("delivery over onion failed after %d attempts" % attempts)


def dec_name(d):
    return "%s/%s" % (tbo._enum_label(d.action), tbo._enum_label(d.reason))


say("starting client tor")
client = ot.SocksTor(network=True, control=True)
client.start()
client_events = tbo.B_TorIntegration._watch_hs_desc(client)
if not client.wait_bootstrapped(180):
    raise SystemExit("client bootstrap failed")
say("client bootstrapped")
watch = tbo.B_TorIntegration._watch_hs_desc
wait_pub = tbo.B_TorIntegration._wait_published
try:
    # 1. REQ -> RES over a real onion (as B_TorIntegration)
    node = tor_control.TorNode(os.urandom(32), network=True)
    seen = []
    lst = ot.OnionListener(lambda p: (seen.append(p), RES)[1])
    try:
        node.start()
        ev = watch(node)
        lst.start()
        addr = lst.publish(node)
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline and "Bootstrapped 100%" not in node.log_text():
            time.sleep(0.5)
        if not wait_pub(ev, 180):
            raise SystemExit("descriptor not published (deliver)")
        reply, attempts = send_retry(client, addr, REQ)
        time.sleep(0.5)
        st = lst.stats
        clean = (addr not in node.log_text() and addr not in client.log_text()
                 and not tbo._B32_56.search(node.log_text().lower())
                 and not tbo._B32_56.search(client.log_text().lower()))
        rec("tor_deliver", a=REQ, b=reply, c=(seen[:1] == [REQ]),
            d="%d;%d;%d;%d" % (st["accepted"] >= 1, st["frames"] >= 1, st["replies"] >= 1, 0),
            e=flog(lst) if len(lst.frame_log()) else "", f=bool(ot._ONION_RE.match(addr)),
            g=clean, h=attempts >= 1)
    finally:
        lst.stop()
        node.stop()
    say("tor_deliver done")

    # 2. DATA_ENVELOPE -> ACK_BUNDLE (as test_delivery_data_envelope_ack)
    ctx = tbo._Peer2Scenario()
    try:
        ctx.setup(tor_control)
        ev = watch(ctx.tor)
        if not ctx.wait_boot(180) or not wait_pub(ev, 180):
            raise SystemExit("Bob node not ready (env)")
        reply, attempts = send_retry(client, ctx.addr, ctx.env)
        a = ctx.alice.link.route(reply, ctx.bob.clock + 1000)
        rec("tor_env", a=reply[1], b=len(reply),
            c=";".join("%s/%s/%s" % (x, y, "1" if z else "0") for x, y, z in ctx.bob_decisions),
            d=dec_name(a), e=ctx.alice.node.get_outbound(ctx.msg_id).status,
            f=flog(ctx.listener),
            g=bool(wire.parse_envelope(ctx.env).flags & wire.FLAG_EPOCH_INIT),
            h=ctx.text in [d.plaintext for d in ctx.decisions if d is not None])
    finally:
        ctx.close()
    say("tor_env done")

    # 3. ERR_RATE_LIMITED / ERR_STALE_REQUEST (as nettest_err_onion)
    ectx = teo._ErrScenario()
    try:
        ectx.setup(tor_control)
        ev = watch(ectx.tor)
        if not ectx.wait_boot(180) or not wait_pub(ev, 180):
            raise SystemExit("Bob node not ready (err)")
        for name in ("rate_limited", "stale"):
            created, nonce, req = (ectx.prepare_rate_limited() if name == "rate_limited"
                                   else ectx.prepare_stale())
            n_before = len(ectx.bob_decisions)
            reply, attempts = send_retry(client, ectx.addr, req, ectx.bob_decisions)
            ptype = reply[1]
            p = wv.verify_error(reply, ectx.alice.ik)
            assert p.signer == ectx.bob.ik and p.ref["nonce_a"] == nonce
            bob = ectx.last_bob()
            d = ectx.alice.link.route(reply, created + 2000)
            retry = p.ref.get("retry_after_s") if name == "rate_limited" else None
            state_after = "open" if ectx.alice.node.get_request(nonce) is not None else "cancelled"
            rec("tor_err", a=name, b=ptype, c=len(reply), d="%s/%s" % bob[:2], e=dec_name(d),
                f=retry, g=state_after, h=flog(ectx.listener))
    finally:
        ectx.close()
    say("tor_err done")
finally:
    client.stop()

# ---------------------------------------------------------------- output
lines = ["["]
for i, r in enumerate(RECORDS):
    lines.append("  {")
    for j, f in enumerate(FIELDS):
        v = r[f]
        lines.append('    %s: %s%s' % (json.dumps(f), "null" if v is None else json.dumps(v),
                                       "," if j < len(FIELDS) - 1 else ""))
    lines.append("  }" + ("," if i < len(RECORDS) - 1 else ""))
lines.append("]")
with open(OUT, "w", encoding="ascii", newline="\n") as fh:
    fh.write("\n".join(lines) + "\n")
say("records: %d  %s" % (len(RECORDS), dict(COUNT)))
