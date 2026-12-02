"""Non-Tor tests of onion_transport (frames, listener, SOCKS5), moved from nettest_b2_onion.

Classes without a real Tor run in the full suite
(python -m unittest discover -p "test_*.py"). Tor class B_TorIntegration and the shared
scenario helpers (_Peer, _Peer2Scenario, log scrubbing) stay in nettest_b2_onion.
Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_onion_local -v
"""

import logging
import re
import socket
import struct
import threading
import time
import unittest

import onion_transport as ot
import wire
# Shared constants and the scenario helper live in the Tor module (no TestCase is imported).
from nettest_b2_onion import REQ, RES, _B32_56, _Peer2Scenario

_HEX_RUN = re.compile(r"[0-9a-f]{16,}")
FAKE_ADDR = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx"  # 56 characters, synthetic
assert len(FAKE_ADDR) == 56 and _B32_56.fullmatch(FAKE_ADDR)


def _stub_route(packet):
    return RES


class _LogCapture(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


class _Base(unittest.TestCase):
    """Interception of the myrtana.onion log + check in tearDown: neither the address nor the packet hex."""

    def setUp(self):
        self._cap = _LogCapture()
        self._lg = logging.getLogger("myrtana.onion")
        self._old_level = self._lg.level
        self._lg.setLevel(logging.DEBUG)
        self._lg.addHandler(self._cap)
        self.addCleanup(self._restore_log)
        self._packets = [REQ, RES]

    def _restore_log(self):
        self._lg.removeHandler(self._cap)
        self._lg.setLevel(self._old_level)

    def assert_log_clean(self):
        text = "\n".join(self._cap.lines)
        self.assertIsNone(_B32_56.search(text), "address of 56 base32 characters in the log")
        self.assertNotIn(".onion", text)
        self.assertNotIn(FAKE_ADDR, text)
        self.assertIsNone(_HEX_RUN.search(text), "long hex string in the log")
        for p in self._packets:
            self.assertNotIn(p.hex()[:32], text)

    def tearDown(self):
        self.assert_log_clean()

    # --- socket helpers ---
    def connect(self, port):
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.addCleanup(s.close)
        return s

    @staticmethod
    def is_closed(sock, wait=5.0):
        """True if the connection was closed by the peer (empty or reset) within wait seconds."""
        sock.settimeout(wait)
        try:
            return sock.recv(1) == b""
        except socket.timeout:
            return False
        except OSError:
            return True

    def roundtrip(self, port, packet=REQ):
        s = self.connect(port)
        s.sendall(ot.encode_frame(packet))
        return ot.read_frame(s, 5)


# ===================================================================== A. without Tor

class A1_EncodeFrame(_Base):
    def test_layout(self):
        f = ot.encode_frame(REQ)
        self.assertEqual(f[:4], struct.pack(">I", len(REQ)))
        self.assertEqual(f[4:], REQ)
        self.assertEqual(len(f), 4 + wire.REQ_CONTACT_LEN)

    def test_constants(self):
        self.assertEqual(ot.L_MAX, 120)
        self.assertEqual(ot.MAX_PACKET, 3749)

    def test_too_long(self):
        with self.assertRaises(ot.FrameError):
            ot.encode_frame(bytes([wire.VER, wire.T_ACK_BUNDLE]) + b"\x00" * (ot.MAX_PACKET - 1))

    def test_max_ok(self):
        p = bytes([wire.VER, wire.T_ACK_BUNDLE]) + b"\x00" * (ot.MAX_PACKET - 2)
        self.assertEqual(len(ot.encode_frame(p)), 4 + 3749)

    def test_too_short(self):
        for p in (b"", b"\x02"):
            with self.assertRaises(ot.FrameError):
                ot.encode_frame(p)

    def test_shorter_than_type_minimum(self):
        with self.assertRaises(ot.FrameError):
            ot.encode_frame(REQ[:-1])

    def test_not_bytes(self):
        with self.assertRaises(ot.FrameError):
            ot.encode_frame("text")


class A2_ListenerBasic(_Base):
    def test_req_contact_reply(self):
        seen = []

        def route(p):
            seen.append(p)
            return RES

        with ot.OnionListener(route) as lst:
            self.assertIsInstance(lst.port, int)
            reply = self.roundtrip(lst.port)
        self.assertEqual(reply, RES)
        self.assertEqual(seen, [REQ])
        self.assertEqual(lst.stats["frames"], 1)
        self.assertEqual(lst.stats["replies"], 1)

    def test_route_returns_none_no_reply(self):
        with ot.OnionListener(lambda p: None) as lst:
            s = self.connect(lst.port)
            s.sendall(ot.encode_frame(REQ))
            s.settimeout(0.5)
            with self.assertRaises(socket.timeout):
                s.recv(1)
            self.assertEqual(lst.stats["replies"], 0)

    def test_bad_route_argument(self):
        with self.assertRaises(TypeError):
            ot.OnionListener("not a function")
        with self.assertRaises(ValueError):
            ot.OnionListener(_stub_route, read_timeout=0)


class A3_OversizedFrame(_Base):
    def test_header_3750_closed_node_alive(self):
        calls = []
        with ot.OnionListener(lambda p: calls.append(p) or RES) as lst:
            s = self.connect(lst.port)
            s.sendall(struct.pack(">I", ot.MAX_PACKET + 1))
            self.assertTrue(self.is_closed(s))
            self.assertEqual(calls, [])
            self.assertEqual(self.roundtrip(lst.port), RES)

    def test_huge_length_closed(self):
        with ot.OnionListener(_stub_route) as lst:
            s = self.connect(lst.port)
            s.sendall(struct.pack(">I", 0xFFFFFFFF))
            self.assertTrue(self.is_closed(s))
            self.assertEqual(self.roundtrip(lst.port), RES)

    def test_read_frame_raises_frame_error(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.sendall(struct.pack(">I", ot.MAX_PACKET + 1))
        with self.assertRaises(ot.FrameError):
            ot.read_frame(b, 2)


class A4_ShortPacket(_Base):
    def test_two_bytes_unknown_type_closed_no_route(self):
        calls = []
        with ot.OnionListener(lambda p: calls.append(p) or RES) as lst:
            s = self.connect(lst.port)
            s.sendall(struct.pack(">I", 2) + b"\xff\xff")
            self.assertTrue(self.is_closed(s))
            self.assertEqual(calls, [])
            self.assertEqual(self.roundtrip(lst.port), RES)
            self.assertEqual(len(calls), 1)  # only the second connection

    def test_known_type_below_minimum_closed(self):
        calls = []
        with ot.OnionListener(lambda p: calls.append(p) or RES) as lst:
            s = self.connect(lst.port)
            short = REQ[:50]
            s.sendall(struct.pack(">I", len(short)) + short)
            self.assertTrue(self.is_closed(s))
            self.assertEqual(calls, [])

    def test_zero_length_closed(self):
        with ot.OnionListener(_stub_route) as lst:
            s = self.connect(lst.port)
            s.sendall(struct.pack(">I", 0))
            self.assertTrue(self.is_closed(s))


class A5_RouteException(_Base):
    def test_exception_closes_node_alive(self):
        state = {"n": 0}

        def route(p):
            state["n"] += 1
            if state["n"] == 1:
                raise RuntimeError("handler failure")
            return RES

        with ot.OnionListener(route) as lst:
            s = self.connect(lst.port)
            s.sendall(ot.encode_frame(REQ))
            self.assertTrue(self.is_closed(s))
            self.assertEqual(self.roundtrip(lst.port), RES)


class A6_Timeouts(_Base):
    def test_partial_header_closed(self):
        with ot.OnionListener(_stub_route, read_timeout=2) as lst:
            s = self.connect(lst.port)
            s.sendall(b"\x00\x00")
            t0 = time.monotonic()
            closed = self.is_closed(s, 8)
            dt = time.monotonic() - t0
            self.assertTrue(closed)
            self.assertGreater(dt, 1.0)
            self.assertLess(dt, 5.0, "connection hung longer than read_timeout")
            self.assertEqual(self.roundtrip(lst.port), RES)

    def test_partial_header_then_disconnect(self):
        with ot.OnionListener(_stub_route) as lst:
            s = self.connect(lst.port)
            s.sendall(b"\x00\x00")
            s.close()
            self.assertEqual(self.roundtrip(lst.port), RES)

    def test_slow_drip_total_timeout(self):
        """One byte per 0.5 s: the overall deadline per frame is 2 s, not per byte."""
        frame = ot.encode_frame(REQ)
        with ot.OnionListener(_stub_route, read_timeout=2) as lst:
            s = self.connect(lst.port)
            t0 = time.monotonic()
            closed = False
            for b in frame:
                try:
                    s.sendall(bytes([b]))
                except OSError:
                    closed = True
                    break
                if self.is_closed(s, 0.5):  # pause = waiting on the socket
                    closed = True
                    break
                if time.monotonic() - t0 > 8:
                    break
            dt = time.monotonic() - t0
            self.assertTrue(closed)
            self.assertLess(dt, 5.0)
            self.assertGreater(dt, 1.0)


class A7_BadReply(_Base):
    def test_reply_not_bytes_closed(self):
        n = {"i": 0}

        def route(p):
            n["i"] += 1
            return "string" if n["i"] == 1 else RES

        with ot.OnionListener(route) as lst:
            s = self.connect(lst.port)
            s.sendall(ot.encode_frame(REQ))
            self.assertTrue(self.is_closed(s))
            self.assertEqual(self.roundtrip(lst.port), RES)

    def test_reply_too_large_closed(self):
        big = bytes([wire.VER, wire.T_ACK_BUNDLE]) + b"\x00" * ot.MAX_PACKET
        with ot.OnionListener(lambda p: big) as lst:
            s = self.connect(lst.port)
            s.sendall(ot.encode_frame(REQ))
            self.assertTrue(self.is_closed(s))


class A8_MultiFrame(_Base):
    def test_several_frames_one_connection(self):
        got = []

        def route(p):
            got.append(p)
            return RES

        with ot.OnionListener(route) as lst:
            s = self.connect(lst.port)
            for _ in range(3):
                s.sendall(ot.encode_frame(REQ))
                self.assertEqual(ot.read_frame(s, 5), RES)
            self.assertEqual(len(got), 3)
            self.assertEqual(lst.stats["frames"], 3)
            # The server increments replies after sending the frame: the client may read
            # the last reply earlier. We wait for the value, timeout 5 s (server code unchanged).
            deadline = time.monotonic() + 5
            while lst.stats["replies"] < 3 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(lst.stats["replies"], 3)

    def test_two_frames_in_one_send(self):
        with ot.OnionListener(_stub_route) as lst:
            s = self.connect(lst.port)
            s.sendall(ot.encode_frame(REQ) * 2)
            self.assertEqual(ot.read_frame(s, 5), RES)
            self.assertEqual(ot.read_frame(s, 5), RES)


class A9_MaxConnections(_Base):
    RETRY_PAUSE = 0.1  # pause for polling the release of a slot

    def test_third_connection_refused_node_alive(self):
        with ot.OnionListener(_stub_route, max_connections=2) as lst:
            c1, c2 = self.connect(lst.port), self.connect(lst.port)
            for c in (c1, c2):  # make sure both took the slots
                c.sendall(ot.encode_frame(REQ))
                self.assertEqual(ot.read_frame(c, 5), RES)
            c3 = self.connect(lst.port)
            try:
                c3.sendall(ot.encode_frame(REQ))
            except OSError:
                pass
            self.assertTrue(self.is_closed(c3))
            self.assertGreaterEqual(lst.stats["dropped"], 1)
            # node alive: after a slot is released, a new connection is served
            c1.close()
            deadline = time.monotonic() + 10
            reply = None
            while time.monotonic() < deadline and reply is None:
                try:
                    reply = self.roundtrip(lst.port)
                except (ot.TransportError, OSError):
                    time.sleep(self.RETRY_PAUSE)
            self.assertEqual(reply, RES)


class A10_BadAddress(_Base):
    def test_invalid_addresses(self):
        sender = ot.OnionSender(1, timeout=2)  # port 1: reaching the connection should not happen
        bad = [
            "short.onion",
            "a" * 16,                                  # v2 format
            "a" * 55, "a" * 57,
            "1" * 56,                                  # digits outside base32
            ("abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvw!"),
            "",
        ]
        for addr in bad:
            with self.subTest(len=len(addr)):
                with self.assertRaises(ot.TransportError) as cm:
                    sender.send(addr, REQ)
                if addr:
                    self.assertNotIn(addr, str(cm.exception))
        with self.assertRaises(ot.TransportError):
            sender.send(None, REQ)

    def test_text_has_no_address(self):
        sender = ot.OnionSender(1, timeout=2)
        addr = "z" * 56  # 'z' is outside base32 -> format rejection; the address must not remain in the text
        with self.assertRaises(ot.TransportError) as cm:
            sender.send(addr, REQ)
        self.assertNotIn(addr, str(cm.exception))
        self.assertNotIn(".onion", str(cm.exception))

    def test_oversized_packet_rejected_before_network(self):
        sender = ot.OnionSender(1, timeout=2)
        with self.assertRaises(ot.FrameError) as cm:
            sender.send(FAKE_ADDR, b"\x02\x03" + b"\x00" * 4000)
        self.assertNotIn(FAKE_ADDR, str(cm.exception))


class _FakeSocks(threading.Thread):
    """One-shot SOCKS5 server: greeting, CONNECT, then frame -> reply frame."""

    def __init__(self, rep=0x00, reply_packet=RES):
        super().__init__(daemon=True)
        self.rep = rep
        self.reply_packet = reply_packet
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.srv.settimeout(10)
        self.port = self.srv.getsockname()[1]
        self.greeting = None
        self.connect_req = None
        self.packet = None
        self.error = None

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
        try:
            c, _ = self.srv.accept()
            c.settimeout(10)
            with c:
                self.greeting = self._exact(c, 3)
                c.sendall(b"\x05\x00")
                head = self._exact(c, 5)  # VER CMD RSV ATYP LEN
                rest = self._exact(c, head[4] + 2)
                self.connect_req = head + rest
                if self.rep != 0:
                    c.sendall(bytes([5, self.rep, 0, 1]) + b"\x00" * 6)
                    return
                c.sendall(b"\x05\x00\x00\x01" + b"\x00\x00\x00\x00" + b"\x00\x00")
                self.packet = ot.read_frame(c, 5)
                c.sendall(ot.encode_frame(self.reply_packet))
                time.sleep(0.2)
        except Exception as e:  # noqa: BLE001
            self.error = type(e).__name__
        finally:
            self.srv.close()


class A11_Socks(_Base):
    def test_connect_bytes_and_reply(self):
        fake = _FakeSocks()
        fake.start()
        sender = ot.OnionSender(fake.port, timeout=10)
        reply = sender.send(FAKE_ADDR, REQ, port=80)
        fake.join(5)
        self.assertIsNone(fake.error)
        self.assertEqual(reply, RES)
        self.assertEqual(fake.greeting, b"\x05\x01\x00")
        host = (FAKE_ADDR + ".onion").encode("ascii")
        self.assertEqual(fake.connect_req,
                         b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack(">H", 80))
        self.assertEqual(fake.packet, REQ)

    def test_address_normalised_and_custom_port(self):
        fake = _FakeSocks()
        fake.start()
        sender = ot.OnionSender(fake.port, timeout=10)
        sender.send(FAKE_ADDR.upper() + ".ONION", REQ, port=8080)
        fake.join(5)
        self.assertTrue(fake.connect_req.endswith((FAKE_ADDR + ".onion").encode() + b"\x1f\x90"))

    def test_socks_unreachable(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        with self.assertRaises(ot.TransportError) as cm:
            ot.OnionSender(port, timeout=3).send(FAKE_ADDR, REQ)
        self.assertNotIn(FAKE_ADDR, str(cm.exception))


class A12_SocksRefusal(_Base):
    def test_rep_04(self):
        fake = _FakeSocks(rep=0x04)
        fake.start()
        with self.assertRaises(ot.TransportError) as cm:
            ot.OnionSender(fake.port, timeout=10).send(FAKE_ADDR, REQ)
        fake.join(5)
        msg = str(cm.exception)
        self.assertIn("0x04", msg)
        self.assertNotIn(FAKE_ADDR, msg)
        self.assertNotIn(".onion", msg)

    def test_rep_f0_extended(self):
        fake = _FakeSocks(rep=0xF0)
        fake.start()
        with self.assertRaises(ot.TransportError) as cm:
            ot.OnionSender(fake.port, timeout=10).send(FAKE_ADDR, REQ)
        fake.join(5)
        self.assertIn("0xf0", str(cm.exception))
        self.assertNotIn(FAKE_ADDR, str(cm.exception))


class A13_Logs(_Base):
    def test_logs_across_scenarios(self):
        # summary scenario: reception, rejections, SOCKS success and failure
        with ot.OnionListener(_stub_route, read_timeout=1) as lst:
            self.roundtrip(lst.port)
            s = self.connect(lst.port)
            s.sendall(struct.pack(">I", ot.MAX_PACKET + 1))
            self.is_closed(s)
            s = self.connect(lst.port)
            s.sendall(struct.pack(">I", 2) + b"\xff\xff")
            self.is_closed(s)
        fake = _FakeSocks()
        fake.start()
        ot.OnionSender(fake.port, timeout=10).send(FAKE_ADDR, REQ)
        fake.join(5)
        fake = _FakeSocks(rep=0x04)
        fake.start()
        with self.assertRaises(ot.TransportError):
            ot.OnionSender(fake.port, timeout=10).send(FAKE_ADDR, REQ)
        fake.join(5)
        self.assertTrue(self._cap.lines, "the module log is empty: the check is meaningless")
        self.assert_log_clean()


class B0_FreshOnionKeys(unittest.TestCase):
    """Without Tor: the scenario keys are fresh for each instance."""

    def test_fresh_masters_per_instance(self):
        s1, s2 = _Peer2Scenario(), _Peer2Scenario()  # __init__ without I/O
        self.assertNotEqual(s1.MASTER_A, s2.MASTER_A)
        self.assertNotEqual(s1.MASTER_B, s2.MASTER_B)
        self.assertNotEqual(s1.MASTER_A, s1.MASTER_B)
        self.assertEqual(len(s1.MASTER_A), 64)
        self.assertEqual(len(s1.MASTER_B), 64)


if __name__ == "__main__":
    unittest.main()
