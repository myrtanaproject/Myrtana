"""Pre-audit M4: per-connection limits of the incoming onion listener (no Tor, local sockets only).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -B -m unittest test_listener_limits -v
"""

import socket
import time
import unittest

import core_entry
import onion_transport as ot
from nettest_b2_onion import REQ, RES


def _stub_route(packet):
    return RES


class _Base(unittest.TestCase):
    def connect(self, port):
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.addCleanup(s.close)
        return s

    @staticmethod
    def is_closed(sock, wait=5.0):
        sock.settimeout(wait)
        try:
            return sock.recv(1) == b""
        except socket.timeout:
            return False
        except OSError:
            return True


class ListenerLimitConstants(unittest.TestCase):
    def test_defaults(self):
        self.assertEqual(ot.LISTENER_MAX_CONN_LIFETIME_S, 60)
        self.assertEqual(ot.LISTENER_MAX_FRAMES_PER_CONN, 32)
        self.assertEqual(ot.LISTENER_IDLE_TIMEOUT_S, 10)
        self.assertEqual(core_entry.LISTENER_CONN_LIFETIME_S, 60)
        self.assertEqual(core_entry.LISTENER_MAX_FRAMES_PER_CONN, 32)
        self.assertEqual(core_entry.LISTENER_IDLE_TIMEOUT_S, 10)

    def test_bad_arguments(self):
        for kw in ({"max_conn_lifetime": 0}, {"max_frames": 0}, {"max_frames": True},
                   {"idle_timeout": 0}, {"idle_timeout": None}):
            with self.assertRaises(ValueError):
                ot.OnionListener(_stub_route, **kw)


class ListenerLimits(_Base):
    def test_normal_exchange_passes(self):
        with ot.OnionListener(_stub_route, max_frames=4, idle_timeout=2,
                              max_conn_lifetime=10) as lst:
            s = self.connect(lst.port)
            for _ in range(4):
                s.sendall(ot.encode_frame(REQ))
                self.assertEqual(ot.read_frame(s, 5), RES)

    def test_too_many_frames_closed(self):
        calls = []
        with ot.OnionListener(lambda p: calls.append(p) or RES, max_frames=3) as lst:
            s = self.connect(lst.port)
            for _ in range(3):
                s.sendall(ot.encode_frame(REQ))
                self.assertEqual(ot.read_frame(s, 5), RES)
            try:
                s.sendall(ot.encode_frame(REQ))
            except OSError:
                pass
            self.assertTrue(self.is_closed(s))
            self.assertEqual(len(calls), 3, "frame beyond the limit must not be routed")
            # the listener keeps working for a new connection
            s2 = self.connect(lst.port)
            s2.sendall(ot.encode_frame(REQ))
            self.assertEqual(ot.read_frame(s2, 5), RES)

    def test_idle_between_frames_closed(self):
        with ot.OnionListener(_stub_route, idle_timeout=0.5, read_timeout=5) as lst:
            s = self.connect(lst.port)
            s.sendall(ot.encode_frame(REQ))
            self.assertEqual(ot.read_frame(s, 5), RES)
            t0 = time.monotonic()
            self.assertTrue(self.is_closed(s, 4))
            self.assertLess(time.monotonic() - t0, 3.0)

    def test_connection_too_long_closed(self):
        """Frames keep coming within the idle and frame timeouts, but the total lifetime ends."""
        with ot.OnionListener(_stub_route, max_conn_lifetime=1.5, idle_timeout=2,
                              read_timeout=2, max_frames=1000) as lst:
            s = self.connect(lst.port)
            t0 = time.monotonic()
            closed = False
            while time.monotonic() - t0 < 6:
                try:
                    s.sendall(ot.encode_frame(REQ))
                    if ot.read_frame(s, 3) is None:
                        closed = True
                        break
                except (ot.TransportError, OSError):
                    closed = True
                    break
                time.sleep(0.2)
            self.assertTrue(closed)
            self.assertLess(time.monotonic() - t0, 4.0)

    def test_slow_frame_bounded_by_lifetime(self):
        """A frame dripped slower than the lifetime allows is cut at the lifetime deadline."""
        frame = ot.encode_frame(REQ)
        with ot.OnionListener(_stub_route, max_conn_lifetime=1.0, read_timeout=10) as lst:
            s = self.connect(lst.port)
            s.sendall(frame[:3])
            t0 = time.monotonic()
            self.assertTrue(self.is_closed(s, 5))
            self.assertLess(time.monotonic() - t0, 3.0)


if __name__ == "__main__":
    unittest.main()
