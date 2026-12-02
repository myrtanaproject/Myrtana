"""Texts of TransportError: reading a frame and reading the response of the Tor SOCKS port.

Without a real Tor: a fake SOCKS server on 127.0.0.1 (a thread with socket.listen).
"""
import base64
import hashlib
import os
import socket
import struct
import threading
import unittest

import onion_transport as ot
import wire


def _make_onion() -> str:
    """A syntactically valid onion v3 from a random key (with a checksum)."""
    pub = os.urandom(32)
    chk = hashlib.sha3_256(b".onion checksum" + pub + b"\x03").digest()[:2]
    return base64.b32encode(pub + chk + b"\x03").decode("ascii").lower() + ".onion"


def _packet() -> bytes:
    return bytes([wire.VER, wire.T_REQ_CONTACT]) + bytes(ot.MIN_LEN[wire.T_REQ_CONTACT] - 2)


class FakeSocks:
    """A one-shot SOCKS server. mode: hello_silent | connect_silent | connect_close | ok_silent."""

    def __init__(self, mode: str):
        self.mode = mode
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.srv.settimeout(10)
        self.port = self.srv.getsockname()[1]
        self.done = threading.Event()
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def _read(self, c, n):
        buf = b""
        while len(buf) < n:
            ch = c.recv(n - len(buf))
            if not ch:
                break
            buf += ch
        return buf

    def _run(self):
        c = None
        try:
            c, _ = self.srv.accept()
            c.settimeout(10)
            self._read(c, 3)
            if self.mode == "hello_silent":
                self.done.wait(10)
                return
            c.sendall(b"\x05\x00")
            # CONNECT: 5 1 0 3 len host(62) port(2)
            head = self._read(c, 5)
            self._read(c, head[4] + 2)
            if self.mode == "connect_close":
                return
            if self.mode == "ok_silent":
                c.sendall(b"\x05\x00\x00\x01" + b"\x00\x00\x00\x00" + b"\x00\x00")
            self.done.wait(10)
        except OSError:
            pass
        finally:
            if c is not None:
                c.close()

    def close(self):
        self.done.set()
        self.srv.close()
        self.t.join(5)


class ReadFrameText(unittest.TestCase):
    def setUp(self):
        self.a, self.b = socket.socketpair()
        self.addCleanup(self.a.close)
        self.addCleanup(self.b.close)

    def test_timeout_text(self):
        with self.assertRaises(ot.TransportError) as cm:
            ot.read_frame(self.a, 0.3)
        self.assertEqual(str(cm.exception), "frame read timeout")

    def test_eof_mid_frame_text(self):
        self.b.sendall(struct.pack(">I", ot.MIN_LEN[wire.T_REQ_CONTACT]))
        self.b.close()
        with self.assertRaises(ot.TransportError) as cm:
            ot.read_frame(self.a, 2)
        self.assertEqual(str(cm.exception), "connection lost in the middle of a frame")


class SocksErrorText(unittest.TestCase):
    def _send(self, mode: str) -> str:
        srv = FakeSocks(mode)
        self.addCleanup(srv.close)
        sender = ot.OnionSender(srv.port, timeout=0.7)
        with self.assertRaises(ot.TransportError) as cm:
            sender.send(_make_onion(), _packet())
        return str(cm.exception)

    def test_hello_timeout(self):
        text = self._send("hello_silent")
        self.assertEqual(text, "SOCKS: timeout greeting reply")
        self.assertNotIn("frame", text)

    def test_connect_timeout(self):
        text = self._send("connect_silent")
        self.assertEqual(text, "SOCKS: timeout CONNECT reply")
        self.assertNotIn("frame", text)

    def test_connect_closed(self):
        text = self._send("connect_close")
        self.assertEqual(text, "SOCKS: Tor closed the connection before CONNECT reply")
        self.assertNotIn("frame", text)

    def test_reply_timeout_after_connect_unchanged(self):
        text = self._send("ok_silent")
        self.assertEqual(text, "frame read timeout")


if __name__ == "__main__":
    unittest.main()
