"""The listener's frame log must not carry a per-message tag (msg_tag).

msg_tag = SHA-256(msg_id)[:4].hex() linked log records about the same message.
The tag is removed everywhere - from the INFO line and from the in-memory
frame_log() tuples (consumer: nettest_b2_onion._frames_summary). The INFO line again carries
seq, type, action, reason and reply; frame_log() = (seq, type, action, reason, replied, reply_len).
Run from crypto\\v2:  python -B -m unittest test_t165_frame_log -v
"""

import hashlib
import logging
import socket
import threading
import time
import unittest

import onion_transport as ot
import wire

MSG_ID = bytes(range(0x40, 0x50))  # 16 bytes, synthetic
TAG = hashlib.sha256(MSG_ID).digest()[:4].hex()


def _envelope(msg_id=MSG_ID) -> bytes:
    header = wire.build_envelope_header(b"\x11" * 32, b"\x22" * 16, 1, msg_id, 1_700_000_000, 0)
    return header + b"\x33" * 16 + b"\x44" * wire.SIG_LEN


class _Cap(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)


class T165_FrameLogNoTag(unittest.TestCase):
    def setUp(self):
        self.cap = _Cap()
        lg = logging.getLogger("myrtana.onion")
        old = lg.level
        lg.setLevel(logging.DEBUG)
        lg.addHandler(self.cap)
        self.addCleanup(lg.setLevel, old)
        self.addCleanup(lg.removeHandler, self.cap)

    def _info(self):
        return [r.getMessage() for r in self.cap.records if r.levelno == logging.INFO]

    def _assert_no_tag(self):
        for r in self.cap.records:
            self.assertNotIn(TAG, r.getMessage())
            self.assertNotIn(TAG, repr(r.args))
            self.assertNotIn(MSG_ID.hex(), r.getMessage())

    def test_msg_tag_helper_removed(self):
        self.assertFalse(hasattr(ot, "_msg_tag"))

    def test_frame_record_without_socket(self):
        # the listener is built without the constructor - no socket, no threads
        lst = ot.OnionListener.__new__(ot.OnionListener)
        lst._flog, lst._flog_lock, lst._flog_seq = [], threading.Lock(), 0
        pkt = _envelope()
        lst._frame_record(ot._type_name(pkt), "ACCEPT", "OK", b"xyz")
        lst._frame_record(ot._type_name(pkt), None, "ROUTE_TIMEOUT", None)
        self.assertEqual(self._info(), [
            "onion: frame #1 type=T_DATA_ENVELOPE action=ACCEPT reason=OK reply=True/3",
            "onion: frame #2 type=T_DATA_ENVELOPE action=None reason=ROUTE_TIMEOUT reply=False/0"])
        self._assert_no_tag()
        # in-memory structure without the tag: (seq, type, action, reason, replied, reply_len)
        self.assertEqual(lst.frame_log(), [
            (1, "T_DATA_ENVELOPE", "ACCEPT", "OK", True, 3),
            (2, "T_DATA_ENVELOPE", None, "ROUTE_TIMEOUT", False, 0)])

    def test_listener_loopback_frame(self):
        # a real frame through OnionListener on 127.0.0.1 (no Tor)
        with ot.OnionListener(lambda p: None) as lst:
            s = socket.create_connection(("127.0.0.1", lst.port), timeout=5)
            try:
                s.sendall(ot.encode_frame(_envelope()))
                t0 = time.monotonic()
                while not lst.frame_log() and time.monotonic() - t0 < 5:
                    time.sleep(0.02)
            finally:
                s.close()
            rows = lst.frame_log()
        self.assertEqual(rows, [(1, "T_DATA_ENVELOPE", None, None, False, 0)])
        for row in rows:
            self.assertNotIn(TAG, row)
        info = self._info()
        self.assertIn(
            "onion: frame #1 type=T_DATA_ENVELOPE action=None reason=None reply=False/0", info)
        self._assert_no_tag()


if __name__ == "__main__":
    unittest.main()
