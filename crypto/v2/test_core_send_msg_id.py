import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)

"""The core command send returns msg_id (32 lowercase hex), without text and address.

Without network and Tor: fake Tor/SOCKS/sender and a temporary storage from test_b2_n2.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_core_send_msg_id -v
"""

import re
import unittest

import test_b2_n2 as n2

HEX32 = re.compile(r"[0-9a-f]{32}\Z")


class MsgIdTests(n2.Base):
    def setUp(self):
        super().setUp()
        self.open_ok()

    def drop_listener(self):
        # Tor is unavailable: send queues the message and replies NETWORK_FAILURE (quickly)
        self.state.listener.stop()
        self.state.listener = None
        self.state.publish_failures = 1
        self.state.publish_attempt_ms = self.t

    def raw_send(self, contact=n2.IK_B, text="hello"):
        with self.env():
            return self.h["send"](contact=contact.hex(), text=text)

    def test_msg_id_in_reply(self):
        r = self.raw_send()
        self.assertEqual(set(r), {"status", "text", "msg_id"})
        self.assertIsInstance(r["msg_id"], str)

    def test_msg_id_in_reply_when_queued(self):
        self.drop_listener()
        r = self.raw_send()
        self.assertEqual(r["status"], "NETWORK_FAILURE")
        self.assertIn("msg_id", r)

    def test_two_sends_two_different_ids(self):
        a = self.raw_send(text="one")["msg_id"]
        b = self.raw_send(text="two")["msg_id"]
        self.assertNotEqual(a, b)

    def test_two_sends_same_text_two_different_ids(self):
        a = self.raw_send(text="the same")["msg_id"]
        b = self.raw_send(text="the same")["msg_id"]
        self.assertNotEqual(a, b)

    def test_msg_id_is_32_lowercase_hex(self):
        for text in ("a", "hello", "0123456789abcdef" * 2):
            mid = self.raw_send(text=text)["msg_id"]
            self.assertEqual(len(mid), 32)
            self.assertRegex(mid, HEX32)

    def test_msg_id_has_no_text_or_contact(self):
        text = "secret message text"
        r = self.raw_send(text=text)
        mid = r["msg_id"]
        self.assertNotIn(mid, text)
        self.assertNotIn(text, mid)
        self.assertNotEqual(mid, n2.IK_B.hex())
        self.assertNotIn(mid, n2.IK_B.hex())
        self.assertNotIn(mid, n2.ONION_B)
        self.assertNotIn(n2.IK_B.hex(), mid)
        self.assertNotIn(text, r["text"])

    def test_error_has_no_reply_and_no_msg_id(self):
        import core_ipc
        with self.env(), self.assertRaises(core_ipc.CoreError) as cm:
            self.h["send"](contact=n2.IK_B.hex(), text="")
        self.assertEqual(cm.exception.code, "BAD_ARG")


if __name__ == "__main__":
    unittest.main()
