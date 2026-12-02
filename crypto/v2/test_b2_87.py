import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)

"""Test module b2_87: restart of the epoch sender with a real close()/open() of the storage.

Complements test_b2_57 (which restarts without reopening): after a process restart the sender takes a NEW prekey
from alice_pool and sends IS_EPOCH_INIT = 1; the old epoch_id is not reused; with an empty pool — PoolEmpty
without sending and without a pool change.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_87 -v
"""

import os
import tempfile
import unittest

import ed25519_strict as ed
import epoch_send
import hpke
import storage
import wire
from test_protocol_a import IK_A, IK_B, SEED_A, T0

POOL = 100


def _sign(d):
    return ed.sign(SEED_A, d)


def _mid(i):
    return i.to_bytes(16, "big")


class Restart(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "a.sqlite")
        self.pw = os.urandom(24).hex()
        self.alice = storage.KeyStore.create(self.path, self.pw)
        self.addCleanup(self._close)
        self.alice.protocol_a_db()
        entries = [(i.to_bytes(4, "big"), hpke.public_from_private(os.urandom(32)))
                   for i in range(1, POOL + 1)]
        with self.alice.transaction():
            self.alice.alice_store_pool(IK_B, os.urandom(32), entries, T0)
        self.sender = epoch_send.EpochSender(self.alice, IK_A, _sign)

    def _close(self):
        try:
            self.alice.close()
        except Exception:
            pass

    def restart(self):
        """A real restart: close, open (without now_ms), a new EpochSender."""
        self.alice.close()
        self.alice = storage.KeyStore.open(self.path, self.pw)
        self.alice.protocol_a_db()
        self.sender = epoch_send.EpochSender(self.alice, IK_A, _sign)

    def count(self, status):
        return self.alice.alice_count(IK_B, status)

    def send(self, i, text=b"x"):
        pkt = self.sender.send(IK_B, _mid(i), T0, text)
        self.assertIsInstance(pkt, bytes)
        return wire.parse_envelope(pkt)

    def test_restart_new_epoch_new_key_from_pool(self):
        """T1: after close/open — a new epoch, a new KEY_ID, INIT, index 1, K1 = USED, AVAILABLE -2."""
        av0 = self.count("AVAILABLE")
        e1 = self.send(1)
        self.assertEqual(e1.msg_index, 1)
        self.assertTrue(e1.flags & wire.FLAG_EPOCH_INIT)
        self.restart()
        e2 = self.send(2)
        self.assertNotEqual(e2.epoch_id, e1.epoch_id)
        self.assertNotEqual(e2.key_id, e1.key_id)
        self.assertEqual(e2.msg_index, 1)
        self.assertTrue(e2.flags & wire.FLAG_EPOCH_INIT)
        k1 = e1.key_id.to_bytes(4, "big") if isinstance(e1.key_id, int) else e1.key_id
        k2 = e2.key_id.to_bytes(4, "big") if isinstance(e2.key_id, int) else e2.key_id
        self.assertEqual(self.alice.alice_get_key(IK_B, k1)[1], "USED")
        self.assertEqual(self.alice.alice_get_key(IK_B, k2)[1], "USED")
        self.assertEqual(self.count("AVAILABLE"), av0 - 2)
        self.assertEqual(self.count("USED"), 2)

    def test_old_epoch_not_resent_after_restart(self):
        """T2: after the restart, neither a send of a new msg_id nor a reencrypt of the old one gives the old epoch_id."""
        e1 = self.send(1)
        self.restart()
        e2 = self.send(2)
        self.assertNotEqual(e2.epoch_id, e1.epoch_id)
        self.assertTrue(e2.flags & wire.FLAG_EPOCH_INIT)
        pkt = self.sender.reencrypt(IK_B, _mid(1), T0, b"x")
        self.assertIsInstance(pkt, bytes)
        e3 = wire.parse_envelope(pkt)
        self.assertNotEqual(e3.epoch_id, e1.epoch_id)
        self.assertNotEqual(e3.epoch_id, e2.epoch_id)
        self.assertTrue(e3.flags & wire.FLAG_EPOCH_INIT)

    def test_restart_with_empty_pool_refuses(self):
        """T3: the pool without AVAILABLE after reopening — PoolEmpty, nothing sent, the pool unchanged."""
        self.send(1)
        for i in range(1, POOL + 1):
            k = i.to_bytes(4, "big")
            if self.alice.alice_get_key(IK_B, k)[1] == "AVAILABLE":
                self.alice.alice_set_status(IK_B, k, "USED")
        self.assertEqual(self.count("AVAILABLE"), 0)
        used = self.count("USED")
        self.assertEqual(used, POOL)
        self.restart()
        self.assertEqual(self.count("AVAILABLE"), 0)
        self.assertEqual(self.count("USED"), used)
        result = None
        with self.assertRaises(epoch_send.PoolEmpty):
            result = self.sender.send(IK_B, _mid(2), T0, b"y")
        self.assertIsNone(result)
        with self.assertRaises(epoch_send.PoolEmpty):
            self.sender.reencrypt(IK_B, _mid(1), T0, b"x")
        self.assertEqual(self.count("AVAILABLE"), 0)
        self.assertEqual(self.count("USED"), used)


if __name__ == "__main__":
    unittest.main()
