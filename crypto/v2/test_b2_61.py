import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)

"""Test module b2_61: a signing failure in EpochSender.

Checked: the index is burned before signing (a signing failure does not allow the nonce to be reused), the next send
takes the next index and another message key; no pair (epoch_id, msg_index) is encrypted
twice; a failure at index 50 — the next send goes to a new epoch; a signing failure in _new_epoch
rolls back the pool; concurrent send() calls are serialized by a lock. The recipient is a real ProtocolA.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_61 -v
"""

import os
import tempfile
import threading
import unittest
from unittest import mock

import ed25519_strict as ed
import epoch
import epoch_send
import hpke
import protocol_a as pa
import storage
import wire
from protocol_a import Action
from test_protocol_a import IK_A, IK_B, SEED_A, T0

POOL = 100
PREKEYS_IN_BOB = 8


def _sign(d):
    return ed.sign(SEED_A, d)


def _mid(i):
    return i.to_bytes(16, "big")


OFF = len(wire.DOMAIN) + 1      # header offset in the signed data (DOMAIN || type)


def _hdr_pair(header):
    """(epoch_id, msg_index) from the 77-byte header."""
    return bytes(header[34:50]), int.from_bytes(header[50:52], "big")


class FailingSign:
    """A signature that fails on the given calls (counting from 1); it records the signed data."""

    def __init__(self, fail_on):
        self.fail_on = set(fail_on)
        self.calls = 0
        self.seen = []

    def __call__(self, d):
        self.calls += 1
        self.seen.append(bytes(d))
        if self.calls in self.fail_on:
            raise RuntimeError("signature failure")
        return _sign(d)


class Stand(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.alice = storage.KeyStore.create(os.path.join(self._tmp.name, "a.sqlite"),
                                             os.urandom(24).hex())
        self.bob = storage.KeyStore.create(os.path.join(self._tmp.name, "b.sqlite"),
                                           os.urandom(24).hex())
        self.addCleanup(self._close)
        self.alice.protocol_a_db()
        self.bob.protocol_a_db()
        entries = []
        for i in range(1, POOL + 1):
            key_id = i.to_bytes(4, "big")
            sk = os.urandom(32)
            if i <= PREKEYS_IN_BOB:
                self.bob.put_prekey(IK_A, key_id, sk)
            entries.append((key_id, hpke.public_from_private(sk)))
        with self.alice.transaction():
            self.alice.alice_store_pool(IK_B, os.urandom(32), entries, T0)
        self.node = pa.ProtocolA(self.bob, IK_B)

    def _close(self):
        for s in (self.alice, self.bob):
            try:
                s.close()
            except Exception:
                pass

    def mk(self, sign=_sign):
        return epoch_send.EpochSender(self.alice, IK_A, sign)

    def recv(self, data):
        return self.node.receive_envelope(data, T0, self.bob)

    def count(self, status):
        return self.alice.alice_count(IK_B, status)

    def assert_accepted(self, data, text):
        d = self.recv(data)
        self.assertIs(d.action, Action.ACCEPT)
        self.assertEqual(d.plaintext, text)


class SignFailure(Stand):
    def test_sign_failure_burns_index_and_next_send_uses_next(self):
        """A signing failure burns the index: the next send uses index i+1, another body, and the recipient accepts it."""
        sign = FailingSign({2})
        s = self.mk(sign)
        p1 = s.send(IK_B, _mid(1), T0, b"first")
        with self.assertRaises(RuntimeError):
            s.send(IK_B, _mid(2), T0, b"X")
        failed_idx = _hdr_pair(sign.seen[1][OFF:OFF + 77])[1]
        py = s.send(IK_B, _mid(3), T0, b"Y")
        e1, ey = wire.parse_envelope(p1), wire.parse_envelope(py)
        self.assertEqual(failed_idx, 2)
        self.assertEqual(ey.msg_index, failed_idx + 1)
        self.assertEqual(ey.epoch_id, e1.epoch_id)
        # the body of the failed X (key of index 2) differs from the body of Y (key of index 3)
        self.assertNotEqual(sign.seen[1][OFF + 77:], sign.seen[2][OFF + 77:])
        self.assert_accepted(p1, b"first")
        self.assert_accepted(py, b"Y")

    def test_no_epoch_index_pair_encrypted_twice(self):
        """No pair (epoch_id, msg_index) reaches epoch.seal twice (5 messages, failure on the 3rd)."""
        sign = FailingSign({3})
        s = self.mk(sign)
        pairs = []
        real = epoch.seal

        def spy(ck, i, aad, pt):
            pairs.append((_hdr_pair(aad)[0], i))
            return real(ck, i, aad, pt)

        with mock.patch.object(epoch, "seal", side_effect=spy):
            for n in range(1, 6):
                try:
                    s.send(IK_B, _mid(n), T0, b"m%d" % n)
                except RuntimeError:
                    pass
        self.assertEqual(len(pairs), 5)
        self.assertEqual(len(set(pairs)), len(pairs))

    def test_sign_failure_at_index_50_starts_new_epoch(self):
        """A signing failure at index 50: the next send is a new epoch (index 1, init), and the recipient accepts it."""
        sign = FailingSign({50})
        s = self.mk(sign)
        pkts = [s.send(IK_B, _mid(n), T0, b"m%d" % n) for n in range(1, 50)]
        with self.assertRaises(RuntimeError):
            s.send(IK_B, _mid(50), T0, b"m50")
        self.assertEqual(_hdr_pair(sign.seen[49][OFF:OFF + 77])[1], 50)
        nxt = s.send(IK_B, _mid(51), T0, b"m51")
        en, e0 = wire.parse_envelope(nxt), wire.parse_envelope(pkts[0])
        self.assertNotEqual(en.epoch_id, e0.epoch_id)
        self.assertEqual(en.msg_index, 1)
        self.assertTrue(en.flags & wire.FLAG_EPOCH_INIT)
        for n, p in enumerate(pkts, 1):
            self.assert_accepted(p, b"m%d" % n)
        self.assert_accepted(nxt, b"m51")

    def test_new_epoch_sign_failure_rolls_back_pool(self):
        """A signing failure in _new_epoch: the pool is rolled back (AVAILABLE does not change), the retry succeeds with a new epoch_id."""
        sign = FailingSign({1})
        s = self.mk(sign)
        av, used = self.count("AVAILABLE"), self.count("USED")
        with self.assertRaises(RuntimeError):
            s.send(IK_B, _mid(1), T0, b"X")
        self.assertEqual(self.count("AVAILABLE"), av)
        self.assertEqual(self.count("USED"), used)
        pkt = s.send(IK_B, _mid(1), T0, b"X")
        env = wire.parse_envelope(pkt)
        failed_hdr = sign.seen[0][OFF:OFF + 77]
        failed_key_id = int.from_bytes(sign.seen[0][OFF + 77:OFF + 81], "big")
        self.assertNotEqual(env.epoch_id, _hdr_pair(failed_hdr)[0])
        # the key returned to AVAILABLE by the rollback, so the same key_id is taken again (with a new sk_e and epoch_id)
        self.assertEqual(env.key_id, failed_key_id)
        self.assertEqual(self.count("AVAILABLE"), av - 1)
        self.assert_accepted(pkt, b"X")


class Concurrency(Stand):
    def setUp(self):
        # KeyStore is bound to the creator thread (sqlite3 check_same_thread); to check the lock
        # the EpochSender connection is opened with check_same_thread=False (in the test only).
        real = storage.sqlite3.connect

        def connect(*a, **kw):
            kw["check_same_thread"] = False
            return real(*a, **kw)

        with mock.patch.object(storage.sqlite3, "connect", side_effect=connect):
            super().setUp()

    def test_concurrent_send_no_duplicate_index(self):
        """Two threads with 20 send() calls each for one peer_ik: all (epoch_id, msg_index) are unique, indices in 1..50."""
        s = self.mk()
        out, errs = [], []
        lk = threading.Lock()

        def work(base):
            try:
                for n in range(20):
                    p = s.send(IK_B, _mid(base + n), T0, b"t%d" % (base + n))
                    with lk:
                        out.append(p)
            except Exception as e:  # noqa: BLE001
                errs.append(e)

        ts = [threading.Thread(target=work, args=(b,)) for b in (100, 200)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(errs, [])
        envs = [wire.parse_envelope(p) for p in out]
        self.assertEqual(len(envs), 40)
        pairs = [(e.epoch_id, e.msg_index) for e in envs]
        self.assertEqual(len(set(pairs)), 40)
        for e in envs:
            self.assertIn(e.msg_index, range(1, 51))


if __name__ == "__main__":
    unittest.main()
