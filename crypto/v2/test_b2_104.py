""" (package C1 of stage 2): KeyStore.has_contact, ReqContactRateLimiter, the limit and the default is_known in link.Link.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_104 -v
No network and no tor.exe. Real Ed25519 signatures for REQ_CONTACT, a temporary storage.
Helper functions are copied from test_b2_103.py (importing that module would run its tests).
Not covered: the MAC check of rows in has_contact (the method does not do it, see the docstring of storage.py).
"""

import hashlib
import logging
import os
import tempfile
import unittest
from unittest import mock

import test_fastsync  # noqa: F401  test hook synchronous
import ed25519_strict as ed
import link
import protocol_a as pa
import protocol_b1b as pb
import storage
import wire

SEED_A = hashlib.sha256(b"myrtana-test-link-A").digest()
SEED_B = hashlib.sha256(b"myrtana-test-link-B").digest()
SEED_C = hashlib.sha256(b"myrtana-test-link-C").digest()
IK_A = ed.public_from_seed(SEED_A)
IK_B = ed.public_from_seed(SEED_B)
IK_C = ed.public_from_seed(SEED_C)
T0 = 1_794_700_000_000
HOUR = 3_600_000


def _nonce(tag):
    return hashlib.sha256(b"link-nonce-104-" + tag).digest()


def req_contact(created_at, nonce, seed=SEED_A, ik=IK_A):
    sig = ed.sign(seed, wire.signed_req_contact(ik, created_at, nonce))
    data = bytes([wire.VER, wire.T_REQ_CONTACT]) + ik + created_at.to_bytes(8, "big") + nonce + sig
    assert len(data) == wire.REQ_CONTACT_LEN
    return data


class _Cap(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


class _StoreBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        secret = os.urandom(24).hex()
        self.store = storage.KeyStore.create(os.path.join(self._tmp.name, "keys.sqlite"), secret)
        self.addCleanup(self.store.close)


class HasContactTests(_StoreBase):
    def test_contact_in_prekeys(self):
        self.store.put_prekey(IK_A, os.urandom(4), os.urandom(storage.PREKEY_LEN))
        self.assertTrue(self.store.has_contact(IK_A))

    def test_no_contact(self):
        self.assertFalse(self.store.has_contact(IK_A))
        self.store.put_prekey(IK_A, os.urandom(4), os.urandom(storage.PREKEY_LEN))
        self.assertFalse(self.store.has_contact(IK_B))

    def test_contact_only_in_epoch_keys(self):
        epoch_id = bytes(range(16))
        with self.store.transaction():
            self.store.epoch_put(IK_B, epoch_id, os.urandom(32), 1, T0)
        self.assertTrue(self.store.epoch_exists(IK_B, epoch_id))
        self.assertTrue(self.store.has_contact(IK_B))
        self.assertFalse(self.store.has_contact(IK_A))

    def test_bad_ik_length(self):
        for bad in (b"", bytes(31), bytes(33)):
            with self.assertRaises(ValueError):
                self.store.has_contact(bad)


class RateLimiterTests(unittest.TestCase):
    def test_first_allowed(self):
        self.assertTrue(link.ReqContactRateLimiter().allow(IK_A, T0))

    def test_second_after_one_second_refused(self):
        rl = link.ReqContactRateLimiter()
        self.assertTrue(rl.allow(IK_A, T0))
        self.assertFalse(rl.allow(IK_A, T0 + 1000))

    def test_exactly_one_hour_allowed(self):
        rl = link.ReqContactRateLimiter()
        self.assertTrue(rl.allow(IK_A, T0))
        self.assertFalse(rl.allow(IK_A, T0 + HOUR - 1))
        self.assertTrue(rl.allow(IK_A, T0 + HOUR))

    def test_other_ik_independent(self):
        rl = link.ReqContactRateLimiter()
        self.assertTrue(rl.allow(IK_A, T0))
        self.assertTrue(rl.allow(IK_B, T0 + 1000))

    def test_clear_resets(self):
        rl = link.ReqContactRateLimiter()
        self.assertTrue(rl.allow(IK_A, T0))
        self.assertFalse(rl.allow(IK_A, T0 + 1000))
        rl.clear()
        self.assertEqual(len(rl), 0)
        self.assertTrue(rl.allow(IK_A, T0 + 2000))

    def test_bad_ik(self):
        rl = link.ReqContactRateLimiter()
        for bad in (b"", bytes(31), bytes(33)):
            with self.assertRaises(ValueError):
                rl.allow(bad, T0)

    def test_refusal_does_not_move_window(self):
        rl = link.ReqContactRateLimiter()
        self.assertTrue(rl.allow(IK_A, T0))
        self.assertFalse(rl.allow(IK_A, T0 + HOUR - 1000))
        self.assertFalse(rl.allow(IK_A, T0 + HOUR - 1))
        # the window is counted from the last accepted one (T0), not from the refusal
        self.assertTrue(rl.allow(IK_A, T0 + HOUR))


class LinkLimitTests(_StoreBase):
    def setUp(self):
        super().setUp()
        self.node = pa.ProtocolA(self.store, IK_B)
        self.bob = pb.BobIssuer(self.node, self.store, SEED_B)
        self.cap = _Cap()
        self.logger = logging.getLogger("myrtana.link")
        old = self.logger.level
        self.logger.setLevel(logging.DEBUG)
        self.logger.addHandler(self.cap)
        self.addCleanup(self.logger.setLevel, old)
        self.addCleanup(self.logger.removeHandler, self.cap)

    def _codes(self):
        return [m.split(": ", 1)[1] for m in self.cap.messages]

    def test_default_is_known_uses_store_has_contact(self):
        self.store.put_prekey(IK_A, os.urandom(4), os.urandom(storage.PREKEY_LEN))
        lk = link.Link(node=self.node, store=self.store, bob=self.bob)
        with mock.patch.object(lk.pending, "admit") as admit:
            self.assertIsNone(lk.route(req_contact(T0, _nonce(b"k")), T0))
            admit.assert_not_called()
        self.assertEqual(len(lk.pending), 0)
        self.assertEqual(self._codes(), [link.DROP_KNOWN_CONTACT])

    def test_default_is_known_unknown_goes_to_pending(self):
        lk = link.Link(node=self.node, store=self.store, bob=self.bob)
        self.assertIsNone(lk.route(req_contact(T0, _nonce(b"u")), T0))
        self.assertEqual(len(lk.pending), 1)
        self.assertEqual(self._codes(), [link.PENDING_ADMIT])

    def test_second_req_contact_within_hour_rate_limited(self):
        lk = link.Link(node=self.node, store=self.store, bob=self.bob, is_known=lambda ik: False)
        with mock.patch.object(lk.pending, "admit", wraps=lk.pending.admit) as admit:
            self.assertIsNone(lk.route(req_contact(T0, _nonce(b"1")), T0))
            self.assertEqual(admit.call_count, 1)
            t1 = T0 + 1000
            self.assertIsNone(lk.route(req_contact(t1, _nonce(b"2")), t1))
            self.assertEqual(admit.call_count, 1)
        self.assertEqual(self._codes(), [link.PENDING_ADMIT, link.DROP_RATE_LIMIT])
        # exactly one hour after the accepted one — accepted again
        t2 = T0 + HOUR
        self.assertIsNone(lk.route(req_contact(t2, _nonce(b"3")), t2))
        self.assertEqual(self._codes()[-1], link.PENDING_ADMIT)

    def test_log_has_no_ik(self):
        lk = link.Link(node=self.node, store=self.store, bob=self.bob, is_known=lambda ik: False)
        lk.route(req_contact(T0, _nonce(b"a")), T0)
        lk.route(req_contact(T0 + 1000, _nonce(b"b")), T0 + 1000)
        self.store.put_prekey(IK_C, os.urandom(4), os.urandom(storage.PREKEY_LEN))
        lk2 = link.Link(node=self.node, store=self.store, bob=self.bob)
        lk2.route(req_contact(T0, _nonce(b"c"), seed=SEED_C, ik=IK_C), T0)
        self.assertGreaterEqual(len(self.cap.messages), 3)
        for m in self.cap.messages:
            self.assertRegex(m, r"^link: [A-Z_]+$")
            for ik in (IK_A, IK_C):
                self.assertNotIn(ik.hex(), m)
                self.assertNotIn(ik.decode("latin-1"), m)


class SpendOnAdmitTests(_StoreBase):
    """the hour of the limit is spent only if the buffer accepted the request (ADDED, REPLACED, EVICTED)."""

    def setUp(self):
        super().setUp()
        self.node = pa.ProtocolA(self.store, IK_B)
        self.bob = pb.BobIssuer(self.node, self.store, SEED_B)
        self.cap = _Cap()
        self.logger = logging.getLogger("myrtana.link")
        old = self.logger.level
        self.logger.setLevel(logging.DEBUG)
        self.logger.addHandler(self.cap)
        self.addCleanup(self.logger.setLevel, old)
        self.addCleanup(self.logger.removeHandler, self.cap)

    def _codes(self):
        return [m.split(": ", 1)[1] for m in self.cap.messages]

    def _link(self, capacity=None):
        pending = pa.PendingContacts(capacity) if capacity is not None else None
        lk = link.Link(node=self.node, store=self.store, bob=self.bob,
                       is_known=lambda ik: False, pending=pending)
        self.results = []
        real = lk.pending.admit

        def spy(*a, **k):
            r = real(*a, **k)
            self.results.append(r)
            return r

        patcher = mock.patch.object(lk.pending, "admit", side_effect=spy)
        patcher.start()
        self.addCleanup(patcher.stop)
        return lk

    def test_dropped_does_not_spend_limit(self):
        lk = self._link(capacity=1)
        # a buffer of capacity 1 is occupied by IK_B with created_at newer than IK_A's
        self.assertIsNone(lk.route(req_contact(T0 + 5000, _nonce(b"b"), seed=SEED_B, ik=IK_B), T0))
        self.assertIsNone(lk.route(req_contact(T0, _nonce(b"a1")), T0))
        self.assertEqual(self.results, [pa.PendingAdmit.ADDED, pa.PendingAdmit.DROPPED])
        self.assertEqual(self._codes(), [link.PENDING_ADMIT, link.PENDING_ADMIT])
        # the limit of IK_A is not spent: one second later a request with a newer created_at reaches the buffer
        t1 = T0 + 1000
        self.assertIsNone(lk.route(req_contact(t1 + 10000, _nonce(b"a2")), t1))
        self.assertEqual(self.results[-1], pa.PendingAdmit.EVICTED)
        self.assertNotIn(link.DROP_RATE_LIMIT, self._codes())
        self.assertEqual(len(self.results), 3)

    def test_duplicate_does_not_spend_limit(self):
        lk = self._link()
        pkt = req_contact(T0, _nonce(b"d1"))
        self.assertIsNone(lk.route(pkt, T0))
        t1 = T0 + HOUR
        self.assertIsNone(lk.route(pkt, t1))            # the same nonce
        self.assertEqual(self.results, [pa.PendingAdmit.ADDED, pa.PendingAdmit.DUPLICATE])
        # there is no record for DUPLICATE: the last mark is T0, the hour passed long ago
        t2 = t1 + 1000
        self.assertIsNone(lk.route(req_contact(t2, _nonce(b"d2")), t2))
        self.assertEqual(len(self.results), 3)
        self.assertEqual(self.results[-1], pa.PendingAdmit.REPLACED)
        self.assertNotIn(link.DROP_RATE_LIMIT, self._codes())

    def test_added_spends_limit(self):
        lk = self._link()
        self.assertIsNone(lk.route(req_contact(T0, _nonce(b"s1")), T0))
        t1 = T0 + 1000
        self.assertIsNone(lk.route(req_contact(t1, _nonce(b"s2")), t1))
        self.assertEqual(self.results, [pa.PendingAdmit.ADDED])      # admit not called a second time
        self.assertEqual(self._codes(), [link.PENDING_ADMIT, link.DROP_RATE_LIMIT])
        self.assertEqual(len(lk.pending), 1)

    def test_replaced_spends_limit(self):
        lk = self._link()
        self.assertIsNone(lk.route(req_contact(T0, _nonce(b"r1")), T0))
        t1 = T0 + HOUR
        self.assertIsNone(lk.route(req_contact(t1, _nonce(b"r2")), t1))
        self.assertEqual(self.results, [pa.PendingAdmit.ADDED, pa.PendingAdmit.REPLACED])
        t2 = t1 + 1000                                   # the window is now counted from t1
        self.assertIsNone(lk.route(req_contact(t2, _nonce(b"r3")), t2))
        self.assertEqual(len(self.results), 2)
        self.assertEqual(self._codes()[-1], link.DROP_RATE_LIMIT)

    def test_evicted_spends_limit(self):
        lk = self._link(capacity=1)
        self.assertIsNone(lk.route(req_contact(T0, _nonce(b"b"), seed=SEED_B, ik=IK_B), T0))
        t1 = T0 + 1000
        self.assertIsNone(lk.route(req_contact(t1, _nonce(b"e1")), t1))
        self.assertEqual(self.results, [pa.PendingAdmit.ADDED, pa.PendingAdmit.EVICTED])
        t2 = t1 + 1000
        self.assertIsNone(lk.route(req_contact(t2, _nonce(b"e2")), t2))
        self.assertEqual(len(self.results), 2)
        self.assertEqual(self._codes()[-1], link.DROP_RATE_LIMIT)


if __name__ == "__main__":
    unittest.main()
