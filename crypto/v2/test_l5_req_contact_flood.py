"""L5: flooding with REQ_CONTACT. The node-wide quota in link.ReqContactRateLimiter, the size bound
of its per-IK table, and the eviction of protocol_a.PendingContacts by the time of receipt.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -B -m unittest test_l5_req_contact_flood -v
No network and no tor.exe. Real Ed25519 signatures for REQ_CONTACT, a temporary storage.
The helper req_contact is copied from test_b2_104.py (importing that module would run its tests).
Not covered: real load through Tor, onion PoW, timing under a network flood.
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

SEED_B = hashlib.sha256(b"myrtana-test-l5-B").digest()
IK_B = ed.public_from_seed(SEED_B)
T0 = 1_794_700_000_000
HOUR = 3_600_000
QUOTA = link.REQ_CONTACT_NODE_QUOTA


def _seed(i):
    return hashlib.sha256(b"myrtana-test-l5-A-" + str(i).encode()).digest()


_IKS = {}


def _ik(i):
    if i not in _IKS:
        _IKS[i] = ed.public_from_seed(_seed(i))
    return _IKS[i]


def _nonce(tag):
    return hashlib.sha256(b"link-nonce-l5-" + tag).digest()


def req_contact(i, created_at, nonce):
    seed, ik = _seed(i), _ik(i)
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


class _LinkBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = storage.KeyStore.create(os.path.join(self._tmp.name, "keys.sqlite"),
                                             os.urandom(24).hex())
        self.addCleanup(self.store.close)
        self.node = pa.ProtocolA(self.store, IK_B)
        self.bob = pb.BobIssuer(self.node, self.store, SEED_B)
        self.cap = _Cap()
        logger = logging.getLogger("myrtana.link")
        old = logger.level
        logger.setLevel(logging.DEBUG)
        logger.addHandler(self.cap)
        self.addCleanup(logger.setLevel, old)
        self.addCleanup(logger.removeHandler, self.cap)

    def _codes(self):
        return [m.split(": ", 1)[1] for m in self.cap.messages]

    def _link(self, capacity=None, is_known=None):
        pending = pa.PendingContacts(capacity) if capacity is not None else None
        lk = link.Link(node=self.node, store=self.store, bob=self.bob,
                       is_known=is_known or (lambda ik: False), pending=pending)
        self.admits = []
        self.results = []
        real = lk.pending.admit

        def spy(*a, **k):
            self.admits.append((a, k))
            r = real(*a, **k)
            self.results.append(r)
            return r

        patcher = mock.patch.object(lk.pending, "admit", side_effect=spy)
        patcher.start()
        self.addCleanup(patcher.stop)
        return lk

    def _send(self, lk, i, t, created_at=None, tag=None):
        data = req_contact(i, t if created_at is None else created_at,
                           _nonce(tag or ("%d-%d" % (i, t)).encode()))
        return lk.route(data, t), data


class NodeQuotaLinkTests(_LinkBase):
    """(a) The 21st accepted request within an hour for the whole node is dropped silently;
    after the window has passed requests are accepted again."""

    def test_constants(self):
        self.assertEqual(link.REQ_CONTACT_NODE_QUOTA, 20)
        self.assertEqual(link.REQ_CONTACT_NODE_WINDOW_S, 3600)
        self.assertEqual(link.REQ_CONTACT_RATE_MAX_ENTRIES, 4096)

    def test_21st_dropped_silently_and_accepted_after_window(self):
        lk = self._link()
        for i in range(QUOTA):
            d, _ = self._send(lk, i, T0 + i * 1000)
            self.assertIsNone(d)
        self.assertEqual(len(self.results), QUOTA)
        self.assertTrue(all(r in (pa.PendingAdmit.ADDED, pa.PendingAdmit.EVICTED)
                            for r in self.results))
        self.assertEqual(self._codes(), [link.PENDING_ADMIT] * QUOTA)

        # the 21st (a fresh IK, so the per-IK limit allows it) — dropped by the node quota
        t21 = T0 + 30_000
        d, data = self._send(lk, QUOTA, t21)
        self.assertIsNone(d)                                   # no decision: nothing to reply with
        self.assertIsNone(lk.error_reply(d, data))             # and no ERR_* either
        self.assertEqual(len(self.admits), QUOTA)              # the buffer was not touched
        self.assertEqual(self._codes()[-1], link.DROP_NODE_QUOTA)
        self.assertEqual(len(lk.pending), QUOTA)

        # just before the first mark expires — still dropped
        d, _ = self._send(lk, QUOTA + 1, T0 + HOUR - 1)
        self.assertIsNone(d)
        self.assertEqual(len(self.admits), QUOTA)
        self.assertEqual(self._codes()[-1], link.DROP_NODE_QUOTA)

        # exactly one window after the first accepted one: one slot of the quota is free
        d, _ = self._send(lk, QUOTA + 2, T0 + HOUR)
        self.assertEqual(len(self.admits), QUOTA + 1)
        self.assertEqual(self._codes()[-1], link.PENDING_ADMIT)
        # the next one at the same moment — the second mark (T0 + 1 s) has not expired yet
        d, _ = self._send(lk, QUOTA + 3, T0 + HOUR)
        self.assertEqual(len(self.admits), QUOTA + 1)
        self.assertEqual(self._codes()[-1], link.DROP_NODE_QUOTA)

    def test_quota_drop_log_has_no_ik(self):
        lk = self._link()
        for i in range(QUOTA + 3):
            self._send(lk, i, T0)
        self.assertIn(link.DROP_NODE_QUOTA, self._codes())
        for m in self.cap.messages:
            self.assertRegex(m, r"^link: [A-Z_]+$")
            for i in range(QUOTA + 3):
                self.assertNotIn(_ik(i).hex(), m)

    def test_quota_spent_only_by_accepted_requests(self):
        # known contacts are dropped before the limiter: they do not spend the quota
        known = {_ik(i) for i in range(100, 130)}
        lk = self._link(is_known=lambda ik: bytes(ik) in known)
        for i in range(100, 130):
            self._send(lk, i, T0)
        self.assertEqual(self._codes(), [link.DROP_KNOWN_CONTACT] * 30)
        self.assertEqual(lk.limiter.node_count(T0), 0)
        # a request dropped by the buffer (DROPPED) does not spend the quota either
        lk2 = self._link(capacity=1)
        self._send(lk2, 0, T0)                                   # ADDED
        self._send(lk2, 1, T0)                                   # DROPPED: received at the same ms
        self.assertEqual(self.results, [pa.PendingAdmit.ADDED, pa.PendingAdmit.DROPPED])
        self.assertEqual(lk2.limiter.node_count(T0), 1)

    def test_per_ik_limit_still_applies_first(self):
        lk = self._link()
        self._send(lk, 0, T0)
        self._send(lk, 0, T0 + 1000)
        self.assertEqual(self._codes(), [link.PENDING_ADMIT, link.DROP_RATE_LIMIT])
        self.assertEqual(lk.limiter.node_count(T0 + 1000), 1)


class NodeQuotaFloodTests(_LinkBase):
    """(b) A flood with distinct IKs: the quota limits the total intake, not only one IK."""

    def test_flood_with_distinct_iks_capped_at_quota(self):
        lk = self._link()
        n = 50
        for i in range(n):
            self._send(lk, i, T0 + i)                          # every IK is fresh: per-IK allows
        codes = self._codes()
        self.assertEqual(codes.count(link.PENDING_ADMIT), QUOTA)
        self.assertEqual(codes.count(link.DROP_NODE_QUOTA), n - QUOTA)
        self.assertNotIn(link.DROP_RATE_LIMIT, codes)
        self.assertEqual(len(self.admits), QUOTA)
        # a legitimate new IK during the same hour is also refused: the quota is node-wide
        self._send(lk, 999, T0 + HOUR // 2)
        self.assertEqual(self._codes()[-1], link.DROP_NODE_QUOTA)
        # after the window the intake resumes
        self._send(lk, 998, T0 + HOUR + n)
        self.assertEqual(self._codes()[-1], link.PENDING_ADMIT)


class NodeQuotaUnitTests(unittest.TestCase):
    def _ik(self, i):
        return i.to_bytes(32, "big")

    def test_sliding_window_and_inclusive_boundary(self):
        rl = link.ReqContactRateLimiter(node_quota=3, node_window_ms=1000)
        for k in range(3):
            self.assertTrue(rl.allowed(self._ik(k), 100 + k))
            rl.record(self._ik(k), 100 + k)
        self.assertFalse(rl.node_allowed(102))
        self.assertFalse(rl.allowed(self._ik(9), 1099))         # a fresh IK, but the quota is full
        self.assertTrue(rl.ik_allowed(self._ik(9), 1099))
        self.assertTrue(rl.node_allowed(1100))                  # exactly the window after the first
        self.assertEqual(rl.node_count(1100), 2)

    def test_checks_do_not_spend(self):
        rl = link.ReqContactRateLimiter(node_quota=1)
        for _ in range(10):
            self.assertTrue(rl.allowed(self._ik(1), 0))
            self.assertTrue(rl.node_allowed(0))
        rl.record(self._ik(1), 0)
        self.assertFalse(rl.node_allowed(1))

    def test_clear_resets_quota(self):
        rl = link.ReqContactRateLimiter(node_quota=1)
        rl.record(self._ik(1), 0)
        self.assertFalse(rl.node_allowed(1))
        rl.clear()
        self.assertTrue(rl.node_allowed(1))

    def test_bad_parameters(self):
        for kw in ({"node_quota": 0}, {"node_window_ms": 0}, {"max_entries": 0},
                   {"node_quota": 2.0}, {"max_entries": True}):
            with self.subTest(kw):
                with self.assertRaises(ValueError):
                    link.ReqContactRateLimiter(**kw)


class LastTableBoundTests(unittest.TestCase):
    """(d) The per-IK table _last does not grow above the size bound."""

    def _ik(self, i):
        return i.to_bytes(32, "big")

    def test_small_bound_evicts_oldest_marks(self):
        rl = link.ReqContactRateLimiter(max_entries=8)
        for i in range(100):
            rl.record(self._ik(i), 1000 + i)
            self.assertLessEqual(len(rl), 8)
        self.assertEqual(len(rl), 8)
        # the newest 8 marks are kept, the oldest ones were evicted
        for i in range(92, 100):
            self.assertFalse(rl.ik_allowed(self._ik(i), 2000))
        self.assertTrue(rl.ik_allowed(self._ik(0), 2000))

    def test_default_bound(self):
        rl = link.ReqContactRateLimiter()
        bound = link.REQ_CONTACT_RATE_MAX_ENTRIES
        for i in range(bound + 500):
            rl.record(self._ik(i), T0)                         # nothing expires: the same moment
        self.assertEqual(len(rl), bound)
        self.assertEqual(len(rl._last), bound)


class PendingByReceiptTests(unittest.TestCase):
    """(c) A full buffer evicts the slot with the earliest time of receipt; a forged created_at
    neither protects a slot nor pushes out a legitimate one."""

    def _ik(self, i):
        return bytes([i]) * 32

    def _n(self, i):
        return i.to_bytes(4, "big") * 8

    def test_capacity_constant(self):
        self.assertEqual(pa.PENDING_CONTACTS_CAPACITY, 20)
        self.assertEqual(pa.PENDING_CONTACTS_CAP, pa.PENDING_CONTACTS_CAPACITY)
        q = pa.PendingContacts()
        for i in range(20):
            self.assertIs(q.admit(self._ik(i), self._n(i), 1000, received_at=10 + i),
                          pa.PendingAdmit.ADDED)
        self.assertIs(q.admit(self._ik(50), self._n(50), 1000, received_at=100),
                      pa.PendingAdmit.EVICTED)
        self.assertEqual(len(q), 20)

    def test_evicts_earliest_received_whatever_created_at(self):
        for forged in (0, 1 << 61):
            with self.subTest(forged=forged):
                q = pa.PendingContacts(3)
                q.admit(self._ik(1), self._n(1), forged, received_at=10)   # the attacker, first
                q.admit(self._ik(2), self._n(2), 500, received_at=20)      # legitimate
                q.admit(self._ik(3), self._n(3), 600, received_at=30)      # legitimate
                self.assertIs(q.admit(self._ik(4), self._n(4), 400, received_at=40),
                              pa.PendingAdmit.EVICTED)
                self.assertNotIn(self._n(1), q)
                for k in (2, 3, 4):
                    self.assertIn(self._n(k), q)

    def test_forged_created_at_does_not_push_out_legitimate(self):
        # by created_at (the old rule) the legitimate slot 2 (created_at 100) would be evicted
        # by the attacker's far-future created_at; by the time of receipt slot 1 goes instead
        q = pa.PendingContacts(2)
        q.admit(self._ik(1), self._n(1), 900, received_at=10)
        q.admit(self._ik(2), self._n(2), 100, received_at=20)
        self.assertIs(q.admit(self._ik(9), self._n(9), 1 << 61, received_at=30),
                      pa.PendingAdmit.EVICTED)
        self.assertIn(self._n(2), q)
        self.assertNotIn(self._n(1), q)
        # the next legitimate arrival with an older created_at evicts slot 2, then the attacker:
        # the forged created_at gives the attacker's slot no protection
        self.assertIs(q.admit(self._ik(3), self._n(3), 50, received_at=40), pa.PendingAdmit.EVICTED)
        self.assertIs(q.admit(self._ik(4), self._n(4), 60, received_at=50), pa.PendingAdmit.EVICTED)
        self.assertNotIn(self._n(9), q)
        self.assertIn(self._n(3), q)
        self.assertIn(self._n(4), q)

    def test_not_later_receipt_is_dropped_even_with_newest_created_at(self):
        q = pa.PendingContacts(2)
        q.admit(self._ik(1), self._n(1), 100, received_at=50)
        q.admit(self._ik(2), self._n(2), 100, received_at=60)
        for rx in (50, 40):                                     # the same ms, or a clock step back
            with self.subTest(rx=rx):
                self.assertIs(q.admit(self._ik(9), self._n(9), 1 << 61, received_at=rx),
                              pa.PendingAdmit.DROPPED)
                self.assertIn(self._n(1), q)
                self.assertIn(self._n(2), q)

    def test_same_ik_replace_keeps_created_at_rule_and_refreshes_receipt(self):
        q = pa.PendingContacts(2)
        q.admit(self._ik(1), self._n(1), 100, received_at=10)
        q.admit(self._ik(2), self._n(2), 100, received_at=20)
        self.assertIs(q.admit(self._ik(1), self._n(3), 90, received_at=30), pa.PendingAdmit.DROPPED)
        self.assertIs(q.admit(self._ik(1), self._n(4), 200, received_at=30),
                      pa.PendingAdmit.REPLACED)
        # IK1 was received again at 30, so IK2 (20) is now the earliest received
        self.assertIs(q.admit(self._ik(5), self._n(5), 1, received_at=40), pa.PendingAdmit.EVICTED)
        self.assertNotIn(self._n(2), q)
        self.assertIn(self._n(4), q)

    def test_bad_received_at(self):
        q = pa.PendingContacts(2)
        for bad in (-1, 1.5, "1", True, 1 << 63):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    q.admit(self._ik(1), self._n(1), 100, received_at=bad)
        self.assertEqual(len(q), 0)


class LinkPassesReceiptTimeTests(_LinkBase):
    """(c) via Link: the buffer gets system_time as the time of receipt."""

    def test_link_passes_system_time_as_received_at(self):
        lk = self._link()
        self._send(lk, 0, T0 + 7, created_at=T0)
        self.assertEqual(self.admits[0][1].get("received_at"), T0 + 7)

    def test_forged_future_created_at_evicted_by_later_legitimate(self):
        lk = self._link(capacity=2)
        future = T0 + pa.D_MS                                    # the far edge of the window 11.1
        self._send(lk, 1, T0, created_at=future)                 # the attacker, received first
        self._send(lk, 2, T0 + 1000)                             # legitimate
        self._send(lk, 3, T0 + 2000, created_at=T0 - 60_000)     # legitimate, older created_at
        self.assertEqual(self.results, [pa.PendingAdmit.ADDED, pa.PendingAdmit.ADDED,
                                        pa.PendingAdmit.EVICTED])
        nonces = [a[1] for a, _ in self.admits]
        self.assertNotIn(nonces[0], lk.pending)
        self.assertIn(nonces[1], lk.pending)
        self.assertIn(nonces[2], lk.pending)


class PendingExpiryLinkTests(_LinkBase):
    """13.2 via Link: a slot older than W is freed without a network response and without
    spending the node-wide quota; only the accepted requests spend it."""

    def test_expired_slot_freed_silently_without_quota(self):
        lk = self._link(capacity=1)
        # the far edge of the window 11.1: accepted, and already W old at receipt
        d0, data0 = self._send(lk, 0, T0, created_at=T0 - pa.W_MS)
        d1, data1 = self._send(lk, 1, T0 + 1)          # one ms later: slot 0 is past W
        for d, data in ((d0, data0), (d1, data1)):
            self.assertIsNone(d)                       # no decision: nothing goes to the network
            self.assertIsNone(lk.error_reply(d, data))
        # the freed slot made room: ADDED, not EVICTED and not DROPPED
        self.assertEqual(self.results, [pa.PendingAdmit.ADDED, pa.PendingAdmit.ADDED])
        nonces = [a[1] for a, _ in self.admits]
        self.assertNotIn(nonces[0], lk.pending)
        self.assertIn(nonces[1], lk.pending)
        self.assertEqual(len(lk.pending), 1)
        # within one hour: exactly the two accepted requests are counted, the freeing adds nothing
        self.assertEqual(lk.limiter.node_count(T0 + 1), 2)
        self.assertEqual(self._codes(), [link.PENDING_ADMIT, link.PENDING_ADMIT])


if __name__ == "__main__":
    unittest.main()
