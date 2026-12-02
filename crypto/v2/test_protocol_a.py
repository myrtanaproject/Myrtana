"""Tests of layer 2, part A (protocol_a.py): time windows and caches.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_protocol_a -v

Specification: docs\\protocol-v2.md, sections 1.8, 9, 11.1–11.4, 12.2, 12.5, 13.2.

The databases are in temporary folders. The database password is generated in the test from the CSPRNG and
is not written anywhere. The signing keys are test keys (SHA-256 of fixed strings), not project secrets. The packets
are signed by the test oracle ed25519_strict; protocol_a is checked through wire_verify. There is no network; the clock is a parameter.
"""

import hashlib
import inspect
import os
import sqlite3
import tempfile
import unittest

import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)
from unittest import mock

import derive
import ed25519_strict as ed
import protocol_a as pa
import protocol_b1b as pb
import storage
import wire
import wire_verify as wv
from protocol_a import Action, MsgIdResult, Reason, Window

SEED_A = hashlib.sha256(b"myrtana-test-proto-A").digest()   # Alice
SEED_B = hashlib.sha256(b"myrtana-test-proto-B").digest()   # Bob
SEED_M = hashlib.sha256(b"myrtana-test-proto-M").digest()   # a third node
IK_A = ed.public_from_seed(SEED_A)
IK_B = ed.public_from_seed(SEED_B)
IK_M = ed.public_from_seed(SEED_M)
KEYS = b"".join(i.to_bytes(4, "big") + hashlib.sha256(bytes([i])).digest()
                for i in range(wire.KEY_COUNT))
EPOCH = bytes(range(100, 116))

T0 = 1_794_700_000_000          # the system time of the test, ms
W, D, Q = pa.W_MS, pa.D_MS, pa.Q_MS
TTL = 3 * 24 * 3600 * 1000      # an arbitrary TTL of msg_id for the tests ONLY
COOLDOWN = pa.COOLDOWN_REQ_BUNDLE_MS   # the REQ_BUNDLE cooldown per contact (12.5 step 6)


def _p(v, n):
    return v.to_bytes(n, "big")


def _nonce(tag):
    return hashlib.sha256(b"nonce-" + tag).digest()


def _msg_id(tag):
    return hashlib.sha256(b"msg-" + tag).digest()[:16]


def req_bundle(created_at, nonce, seed=SEED_A, ik=IK_A, flags=0, to=IK_B, signed_to=None):
    """REQ_BUNDLE from ik to the recipient `to` (Bob by default); signed_to (default: `to`)
    is the recipient in the signed data (M1)."""
    sig = ed.sign(seed, wire.signed_req_bundle(ik, signed_to or to, created_at, nonce, flags))
    return wire.build_req_bundle(ik, to, created_at, nonce, flags, sig)


def req_contact(created_at, nonce, seed=SEED_A, ik=IK_A):
    sig = ed.sign(seed, wire.signed_req_contact(ik, created_at, nonce))
    return bytes([wire.VER, wire.T_REQ_CONTACT]) + ik + _p(created_at, 8) + nonce + sig


def res_bundle(nonce, seed=SEED_B, ik_b=IK_B, ik_a=IK_A):
    sig = ed.sign(seed, wire.signed_res_bundle(ik_a, ik_b, nonce, 0, KEYS))
    return (bytes([wire.VER, wire.T_RES_BUNDLE]) + ik_b + nonce
            + bytes([0, wire.KEY_COUNT]) + KEYS + sig)


def res_contact(nonce, seed=SEED_B, ik_b=IK_B, ik_a=IK_A):
    sig = ed.sign(seed, wire.signed_res_contact(ik_a, ik_b, nonce, KEYS))
    return (bytes([wire.VER, wire.T_RES_CONTACT]) + ik_b + nonce
            + bytes([wire.KEY_COUNT]) + KEYS + sig)


def error_packet(ptype, *, nonce=None, msg_id=None, seed=SEED_B, signer=IK_B, addressee=IK_A):
    """The signer (its key at offset 2), the addressee — addressee."""
    if ptype == wire.T_ERR_RATE_LIMITED:
        ref, body = {"nonce_a": nonce, "retry_after_s": 60}, nonce + _p(60, 4)
    elif ptype == wire.T_ERR_STALE_REQUEST:
        ref, body = {"nonce_a": nonce}, nonce
    elif ptype == wire.T_ERR_EPOCH_EXCEEDED:
        ref, body = ({"msg_id": msg_id, "epoch_id": EPOCH, "msg_index": 51},
                     msg_id + EPOCH + _p(51, 2))
    elif ptype == wire.T_ERR_KEY_LOST:
        ref, body = ({"msg_id": msg_id, "epoch_id": EPOCH, "key_id": 9},
                     msg_id + EPOCH + _p(9, 4))
    else:
        ref, body = {"msg_id": msg_id}, msg_id
    signed = wire.signed_error(ptype, ik_a=addressee, ik_b=signer, ik_s=signer,
                               ik_r=addressee, ref=ref)
    return bytes([wire.VER, ptype]) + signer + body + ed.sign(seed, signed)


def _flip(data, index):
    out = bytearray(data)
    out[index] ^= 0x01
    return bytes(out)


def _known(*iks):
    return lambda ik: ik in iks


class Base(unittest.TestCase):
    """A node with an open store in a temporary folder. own_ik sets the role."""

    OWN_IK = IK_B

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "keys.sqlite")
        self._secret = os.urandom(24).hex()
        self.store = storage.KeyStore.create(self.path, self._secret)
        self.addCleanup(lambda: self.store.close())
        self.node = pa.ProtocolA(self.store, self.OWN_IK)

    def reopen(self):
        self.store.close()
        self.store = storage.KeyStore.open(self.path, self._secret)
        self.node = pa.ProtocolA(self.store, self.OWN_IK)

    def rows(self, table):
        return sorted(self.store.protocol_a_db().execute(f"SELECT * FROM {table}").fetchall())

    def snapshot(self, skip=("time_floor",)):
        # bob_cooldown — an internal table of part B1b, not described in the specification (step 40, item 2)
        tables = ("time_floor", "nonce_cache", "rejected_contacts", "msg_id_cache",
                  "pending_requests", "outbound_pending", "bob_cooldown")
        return {t: self.rows(t) for t in tables if t not in skip}


# ============================================================ the created_at window (11.1)

class WindowPure(unittest.TestCase):
    """check_created_at: the boundaries exactly, without a database."""

    def test_boundaries(self):
        view = pa.TimeView(system_time=T0, max_observed=T0)
        self.assertIs(pa.check_created_at(T0 - W, view), Window.OK)          # = floor − W
        self.assertIs(pa.check_created_at(T0 - W - 1, view), Window.EXPIRED)  # − 1 ms
        self.assertIs(pa.check_created_at(T0 + D, view), Window.OK)          # = system + D
        self.assertIs(pa.check_created_at(T0 + D + 1, view), Window.FUTURE)   # + 1 ms
        self.assertIs(pa.check_created_at(T0, view), Window.OK)

    def test_lower_bound_uses_floor_upper_bound_uses_system_time(self):
        """The clocks are set back by an hour: the bottom of the window is by the floor, the top by the system clock."""
        hour = 3600 * 1000
        view = pa.TimeView(system_time=T0 - hour, max_observed=T0)
        self.assertIs(pa.check_created_at(T0 - W, view), Window.OK)
        self.assertIs(pa.check_created_at(T0 - W - 1, view), Window.EXPIRED)
        self.assertIs(pa.check_created_at(T0 - hour - W, view), Window.EXPIRED)
        self.assertIs(pa.check_created_at(T0 - hour + D, view), Window.OK)
        self.assertIs(pa.check_created_at(T0 - hour + D + 1, view), Window.FUTURE)
        self.assertIs(pa.check_created_at(T0, view), Window.FUTURE)   # within the floor, but not the clock

    def test_drift_is_not_added_to_lower_bound(self):
        """W + D is the retention period, not a condition of acceptance: D does not extend the window into the past."""
        view = pa.TimeView(system_time=T0, max_observed=T0)
        self.assertIs(pa.check_created_at(T0 - W - D, view), Window.EXPIRED)

    def test_future_wins_when_both_bounds_fail(self):
        view = pa.TimeView(system_time=T0 - 2 * W, max_observed=T0)
        self.assertIs(pa.check_created_at(T0 - W - 1, view), Window.FUTURE)

    def test_extreme_values(self):
        view = pa.TimeView(system_time=T0, max_observed=T0)
        self.assertIs(pa.check_created_at(0, view), Window.EXPIRED)
        self.assertIs(pa.check_created_at(2 ** 64 - 1, view), Window.FUTURE)
        early = pa.TimeView(system_time=1000, max_observed=1000)   # the floor is less than W
        self.assertIs(pa.check_created_at(0, early), Window.OK)
        with self.assertRaises(ValueError):
            pa.check_created_at(-1, view)

    def test_constants(self):
        self.assertEqual((pa.W_S, pa.Q_S, pa.D_S, pa.L_MAX_S, pa.EPOCH_MAX),
                         (604800, 518400, 300, 120, 50))
        self.assertEqual((W, Q, D, pa.L_MAX_MS), (604800000, 518400000, 300000, 120000))
        self.assertEqual(pa.NONCE_RETENTION_MS, W + D)
        self.assertEqual(pa.TOMBSTONE_TTL_MS, W + D)
        self.assertLessEqual(pa.Q_S, pa.W_S - (pa.D_S + pa.L_MAX_S))


class WindowReqBundle(Base):
    """The same boundaries on a signed REQ_BUNDLE through the full receipt path."""

    def _check(self, created_at, tag):
        return self.node.check_req_bundle(req_bundle(created_at, _nonce(tag)), T0, _known(IK_A))

    def test_equal_to_floor_minus_w_accepted(self):
        d = self._check(T0 - W, b"low")
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(d.packet.created_at, T0 - W)

    def test_one_ms_older_is_stale(self):
        d = self._check(T0 - W - 1, b"low-1")
        self.assertEqual((d.action, d.reason), (Action.REPLY_STALE, Reason.EXPIRED))
        self.assertEqual(self.rows("nonce_cache"), [])       # an expired one does not get into the cache

    def test_equal_to_system_plus_d_accepted(self):
        d = self._check(T0 + D, b"high")
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))

    def test_one_ms_later_dropped_before_signature(self):
        with mock.patch.object(wv, "verify_req_bundle", wraps=wv.verify_req_bundle) as verify:
            d = self._check(T0 + D + 1, b"high+1")
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.FUTURE))
        self.assertIsNone(d.packet)
        verify.assert_not_called()                           # a reset before the signature check
        self.assertEqual(self.rows("nonce_cache"), [])

    def test_u64_max_created_at_dropped_without_error(self):
        d = self._check(2 ** 64 - 1, b"max")
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.FUTURE))
        # DECISION (11.1, audit item 1): before the signature the floor of the contact is not written
        self.assertEqual(self.node.max_observed(IK_A), 0)

    def test_stale_with_bad_signature_is_silent_drop(self):
        pkt = _flip(req_bundle(T0 - W - 1, _nonce(b"x")), 100)
        d = self.node.check_req_bundle(pkt, T0, _known(IK_A))
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))

    def test_window_follows_floor_after_clock_rollback(self):
        """The floor is raised to T0; the clocks are set back by a day. A packet that by the set-back clocks is still "fresh", but is older
        than floor − W, is expired."""
        day = 24 * 3600 * 1000
        self.node.advance(IK_A, T0)
        back = T0 - day
        d = self.node.check_req_bundle(req_bundle(back - W + 1, _nonce(b"rb")), back,
                                       _known(IK_A))
        self.assertEqual((d.action, d.reason), (Action.REPLY_STALE, Reason.EXPIRED))
        d = self.node.check_req_bundle(req_bundle(T0 - W, _nonce(b"rb2")), back, _known(IK_A))
        self.assertEqual(d.action, Action.ACCEPT)
        self.assertEqual(self.node.max_observed(IK_A), T0)


# ============================================================ the monotonic floor (11.1)

class PendingQueue(unittest.TestCase):
    """The buffer of Pending Contacts (13.2, audit item 3): the rules of eviction and overwriting."""

    def _ik(self, i):
        return bytes([i]) * 32

    def _n(self, i):
        return i.to_bytes(4, "big") * 8

    def test_cap_is_twenty(self):
        self.assertEqual(pa.PENDING_CONTACTS_CAP, 20)
        q = pa.PendingContacts()
        for i in range(20):
            self.assertIs(q.admit(self._ik(i), self._n(i), 1000 + i), pa.PendingAdmit.ADDED)
        self.assertEqual(len(q), 20)

    def test_full_buffer_evicts_earliest_received(self):
        # L5: eviction goes by the time of receipt, not by created_at (formerly
        # test_full_buffer_evicts_oldest_by_created_at; the behaviour was changed on purpose).
        q = pa.PendingContacts(2)
        q.admit(self._ik(1), self._n(1), 100)           # received first
        q.admit(self._ik(2), self._n(2), 50)            # the oldest by created_at, received second
        self.assertIs(q.admit(self._ik(3), self._n(3), 200), pa.PendingAdmit.EVICTED)
        self.assertEqual(len(q), 2)
        # IK1 (received first) has gone, IK2 and IK3 remain
        self.assertNotIn(self._n(1), q)
        self.assertIn(self._n(2), q)
        self.assertIn(self._n(3), q)
        # the next arrival evicts IK2 (now the earliest received), even with an older created_at
        self.assertIs(q.admit(self._ik(4), self._n(4), 10), pa.PendingAdmit.EVICTED)
        self.assertNotIn(self._n(2), q)
        self.assertIn(self._n(3), q)

    def test_older_created_at_still_admitted_when_full(self):
        # L5: formerly test_older_than_everything_is_dropped_when_full (DROPPED). A request with
        # an older created_at that is received later now evicts the earliest received slot.
        q = pa.PendingContacts(2)
        q.admit(self._ik(1), self._n(1), 100)
        q.admit(self._ik(2), self._n(2), 200)
        self.assertIs(q.admit(self._ik(3), self._n(3), 100), pa.PendingAdmit.EVICTED)
        self.assertEqual(len(q), 2)
        self.assertNotIn(self._n(1), q)
        self.assertIn(self._n(3), q)

    def test_eviction_tie_breaks_by_lru(self):
        q = pa.PendingContacts(2)
        q.admit(self._ik(1), self._n(1), 100)           # came earlier
        q.admit(self._ik(2), self._n(2), 100)
        q.admit(self._ik(3), self._n(3), 150)           # on equality of created_at the older one (IK1) goes
        # IK2 (100) remained: its newer request overwrites the slot, it does not evict
        self.assertIs(q.admit(self._ik(2), self._n(7), 101), pa.PendingAdmit.REPLACED)

    def test_newer_request_from_same_ik_replaces_slot(self):
        q = pa.PendingContacts(5)
        q.admit(self._ik(1), self._n(1), 100)
        self.assertIs(q.admit(self._ik(1), self._n(2), 150), pa.PendingAdmit.REPLACED)
        self.assertEqual(len(q), 1)

    def test_older_or_equal_from_same_ik_is_dropped(self):
        q = pa.PendingContacts(5)
        q.admit(self._ik(1), self._n(1), 100)
        self.assertIs(q.admit(self._ik(1), self._n(2), 100), pa.PendingAdmit.DROPPED)
        self.assertIs(q.admit(self._ik(1), self._n(3), 90), pa.PendingAdmit.DROPPED)

    def test_same_nonce_does_not_take_a_new_slot(self):
        q = pa.PendingContacts(5)
        q.admit(self._ik(1), self._n(1), 100)
        self.assertIs(q.admit(self._ik(2), self._n(1), 100), pa.PendingAdmit.DUPLICATE)
        self.assertEqual(len(q), 1)

    def test_remove_and_clear(self):
        q = pa.PendingContacts(5)
        q.admit(self._ik(1), self._n(1), 100)
        q.admit(self._ik(2), self._n(2), 100)
        self.assertTrue(q.remove(self._n(1)))
        self.assertFalse(q.remove(self._n(1)))
        self.assertEqual(q.clear(), 1)
        self.assertEqual(len(q), 0)

    def test_capacity_must_be_positive_int(self):
        for bad in (0, -1, 2.0, "20", True):
            with self.subTest(bad):
                with self.assertRaises(ValueError):
                    pa.PendingContacts(bad)

    # --- 13.2: the lifetime of a slot is W; an expired slot is freed silently (11.1 rule)

    TTL = pa.PENDING_CONTACTS_TTL_MS

    def test_ttl_constant_equals_w(self):
        self.assertEqual(pa.PENDING_CONTACTS_TTL_S, 604800)
        self.assertEqual(pa.PENDING_CONTACTS_TTL_S, pa.W_S)
        self.assertEqual(pa.PENDING_CONTACTS_TTL_MS, pa.W_MS)

    def test_slot_older_than_w_is_freed_and_does_not_block(self):
        # (a) a full buffer of one slot: the slot older than W is freed, the new request takes
        # a free slot (ADDED, not EVICTED and not DROPPED)
        q = pa.PendingContacts(1)
        self.assertIs(q.admit(self._ik(1), self._n(1), T0, received_at=T0), pa.PendingAdmit.ADDED)
        now = T0 + self.TTL + 1
        self.assertIs(q.admit(self._ik(2), self._n(2), now, received_at=now), pa.PendingAdmit.ADDED)
        self.assertNotIn(self._n(1), q)
        self.assertIn(self._n(2), q)
        self.assertEqual(len(q), 1)

    def test_expired_slot_of_same_ik_does_not_block_a_new_request(self):
        # (a) without expiry a request of the same IK with an older created_at is DROPPED;
        # once the slot is older than W it is freed and the request is accepted into a free slot
        q = pa.PendingContacts(5)
        q.admit(self._ik(1), self._n(1), T0, received_at=T0)
        now = T0 + self.TTL + 1
        self.assertIs(q.admit(self._ik(1), self._n(2), T0, received_at=now), pa.PendingAdmit.ADDED)
        self.assertNotIn(self._n(1), q)
        self.assertEqual(len(q), 1)

    def test_slot_younger_than_w_is_kept(self):
        # (b)
        q = pa.PendingContacts(2)
        q.admit(self._ik(1), self._n(1), T0, received_at=T0)
        now = T0 + self.TTL - 1
        self.assertIs(q.admit(self._ik(2), self._n(2), now, received_at=now), pa.PendingAdmit.ADDED)
        self.assertIn(self._n(1), q)
        self.assertIn(self._n(2), q)

    def test_expiry_boundary_is_strict(self):
        # (d) the rule of 11.1: expired iff created_at < now - W. Exactly W old — kept;
        # one millisecond more — freed.
        q = pa.PendingContacts(3)
        q.admit(self._ik(1), self._n(1), T0, received_at=T0)
        edge = T0 + self.TTL
        self.assertIs(q.admit(self._ik(2), self._n(2), edge, received_at=edge), pa.PendingAdmit.ADDED)
        self.assertIn(self._n(1), q)
        self.assertEqual(len(q), 2)
        self.assertIs(q.admit(self._ik(3), self._n(3), edge + 1, received_at=edge + 1),
                      pa.PendingAdmit.ADDED)
        self.assertNotIn(self._n(1), q)
        self.assertEqual(len(q), 2)

    def test_exactly_w_old_slot_is_evicted_not_freed(self):
        # (d) at exactly W the slot is still live, so a full buffer evicts it by the usual rule
        q = pa.PendingContacts(1)
        q.admit(self._ik(1), self._n(1), T0, received_at=T0)
        edge = T0 + self.TTL
        self.assertIs(q.admit(self._ik(2), self._n(2), edge, received_at=edge),
                      pa.PendingAdmit.EVICTED)

    def test_freed_place_taken_without_eviction(self):
        # (e) a full buffer: the expired slot is freed and the new request takes its place; the
        # live slot (the earliest received one after the freeing) is not evicted
        q = pa.PendingContacts(2)
        q.admit(self._ik(1), self._n(1), T0, received_at=T0)
        t2 = T0 + self.TTL
        q.admit(self._ik(2), self._n(2), t2, received_at=t2)
        t3 = t2 + 1
        self.assertIs(q.admit(self._ik(3), self._n(3), t3, received_at=t3), pa.PendingAdmit.ADDED)
        self.assertNotIn(self._n(1), q)
        self.assertIn(self._n(2), q)
        self.assertIn(self._n(3), q)
        self.assertEqual(len(q), 2)

    def test_clock_step_back_does_not_lower_now(self):
        # now is the monotonic receive floor of the buffer (the latest received_at seen), as
        # now = max(system_time, max_observed) in purge(): a step back of the clock does not lower it
        q = pa.PendingContacts(5)
        top = T0 + self.TTL + 100
        q.admit(self._ik(1), self._n(1), top, received_at=top)                  # floor = top
        q.admit(self._ik(2), self._n(2), T0 + 50, received_at=T0 + 1)           # clock stepped back
        self.assertIn(self._n(2), q)                 # the sweep runs before the insertion
        q.admit(self._ik(3), self._n(3), T0 + 60, received_at=T0 + 2)
        # T0 + 50 < top - W: freed by the floor, although T0 + 2 - W would keep it
        self.assertNotIn(self._n(2), q)
        self.assertIn(self._n(1), q)
        self.assertIn(self._n(3), q)


class ErrThrottle(Base):
    """An outgoing ERR_STALE_REQUEST to the IK — no more often than once per 10 minutes (audit item 2)."""

    def _stale(self, tag, clock, pkt=None):
        pkt = pkt if pkt is not None else req_bundle(T0 - W - 1, _nonce(tag))
        return self.node.check_req_bundle(pkt, clock, _known(IK_A))

    def test_first_reply_then_silence_then_reply_again(self):
        self.assertIs(self._stale(b"t1", T0).action, Action.REPLY_STALE)
        d = self._stale(b"t2", T0 + 10 * 60 * 1000 - 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.ERR_THROTTLED))
        d = self._stale(b"t3", T0 + 10 * 60 * 1000)
        self.assertEqual((d.action, d.reason), (Action.REPLY_STALE, Reason.EXPIRED))

    def test_bad_signature_does_not_use_up_the_budget(self):
        bad = _flip(req_bundle(T0 - W - 1, _nonce(b"tb")), 100)
        d = self._stale(b"tb", T0, pkt=bad)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        self.assertIs(self._stale(b"t4", T0).action, Action.REPLY_STALE)

    def test_expired_shares_one_window_with_stale_request(self):
        """Step 45, item 2: one window of 10 minutes per IK for ERR_STALE_REQUEST and ERR_EXPIRED.
        In part A ERR_EXPIRED is not sent: the path is checked by the same call _err_allowed,
        which part B will connect."""
        self.assertIs(self._stale(b"t6", T0).action, Action.REPLY_STALE)   # ERR_STALE_REQUEST
        self.assertFalse(self.node._err_allowed(IK_A, T0 + 1000))         # ERR_EXPIRED within the window
        self.assertTrue(self.node._err_allowed(IK_A, T0 + 10 * 60 * 1000))  # after 10 minutes
        self.assertFalse(self.node._err_allowed(IK_A, T0 + 10 * 60 * 1000 + 1000))

    def test_expired_first_then_stale_is_silenced_in_same_window(self):
        self.assertTrue(self.node._err_allowed(IK_A, T0))                  # ERR_EXPIRED first
        d = self._stale(b"t7", T0 + 5000)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.ERR_THROTTLED))

    def test_budget_is_per_contact(self):
        self.assertIs(self._stale(b"t5", T0).action, Action.REPLY_STALE)
        self.assertEqual(self.rows("err_throttle"), [(IK_A, T0)])


class Floor(Base):
    def test_initial_and_growth(self):
        self.assertEqual(self.node.max_observed(IK_A), 0)
        v = self.node.advance(IK_A, T0)
        self.assertEqual((v.system_time, v.max_observed, v.now), (T0, T0, T0))
        v = self.node.advance(IK_A, T0 + 5)
        self.assertEqual(v.max_observed, T0 + 5)

    def test_system_time_backwards_does_not_lower_floor(self):
        self.node.advance(IK_A, T0)
        v = self.node.advance(IK_A, T0 - 10 * W)
        self.assertEqual(v.max_observed, T0)
        self.assertEqual(v.system_time, T0 - 10 * W)
        self.assertEqual(v.now, T0)                           # now = max(system, floor)
        self.assertEqual(self.node.max_observed(IK_A), T0)
        self.node.advance(IK_A, 0)
        self.assertEqual(self.node.max_observed(IK_A), T0)

    def test_external_created_at_does_not_raise_floor(self):
        """Accepted, expired and future packets of all kinds do not move the floor."""
        self.node.advance(IK_A, T0)
        known = _known(IK_A)
        packets = [
            (self.node.check_req_bundle, (req_bundle(T0 + D, _nonce(b"f1")), T0, known),
             Action.ACCEPT),
            (self.node.check_req_bundle, (req_bundle(T0 + 50 * W, _nonce(b"f2")), T0, known),
             Action.DROP),
            (self.node.check_req_contact, (req_contact(T0 + D, _nonce(b"f3")), T0),
             Action.ACCEPT),
            (self.node.check_req_contact, (req_contact(T0 + 50 * W, _nonce(b"f4")), T0),
             Action.DROP),
        ]
        for fn, args, action in packets:
            self.assertIs(fn(*args).action, action)
            self.assertEqual(self.node.max_observed(IK_A), T0)
        # an envelope: a created_at ahead of the clock gets into the msg_id cache, but not into the floor
        self.node.msg_id_record(IK_A, _msg_id(b"f"), T0 + D, T0, msg_id_ttl_ms=TTL)
        self.assertEqual(self.node.max_observed(IK_A), T0)

    def test_floor_survives_restart(self):
        self.node.advance(IK_A, T0)
        self.reopen()
        self.assertEqual(self.node.max_observed(IK_A), T0)
        v = self.node.advance(IK_A, T0 - 1000)
        self.assertEqual((v.max_observed, v.now), (T0, T0))

    def test_two_handles_cannot_lower_floor(self):
        other = pa.ProtocolA(self.store, self.OWN_IK)
        self.node.advance(IK_A, T0)
        self.assertEqual(other.advance(IK_A, T0 - 5).max_observed, T0)

    def test_bad_system_time_rejected(self):
        for bad in (-1, 1.5, "1", None, True, 2 ** 63):
            with self.subTest(repr(bad)):
                with self.assertRaises(ValueError):
                    self.node.advance(IK_A, bad)
        self.assertEqual(self.node.max_observed(IK_A), 0)

    def test_only_advance_writes_floor(self):
        """time_floor is written by exactly one statement: KeyStore.floor_advance (storage.py),
        which advance in protocol_a.py calls."""
        st_src = inspect.getsource(storage)
        self.assertEqual(st_src.count("UPDATE time_floor"), 1)
        src = inspect.getsource(pa)
        self.assertEqual(src.count("UPDATE time_floor"), 0)
        self.assertEqual(src.count("INSERT OR IGNORE INTO time_floor"), 0)
        self.assertNotIn("INSERT INTO time_floor", src)
        self.assertNotIn("DELETE FROM time_floor", src)
        self.assertGreaterEqual(src.count("floor_advance"), 1)

    def test_contacts_have_independent_floors(self):
        """The floor per contact (11.1, audit item 1): the floor of one does not move the floor of another."""
        self.node.advance(IK_A, T0 + 10)
        self.assertEqual(self.node.max_observed(IK_B), 0)
        self.assertEqual(self.node.max_observed(IK_A), T0 + 10)

    def test_unauthenticated_packet_writes_no_floor(self):
        """A packet with an invalid signature does not create a floor row (the write only after the signature)."""
        pkt = _flip(req_contact(T0, _nonce(b"nf")), 100)
        d = self.node.check_req_contact(pkt, T0)
        self.assertEqual(d.reason, Reason.BAD_SIGNATURE)
        self.assertEqual(self.rows("time_floor"), [])


# ============================================================ the nonce_A cache (11.3, 12.5)

class NonceCache(Base):
    def setUp(self):
        super().setUp()
        self.cooldowns = 0
        self.known = _known(IK_A)
        self.issuer = pb.BobIssuer(self.node, self.store, SEED_B)

    def bob_handles(self, data, system_time):
        """Bob with the issue of a bundle (part B1b): nonce_A is written in the transaction of the issue
        (lines 315 and 384 of the specification). ACCEPT here = the issue of a bundle."""
        d = self.issuer.handle_req_bundle(data, system_time, self.known)
        if d.action is Action.ACCEPT:
            self.cooldowns += 1
        return d

    def test_first_accepted_repeat_dropped_without_cooldown(self):
        pkt = req_bundle(T0, _nonce(b"r"))
        d = self.bob_handles(pkt, T0)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(self.cooldowns, 1)
        before = self.snapshot()
        for later in (T0, T0 + 1, T0 + 3600 * 1000):
            d = self.bob_handles(pkt, later)
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NONCE_REPLAY))
            self.assertIsNone(d.packet)
        self.assertEqual(self.cooldowns, 1)                   # the cooldown was not started
        self.assertEqual(self.snapshot(), before)             # the state did not change

    def test_signature_is_checked_before_cache(self):
        """The order of 11.3 / 1.8 items 4–5: first the signature, then the cache."""
        calls = []
        real_verify, real_insert = wv.verify_req_bundle, self.node._nonce_insert
        real_seen = self.node.nonce_seen

        def verify(data, ik_b):
            calls.append("signature")
            return real_verify(data, ik_b)

        def insert(*args):
            calls.append("cache")
            return real_insert(*args)

        def seen(*args):
            calls.append("cache")
            return real_seen(*args)

        pkt = req_bundle(T0, _nonce(b"order"))
        with mock.patch.object(wv, "verify_req_bundle", verify), \
                mock.patch.object(self.node, "_nonce_insert", insert), \
                mock.patch.object(self.node, "nonce_seen", seen):
            self.assertIs(self.bob_handles(pkt, T0).action, Action.ACCEPT)
            # the signature first; then the read of the cache (check), the repeated check and the write
            # nonce_A in the transaction of the issue (bob_reserve: read + write)
            self.assertEqual(calls, ["signature", "cache", "cache", "cache"])
            calls.clear()
            self.assertIs(self.bob_handles(pkt, T0).reason, Reason.NONCE_REPLAY)
            self.assertEqual(calls, ["signature", "cache"])   # a repeat also pays for the signature
            calls.clear()
            bad = _flip(pkt, 138)                             # the signature of the repeat is damaged
            d = self.bob_handles(bad, T0)
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
            self.assertEqual(calls, ["signature"])            # it did not reach the cache
        self.assertEqual(self.cooldowns, 1)

    def test_forged_packet_cannot_poison_cache(self):
        """A packet with an invalid signature does not write the nonce: the genuine request
        with the same nonce_A after it is accepted."""
        nonce = _nonce(b"poison")
        forged = req_bundle(T0, nonce, seed=SEED_M, ik=IK_A)   # signed by not the owner of IK_A
        d = self.bob_handles(forged, T0)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        self.assertFalse(self.node.nonce_seen(IK_A, nonce))
        self.assertEqual(self.rows("nonce_cache"), [])
        self.assertIs(self.bob_handles(req_bundle(T0, nonce), T0).action, Action.ACCEPT)
        self.assertEqual(self.cooldowns, 1)

    def test_unknown_sender_silent_drop_before_signature(self):
        pkt = req_bundle(T0, _nonce(b"u"), seed=SEED_M, ik=IK_M)
        with mock.patch.object(wv, "verify_req_bundle", wraps=wv.verify_req_bundle) as verify:
            d = self.bob_handles(pkt, T0)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.UNKNOWN_SENDER))
        verify.assert_not_called()
        self.assertEqual(self.rows("nonce_cache"), [])

    def test_malformed_dropped(self):
        pkt = req_bundle(T0, _nonce(b"m"))
        for bad in (pkt[:-1], pkt + b"\x00", _flip(pkt, 0), _flip(pkt, 1), b"",
                    pkt[:106] + b"\x02" + pkt[107:]):         # a reserved flags bit
            d = self.bob_handles(bad, T0)
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.MALFORMED))
        self.assertEqual(self.cooldowns, 0)

    def test_cache_survives_restart(self):
        pkt = req_bundle(T0, _nonce(b"restart"))
        self.assertIs(self.bob_handles(pkt, T0).action, Action.ACCEPT)
        self.reopen()
        self.issuer = pb.BobIssuer(self.node, self.store, SEED_B)   # after reopening
        d = self.bob_handles(pkt, T0 + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NONCE_REPLAY))
        self.assertEqual(self.cooldowns, 1)

    def test_cache_is_in_keys_sqlite(self):
        nonce = _nonce(b"file")
        self.bob_handles(req_bundle(T0, nonce), T0)
        self.store.close()
        conn = sqlite3.connect(self.path)
        try:
            rows = conn.execute("SELECT ik_a, nonce_a, created_at_ms, expires_at_ms"
                                " FROM nonce_cache").fetchall()
        finally:
            conn.close()
        self.assertEqual(rows, [(IK_A, nonce, T0, T0 + W + D)])

    def test_same_nonce_from_other_contact_is_independent(self):
        self.known = _known(IK_A, IK_M)
        nonce = _nonce(b"shared")
        self.assertIs(self.bob_handles(req_bundle(T0, nonce), T0).action, Action.ACCEPT)
        d = self.bob_handles(req_bundle(T0, nonce, seed=SEED_M, ik=IK_M), T0)
        self.assertIs(d.action, Action.ACCEPT)
        self.assertEqual(self.cooldowns, 2)

    def test_hard_reset_flag_passes_through(self):
        """The flag reaches the decision of the check (1.8), and the decision is a block (12.5, the last
        paragraph): from a known contact the automatic RES_BUNDLE is not issued until
        confirmation by a person. DROP with the reason, the request in packet; the state does not change."""
        before = self.snapshot()
        d = self.node.check_req_bundle(req_bundle(T0, _nonce(b"hr"), flags=wire.FLAG_HARD_RESET),
                                       T0, self.known)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.HARD_RESET_UNCONFIRMED))
        self.assertFalse(d.accepted)
        self.assertEqual(d.packet.flags, wire.FLAG_HARD_RESET)
        self.assertEqual(d.packet.nonce_a, _nonce(b"hr"))
        self.assertEqual(self.snapshot(), before)

    def test_hard_reset_flag_no_res_bundle(self):
        """BobIssuer: with HARD_RESET_FLAG the bundle is not issued — no RES_BUNDLE, no
        keys, nonce_A is not burned, the cooldown is not started."""
        nonce = _nonce(b"hr-issue")
        before = self.snapshot()
        d = self.bob_handles(req_bundle(T0, nonce, flags=wire.FLAG_HARD_RESET), T0)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.HARD_RESET_UNCONFIRMED))
        self.assertNotIsInstance(d.packet, pb.Issued)
        self.assertEqual(self.cooldowns, 0)
        self.assertEqual(self.store.list_key_ids(IK_A), [])
        self.assertFalse(self.node.nonce_seen(IK_A, nonce))
        self.assertEqual(self.snapshot(), before)
        # a repeat of the same request — again a block, not NONCE_REPLAY and not an issue
        d = self.bob_handles(req_bundle(T0, nonce, flags=wire.FLAG_HARD_RESET), T0 + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.HARD_RESET_UNCONFIRMED))
        self.assertEqual(self.store.list_key_ids(IK_A), [])

    def test_hard_reset_flag_blocked_in_bob_reserve(self):
        """The transaction of the issue (bob_reserve) also does not pass the flag: nothing is written."""
        p = wv.verify_req_bundle(req_bundle(T0, _nonce(b"hr-res"), flags=wire.FLAG_HARD_RESET), IK_B)
        before = self.snapshot()
        with self.store.transaction():
            d = self.node.bob_reserve(p, T0)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.HARD_RESET_UNCONFIRMED))
        self.assertEqual(self.snapshot(), before)

    def test_no_flag_issues_res_bundle(self):
        """The ordinary path without the flag does not change: ACCEPT, RES_BUNDLE with the echo of nonce_A,
        100 keys, nonce_A is burned, the cooldown is started."""
        nonce = _nonce(b"plain")
        d = self.bob_handles(req_bundle(T0, nonce), T0)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertIsInstance(d.packet, pb.Issued)
        self.assertEqual(len(d.packet.key_ids), pb.ISSUE_KEY_COUNT)
        self.assertEqual(wire.parse_res_bundle(d.packet.response).nonce_a, nonce)
        self.assertEqual(len(self.store.list_key_ids(IK_A)), pb.ISSUE_KEY_COUNT)
        self.assertTrue(self.node.nonce_seen(IK_A, nonce))
        self.assertEqual(self.cooldowns, 1)


class RecipientBinding(Base):
    """Pre-audit item M1: REQ_BUNDLE is bound to its recipient. Bob (IK_B) and Carol (IK_M)
    both know Alice; Bob must not be able to make Carol issue keys by forwarding a request."""

    def setUp(self):
        super().setUp()                                     # self.node — Bob
        self.known = _known(IK_A)
        self.bob = pb.BobIssuer(self.node, self.store, SEED_B)
        self.carol_path = os.path.join(self._tmp.name, "carol.sqlite")
        self.carol_store = storage.KeyStore.create(self.carol_path, os.urandom(24).hex())
        self.addCleanup(lambda: self.carol_store.close())
        self.carol_node = pa.ProtocolA(self.carol_store, IK_M)
        self.carol = pb.BobIssuer(self.carol_node, self.carol_store, SEED_M)

    def carol_rows(self, table):
        return sorted(self.carol_store.protocol_a_db().execute(f"SELECT * FROM {table}").fetchall())

    def carol_snapshot(self):
        tables = ("time_floor", "nonce_cache", "rejected_contacts", "msg_id_cache",
                  "pending_requests", "outbound_pending", "bob_cooldown", "pending_hard_reset")
        return {t: self.carol_rows(t) for t in tables}

    def assert_carol_untouched(self, before):
        self.assertEqual(self.carol_snapshot(), before)
        self.assertEqual(self.carol_store.list_key_ids(IK_A), [])
        self.assertIsNone(self.carol_store.bob_cooldown_get(IK_A))
        self.assertEqual(self.carol_node.max_observed(IK_A), 0)

    def test_a_request_addressed_to_bob_is_accepted(self):
        nonce = _nonce(b"m1-bob")
        d = self.bob.handle_req_bundle(req_bundle(T0, nonce, to=IK_B), T0, self.known)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertIsInstance(d.packet, pb.Issued)
        self.assertEqual(len(self.store.list_key_ids(IK_A)), pb.ISSUE_KEY_COUNT)
        self.assertTrue(self.node.nonce_seen(IK_A, nonce))
        self.assertIsNotNone(self.store.bob_cooldown_get(IK_A))

    def test_b_request_forwarded_to_carol_is_rejected(self):
        """Bob forwards the packet of Alice to Carol unchanged: a silent drop before the signature,
        no keys, no cooldown, no nonce_A, no floor change at Carol."""
        nonce = _nonce(b"m1-fwd")
        before = self.carol_snapshot()
        for flags in (0, wire.FLAG_HARD_RESET):
            with self.subTest(flags=flags):
                pkt = req_bundle(T0, nonce, to=IK_B, flags=flags)
                with mock.patch.object(wv, "verify_req_bundle", wraps=wv.verify_req_bundle) as verify:
                    d = self.carol.handle_req_bundle(pkt, T0, self.known)
                self.assertEqual((d.action, d.reason), (Action.DROP, Reason.WRONG_RECIPIENT))
                self.assertIsNone(d.packet)
                verify.assert_not_called()
                self.assert_carol_untouched(before)
        # the original request still works at Bob after Carol refused it
        d = self.bob.handle_req_bundle(req_bundle(T0, nonce, to=IK_B), T0, self.known)
        self.assertIs(d.action, Action.ACCEPT)

    def test_b_check_req_bundle_reports_wrong_recipient(self):
        d = self.carol_node.check_req_bundle(req_bundle(T0, _nonce(b"m1-chk"), to=IK_B),
                                             T0, self.known)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.WRONG_RECIPIENT))

    def test_c_signature_for_another_recipient_does_not_verify(self):
        """The recipient field is rewritten to Carol, the signature is still over Bob: Carol
        rejects the signature; and a packet that names Bob with a signature over Carol is
        rejected by Bob. Nothing is written in either case."""
        nonce = _nonce(b"m1-sig")
        before = self.carol_snapshot()
        rewritten = req_bundle(T0, nonce, to=IK_M, signed_to=IK_B)
        d = self.carol.handle_req_bundle(rewritten, T0, self.known)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        self.assert_carol_untouched(before)

        bob_before = self.snapshot()
        mislabeled = req_bundle(T0, nonce, to=IK_B, signed_to=IK_M)
        d = self.bob.handle_req_bundle(mislabeled, T0, self.known)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        self.assertEqual(self.snapshot(), bob_before)
        self.assertEqual(self.store.list_key_ids(IK_A), [])

    def test_hard_reset_stored_request_for_another_recipient_is_rejected(self):
        """A pending Hard Reset row whose packet is addressed to another node fails the repeated
        check on "Accept" (it cannot be written by the receive path, so the row is injected)."""
        nonce = _nonce(b"m1-hr")
        foreign = req_bundle(T0, nonce, to=IK_B, flags=wire.FLAG_HARD_RESET)
        with self.carol_store.transaction():
            self.carol_store.pending_hard_reset_put(IK_A, nonce, T0, T0, T0 + pa.HARD_RESET_TTL_MS,
                                                    foreign)
        with self.assertLogs("myrtana.protocol", "WARNING") as logs:
            d = self.carol_node.hard_reset_prepare(IK_A, nonce, T0, self.known)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        self.assertEqual(logs.output, ["WARNING:myrtana.protocol:HARD_RESET_BAD_SIGNATURE"])
        self.assertIsNone(self.carol_store.pending_hard_reset_get(IK_A))


class NonceRetention(Base):
    """The retention period W + D from created_at — only for purge, not for the receipt."""

    def setUp(self):
        super().setUp()
        self.issuer = pb.BobIssuer(self.node, self.store, SEED_B)

    def _accept(self, created_at, tag, system_time=T0):
        """Receipt with the issue of a bundle: nonce_A is written in the transaction of the issue."""
        nonce = _nonce(tag)
        d = self.issuer.handle_req_bundle(req_bundle(created_at, nonce), system_time, _known(IK_A))
        self.assertIs(d.action, Action.ACCEPT)
        return nonce

    def test_purge_boundary(self):
        nonce = self._accept(T0, b"p")
        self.assertEqual(self.node.purge(T0 + W + D)["nonce_cache"], 0)   # equality — it is kept
        self.assertTrue(self.node.nonce_seen(IK_A, nonce))
        self.assertEqual(self.node.purge(T0 + W + D + 1)["nonce_cache"], 1)
        self.assertFalse(self.node.nonce_seen(IK_A, nonce))

    def test_retention_counts_from_created_at_not_from_receipt(self):
        early = self._accept(T0 - W, b"early")     # accepted at the lower boundary
        # a second issue — not earlier than the end of the 10-minute cooldown (the contact's cooldown, 12.5 step 6)
        ahead = self._accept(T0 + D, b"ahead", system_time=T0 + COOLDOWN)  # the upper boundary
        self.node.purge(T0 + D + 1)                # early: (T0 − W) + W + D has expired
        self.assertFalse(self.node.nonce_seen(IK_A, early))
        self.assertTrue(self.node.nonce_seen(IK_A, ahead))
        self.node.purge(T0 + W + 2 * D)
        self.assertTrue(self.node.nonce_seen(IK_A, ahead))
        self.node.purge(T0 + W + 2 * D + 1)
        self.assertFalse(self.node.nonce_seen(IK_A, ahead))

    def test_retention_is_not_an_acceptance_rule(self):
        """After created_at + W the packet is expired by 11.1, although the cache record is still kept
        until created_at + W + D. The answer is by the window, not by the cache."""
        nonce = self._accept(T0, b"ret")
        pkt = req_bundle(T0, nonce)
        d = self.node.check_req_bundle(pkt, T0 + W, _known(IK_A))          # still in the window
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NONCE_REPLAY))
        d = self.node.check_req_bundle(pkt, T0 + W + 1, _known(IK_A))      # outside the window
        self.assertEqual((d.action, d.reason), (Action.REPLY_STALE, Reason.EXPIRED))
        self.assertTrue(self.node.nonce_seen(IK_A, nonce))                 # the record is still there

    def test_purged_nonce_cannot_be_replayed(self):
        """The record has been deleted by the collector — by this moment the packet no longer passes the window,
        including after a rollback of the system clock."""
        nonce = self._accept(T0 + D, b"zombie")
        pkt = req_bundle(T0 + D, nonce)
        end = T0 + W + 2 * D + 1
        self.assertEqual(self.node.purge(end)["nonce_cache"], 1)
        d = self.node.check_req_bundle(pkt, end, _known(IK_A))
        self.assertEqual((d.action, d.reason), (Action.REPLY_STALE, Reason.EXPIRED))
        # ERR_* to the IK — no more often than once per 10 minutes (11.1 / audit item 2): after that — silently
        for clock in (end, T0, T0 + W):
            d = self.node.check_req_bundle(pkt, clock, _known(IK_A))
            self.assertIsNot(d.action, Action.ACCEPT)
            self.assertIs(d.reason, Reason.ERR_THROTTLED)

    def test_purge_uses_floor_when_clock_goes_back(self):
        nonce = self._accept(T0, b"gc")
        self.node.advance(IK_A, T0 + W + D + 1)          # the floor has gone past the retention period
        self.assertEqual(self.node.purge(T0)["nonce_cache"], 1)   # clocks set back: now = floor
        self.assertFalse(self.node.nonce_seen(IK_A, nonce))

    def test_purge_with_old_clock_removes_nothing_early(self):
        nonce = self._accept(T0, b"gc2")
        self.assertEqual(self.node.purge(0)["nonce_cache"], 0)
        self.assertEqual(self.node.purge(T0 + W)["nonce_cache"], 0)
        self.assertTrue(self.node.nonce_seen(IK_A, nonce))


# ============================================================ REQ_CONTACT and tombstones (11.3, 13.2)

class ReqContactAndTombstones(Base):
    def test_window_boundaries_all_silent(self):
        cases = [(T0 - W, Action.ACCEPT, Reason.OK),
                 (T0 - W - 1, Action.DROP, Reason.EXPIRED),      # not REPLY_STALE
                 (T0 + D, Action.ACCEPT, Reason.OK),
                 (T0 + D + 1, Action.DROP, Reason.FUTURE)]
        for i, (created_at, action, reason) in enumerate(cases):
            with self.subTest(created_at - T0):
                d = self.node.check_req_contact(req_contact(created_at, _nonce(bytes([i]))), T0)
                self.assertEqual((d.action, d.reason), (action, reason))

    def test_outside_window_dropped_before_signature(self):
        with mock.patch.object(wv, "verify_req_contact", wraps=wv.verify_req_contact) as verify:
            self.node.check_req_contact(req_contact(T0 - W - 1, _nonce(b"a")), T0)
            self.node.check_req_contact(req_contact(T0 + D + 1, _nonce(b"b")), T0)
        verify.assert_not_called()

    def test_unknown_sender_allowed_and_bad_signature_dropped(self):
        pkt = req_contact(T0, _nonce(b"c"), seed=SEED_M, ik=IK_M)
        self.assertIs(self.node.check_req_contact(pkt, T0).action, Action.ACCEPT)
        d = self.node.check_req_contact(_flip(pkt, 50), T0)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        d = self.node.check_req_contact(pkt[:-1], T0)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.MALFORMED))

    def test_identical_retry_is_not_a_replay(self):
        """Alice repeats the same packet (13.1): part A does not reject it,
        the deduplication of the slot is the caller's."""
        pkt = req_contact(T0, _nonce(b"retry"))
        for t in (T0, T0 + 60_000, T0 + W):
            self.assertIs(self.node.check_req_contact(pkt, t).action, Action.ACCEPT)
        self.assertEqual(self.rows("nonce_cache"), [])

    def test_rejected_nonce_repeat_silently_dropped(self):
        nonce = _nonce(b"rej")
        pkt = req_contact(T0, nonce)
        self.assertIs(self.node.check_req_contact(pkt, T0).action, Action.ACCEPT)
        self.node.reject_contact(IK_A, nonce, T0)
        before = self.snapshot()
        for t in (T0, T0 + 1, T0 + 3600 * 1000):
            d = self.node.check_req_contact(pkt, t)
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.TOMBSTONE))
            self.assertIsNone(d.packet)
        self.assertEqual(self.snapshot(), before)

    def test_tombstone_checked_after_signature(self):
        """A forged packet with a rejected nonce_A gets BAD_SIGNATURE, not
        TOMBSTONE: the tombstones are reached only after the signature."""
        nonce = _nonce(b"rej2")
        self.node.reject_contact(IK_A, nonce, T0)
        forged = req_contact(T0, nonce, seed=SEED_M, ik=IK_A)
        self.assertIs(self.node.check_req_contact(forged, T0).reason, Reason.BAD_SIGNATURE)

    def test_tombstone_is_per_ik_and_nonce(self):
        nonce = _nonce(b"rej3")
        self.node.reject_contact(IK_A, nonce, T0)
        other_nonce = req_contact(T0, _nonce(b"rej3-new"))
        other_ik = req_contact(T0, nonce, seed=SEED_M, ik=IK_M)
        self.assertIs(self.node.check_req_contact(other_nonce, T0).action, Action.ACCEPT)
        self.assertIs(self.node.check_req_contact(other_ik, T0).action, Action.ACCEPT)

    def test_tombstone_survives_restart(self):
        nonce = _nonce(b"rej4")
        self.node.reject_contact(IK_A, nonce, T0)
        self.reopen()
        d = self.node.check_req_contact(req_contact(T0, nonce), T0 + 1)
        self.assertIs(d.reason, Reason.TOMBSTONE)

    def test_tombstone_ttl_is_w_plus_d(self):
        nonce = _nonce(b"ttl")
        self.node.reject_contact(IK_A, nonce, T0)
        self.assertEqual(self.rows("rejected_contacts"), [(IK_A, nonce, T0 + W + D)])
        self.assertEqual(self.node.purge(T0 + W + D)["rejected_contacts"], 0)
        self.assertTrue(self.node.is_rejected(IK_A, nonce, self.node.advance(IK_A, T0 + W + D)))
        self.assertEqual(self.node.purge(T0 + W + D + 1)["rejected_contacts"], 1)
        self.assertEqual(self.rows("rejected_contacts"), [])

    def test_tombstone_outlives_the_packet(self):
        """A packet with created_at = the moment of rejection + D (the top of the window) dies by age
        before the tombstone is removed: a "zombie" does not come back."""
        nonce = _nonce(b"zombie")
        pkt = req_contact(T0 + D, nonce)
        self.assertIs(self.node.check_req_contact(pkt, T0).action, Action.ACCEPT)
        self.node.reject_contact(IK_A, nonce, T0)
        last = T0 + W + D            # the last moment when the packet is still in the window
        self.assertIs(self.node.check_req_contact(pkt, last).reason, Reason.TOMBSTONE)
        self.node.purge(last + 1)    # the tombstone is removed
        self.assertIs(self.node.check_req_contact(pkt, last + 1).reason, Reason.EXPIRED)

    def test_repeated_reject_does_not_shorten_ttl(self):
        nonce = _nonce(b"twice")
        self.node.reject_contact(IK_A, nonce, T0)
        self.node.reject_contact(IK_A, nonce, T0 + 1000)
        self.assertEqual(self.rows("rejected_contacts"), [(IK_A, nonce, T0 + 1000 + W + D)])
        self.node.advance(IK_A, T0 + 5000)
        self.node.reject_contact(IK_A, nonce, T0)       # clocks set back: now = floor
        self.assertEqual(self.rows("rejected_contacts"), [(IK_A, nonce, T0 + 5000 + W + D)])


# ============================================================ the msg_id cache (11.4)

class MsgIdCache(Base):
    def test_repeat_is_duplicate_and_changes_nothing(self):
        mid = _msg_id(b"1")
        r = self.node.msg_id_record(IK_A, mid, T0 - 5000, T0, msg_id_ttl_ms=TTL)
        self.assertIs(r, MsgIdResult.NEW)
        before = self.snapshot()
        self.assertEqual(before["msg_id_cache"], [(IK_A, mid, T0, T0 - 5000, T0)])
        for created_at, t in ((T0 - 5000, T0), (T0 - 5000, T0 + 60_000),
                              (T0 + 60_000, T0 + 60_000), (T0, T0 + TTL)):
            r = self.node.msg_id_record(IK_A, mid, created_at, t, msg_id_ttl_ms=TTL)
            self.assertIs(r, MsgIdResult.DUPLICATE)
            self.assertTrue(self.node.msg_id_seen(IK_A, mid, t, msg_id_ttl_ms=TTL))
        self.assertEqual(self.snapshot(), before)             # not a single row changed

    def test_seen_does_not_write(self):
        mid = _msg_id(b"2")
        self.assertFalse(self.node.msg_id_seen(IK_A, mid, T0, msg_id_ttl_ms=TTL))
        self.assertEqual(self.rows("msg_id_cache"), [])

    def test_ttl_default_is_w_plus_d(self):
        """The TTL of msg_id = W + D (11.4) by default."""
        self.assertEqual(pa.MSG_ID_TTL_MS, W + D)
        mid = _msg_id(b"3")
        for fn in (pa.ProtocolA.msg_id_record, pa.ProtocolA.msg_id_seen):
            param = inspect.signature(fn).parameters["msg_id_ttl_ms"]
            self.assertEqual(param.default, pa.MSG_ID_TTL_MS)
            self.assertIs(param.kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertEqual(self.node.msg_id_record(IK_A, mid, T0, T0), MsgIdResult.NEW)
        self.assertTrue(self.node.msg_id_seen(IK_A, mid, T0 + W + D - 1))
        self.assertFalse(self.node.msg_id_seen(IK_A, mid, T0 + W + D + 1))
        for bad in (0, -1, None, 1.5, True):
            with self.assertRaises(ValueError):
                self.node.msg_id_record(IK_A, mid, T0, T0, msg_id_ttl_ms=bad)
        self.assertIn("msg_id_cache", self.node.purge(T0))

    def test_ttl_counts_from_max_of_receipt_and_created_at(self):
        late = _msg_id(b"late")      # created before the receipt: the basis is the time of receipt
        ahead = _msg_id(b"ahead")    # created_at ahead of the clocks: the basis is created_at
        self.node.msg_id_record(IK_A, late, T0 - W, T0, msg_id_ttl_ms=TTL)
        self.node.msg_id_record(IK_A, ahead, T0 + D, T0, msg_id_ttl_ms=TTL)
        self.assertEqual(self.rows("msg_id_cache"),
                         sorted([(IK_A, late, T0, T0 - W, T0),
                                 (IK_A, ahead, T0, T0 + D, T0 + D)]))
        self.assertTrue(self.node.msg_id_seen(IK_A, late, T0 + TTL, msg_id_ttl_ms=TTL))
        self.assertFalse(self.node.msg_id_seen(IK_A, late, T0 + TTL + 1, msg_id_ttl_ms=TTL))
        self.assertTrue(self.node.msg_id_seen(IK_A, ahead, T0 + D + TTL, msg_id_ttl_ms=TTL))
        self.assertFalse(self.node.msg_id_seen(IK_A, ahead, T0 + D + TTL + 1,
                                               msg_id_ttl_ms=TTL))

    def test_receipt_time_is_floor_when_clock_goes_back(self):
        self.node.advance(IK_A, T0)
        mid = _msg_id(b"back")
        self.node.msg_id_record(IK_A, mid, T0 - 1000, T0 - 3600_000, msg_id_ttl_ms=TTL)
        self.assertEqual(self.rows("msg_id_cache"), [(IK_A, mid, T0, T0 - 1000, T0)])

    def test_purge_boundary_and_new_after_expiry(self):
        mid = _msg_id(b"p")
        self.node.msg_id_record(IK_A, mid, T0, T0, msg_id_ttl_ms=TTL)
        self.assertEqual(self.node.purge(T0 + TTL, msg_id_ttl_ms=TTL)["msg_id_cache"], 0)
        self.assertEqual(self.node.purge(T0 + TTL + 1, msg_id_ttl_ms=TTL)["msg_id_cache"], 1)
        r = self.node.msg_id_record(IK_A, mid, T0, T0 + TTL + 1, msg_id_ttl_ms=TTL)
        self.assertIs(r, MsgIdResult.NEW)

    def test_expired_but_not_purged_record_is_replaced(self):
        mid = _msg_id(b"e")
        self.node.msg_id_record(IK_A, mid, T0, T0, msg_id_ttl_ms=TTL)
        t = T0 + TTL + 1
        r = self.node.msg_id_record(IK_A, mid, T0, t, msg_id_ttl_ms=TTL)
        self.assertIs(r, MsgIdResult.NEW)
        self.assertEqual(self.rows("msg_id_cache"), [(IK_A, mid, t, T0, t)])

    def test_same_msg_id_from_other_sender_is_independent(self):
        mid = _msg_id(b"s")
        self.assertIs(self.node.msg_id_record(IK_A, mid, T0, T0, msg_id_ttl_ms=TTL),
                      MsgIdResult.NEW)
        self.assertIs(self.node.msg_id_record(IK_M, mid, T0, T0, msg_id_ttl_ms=TTL),
                      MsgIdResult.NEW)
        self.assertIs(self.node.msg_id_record(IK_A, mid, T0, T0, msg_id_ttl_ms=TTL),
                      MsgIdResult.DUPLICATE)

    def test_survives_restart(self):
        mid = _msg_id(b"r")
        self.node.msg_id_record(IK_A, mid, T0, T0, msg_id_ttl_ms=TTL)
        self.reopen()
        self.assertIs(self.node.msg_id_record(IK_A, mid, T0, T0 + 1, msg_id_ttl_ms=TTL),
                      MsgIdResult.DUPLICATE)

    def test_bad_arguments(self):
        with self.assertRaises(ValueError):
            self.node.msg_id_record(IK_A, b"short", T0, T0, msg_id_ttl_ms=TTL)
        with self.assertRaises(ValueError):
            self.node.msg_id_record(IK_A[:31], _msg_id(b"x"), T0, T0, msg_id_ttl_ms=TTL)


# ============================================================ replies without created_at (11.2)

class AliceBase(Base):
    OWN_IK = IK_A


class ResponsesByNonce(AliceBase):
    def test_response_without_pending_request_dropped(self):
        nonce = _nonce(b"none")
        packets = [(self.node.check_res_bundle, res_bundle(nonce)),
                   (self.node.check_res_contact, res_contact(nonce)),
                   (self.node.check_error, error_packet(wire.T_ERR_RATE_LIMITED, nonce=nonce)),
                   (self.node.check_error, error_packet(wire.T_ERR_STALE_REQUEST, nonce=nonce))]
        before = self.snapshot()
        with mock.patch.object(wv, "verify_res_bundle") as v1, \
                mock.patch.object(wv, "verify_res_contact") as v2, \
                mock.patch.object(wv, "verify_error") as v3:
            for fn, pkt in packets:
                d = fn(pkt, T0)
                self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NO_PENDING))
                self.assertIsNone(d.packet)
        for v in (v1, v2, v3):
            v.assert_not_called()                 # a reset by the local window — before the signature
        self.assertEqual(self.snapshot(), before)

    def test_res_bundle_accepted_once_then_nonce_burned(self):
        nonce = _nonce(b"ok")
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, IK_B, T0)
        pkt = res_bundle(nonce)
        d = self.node.check_res_bundle(pkt, T0 + 1000)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual((d.packet.ik_b, d.packet.nonce_a, d.packet.keys), (IK_B, nonce, KEYS))
        self.assertIsNone(self.node.get_request(nonce))
        d = self.node.check_res_bundle(pkt, T0 + 2000)          # the same reply once more
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NO_PENDING))

    def test_bad_signature_dropped_and_request_stays_open(self):
        nonce = _nonce(b"sig")
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, IK_B, T0)
        d = self.node.check_res_bundle(_flip(res_bundle(nonce), 200), T0)   # the key of the bundle was changed
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        addressed_to_other = res_bundle(nonce, ik_a=IK_M)       # a reply signed for another
        d = self.node.check_res_bundle(addressed_to_other, T0)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        self.assertIsNotNone(self.node.get_request(nonce))
        self.assertIs(self.node.check_res_bundle(res_bundle(nonce), T0).action, Action.ACCEPT)

    def test_signer_must_be_the_addressee_of_the_request(self):
        nonce = _nonce(b"who")
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, IK_B, T0)
        pkt = res_bundle(nonce, seed=SEED_M, ik_b=IK_M)          # a valid signature of a foreign node
        with mock.patch.object(wv, "verify_res_bundle") as verify:
            d = self.node.check_res_bundle(pkt, T0)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.SIGNER_MISMATCH))
        verify.assert_not_called()
        self.assertIsNotNone(self.node.get_request(nonce))

    def test_pending_ttl_boundary(self):
        nonce = _nonce(b"ttl")
        rec = self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, IK_B, T0)
        self.assertEqual((rec.opened_at, rec.expires_at), (T0, T0 + Q))
        late = self.node.check_res_bundle(res_bundle(nonce), T0 + Q + 1)
        self.assertEqual((late.action, late.reason), (Action.DROP, Reason.PENDING_EXPIRED))
        self.assertIsNotNone(self.node.get_request(nonce))       # reading does not delete the record
        # clocks set back do not return an expired request: now = floor
        d = self.node.check_res_bundle(res_bundle(nonce), T0)
        self.assertEqual(d.reason, Reason.PENDING_EXPIRED)

    def test_pending_ttl_equal_is_accepted(self):
        nonce = _nonce(b"ttl-eq")
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, IK_B, T0)
        self.assertIs(self.node.check_res_bundle(res_bundle(nonce), T0 + Q).action,
                      Action.ACCEPT)

    def test_pending_purge(self):
        nonce = _nonce(b"gc")
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, IK_B, T0)
        self.assertEqual(self.node.purge(T0 + Q)["pending_requests"], 0)
        self.assertEqual(self.node.purge(T0 + Q + 1)["pending_requests"], 1)
        d = self.node.check_res_bundle(res_bundle(nonce), T0 + Q + 1)
        self.assertEqual(d.reason, Reason.NO_PENDING)

    def test_new_request_annuls_old_nonce(self):
        """One open request per contact (12.2): the reply to the old nonce is dropped."""
        old, new = _nonce(b"old"), _nonce(b"new")
        self.node.open_request(pa.KIND_REQ_BUNDLE, old, IK_B, T0)
        self.node.open_request(pa.KIND_REQ_BUNDLE, new, IK_B, T0 + 1)
        self.assertEqual(len(self.rows("pending_requests")), 1)
        d = self.node.check_res_bundle(res_bundle(old), T0 + 2)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NO_PENDING))
        self.assertIs(self.node.check_res_bundle(res_bundle(new), T0 + 2).action, Action.ACCEPT)

    def test_requests_to_different_contacts_coexist(self):
        n1, n2 = _nonce(b"c1"), _nonce(b"c2")
        self.node.open_request(pa.KIND_REQ_BUNDLE, n1, IK_B, T0)
        self.node.open_request(pa.KIND_REQ_BUNDLE, n2, IK_M, T0)
        self.assertIs(self.node.check_res_bundle(res_bundle(n1), T0).action, Action.ACCEPT)
        self.assertIs(self.node.check_res_bundle(
            res_bundle(n2, seed=SEED_M, ik_b=IK_M), T0).action, Action.ACCEPT)

    def test_response_type_must_match_request_kind(self):
        nb, nc = _nonce(b"kb"), _nonce(b"kc")
        self.node.open_request(pa.KIND_REQ_BUNDLE, nb, IK_B, T0)
        self.node.open_request(pa.KIND_REQ_CONTACT, nc, None, T0)
        d = self.node.check_res_contact(res_contact(nb), T0)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.KIND_MISMATCH))
        d = self.node.check_res_bundle(res_bundle(nc), T0)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.KIND_MISMATCH))
        for ptype in (wire.T_ERR_RATE_LIMITED, wire.T_ERR_STALE_REQUEST):
            d = self.node.check_error(error_packet(ptype, nonce=nc), T0)   # not sent for REQ_CONTACT
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.KIND_MISMATCH))
        self.assertEqual(len(self.rows("pending_requests")), 2)

    def test_res_contact_tofu_and_burn(self):
        nonce = _nonce(b"tofu")
        rec = self.node.open_request(pa.KIND_REQ_CONTACT, nonce, None, T0)
        self.assertEqual(rec.expires_at, T0 + W)
        d = self.node.check_res_contact(_flip(res_contact(nonce), 100), T0)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        d = self.node.check_res_contact(res_contact(nonce), T0)            # without tofu_confirm
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.TOFU_UNCONFIRMED))
        self.assertIsNotNone(self.node.get_request(nonce))                # nonce is not burned
        d = self.node.check_res_contact(res_contact(nonce), T0, tofu_confirm=lambda ik: True)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(d.packet.ik_b, IK_B)
        self.assertIs(self.node.check_res_contact(
            res_contact(nonce), T0, tofu_confirm=lambda ik: True).reason, Reason.NO_PENDING)

    def test_res_contact_with_expected_ik(self):
        nonce = _nonce(b"known")
        self.node.open_request(pa.KIND_REQ_CONTACT, nonce, IK_B, T0)
        d = self.node.check_res_contact(res_contact(nonce, seed=SEED_M, ik_b=IK_M), T0)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.SIGNER_MISMATCH))
        self.assertIs(self.node.check_res_contact(res_contact(nonce), T0).action, Action.ACCEPT)

    def test_nonce_errors_accepted_without_burning(self):
        """ERR_RATE_LIMITED leaves the request open; ERR_STALE_REQUEST, accepted once, cancels it
        (rule 6 of part B).
        Therefore the refusal checks for ERR_STALE_REQUEST go before the accepted packet."""
        nonce = _nonce(b"err")
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, IK_B, T0)
        for ptype in (wire.T_ERR_RATE_LIMITED, wire.T_ERR_STALE_REQUEST):
            bad = self.node.check_error(_flip(error_packet(ptype, nonce=nonce), 129), T0)
            self.assertEqual(bad.reason, Reason.BAD_SIGNATURE)
            other = self.node.check_error(
                error_packet(ptype, nonce=nonce, seed=SEED_M, signer=IK_M), T0)
            self.assertEqual(other.reason, Reason.SIGNER_MISMATCH)
            d = self.node.check_error(error_packet(ptype, nonce=nonce), T0)
            self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
            self.assertEqual(d.packet.ptype, ptype)
        self.assertIsNone(self.node.get_request(nonce))           # cancelled by ERR_STALE_REQUEST

    def test_malformed_responses_dropped(self):
        nonce = _nonce(b"mal")
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, IK_B, T0)
        for fn, pkt in ((self.node.check_res_bundle, res_bundle(nonce)[:-1]),
                        (self.node.check_res_bundle, _flip(res_bundle(nonce), 67)),
                        (self.node.check_res_contact, res_contact(nonce) + b"\x00"),
                        (self.node.check_error, b"\x02\x15" + bytes(120)),
                        (self.node.check_error, b"")):
            d = fn(pkt, T0)
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.MALFORMED))

    def test_open_request_arguments(self):
        nonce = _nonce(b"args")
        with self.assertRaises(ValueError):
            self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, None, T0)     # IK is required
        with self.assertRaises(ValueError):
            self.node.open_request(0x02, nonce, IK_B, T0)
        with self.assertRaises(ValueError):
            self.node.open_request(pa.KIND_REQ_BUNDLE, nonce[:31], IK_B, T0)
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, IK_B, T0)
        with self.assertRaises(ValueError):
            self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, IK_M, T0)     # nonce is taken
        self.assertEqual(self.node.get_request(nonce).peer_ik, IK_B)        # the previous one is intact
        self.assertTrue(self.node.cancel_request(nonce))
        self.assertFalse(self.node.cancel_request(nonce))


class ErrorsByMsgId(AliceBase):
    TYPES = (wire.T_ERR_EPOCH_EXCEEDED, wire.T_ERR_KEY_LOST, wire.T_ERR_EXPIRED)

    def test_no_outbound_record_dropped_before_signature(self):
        mid = _msg_id(b"none")
        with mock.patch.object(wv, "verify_error") as verify:
            for ptype in self.TYPES:
                d = self.node.check_error(error_packet(ptype, msg_id=mid), T0)
                self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NO_OUTBOUND))
        verify.assert_not_called()

    def test_signer_must_match_addressee_before_signature(self):
        """Section 9: the IK_S of the signer must match the IK of the addressee of the message,
        otherwise Silent Drop before the signature check — even with a valid signature."""
        mid = _msg_id(b"who")
        self.node.add_outbound(mid, IK_B, T0)
        with mock.patch.object(wv, "verify_error") as verify:
            for ptype in self.TYPES:
                pkt = error_packet(ptype, msg_id=mid, seed=SEED_M, signer=IK_M)
                d = self.node.check_error(pkt, T0)
                self.assertEqual((d.action, d.reason), (Action.DROP, Reason.SIGNER_MISMATCH))
        verify.assert_not_called()
        self.assertEqual(self.node.get_outbound(mid).status, pa.STATUS_OPEN)

    def test_valid_errors_accepted(self):
        for ptype in (wire.T_ERR_EPOCH_EXCEEDED, wire.T_ERR_KEY_LOST):
            mid = _msg_id(bytes([ptype]))
            self.node.add_outbound(mid, IK_B, T0)
            d = self.node.check_error(error_packet(ptype, msg_id=mid), T0)
            self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
            self.assertEqual((d.packet.ptype, d.packet.signer), (ptype, IK_B))
            self.assertEqual(self.node.get_outbound(mid).status, pa.STATUS_OPEN)

    def test_bad_signature_dropped_and_record_untouched(self):
        mid = _msg_id(b"sig")
        self.node.add_outbound(mid, IK_B, T0)
        for ptype in self.TYPES:
            pkt = error_packet(ptype, msg_id=mid)
            d = self.node.check_error(_flip(pkt, len(pkt) - 1), T0)
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
            wrong_addressee = error_packet(ptype, msg_id=mid, addressee=IK_M)
            self.assertIs(self.node.check_error(wrong_addressee, T0).reason,
                          Reason.BAD_SIGNATURE)
        self.assertEqual(self.node.get_outbound(mid).status, pa.STATUS_OPEN)

    def test_err_expired_closes_record_and_keeps_it(self):
        mid = _msg_id(b"exp")
        self.node.add_outbound(mid, IK_B, T0)
        pkt = error_packet(wire.T_ERR_EXPIRED, msg_id=mid)
        self.assertIs(self.node.check_error(pkt, T0).action, Action.ACCEPT)
        rec = self.node.get_outbound(mid)                       # the record was not deleted
        self.assertEqual((rec.status, rec.peer_ik, rec.created_at),
                         (pa.STATUS_EXPIRED_ON_RECIPIENT, IK_B, T0))
        d = self.node.check_error(pkt, T0)                      # a repeat: the record is closed
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.OUTBOUND_CLOSED))

    def test_closed_record_dropped(self):
        mid = _msg_id(b"closed")
        self.node.add_outbound(mid, IK_B, T0)
        self.assertTrue(self.node.close_outbound(mid))
        self.assertFalse(self.node.close_outbound(mid))
        for ptype in self.TYPES:
            d = self.node.check_error(error_packet(ptype, msg_id=mid), T0)
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.OUTBOUND_CLOSED))
        self.assertEqual(self.node.get_outbound(mid).status, pa.STATUS_CLOSED)

    def test_outbound_arguments(self):
        mid = _msg_id(b"args")
        self.node.add_outbound(mid, IK_B, T0)
        with self.assertRaises(ValueError):
            self.node.add_outbound(mid, IK_M, T0)
        with self.assertRaises(ValueError):
            self.node.close_outbound(mid, "OPEN")
        with self.assertRaises(ValueError):
            self.node.close_outbound(mid, "GONE")
        self.assertEqual(self.node.get_outbound(mid).peer_ik, IK_B)


# ============================================================ the signature library is unavailable

class _LibraryUnavailableMixin:
    """wire_verify.LibraryError from wire_verify.verify_* —
    a refusal of the packet (DROP, LIBRARY_UNAVAILABLE), a WARNING record to the logger "myrtana.protocol",
    the message is only the reason code, without a crash."""

    LOGGER = "myrtana.protocol"

    def refuse(self, verify_name, call, packet, secrets=()):
        """Call the check with the library unavailable. The exception text
        deliberately contains the bytes of the packet: they must not get into the log."""
        def unavailable(*args, **kwargs):
            raise wv.LibraryError(
                "cryptography: ImportError: " + packet.hex() + " " + repr(packet))

        before = self.snapshot()
        with mock.patch.object(pa.wv, verify_name, side_effect=unavailable) as verify, \
                self.assertLogs(self.LOGGER, level="WARNING") as logs:
            d = call(packet)                                   # the exception does not leave
        verify.assert_called_once()
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.LIBRARY_UNAVAILABLE))
        self.assertIsNone(d.packet)
        self.assertFalse(d.accepted)
        self.assertEqual(self.snapshot(), before)              # the state did not change
        self.assert_log_clean(logs, packet, secrets)
        return logs

    def assert_log_clean(self, logs, packet, secrets):
        self.assertEqual(len(logs.records), 1)
        rec = logs.records[0]
        self.assertEqual((rec.name, rec.levelname), (self.LOGGER, "WARNING"))
        self.assertIsNone(rec.exc_info)                        # no traceback
        self.assertIsNone(rec.stack_info)
        self.assertFalse(rec.args)                             # no substitutions
        text = rec.getMessage()
        self.assertEqual(text, "LIBRARY_UNAVAILABLE")          # only the reason code
        self.assertEqual(text, Reason.LIBRARY_UNAVAILABLE.value)
        self.assertEqual(rec.msg, text)
        haystack = (text + "\n" + "\n".join(logs.output) + "\n"
                    + repr(rec.args) + "\n" + repr(rec.msg)).lower()
        blobs = [packet, IK_A, IK_B, IK_M, SEED_A, SEED_B, SEED_M, KEYS, EPOCH, *secrets]
        blobs += [packet[i:i + 8] for i in range(0, len(packet) - 7, 8)]
        for blob in blobs:
            self.assertNotIn(blob.hex(), haystack)
            self.assertNotIn(repr(blob).lower(), haystack)
        for ik in (IK_A, IK_B, IK_M):                          # the onion addresses of the test nodes
            address = derive.onion_address(ik)
            self.assertNotIn(address, haystack)
            self.assertNotIn(address[:16], haystack)
        self.assertNotRegex(haystack, r"[0-9a-f]{16}")         # no long hexadecimal strings
        self.assertNotRegex(haystack, r"[a-z2-7]{56}")         # no strings of the form of a v3 address
        self.assertNotIn("importerror", haystack)              # the exception text did not get in
        self.assertNotIn("ed25519", haystack)                  # the class name of the error did not get in
        self.assertNotIn("onion", haystack)
        self.assertNotIn("\\x", haystack)
        for kind in ("req_bundle", "req_contact", "res_bundle", "res_contact", "err_"):
            self.assertNotIn(kind, haystack)                   # the kind of the packet did not get in


class LibraryUnavailableBob(_LibraryUnavailableMixin, Base):
    def test_req_bundle(self):
        nonce = _nonce(b"lib-rb")
        pkt = req_bundle(T0, nonce)
        call = lambda p: self.node.check_req_bundle(p, T0, _known(IK_A))
        self.refuse("verify_req_bundle", call, pkt, [nonce])
        self.assertFalse(self.node.nonce_seen(IK_A, nonce))    # nonce is not written
        self.assertIs(call(pkt).action, Action.ACCEPT)         # the library returned — accepted

    def test_req_bundle_stale_gets_no_reply(self):
        """An expired request: without a signature check, ERR_STALE_REQUEST is not sent."""
        pkt = req_bundle(T0 - W - 1, _nonce(b"lib-stale"))
        self.refuse("verify_req_bundle",
                    lambda p: self.node.check_req_bundle(p, T0, _known(IK_A)), pkt)

    def test_req_contact(self):
        nonce = _nonce(b"lib-rc")
        pkt = req_contact(T0, nonce)
        call = lambda p: self.node.check_req_contact(p, T0)
        self.refuse("verify_req_contact", call, pkt, [nonce])
        self.assertIs(call(pkt).action, Action.ACCEPT)

    def test_log_message_is_reason_code_only(self):
        """The content of the log: one WARNING record in "myrtana.protocol", the message
        equals the reason code; there are no packet bytes, IK, Contact_ID and onion addresses.
        Contact_ID is a test value; it lies in the same database (table prekeys)."""
        contact_id = hashlib.sha256(b"myrtana-test-contact-id").digest()
        self.store.put_prekey(contact_id, b"\x00\x00\x00\x01", hashlib.sha256(b"pk").digest())
        nonce = _nonce(b"lib-log")
        pkt = req_bundle(T0, nonce)
        onions = [derive.onion_address(ik) for ik in (IK_A, IK_B, IK_M)]

        def unavailable(*args, **kwargs):
            raise wv.LibraryError(" ".join([pkt.hex(), contact_id.hex(), *onions]))

        with mock.patch.object(pa.wv, "verify_req_bundle", side_effect=unavailable), \
                self.assertLogs("myrtana.protocol", "WARNING") as logs:
            d = self.node.check_req_bundle(pkt, T0, _known(IK_A))
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.LIBRARY_UNAVAILABLE))
        self.assertEqual(len(logs.records), 1)
        record = logs.records[0]
        self.assertEqual(record.getMessage(), "LIBRARY_UNAVAILABLE")
        self.assertEqual(record.levelname, "WARNING")
        self.assertEqual(logs.output, ["WARNING:myrtana.protocol:LIBRARY_UNAVAILABLE"])
        text = (record.getMessage() + "\n" + "\n".join(logs.output)).lower()
        for blob in (pkt, nonce, IK_A, IK_B, IK_M, contact_id, pkt[:8], pkt[-8:]):
            self.assertNotIn(blob.hex(), text)
            self.assertNotIn(repr(blob).lower(), text)
        for address in onions:
            self.assertNotIn(address, text)
            self.assertNotIn(address[:-len(".onion")], text)
        self.assertNotIn("onion", text)

    def test_bad_signature_and_malformed_unchanged(self):
        """With a working library the earlier refusal reasons are the same; there are no records in the log."""
        pkt = req_bundle(T0, _nonce(b"lib-same"))
        with self.assertNoLogs("myrtana.protocol", level="WARNING"):
            d = self.node.check_req_bundle(_flip(pkt, 100), T0, _known(IK_A))
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
            d = self.node.check_req_bundle(pkt[:-1], T0, _known(IK_A))
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.MALFORMED))
            self.assertIs(self.node.check_req_bundle(pkt, T0, _known(IK_A)).action,
                          Action.ACCEPT)

    def test_parse_error_from_verify_is_still_bad_signature(self):
        with mock.patch.object(pa.wv, "verify_req_bundle", side_effect=wire.ParseError("x")), \
                self.assertNoLogs("myrtana.protocol", level="WARNING"):
            d = self.node.check_req_bundle(req_bundle(T0, _nonce(b"lib-pe")), T0, _known(IK_A))
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))


class LibraryUnavailableAlice(_LibraryUnavailableMixin, AliceBase):
    def test_res_bundle(self):
        nonce = _nonce(b"lib-resb")
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, IK_B, T0)
        pkt = res_bundle(nonce)
        call = lambda p: self.node.check_res_bundle(p, T0)
        self.refuse("verify_res_bundle", call, pkt, [nonce])
        self.assertIsNotNone(self.node.get_request(nonce))     # the request is not burned
        self.assertIs(call(pkt).action, Action.ACCEPT)

    def test_res_contact(self):
        nonce = _nonce(b"lib-resc")
        self.node.open_request(pa.KIND_REQ_CONTACT, nonce, None, T0)
        pkt = res_contact(nonce)
        call = lambda p: self.node.check_res_contact(p, T0, tofu_confirm=lambda ik: True)
        self.refuse("verify_res_contact", call, pkt, [nonce])
        self.assertIsNotNone(self.node.get_request(nonce))
        self.assertIs(call(pkt).action, Action.ACCEPT)

    def test_errors_by_nonce(self):
        nonce = _nonce(b"lib-errn")
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, IK_B, T0)
        call = lambda p: self.node.check_error(p, T0)
        for ptype in (wire.T_ERR_RATE_LIMITED, wire.T_ERR_STALE_REQUEST):
            with self.subTest(ptype):
                pkt = error_packet(ptype, nonce=nonce)
                self.refuse("verify_error", call, pkt, [nonce])
                self.assertIsNotNone(self.node.get_request(nonce))
                self.assertIs(call(pkt).action, Action.ACCEPT)

    def test_errors_by_msg_id(self):
        call = lambda p: self.node.check_error(p, T0)
        for ptype in (wire.T_ERR_EPOCH_EXCEEDED, wire.T_ERR_KEY_LOST, wire.T_ERR_EXPIRED):
            with self.subTest(ptype):
                mid = _msg_id(b"lib-" + bytes([ptype]))
                self.node.add_outbound(mid, IK_B, T0)
                pkt = error_packet(ptype, msg_id=mid)
                self.refuse("verify_error", call, pkt, [mid])
                self.assertEqual(self.node.get_outbound(mid).status, pa.STATUS_OPEN)
                self.assertIs(call(pkt).action, Action.ACCEPT)

    def test_other_exceptions_are_not_swallowed(self):
        """Only the unavailability of the library is caught, not everything."""
        nonce = _nonce(b"lib-other")
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, IK_B, T0)
        with mock.patch.object(pa.wv, "verify_res_bundle", side_effect=RuntimeError("x")):
            with self.assertRaises(RuntimeError):
                self.node.check_res_bundle(res_bundle(nonce), T0)


# ============================================================ the store

class Tables(Base):
    def test_tables_created_at_create_and_not_on_demand_later(self):
        """the tables of part A are created by KeyStore.create; protocol_a_db() only
        returns the connection, creates and re-creates nothing; the data is not touched."""
        other = os.path.join(self._tmp.name, "plain.sqlite")
        secret = os.urandom(24).hex()
        with storage.KeyStore.create(other, secret) as s:
            names = lambda: sorted(r[0] for r in s._db().execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"))
            expected = ["alice_pool", "bob_cooldown", "contacts", "epoch_keys", "err_throttle",
                        "messages", "meta", "msg_id_cache", "nonce_cache", "outbound_pending",
                        "pending_hard_reset", "pending_requests", "prekeys",
                        "rejected_contacts", "send_queue", "time_floor"]
            self.assertEqual(names(), expected)
            s.protocol_a_db()
            # bob_cooldown — an internal table, not described in the specification (step 40, item 2)
            # alice_pool — the pool of Alice's bundle (12.2, step 46)
            # alice_pool — the pool of Alice's bundle (12.2, step 46); epoch_keys — the state of epochs (17.3, step 47g)
            # pending_hard_reset — the waiting state of the Hard Reset confirmation (12.6, B2, item 35a)
            self.assertEqual(names(), ["alice_pool", "bob_cooldown", "contacts", "epoch_keys", "err_throttle",
                                       "messages", "meta", "msg_id_cache", "nonce_cache", "outbound_pending",
                                       "pending_hard_reset", "pending_requests", "prekeys",
                                       "rejected_contacts", "send_queue", "time_floor"])
        self.node.advance(IK_A, T0)
        self.store.protocol_a_db()
        self.assertEqual(self.node.max_observed(IK_A), T0)
        self.assertEqual(self.rows("time_floor"), [(IK_A, T0)])

    def test_closed_store_gives_no_connection(self):
        self.store.close()
        with self.assertRaises(storage.StorageError):
            self.store.protocol_a_db()

    def test_prekeys_unaffected(self):
        contact, key_id, prekey = os.urandom(32), os.urandom(4), os.urandom(32)
        self.store.put_prekey(contact, key_id, prekey)
        self.node.check_req_bundle(req_bundle(T0, _nonce(b"pk")), T0, _known(IK_A))
        self.reopen()
        self.assertEqual(self.store.get_prekey(contact, key_id), prekey)
        self.assertEqual(self.store.list_contacts(), [contact])

    def test_wrong_password_does_not_reach_tables(self):
        self.node.advance(IK_A, T0)
        self.store.close()
        with self.assertRaises(storage.WrongPasswordError):
            storage.KeyStore.open(self.path, self._secret + "x")
        self.store = storage.KeyStore.open(self.path, self._secret)
        self.assertEqual(pa.ProtocolA(self.store, self.OWN_IK).max_observed(IK_A), T0)

    def test_one_floor_row_per_contact(self):
        """time_floor: one row per contact (11.1, audit item 1)."""
        self.node.advance(IK_A, T0)
        db = self.store.protocol_a_db()
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute("INSERT INTO time_floor (contact_id, max_observed_ms) VALUES (?, 0)",
                       (IK_A,))

    def test_own_ik_length(self):
        with self.assertRaises(ValueError):
            pa.ProtocolA(self.store, IK_A[:31])

    def test_purge_reports_all_tables(self):
        # bob_cooldown — an internal table, not described in the specification (step 40, item 2)
        # pending_hard_reset — the waiting state of the Hard Reset confirmation (12.6, B2, item 35a)
        self.assertEqual(self.node.purge(T0),
                         {"nonce_cache": 0, "rejected_contacts": 0, "pending_requests": 0,
                          "bob_cooldown": 0, "msg_id_cache": 0, "pending_hard_reset": 0})
        self.assertEqual(self.node.purge(T0, msg_id_ttl_ms=TTL),
                         {"nonce_cache": 0, "rejected_contacts": 0, "pending_requests": 0,
                          "bob_cooldown": 0, "msg_id_cache": 0, "pending_hard_reset": 0})

    def test_signatures_go_through_wire_verify_only(self):
        """The module has no signature check of its own and no direct calls to Ed25519."""
        src = inspect.getsource(pa)
        for forbidden in ("ed25519", "check_signature", "cryptography", "hashlib", "hmac"):
            self.assertNotIn(forbidden, src)
        self.assertIs(pa.wv, wv)


if __name__ == "__main__":
    unittest.main()
