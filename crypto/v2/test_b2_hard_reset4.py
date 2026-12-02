"""Hard Reset tests, item 4: overwrite by created_at, transfer of Alice's pool to DEPRECATED
on confirmation, EpochSender.reset_peer, request_pool_after_reset, the log without IK.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_hard_reset4 -v
"""

import logging
import os
import tempfile
import unittest
from unittest import mock

import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)

import ed25519_strict as ed
import epoch_send
import hpke
import storage
import wire
import wire_verify as wv
from protocol_a import Action, Reason
from test_hard_reset import MIN, T0, W, IK_A, IK_B, _Pair, _nonce, hr_req
from test_protocol_a import SEED_A

LOGGER = "myrtana.protocol"
POOL = 100


class _Base(_Pair):
    def fill_alice_pool(self, n=POOL):
        """Alice's pool in Bob's storage: n AVAILABLE keys of the contact IK_A."""
        entries = [(i.to_bytes(4, "big"), hpke.public_from_private(os.urandom(32)))
                   for i in range(1, n + 1)]
        with self.bob_store.transaction():
            self.bob_store.alice_store_pool(IK_A, os.urandom(32), entries, T0)

    def pend_get(self):
        return self.bob_store.pending_hard_reset_get(IK_A)

    def attempt(self, created_at, tag, t=None):
        return self.handle(hr_req(created_at, tag), T0 + MIN if t is None else t)


class Overwrite(_Base):
    def test_01_greater_created_at_replaces(self):
        """1. The created_at of the new request is greater: the row is replaced, the nonce of request 1 is burned."""
        self.hold(T0, b"h1")
        self.hold(T0 + MIN, b"h2", created_at=T0 + MIN)
        row = self.pend_get()
        self.assertEqual(row[1], _nonce(b"h2"))
        self.assertEqual(row[2], T0 + MIN)
        self.assertTrue(self.bob.nonce_seen(IK_A, _nonce(b"h1")))
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h2")))
        d = self.handle(hr_req(T0, b"h1"), T0 + 2 * MIN)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NONCE_REPLAY))

    def _not_greater(self, created_at):
        self.hold(T0 + MIN, b"h1", created_at=T0 + MIN)
        before = self.raw_pending()
        d = self.attempt(created_at, b"h2", T0 + 2 * MIN)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.HARD_RESET_SUPERSEDED))
        self.assertEqual(self.raw_pending(), before)
        row = self.pend_get()
        self.assertEqual((row[1], row[2]), (_nonce(b"h1"), T0 + MIN))
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h2")))
        self.assertEqual(self.rows("nonce_cache"), [])

    def test_02a_equal_created_at_superseded(self):
        """2. created_at equals the expectation, another nonce: SUPERSEDED, the row and the cache are unchanged."""
        self._not_greater(T0 + MIN)

    def test_02b_smaller_created_at_superseded(self):
        """2. created_at is less than the expectation, another nonce: SUPERSEDED, the row and the cache are unchanged."""
        self._not_greater(T0)

    def test_03_same_nonce_unchanged(self):
        """3. The same nonce_A while the expectation is live: the row does not change, HARD_RESET_UNCONFIRMED."""
        self.hold(T0, b"h1")
        before = self.raw_pending()
        d = self.handle(hr_req(T0, b"h1"), T0 + MIN)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.HARD_RESET_UNCONFIRMED))
        self.assertEqual(self.raw_pending(), before)
        self.assertEqual(self.rows("nonce_cache"), [])


class ConfirmDeprecatesPool(_Base):
    def test_04_confirm_deprecates_alice_pool(self):
        """4. "Accept" with issue: Alice's pool AVAILABLE -> 0, DEPRECATED > 0; the expectation
        is deleted; 100 ACTIVE are issued."""
        self.fill_alice_pool()
        self.assertEqual(self.bob_store.alice_count(IK_A, "AVAILABLE"), POOL)
        self.hold()
        d = self.confirm(IK_A, b"h1", T0 + MIN)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(self.bob_store.alice_count(IK_A, "AVAILABLE"), 0)
        self.assertGreater(self.bob_store.alice_count(IK_A, "DEPRECATED"), 0)
        self.assertEqual(self.pend_get(), None)
        self.assertEqual(self.keys(status=storage.STATUS_ACTIVE), wire.KEY_COUNT)

    def test_05_atomic_on_issue_failure(self):
        """5. A put_prekey failure during issue: Alice's pool does not change, the expectation stays in place,
        nonce_A is not burned; a repeated "Accept" after the failure passes."""
        self.fill_alice_pool()
        self.hold()
        real_put, calls = self.bob_store.put_prekey, {"n": 0}

        def failing_put(contact, key_id, priv, status=storage.STATUS_ACTIVE):
            calls["n"] += 1
            if calls["n"] == 30:
                raise OSError("disk full")
            return real_put(contact, key_id, priv, status)

        with mock.patch.object(self.bob_store, "put_prekey", failing_put):
            with self.assertRaises(OSError):
                self.confirm(IK_A, b"h1", T0 + MIN)
        self.assertEqual(self.bob_store.alice_count(IK_A, "AVAILABLE"), POOL)
        self.assertEqual(self.bob_store.alice_count(IK_A, "DEPRECATED"), 0)
        self.assertEqual(self.pend_get()[1], _nonce(b"h1"))
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h1")))
        self.assertEqual(self.keys(), 0)
        self.assertIs(self.confirm(IK_A, b"h1", T0 + MIN + 1).action, Action.ACCEPT)
        self.assertEqual(self.bob_store.alice_count(IK_A, "AVAILABLE"), 0)


class _Sender(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.alice = storage.KeyStore.create(os.path.join(self._tmp.name, "a.sqlite"),
                                             os.urandom(24).hex())
        self.addCleanup(self.alice.close)
        self.alice.protocol_a_db()
        entries = [(i.to_bytes(4, "big"), hpke.public_from_private(os.urandom(32)))
                   for i in range(1, POOL + 1)]
        with self.alice.transaction():
            self.alice.alice_store_pool(IK_B, os.urandom(32), entries, T0)
        self.sender = epoch_send.EpochSender(self.alice, IK_A, lambda d: ed.sign(SEED_A, d))


class ResetPeer(_Sender):
    def test_06_reset_peer(self):
        """6. reset_peer deletes the contact state; a repeat does not fail; an invalid length —
        ValueError."""
        self.sender.send(IK_B, (1).to_bytes(16, "big"), T0, b"a")
        self.assertIn(IK_B, self.sender._state)
        self.sender.reset_peer(IK_B)
        self.assertNotIn(IK_B, self.sender._state)
        self.sender.reset_peer(IK_B)                       # no state
        self.sender.reencrypt(IK_B, (1).to_bytes(16, "big"), T0, b"a")
        self.assertIn(IK_B, self.sender._state)
        self.sender.reset_peer(IK_B)
        self.assertNotIn(IK_B, self.sender._state)
        for bad in (b"", b"x" * 31, b"x" * 33):
            with self.assertRaises(ValueError):
                self.sender.reset_peer(bad)

    def test_06b_reset_peer_other_contact_kept(self):
        """6. reset_peer does not touch the state of another contact."""
        other = bytes(31) + b"\x07"
        self.sender._state[other] = ("e", 1, bytearray(32))
        self.sender.send(IK_B, (1).to_bytes(16, "big"), T0, b"a")
        self.sender.reset_peer(IK_B)
        self.assertNotIn(IK_B, self.sender._state)
        self.assertIn(other, self.sender._state)


class RequestPool(_Base):
    def test_07_request_pool_after_reset(self):
        """7. request_pool_after_reset: REQ_BUNDLE of the required length and type."""
        raw = self.issuer.request_pool_after_reset(IK_A, T0 + MIN)
        self.assertIsInstance(raw, bytes)
        self.assertEqual(len(raw), wire.REQ_BUNDLE_LEN)
        self.assertEqual(raw[1], wire.T_REQ_BUNDLE)
        # M1: the request is addressed to the contact it is sent to and verifies only there
        p = wire.parse_req_bundle(raw)
        self.assertEqual((p.ik_a, p.ik_b), (IK_B, IK_A))
        self.assertEqual(wv.verify_req_bundle(raw, IK_A).ik_b, IK_A)
        with self.assertRaises(wv.SignatureError):
            wv.verify_req_bundle(raw, IK_B)


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)


class Journal(_Base):
    def setUp(self):
        super().setUp()
        self.cap = _Capture()
        root = logging.getLogger()
        old_level = root.level
        root.addHandler(self.cap)
        root.setLevel(logging.DEBUG)

        def undo():
            root.removeHandler(self.cap)
            root.setLevel(old_level)
        self.addCleanup(undo)

    def assert_no_ik(self):
        for rec in self.cap.records:
            text = " ".join([rec.getMessage(), str(rec.msg), str(rec.args), str(rec.__dict__)])
            for ik in (IK_A, IK_B):
                self.assertNotIn(ik.hex(), text.lower())
                self.assertNotIn(str(ik), text)

    def codes(self):
        return [r.getMessage() for r in self.cap.records if r.name == LOGGER]

    def test_08_confirm_event_without_ik(self):
        """8. "Accept": the HARD_RESET_CONFIRMED event is present; there is no IK in the records."""
        self.fill_alice_pool()
        self.hold()
        self.assertIs(self.confirm(IK_A, b"h1", T0 + MIN).action, Action.ACCEPT)
        self.assertIn("HARD_RESET_CONFIRMED", self.codes())
        self.assert_no_ik()

    def test_09_reject_event_without_ik(self):
        """9. Refusal: the security event is present; there is no IK in the records."""
        self.hold()
        self.assertIs(self.bob.reject_hard_reset(IK_A, _nonce(b"h1")), True)
        self.assertIn("HARD_RESET_REJECTED", self.codes())
        self.assert_no_ik()


if __name__ == "__main__":
    unittest.main()
