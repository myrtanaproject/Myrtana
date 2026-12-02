"""Tests of part B2, item 35a: confirmation of Hard Reset (12.6, Scenario A).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_hard_reset -v

Scenarios: 18.
The number of the scenario is in the test name (test_sNN_...). Scenario 6: a waiting state is overwritten
by any new nonce_A, without a comparison of created_at. Item 36 (35a-fix): row_mac and state_mac of the table
pending_hard_reset in format 2 (docs\\integrity-layer-v1.md) — scenario 18 has moved from skip to a
test; scenarios 13/13b are split into "direct SQL → RowMacError" and "a valid MAC, a bad
signature → BAD_SIGNATURE"; the class Integrity36 — a substitution, deletion, insertion, rollback of a row
and of the table (the last one is an accepted risk until db_mac), opening after the normal operations.

The databases are in temporary folders; the signing keys are test keys (SHA-256 of strings, as in
test_protocol_a); there is no network; the clock is a parameter.
"""

import hashlib
import hmac
import os
import sqlite3
import tempfile
import unittest

import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)
from unittest import mock

import ed25519_lib
import protocol_a as pa
import protocol_b1b as pb
import storage
import wire
import wire_verify as wv
from protocol_a import Action, Reason
from test_protocol_a import (
    IK_A, IK_B, IK_M, SEED_A, SEED_B, SEED_M, T0, W, D, _known, _nonce, req_bundle,
)

COOLDOWN = pa.COOLDOWN_REQ_BUNDLE_MS
MIN = 60_000
HR = wire.FLAG_HARD_RESET


def hr_req(created_at, tag, seed=SEED_A, ik=IK_A):
    return req_bundle(created_at, _nonce(tag), seed=seed, ik=ik, flags=HR)


class _Pair(unittest.TestCase):
    """Bob (IK_B) with a store in a temporary file; Alice (IK_A) — her own store."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self._secret = os.urandom(24).hex()
        self.bob_path = os.path.join(self._tmp.name, "bob.sqlite")
        self.bob_store = storage.KeyStore.create(self.bob_path, self._secret)
        self.addCleanup(lambda: self.bob_store.close())
        self.alice_store = storage.KeyStore.create(
            os.path.join(self._tmp.name, "alice.sqlite"), self._secret)
        self.addCleanup(lambda: self.alice_store.close())
        self.bob = pa.ProtocolA(self.bob_store, IK_B)
        self.alice = pa.ProtocolA(self.alice_store, IK_A)
        self.issuer = pb.BobIssuer(self.bob, self.bob_store, SEED_B)
        self.known = _known(IK_A, IK_M)

    def reopen_bob(self):
        self.bob_store.close()
        self.bob_store = storage.KeyStore.open(self.bob_path, self._secret)
        self.bob = pa.ProtocolA(self.bob_store, IK_B)
        self.issuer = pb.BobIssuer(self.bob, self.bob_store, SEED_B)

    def handle(self, data, t):
        return self.issuer.handle_req_bundle(data, t, self.known)

    def confirm(self, ik, tag, t, known=None):
        return self.issuer.confirm_hard_reset(ik, _nonce(tag), t, known or self.known)

    def rows(self, table):
        return sorted(self.bob_store.protocol_a_db().execute(
            f"SELECT * FROM {table}").fetchall())

    def pending(self):
        """Rows of the waiting state without the service ver and row_mac (item 36 added them to the table)."""
        return sorted(self.bob_store.protocol_a_db().execute(
            "SELECT ik_a, nonce_a, created_at_ms, received_at_ms, expires_at_ms, request"
            " FROM pending_hard_reset").fetchall())

    def raw_pending(self):
        """The rows whole, as in the file: (..., request, ver, row_mac)."""
        return sorted(self.bob_store.protocol_a_db().execute(
            "SELECT ik_a, nonce_a, created_at_ms, received_at_ms, expires_at_ms, request,"
            " ver, row_mac FROM pending_hard_reset").fetchall())

    def file_sql(self, sql, params=()):
        """A direct write to the file of a closed store (an attacker without the KEK)."""
        conn = sqlite3.connect(self.bob_path)
        try:
            conn.execute(sql, params)
            conn.commit()
        finally:
            conn.close()

    def keys(self, contact=IK_A, status=None):
        return len(self.bob_store.list_key_ids(contact, status))

    def hold(self, t=T0, tag=b"h1", created_at=None, seed=SEED_A, ik=IK_A):
        d = self.handle(hr_req(T0 if created_at is None else created_at, tag, seed, ik), t)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.HARD_RESET_UNCONFIRMED))
        return d


# ============================================================ scenarios 1–18

class HoldAndConfirm(_Pair):
    def test_s01_flag_creates_pending_only(self):
        """1. A flag from a known contact: DROP/HARD_RESET_UNCONFIRMED, a waiting row;
        nonce_cache, bob_cooldown, prekeys are not changed; the list — one record."""
        d = self.hold()
        self.assertEqual(d.packet.nonce_a, _nonce(b"h1"))
        self.assertEqual(self.rows("nonce_cache"), [])
        self.assertEqual(self.rows("bob_cooldown"), [])
        self.assertEqual(self.keys(), 0)
        (row,) = self.pending()
        self.assertEqual(row, (IK_A, _nonce(b"h1"), T0, T0, T0 + W, hr_req(T0, b"h1")))
        lst = self.bob.list_pending_hard_reset(T0)
        self.assertEqual(lst, [pa.PendingHardReset(IK_A, _nonce(b"h1"), T0, T0, T0 + W)])

    def test_s02_confirm_issues(self):
        """2. "Accept": ACCEPT/Issued; RES_BUNDLE is accepted by Alice; nonce_A is burned, the cooldown
        is written, the waiting state is deleted, the previous ACTIVE → DEPRECATED."""
        first = self.handle(req_bundle(T0, _nonce(b"plain")), T0)        # the previous bundle
        self.assertIs(first.action, Action.ACCEPT)
        t = T0 + COOLDOWN
        self.alice.open_request(pa.KIND_REQ_BUNDLE, _nonce(b"h1"), IK_B, t)
        self.hold(t, created_at=t)
        with self.assertLogs("myrtana.protocol", "WARNING") as logs:
            d = self.confirm(IK_A, b"h1", t + MIN)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertIsInstance(d.packet, pb.Issued)
        r = self.alice.check_res_bundle(d.packet.response, t + MIN + 1000)
        self.assertEqual((r.action, r.reason), (Action.ACCEPT, Reason.OK))
        self.assertTrue(self.bob.nonce_seen(IK_A, _nonce(b"h1")))
        self.assertEqual(self.rows("bob_cooldown"), [(IK_A, t + MIN)])
        self.assertEqual(self.pending(), [])
        self.assertEqual(self.keys(status=storage.STATUS_ACTIVE), wire.KEY_COUNT)
        self.assertEqual(self.keys(status=storage.STATUS_DEPRECATED), wire.KEY_COUNT)
        self.assertEqual(sorted(self.bob_store.list_key_ids(IK_A, storage.STATUS_DEPRECATED)),
                         sorted(first.packet.key_ids))
        # decision 8: the event without the contact identifiers
        self.assertEqual([rec.getMessage() for rec in logs.records], ["HARD_RESET_CONFIRMED"])

    def test_s03_exactly_one_issue(self):
        """3. A second "Accept" with the same pair — HardResetNotPending, no keys added;
        a repeat of the original packet after the issue — NONCE_REPLAY."""
        self.hold()
        self.assertIs(self.confirm(IK_A, b"h1", T0 + 1).action, Action.ACCEPT)
        with self.assertRaises(pa.HardResetNotPending):
            self.confirm(IK_A, b"h1", T0 + COOLDOWN + 1)
        self.assertEqual(self.keys(), wire.KEY_COUNT)
        d = self.handle(hr_req(T0, b"h1"), T0 + COOLDOWN + 2)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NONCE_REPLAY))
        self.assertEqual(self.pending(), [])


class RejectAndReplace(_Pair):
    def test_s04_reject(self):
        """4. A refusal: True, there is no row, nonce_A is burned; a repeat — NONCE_REPLAY, the waiting state does not
        appear; a second refusal — False. There is no network reply (decision 6): the method returns nothing
        except a bool."""
        self.hold()
        with self.assertLogs("myrtana.protocol", "WARNING") as logs:
            self.assertIs(self.bob.reject_hard_reset(IK_A, _nonce(b"h1")), True)
        self.assertEqual([r.getMessage() for r in logs.records], ["HARD_RESET_REJECTED"])
        self.assertEqual(self.pending(), [])
        self.assertTrue(self.bob.nonce_seen(IK_A, _nonce(b"h1")))
        self.assertEqual(self.rows("nonce_cache"), [(IK_A, _nonce(b"h1"), T0, T0 + W + D)])
        d = self.handle(hr_req(T0, b"h1"), T0 + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NONCE_REPLAY))
        self.assertEqual(self.pending(), [])
        self.assertIs(self.bob.reject_hard_reset(IK_A, _nonce(b"h1")), False)
        self.assertEqual(self.rows("bob_cooldown"), [])
        self.assertEqual(self.keys(), 0)

    def test_s05_replace_with_new_nonce(self):
        """5. Request 2 with a new nonce_A replaces the row; the nonce_A of request 1 is burned; a repeat of
        request 1 — NONCE_REPLAY; "Accept" for pair 1 — HardResetNotPending; for pair 2 — the issue."""
        self.hold(T0, b"h1")
        self.hold(T0 + MIN, b"h2", created_at=T0 + MIN)
        self.assertEqual([r[1] for r in self.pending()], [_nonce(b"h2")])
        self.assertTrue(self.bob.nonce_seen(IK_A, _nonce(b"h1")))
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h2")))
        d = self.handle(hr_req(T0, b"h1"), T0 + 2 * MIN)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NONCE_REPLAY))
        with self.assertRaises(pa.HardResetNotPending):
            self.confirm(IK_A, b"h1", T0 + 2 * MIN)
        self.assertIs(self.confirm(IK_A, b"h2", T0 + 2 * MIN).action, Action.ACCEPT)

    def test_s06_older_new_nonce_does_not_replace(self):
        """6 (decision 1, refined by Hard Reset item 4). A request with another nonce_A and a created_at not greater than that of the
        waiting state does not replace the row: DROP/HARD_RESET_SUPERSEDED, the row without changes, the nonce_A
        of the new request is not burned."""
        self.hold(T0 + MIN, b"new", created_at=T0 + MIN)
        before = self.pending()
        d = self.handle(hr_req(T0, b"old"), T0 + 2 * MIN)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.HARD_RESET_SUPERSEDED))
        self.assertEqual(self.pending(), before)
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"old")))
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"new")))

    def test_s07_same_packet_repeat_is_same_pending(self):
        """7. A repeat of the same packet while waiting: the row does not change (the same received_at_ms), one record in the list,
        not NONCE_REPLAY."""
        self.hold(T0)
        before = self.pending()
        self.hold(T0 + MIN)
        self.assertEqual(self.pending(), before)
        self.assertEqual(len(self.bob.list_pending_hard_reset(T0 + MIN)), 1)
        self.assertEqual(self.rows("nonce_cache"), [])


class Ttl(_Pair):
    def test_s08a_boundary_visible_and_confirmable(self):
        """8. At now = expires_at the record is visible and is confirmed."""
        self.hold()
        self.assertEqual(len(self.bob.list_pending_hard_reset(T0 + W)), 1)
        self.assertIs(self.confirm(IK_A, b"h1", T0 + W).action, Action.ACCEPT)

    def test_s08b_after_expiry(self):
        """8. At now = expires_at + 1: not visible; confirm — REPLY_STALE, the row is deleted,
        nothing is issued."""
        self.hold()
        self.assertEqual(self.bob.list_pending_hard_reset(T0 + W + 1), [])
        d = self.confirm(IK_A, b"h1", T0 + W + 1)
        self.assertEqual((d.action, d.reason), (Action.REPLY_STALE, Reason.EXPIRED))
        self.assertEqual(self.pending(), [])
        self.assertEqual(self.keys(), 0)
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h1")))
        with self.assertRaises(pa.HardResetNotPending):
            self.confirm(IK_A, b"h1", T0 + W + 2)

    def test_s08c_purge_and_stale_replay(self):
        """8. purge deletes the row (on equality it is kept); a repeat of the packet —
        ERR_STALE_REQUEST (REPLY_STALE)."""
        self.hold()
        self.assertEqual(self.bob.purge(T0 + W)["pending_hard_reset"], 0)
        self.assertEqual(self.bob.purge(T0 + W + 1)["pending_hard_reset"], 1)
        self.assertEqual(self.pending(), [])
        d = self.handle(hr_req(T0, b"h1"), T0 + W + 1)
        self.assertEqual((d.action, d.reason), (Action.REPLY_STALE, Reason.EXPIRED))
        self.assertEqual(self.pending(), [])

    def test_s09_clock_rollback(self):
        """9. Clock rollback: system_time going back does not extend the waiting state (now is by the floor), purge
        does not delete before the period."""
        self.hold()
        self.assertEqual(self.bob.purge(T0 - 10 * W)["pending_hard_reset"], 0)
        self.bob.advance(IK_A, T0 + W + 1)                 # the floor of the contact has gone past the period
        self.assertEqual(self.bob.list_pending_hard_reset(T0), [])   # the clocks went back — not visible
        d = self.confirm(IK_A, b"h1", T0)
        self.assertEqual((d.action, d.reason), (Action.REPLY_STALE, Reason.EXPIRED))
        self.hold(T0 + W + 2, b"h2", created_at=T0 + W)    # a new waiting state, period T0 + 2W
        self.bob.advance(IK_A, T0 + 2 * W)
        self.assertEqual(self.bob.purge(T0)["pending_hard_reset"], 0)        # equality
        self.assertEqual(len(self.bob.list_pending_hard_reset(T0)), 1)
        self.bob.advance(IK_A, T0 + 2 * W + 1)
        self.assertEqual(self.bob.purge(T0)["pending_hard_reset"], 1)        # now is by the floor


class CooldownAndStale(_Pair):
    def test_s10a_cooldown_on_entry(self):
        """10. A flag with an active cooldown: the waiting state
        is created, the reply is not ERR_RATE_LIMITED; a repeated flag overwrites it; the cooldown
        blocks only the issue (see test_s10b)."""
        self.assertIs(self.handle(req_bundle(T0, _nonce(b"p")), T0).action, Action.ACCEPT)
        d = self.handle(hr_req(T0 + MIN, b"h1"), T0 + MIN)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.HARD_RESET_UNCONFIRMED))
        self.assertNotEqual(d.reason, Reason.RATE_LIMITED)
        self.assertEqual([r[1] for r in self.pending()], [_nonce(b"h1")])
        d = self.handle(hr_req(T0 + 2 * MIN, b"h2"), T0 + 2 * MIN)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.HARD_RESET_UNCONFIRMED))
        self.assertEqual([r[1] for r in self.pending()], [_nonce(b"h2")])
        self.assertTrue(self.bob.nonce_seen(IK_A, _nonce(b"h1")))

    def test_s10b_cooldown_on_confirm(self):
        """10. The cooldown on confirmation: DROP/RATE_LIMITED with retry_after_s (only a timer
        for the person; ERR_RATE_LIMITED is not sent to Alice, decision 5); the waiting state remains;
        after the cooldown "Accept" issues. The cooldown is written directly: by decision 4 an ordinary
        issue removes the waiting state, so otherwise this state is obtained only by a race."""
        self.hold()
        self.bob_store.protocol_a_db().execute(
            "INSERT INTO bob_cooldown (ik_a, started_at_ms) VALUES (?, ?)", (IK_A, T0))
        d = self.confirm(IK_A, b"h1", T0 + MIN)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.RATE_LIMITED))
        self.assertIsInstance(d.packet, pa.RateLimited)
        self.assertEqual(d.packet.retry_after_s, 540)
        self.assertEqual(len(self.pending()), 1)
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h1")))
        self.assertEqual(self.keys(), 0)
        self.assertIs(self.confirm(IK_A, b"h1", T0 + COOLDOWN).action, Action.ACCEPT)
        self.assertEqual(self.pending(), [])

    def test_s11_stale_on_entry(self):
        """11. An expiry at the input — ERR_STALE_REQUEST, there is no waiting state."""
        d = self.handle(hr_req(T0 - W - 1, b"h1"), T0)
        self.assertEqual((d.action, d.reason), (Action.REPLY_STALE, Reason.EXPIRED))
        self.assertEqual(self.pending(), [])


class Failures(_Pair):
    def _assert_untouched(self):
        self.assertEqual(len(self.pending()), 1)
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h1")))
        self.assertEqual(self.rows("bob_cooldown"), [])
        self.assertEqual(self.keys(), 0)

    def test_s12_rollback_on_issue_failure(self):
        """12. A failure of the signer, a failure of put_prekey, cryptography unavailable, the signature
        check library unavailable — an exception; the waiting state remains in place, nonce_A is not burned,
        there is no cooldown and no keys; then a successful "Accept"."""
        self.hold()
        with mock.patch.object(ed25519_lib, "sign",
                               side_effect=ed25519_lib.Ed25519LibraryUnavailable("x")):
            with self.assertRaises(ed25519_lib.Ed25519LibraryUnavailable):
                self.confirm(IK_A, b"h1", T0 + 1)
        self._assert_untouched()

        real_put, calls = self.bob_store.put_prekey, {"n": 0}

        def failing_put(contact, key_id, priv, status=storage.STATUS_ACTIVE):
            calls["n"] += 1
            if calls["n"] == 50:
                raise OSError("disk full")
            return real_put(contact, key_id, priv, status)

        with mock.patch.object(self.bob_store, "put_prekey", failing_put):
            with self.assertRaises(OSError):
                self.confirm(IK_A, b"h1", T0 + 2)
        self._assert_untouched()

        with mock.patch.object(pb, "_x25519",
                               side_effect=ed25519_lib.Ed25519LibraryUnavailable("x")):
            with self.assertRaises(ed25519_lib.Ed25519LibraryUnavailable):
                self.confirm(IK_A, b"h1", T0 + 3)
        self._assert_untouched()

        with mock.patch.object(wv, "verify_req_bundle", side_effect=wv.LibraryError("x")):
            with self.assertRaises(wv.LibraryError):
                self.confirm(IK_A, b"h1", T0 + 4)
        self._assert_untouched()

        self.assertIs(self.confirm(IK_A, b"h1", T0 + 5).action, Action.ACCEPT)
        self.assertEqual(self.pending(), [])

    def test_s13_signature_rechecked_on_confirm(self):
        """13. A damaged request.
        (a) A direct write to the file (without the KEK) — with item 36 row_mac catches it: the store
        does not open (RowMacError). Before item 36 the same scenario reached BAD_SIGNATURE.
        (b) A row with a damaged request and a VALID row_mac (a write through the store — a code error
        or an attacker with the KEK): the second line is the repeated signature check on "Accept":
        DROP/BAD_SIGNATURE, nothing is issued, the row is deleted, the log event without identifiers."""
        self.hold()
        bad = bytearray(hr_req(T0, b"h1"))
        bad[-1] ^= 0x01
        self.bob_store.close()
        self.file_sql("UPDATE pending_hard_reset SET request = ?", (bytes(bad),))
        with self.assertRaises(storage.RowMacError):              # (a)
            storage.KeyStore.open(self.bob_path, self._secret)
        self.file_sql("UPDATE pending_hard_reset SET request = ?", (hr_req(T0, b"h1"),))
        self.reopen_bob()
        self.bob_store.pending_hard_reset_put(IK_A, _nonce(b"h1"), T0, T0, T0 + W,
                                              bytes(bad))        # (b) a valid row_mac
        self.reopen_bob()                                         # the opening passes
        with self.assertLogs("myrtana.protocol", "WARNING") as logs:
            d = self.confirm(IK_A, b"h1", T0 + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        self.assertEqual([r.getMessage() for r in logs.records], ["HARD_RESET_BAD_SIGNATURE"])
        self.assertEqual(self.pending(), [])
        self.assertEqual(self.keys(), 0)
        self.assertEqual(self.rows("bob_cooldown"), [])
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h1")))

    def test_s13b_substituted_foreign_request(self):
        """13 (addition). A planted row with a foreign signed packet (the signature by IK_M
        in the row of IK_A).
        (a) By direct SQL with the store open — with item 36 "Accept" refuses by row_mac
        (ik_a is part of row_mac), nothing is issued. Before item 36 — BAD_SIGNATURE; items
        36–43 — RowMacError; from item 44 — DROP/STORE_FAILED (the method returns the decision).
        (b) The same row with a valid row_mac (through the store) — BAD_SIGNATURE: the ik_a of the packet
        does not match the column."""
        self.hold(tag=b"m", seed=SEED_M, ik=IK_M)
        db = self.bob_store.protocol_a_db()
        db.execute("UPDATE pending_hard_reset SET ik_a = ? WHERE ik_a = ?", (IK_A, IK_M))
        d = self.confirm(IK_A, b"m", T0 + 1)                      # (a), item 44
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertEqual(self.keys(IK_A), 0)
        db.execute("UPDATE pending_hard_reset SET ik_a = ? WHERE ik_a = ?", (IK_M, IK_A))
        self.bob_store.pending_hard_reset_put(IK_A, _nonce(b"m"), T0, T0, T0 + W,
                                              hr_req(T0, b"m", SEED_M, IK_M))   # (b)
        d = self.confirm(IK_A, b"m", T0 + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        self.assertEqual(self.keys(IK_A), 0)

    def test_s14_contact_removed(self):
        """14. The contact was deleted before "Accept" — UNKNOWN_SENDER, no issue, the row is deleted."""
        self.hold()
        d = self.confirm(IK_A, b"h1", T0 + 1, known=_known(IK_M))
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.UNKNOWN_SENDER))
        self.assertEqual(self.keys(), 0)
        self.assertEqual(self.pending(), [])

    def test_confirm_after_nonce_burned_is_replay(self):
        """The flag removes only the check of the flag: a burned nonce_A — NONCE_REPLAY, the row
        is deleted (it can no longer be confirmed)."""
        self.hold()
        self.bob_store.protocol_a_db().execute(
            "INSERT INTO nonce_cache VALUES (?, ?, ?, ?)", (IK_A, _nonce(b"h1"), T0, T0 + W + D))
        d = self.confirm(IK_A, b"h1", T0 + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NONCE_REPLAY))
        self.assertEqual(self.pending(), [])
        self.assertEqual(self.keys(), 0)

    def test_confirm_argument_checks(self):
        with self.assertRaises(ValueError):
            self.issuer.confirm_hard_reset(IK_A[:31], _nonce(b"h1"), T0, self.known)
        with self.assertRaises(ValueError):
            self.issuer.confirm_hard_reset(IK_A, _nonce(b"h1")[:31], T0, self.known)
        with self.assertRaises(ValueError):
            self.issuer.confirm_hard_reset(IK_A, _nonce(b"h1"), -1, self.known)
        with self.assertRaises(pa.HardResetNotPending):
            self.confirm(IK_A, b"none", T0)


class AutomaticPathAndPersistence(_Pair):
    def test_s15_automatic_path_unchanged(self):
        """15. handle_req_bundle with the flag is never ACCEPT (a new one, a repeat, after a refusal);
        without the flag — the issue as before; bob_reserve without the flag parameter does not pass the flag."""
        for t, tag in ((T0, b"a"), (T0 + 1, b"a"), (T0 + 2, b"b")):
            self.assertIsNot(self.handle(hr_req(T0, tag), t).action, Action.ACCEPT)
        self.bob.reject_hard_reset(IK_A, _nonce(b"b"))
        self.assertIsNot(self.handle(hr_req(T0, b"b"), T0 + 3).action, Action.ACCEPT)
        self.assertEqual(self.keys(), 0)
        p = wv.verify_req_bundle(hr_req(T0, b"c"), IK_B)
        with self.bob_store.transaction():
            d = self.bob.bob_reserve(p, T0 + 4)
        self.assertEqual(d.reason, Reason.HARD_RESET_UNCONFIRMED)
        d = self.handle(req_bundle(T0, _nonce(b"plain")), T0 + 5)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(self.keys(), wire.KEY_COUNT)

    def test_s16_survives_restart(self):
        """16. The waiting state survives closing and opening of KeyStore; afterwards it is confirmed."""
        self.hold()
        self.reopen_bob()
        self.assertEqual(len(self.bob.list_pending_hard_reset(T0 + 1)), 1)
        self.assertIs(self.confirm(IK_A, b"h1", T0 + 1).action, Action.ACCEPT)

    def test_s17_contacts_independent(self):
        """17. Different contacts: the waiting states are independent, the overwrite of one does not touch the other."""
        self.hold(T0, b"a1")
        self.hold(T0 + 1, b"m1", seed=SEED_M, ik=IK_M)
        self.hold(T0 + 2, b"a2", created_at=T0 + 2)
        rows = {r[0]: r[1] for r in self.pending()}
        self.assertEqual(rows, {IK_A: _nonce(b"a2"), IK_M: _nonce(b"m1")})
        self.assertFalse(self.bob.nonce_seen(IK_M, _nonce(b"m1")))
        lst = self.bob.list_pending_hard_reset(T0 + 3)
        self.assertEqual([x.ik_a for x in lst], [IK_M, IK_A])          # by received_at_ms
        self.assertIs(self.confirm(IK_M, b"m1", T0 + 3).action, Action.ACCEPT)
        self.assertEqual([r[0] for r in self.pending()], [IK_A])
        self.assertEqual(self.keys(IK_A), 0)

    def test_s18_integrity_layer(self):
        """18 (item 36; it was a skip before the integrity layer). A substitution, deletion, rollback of a row of
        pending_hard_reset — a refusal of the operation and of the opening. In detail — the class Integrity36."""
        self.hold()
        db = self.bob_store.protocol_a_db()
        good = self.raw_pending()[0]
        db.execute("UPDATE pending_hard_reset SET nonce_a = ?", (_nonce(b"x"),))      # a substitution
        with self.assertRaises(storage.RowMacError):
            self.bob.list_pending_hard_reset(T0)
        db.execute("DELETE FROM pending_hard_reset")                                   # deletion
        with self.assertRaises(storage.RowMacError):
            self.bob.list_pending_hard_reset(T0)
        db.execute("INSERT INTO pending_hard_reset VALUES (?, ?, ?, ?, ?, ?, ?, ?)", good)
        self.assertEqual(len(self.bob.list_pending_hard_reset(T0)), 1)   # the initial state
        self.hold(T0 + 1, b"h2", created_at=T0 + 1)                       # a replacement, ver = 2
        db.execute("DELETE FROM pending_hard_reset")
        db.execute("INSERT INTO pending_hard_reset VALUES (?, ?, ?, ?, ?, ?, ?, ?)", good)
        with self.assertRaises(storage.RowMacError):                      # a rollback of the row
            self.bob.list_pending_hard_reset(T0 + 1)
        self.bob_store.close()
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.bob_path, self._secret)


class Decision4PlainRequest(_Pair):
    def test_plain_request_issues_and_clears_pending(self):
        """Decision 4: an ordinary REQ_BUNDLE without the flag while a waiting state is live — the issue as
        usual, the waiting state is deleted in the same transaction; its nonce_A is burned (the implementer's decision),
        a repeat of the flagged packet — NONCE_REPLAY."""
        self.hold()
        d = self.handle(req_bundle(T0 + 1, _nonce(b"plain")), T0 + 1)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(self.pending(), [])
        self.assertTrue(self.bob.nonce_seen(IK_A, _nonce(b"h1")))
        d = self.handle(hr_req(T0, b"h1"), T0 + COOLDOWN + 2)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NONCE_REPLAY))
        with self.assertRaises(pa.HardResetNotPending):
            self.confirm(IK_A, b"h1", T0 + COOLDOWN + 3)

    def test_plain_issue_failure_keeps_pending(self):
        """A failure of the ordinary issue rolls back the deletion of the waiting state too."""
        self.hold()
        with mock.patch.object(ed25519_lib, "sign",
                               side_effect=ed25519_lib.Ed25519LibraryUnavailable("x")):
            with self.assertRaises(ed25519_lib.Ed25519LibraryUnavailable):
                self.handle(req_bundle(T0 + 1, _nonce(b"plain")), T0 + 1)
        self.assertEqual(len(self.pending()), 1)
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h1")))


class SecurityLog(_Pair):
    def test_log_records_carry_no_identifiers(self):
        """Decision 8: the log records contain no IK, nonce_A and no packet content."""
        self.hold(T0, b"a")
        self.hold(T0, b"m", seed=SEED_M, ik=IK_M)
        with self.assertLogs("myrtana.protocol", "WARNING") as logs:
            self.bob.reject_hard_reset(IK_M, _nonce(b"m"))
            self.confirm(IK_A, b"a", T0 + 1)
        text = "\n".join(logs.output)
        for secret in (IK_A, IK_M, _nonce(b"a"), _nonce(b"m")):
            self.assertNotIn(secret.hex(), text)
            self.assertNotIn(repr(secret), text)
        self.assertEqual([r.getMessage() for r in logs.records],
                         ["HARD_RESET_REJECTED", "HARD_RESET_CONFIRMED"])


# ============================================================ item 36: MAC of pending_hard_reset

TAG = b"pending_hard_reset"


def _expected_row_mac(key, row):
    """row_mac per integrity-layer-v1.md, section 1 — assembled in the test independently of storage."""
    ik, nonce, created, received, expires, request, ver = row[:7]
    body = (b"myrtana-v2-row" + b"\x02" + bytes([len(TAG)]) + TAG + ver.to_bytes(8, "big")
            + ik + nonce + created.to_bytes(8, "big", signed=True)
            + received.to_bytes(8, "big", signed=True)
            + expires.to_bytes(8, "big", signed=True) + request)
    return hmac.new(key, body, hashlib.sha256).digest()


def _expected_state_mac(key, rows):
    """state_mac per section 3: the rows in ascending order of the primary key (ik_a), byte by byte."""
    rows = sorted(rows, key=lambda r: r[0])
    body = (b"myrtana-v2-state" + b"\x02" + bytes([len(TAG)]) + TAG
            + len(rows).to_bytes(8, "big") + b"".join(r[7] for r in rows))
    return hmac.new(key, body, hashlib.sha256).digest()


class Integrity36(_Pair):
    """Item 36 (35a-fix): row_mac and state_mac of the table pending_hard_reset in format 2."""

    def key(self):
        return bytes(self.bob_store._integrity_mac_key)

    def state(self):
        (value,) = self.bob_store.protocol_a_db().execute(
            "SELECT value FROM meta WHERE name = 'state_mac.pending_hard_reset'").fetchone()
        return value

    def assert_untouched_after_refusal(self, before_raw):
        """A refusal without a change of state: the rows are as they were, nonce_A and the cooldown are not written."""
        self.assertEqual(self.raw_pending(), before_raw)
        self.assertEqual(self.rows("nonce_cache"), [])
        self.assertEqual(self.rows("bob_cooldown"), [])
        self.assertEqual(self.keys(), 0)

    # ---------------------------------------------------------------- formula

    def test_key_and_formulas(self):
        """INTEGRITY_MAC_KEY = HKDF-Expand(PRK_mac, "integrity-mac-v2", 32), differs from
        STATUS_MAC_KEY; row_mac and state_mac (an empty table, one and two rows) match the
        independent assembly by the document; the state_mac of the empty table is written at create()."""
        from derive import hkdf_expand, hkdf_extract
        kek = bytes(self.bob_store._kek)
        key = hkdf_expand(hkdf_extract(b"myrtana-v2-keystore-mac-v1", kek),
                          b"integrity-mac-v2", 32)
        self.assertEqual(self.key(), key)
        self.assertNotEqual(key, bytes(self.bob_store._status_mac_key))
        self.assertEqual(self.state(), _expected_state_mac(key, []))
        self.hold()
        (row,) = self.raw_pending()
        self.assertEqual(row[6], 1)                                       # ver on insertion
        self.assertEqual(row[7], _expected_row_mac(key, row))
        self.assertEqual(self.state(), _expected_state_mac(key, [row]))
        self.hold(T0 + 1, b"m", seed=SEED_M, ik=IK_M)
        rows = self.raw_pending()
        self.assertEqual(self.state(), _expected_state_mac(key, rows))
        for r in rows:
            self.assertEqual(r[7], _expected_row_mac(key, r))

    def test_ver_increments_on_replace(self):
        """A replacement of the waiting state by a new nonce_A — the same row, ver + 1, a new row_mac; a repeat of the same
        packet does not touch the row."""
        self.hold()
        self.hold(T0 + 1)                                                 # the same packet
        self.assertEqual(self.raw_pending()[0][6], 1)
        self.hold(T0 + 2, b"h2", created_at=T0 + 2)
        (row,) = self.raw_pending()
        self.assertEqual((row[1], row[6]), (_nonce(b"h2"), 2))
        self.assertEqual(row[7], _expected_row_mac(self.key(), row))

    # ---------------------------------------------------------------- a substitution of a row

    def test_substituted_column_in_file_refuses_open(self):
        """A substitution of any column by direct SQL in the file (without the KEK) — KeyStore.open: RowMacError."""
        self.hold()
        (good,) = self.raw_pending()
        self.bob_store.close()
        changes = {
            "ik_a": IK_M, "nonce_a": _nonce(b"x"), "created_at_ms": T0 - 1,
            "received_at_ms": T0 + 1, "expires_at_ms": T0 + 10 * W,
            "request": hr_req(T0, b"x"), "ver": 2, "row_mac": bytes(32),
        }
        for col, value in changes.items():
            with self.subTest(col=col):
                self.file_sql(f"UPDATE pending_hard_reset SET {col} = ?", (value,))
                with self.assertRaises(storage.RowMacError):
                    storage.KeyStore.open(self.bob_path, self._secret)
                self.file_sql("DELETE FROM pending_hard_reset")
                self.file_sql("INSERT INTO pending_hard_reset VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                              good)
        self.reopen_bob()                                                 # the original — it opens
        self.assertEqual(len(self.bob.list_pending_hard_reset(T0)), 1)

    def test_substituted_nonce_at_runtime_refuses_every_operation(self):
        """A substitution of nonce_a by direct SQL with the store open: the list, "Reject", purge,
        the ordinary issue — RowMacError; the network path of Hard Reset (hold) and "Accept" (item 44) —
        DROP STORE_FAILED. In all cases the waiting state does not change, nonce_A is not burned, there is no cooldown and no
        keys. (The floor of the contact moves check_req_bundle before hold — as before item 36.)"""
        self.hold()
        db = self.bob_store.protocol_a_db()
        db.execute("UPDATE pending_hard_reset SET nonce_a = ?", (_nonce(b"x"),))
        before = self.raw_pending()
        with self.assertRaises(storage.RowMacError):
            self.bob.list_pending_hard_reset(T0)
        d = self.confirm(IK_A, b"x", T0 + 1)                              # item 44
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        with self.assertRaises(storage.RowMacError):
            self.bob.reject_hard_reset(IK_A, _nonce(b"x"))
        with self.assertRaises(storage.RowMacError):
            self.bob.purge(T0 + 10 * W)
        d = self.handle(hr_req(T0 + 5, b"h2"), T0 + 5)                    # the network path
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        with self.assertRaises(storage.RowMacError):                      # the ordinary issue
            self.handle(req_bundle(T0 + 6, _nonce(b"plain")), T0 + 6)
        self.assert_untouched_after_refusal(before)

    def test_substituted_request_in_open_store(self):
        """A substitution of the request by direct SQL with the store open — "Accept": a refusal by row_mac before
        the signature check (from item 44 — DROP/STORE_FAILED instead of RowMacError); the row is not
        deleted."""
        self.hold()
        bad = bytearray(hr_req(T0, b"h1"))
        bad[-1] ^= 0x01
        self.bob_store.protocol_a_db().execute(
            "UPDATE pending_hard_reset SET request = ?", (bytes(bad),))
        before = self.raw_pending()
        d = self.confirm(IK_A, b"h1", T0 + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assert_untouched_after_refusal(before)

    # ---------------------------------------------------------------- deletion and insertion

    def test_deleted_row_detected_by_state_mac(self):
        """A deletion of a row by direct SQL: there is nothing to check in row_mac, the state_mac does not match —
        the next operation refuses (the list, "Accept" — STORE_FAILED from item 44,
        "Reject", purge, hold — STORE_FAILED, the ordinary issue), the opening — RowMacError."""
        self.hold()
        db = self.bob_store.protocol_a_db()
        db.execute("DELETE FROM pending_hard_reset")
        with self.assertRaises(storage.RowMacError):
            self.bob.list_pending_hard_reset(T0)
        d = self.confirm(IK_A, b"h1", T0 + 1)                            # "no record" — we do not trust it
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        with self.assertRaises(storage.RowMacError):
            self.bob.reject_hard_reset(IK_A, _nonce(b"h1"))
        with self.assertRaises(storage.RowMacError):
            self.bob.purge(T0)
        d = self.handle(hr_req(T0 + 2, b"h2"), T0 + 2)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        with self.assertRaises(storage.RowMacError):
            self.handle(req_bundle(T0 + 3, _nonce(b"plain")), T0 + 3)
        self.assert_untouched_after_refusal([])
        self.bob_store.close()
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.bob_path, self._secret)

    def test_inserted_row_detected(self):
        """An insertion of a row by direct SQL (a copy of a foreign row under another ik_a; a row with a valid
        row_mac, moved from another database with the same password, also does not pass state_mac) —
        RowMacError."""
        self.hold()
        (good,) = self.raw_pending()
        db = self.bob_store.protocol_a_db()
        db.execute("INSERT INTO pending_hard_reset VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                   (IK_M,) + good[1:])
        with self.assertRaises(storage.RowMacError):
            self.bob.list_pending_hard_reset(T0)
        db.execute("DELETE FROM pending_hard_reset WHERE ik_a = ?", (IK_M,))
        self.assertEqual(len(self.bob.list_pending_hard_reset(T0)), 1)

    # ---------------------------------------------------------------- rollback

    def test_row_rollback_to_previous_pair_detected(self):
        """A rollback of the row to the previous valid pair (ver 1, row_mac 1) after the replacement (ver 2):
        row_mac matches, state_mac does not — a refusal of the operation and of the opening."""
        self.hold()
        (old,) = self.raw_pending()
        self.hold(T0 + 1, b"h2", created_at=T0 + 1)
        self.assertEqual(self.raw_pending()[0][6], 2)
        db = self.bob_store.protocol_a_db()
        db.execute("UPDATE pending_hard_reset SET nonce_a = ?, created_at_ms = ?,"
                   " received_at_ms = ?, expires_at_ms = ?, request = ?, ver = ?, row_mac = ?",
                   old[1:])
        self.assertEqual(old[7], _expected_row_mac(self.key(), old))    # the pair itself is valid
        d = self.confirm(IK_A, b"h1", T0 + 2)                            # item 44: the decision
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertEqual(self.keys(), 0)
        self.bob_store.close()
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.bob_path, self._secret)

    def test_rejected_row_resurrected_detected(self):
        """A rollback of the row after "Reject": the return of the deleted row with its previous row_mac —
        state_mac (n = 0) does not match; "Accept" on the resurrected row — DROP/STORE_FAILED
        (before item 44 — RowMacError), the list — RowMacError."""
        self.hold()
        (old,) = self.raw_pending()
        self.assertIs(self.bob.reject_hard_reset(IK_A, _nonce(b"h1")), True)
        self.bob_store.protocol_a_db().execute(
            "INSERT INTO pending_hard_reset VALUES (?, ?, ?, ?, ?, ?, ?, ?)", old)
        d = self.confirm(IK_A, b"h1", T0 + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        with self.assertRaises(storage.RowMacError):
            self.bob.list_pending_hard_reset(T0 + 1)

    def test_table_rollback_with_state_mac_is_accepted_risk(self):
        """ACCEPTED RISK (before db_mac, integrity-layer-v1.md, section 3; the global format 2 is
        not introduced). A rollback of the whole table together with the meta row
        state_mac.pending_hard_reset to a consistent previous snapshot without the KEK is NOT
        detected: the opening passes, the rejected waiting state is in the list again. A repeated issue on it still does not pass
        while nonce_cache is intact (nonce_A is burned on the refusal) — but nonce_cache has no MAC either. The test records the risk:
        when db_mac appears, the waiting state must change to a refusal of the opening."""
        self.hold()
        (old,) = self.raw_pending()
        old_state = self.state()
        self.assertIs(self.bob.reject_hard_reset(IK_A, _nonce(b"h1")), True)
        self.bob_store.close()
        self.file_sql("INSERT INTO pending_hard_reset VALUES (?, ?, ?, ?, ?, ?, ?, ?)", old)
        self.file_sql("UPDATE meta SET value = ? WHERE name = 'state_mac.pending_hard_reset'",
                      (old_state,))
        self.reopen_bob()                                                 # not detected
        self.assertEqual(len(self.bob.list_pending_hard_reset(T0 + 1)), 1)
        d = self.confirm(IK_A, b"h1", T0 + 1)                             # the second line
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NONCE_REPLAY))
        self.assertEqual(self.keys(), 0)

    # ---------------------------------------------------------------- opening and transfer

    def test_open_passes_after_normal_operations(self):
        """KeyStore.open passes after each normal operation: the waiting state, a repeat, a replacement,
        a second contact, a refusal, "Accept", the ordinary issue with the removal of the waiting state, purge; the state_mac
        each time matches the independent assembly."""
        steps = [
            lambda: self.hold(),
            lambda: self.hold(T0 + 1),
            lambda: self.hold(T0 + 2, b"h2", created_at=T0 + 2),
            lambda: self.hold(T0 + 3, b"m1", seed=SEED_M, ik=IK_M),
            lambda: self.bob.reject_hard_reset(IK_M, _nonce(b"m1")),
            lambda: self.hold(T0 + 4, b"m2", created_at=T0 + 4, seed=SEED_M, ik=IK_M),
            lambda: self.confirm(IK_M, b"m2", T0 + 5),
            lambda: self.handle(req_bundle(T0 + 6, _nonce(b"plain")), T0 + 6),
            lambda: self.hold(T0 + COOLDOWN + 7, b"h3", created_at=T0 + COOLDOWN + 7),
            lambda: self.bob.purge(T0 + 3 * W),
        ]
        for i, step in enumerate(steps):
            with self.subTest(step=i):
                step()
                self.assertEqual(self.state(),
                                 _expected_state_mac(self.key(), self.raw_pending()))
                self.reopen_bob()
        self.assertEqual(self.pending(), [])                              # purge removed h3

    def test_missing_meta_state_row_refuses_open(self):
        """There is no meta row state_mac.pending_hard_reset (a database before item 36, or a deletion) —
        a refusal of the opening (variant A, there is no transfer)."""
        self.bob_store.close()
        self.file_sql("DELETE FROM meta WHERE name = 'state_mac.pending_hard_reset'")
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.bob_path, self._secret)

    def test_pre36_table_layout_refuses_open(self):
        """The table pending_hard_reset in the layout of 35a (without ver and row_mac) — CorruptedStoreError
        on opening: a transfer is not supported (variant A)."""
        self.bob_store.close()
        self.file_sql("DROP TABLE pending_hard_reset")
        self.file_sql(
            "CREATE TABLE pending_hard_reset (ik_a BLOB PRIMARY KEY, nonce_a BLOB NOT NULL,"
            " created_at_ms INTEGER NOT NULL, received_at_ms INTEGER NOT NULL,"
            " expires_at_ms INTEGER NOT NULL, request BLOB NOT NULL) WITHOUT ROWID")
        with self.assertRaises(storage.CorruptedStoreError):
            storage.KeyStore.open(self.bob_path, self._secret)

    def test_meta_format_version_unchanged(self):
        """The global transition of the integrity layer is not done: meta.format_version of the file
        is FORMAT_VERSION (2, the wrapper type tag of key-domains.md F1, not the integrity layer);
        INTEGRITY_FORMAT_VERSION 2 enters only the MAC of pending_hard_reset."""
        (value,) = self.bob_store.protocol_a_db().execute(
            "SELECT value FROM meta WHERE name = 'format_version'").fetchone()
        self.assertEqual(value, bytes([storage.FORMAT_VERSION]))
        self.assertEqual(storage.FORMAT_VERSION, 2)
        self.assertEqual(storage.INTEGRITY_FORMAT_VERSION, 2)


if __name__ == "__main__":
    unittest.main()
