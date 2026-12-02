"""Item 46: the security event on a damaged row in the ordinary issue of a bundle and
CorruptedStoreError in hard_reset_prepare.

(a) BobIssuer._issue: storage.RowMacError (the row pending_hard_reset in bob_reserve, the row
    prekeys at the issue) — after the rollback exactly one event by table, the exception
    goes to the caller (handle_req_bundle). "Accept" (confirm_hard_reset) — still one event
    (not two) and DROP STORE_FAILED.
(b) ProtocolA.hard_reset_prepare: storage.CorruptedStoreError — DROP STORE_FAILED and one
    event STORE_INTEGRITY_FAILED (the handler is common with hold_hard_reset); the waiting state in place.
    HardResetNotPending and wire_verify.LibraryError — an exception, without an event.

In all records — only the code: neither the IK, nor the Key_ID, nor the nonce, nor the mark, nor the blob, nor the text of the exception.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_46 -v
"""

import unittest

import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)
from unittest import mock

import protocol_a as pa
import storage
import wire_verify as wv
from protocol_a import Action, Reason
from test_b2_43 import LOGGER, _EventAsserts
from test_hard_reset import COOLDOWN, _Pair, hr_req
from test_protocol_a import IK_A, IK_B, T0, _nonce, req_bundle

PHR = "STORE_INTEGRITY_PENDING_HARD_RESET"
PREKEYS = "STORE_INTEGRITY_PREKEYS"


# ============================================================ (a) the ordinary issue of a bundle

class PlainIssueEvent(_EventAsserts, _Pair):
    def _prekey_rows(self):
        return self.rows("prekeys")

    def _issue_then_corrupt_prekeys(self):
        """The previous bundle, then a substitution of ver of the rows of prekeys by direct SQL (without the KEK)."""
        first = self.handle(req_bundle(T0, _nonce(b"plain1")), T0)
        self.assertIs(first.action, Action.ACCEPT)
        db = self.bob_store.protocol_a_db()
        (blob,) = db.execute("SELECT ciphertext FROM prekeys LIMIT 1").fetchone()
        db.execute("UPDATE prekeys SET ver = 9")
        return first, blob

    def test_corrupted_prekeys_raises_with_one_event(self):
        first, blob = self._issue_then_corrupt_prekeys()
        before = self._prekey_rows()
        cooldown_before = self.rows("bob_cooldown")
        t = T0 + COOLDOWN + 1
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.RowMacError) as ctx:
                self.handle(req_bundle(t, _nonce(b"plain2")), t)
        self.assertEqual(ctx.exception.table, storage.TABLE_PREKEYS)
        forbidden = [IK_A, IK_B, _nonce(b"plain1"), _nonce(b"plain2"), t,
                     *first.packet.key_ids[:5], blob, str(ctx.exception)]
        self.assert_single_event(logs, PREKEYS, forbidden)
        # a rollback: the rows of prekeys, the cooldown and nonce_A did not change
        self.assertEqual(self._prekey_rows(), before)
        self.assertEqual(self.rows("bob_cooldown"), cooldown_before)
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"plain2")))

    def test_corrupted_pending_raises_with_one_event(self):
        self.hold()
        (row,) = self.raw_pending()
        self.bob_store.protocol_a_db().execute(
            "UPDATE pending_hard_reset SET nonce_a = ?", (_nonce(b"x"),))
        before = self.raw_pending()
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.RowMacError) as ctx:
                self.handle(req_bundle(T0 + 1, _nonce(b"plain")), T0 + 1)
        self.assertEqual(ctx.exception.table, storage.TABLE_PENDING_HARD_RESET)
        self.assert_single_event(logs, PHR,
                                 [IK_A, IK_B, _nonce(b"h1"), _nonce(b"x"), _nonce(b"plain"),
                                  row[2], row[3], row[4], row[5], row[7],
                                  str(ctx.exception)])
        self.assertEqual(self.raw_pending(), before)
        self.assertEqual(self.keys(), 0)
        self.assertEqual(self.rows("bob_cooldown"), [])
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"plain")))

    def test_unknown_table_logs_generic_code(self):
        with mock.patch.object(storage.KeyStore, "list_key_ids",
                               side_effect=storage.RowMacError("row MAC does not match")):
            with self.assertLogs(LOGGER, "WARNING") as logs:
                with self.assertRaises(storage.RowMacError):
                    self.handle(req_bundle(T0, _nonce(b"plain")), T0)
        self.assert_single_event(logs, pa.STORE_INTEGRITY_FAILED, [IK_A, _nonce(b"plain")])

    def test_other_issue_failure_logs_nothing(self):
        """A write failure not related to the MAC (StorageError) — an exception without an event."""
        with mock.patch.object(storage.KeyStore, "put_prekey",
                               side_effect=storage.StorageError("x")):
            with self.assertNoLogs(LOGGER, "WARNING"):
                with self.assertRaises(storage.StorageError):
                    self.handle(req_bundle(T0, _nonce(b"plain")), T0)
        self.assertEqual(self.keys(), 0)

    def test_normal_issue_logs_nothing(self):
        with self.assertNoLogs(LOGGER, "WARNING"):
            self.hold()                                                  # the waiting state is there
            d = self.handle(req_bundle(T0 + 1, _nonce(b"plain1")), T0 + 1)   # removes the waiting state
            self.assertIs(d.action, Action.ACCEPT)
            self.assertEqual(self.pending(), [])
            t = T0 + COOLDOWN + 2
            d = self.handle(req_bundle(t, _nonce(b"plain2")), t)        # the previous → DEPRECATED
            self.assertIs(d.action, Action.ACCEPT)
        self.assertEqual(self.keys(status=storage.STATUS_DEPRECATED), 100)


class ConfirmStillOneEvent(_EventAsserts, _Pair):
    def test_confirm_corrupted_prekeys_one_event(self):
        first = self.handle(req_bundle(T0, _nonce(b"plain")), T0)
        self.assertIs(first.action, Action.ACCEPT)
        t = T0 + COOLDOWN + 1
        self.hold(t, created_at=t)
        self.bob_store.protocol_a_db().execute("UPDATE prekeys SET ver = 9")
        before = self.raw_pending()
        with self.assertLogs(LOGGER, "WARNING") as logs:
            d = self.confirm(IK_A, b"h1", t + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assert_single_event(logs, PREKEYS,
                                 [IK_A, IK_B, _nonce(b"h1"), before[0][5], before[0][7],
                                  *first.packet.key_ids[:5]])
        self.assertEqual(self.raw_pending(), before)
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h1")))

    def test_confirm_pending_corrupted_inside_issue_one_event(self):
        """The waiting row is intact on hard_reset_prepare and damaged for deletion in bob_reserve:
        RowMacError in _issue — one event PHR (not two), DROP STORE_FAILED."""
        self.hold()
        before = self.raw_pending()
        real_reserve = pa.ProtocolA.bob_reserve

        def corrupt_then_reserve(node, p, system_time, **kw):
            # the same connection, without executescript (protocol_a_db makes a COMMIT)
            node._store._db().execute("UPDATE pending_hard_reset SET ver = 7")
            return real_reserve(node, p, system_time, **kw)

        with mock.patch.object(pa.ProtocolA, "bob_reserve", corrupt_then_reserve):
            with self.assertLogs(LOGGER, "WARNING") as logs:
                d = self.confirm(IK_A, b"h1", T0 + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assert_single_event(logs, PHR, [IK_A, IK_B, _nonce(b"h1"), before[0][5],
                                             before[0][7]])
        # the UPDATE inside the transaction of the issue was rolled back together with it — the waiting state as it was
        self.assertEqual(self.raw_pending(), before)
        self.assertEqual(self.keys(), 0)
        self.assertEqual(self.rows("bob_cooldown"), [])
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h1")))


# ============================================================ (b) CorruptedStoreError in hard_reset_prepare

class PrepareCorruptedStore(_EventAsserts, _Pair):
    """A substitution of the layout on an open store (an attacker with access to the file, without the KEK):
    pending_hard_reset_get on the call gets sqlite3.OperationalError → CorruptedStoreError.
    meta.format_version is not read on the call (only on opening), so the substitution is through
    the layout of the waiting table and of the table meta."""

    LAYOUTS = (
        ("pending_layout",
         "ALTER TABLE pending_hard_reset RENAME COLUMN row_mac TO row_mac_x",
         "ALTER TABLE pending_hard_reset RENAME COLUMN row_mac_x TO row_mac"),
        ("meta_layout",
         "ALTER TABLE meta RENAME TO meta_x",
         "ALTER TABLE meta_x RENAME TO meta"),
    )

    def test_corrupted_store_drops_with_one_event(self):
        self.hold()
        before = self.raw_pending()
        db = self.bob_store.protocol_a_db()
        for name, spoil, restore in self.LAYOUTS:
            with self.subTest(layout=name):
                db.execute(spoil)
                try:
                    with mock.patch.object(pa, "_drop_store_integrity",
                                           wraps=pa._drop_store_integrity) as h:
                        with self.assertLogs(LOGGER, "WARNING") as logs:
                            d = self.bob.hard_reset_prepare(IK_A, _nonce(b"h1"), T0 + 1,
                                                            self.known)
                    self.assertIsInstance(h.call_args.args[0], storage.CorruptedStoreError)
                    self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
                    self.assert_single_event(
                        logs, pa.STORE_INTEGRITY_FAILED,
                        [IK_A, IK_B, _nonce(b"h1"), before[0][5], before[0][7]])
                    text = "\n".join(logs.output)
                    for phrase in ("pending_hard_reset", "metadat", "sqlite", "row_mac_x",
                                   "Corrupted"):
                        self.assertNotIn(phrase, text)
                    # "Accept" by the same path — DROP STORE_FAILED, one event, no issue
                    with self.assertLogs(LOGGER, "WARNING") as logs:
                        d = self.confirm(IK_A, b"h1", T0 + 1)
                    self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
                    self.assert_single_event(logs, pa.STORE_INTEGRITY_FAILED, [IK_A, IK_B])
                finally:
                    db.execute(restore)
                self.assertEqual(self.raw_pending(), before)          # the waiting state is in place
                self.assertEqual(self.keys(), 0)
                self.assertEqual(self.rows("bob_cooldown"), [])
                self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h1")))
        # the layout is restored — the same waiting state is confirmed in the normal way
        with self.assertLogs(LOGGER, "WARNING") as logs:
            d = self.confirm(IK_A, b"h1", T0 + 2)
        self.assertIs(d.action, Action.ACCEPT)
        self.assertEqual([r.getMessage() for r in logs.records], ["HARD_RESET_CONFIRMED"])

    def test_hold_hard_reset_same_handler(self):
        """hold_hard_reset (the network path) with the same substitution — the same result and the same
        event: there is no discrepancy with hard_reset_prepare."""
        self.hold()
        before = self.raw_pending()
        db = self.bob_store.protocol_a_db()
        db.execute(self.LAYOUTS[0][1])
        try:
            with self.assertLogs(LOGGER, "WARNING") as logs:
                d = self.handle(hr_req(T0 + 5, b"h2"), T0 + 5)
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
            self.assert_single_event(logs, pa.STORE_INTEGRITY_FAILED,
                                     [IK_A, IK_B, _nonce(b"h1"), _nonce(b"h2")])
        finally:
            db.execute(self.LAYOUTS[0][2])
        self.assertEqual(self.raw_pending(), before)
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h1")))

    def test_row_mac_error_unchanged(self):
        """RowMacError in hard_reset_prepare — as in item 44: the code by table."""
        self.hold()
        self.bob_store.protocol_a_db().execute(
            "UPDATE pending_hard_reset SET nonce_a = ?", (_nonce(b"x"),))
        with self.assertLogs(LOGGER, "WARNING") as logs:
            d = self.bob.hard_reset_prepare(IK_A, _nonce(b"x"), T0 + 1, self.known)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assert_single_event(logs, PHR, [IK_A, _nonce(b"x"), _nonce(b"h1")])

    def test_not_pending_and_library_error_without_event(self):
        self.hold()
        before = self.raw_pending()
        with self.assertNoLogs(LOGGER, "WARNING"):
            with self.assertRaises(pa.HardResetNotPending):
                self.bob.hard_reset_prepare(IK_A, _nonce(b"other"), T0 + 1, self.known)
            with mock.patch.object(wv, "verify_req_bundle", side_effect=wv.LibraryError("x")):
                with self.assertRaises(wv.LibraryError):
                    self.bob.hard_reset_prepare(IK_A, _nonce(b"h1"), T0 + 1, self.known)
            d = self.bob.hard_reset_prepare(IK_A, _nonce(b"h1"), T0 + 1, self.known)
            self.assertIs(d.action, Action.ACCEPT)
        self.assertEqual(self.raw_pending(), before)

    def test_integrity_code_helper_unchanged(self):
        """_store_integrity_code still gives None for CorruptedStoreError (the test of item 43);
        the common handler gives STORE_INTEGRITY_FAILED."""
        self.assertIsNone(pa._store_integrity_code(storage.CorruptedStoreError("x")))
        with self.assertLogs(LOGGER, "WARNING") as logs:
            d = pa._drop_store_integrity(storage.CorruptedStoreError("metadata cannot be read"))
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assert_single_event(logs, pa.STORE_INTEGRITY_FAILED, [])


if __name__ == "__main__":
    unittest.main()
