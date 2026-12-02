"""Item 49: the events on the paths without a decision and the wrapper of the layout errors in storage.py.

(a) ProtocolA.list_pending_hard_reset, reject_hard_reset, purge (the block pending_hard_reset) and
    protocol_b1b.BobIssuer._issue (the ordinary handle_req_bundle and confirm_hard_reset):
    storage.CorruptedStoreError gives exactly one event STORE_INTEGRITY_* in "myrtana.protocol"
    (the table is unknown — STORE_INTEGRITY_FAILED). The behaviour as accepted: the list, bool,
    the dictionary and the ordinary issue — the exception remains with the caller; confirm_hard_reset
    (it returns a Decision) — DROP STORE_FAILED without a second event.
(b) storage.KeyStore: sqlite3.OperationalError caused by a damaged layout (a renamed column, a vanished table) —
    CorruptedStoreError (the original error in __cause__);
    sqlite3.IntegrityError (a violation of CHECK) and OperationalError without a layout mark
    ("database is locked") — unchanged.

The substitution of the layout — on an open store through the same connection (an attacker with access to the file,
without the KEK), as in test_b2_46/test_b2_47; after the check the layout is restored.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_49 -v
"""

import os
import sqlite3
import tempfile
import unittest

import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)
from unittest import mock

import protocol_a as pa
import storage
import wire
from protocol_a import Action, Reason
from test_b2_43 import LOGGER, _EventAsserts
from test_hard_reset import COOLDOWN, _Pair
from test_protocol_a import IK_A, IK_B, T0, W, D, _nonce, req_bundle

FAILED = pa.STORE_INTEGRITY_FAILED
PHR_SPOIL = ("ALTER TABLE pending_hard_reset RENAME COLUMN row_mac TO row_mac_x",
             "ALTER TABLE pending_hard_reset RENAME COLUMN row_mac_x TO row_mac")
PREKEYS_SPOIL = ("ALTER TABLE prekeys RENAME COLUMN status TO status_x",
                 "ALTER TABLE prekeys RENAME COLUMN status_x TO status")
# the names of the tables and columns, the text of CorruptedStoreError and sqlite3 — they must not be in the record
PHRASES = ("pending_hard_reset", "prekeys", "row_mac_x", "status_x", "sqlite", "Corrupted",
           "layout", "no such", "Traceback")


# ============================================================ (a) the paths without an event before item 49

class _Layout(_EventAsserts, _Pair):
    """Common: the substitution of the layout, the interception of the exception in the handler of the event, one record."""

    def spoil(self, pair):
        spoil, restore = pair
        db = self.bob_store.protocol_a_db()
        db.execute(spoil)
        state = {"restored": False}

        def restore_once():
            if not state["restored"]:
                state["restored"] = True
                db.execute(restore)
        self.addCleanup(restore_once)
        return restore_once

    def run_raises(self, call, forbidden, code=FAILED):
        """A call with the exception CorruptedStoreError; one event; the handler is common."""
        with mock.patch.object(pa, "_store_integrity_raise_event",
                               wraps=pa._store_integrity_raise_event) as h:
            with self.assertLogs(LOGGER, "WARNING") as logs:
                with self.assertRaises(storage.CorruptedStoreError) as ctx:
                    call()
        self.assertEqual(h.call_count, 1)
        self.assertIs(h.call_args.args[0], ctx.exception)
        self.assert_single_event(logs, code, forbidden + [str(ctx.exception)])
        self._no_phrases(logs)
        return ctx.exception

    def _no_phrases(self, logs):
        text = "\n".join(logs.output)
        for phrase in PHRASES:
            self.assertNotIn(phrase, text)


class ListPendingLayout(_Layout):
    def test_list_raises_with_one_event(self):
        self.hold()
        before = self.raw_pending()
        restore = self.spoil(PHR_SPOIL)
        self.run_raises(lambda: self.bob.list_pending_hard_reset(T0 + 1),
                        [IK_A, IK_B, _nonce(b"h1"), before[0][5], before[0][7]])
        restore()
        self.assertEqual(self.raw_pending(), before)
        with self.assertNoLogs(LOGGER, "WARNING"):
            self.assertEqual(len(self.bob.list_pending_hard_reset(T0 + 1)), 1)


class RejectLayout(_Layout):
    def test_reject_raises_with_one_event_and_rolls_back(self):
        self.hold()
        before = self.raw_pending()
        restore = self.spoil(PHR_SPOIL)
        self.run_raises(lambda: self.bob.reject_hard_reset(IK_A, _nonce(b"h1")),
                        [IK_A, IK_B, _nonce(b"h1"), before[0][5], before[0][7]])
        restore()
        self.assertEqual(self.raw_pending(), before)                # nothing is deleted
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h1")))  # nonce_A is not burned
        with self.assertLogs(LOGGER, "WARNING") as logs:
            self.assertTrue(self.bob.reject_hard_reset(IK_A, _nonce(b"h1")))
        self.assertEqual([r.getMessage() for r in logs.records], ["HARD_RESET_REJECTED"])


class PurgeLayout(_Layout):
    def test_purge_raises_with_one_event_and_rolls_back_everything(self):
        first = self.handle(req_bundle(T0, _nonce(b"plain")), T0)      # nonce_cache, the cooldown
        self.assertIs(first.action, Action.ACCEPT)
        t = T0 + COOLDOWN + 1
        self.hold(t, created_at=t)
        before = self.raw_pending()
        nonces, cooldown = self.rows("nonce_cache"), self.rows("bob_cooldown")
        self.assertTrue(nonces and cooldown)
        late = t + W + D + COOLDOWN + 10_000                             # everything has expired
        restore = self.spoil(PHR_SPOIL)
        self.run_raises(lambda: self.bob.purge(late),
                        [IK_A, IK_B, _nonce(b"plain"), _nonce(b"h1"), before[0][5],
                         before[0][7]])
        restore()
        # the rollback of the whole collection: both pending_hard_reset and the already deleted rows of the other tables
        self.assertEqual(self.raw_pending(), before)
        self.assertEqual(self.rows("nonce_cache"), nonces)
        self.assertEqual(self.rows("bob_cooldown"), cooldown)
        with self.assertNoLogs(LOGGER, "WARNING"):
            removed = self.bob.purge(late)
        self.assertEqual(removed["pending_hard_reset"], 1)
        self.assertEqual(removed["bob_cooldown"], 1)


class PlainIssueLayout(_Layout):
    """handle_req_bundle → _issue: the exception to the caller, one event (as in item 46)."""

    def _assert_rolled_back(self, tag):
        self.assertEqual(self.keys(), 0)
        self.assertEqual(self.rows("bob_cooldown"), [])
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(tag)))

    def test_prekeys_layout_raises_with_one_event(self):
        restore = self.spoil(PREKEYS_SPOIL)
        exc = self.run_raises(lambda: self.handle(req_bundle(T0, _nonce(b"p1")), T0),
                              [IK_A, IK_B, _nonce(b"p1")])
        self.assertIsInstance(exc.__cause__, sqlite3.OperationalError)   # item 49 (b)
        restore()
        self._assert_rolled_back(b"p1")
        with self.assertNoLogs(LOGGER, "WARNING"):
            self.assertIs(self.handle(req_bundle(T0, _nonce(b"p1")), T0).action, Action.ACCEPT)

    def test_pending_layout_raises_with_one_event(self):
        self.hold()
        before = self.raw_pending()
        restore = self.spoil(PHR_SPOIL)
        self.run_raises(lambda: self.handle(req_bundle(T0 + 1, _nonce(b"p2")), T0 + 1),
                        [IK_A, IK_B, _nonce(b"h1"), _nonce(b"p2"), before[0][5], before[0][7]])
        restore()
        self.assertEqual(self.raw_pending(), before)
        self._assert_rolled_back(b"p2")
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h1")))


class ConfirmIssueLayout(_Layout):
    """confirm_hard_reset → _issue: DROP STORE_FAILED, one event (written by _issue), not two."""

    def test_confirm_prekeys_layout_drops_with_one_event(self):
        self.hold()
        before = self.raw_pending()
        restore = self.spoil(PREKEYS_SPOIL)
        with mock.patch.object(pa, "_store_integrity_raise_event",
                               wraps=pa._store_integrity_raise_event) as h, \
                mock.patch.object(pa, "_drop_store_integrity",
                                  wraps=pa._drop_store_integrity) as drop:
            with self.assertLogs(LOGGER, "WARNING") as logs:
                d = self.confirm(IK_A, b"h1", T0 + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertEqual(h.call_count, 1)
        self.assertIsInstance(h.call_args.args[0], storage.CorruptedStoreError)
        drop.assert_not_called()                     # hard_reset_prepare passed in the normal way
        self.assert_single_event(logs, FAILED,
                                 [IK_A, IK_B, _nonce(b"h1"), before[0][5], before[0][7]])
        self._no_phrases(logs)
        restore()
        self.assertEqual(self.raw_pending(), before)                # the waiting state is in place
        self.assertEqual(self.keys(), 0)
        self.assertEqual(self.rows("bob_cooldown"), [])
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h1")))
        with self.assertLogs(LOGGER, "WARNING") as logs:
            d = self.confirm(IK_A, b"h1", T0 + 2)
        self.assertIs(d.action, Action.ACCEPT)
        self.assertEqual([r.getMessage() for r in logs.records], ["HARD_RESET_CONFIRMED"])


class OneHandler49(unittest.TestCase):
    def test_helper_codes(self):
        """The common helper: CorruptedStoreError — FAILED; RowMacError — by table;
        _store_integrity_code for CorruptedStoreError still gives None (the test of item 46)."""
        self.assertIsNone(pa._store_integrity_code(storage.CorruptedStoreError("x")))
        cases = ((storage.CorruptedStoreError("x"), FAILED),
                 (storage.RowMacError("x", table=storage.TABLE_PENDING_HARD_RESET),
                  "STORE_INTEGRITY_PENDING_HARD_RESET"),
                 (storage.RowMacError("x"), FAILED))
        for exc, code in cases:
            with self.subTest(code=code):
                with self.assertLogs(LOGGER, "WARNING") as logs:
                    pa._store_integrity_raise_event(exc)
                self.assertEqual([r.getMessage() for r in logs.records], [code])


# ============================================================ (b) the wrapper in storage.py

class _StoreBase(unittest.TestCase):
    C = b"\x11" * 32
    K = b"\x22\x22\x22\x22"
    EPOCH = b"\x33" * 16

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = storage.KeyStore.create(os.path.join(tmp.name, "s.sqlite"),
                                             os.urandom(16).hex())
        self.addCleanup(self.store.close)
        self.db = self.store.protocol_a_db()          # alice_pool, epoch_keys, ...
        self.store.put_prekey(self.C, self.K, os.urandom(32))
        with self.store.transaction():
            self.store.epoch_put(self.C, self.EPOCH, os.urandom(32), 1, T0)
            self.store.alice_store_pool(
                self.C, os.urandom(32),
                [(i.to_bytes(4, "big"), os.urandom(32)) for i in range(storage.ALICE_POOL_SIZE)],
                T0)

    def spoiled(self, spoil, restore, calls):
        self.db.execute(spoil)
        try:
            for name, call in calls:
                with self.subTest(call=name):
                    with self.assertRaises(storage.CorruptedStoreError) as ctx:
                        call()
                    self.assertIsInstance(ctx.exception.__cause__, sqlite3.OperationalError)
                    self.assertFalse(isinstance(ctx.exception, sqlite3.Error))
                    text = str(ctx.exception)
                    for phrase in ("no such", "status_x", "epoch_id_x", "SELECT", "x11"):
                        self.assertNotIn(phrase, text)
                    self.assertFalse(self.db.in_transaction)       # the rollback is done
        finally:
            if restore:
                self.db.execute(restore)


class LayoutWrapped(_StoreBase):
    def test_prekeys_renamed_column(self):
        s, C, K = self.store, self.C, self.K
        self.spoiled(*PREKEYS_SPOIL, [
            ("_row_checked", lambda: s._row_checked(s._db(), C, K)),
            ("get_prekey_meta", lambda: s.get_prekey_meta(C, K)),
            ("get_status", lambda: s.get_status(C, K)),
            # item 48: set_status into USED — ValueError before the SQL; the transition to DEPRECATED is checked
            ("set_status", lambda: s.set_status(C, K, storage.STATUS_DEPRECATED, now_ms=T0)),
            ("list_key_ids", lambda: s.list_key_ids(C, storage.STATUS_ACTIVE)),
            ("put_prekey", lambda: s.put_prekey(C, b"\x44" * 4, os.urandom(32))),
            ("collect_prekeys", lambda: s.collect_prekeys(T0)),
        ])
        self.assertEqual(s.get_prekey_meta(C, K), (storage.STATUS_ACTIVE, None))

    def test_epoch_keys_renamed_column(self):
        s, C, E = self.store, self.C, self.EPOCH

        def put():
            with s.transaction():
                s.epoch_put(C, E, os.urandom(32), 2, T0 + 1)
        self.spoiled("ALTER TABLE epoch_keys RENAME COLUMN epoch_id TO epoch_id_x",
                     "ALTER TABLE epoch_keys RENAME COLUMN epoch_id_x TO epoch_id", [
            ("_epoch_row", lambda: s._epoch_row(s._db(), C, E)),
            ("epoch_exists", lambda: s.epoch_exists(C, E)),
            ("epoch_get", lambda: s.epoch_get(C, E)),
            ("epoch_last_active", lambda: s.epoch_last_active(C, E)),
            ("epoch_put", put),
            ("collect_epoch_keys", lambda: s.collect_epoch_keys(T0)),
        ])
        self.assertEqual(s.epoch_get(C, E)[1], 1)                    # the write did not pass

    def test_alice_pool_renamed_column(self):
        s, C = self.store, self.C
        k = (0).to_bytes(4, "big")

        def deprecate():
            with s.transaction():
                s.alice_deprecate_available(C, T0 + 1)
        self.spoiled("ALTER TABLE alice_pool RENAME COLUMN status TO status_x",
                     "ALTER TABLE alice_pool RENAME COLUMN status_x TO status", [
            ("alice_get_key", lambda: s.alice_get_key(C, k)),
            ("alice_set_status", lambda: s.alice_set_status(C, k, storage.STATUS_USED)),
            ("alice_count", lambda: s.alice_count(C, "AVAILABLE")),
            ("alice_deprecate_available", deprecate),
            ("collect_alice_pool", lambda: s.collect_alice_pool(T0)),
        ])
        self.assertEqual(s.alice_get_key(C, k)[1], "AVAILABLE")

    def test_dropped_table(self):
        s, C, E = self.store, self.C, self.EPOCH
        self.db.execute("DROP TABLE epoch_keys")
        self.spoiled("SELECT 1", None, [("epoch_exists", lambda: s.epoch_exists(C, E)),
                                        ("epoch_get", lambda: s.epoch_get(C, E))])

    def test_commit_time_state_write_wrapped(self):
        """state_mac is recomputed before COMMIT (transaction()): the layout is damaged inside the transaction after the write —
        CorruptedStoreError, a rollback."""
        s, C = self.store, self.C
        with self.assertRaises(storage.CorruptedStoreError):
            with s.transaction():
                s.put_prekey(C, b"\x55" * 4, os.urandom(32))
                s._db().execute("ALTER TABLE prekeys RENAME COLUMN row_mac TO row_mac_x")
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(s.list_key_ids(C), [self.K])                # the DDL was rolled back too


class NotWrapped(_StoreBase):
    def test_check_violation_stays_integrity_error(self):
        """CHECK (length(row_mac) = 32): data, not the layout — sqlite3.IntegrityError."""
        s, C = self.store, self.C
        with mock.patch.object(storage, "epoch_row_mac", return_value=b"\x00" * 31):
            with self.assertRaises(sqlite3.IntegrityError) as ctx:
                with s.transaction():
                    s.epoch_put(C, b"\x66" * 16, os.urandom(32), 1, T0)
        self.assertNotIsInstance(ctx.exception, storage.CorruptedStoreError)
        self.assertIn("CHECK", str(ctx.exception))
        self.assertFalse(s.epoch_exists(C, b"\x66" * 16))
        real = storage.pending_hard_reset_row_mac
        calls = {"n": 0}

        def short_second(*a, **k):                    # the first call — the check of the arguments
            calls["n"] += 1
            return real(*a, **k) if calls["n"] == 1 else b"\x00" * 31
        with mock.patch.object(storage, "pending_hard_reset_row_mac", side_effect=short_second):
            with self.assertRaises(sqlite3.IntegrityError) as ctx:
                s.pending_hard_reset_put(IK_A, _nonce(b"n"), T0, T0, T0 + 1,
                                          b"\x00" * wire.REQ_BUNDLE_LEN)
        self.assertNotIsInstance(ctx.exception, storage.CorruptedStoreError)
        self.assertEqual(s.pending_hard_reset_rows(), [])

    def test_classifier(self):
        cases = ((sqlite3.IntegrityError("CHECK constraint failed: length(row_mac) = 32"), False),
                 (sqlite3.IntegrityError("UNIQUE constraint failed: prekeys.contact_id"), False),
                 (sqlite3.OperationalError("database is locked"), False),
                 (sqlite3.OperationalError("disk I/O error"), False),
                 (sqlite3.ProgrammingError("Cannot operate on a closed database."), False),
                 (sqlite3.OperationalError("no such column: status"), True),
                 (sqlite3.OperationalError("no such table: main.epoch_keys"), True),
                 (sqlite3.OperationalError("table prekeys has no column named ver"), True),
                 (sqlite3.DatabaseError("database disk image is malformed"), True))
        for exc, expected in cases:
            with self.subTest(exc=str(exc)):
                self.assertIs(storage._is_layout_error(exc), expected)

    def test_non_layout_operational_error_passes_unchanged(self):
        s, C, K = self.store, self.C, self.K

        class Locked:
            def __init__(self, conn):
                self._conn = conn

            def execute(self, sql, *a):
                if sql.lstrip().upper().startswith("SELECT"):
                    raise sqlite3.OperationalError("database is locked")
                return self._conn.execute(sql, *a)

            def __getattr__(self, name):
                return getattr(self._conn, name)
        with mock.patch.object(s, "_db", return_value=Locked(s._db())):
            with self.assertRaises(sqlite3.OperationalError) as ctx:
                s.get_prekey_meta(C, K)
        self.assertNotIsInstance(ctx.exception, storage.CorruptedStoreError)

    def test_signatures_kept(self):
        import inspect
        self.assertEqual(list(inspect.signature(storage.KeyStore.get_prekey_meta).parameters),
                         ["self", "contact_id", "key_id"])
        self.assertEqual(storage.KeyStore.epoch_exists.__name__, "epoch_exists")
        self.assertIn("now_ms", inspect.signature(storage.KeyStore.set_status).parameters)


if __name__ == "__main__":
    unittest.main()
