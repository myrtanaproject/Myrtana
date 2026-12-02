import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)
"""A single write of the integrity event and the time floor per contact in the DEPRECATED check.

(a) protocol_a._sql (direct SQL to the part A tables): a layout error (no table, no column) — exactly one
    event STORE_INTEGRITY_FAILED and storage.CorruptedStoreError; "database is locked" and other SQLite
    errors — without an event, without changes. A desynchronized prekey row on the transition to USED
    (receive_envelope) — STORE_INTEGRITY_PREKEYS and DROP STORE_FAILED. _collect_after_accept: RowMacError — one
    event, without a traceback, response ACCEPT. One refusal — one record (the _EVENT_WRITTEN marker).
(b) receive_envelope, IS_EPOCH_INIT: the DEPRECATED term is computed from the floor of the sender's contact
    (peek(contact)), not from the floors of other contacts and not from the floor of the own IK.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_64 -v
"""

import sqlite3
import unittest
from unittest import mock

import protocol_a as pa
import storage
from protocol_a import Action, Reason
from test_alice_pool import PoolBase, _ack_imports
from test_b2_43 import LOGGER, _EventAsserts
from test_epoch import EpochBase
from test_protocol_a import IK_A, IK_B, IK_M, KEYS, T0, _nonce

FAILED = pa.STORE_INTEGRITY_FAILED
PREKEYS = "STORE_INTEGRITY_PREKEYS"
DEP_SPAN = pa.W_MS + pa.D_MS


class _Locked:
    """A connection where every execute fails with the given error."""

    def __init__(self, conn, error):
        self._conn = conn
        self.error = error

    def execute(self, sql, *a):
        raise self.error

    def __getattr__(self, name):
        return getattr(self._conn, name)


def _events(logs):
    return [r.getMessage() for r in logs.records if r.getMessage().startswith("STORE_INTEGRITY")]


# ============================================================ (a) an event, not a silent refusal

class SqlHelperEvents(_EventAsserts, EpochBase):
    def _spoil(self, sql, restore):
        db = self.store.protocol_a_db()
        db.execute(sql)
        self.addCleanup(lambda: db.execute(restore))

    def test_missing_table_in_part_a_raises_corrupted_with_event(self):
        db = self.store.protocol_a_db()
        db.execute("DROP TABLE msg_id_cache")
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.CorruptedStoreError) as ctx:
                self.node.msg_id_seen(IK_A, bytes(16), T0)
        self.assert_single_event(logs, FAILED, [IK_A, IK_B, str(ctx.exception)])
        self.assertIsInstance(ctx.exception.__cause__, sqlite3.OperationalError)
        self.assertTrue(getattr(ctx.exception, pa._EVENT_WRITTEN))

    def test_missing_column_in_time_floor_raises_with_event(self):
        self._spoil("ALTER TABLE time_floor RENAME COLUMN max_observed_ms TO max_observed_x",
                    "ALTER TABLE time_floor RENAME COLUMN max_observed_x TO max_observed_ms")
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.CorruptedStoreError) as ctx:
                self.node.peek(IK_A, T0)
        self.assert_single_event(logs, FAILED, [IK_A, IK_B, str(ctx.exception)])
        self.assertIsInstance(ctx.exception.__cause__, sqlite3.OperationalError)

    def test_busy_error_is_not_integrity_event(self):
        error = sqlite3.OperationalError("database is locked")
        # the SQL of the part A tables goes through KeyStore — substitution on its connection
        locked = _Locked(self.store._db(), error)
        with mock.patch.object(self.store, "_db", return_value=locked):
            with self.assertNoLogs(LOGGER, "WARNING"):
                with self.assertRaises(sqlite3.OperationalError) as ctx:
                    self.node.peek(IK_A, T0)
        self.assertIs(ctx.exception, error)
        self.assertNotIsInstance(ctx.exception, storage.CorruptedStoreError)
        self.assertFalse(hasattr(ctx.exception, pa._EVENT_WRITTEN))

    def test_prekey_version_desync_emits_prekeys_event(self):
        pkt = self.sender.envelope(1, b"secret-text", init=True)
        with mock.patch.object(storage.KeyStore, "mark_prekey_used",
                               side_effect=storage.KeyNotFoundError("no row")):
            with self.assertLogs(LOGGER, "WARNING") as logs:
                d = self.accept(pkt)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assert_single_event(logs, PREKEYS, [IK_A, IK_B, self.key_id, b"secret-text"])
        self.assertFalse(self.store.epoch_exists(IK_A, self.sender.epoch_id))

    def test_prekey_version_desync_row_mac_error_emits_prekeys_event(self):
        pkt = self.sender.envelope(1, b"secret-text", init=True)
        err = storage.RowMacError("ver", table=storage.TABLE_PREKEYS)
        with mock.patch.object(storage.KeyStore, "mark_prekey_used", side_effect=err):
            with self.assertLogs(LOGGER, "WARNING") as logs:
                d = self.accept(pkt)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assert_single_event(logs, PREKEYS, [IK_A, IK_B, self.key_id, b"secret-text"])

    def test_event_written_once_per_failure(self):
        db = self.store.protocol_a_db()
        db.execute("DROP TABLE msg_id_cache")
        with self.assertLogs(LOGGER, "WARNING") as logs:
            d = self.accept(self.sender.envelope(1, b"x", init=True))
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertEqual(_events(logs), [FAILED])
        self.assertEqual(len(logs.records), 1)
        # a mark on the exception: a repeated call of the event handler writes nothing
        err = storage.CorruptedStoreError("x")
        setattr(err, pa._EVENT_WRITTEN, True)
        with self.assertNoLogs(LOGGER, "WARNING"):
            pa._store_integrity_raise_event(err)
            self.assertEqual(pa._drop_store_integrity(err).reason, Reason.STORE_FAILED)


class CollectAfterAcceptEvent(_EventAsserts, PoolBase):
    def setUp(self):
        super().setUp()
        self.msg_id, self.ack_block, self.ack_packet = _ack_imports()
        self.node.add_outbound(self.msg_id, IK_B, T0)

    def _ack(self, tag, now):
        nonce = _nonce(tag)
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, IK_B, now)
        pkt = self.ack_packet(kind=0x00, flags=0x03, block=self.ack_block(nonce, KEYS))
        return nonce, self.node.check_ack_bundle(pkt, now, self.store)

    def test_collect_after_accept_integrity_error_emits_one_event(self):
        err = storage.RowMacError("probe-row-text-64", table=storage.TABLE_ALICE_POOL)
        with mock.patch.object(self.store, "collect_all", side_effect=err):
            with self.assertLogs(LOGGER, "WARNING") as logs:
                _nonce_a, d = self._ack(b"e2", T0)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(_events(logs), ["STORE_INTEGRITY_ALICE_POOL"])
        self.assertEqual(len(logs.records), 2)       # the event and the module log record
        for rec in logs.records:
            self.assertIsNone(rec.exc_info)          # no traceback
            self.assertIsNone(rec.exc_text)
        text = "\n".join(logs.output)
        self.assertNotIn("Traceback", text)
        self.assertNotIn(str(err), text)


# ============================================================ (b) floor by contact in DEPRECATED

class DeprecatedFloor(EpochBase):
    def _deprecate(self, dep_ms):
        with self.store.transaction():
            self.store.set_status(IK_A, self.key_id, storage.STATUS_DEPRECATED, now_ms=dep_ms)

    def _put_floor(self, ik, value):
        self.store.protocol_a_db().execute(
            "INSERT OR REPLACE INTO time_floor (contact_id, max_observed_ms) VALUES (?, ?)",
            (ik, value))

    def _floor(self, ik):
        row = self.store.protocol_a_db().execute(
            "SELECT max_observed_ms FROM time_floor WHERE contact_id = ?", (ik,)).fetchone()
        return None if row is None else row[0]

    def test_other_contact_floor_does_not_affect_deprecated_check(self):
        self._deprecate(T0)                         # term until T0 + W + D, system time T0
        self._put_floor(IK_M, T0 + 10 * DEP_SPAN)   # with this floor the term would have expired long ago
        d = self.init(b"hello")
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(self._floor(IK_M), T0 + 10 * DEP_SPAN)

    def test_own_floor_write_is_not_used_for_deprecated(self):
        self._deprecate(T0)
        self._put_floor(self.OWN_IK, T0 + 10 * DEP_SPAN)   # own IK
        d = self.init(b"hello")
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))

    def test_no_contact_floor_uses_system_time(self):
        self.assertIsNone(self._floor(IK_A))
        self._deprecate(T0 - DEP_SPAN - 1)           # the term has expired by system time
        d = self.init(b"hello")
        self.assertEqual((d.action, d.reason), (Action.REPLY_KEY_LOST, Reason.KEY_LOST))

    def test_no_contact_floor_in_term_is_accepted(self):
        self._deprecate(T0 - DEP_SPAN)               # the last millisecond of the term
        d = self.init(b"hello")
        self.assertIs(d.action, Action.ACCEPT)


if __name__ == "__main__":
    unittest.main()
