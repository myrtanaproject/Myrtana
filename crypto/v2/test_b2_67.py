import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)
"""Writing to time_floor and msg_id_cache through KeyStore methods.

Methods of storage.KeyStore: floor_advance, msg_id_insert, msg_id_purge_expired (the table layout is guarded by
_layout_guard → CorruptedStoreError). The wrapper protocol_a._store_sql maps CorruptedStoreError to the behavior of
_sql: one STORE_INTEGRITY_FAILED event, __cause__ is the original error, no repeated event when the _EVENT_WRITTEN
marker is set; other errors — unchanged. Calls go through ProtocolA: advance (floor), _msg_id_put / msg_id_seen
(msg_id cache), purge.

Run from crypto\\v2:  .venv\\Scripts\python.exe -m unittest test_b2_67 -v
"""

import sqlite3
import unittest

import protocol_a as pa
import storage
from test_b2_43 import LOGGER, _EventAsserts
from test_epoch import EpochBase
from test_protocol_a import IK_A, IK_B, IK_M, T0

FAILED = pa.STORE_INTEGRITY_FAILED
TTL = 1000
MID = bytes(range(16))
MID2 = bytes(range(16, 32))


class _B67(_EventAsserts, EpochBase):
    def db(self):
        return self.store.protocol_a_db()

    def floor(self, ik):
        row = self.db().execute(
            "SELECT max_observed_ms FROM time_floor WHERE contact_id = ?", (ik,)).fetchone()
        return None if row is None else row[0]

    def rows(self, ik=None, mid=None):
        sql, args = "SELECT ik_s, msg_id, received_at_ms, created_at_ms, ttl_base_ms FROM msg_id_cache", ()
        if ik is not None:
            sql += " WHERE ik_s = ? AND msg_id = ?"
            args = (ik, mid)
        return self.db().execute(sql, args).fetchall()

    def drop_table(self, name):
        """Commit the open state, drop the table, commit, and make sure it is absent."""
        # db() once: protocol_a_db() re-runs
        # PROTOCOL_A_SCHEMA (CREATE TABLE IF NOT EXISTS) on each call and would recreate the table
        db = self.db()
        db.commit()
        db.execute("DROP TABLE " + name)
        db.commit()
        self.assertEqual(self.table_count(db, name), 0,
                         "table %s did not disappear after DROP TABLE + commit" % name)

    @staticmethod
    def table_count(conn, name):
        return conn.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?",
            (name,)).fetchone()[0]

    def assert_table_absent_on_file(self, name):
        """Check through a separate connection to the store file."""
        conn = sqlite3.connect(self.path)
        try:
            self.assertEqual(self.table_count(conn, name), 0,
                             "table %s is present in the file" % name)
        finally:
            conn.close()

    def put_row(self, ik, mid, base):
        self.db().execute(
            "INSERT OR REPLACE INTO msg_id_cache VALUES (?, ?, ?, ?, ?)",
            (ik, mid, base, base, base))

    def count(self):
        return self.db().execute("SELECT count(*) FROM msg_id_cache").fetchone()[0]


class FloorAdvance(_B67):
    def test_1_floor_advance_creates_row_and_raises_floor(self):
        self.assertIsNone(self.floor(IK_M))
        self.node.advance(IK_M, T0)
        self.assertEqual(self.floor(IK_M), T0)
        self.node.advance(IK_M, T0 - 500)
        self.assertEqual(self.floor(IK_M), T0)
        self.node.advance(IK_M, T0 + 700)
        self.assertEqual(self.floor(IK_M), T0 + 700)

    def test_2_floor_advance_rejects_bad_contact(self):
        for bad in (b"", bytes(31), bytes(33)):
            with self.assertRaises(ValueError):
                self.store.floor_advance(bad, T0)
        self.assertIsNone(self.floor(IK_M))

    def test_3_floor_layout_failure_emits_one_event(self):
        self.drop_table("time_floor")
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.CorruptedStoreError) as ctx:
                self.node.advance(IK_A, T0)
        self.assert_single_event(logs, FAILED, [IK_A, IK_B, str(ctx.exception)])
        self.assertIsInstance(ctx.exception.__cause__, sqlite3.OperationalError)
        self.assertTrue(getattr(ctx.exception, pa._EVENT_WRITTEN))


class MsgIdInsert(_B67):
    def test_4_msg_id_insert_stores_row(self):
        res = self.node._msg_id_put(IK_A, MID, T0 + 50, T0 + 10, TTL)
        self.assertIs(res, pa.MsgIdResult.NEW)
        self.assertEqual(self.rows(IK_A, MID), [(IK_A, MID, T0 + 10, T0 + 50, T0 + 50)])
        # now is later than created_at: the basis of the term is now
        self.node._msg_id_put(IK_A, MID2, T0 + 10, T0 + 90, TTL)
        self.assertEqual(self.rows(IK_A, MID2), [(IK_A, MID2, T0 + 90, T0 + 10, T0 + 90)])

    def test_5_msg_id_duplicate_is_seen_and_single_row(self):
        self.assertIs(self.node._msg_id_put(IK_A, MID, T0, T0, TTL), pa.MsgIdResult.NEW)
        self.assertIs(self.node._msg_id_put(IK_A, MID, T0 + 1, T0, TTL), pa.MsgIdResult.DUPLICATE)
        self.assertTrue(self.node.msg_id_seen(IK_A, MID, T0 + 1, msg_id_ttl_ms=TTL))
        self.assertEqual(len(self.rows(IK_A, MID)), 1)
        # a direct repeated insert (INSERT OR REPLACE): still one row, the values replaced
        self.store.msg_id_insert(IK_A, MID, T0 + 5, T0 + 5, T0 + 5)
        self.assertEqual(self.rows(IK_A, MID), [(IK_A, MID, T0 + 5, T0 + 5, T0 + 5)])
        self.assertTrue(self.node.msg_id_seen(IK_A, MID, T0 + 6, msg_id_ttl_ms=TTL))

    def test_6_msg_id_insert_ttl_mismatch_raises(self):
        for base in (T0, T0 + 1, T0 + 20, 0):
            with self.assertRaises(ValueError):
                self.store.msg_id_insert(IK_A, MID, T0 + 10, T0 + 5, base)
        self.assertEqual(self.rows(), [])

    def test_7_msg_id_layout_failure_emits_one_event(self):
        self.drop_table("msg_id_cache")
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.CorruptedStoreError) as ctx:
                self.node._msg_id_put(IK_A, MID, T0, T0, TTL)
        self.assert_single_event(logs, FAILED, [IK_A, IK_B, str(ctx.exception)])
        self.assertTrue(getattr(ctx.exception, pa._EVENT_WRITTEN))
        # and the wrapper over the KeyStore method itself: one event, __cause__ is a SQLite error
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.CorruptedStoreError) as ctx:
                pa._store_sql(self.store.msg_id_insert, IK_A, MID, T0, T0, T0)
        self.assert_single_event(logs, FAILED, [IK_A, IK_B, str(ctx.exception)])
        self.assertIsInstance(ctx.exception.__cause__, sqlite3.OperationalError)
        # the table is still absent, the row was not written (a separate connection to the file)
        self.assert_table_absent_on_file("msg_id_cache")
        # rows() is not used: self.db() recreates the table with the schema


class MsgIdPurge(_B67):
    def purge(self, system_time):
        return self.node.purge(system_time, msg_id_ttl_ms=TTL)["msg_id_cache"]

    def test_8_msg_id_purge_removes_expired(self):
        self.put_row(IK_A, MID, T0)
        self.put_row(IK_A, MID2, T0 + 500)
        self.assertEqual(self.purge(T0 + TTL + 1), 1)
        self.assertEqual(self.rows(IK_A, MID), [])
        self.assertEqual(len(self.rows(IK_A, MID2)), 1)
        self.assertEqual(self.purge(T0 + 500 + TTL + 1), 1)
        self.assertEqual(self.count(), 0)

    def test_9_msg_id_purge_boundary_inclusive(self):
        self.put_row(IK_A, MID, T0)
        self.assertEqual(self.purge(T0 + TTL), 0)
        self.assertEqual(self.count(), 1)
        self.assertEqual(self.purge(T0 + TTL + 1), 1)

    def test_10_msg_id_purge_uses_contact_floor(self):
        self.put_row(IK_A, MID, T0)
        self.put_row(IK_M, MID, T0)
        self.node.advance(IK_A, T0 + 5 * TTL)            # floor only for A
        # system time is in the term, but A's floor is higher: row A is deleted, row B (without a floor) is not
        self.assertEqual(self.purge(T0), 1)
        self.assertEqual(self.rows(IK_A, MID), [])
        self.assertEqual(len(self.rows(IK_M, MID)), 1)
        # a lowered system time does not delete row B
        self.assertEqual(self.purge(T0 - 100), 0)
        self.assertEqual(len(self.rows(IK_M, MID)), 1)
        # system time past the term: deleted
        self.assertEqual(self.purge(T0 + TTL + 1), 1)
        self.assertEqual(self.count(), 0)

    def test_11_msg_id_purge_layout_failure_emits_one_event(self):
        self.drop_table("msg_id_cache")
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.CorruptedStoreError) as ctx:
                self.node.purge(T0, msg_id_ttl_ms=TTL)
        self.assert_single_event(logs, FAILED, [IK_A, IK_B, str(ctx.exception)])
        self.assertIsInstance(ctx.exception.__cause__, sqlite3.OperationalError)
        self.assertTrue(getattr(ctx.exception, pa._EVENT_WRITTEN))


if __name__ == "__main__":
    unittest.main()
