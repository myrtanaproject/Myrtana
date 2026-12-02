import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)
"""KeyStore.create creates all part A tables; open verifies them.

KeyStore.create creates all PROTOCOL_A_SCHEMA tables once; protocol_a_db() only returns the connection and creates
nothing. KeyStore.open checks that each table and every column exists (_protocol_a_verify_layout) and refuses with
CorruptedStoreError on a mismatch. The STORE_INTEGRITY_FAILED event is written by the protocol_a.open_store wrapper
(a direct KeyStore.open writes no events). Tables are no longer created on demand.

Run from crypto\v2:  .venv\Scripts\python.exe -m unittest test_b2_68 -v
"""

import sqlite3
import unittest

import protocol_a as pa
import storage
from test_b2_43 import LOGGER, _EventAsserts
from test_epoch import EpochBase

FAILED = pa.STORE_INTEGRITY_FAILED


def expected_layout():
    """{table: [columns in order]} from PROTOCOL_A_SCHEMA itself (in-memory database)."""
    mem = sqlite3.connect(":memory:")
    try:
        mem.executescript(storage.PROTOCOL_A_SCHEMA)
        names = [r[0] for r in mem.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")]
        return {n: [r[1] for r in mem.execute('PRAGMA table_info("%s")' % n)] for n in names}
    finally:
        mem.close()


def master(conn):
    return sorted(conn.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name").fetchall())


def has_table(conn, name):
    return conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?",
                        (name,)).fetchone()[0] == 1


class _B68(_EventAsserts, EpochBase):
    def drop_tables(self, *names):
        """Commit, drop the tables, commit, close the store."""
        db = self.store.protocol_a_db()
        db.commit()
        for n in names:
            db.execute("DROP TABLE " + n)
        db.commit()
        for n in names:
            self.assertFalse(has_table(db, n), n)
        self.store.close()

    def assert_absent_on_file(self, name):
        conn = sqlite3.connect(self.path)
        try:
            self.assertFalse(has_table(conn, name), "table %s is in the file" % name)
        finally:
            conn.close()

    def refused_with_event(self, name):
        self.drop_tables(name)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.CorruptedStoreError) as ctx:
                pa.open_store(self.path, self.secret)
        self.assert_single_event(logs, FAILED, [str(ctx.exception)])
        self.assert_absent_on_file(name)            # opening did not recreate the table


class Layout(_B68):
    def test_1_created_store_has_all_protocol_tables(self):
        want = expected_layout()
        self.assertTrue(want)
        db = self.store.protocol_a_db()
        for name, cols in want.items():
            with self.subTest(name):
                self.assertTrue(has_table(db, name))
                got = [r[1] for r in db.execute('PRAGMA table_info("%s")' % name)]
                self.assertEqual(got, cols)

    def test_2_new_store_opens_normally(self):
        self.store.close()
        with storage.KeyStore.open(self.path, self.secret) as s:
            self.assertTrue(has_table(s.protocol_a_db(), "msg_id_cache"))

    def test_3_reopen_unchanged_store_ok(self):
        db = self.store.protocol_a_db()
        db.execute("INSERT INTO msg_id_cache VALUES (?, ?, ?, ?, ?)",
                   (b"\x01" * 32, b"\x02" * 16, 1, 1, 1))
        db.commit()
        row = db.execute("SELECT * FROM msg_id_cache").fetchall()
        before = master(db)
        self.store.close()
        for _ in range(3):
            with storage.KeyStore.open(self.path, self.secret) as s:
                d = s.protocol_a_db()
                self.assertEqual(master(d), before)
                self.assertEqual(d.execute("SELECT * FROM msg_id_cache").fetchall(), row)
        with pa.open_store(self.path, self.secret) as s:
            self.assertEqual(master(s.protocol_a_db()), before)

    def test_7_protocol_a_db_does_not_recreate_dropped_table(self):
        db = self.store.protocol_a_db()
        db.commit()
        db.execute("DROP TABLE msg_id_cache")
        db.commit()
        db2 = self.store.protocol_a_db()
        self.assertFalse(has_table(db2, "msg_id_cache"))
        self.assertFalse(has_table(self.store.protocol_a_db(), "msg_id_cache"))
        self.store.close()
        self.assert_absent_on_file("msg_id_cache")


class Refusal(_B68):
    def test_4_dropped_msg_id_cache_refuses_open_with_event(self):
        self.refused_with_event("msg_id_cache")

    def test_5_dropped_time_floor_refuses_open_with_event(self):
        self.refused_with_event("time_floor")

    def test_6_missing_column_refuses_open(self):
        cols = expected_layout()["msg_id_cache"]
        keep = cols[:-1]
        db = self.store.protocol_a_db()
        db.commit()
        db.execute("DROP TABLE msg_id_cache")
        db.execute("CREATE TABLE msg_id_cache (%s)" % ", ".join(keep))
        db.commit()
        self.assertEqual([r[1] for r in db.execute("PRAGMA table_info(msg_id_cache)")], keep)
        self.store.close()
        with self.assertRaises(storage.CorruptedStoreError):
            storage.KeyStore.open(self.path, self.secret)

    def test_8_old_base_without_protocol_tables_refused(self):
        names = list(expected_layout())
        self.drop_tables(*names)
        with self.assertRaises(storage.CorruptedStoreError):
            storage.KeyStore.open(self.path, self.secret)
        conn = sqlite3.connect(self.path)
        try:
            for n in names:
                self.assertFalse(has_table(conn, n), n)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
