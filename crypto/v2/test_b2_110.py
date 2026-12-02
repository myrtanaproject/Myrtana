"""the MAC of the send_queue table state (meta.send_queue_state_mac).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_110 -v
No network and no tor.exe. Time is injected through method parameters, no sleep.

Scenarios: rollback of a whole row to the previous valid version (direct
sqlite with the store closed; the row_mac of each row is valid, but the state MAC is not) and deletion
of a row without recomputation — RowMacError(table=send_queue) on opening; a correct sequence of
insert / expire / delete_expired with repeated openings — no errors; no meta.send_queue_state_mac row —
RowMacError(table=send_queue); state substituted on an open store —
refusal before the write; the state MAC changes after each write, including inside
KeyStore.transaction().

send_queue_get and send_queue_list verify the state_mac on read (class
ReadStateMacTests).
"""

import os
import sqlite3
import tempfile
import unittest

import test_fastsync  # noqa: F401  test hook synchronous
import storage

CID = bytes([1]) * 32
CID2 = bytes([2]) * 32
T0 = 1_794_700_000_000
COLS = "contact_id, msg_id, status, created_at_ms, payload, ver, row_mac"
INS = f"INSERT INTO send_queue ({COLS}) VALUES (?, ?, ?, ?, ?, ?, ?)"


def mid(n):
    return bytes([n]) * 16


class _Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "keys.sqlite")
        self.secret = os.urandom(24).hex()
        self.store = storage.KeyStore.create(self.path, self.secret)
        self._stores = [self.store]
        self.addCleanup(self._close_all)

    def _close_all(self):
        for s in self._stores:
            try:
                s.close()
            except Exception:
                pass

    def reopen(self):
        self.store.close()
        self.store = storage.KeyStore.open(self.path, self.secret)
        self._stores.append(self.store)

    def sql(self, query, args=()):
        """Direct sqlite access to the DB file (the store is closed or not, depending on the scenario)."""
        con = sqlite3.connect(self.path)
        try:
            out = con.execute(query, args).fetchall()
            con.commit()
            return out
        finally:
            con.close()

    def state_mac(self):
        rows = self.sql("SELECT value FROM meta WHERE name = ?",
                        (storage.META_SEND_QUEUE_STATE_MAC,))
        self.assertEqual(len(rows), 1)
        return rows[0][0]

    def assert_open_rejected(self, exc=storage.RowMacError):
        with self.assertRaises(exc) as cm:
            storage.KeyStore.open(self.path, self.secret)
        return cm.exception


class RollbackAndDeleteTests(_Base):
    def test_whole_row_rollback_rejected_at_open(self):
        """Rollback of a whole row: WAITING_KEYS -> EXPIRED, then the previous row with the previous row_mac."""
        self.store.send_queue_insert(CID, mid(1), T0, b"payload-1")
        self.store.close()
        old = self.sql(f"SELECT {COLS} FROM send_queue")
        self.assertEqual(len(old), 1)
        self.store = storage.KeyStore.open(self.path, self.secret)
        self._stores.append(self.store)
        self.assertTrue(self.store.send_queue_expire(CID, mid(1)))
        self.store.close()
        self.sql("DELETE FROM send_queue")
        self.sql(INS, old[0])
        err = self.assert_open_rejected()
        self.assertEqual(err.table, storage.TABLE_SEND_QUEUE)
        self.assertIn("state", str(err))      # row_mac is valid, only the state MAC does not match

    def test_rollback_of_deleted_row_rejected_at_open(self):
        """Rollback of a deletion: the row was sent and deleted, then restored whole."""
        self.store.send_queue_insert(CID, mid(1), T0, b"payload-1")
        self.store.close()
        old = self.sql(f"SELECT {COLS} FROM send_queue")
        self.store = storage.KeyStore.open(self.path, self.secret)
        self._stores.append(self.store)
        self.assertTrue(self.store.send_queue_delete(CID, mid(1)))
        self.store.close()
        self.sql(INS, old[0])
        err = self.assert_open_rejected()
        self.assertEqual(err.table, storage.TABLE_SEND_QUEUE)
        self.assertIn("state", str(err))

    def test_raw_delete_without_recompute_rejected_at_open(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"a")
        self.store.send_queue_insert(CID, mid(2), T0 + 1, b"b")
        self.store.close()
        self.sql("DELETE FROM send_queue WHERE msg_id = ?", (mid(1),))
        err = self.assert_open_rejected()
        self.assertEqual(err.table, storage.TABLE_SEND_QUEUE)
        self.assertIn("state", str(err))

    def test_raw_delete_of_last_row_rejected_at_open(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"a")
        self.store.close()
        self.sql("DELETE FROM send_queue")
        self.assertEqual(self.assert_open_rejected().table, storage.TABLE_SEND_QUEUE)


class CorrectSequenceTests(_Base):
    def test_insert_expire_delete_expired_reopen(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"a")
        self.store.send_queue_insert(CID, mid(2), T0 + 1, b"b")
        self.store.send_queue_insert(CID2, mid(3), T0 + 2, b"c")
        self.assertTrue(self.store.send_queue_expire(CID, mid(1)))
        self.assertFalse(self.store.send_queue_expire(CID, mid(1)))
        self.assertEqual(self.store.send_queue_delete_expired(CID), 1)
        self.reopen()
        self.assertEqual(self.store.send_queue_list(CID),
                         [(mid(2), storage.SQ_WAITING_KEYS, T0 + 1)])
        self.store.send_queue_insert(CID, mid(4), T0 + 3, b"d")
        self.assertTrue(self.store.send_queue_delete(CID2, mid(3)))
        self.assertFalse(self.store.send_queue_delete(CID2, mid(3)))
        self.reopen()
        self.assertEqual([m for m, _s, _c in self.store.send_queue_list(CID)],
                         [mid(2), mid(4)])
        self.assertEqual(self.store.send_queue_list(CID2), [])
        self.reopen()

    def test_empty_table_state_mac_opens(self):
        self.reopen()
        self.store.send_queue_insert(CID, mid(1), T0, b"a")
        self.assertTrue(self.store.send_queue_delete(CID, mid(1)))
        self.reopen()
        self.assertEqual(self.store.send_queue_list(CID), [])

    def test_state_mac_matches_formula_of_row_macs(self):
        self.store.send_queue_insert(CID2, mid(1), T0, b"a")
        self.store.send_queue_insert(CID, mid(2), T0 + 1, b"b")
        macs = [r[0] for r in self.sql(
            "SELECT row_mac FROM send_queue ORDER BY contact_id, msg_id")]
        self.assertEqual(len(macs), 2)
        self.assertEqual(self.state_mac(),
                         storage.send_queue_state_mac(self.store._status_mac_key, macs))


class MissingStateMacTests(_Base):
    def test_missing_meta_row_corrupted_at_open(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"a")
        self.store.close()
        self.sql("DELETE FROM meta WHERE name = ?", (storage.META_SEND_QUEUE_STATE_MAC,))
        err = self.assert_open_rejected(storage.RowMacError)
        self.assertEqual(err.table, storage.TABLE_SEND_QUEUE)

    def test_missing_meta_row_with_empty_table_corrupted_at_open(self):
        self.store.close()
        self.sql("DELETE FROM meta WHERE name = ?", (storage.META_SEND_QUEUE_STATE_MAC,))
        err = self.assert_open_rejected(storage.RowMacError)
        self.assertEqual(err.table, storage.TABLE_SEND_QUEUE)


class ReadStateMacTests(_Base):
    """reading send_queue checks the table state MAC."""

    def _assert_reads_rejected(self, cid, msg):
        with self.assertRaises(storage.RowMacError) as cm:
            self.store.send_queue_get(cid, msg)
        self.assertEqual(cm.exception.table, storage.TABLE_SEND_QUEUE)
        with self.assertRaises(storage.RowMacError) as cm:
            self.store.send_queue_list(cid)
        self.assertEqual(cm.exception.table, storage.TABLE_SEND_QUEUE)

    def test_tampered_payload_on_open_store_rejected(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"payload-1")
        self.sql("UPDATE send_queue SET payload = ? WHERE msg_id = ?", (b"x" * 40, mid(1)))
        self._assert_reads_rejected(CID, mid(1))

    def test_tampered_row_mac_on_open_store_rejected(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"payload-1")
        self.sql("UPDATE send_queue SET row_mac = ? WHERE msg_id = ?", (b"\0" * 32, mid(1)))
        self._assert_reads_rejected(CID, mid(1))

    def test_raw_delete_without_recompute_rejected_on_read(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"a")
        self.store.send_queue_insert(CID, mid(2), T0 + 1, b"b")
        self.sql("DELETE FROM send_queue WHERE msg_id = ?", (mid(1),))
        # row_mac of the remaining row is valid; only the state MAC shows the discrepancy
        self._assert_reads_rejected(CID, mid(2))

    def test_correct_reads_after_insert_expire_delete(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"a")
        self.store.send_queue_insert(CID, mid(2), T0 + 1, b"b")
        self.assertEqual(self.store.send_queue_get(CID, mid(1)),
                         (storage.SQ_WAITING_KEYS, T0, b"a"))
        self.assertTrue(self.store.send_queue_expire(CID, mid(1)))
        self.assertEqual(self.store.send_queue_get(CID, mid(1)),
                         (storage.SQ_EXPIRED, T0, None))
        self.assertEqual(self.store.send_queue_list(CID),
                         [(mid(1), storage.SQ_EXPIRED, T0),
                          (mid(2), storage.SQ_WAITING_KEYS, T0 + 1)])
        self.assertEqual(self.store.send_queue_list(CID, storage.SQ_EXPIRED),
                         [(mid(1), storage.SQ_EXPIRED, T0)])
        self.assertTrue(self.store.send_queue_delete(CID, mid(1)))
        self.assertEqual(self.store.send_queue_list(CID),
                         [(mid(2), storage.SQ_WAITING_KEYS, T0 + 1)])
        self.assertEqual(self.store.send_queue_get(CID, mid(2)),
                         (storage.SQ_WAITING_KEYS, T0 + 1, b"b"))

    def test_missing_meta_row_rejected_at_open(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"a")
        self.store.close()
        self.sql("DELETE FROM meta WHERE name = ?", (storage.META_SEND_QUEUE_STATE_MAC,))
        err = self.assert_open_rejected(storage.RowMacError)
        self.assertEqual(err.table, storage.TABLE_SEND_QUEUE)
        self.assertNotIsInstance(err, storage.CorruptedStoreError)

    def test_missing_meta_row_on_open_store_rejected_on_read(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"a")
        self.sql("DELETE FROM meta WHERE name = ?", (storage.META_SEND_QUEUE_STATE_MAC,))
        self._assert_reads_rejected(CID, mid(1))

    def test_get_missing_row_in_intact_db_key_not_found(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"a")
        with self.assertRaises(storage.KeyNotFoundError):
            self.store.send_queue_get(CID, mid(9))
        with self.assertRaises(storage.KeyNotFoundError):
            self.store.send_queue_get(CID2, mid(1))


class BeforeWriteTests(_Base):
    """The table state is substituted on an open store: the write is refused before any change
    (otherwise a recalculation would legitimize the substitution)."""

    def _tamper_delete(self):
        self.sql("DELETE FROM send_queue WHERE msg_id = ?", (mid(1),))

    def test_insert_after_raw_delete_rejected(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"a")
        self.store.send_queue_insert(CID, mid(2), T0 + 1, b"b")
        self._tamper_delete()
        with self.assertRaises(storage.RowMacError) as cm:
            self.store.send_queue_insert(CID, mid(3), T0 + 2, b"c")
        self.assertEqual(cm.exception.table, storage.TABLE_SEND_QUEUE)
        # the write did not happen and the state MAC was not recalculated: the file is still rejected
        self.assertEqual(self.sql("SELECT count(*) FROM send_queue")[0][0], 1)
        self.store.close()
        self.assert_open_rejected()

    def test_rollback_of_row_while_open_rejected_on_next_write(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"a")
        old = self.sql(f"SELECT {COLS} FROM send_queue")[0]
        self.assertTrue(self.store.send_queue_expire(CID, mid(1)))
        self.sql("DELETE FROM send_queue")
        self.sql(INS, old)
        with self.assertRaises(storage.RowMacError):
            self.store.send_queue_insert(CID, mid(2), T0 + 1, b"b")
        with self.assertRaises(storage.RowMacError):
            self.store.send_queue_delete(CID, mid(1))

    def test_expire_and_delete_after_raw_delete_rejected(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"a")
        self.store.send_queue_insert(CID, mid(2), T0 + 1, b"b")
        self._tamper_delete()
        with self.assertRaises(storage.RowMacError):
            self.store.send_queue_expire(CID, mid(2))
        with self.assertRaises(storage.RowMacError):
            self.store.send_queue_delete(CID, mid(2))
        with self.assertRaises(storage.RowMacError):
            self.store.send_queue_delete_expired(CID)

    def test_raw_insert_while_open_rejected_on_next_write(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"a")
        row = self.sql(f"SELECT {COLS} FROM send_queue")[0]
        forged = (CID2, mid(9)) + row[2:]      # a foreign row key: row_mac will not match
        self.sql(INS, forged)
        with self.assertRaises(storage.RowMacError):
            self.store.send_queue_insert(CID, mid(2), T0 + 1, b"b")

    def test_in_transaction_checked_before_first_write(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"a")
        self.store.send_queue_insert(CID, mid(2), T0 + 1, b"b")
        self._tamper_delete()
        with self.assertRaises(storage.RowMacError):
            with self.store.transaction():
                self.store.send_queue_insert(CID, mid(3), T0 + 2, b"c")
        self.assertEqual(self.sql("SELECT count(*) FROM send_queue")[0][0], 1)


class RecomputeOnEveryWriteTests(_Base):
    def test_state_mac_changes_after_each_write(self):
        seen = [self.state_mac()]

        def step(op):
            op()
            cur = self.state_mac()
            self.assertNotIn(cur, seen)
            seen.append(cur)

        step(lambda: self.store.send_queue_insert(CID, mid(1), T0, b"a"))
        step(lambda: self.store.send_queue_insert(CID, mid(2), T0 + 1, b"b"))
        step(lambda: self.assertTrue(self.store.send_queue_expire(CID, mid(1))))
        step(lambda: self.assertEqual(self.store.send_queue_delete_expired(CID), 1))
        seen_before_last = list(seen)
        self.assertTrue(self.store.send_queue_delete(CID, mid(2)))
        # returning to an empty table gives the MAC of an empty state, as at store creation
        self.assertEqual(self.state_mac(), seen[0])
        self.assertNotIn(self.state_mac(), seen_before_last[1:])
        self.reopen()

    def test_noop_calls_keep_state_mac_and_open_ok(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"a")
        self.assertTrue(self.store.send_queue_expire(CID, mid(1)))
        before = self.state_mac()
        self.assertFalse(self.store.send_queue_expire(CID, mid(1)))
        self.assertFalse(self.store.send_queue_delete(CID, mid(7)))
        self.assertEqual(self.state_mac(), before)
        self.reopen()

    def test_every_step_reopens_ok(self):
        ops = [
            lambda: self.store.send_queue_insert(CID, mid(1), T0, b"a"),
            lambda: self.store.send_queue_expire(CID, mid(1)),
            lambda: self.store.send_queue_insert(CID, mid(2), T0 + 1, b"b"),
            lambda: self.store.send_queue_delete_expired(CID),
            lambda: self.store.send_queue_delete(CID, mid(2)),
        ]
        for op in ops:
            op()
            self.reopen()

    def test_transaction_recomputes_before_commit(self):
        before = self.state_mac()
        with self.store.transaction():
            self.store.send_queue_insert(CID, mid(1), T0, b"a")
            self.store.send_queue_insert(CID, mid(2), T0 + 1, b"b")
            self.store.send_queue_expire(CID, mid(1))
        self.assertNotEqual(self.state_mac(), before)
        self.reopen()
        self.assertEqual([(m, s) for m, s, _c in self.store.send_queue_list(CID)],
                         [(mid(1), storage.SQ_EXPIRED), (mid(2), storage.SQ_WAITING_KEYS)])

    def test_transaction_rollback_keeps_state_mac_and_rows(self):
        self.store.send_queue_insert(CID, mid(1), T0, b"a")
        before = self.state_mac()
        with self.assertRaises(RuntimeError):
            with self.store.transaction():
                self.store.send_queue_insert(CID, mid(2), T0 + 1, b"b")
                raise RuntimeError("rollback")
        self.assertEqual(self.state_mac(), before)
        self.reopen()
        self.assertEqual(len(self.store.send_queue_list(CID)), 1)


if __name__ == "__main__":
    unittest.main()
