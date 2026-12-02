import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)

"""Test module b2_63: ver and the state MAC of the epoch_keys table (section 17.3).

Checked: rollback of an epoch row to the previous valid pair, substitution of ver, insertion and deletion of a row,
the absence of meta.epoch_keys_state_mac, the epoch_keys table without the ver column (a database from before
this change) — detected on opening the storage and on reading (RowMacError / CorruptedStoreError);
a normal epoch write is unaffected (ver = number of records); on RowMacError in receive_envelope the
decision is DROP STORE_FAILED, and the state of epoch_keys and prekeys does not change.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_63 -v
"""

import os
import sqlite3
import tempfile
import unittest

import storage
from protocol_a import Action, Reason
from storage import KeyStore
from test_epoch import EpochBase

T1 = 1_794_700_000_000
CK = bytes(range(32))

_RESTORE = ("INSERT OR REPLACE INTO epoch_keys (contact_id, epoch_id, last_msg_index,"
            " last_active_ms, created_at_ms, nonce, ciphertext, row_mac, ver)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")


def _sql(path, query, params=()):
    """A request directly in the database file, bypassing KeyStore (without KEK)."""
    conn = sqlite3.connect(path)
    try:
        rows = conn.execute(query, params).fetchall()
        conn.commit()
        return rows
    finally:
        conn.close()


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "keys.sqlite")
        self.password = os.urandom(24).hex()
        self.contact = os.urandom(storage.CONTACT_ID_LEN)
        self.epoch = os.urandom(16)

    def put(self, store, last, now_ms):
        with store.transaction():
            store.epoch_put(self.contact, self.epoch, CK, last, now_ms)

    def create(self, writes=3):
        """A store with one epoch written writes times (last = 1..writes); closed."""
        with KeyStore.create(self.path, self.password) as s:
            s.protocol_a_db()
            for i in range(1, writes + 1):
                self.put(s, i, T1 + i)

    def row(self):
        return _sql(self.path, "SELECT contact_id, epoch_id, last_msg_index, last_active_ms,"
                               " created_at_ms, nonce, ciphertext, row_mac, ver"
                               " FROM epoch_keys")[0]

    def assert_open_refused(self, exc=storage.RowMacError):
        with self.assertRaises(exc):
            KeyStore.open(self.path, self.password)


class Tamper(Base):
    def test_rollback_row_to_previous_pair_detected(self):
        self.create(2)
        old = self.row()                                       # last = 2, ver = 2
        with KeyStore.open(self.path, self.password) as s:
            s.protocol_a_db()
            self.put(s, 3, T1 + 3)
            self.put(s, 4, T1 + 4)
        self.assertNotEqual(self.row(), old)
        # with the store open: epoch_get, epoch_last_active, epoch_exists and epoch_put
        with KeyStore.open(self.path, self.password) as s:
            db = s.protocol_a_db()
            self.assertEqual(s.epoch_get(self.contact, self.epoch), (CK, 4))
            db.execute(_RESTORE, old)                          # SQL rollback, old row_mac
            with self.assertRaises(storage.RowMacError):
                s.epoch_get(self.contact, self.epoch)
            with self.assertRaises(storage.RowMacError):
                s.epoch_last_active(self.contact, self.epoch)
            with self.assertRaises(storage.RowMacError):
                s.epoch_exists(self.contact, self.epoch)
            with s.transaction():
                with self.assertRaises(storage.RowMacError):
                    s.epoch_put(self.contact, self.epoch, CK, 5, T1 + 5)
        # on opening: the row is valid by its row_mac itself, the state_mac does not match
        self.assertEqual(self.row(), old)
        self.assert_open_refused()

    def test_ver_tamper_detected(self):
        self.create(2)
        with KeyStore.open(self.path, self.password) as s:
            db = s.protocol_a_db()
            db.execute("UPDATE epoch_keys SET ver = ver + 1")      # row_mac not recomputed
            with self.assertRaises(storage.RowMacError):
                s.epoch_get(self.contact, self.epoch)
        self.assert_open_refused()

    def test_insert_row_detected(self):
        self.create(1)
        old = self.row()
        _sql(self.path, _RESTORE.replace("OR REPLACE ", ""),
             (os.urandom(32), os.urandom(16), 1, T1, T1, old[5], old[6], os.urandom(32), 1))
        self.assert_open_refused()

    def test_insert_row_with_copied_row_mac_detected(self):
        # a row with another epoch_id and a copied row_mac: epoch_id is included in the MAC
        self.create(1)
        old = self.row()
        _sql(self.path, _RESTORE.replace("OR REPLACE ", ""),
             (old[0], os.urandom(16), *old[2:]))
        self.assert_open_refused()

    def test_delete_row_detected(self):
        self.create(2)
        _sql(self.path, "DELETE FROM epoch_keys")
        self.assertEqual(_sql(self.path, "SELECT count(*) FROM epoch_keys"), [(0,)])
        self.assert_open_refused()       # row_mac of the remaining rows match, state_mac does not

    def test_delete_one_of_two_rows_detected(self):
        self.create(1)
        other = os.urandom(16)
        with KeyStore.open(self.path, self.password) as s:
            s.protocol_a_db()
            with s.transaction():
                s.epoch_put(self.contact, other, CK, 1, T1)
        _sql(self.path, "DELETE FROM epoch_keys WHERE epoch_id = ?", (other,))
        self.assert_open_refused()

    def test_no_meta_state_mac_refused(self):
        self.create(2)
        _sql(self.path, "DELETE FROM meta WHERE name = 'epoch_keys_state_mac'")
        self.assert_open_refused()

    def test_no_meta_state_mac_refused_without_epoch_table(self):
        with KeyStore.create(self.path, self.password):
            pass
        _sql(self.path, "DELETE FROM meta WHERE name = 'epoch_keys_state_mac'")
        self.assert_open_refused()

    def test_old_schema_without_ver_refused(self):
        # a DB from before epoch_keys without the ver column. _epoch_verify_rows SELECT with the
        # ver column fails -> CorruptedStoreError ("the epoch table cannot be read")
        self.create(1)
        _sql(self.path, "DROP TABLE epoch_keys")
        _sql(self.path, "CREATE TABLE epoch_keys ("
                        " contact_id BLOB NOT NULL, epoch_id BLOB NOT NULL,"
                        " last_msg_index INTEGER NOT NULL, last_active_ms INTEGER NOT NULL,"
                        " created_at_ms INTEGER NOT NULL, nonce BLOB NOT NULL,"
                        " ciphertext BLOB NOT NULL, row_mac BLOB NOT NULL,"
                        " PRIMARY KEY (contact_id, epoch_id))")
        self.assert_open_refused(storage.CorruptedStoreError)


class Normal(Base):
    def test_normal_epoch_unchanged(self):
        n = 5
        self.create(n)
        with KeyStore.open(self.path, self.password) as s:
            s.protocol_a_db()
            self.assertEqual(s.epoch_get(self.contact, self.epoch), (CK, n))
            self.assertEqual(s.epoch_last_active(self.contact, self.epoch), T1 + n)
            self.assertTrue(s.epoch_exists(self.contact, self.epoch))
            self.put(s, n + 1, T1 + n + 1)
            self.assertEqual(s.epoch_get(self.contact, self.epoch), (CK, n + 1))
        row = self.row()
        self.assertEqual(row[8], n + 1)                            # ver == number of records
        self.assertEqual(row[4], T1 + 1)                           # created_at_ms unchanged
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.epoch_get(self.contact, self.epoch), (CK, n + 1))

    def test_ver_grows_with_each_write(self):
        with KeyStore.create(self.path, self.password) as s:
            db = s.protocol_a_db()
            for i in range(1, 4):
                self.put(s, i, T1 + i)
                self.assertEqual(db.execute("SELECT ver FROM epoch_keys").fetchone()[0], i)


class ReceiveEnvelope(EpochBase):
    def snapshot(self):
        db = self.store.protocol_a_db()
        return (db.execute("SELECT * FROM epoch_keys ORDER BY epoch_id").fetchall(),
                db.execute("SELECT * FROM prekeys ORDER BY key_id").fetchall(),
                db.execute("SELECT value FROM meta WHERE name = 'epoch_keys_state_mac'"
                           ).fetchall())

    def test_integrity_error_leaves_state_unchanged(self):
        self.assertIs(self.init(b"m1").action, Action.ACCEPT)
        self.store.protocol_a_db().execute("UPDATE epoch_keys SET ver = 7")  # row_mac unchanged
        before = self.snapshot()
        with self.assertLogs("myrtana.protocol", "WARNING"):
            d = self.accept(self.sender.envelope(2, b"m2"))
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertEqual(self.snapshot(), before)

    def test_integrity_error_on_state_mac_leaves_state_unchanged(self):
        self.assertIs(self.init(b"m1").action, Action.ACCEPT)
        self.store.protocol_a_db().execute("DELETE FROM epoch_keys")   # state_mac does not match
        before = self.snapshot()
        with self.assertLogs("myrtana.protocol", "WARNING"):
            d = self.accept(self.sender.envelope(2, b"m2"))
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertEqual(self.snapshot(), before)


if __name__ == "__main__":
    unittest.main()
