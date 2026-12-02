import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)
"""A direct KeyStore.open refusal writes exactly one STORE_INTEGRITY_FAILED event.

The KeyStore.open wrapper (storage.py) on CorruptedStoreError or RowMacError writes one event to "myrtana.protocol"
(WARNING, code only) and sets the _EVENT_WRITTEN marker on the exception; protocol_a.open_store only returns
KeyStore.open and writes no second event. A normal opening, a wrong password and a missing file write no events.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_69 -v
"""

import os
import sqlite3
import unittest

import protocol_a as pa
import storage
from test_b2_43 import LOGGER, _EventAsserts
from test_epoch import EpochBase, IK_A

FAILED = pa.STORE_INTEGRITY_FAILED


class _B69(_EventAsserts, EpochBase):
    def sql(self, statement, params=()):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(statement, params)
            conn.commit()
        finally:
            conn.close()

    def drop_msg_id_cache(self):
        db = self.store.protocol_a_db()
        db.commit()
        db.execute("DROP TABLE msg_id_cache")
        db.commit()
        self.store.close()

    def forbidden(self):
        return [self.path, os.path.basename(self.path), self._tmp.name, self.secret,
                IK_A, self.OWN_IK, self.key_id]


class Refusal(_B69):
    def test_1_direct_open_refused_with_one_event(self):
        self.drop_msg_id_cache()
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.CorruptedStoreError):
                storage.KeyStore.open(self.path, self.secret)
        self.assertEqual(len(logs.records), 1, logs.output)
        self.assertEqual(logs.records[0].getMessage(), FAILED)
        self.assert_single_event(logs, FAILED, self.forbidden())

    def test_2_open_store_refused_with_one_event(self):
        self.drop_msg_id_cache()
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.CorruptedStoreError):
                pa.open_store(self.path, self.secret)
        self.assertEqual(len(logs.records), 1, logs.output)       # not two
        self.assert_single_event(logs, FAILED, self.forbidden())

    def test_6_event_contains_no_contact_or_secrets(self):
        self.drop_msg_id_cache()
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.CorruptedStoreError):
                storage.KeyStore.open(self.path, self.secret)
        text = "\n".join(logs.output) + "\n" + "\n".join(r.getMessage() for r in logs.records)
        self.assertIn(FAILED, text)
        for value in (IK_A, self.OWN_IK, self.key_id):
            self.assertNotIn(value.hex(), text.lower())
        for value in (self.path, os.path.basename(self.path), self._tmp.name, self.secret,
                      "msg_id_cache"):
            self.assertNotIn(value, text)
        self.assertEqual([r.getMessage() for r in logs.records], [FAILED])

    def test_7_event_not_duplicated_for_rowmac(self):
        self.store.close()
        # status by direct SQL: the row_mac of the prekeys row no longer matches
        self.sql("UPDATE prekeys SET status = 'USED' WHERE contact_id = ? AND key_id = ?",
                 (IK_A, self.key_id))
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.RowMacError):
                storage.KeyStore.open(self.path, self.secret)
        self.assert_single_event(logs, FAILED, self.forbidden())
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.RowMacError):
                pa.open_store(self.path, self.secret)
        self.assert_single_event(logs, FAILED, self.forbidden())


class NoEvent(_B69):
    def test_3_normal_open_no_event(self):
        self.store.close()
        with self.assertNoLogs(LOGGER, "WARNING"):
            storage.KeyStore.open(self.path, self.secret).close()
            pa.open_store(self.path, self.secret).close()

    def test_4_wrong_password_no_event(self):
        self.store.close()
        with self.assertNoLogs(LOGGER, "WARNING"):
            with self.assertRaises(storage.WrongPasswordError):
                storage.KeyStore.open(self.path, self.secret + "x")
            with self.assertRaises(storage.WrongPasswordError):
                pa.open_store(self.path, self.secret + "x")

    def test_5_missing_file_no_event(self):
        none = os.path.join(self._tmp.name, "none.sqlite")
        with self.assertNoLogs(LOGGER, "WARNING"):
            with self.assertRaises(storage.StorageError):
                storage.KeyStore.open(none, self.secret)
            with self.assertRaises(storage.StorageError):
                pa.open_store(none, self.secret)


if __name__ == "__main__":
    unittest.main()
