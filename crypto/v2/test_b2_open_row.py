"""Opening the storage: a contacts row with a mismatched row_mac is dropped with a log entry.

Run from crypto/v2:  .venv/Scripts/python.exe -m unittest test_b2_open_row -v
Substitution of the table state (deletion, insertion of a row without recalculating contacts_state_mac) — the opening is refused
(RowMacError), as before. Without network and without tor.exe; the database is fresh in each test.
"""

import hashlib
import logging
import os
import sqlite3
import tempfile
import unittest

import derive
import storage

PASSWORD = "test-node-password-12"
SALT = bytes(range(16))  # for tests only: speeds up creation
IK_A = hashlib.sha256(b"myrtana-or-A").digest()
IK_B = hashlib.sha256(b"myrtana-or-B").digest()
IK_C = hashlib.sha256(b"myrtana-or-C").digest()
ONION_A = derive.onion_address(hashlib.sha256(b"myrtana-or-onion-A").digest())
ONION_B = derive.onion_address(hashlib.sha256(b"myrtana-or-onion-B").digest())
ONION_C = derive.onion_address(hashlib.sha256(b"myrtana-or-onion-C").digest())
T0 = 1_794_700_000_000
BAD_NAME = "Damaged-name"


class OpenRowTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "book.sqlite")
        self.store = storage.KeyStore.create(self.path, PASSWORD, salt=SALT)
        self.addCleanup(lambda: self.store.close())
        self.store.address_book_add(IK_A, ONION_A, "Alice", T0)
        self.store.address_book_add(IK_B, ONION_B, "Bob", T0 + 1)

    def corrupt(self, ik, name=BAD_NAME):
        """Changes display_name (ciphertext of another name,) without recalculating row_mac."""
        blob = storage.contacts_field_encrypt(self.store._ct_field_key, ik,
                                              storage.CT_FIELD_NAME, name)
        db = self.store.protocol_a_db()
        db.execute("UPDATE contacts SET display_name = ? WHERE ik = ?", (blob, ik))
        db.commit()

    def reopen(self):
        self.store.close()
        self.store = storage.KeyStore.open(self.path, PASSWORD)
        return self.store

    def file_sql(self, query, params=()):
        """Direct SQL on the closed file."""
        self.store.close()
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(query, params)
            conn.commit()
        finally:
            conn.close()

    def capture_log(self):
        records = []

        class Catch(logging.Handler):
            def emit(self, record):
                records.append(record)

        root = logging.getLogger()
        handler = Catch(level=logging.DEBUG)
        old_level = root.level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)

        def restore():
            root.removeHandler(handler)
            root.setLevel(old_level)

        self.addCleanup(restore)
        return records

    def test_1_corrupted_row_dropped_open_succeeds(self):
        """A damaged display_name in one row: the database is opened, the list contains only the intact row."""
        self.corrupt(IK_A)
        self.reopen()
        self.assertEqual(self.store.address_book_list(), [(IK_B, ONION_B, "Bob", T0 + 1)])

    def test_2_log_event_without_values(self):
        """A log event of WARNING level and above; IK, onion and the damaged name do not occur in the records."""
        self.corrupt(IK_A)
        self.store.close()
        records = self.capture_log()
        self.store = storage.KeyStore.open(self.path, PASSWORD)
        self.assertTrue(any(r.levelno >= logging.WARNING for r in records))
        secrets = [IK_A.hex(), IK_B.hex(), str(IK_A), str(IK_B), ONION_A, ONION_A[:-6],
                   ONION_B, ONION_B[:-6], BAD_NAME]
        for record in records:
            texts = [record.getMessage(), str(record.args), str(record.exc_text)]
            for text in texts:
                for secret in secrets:
                    self.assertNotIn(secret, text)

    def test_3_raw_delete_refuses_open(self):
        """A row deleted by direct SQL without recalculating contacts_state_mac: RowMacError."""
        self.file_sql("DELETE FROM contacts WHERE ik = ?", (IK_A,))
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.path, PASSWORD)

    def test_4_raw_insert_refuses_open(self):
        """An extra row inserted by direct SQL without recalculating contacts_state_mac: RowMacError."""
        # ciphertexts and the blind index are computed before closing (keys are wiped on close)
        index = storage.contacts_blind_index(self.store._ct_blind_key, ONION_C)
        onion_ct = storage.contacts_field_encrypt(self.store._ct_field_key, IK_C,
                                                  storage.CT_FIELD_ONION, ONION_C)
        name_ct = storage.contacts_field_encrypt(self.store._ct_field_key, IK_C,
                                                 storage.CT_FIELD_NAME, "Eve")
        mac = storage.contacts_row_mac(self.store._status_mac_key, IK_C, index, onion_ct,
                                       name_ct, T0, 1)
        self.file_sql("INSERT INTO contacts (ik, onion_index, onion_address, display_name,"
                      " added_at_ms, ver, row_mac) VALUES (?, ?, ?, ?, ?, 1, ?)",
                      (IK_C, index, onion_ct, name_ct, T0, mac))
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.path, PASSWORD)

    def test_5_clean_open_no_events(self):
        """Without damaged rows: opened, all rows in place, no log events."""
        self.store.close()
        records = self.capture_log()
        self.store = storage.KeyStore.open(self.path, PASSWORD)
        self.assertEqual(self.store.address_book_list(),
                         [(IK_A, ONION_A, "Alice", T0), (IK_B, ONION_B, "Bob", T0 + 1)])
        self.assertEqual(records, [])

    def test_6_has_after_open_with_corrupted_row(self):
        """After opening: address_book_has of a damaged IK is False, of an intact one True."""
        self.corrupt(IK_A)
        self.reopen()
        self.assertFalse(self.store.address_book_has(IK_A))
        self.assertTrue(self.store.address_book_has(IK_B))
