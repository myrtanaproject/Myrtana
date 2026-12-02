"""the address book contacts (the onion address and the display name of the contact, the MAC of the row and of the state).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_113 -v
Without the network and without tor.exe; the database is fresh in each test (a temporary folder).
"""

import hashlib
import logging
import os
import sqlite3
import tempfile
import unicodedata
import unittest

import test_fastsync  # noqa: F401  the test hook synchronous
import derive
import storage
from storage import KeyStore

IK_A = hashlib.sha256(b"myrtana-test-113-A").digest()
IK_B = hashlib.sha256(b"myrtana-test-113-B").digest()
IK_C = hashlib.sha256(b"myrtana-test-113-C").digest()
ONION_A = derive.onion_address(hashlib.sha256(b"myrtana-test-113-onion-A").digest())
ONION_B = derive.onion_address(hashlib.sha256(b"myrtana-test-113-onion-B").digest())
ONION_C = derive.onion_address(hashlib.sha256(b"myrtana-test-113-onion-C").digest())
T0 = 1_794_700_000_000


class ContactsBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "book.sqlite")
        self.secret = os.urandom(24).hex()
        self.store = KeyStore.create(self.path, self.secret)
        self.addCleanup(lambda: self.store.close())

    def reopen(self):
        self.store.close()
        self.store = KeyStore.open(self.path, self.secret)
        return self.store

    def sql(self, query, params=()):
        """Direct SQL on an open store (without the KEK and without recomputing the MAC)."""
        db = self.store.protocol_a_db()
        cur = db.execute(query, params)
        rows = cur.fetchall()
        if db.in_transaction:
            db.commit()
        return rows

    def file_sql(self, query, params=()):
        """Direct SQL on a closed file."""
        self.store.close()
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(query, params)
            conn.commit()
        finally:
            conn.close()

    def ver(self, ik):
        return self.sql("SELECT ver FROM contacts WHERE ik = ?", (ik,))[0][0]

    def flip_name(self, ik):
        """Changes the first byte of the ciphertext of the name."""
        self.sql("UPDATE contacts SET display_name = CAST(CASE WHEN hex(substr(display_name, 1, 1))"
                 " = 'FF' THEN x'00' ELSE x'ff' END || substr(display_name, 2) AS BLOB)"
                 " WHERE ik = ?", (ik,))

    def blobs(self, ik, onion, name):
        """(onion_index, onion_ct, name_ct) by the keys of an open store."""
        return (storage.contacts_blind_index(self.store._ct_blind_key, onion),
                storage.contacts_field_encrypt(self.store._ct_field_key, ik,
                                               storage.CT_FIELD_ONION, onion),
                storage.contacts_field_encrypt(self.store._ct_field_key, ik,
                                               storage.CT_FIELD_NAME, name))


class AddGetTests(ContactsBase):
    def test_1_add_get_list(self):
        self.store.address_book_add(IK_A, ONION_A, "Alice", T0)
        self.assertEqual(self.store.address_book_get(IK_A), (ONION_A, "Alice", T0))
        self.assertEqual(self.store.address_book_list(), [(IK_A, ONION_A, "Alice", T0)])
        self.assertEqual(self.ver(IK_A), 1)
        with self.assertRaises(storage.KeyNotFoundError):
            self.store.address_book_get(IK_B)
        self.assertEqual(self.reopen().address_book_get(IK_A), (ONION_A, "Alice", T0))

    def test_2_duplicate_ik(self):
        self.store.address_book_add(IK_A, ONION_A, "Alice", T0)
        with self.assertRaises(storage.KeyExistsError):
            self.store.address_book_add(IK_A, ONION_B, "Other", T0 + 1)
        self.assertEqual(self.store.address_book_get(IK_A), (ONION_A, "Alice", T0))
        self.reopen()

    def test_2b_duplicate_onion(self):
        self.store.address_book_add(IK_A, ONION_A, "Alice", T0)
        with self.assertRaises(storage.KeyExistsError) as cm:
            self.store.address_book_add(IK_B, ONION_A, "Bob", T0 + 1)
        self.assertIn("onion address is already written", str(cm.exception))
        self.assertEqual(self.store.address_book_get(IK_A), (ONION_A, "Alice", T0))
        self.assertEqual(self.store.address_book_list(), [(IK_A, ONION_A, "Alice", T0)])
        with self.assertRaises(storage.KeyNotFoundError):
            self.store.address_book_get(IK_B)
        self.reopen()

    def test_3_onion_validation(self):
        good_body = ONION_A[:-len(".onion")]
        flipped = ("a" if good_body[0] != "a" else "b") + good_body[1:]
        bad = [
            ONION_A[:-1],                       # 61 characters
            ONION_A + "x",                      # 63 characters
            good_body + ".onioX",               # not the suffix, length 62
            good_body + "_onion",
            good_body.upper() + ".onion",       # not lower case
            flipped + ".onion",                 # the checksum does not match
            "1" * 56 + ".onion",                # outside the base32 alphabet
        ]
        for value in bad:
            with self.subTest(value=len(value)):
                with self.assertRaises(ValueError):
                    self.store.address_book_add(IK_A, value, "Alice", T0)
        with self.assertRaises(ValueError):
            self.store.address_book_add(IK_A, None, "Alice", T0)
        self.assertEqual(self.store.address_book_list(), [])
        # the check of the address goes through derive.onion_pubkey_from_address
        calls = []
        orig = storage.onion_pubkey_from_address
        storage.onion_pubkey_from_address = lambda a: (calls.append(a), orig(a))[1]
        try:
            self.store.address_book_add(IK_A, ONION_A, "Alice", T0)
        finally:
            storage.onion_pubkey_from_address = orig
        self.assertEqual(calls, [ONION_A])
        self.assertIs(orig, derive.onion_pubkey_from_address)

    def test_4_name_validation(self):
        for name in ("", "x" * 65, "a\x00b", "a\nb", "\x7f", "a\tb"):
            with self.subTest(name=repr(name)):
                with self.assertRaises(ValueError):
                    self.store.address_book_add(IK_A, ONION_A, name, T0)
        with self.assertRaises(ValueError):
            self.store.address_book_add(IK_A, ONION_A, b"Alice", T0)
        self.assertEqual(self.store.address_book_list(), [])
        self.store.address_book_add(IK_A, ONION_A, "x" * 64, T0)          # the boundary: 64 is accepted
        self.store.address_book_add(IK_B, ONION_B, "\u044f", T0)               # 1 character
        # NFC: the decomposed "é" is kept in the composed form
        decomposed = "Café"
        self.assertNotEqual(decomposed, unicodedata.normalize("NFC", decomposed))
        self.store.address_book_add(IK_C, derive.onion_address(bytes(32)), decomposed, T0)
        stored = self.store.address_book_get(IK_C)[1]
        self.assertEqual(stored, unicodedata.normalize("NFC", decomposed))
        # in the ciphertext column; the decrypted value — the composed form
        raw = self.sql("SELECT display_name FROM contacts WHERE ik = ?", (IK_C,))[0][0]
        self.assertEqual(storage.contacts_field_decrypt(self.store._ct_field_key, IK_C,
                                                        storage.CT_FIELD_NAME, raw), "Café")
        with self.assertRaises(ValueError):                           # and on renaming
            self.store.address_book_rename(IK_C, "bad\x00")
        with self.assertRaises(ValueError):
            self.store.address_book_rename(IK_C, "")
        self.reopen()


class MutationTests(ContactsBase):
    def test_5_rename_raises_ver_and_state_mac(self):
        self.store.address_book_add(IK_A, ONION_A, "Alice", T0)
        state0 = self.sql("SELECT value FROM meta WHERE name = 'contacts_state_mac'")[0][0]
        self.store.address_book_rename(IK_A, "Alicia")
        self.assertEqual(self.store.address_book_get(IK_A), (ONION_A, "Alicia", T0))
        self.assertEqual(self.ver(IK_A), 2)
        state1 = self.sql("SELECT value FROM meta WHERE name = 'contacts_state_mac'")[0][0]
        self.assertNotEqual(state0, state1)
        self.store.address_book_rename(IK_A, "Alicia")                    # the same name: ver still grows
        self.assertEqual(self.ver(IK_A), 3)
        with self.assertRaises(storage.KeyNotFoundError):
            self.store.address_book_rename(IK_B, "Nobody")
        self.assertEqual(self.reopen().address_book_get(IK_A), (ONION_A, "Alicia", T0))

    def test_6_remove_keeps_prekeys_and_epochs(self):
        self.store.put_prekey(IK_A, bytes(4), bytes(range(32)))
        self.store.address_book_add(IK_A, ONION_A, "Alice", T0)
        self.store.address_book_add(IK_B, ONION_B, "Bob", T0)
        before_prekeys = self.sql("SELECT * FROM prekeys")
        before_epochs = self.sql("SELECT * FROM epoch_keys")
        self.assertTrue(self.store.address_book_remove(IK_A))
        self.assertFalse(self.store.address_book_remove(IK_A))
        self.assertFalse(self.store.address_book_remove(IK_C))
        with self.assertRaises(storage.KeyNotFoundError):
            self.store.address_book_get(IK_A)
        self.assertEqual(self.store.address_book_list(), [(IK_B, ONION_B, "Bob", T0)])
        self.assertEqual(self.sql("SELECT * FROM prekeys"), before_prekeys)
        self.assertEqual(self.sql("SELECT * FROM epoch_keys"), before_epochs)
        self.assertEqual(len(before_prekeys), 1)
        self.assertEqual(self.store.list_key_ids(IK_A), [bytes(4)])
        self.reopen()
        self.assertTrue(self.store.has_contact(IK_A))                 # the introduction remained
        self.assertEqual(self.store.address_book_list(), [(IK_B, ONION_B, "Bob", T0)])

    def test_11_correct_sequence_reopen(self):
        self.store.address_book_add(IK_A, ONION_A, "Alice", T0)
        self.store.address_book_add(IK_B, ONION_B, "Bob", T0 + 1)
        self.reopen()
        self.store.address_book_rename(IK_A, "Alicia")
        self.store.address_book_rename(IK_A, "Alice II")
        self.assertTrue(self.store.address_book_remove(IK_B))
        self.reopen()
        self.assertEqual(self.store.address_book_list(), [(IK_A, ONION_A, "Alice II", T0)])
        self.store.address_book_add(IK_B, ONION_B, "Bob again", T0 + 2)
        self.assertEqual(len(self.reopen().address_book_list()), 2)

    def test_11b_transaction_covers_contacts(self):
        with self.store.transaction():
            self.store.address_book_add(IK_A, ONION_A, "Alice", T0)
            self.store.address_book_rename(IK_A, "Alicia")
            self.assertEqual(self.store.address_book_get(IK_A)[1], "Alicia")
        self.assertEqual(self.reopen().address_book_get(IK_A)[1], "Alicia")
        with self.assertRaises(RuntimeError):
            with self.store.transaction():
                self.store.address_book_add(IK_B, ONION_B, "Bob", T0)
                raise RuntimeError("rollback")
        with self.assertRaises(storage.KeyNotFoundError):
            self.store.address_book_get(IK_B)
        self.reopen()


class TamperTests(ContactsBase):
    def setUp(self):
        super().setUp()
        self.store.address_book_add(IK_A, ONION_A, "Alice", T0)
        self.store.address_book_add(IK_B, ONION_B, "Bob", T0 + 1)

    def assert_row_mac_error(self, fn, *args):
        with self.assertRaises(storage.RowMacError) as cm:
            fn(*args)
        self.assertEqual(cm.exception.table, storage.TABLE_CONTACTS)
        self.assertEqual(cm.exception.table, "contacts")

    def test_7_changed_name(self):
        self.flip_name(IK_A)
        self.assert_row_mac_error(self.store.address_book_get, IK_A)
        self.assertEqual(self.store.address_book_list(), [(IK_B, ONION_B, "Bob", T0 + 1)])
        self.assert_row_mac_error(self.store.address_book_rename, IK_A, "New")
        self.assert_row_mac_error(self.store.address_book_remove, IK_A)
        # the decision of 2026-11-23: on opening a row with a mismatched row_mac is discarded, the database opens
        self.store.close()
        self.store = KeyStore.open(self.path, self.secret)
        self.assertEqual(self.store.address_book_list(), [(IK_B, ONION_B, "Bob", T0 + 1)])
        self.assertFalse(self.store.address_book_has(IK_A))

    def test_7b_changed_ver_and_onion(self):
        self.sql("UPDATE contacts SET ver = ver + 1 WHERE ik = ?", (IK_A,))
        self.assert_row_mac_error(self.store.address_book_get, IK_A)
        self.sql("UPDATE contacts SET ver = ver - 1 WHERE ik = ?", (IK_A,))
        self.assertEqual(self.store.address_book_get(IK_A)[1], "Alice")
        onion_ct = self.blobs(IK_A, ONION_C, "Alice")[1]          # the ciphertext of another address
        self.sql("UPDATE contacts SET onion_address = ? WHERE ik = ?", (onion_ct, IK_A))
        self.assertEqual(self.store.address_book_list(), [(IK_B, ONION_B, "Bob", T0 + 1)])

    def test_8_whole_row_rollback(self):
        old = self.sql("SELECT ik, onion_index, onion_address, display_name, added_at_ms, ver,"
                       " row_mac FROM contacts WHERE ik = ?", (IK_A,))[0]
        self.store.address_book_rename(IK_A, "Alicia")
        self.sql("DELETE FROM contacts WHERE ik = ?", (IK_A,))
        self.sql("INSERT INTO contacts (ik, onion_index, onion_address, display_name, added_at_ms,"
                 " ver, row_mac) VALUES (?, ?, ?, ?, ?, ?, ?)", old)
        self.assertEqual(self.ver(IK_A), 1)
        # the row by itself is valid (the previous row_mac), but the MAC of the state catches the rollback
        self.assert_row_mac_error(self.store.address_book_list)
        self.assert_row_mac_error(self.store.address_book_get, IK_A)
        self.assert_row_mac_error(self.store.address_book_rename, IK_A, "Again")
        self.store.close()
        with self.assertRaises(storage.RowMacError) as cm:
            KeyStore.open(self.path, self.secret)
        self.assertEqual(cm.exception.table, "contacts")

    def test_9_raw_delete_without_state_recalc(self):
        self.sql("DELETE FROM contacts WHERE ik = ?", (IK_A,))
        self.assert_row_mac_error(self.store.address_book_get, IK_A)      # even for a missing row
        self.assert_row_mac_error(self.store.address_book_get, IK_B)
        self.assert_row_mac_error(self.store.address_book_list)
        self.assert_row_mac_error(self.store.address_book_remove, IK_B)
        self.store.close()
        with self.assertRaises(storage.RowMacError):
            KeyStore.open(self.path, self.secret)

    def test_9b_raw_insert_without_state_recalc(self):
        index, onion_ct, name_ct = self.blobs(IK_C, ONION_C, "Eve")
        mac = storage.contacts_row_mac(self.store._status_mac_key, IK_C, index, onion_ct,
                                       name_ct, T0, 1)
        self.sql("INSERT INTO contacts (ik, onion_index, onion_address, display_name,"
                 " added_at_ms, ver, row_mac) VALUES (?, ?, ?, ?, ?, 1, ?)",
                 (IK_C, index, onion_ct, name_ct, T0, mac))
        self.assert_row_mac_error(self.store.address_book_list)
        self.store.close()
        with self.assertRaises(storage.RowMacError):
            KeyStore.open(self.path, self.secret)

    def test_10_state_mac_row_missing_on_open(self):
        self.file_sql("DELETE FROM meta WHERE name = 'contacts_state_mac'")
        with self.assertRaises(storage.RowMacError) as cm:
            KeyStore.open(self.path, self.secret)
        self.assertEqual(cm.exception.table, "contacts")

    def test_10b_state_mac_changed_on_open(self):
        self.file_sql(
            "UPDATE meta SET value = CAST(CASE WHEN hex(substr(value, 1, 1)) = 'FF' THEN x'00'"
            " ELSE x'ff' END || substr(value, 2) AS BLOB) WHERE name = ?",
            ("contacts_state_mac",))
        with self.assertRaises(storage.RowMacError) as cm:
            KeyStore.open(self.path, self.secret)
        self.assertEqual(cm.exception.table, "contacts")


class IndependenceTests(ContactsBase):
    def test_12_has_contact_independent_of_contacts(self):
        self.assertFalse(self.store.has_contact(IK_A))
        self.store.address_book_add(IK_A, ONION_A, "Alice", T0)
        self.assertFalse(self.store.has_contact(IK_A))
        self.assertEqual(self.sql("SELECT * FROM prekeys"), [])
        self.assertEqual(self.sql("SELECT * FROM epoch_keys"), [])
        self.store.put_prekey(IK_B, bytes(4), bytes(range(32)))
        self.assertTrue(self.store.has_contact(IK_B))
        self.assertFalse(self.store.has_contact(IK_A))
        self.assertTrue(self.store.address_book_remove(IK_A))
        self.assertTrue(self.store.has_contact(IK_B))                 # prekeys are not affected
        self.assertFalse(self.reopen().has_contact(IK_A))

    def test_13_log_has_no_addresses_keys_or_names(self):
        records = []

        class Catch(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        logger = logging.getLogger("myrtana.protocol")
        handler = Catch(level=logging.DEBUG)
        old_level = logger.level
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
        try:
            name = "Secret name"
            self.store.address_book_add(IK_A, ONION_A, name, T0)
            with self.assertRaises(storage.KeyExistsError):
                self.store.address_book_add(IK_A, ONION_A, name, T0)
            with self.assertRaises(ValueError):
                self.store.address_book_add(IK_B, ONION_B[:-1], name, T0)
            self.store.address_book_rename(IK_A, "Other name")
            self.store.address_book_get(IK_A)
            self.store.address_book_list()
            self.flip_name(IK_A)
            with self.assertRaises(storage.RowMacError):
                self.store.address_book_get(IK_A)
            self.store.address_book_remove(IK_C)
        finally:
            logger.removeHandler(handler)
            logger.setLevel(old_level)
        secrets = [ONION_A, ONION_A[:-6], ONION_B, IK_A.hex(), IK_B.hex(), "Secret name",
                   "Other name"]
        for message in records:
            for secret in secrets:
                self.assertNotIn(secret, message)
        # the exceptions also do not carry the address, the IK and the name
        try:
            self.store.address_book_add(IK_B, ONION_B[:-1], name, T0)
        except ValueError as e:
            for secret in secrets:
                self.assertNotIn(secret, str(e))


if __name__ == "__main__":
    unittest.main()
