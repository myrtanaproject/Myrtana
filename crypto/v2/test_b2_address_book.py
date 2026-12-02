"""Address book: address_book_has and the robustness of address_book_list against damaged rows.

Run from crypto/v2:  .venv/Scripts/python.exe -m unittest test_b2_address_book -v
A row is damaged by direct SQL on an open store (without recalculating the MAC).
"""

import hashlib
import logging
import os
import tempfile
import unittest

import derive
import storage

PASSWORD = "test-node-password-12"
SALT = bytes(range(16))  # for tests only: speeds up creation
IK_A = hashlib.sha256(b"myrtana-ab-A").digest()
IK_B = hashlib.sha256(b"myrtana-ab-B").digest()
IK_C = hashlib.sha256(b"myrtana-ab-C").digest()
ONION_A = derive.onion_address(hashlib.sha256(b"myrtana-ab-onion-A").digest())
ONION_B = derive.onion_address(hashlib.sha256(b"myrtana-ab-onion-B").digest())
ONION_C = derive.onion_address(hashlib.sha256(b"myrtana-ab-onion-C").digest())
T0 = 1_794_700_000_000
BAD_NAME = "Damaged-name"


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "book.sqlite")
        self.store = storage.KeyStore.create(self.path, PASSWORD, salt=SALT)
        self.addCleanup(lambda: self.store.close())

    def fill(self):
        self.store.address_book_add(IK_A, ONION_A, "Alice", T0)
        self.store.address_book_add(IK_B, ONION_B, "Bob", T0 + 1)

    def corrupt(self, ik, name=BAD_NAME):
        """Changes display_name (ciphertext of another name,) without recalculating row_mac."""
        blob = storage.contacts_field_encrypt(self.store._ct_field_key, ik,
                                              storage.CT_FIELD_NAME, name)
        db = self.store.protocol_a_db()
        db.execute("UPDATE contacts SET display_name = ? WHERE ik = ?", (blob, ik))
        db.commit()


class HasTests(Base):
    def test_1_has_added(self):
        """The added IK is found."""
        self.fill()
        self.assertIs(self.store.address_book_has(IK_A), True)

    def test_2_has_unknown(self):
        """An unknown IK is not found."""
        self.fill()
        self.assertIs(self.store.address_book_has(IK_C), False)

    def test_3_wrong_length(self):
        """An IK that is not 32 bytes: ValueError."""
        for ik in (IK_A[:31], IK_A + b"\x00"):
            with self.assertRaises(ValueError):
                self.store.address_book_has(ik)

    def test_4_corrupted_row(self):
        """A damaged row: False without an exception, the others True."""
        self.fill()
        self.corrupt(IK_A)
        self.assertIs(self.store.address_book_has(IK_A), False)
        self.assertIs(self.store.address_book_has(IK_B), True)

    def test_8_empty(self):
        """An empty book: the list is empty, has gives False."""
        self.assertEqual(self.store.address_book_list(), [])
        self.assertIs(self.store.address_book_has(IK_A), False)


class ListTests(Base):
    def test_5_list_skips_corrupted(self):
        """The damaged row is dropped, the others are returned."""
        self.fill()
        self.store.address_book_add(IK_C, ONION_C, "Carol", T0 + 2)
        self.corrupt(IK_B)
        got = self.store.address_book_list()
        self.assertEqual(got, sorted([(IK_A, ONION_A, "Alice", T0),
                                      (IK_C, ONION_C, "Carol", T0 + 2)]))

    def test_6_list_order_by_ik(self):
        """Without damage: all contacts in ascending order of ik."""
        self.store.address_book_add(IK_C, ONION_C, "Carol", T0 + 2)
        self.fill()
        got = self.store.address_book_list()
        self.assertEqual(len(got), 3)
        self.assertEqual([r[0] for r in got], sorted([IK_A, IK_B, IK_C]))
        self.assertIn((IK_B, ONION_B, "Bob", T0 + 1), got)


class LogTests(Base):
    def test_7_log_events_without_secrets(self):
        """Log: there are WARNING/ERROR entries, no IK, onion or name."""
        self.fill()
        self.corrupt(IK_A)
        records = []

        class Catch(logging.Handler):
            def emit(self, record):
                records.append((record.levelno, record.getMessage()))

        root = logging.getLogger()
        handler = Catch(level=logging.DEBUG)
        old_level = root.level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)

        def restore():
            root.removeHandler(handler)
            root.setLevel(old_level)

        self.addCleanup(restore)
        self.store.address_book_list()
        self.store.address_book_has(IK_A)
        self.store.address_book_has(IK_B)
        self.assertTrue([m for lvl, m in records if lvl >= logging.WARNING])
        secrets = [IK_A.hex(), IK_B.hex(), str(IK_A), str(IK_B), ONION_A, ONION_A[:-6],
                   ONION_B, BAD_NAME, "Alice", "Bob"]
        for _lvl, message in records:
            for secret in secrets:
                self.assertNotIn(secret, message)
            for ik in (IK_A, IK_B):
                self.assertNotIn(ik.hex(), message.lower())


if __name__ == "__main__":
    unittest.main()
