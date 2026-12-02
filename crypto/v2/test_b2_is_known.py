"""is_known by default in link.Link: the address book (contacts) and the fallback path through prekeys/epoch_keys.

Run from the crypto/v2 directory: python -m unittest test_b2_is_known -v
Without network and without tor.exe; the database is fresh in each test (a temporary directory).
"""

import os
import tempfile
import unittest

import test_fastsync  # noqa: F401  test hook synchronous
import derive
import link
import storage
from storage import KeyStore

PASSWORD = "test-node-password-12"
SALT = bytes(range(16))
IK_A = bytes(range(32))
IK_X = bytes(range(100, 132))
ONION_A = derive.onion_address(bytes(range(32, 64)))
T0 = 1_794_700_000_000


class IsKnownTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "node.sqlite")
        self.store = KeyStore.create(path, PASSWORD, salt=SALT)
        self.addCleanup(self.store.close)

    def make_link(self, **kw):
        return link.Link(node=object(), store=self.store, bob=object(), **kw)

    def test_1_contact_in_address_book(self):
        """IK only in contacts: known."""
        self.store.address_book_add(IK_A, ONION_A, "Alice", T0)
        self.assertTrue(self.make_link()._is_known(IK_A))

    def test_2_unknown_nowhere(self):
        """IK nowhere: unknown."""
        self.assertFalse(self.make_link()._is_known(IK_A))

    def test_3_only_in_prekeys(self):
        """IK only in prekeys: known (fallback path)."""
        self.store.put_prekey(IK_A, os.urandom(4), os.urandom(storage.PREKEY_LEN))
        self.assertFalse(self.store.address_book_has(IK_A))
        self.assertTrue(self.make_link()._is_known(IK_A))

    def test_4_corrupted_contacts_row(self):
        """A damaged contacts row: False, without an exception."""
        self.store.address_book_add(IK_A, ONION_A, "Alice", T0)
        db = self.store.protocol_a_db()
        # the field is ciphertext; we change its first byte (the length is kept)
        db.execute("UPDATE contacts SET display_name = CAST(CASE WHEN hex(substr(display_name, 1, 1))"
                   " = 'FF' THEN x'00' ELSE x'ff' END || substr(display_name, 2) AS BLOB)"
                   " WHERE ik = ?", (IK_A,))
        db.commit()
        self.assertFalse(self.make_link()._is_known(IK_A))

    def test_5_external_is_known_has_priority(self):
        """The external is_known takes precedence: contacts is not queried."""
        self.store.address_book_add(IK_A, ONION_A, "Alice", T0)
        lk = self.make_link(is_known=lambda ik: ik == IK_X)
        self.assertTrue(lk._is_known(IK_X))
        self.assertFalse(lk._is_known(IK_A))

    def test_6_external_not_callable(self):
        """The external is_known is not a function: TypeError."""
        with self.assertRaises(TypeError):
            self.make_link(is_known="not a function")

    def test_7_bad_ik_length(self):
        """IK is not 32 bytes: ValueError."""
        with self.assertRaises(ValueError):
            self.make_link()._is_known(b"short")


if __name__ == "__main__":
    unittest.main()
