"""Tests of the keys.sqlite store, Scheme B (storage.py), section 13.7 of the specification.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_storage -v

All databases are in temporary folders (tempfile.TemporaryDirectory). Passwords,
contact identifiers and pre-keys are generated in the test from the CSPRNG and are not written
anywhere; the fixed strings ("é" and the like) are test values, not project secrets.
Argon2id is computed with the production parameters (m=65536 KiB, t=3, p=4).
"""

import hashlib
import hmac
import os
import sqlite3
import struct
import tempfile
import unicodedata
import unittest

import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)
import unittest.mock

from cryptography.exceptions import InvalidTag

import storage
from storage import KeyStore

_WHERE = "contact_id = ? AND key_id = ?"


def _sql(path, query, params=()):
    """Run a query directly in the database file, bypassing KeyStore (without the KEK)."""
    conn = sqlite3.connect(path)
    try:
        rows = conn.execute(query, params).fetchall()
        conn.commit()
        return rows
    finally:
        conn.close()


def _flip_first_byte(path, column, contact_id, key_id):
    """Change one byte of a column directly in the database file, bypassing KeyStore."""
    ((value,),) = _sql(path, f"SELECT {column} FROM prekeys WHERE {_WHERE}",
                       (contact_id, key_id))
    changed = bytes([value[0] ^ 0x01]) + value[1:]
    _sql(path, f"UPDATE prekeys SET {column} = ? WHERE {_WHERE}",
         (changed, contact_id, key_id))


def _other(value):
    """Random bytes of the same length, different from value."""
    while True:
        v = os.urandom(len(value))
        if v != value:
            return v


T0_DEP = 1_794_700_000_000   # the time mark of the transition to DEPRECATED in the tests (step 47d)
T0_USED = T0_DEP + 1_000     # the used_at_ms mark of the transition to USED in the tests (item 48)


class StorageBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "keys.sqlite")
        self.password = os.urandom(24).hex()
        self.contact = os.urandom(storage.CONTACT_ID_LEN)
        self.key_id = os.urandom(storage.KEY_ID_LEN)
        self.prekey = os.urandom(storage.PREKEY_LEN)

    def _other_key_id(self):
        return _other(self.key_id)

    def _other_contact(self):
        return _other(self.contact)


class Roundtrip(StorageBase):
    def test_roundtrip_after_reopen(self):
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.get_prekey(self.contact, self.key_id), self.prekey)
            self.assertEqual(s.get_status(self.contact, self.key_id), storage.STATUS_ACTIVE)
            self.assertEqual(s.list_key_ids(self.contact), [self.key_id])
            self.assertEqual(s.list_contacts(), [self.contact])

    def test_many_keys(self):
        keys = {}
        while len(keys) < 100:  # a bundle — 100 keys
            keys[os.urandom(storage.KEY_ID_LEN)] = os.urandom(storage.PREKEY_LEN)
        with KeyStore.create(self.path, self.password) as s:
            for k, v in keys.items():
                s.put_prekey(self.contact, k, v)
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.list_key_ids(self.contact), sorted(keys))
            for k, v in keys.items():
                self.assertEqual(s.get_prekey(self.contact, k), v)

    def test_deprecated_status_persists(self):
        other = self._other_key_id()
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)
            s.put_prekey(self.contact, other, os.urandom(storage.PREKEY_LEN))
            s.set_status(self.contact, self.key_id, storage.STATUS_DEPRECATED, now_ms=T0_DEP)
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.get_status(self.contact, self.key_id),
                             storage.STATUS_DEPRECATED)
            self.assertEqual(s.get_status(self.contact, other), storage.STATUS_ACTIVE)
            self.assertEqual(s.list_key_ids(self.contact, storage.STATUS_DEPRECATED),
                             [self.key_id])
            self.assertEqual(s.list_key_ids(self.contact, storage.STATUS_ACTIVE), [other])
            # the status does not prevent decryption: the key is needed until the end of Key Retention
            self.assertEqual(s.get_prekey(self.contact, self.key_id), self.prekey)

    def test_status_can_be_set_back_and_reopened(self):
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)
            s.set_status(self.contact, self.key_id, storage.STATUS_DEPRECATED, now_ms=T0_DEP)
            s.set_status(self.contact, self.key_id, storage.STATUS_ACTIVE)
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.get_status(self.contact, self.key_id), storage.STATUS_ACTIVE)

    def test_put_with_deprecated_status_is_refused(self):
        # 11.6: DEPRECATED without deprecated_at_ms is not created; the transition — set_status(..., now_ms=)
        with KeyStore.create(self.path, self.password) as s:
            with self.assertRaises(ValueError):
                s.put_prekey(self.contact, self.key_id, self.prekey,
                             status=storage.STATUS_DEPRECATED)
        with KeyStore.open(self.path, self.password) as s:
            with self.assertRaises(storage.KeyNotFoundError):
                s.get_status(self.contact, self.key_id)

    def test_delete(self):
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)
            s.delete_prekey(self.contact, self.key_id)
            with self.assertRaises(storage.KeyNotFoundError):
                s.get_prekey(self.contact, self.key_id)
            with self.assertRaises(storage.KeyNotFoundError):
                s.delete_prekey(self.contact, self.key_id)
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.list_key_ids(self.contact), [])
            self.assertEqual(s.list_contacts(), [])

    def test_duplicate_pair_rejected(self):
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)
            with self.assertRaises(storage.KeyExistsError):
                s.put_prekey(self.contact, self.key_id, os.urandom(storage.PREKEY_LEN))
            self.assertEqual(s.get_prekey(self.contact, self.key_id), self.prekey)

    def test_missing_pair(self):
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)
            stranger = self._other_contact()
            with self.assertRaises(storage.KeyNotFoundError):
                s.get_prekey(stranger, self.key_id)
            with self.assertRaises(storage.KeyNotFoundError):
                s.get_status(stranger, self.key_id)
            with self.assertRaises(storage.KeyNotFoundError):
                s.set_status(stranger, self.key_id, storage.STATUS_DEPRECATED, now_ms=T0_DEP)
            self.assertEqual(s.list_key_ids(stranger), [])

    def test_create_does_not_overwrite(self):
        KeyStore.create(self.path, self.password).close()
        with self.assertRaises(storage.StorageError):
            KeyStore.create(self.path, self.password)

    def test_open_missing_file(self):
        with self.assertRaises(storage.StorageError):
            KeyStore.open(self.path, self.password)
        self.assertFalse(os.path.exists(self.path))

    def test_closed_store_refuses(self):
        s = KeyStore.create(self.path, self.password)
        s.close()
        with self.assertRaises(storage.StorageError):
            s.get_prekey(self.contact, self.key_id)
        with self.assertRaises(storage.StorageError):
            s.put_prekey(self.contact, self.key_id, self.prekey)
        with self.assertRaises(storage.StorageError):
            s.set_status(self.contact, self.key_id, storage.STATUS_DEPRECATED, now_ms=T0_DEP)

    def test_input_validation(self):
        with KeyStore.create(self.path, self.password) as s:
            with self.assertRaises(ValueError):
                s.put_prekey(self.contact, self.key_id + b"\x00", self.prekey)
            with self.assertRaises(ValueError):
                s.put_prekey(self.contact[:-1], self.key_id, self.prekey)
            with self.assertRaises(ValueError):
                s.put_prekey(self.contact + b"\x00", self.key_id, self.prekey)
            with self.assertRaises(ValueError):
                s.put_prekey(self.contact.hex(), self.key_id, self.prekey)
            with self.assertRaises(ValueError):
                s.put_prekey(self.contact, self.key_id, self.prekey[:-1])
            with self.assertRaises(ValueError):
                s.put_prekey(self.contact, self.key_id, self.prekey, status="UNKNOWN")
            s.put_prekey(self.contact, self.key_id, self.prekey)
            with self.assertRaises(ValueError):
                s.set_status(self.contact, self.key_id, "UNKNOWN")
            with self.assertRaises(ValueError):
                s.get_prekey(self.contact[:-1], self.key_id)
            with self.assertRaises(ValueError):
                s.list_key_ids(self.contact[:-1])


class CompositeKey(StorageBase):
    """13.7 item 1: a row is identified by the pair (contact, Key_ID)."""

    def test_two_contacts_same_key_id_stored_separately(self):
        contact2 = self._other_contact()
        prekey2 = _other(self.prekey)
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)
            s.put_prekey(contact2, self.key_id, prekey2)
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.get_prekey(self.contact, self.key_id), self.prekey)
            self.assertEqual(s.get_prekey(contact2, self.key_id), prekey2)
            self.assertEqual(s.list_key_ids(self.contact), [self.key_id])
            self.assertEqual(s.list_key_ids(contact2), [self.key_id])
            self.assertEqual(s.list_contacts(), sorted([self.contact, contact2]))
        rows = _sql(self.path, "SELECT contact_id, key_id FROM prekeys")
        self.assertEqual(sorted(rows), sorted([(self.contact, self.key_id),
                                               (contact2, self.key_id)]))

    def test_two_contacts_same_key_id_independent_status_and_delete(self):
        contact2 = self._other_contact()
        prekey2 = _other(self.prekey)
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)
            s.put_prekey(contact2, self.key_id, prekey2)
            s.set_status(self.contact, self.key_id, storage.STATUS_DEPRECATED, now_ms=T0_DEP)
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.get_status(self.contact, self.key_id),
                             storage.STATUS_DEPRECATED)
            self.assertEqual(s.get_status(contact2, self.key_id), storage.STATUS_ACTIVE)
            s.delete_prekey(self.contact, self.key_id)
            with self.assertRaises(storage.KeyNotFoundError):
                s.get_prekey(self.contact, self.key_id)
            self.assertEqual(s.get_prekey(contact2, self.key_id), prekey2)

    def test_two_contacts_same_key_id_get_different_wrappers(self):
        # 13.7 items 1–2: info = contact || Key_ID,
        # so with one KEK and one Key_ID the wrappers of two contacts are different.
        contact2 = self._other_contact()
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)
            s.put_prekey(contact2, self.key_id, self.prekey)
            kek = bytes(s._kek)
        w1 = storage.derive_wrapper(kek, self.contact, self.key_id)
        w2 = storage.derive_wrapper(kek, contact2, self.key_id)
        self.assertEqual(len(w1), 32)
        self.assertEqual(len(w2), 32)
        self.assertNotEqual(w1, w2)
        # Each blob from the disk is opened only with the wrapper of its own contact.
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        aad = b"myrtana-v2-keystore-blob" + b"\x01" + self.key_id
        for own, foreign, contact in ((w1, w2, self.contact), (w2, w1, contact2)):
            ((nonce, ct),) = _sql(
                self.path, f"SELECT nonce, ciphertext FROM prekeys WHERE {_WHERE}",
                (contact, self.key_id))
            self.assertEqual(ChaCha20Poly1305(own).decrypt(nonce, ct, aad), self.prekey)
            with self.assertRaises(InvalidTag):
                ChaCha20Poly1305(foreign).decrypt(nonce, ct, aad)

    def test_two_contacts_same_key_id_same_prekey_blobs_and_macs_differ(self):
        # Even with identical Key_IDs and plaintext, the rows on disk are different:
        # the nonce is its own for each blob, and row_mac depends on the contact.
        # The wrappers of two contacts are also different — see the test above.
        contact2 = self._other_contact()
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)
            s.put_prekey(contact2, self.key_id, self.prekey)
        rows = _sql(self.path, "SELECT nonce, ciphertext, row_mac FROM prekeys")
        self.assertEqual(len(rows), 2)
        for column in range(3):
            self.assertNotEqual(rows[0][column], rows[1][column])

    def test_primary_key_is_contact_and_key_id(self):
        KeyStore.create(self.path, self.password).close()
        info = _sql(self.path, "PRAGMA table_info(prekeys)")
        pk = sorted((r[5], r[1]) for r in info if r[5])
        self.assertEqual(pk, [(1, "contact_id"), (2, "key_id")])


class RowMac(StorageBase):
    """13.7 item 4: the MAC of the status row; all rows are checked on opening."""

    def setUp(self):
        super().setUp()
        self.other_key_id = self._other_key_id()
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)
            s.put_prekey(self.contact, self.other_key_id, os.urandom(storage.PREKEY_LEN))
            s.set_status(self.contact, self.other_key_id, storage.STATUS_DEPRECATED, now_ms=T0_DEP)

    def _assert_open_rejected(self):
        with self.assertRaises(storage.RowMacError):
            KeyStore.open(self.path, self.password)

    def test_untampered_store_opens(self):
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.get_prekey(self.contact, self.key_id), self.prekey)

    def test_status_changed_by_sql_rejected_on_open(self):
        _sql(self.path, f"UPDATE prekeys SET status = 'DEPRECATED' WHERE {_WHERE}",
             (self.contact, self.key_id))
        self._assert_open_rejected()

    def test_status_reactivated_by_sql_rejected_on_open(self):
        _sql(self.path, f"UPDATE prekeys SET status = 'ACTIVE' WHERE {_WHERE}",
             (self.contact, self.other_key_id))
        self._assert_open_rejected()

    def test_restoring_status_makes_store_open_again(self):
        # The refusal was caused by the status itself, not by a side effect of editing the file.
        _sql(self.path, f"UPDATE prekeys SET status = 'DEPRECATED' WHERE {_WHERE}",
             (self.contact, self.key_id))
        self._assert_open_rejected()
        _sql(self.path, f"UPDATE prekeys SET status = 'ACTIVE' WHERE {_WHERE}",
             (self.contact, self.key_id))
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.get_status(self.contact, self.key_id), storage.STATUS_ACTIVE)

    def test_changed_row_mac_rejected_on_open(self):
        _flip_first_byte(self.path, "row_mac", self.contact, self.key_id)
        self._assert_open_rejected()

    def test_row_macs_swapped_between_rows_rejected(self):
        ((m1,),) = _sql(self.path, f"SELECT row_mac FROM prekeys WHERE {_WHERE}",
                        (self.contact, self.key_id))
        ((m2,),) = _sql(self.path, f"SELECT row_mac FROM prekeys WHERE {_WHERE}",
                        (self.contact, self.other_key_id))
        _sql(self.path, f"UPDATE prekeys SET row_mac = ? WHERE {_WHERE}",
             (m2, self.contact, self.key_id))
        _sql(self.path, f"UPDATE prekeys SET row_mac = ? WHERE {_WHERE}",
             (m1, self.contact, self.other_key_id))
        self._assert_open_rejected()

    def test_row_moved_to_other_contact_rejected_on_open(self):
        _sql(self.path, f"UPDATE prekeys SET contact_id = ? WHERE {_WHERE}",
             (self._other_contact(), self.contact, self.key_id))
        self._assert_open_rejected()

    def test_row_moved_to_other_key_id_rejected_on_open(self):
        new_id = _other(self.key_id)
        while new_id == self.other_key_id:
            new_id = _other(self.key_id)
        _sql(self.path, f"UPDATE prekeys SET key_id = ? WHERE {_WHERE}",
             (new_id, self.contact, self.key_id))
        self._assert_open_rejected()

    def test_row_mac_checked_only_after_password(self):
        # A wrong password on a database with a substituted status — WrongPasswordError:
        # without the KEK the rows cannot be checked.
        _sql(self.path, f"UPDATE prekeys SET status = 'DEPRECATED' WHERE {_WHERE}",
             (self.contact, self.key_id))
        with self.assertRaises(storage.WrongPasswordError):
            KeyStore.open(self.path, self.password + "x")

    def test_set_status_recomputes_row_mac(self):
        def mac_on_disk():
            ((m,),) = _sql(self.path, f"SELECT row_mac FROM prekeys WHERE {_WHERE}",
                           (self.contact, self.key_id))
            return m
        before = mac_on_disk()
        with KeyStore.open(self.path, self.password) as s:
            s.set_status(self.contact, self.key_id, storage.STATUS_DEPRECATED, now_ms=T0_DEP)
            key = bytes(s._status_mac_key)
        after = mac_on_disk()
        self.assertNotEqual(before, after)
        # 13.7 item 4 (correction A3): the MAC covers the status, the mark and the version of the row (1 -> 2)
        self.assertEqual(after, storage.row_mac(key, self.contact, self.key_id,
                                                storage.STATUS_DEPRECATED, T0_DEP, 2))
        KeyStore.open(self.path, self.password).close()

    def test_row_mac_error_is_not_wrong_password(self):
        self.assertFalse(issubclass(storage.RowMacError, storage.WrongPasswordError))
        self.assertTrue(issubclass(storage.RowMacError, storage.StorageError))


_ROW_STATE = "status, deprecated_at_ms, ver, row_mac, used_at_ms"   # used_at_ms — item 48


class RowRollback(StorageBase):
    """13.7 item 4 (correction A3, 2026-11-17): row_mac covers the status, deprecated_at_ms and
    the version of the row; the MAC of the state of the table (meta.prekeys_state_mac) catches a rollback of one row
    to its previous state with its previous, valid row_mac. The changes are made by direct SQL, without the KEK."""

    def setUp(self):
        super().setUp()
        self.other_key_id = self._other_key_id()
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)
            s.put_prekey(self.contact, self.other_key_id, os.urandom(storage.PREKEY_LEN))

    def _snapshot(self, key_id=None):
        (row,) = _sql(self.path, f"SELECT {_ROW_STATE} FROM prekeys WHERE {_WHERE}",
                      (self.contact, key_id or self.key_id))
        return row

    def _restore(self, row, key_id=None):
        _sql(self.path, "UPDATE prekeys SET status = ?, deprecated_at_ms = ?, ver = ?,"
                        f" row_mac = ?, used_at_ms = ? WHERE {_WHERE}",
             (*row, self.contact, key_id or self.key_id))

    def _state_mac_on_disk(self):
        return _sql(self.path, "SELECT value FROM meta WHERE name = 'prekeys_state_mac'")[0][0]

    def _assert_open_rejected(self):
        with self.assertRaises(storage.RowMacError):
            KeyStore.open(self.path, self.password)

    def _deprecate(self, key_id=None, now_ms=T0_DEP):
        with KeyStore.open(self.path, self.password) as s:
            s.set_status(self.contact, key_id or self.key_id, storage.STATUS_DEPRECATED,
                         now_ms=now_ms)

    def _use(self, key_id=None):
        with KeyStore.open(self.path, self.password) as s:
            with s.transaction():
                self.assertTrue(s.mark_prekey_used(self.contact, key_id or self.key_id,
                                                   now_ms=T0_USED))

    def test_version_counts_changes_and_is_on_disk(self):
        self.assertEqual(self._snapshot()[:3], ("ACTIVE", None, 1))
        self._deprecate()
        self.assertEqual(self._snapshot()[:3], ("DEPRECATED", T0_DEP, 2))
        self._use()
        self.assertEqual(self._snapshot()[:3], ("USED", T0_DEP, 3))   # the mark is kept
        self.assertEqual(self._snapshot(self.other_key_id)[:3], ("ACTIVE", None, 1))
        KeyStore.open(self.path, self.password).close()

    def test_deprecated_at_shift_rejected_on_open(self):
        self._deprecate()
        for shifted in (T0_DEP + 1, T0_DEP + 10 ** 9, 0, None):
            with self.subTest(shifted):
                _sql(self.path, f"UPDATE prekeys SET deprecated_at_ms = ? WHERE {_WHERE}",
                     (shifted, self.contact, self.key_id))
                self._assert_open_rejected()
        _sql(self.path, f"UPDATE prekeys SET deprecated_at_ms = ? WHERE {_WHERE}",
             (T0_DEP, self.contact, self.key_id))
        KeyStore.open(self.path, self.password).close()     # the refusal was caused by the mark itself

    def test_deprecated_at_set_on_active_row_rejected_on_open(self):
        _sql(self.path, f"UPDATE prekeys SET deprecated_at_ms = ? WHERE {_WHERE}",
             (T0_DEP, self.contact, self.key_id))
        self._assert_open_rejected()

    def test_non_integer_deprecated_at_rejected_on_open_without_type_error(self):
        self._deprecate()
        _sql(self.path, f"UPDATE prekeys SET deprecated_at_ms = 'x' WHERE {_WHERE}",
             (self.contact, self.key_id))
        self.assertEqual(self._snapshot()[1], "x")           # SQLite stores the row
        self._assert_open_rejected()

    def test_changed_version_rejected_on_open(self):
        self._deprecate()
        for ver in (1, 3, 2 ** 62):
            with self.subTest(ver):
                _sql(self.path, f"UPDATE prekeys SET ver = ? WHERE {_WHERE}",
                     (ver, self.contact, self.key_id))
                self._assert_open_rejected()
        _sql(self.path, f"UPDATE prekeys SET ver = 2 WHERE {_WHERE}",
             (self.contact, self.key_id))
        KeyStore.open(self.path, self.password).close()

    def test_rollback_used_to_active_with_old_mac_rejected_on_open(self):
        old = self._snapshot()
        self._use()
        self.assertEqual(self._snapshot()[0], "USED")
        self._restore(old)                                   # the previous row with its own MAC
        self.assertEqual(self._snapshot(), old)
        self._assert_open_rejected()

    def test_rollback_deprecated_to_active_with_old_mac_rejected_on_open(self):
        old = self._snapshot()
        self._deprecate()
        self._restore(old)
        self._assert_open_rejected()

    def test_rollback_to_older_deprecated_timestamp_rejected_on_open(self):
        # DEPRECATED(T0) -> ACTIVE -> DEPRECATED(T0 + 1 h): the return of the previous mark
        self._deprecate()
        old = self._snapshot()
        with KeyStore.open(self.path, self.password) as s:
            s.set_status(self.contact, self.key_id, storage.STATUS_ACTIVE)
            s.set_status(self.contact, self.key_id, storage.STATUS_DEPRECATED,
                         now_ms=T0_DEP + 3_600_000)
        self._restore(old)
        self._assert_open_rejected()

    def test_rollback_of_row_with_its_old_state_mac_rejected_when_other_row_changed(self):
        # together with the row the previous MAC of the state of the table is returned, but since then
        # another row has changed: the previous MAC of the state does not fit it
        old = self._snapshot()
        old_state = self._state_mac_on_disk()
        self._use()
        self._deprecate(self.other_key_id)
        self._restore(old)
        _sql(self.path, "UPDATE meta SET value = ? WHERE name = 'prekeys_state_mac'",
             (old_state,))
        self._assert_open_rejected()

    def test_whole_table_rollback_is_not_detected_accepted_risk(self):
        # Accepted risk (13.7 items 4 and 8): a return of ALL rows of prekeys and of the MAC of the state
        # to one previous moment is indistinguishable from a rollback of the file and is not detected.
        old = self._snapshot()
        old_state = self._state_mac_on_disk()
        self._use()
        self._restore(old)
        _sql(self.path, "UPDATE meta SET value = ? WHERE name = 'prekeys_state_mac'",
             (old_state,))
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.get_prekey_meta(self.contact, self.key_id),
                             (storage.STATUS_ACTIVE, None))

    def test_row_deleted_by_sql_rejected_on_open(self):
        _sql(self.path, f"DELETE FROM prekeys WHERE {_WHERE}", (self.contact, self.key_id))
        self._assert_open_rejected()

    def test_deleted_row_reinserted_by_sql_rejected_on_open(self):
        (full,) = _sql(self.path, f"SELECT * FROM prekeys WHERE {_WHERE}",
                       (self.contact, self.key_id))
        with KeyStore.open(self.path, self.password) as s:
            s.delete_prekey(self.contact, self.key_id)
        KeyStore.open(self.path, self.password).close()      # deletion through KeyStore — normal
        _sql(self.path, "INSERT INTO prekeys VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", full)   # + used_at_ms (item 48)
        self._assert_open_rejected()

    def test_missing_or_changed_state_mac_rejected_on_open(self):
        state = self._state_mac_on_disk()
        self.assertEqual(len(state), 32)
        _sql(self.path, "UPDATE meta SET value = ? WHERE name = 'prekeys_state_mac'",
             (bytes([state[0] ^ 1]) + state[1:],))
        self._assert_open_rejected()
        _sql(self.path, "DELETE FROM meta WHERE name = 'prekeys_state_mac'")
        self._assert_open_rejected()

    def test_state_mac_on_disk_matches_independent_computation(self):
        self._deprecate()
        with KeyStore.open(self.path, self.password) as s:
            key = bytes(s._status_mac_key)
        rows = sorted(_sql(self.path, "SELECT contact_id, key_id, row_mac FROM prekeys"))
        expected = hmac.new(
            key, b"myrtana-v2-keystore-prekeys-state" + len(rows).to_bytes(8, "big")
            + b"".join(r[2] for r in rows), hashlib.sha256).digest()
        self.assertEqual(self._state_mac_on_disk(), expected)

    def test_open_store_detects_rollback_in_get_prekey_meta(self):
        old = self._snapshot()
        self._use()
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.get_prekey_meta(self.contact, self.key_id)[0],
                             storage.STATUS_USED)
            self._restore(old)                               # rollback while the store is open
            with self.assertRaises(storage.RowMacError):
                s.get_prekey_meta(self.contact, self.key_id)
            # the rollback of one row is visible also when a neighbouring row is read
            with self.assertRaises(storage.RowMacError):
                s.get_prekey_meta(self.contact, self.other_key_id)

    def test_open_store_shift_of_deprecated_at_detected_in_get_prekey_meta(self):
        self._deprecate()
        with KeyStore.open(self.path, self.password) as s:
            _sql(self.path, f"UPDATE prekeys SET deprecated_at_ms = ? WHERE {_WHERE}",
                 (T0_DEP + 10 ** 9, self.contact, self.key_id))
            with self.assertRaises(storage.RowMacError):
                s.get_prekey_meta(self.contact, self.key_id)

    def test_write_to_other_row_does_not_legalize_rollback(self):
        # A write recomputes the MAC of the state. If the state were not checked before the write,
        # a status change of a neighbouring row would legitimize the rollback.
        old = self._snapshot()
        self._use()
        with KeyStore.open(self.path, self.password) as s:
            self._restore(old)
            state = self._state_mac_on_disk()
            with self.assertRaises(storage.RowMacError):
                s.set_status(self.contact, self.other_key_id, storage.STATUS_DEPRECATED,
                             now_ms=T0_DEP)
            with self.assertRaises(storage.RowMacError):
                s.put_prekey(self.contact, _other(self.key_id), os.urandom(32))
            with self.assertRaises(storage.RowMacError):
                s.delete_prekey(self.contact, self.other_key_id)
            with self.assertRaises(storage.RowMacError):
                with s.transaction():
                    s.mark_prekey_used(self.contact, self.other_key_id, now_ms=T0_USED)
            self.assertEqual(self._state_mac_on_disk(), state)
            self.assertEqual(self._snapshot(self.other_key_id)[:3], ("ACTIVE", None, 1))
        self._assert_open_rejected()

    def test_failed_transaction_leaves_state_mac_and_rows_unchanged(self):
        state = self._state_mac_on_disk()
        row = self._snapshot()
        with KeyStore.open(self.path, self.password) as s:
            with self.assertRaises(RuntimeError):
                with s.transaction():
                    s.mark_prekey_used(self.contact, self.key_id, now_ms=T0_USED)
                    s.set_status(self.contact, self.other_key_id,
                                 storage.STATUS_DEPRECATED, now_ms=T0_DEP)
                    raise RuntimeError("test")
            self.assertEqual(s.get_prekey_meta(self.contact, self.key_id),
                             (storage.STATUS_ACTIVE, None))
        self.assertEqual(self._state_mac_on_disk(), state)
        self.assertEqual(self._snapshot(), row)
        KeyStore.open(self.path, self.password).close()

    def test_several_changes_in_one_transaction_reopen(self):
        with KeyStore.open(self.path, self.password) as s:
            with s.transaction():
                s.put_prekey(self.contact, _other(self.key_id), os.urandom(32))
                s.set_status(self.contact, self.other_key_id,
                             storage.STATUS_DEPRECATED, now_ms=T0_DEP)
                # reading the changed row inside the same transaction
                self.assertEqual(s.get_prekey_meta(self.contact, self.other_key_id),
                                 (storage.STATUS_DEPRECATED, T0_DEP))
                s.mark_prekey_used(self.contact, self.key_id, now_ms=T0_USED)
            self.assertEqual(s.get_prekey_meta(self.contact, self.key_id)[0],
                             storage.STATUS_USED)
        KeyStore.open(self.path, self.password).close()


class Password(StorageBase):
    """13.7 item 6: NFC, UTF-8, an empty password is rejected; only str."""

    NFC = "passé"       # "é" as one code point
    NFD = "passé"      # "e" + a combining acute accent

    def test_nfc_and_nfd_forms_differ_as_strings(self):
        self.assertNotEqual(self.NFC, self.NFD)
        self.assertNotEqual(self.NFC.encode("utf-8"), self.NFD.encode("utf-8"))
        self.assertEqual(unicodedata.normalize("NFC", self.NFD), self.NFC)

    def test_nfc_equivalent_passwords_give_same_bytes_and_kek(self):
        self.assertEqual(storage.normalize_password(self.NFC),
                         storage.normalize_password(self.NFD))
        self.assertEqual(storage.normalize_password(self.NFD), self.NFC.encode("utf-8"))
        salt = os.urandom(storage.SALT_LEN)
        self.assertEqual(storage.derive_kek(self.NFC, salt),
                         storage.derive_kek(self.NFD, salt))

    def test_store_created_with_nfd_opens_with_nfc_and_back(self):
        with KeyStore.create(self.path, self.NFD) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)
        with KeyStore.open(self.path, self.NFC) as s:
            self.assertEqual(s.get_prekey(self.contact, self.key_id), self.prekey)
        with KeyStore.open(self.path, self.NFD) as s:
            self.assertEqual(s.get_prekey(self.contact, self.key_id), self.prekey)

    def test_non_equivalent_password_rejected(self):
        KeyStore.create(self.path, self.NFC).close()
        with self.assertRaises(storage.WrongPasswordError):
            KeyStore.open(self.path, "passe")  # without the accent — a different row

    def test_empty_password_rejected(self):
        path = os.path.join(self._tmp.name, "empty-pw.sqlite")
        with self.assertRaises(ValueError):
            KeyStore.create(path, "")
        self.assertFalse(os.path.exists(path))  # a refusal before the file is created
        with self.assertRaises(ValueError):
            storage.derive_kek("", os.urandom(storage.SALT_LEN))
        with self.assertRaises(ValueError):
            storage.normalize_password("")
        KeyStore.create(self.path, self.password).close()
        with self.assertRaises(ValueError):
            KeyStore.open(self.path, "")

    def test_bytes_password_rejected(self):
        path = os.path.join(self._tmp.name, "bytes-pw.sqlite")
        for bad in (b"password", bytearray(b"password"), b"", None, 12345):
            with self.assertRaises(ValueError, msg=type(bad).__name__):
                KeyStore.create(path, bad)
            self.assertFalse(os.path.exists(path))
            with self.assertRaises(ValueError, msg=type(bad).__name__):
                storage.derive_kek(bad, os.urandom(storage.SALT_LEN))
        KeyStore.create(self.path, self.password).close()
        with self.assertRaises(ValueError):
            KeyStore.open(self.path, self.password.encode("utf-8"))

    def test_whitespace_is_not_stripped(self):
        # Normalization is NFC only: spaces are significant.
        self.assertEqual(storage.normalize_password(" a "), b" a ")


class WrongPassword(StorageBase):
    def test_wrong_password_rejected(self):
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)
        first = "0" if self.password[0] != "0" else "1"
        wrong = first + self.password[1:]
        with self.assertRaises(storage.WrongPasswordError):
            KeyStore.open(self.path, wrong)
        # a refusal does not spoil the database
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.get_prekey(self.contact, self.key_id), self.prekey)

    def test_empty_store_wrong_password_rejected(self):
        KeyStore.create(self.path, self.password).close()
        with self.assertRaises(storage.WrongPasswordError):
            KeyStore.open(self.path, self.password + "0")

    def _set_meta(self, name, value):
        _sql(self.path, "UPDATE meta SET value = ? WHERE name = ?", (value, name))

    def _get_meta(self, name):
        return _sql(self.path, "SELECT value FROM meta WHERE name = ?", (name,))[0][0]

    def test_changed_salt_rejected(self):
        KeyStore.create(self.path, self.password).close()
        salt = self._get_meta("kek_salt")
        self._set_meta("kek_salt", bytes([salt[0] ^ 0x01]) + salt[1:])
        with self.assertRaises(storage.WrongPasswordError):
            KeyStore.open(self.path, self.password)

    def test_changed_meta_mac_rejected(self):
        KeyStore.create(self.path, self.password).close()
        mac = self._get_meta("meta_mac")
        self._set_meta("meta_mac", bytes([mac[0] ^ 0x01]) + mac[1:])
        with self.assertRaises(storage.WrongPasswordError):
            KeyStore.open(self.path, self.password)

    def test_unknown_format_version_rejected(self):
        KeyStore.create(self.path, self.password).close()
        self._set_meta("format_version", bytes([storage.FORMAT_VERSION + 1]))
        with self.assertRaises(storage.CorruptedStoreError):
            KeyStore.open(self.path, self.password)

    def test_earlier_format_version_refused_with_exact_text(self):
        """Format 2 (wrapper type tags), no migration: a database with meta.format_version 1 does not
        open; the text is exactly "storage version changed, create a new node". The byte is substituted
        before the KEK is derived, so the refusal does not depend on meta_mac."""
        KeyStore.create(self.path, self.password).close()
        self._set_meta("format_version", bytes([1]))
        with self.assertRaises(storage.StorageVersionError) as ctx:
            KeyStore.open(self.path, self.password)
        self.assertEqual(str(ctx.exception), "storage version changed, create a new node")
        self.assertIsInstance(ctx.exception, storage.CorruptedStoreError)
        # the file is not changed by the refusal
        self.assertEqual(self._get_meta("format_version"), bytes([1]))

    def test_earlier_format_version_with_valid_meta_mac_refused(self):
        """A complete format 1 database (meta_mac recomputed for version 1 with the real key) is
        refused in the same way: the version check is not a MAC check."""
        with KeyStore.create(self.path, self.password) as s:
            kek = bytes(s._kek)
        salt = self._get_meta("kek_salt")
        meta_key = storage.derive_mac_keys(kek)[1]
        self._set_meta("format_version", bytes([1]))
        self._set_meta("meta_mac", storage.meta_mac(meta_key, salt, 1))
        with self.assertRaises(storage.StorageVersionError) as ctx:
            KeyStore.open(self.path, self.password)
        self.assertEqual(str(ctx.exception), "storage version changed, create a new node")

    def test_current_format_version_opens(self):
        """A new database (format 2) opens; an epoch and a queued message with an equal id under one
        contact are both written and read back after reopening."""
        contact, ident, ck = os.urandom(32), os.urandom(16), os.urandom(32)
        with KeyStore.create(self.path, self.password) as s:
            with s.transaction():
                s.epoch_put(contact, ident, ck, 1, 1000)
            s.send_queue_insert(contact, ident, 1000, b"queued text")
        self.assertEqual(self._get_meta("format_version"), bytes([storage.FORMAT_VERSION]))
        self.assertEqual(storage.FORMAT_VERSION, 2)
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.epoch_get(contact, ident), (ck, 1))
            self.assertEqual(s.send_queue_get(contact, ident), ("WAITING_KEYS", 1000, b"queued text"))

    def test_not_a_keystore_rejected(self):
        with open(self.path, "wb") as f:
            f.write(os.urandom(4096))
        with self.assertRaises(storage.CorruptedStoreError):
            KeyStore.open(self.path, self.password)

    def test_meta_mac_on_disk_matches_independent_computation(self):
        # 13.7 item 5, an independent recomputation through hmac, without storage and derive.
        with KeyStore.create(self.path, self.password) as s:
            kek = bytes(s._kek)
        salt = self._get_meta("kek_salt")
        prk_mac = hmac.new(b"myrtana-v2-keystore-mac-v1", kek, hashlib.sha256).digest()
        meta_key = hmac.new(prk_mac, b"meta-mac-v1" + b"\x01", hashlib.sha256).digest()
        body = (b"myrtana-v2-keystore-meta" + b"\x02"     # format 2
                + struct.pack(">IIIII", 65536, 3, 4, 0x13, 32) + salt)
        expected = hmac.new(meta_key, body, hashlib.sha256).digest()
        self.assertEqual(self._get_meta("meta_mac"), expected)

    def test_meta_mac_covers_every_argon2_parameter(self):
        key = os.urandom(32)
        salt = os.urandom(storage.SALT_LEN)
        base = storage.meta_mac(key, salt, storage.FORMAT_VERSION)
        self.assertEqual(base, storage.meta_mac(key, salt, storage.FORMAT_VERSION))
        self.assertNotEqual(base, storage.meta_mac(key, salt, storage.FORMAT_VERSION + 1))
        self.assertNotEqual(base, storage.meta_mac(key, _other(salt), storage.FORMAT_VERSION))
        for name in ("ARGON2_M_KIB", "ARGON2_T", "ARGON2_P", "ARGON2_VERSION", "KEK_LEN"):
            original = getattr(storage, name)
            setattr(storage, name, original + 1)
            try:
                changed = storage.meta_mac(key, salt, storage.FORMAT_VERSION)
            finally:
                setattr(storage, name, original)
            self.assertNotEqual(base, changed, msg=name)


class TamperedBlob(StorageBase):
    def setUp(self):
        super().setUp()
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)

    def test_changed_ciphertext_byte_rejected(self):
        _flip_first_byte(self.path, "ciphertext", self.contact, self.key_id)
        with KeyStore.open(self.path, self.password) as s:
            with self.assertRaises(InvalidTag):
                s.get_prekey(self.contact, self.key_id)

    def test_every_ciphertext_byte_is_authenticated(self):
        ((original,),) = _sql(self.path, f"SELECT ciphertext FROM prekeys WHERE {_WHERE}",
                              (self.contact, self.key_id))
        with KeyStore.open(self.path, self.password) as s:
            for i in range(len(original)):
                changed = original[:i] + bytes([original[i] ^ 0x80]) + original[i + 1:]
                s._conn.execute(f"UPDATE prekeys SET ciphertext = ? WHERE {_WHERE}",
                                (changed, self.contact, self.key_id))
                with self.assertRaises(InvalidTag, msg=f"byte {i}"):
                    s.get_prekey(self.contact, self.key_id)
            s._conn.execute(f"UPDATE prekeys SET ciphertext = ? WHERE {_WHERE}",
                            (original, self.contact, self.key_id))
            self.assertEqual(s.get_prekey(self.contact, self.key_id), self.prekey)

    def test_changed_nonce_rejected(self):
        _flip_first_byte(self.path, "nonce", self.contact, self.key_id)
        with KeyStore.open(self.path, self.password) as s:
            with self.assertRaises(InvalidTag):
                s.get_prekey(self.contact, self.key_id)

    def test_blob_moved_to_other_key_id_rejected(self):
        # Moving a row to another Key_ID in the file is caught by the MAC of the row when
        # the store is opened (class RowMac). Here — the binding of the blob itself to the Key_ID
        # (the wrapper and the AAD): the row is moved while the store is already open.
        other = self._other_key_id()
        with KeyStore.open(self.path, self.password) as s:
            s._conn.execute(f"UPDATE prekeys SET key_id = ? WHERE {_WHERE}",
                            (other, self.contact, self.key_id))
            with self.assertRaises(InvalidTag):
                s.get_prekey(self.contact, other)
        with self.assertRaises(storage.RowMacError):
            KeyStore.open(self.path, self.password)

    def test_blob_moved_to_other_contact_row_rejected(self):
        # 13.7 item 3: a blob (nonce and ciphertext as a whole) from the row of one contact
        # is moved by direct SQL into the row of another contact with the same Key_ID.
        # row_mac does not cover the blob, so the database opens; get_prekey must
        # give InvalidTag, not the key of the other contact.
        contact2 = self._other_contact()
        prekey2 = _other(self.prekey)
        with KeyStore.open(self.path, self.password) as s:
            s.put_prekey(contact2, self.key_id, prekey2)
        ((nonce1, ct1),) = _sql(
            self.path, f"SELECT nonce, ciphertext FROM prekeys WHERE {_WHERE}",
            (self.contact, self.key_id))
        ((nonce2, ct2),) = _sql(
            self.path, f"SELECT nonce, ciphertext FROM prekeys WHERE {_WHERE}",
            (contact2, self.key_id))
        _sql(self.path, f"UPDATE prekeys SET nonce = ?, ciphertext = ? WHERE {_WHERE}",
             (nonce1, ct1, contact2, self.key_id))
        self.assertEqual(
            _sql(self.path, f"SELECT nonce, ciphertext FROM prekeys WHERE {_WHERE}",
                 (contact2, self.key_id)), [(nonce1, ct1)])
        with KeyStore.open(self.path, self.password) as s:  # row_mac matches
            with self.assertRaises(InvalidTag):
                s.get_prekey(contact2, self.key_id)
            # the source row is not touched and is read
            self.assertEqual(s.get_prekey(self.contact, self.key_id), self.prekey)
        # An exchange of blobs in both directions: no contact receives someone else's key.
        _sql(self.path, f"UPDATE prekeys SET nonce = ?, ciphertext = ? WHERE {_WHERE}",
             (nonce2, ct2, self.contact, self.key_id))
        with KeyStore.open(self.path, self.password) as s:
            for contact in (self.contact, contact2):
                with self.assertRaises(InvalidTag):
                    s.get_prekey(contact, self.key_id)
        # Returning the blobs to their places: the refusal was caused by the move.
        _sql(self.path, f"UPDATE prekeys SET nonce = ?, ciphertext = ? WHERE {_WHERE}",
             (nonce1, ct1, self.contact, self.key_id))
        _sql(self.path, f"UPDATE prekeys SET nonce = ?, ciphertext = ? WHERE {_WHERE}",
             (nonce2, ct2, contact2, self.key_id))
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.get_prekey(self.contact, self.key_id), self.prekey)
            self.assertEqual(s.get_prekey(contact2, self.key_id), prekey2)

    def test_blob_from_other_store_rejected(self):
        # The same password, another salt: a blob of a foreign database is not decrypted.
        path2 = os.path.join(self._tmp.name, "keys2.sqlite")
        with KeyStore.create(path2, self.password) as s2:
            s2.put_prekey(self.contact, self.key_id, self.prekey)
        ((nonce, ct),) = _sql(path2, f"SELECT nonce, ciphertext FROM prekeys WHERE {_WHERE}",
                              (self.contact, self.key_id))
        _sql(self.path, f"UPDATE prekeys SET nonce = ?, ciphertext = ? WHERE {_WHERE}",
             (nonce, ct, self.contact, self.key_id))
        with KeyStore.open(self.path, self.password) as s:
            with self.assertRaises(InvalidTag):
                s.get_prekey(self.contact, self.key_id)

    def test_blob_on_disk_matches_independent_computation(self):
        # 13.7 items 2–3: decryption of a blob from the disk without storage and derive.
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        with KeyStore.open(self.path, self.password) as s:
            kek = bytes(s._kek)
        ((nonce, ct),) = _sql(self.path, f"SELECT nonce, ciphertext FROM prekeys WHERE {_WHERE}",
                              (self.contact, self.key_id))
        prk = hmac.new(b"myrtana-v2-keystore-wrap-v1", kek, hashlib.sha256).digest()
        info = self.contact + self.key_id  # 36 bytes
        self.assertEqual(len(info), 36)
        wrapper = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
        aad = b"myrtana-v2-keystore-blob" + b"\x01" + self.key_id
        self.assertEqual(ChaCha20Poly1305(wrapper).decrypt(nonce, ct, aad), self.prekey)


class KeyDerivation(unittest.TestCase):
    def test_new_salt_gives_other_kek(self):
        password = os.urandom(24).hex()
        salt1 = os.urandom(storage.SALT_LEN)
        salt2 = bytes([salt1[0] ^ 0x01]) + salt1[1:]
        k1 = storage.derive_kek(password, salt1)
        self.assertEqual(len(k1), storage.KEK_LEN)
        self.assertEqual(k1, storage.derive_kek(password, salt1))
        self.assertNotEqual(k1, storage.derive_kek(password, salt2))

    def test_kek_matches_argon2id_parameters_of_spec(self):
        from argon2.low_level import Type, hash_secret_raw
        password = os.urandom(12).hex() + "é\u0436"  # not only ASCII
        salt = os.urandom(16)
        expected = hash_secret_raw(
            secret=unicodedata.normalize("NFC", password).encode("utf-8"), salt=salt,
            time_cost=3, memory_cost=65536, parallelism=4,
            hash_len=32, type=Type.ID, version=0x13)
        self.assertEqual(storage.derive_kek(password, salt), expected)

    def test_salt_length_enforced(self):
        with self.assertRaises(ValueError):
            storage.derive_kek("x", b"\x00" * 15)

    def test_wrapper_depends_on_kek_contact_and_key_id(self):
        kek1, kek2 = os.urandom(32), os.urandom(32)
        c1 = os.urandom(32)
        c2 = bytes([c1[0] ^ 0x01]) + c1[1:]
        c3 = c1[:-1] + bytes([c1[-1] ^ 0x01])
        kid1 = os.urandom(4)
        kid2 = bytes([kid1[0] ^ 0x01]) + kid1[1:]
        w = storage.derive_wrapper(kek1, c1, kid1)
        self.assertEqual(len(w), 32)
        self.assertEqual(w, storage.derive_wrapper(kek1, c1, kid1))
        self.assertNotEqual(w, storage.derive_wrapper(kek1, c1, kid2))
        self.assertNotEqual(w, storage.derive_wrapper(kek2, c1, kid1))
        # two contacts with the same Key_ID — different wrappers
        self.assertNotEqual(w, storage.derive_wrapper(kek1, c2, kid1))
        self.assertNotEqual(w, storage.derive_wrapper(kek1, c3, kid1))

    def test_wrapper_input_lengths_enforced(self):
        kek, contact, kid = os.urandom(32), os.urandom(32), os.urandom(4)
        with self.assertRaises(ValueError):
            storage.derive_wrapper(kek, contact[:-1], kid)
        with self.assertRaises(ValueError):
            storage.derive_wrapper(kek, contact + b"\x00", kid)
        with self.assertRaises(ValueError):
            storage.derive_wrapper(kek, contact, kid + b"\x00")
        with self.assertRaises(ValueError):
            storage.derive_wrapper(kek[:-1], contact, kid)
        with self.assertRaises(TypeError):
            storage.derive_wrapper(kek, kid)  # the previous signature without the contact

    def test_wrapper_is_hkdf_sha256_with_label(self):
        # An independent recomputation of HKDF (RFC 5869) through hmac, without derive.py:
        # info = contact (32 B) || Key_ID (4 B) — 36 bytes.
        kek, contact, kid = os.urandom(32), os.urandom(32), os.urandom(4)
        prk = hmac.new(b"myrtana-v2-keystore-wrap-v1", kek, hashlib.sha256).digest()
        info = contact + kid
        self.assertEqual(len(info), 36)
        expected = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
        self.assertEqual(storage.derive_wrapper(kek, contact, kid), expected)
        # the previous formula (info = Key_ID) gives a different value
        old = hmac.new(prk, kid + b"\x01", hashlib.sha256).digest()
        self.assertNotEqual(storage.derive_wrapper(kek, contact, kid), old)

    def test_epoch_and_queue_wrappers_differ_for_equal_ids(self):
        """Format 2 (key-domains.md, F1): the epoch and send queue wrappers under one KEK, one contact
        and an equal 16-byte id are different keys; an independent recomputation with the type tags."""
        kek, contact, ident = os.urandom(32), os.urandom(32), os.urandom(16)
        epoch = storage.epoch_wrapper(kek, contact, ident)
        queue = storage.derive_send_queue_wrapper(kek, contact, ident)
        self.assertNotEqual(epoch, queue)
        prk = hmac.new(b"myrtana-v2-keystore-wrap-v1", kek, hashlib.sha256).digest()
        self.assertEqual(epoch, hmac.new(prk, b"epoch-wrap\x00" + contact + ident + b"\x01",
                                         hashlib.sha256).digest())
        self.assertEqual(queue, hmac.new(prk, b"queue-wrap\x00" + contact + ident + b"\x01",
                                         hashlib.sha256).digest())
        untagged = hmac.new(prk, contact + ident + b"\x01", hashlib.sha256).digest()
        self.assertNotIn(untagged, (epoch, queue))
        self.assertNotEqual(storage.derive_wrapper(kek, contact, ident[:4]), epoch)

    def test_mac_keys_are_hkdf_sha256_with_labels(self):
        # 13.7 items 4–5, an independent recomputation.
        kek = os.urandom(32)
        prk_mac = hmac.new(b"myrtana-v2-keystore-mac-v1", kek, hashlib.sha256).digest()
        status_key = hmac.new(prk_mac, b"status-mac-v1" + b"\x01", hashlib.sha256).digest()
        meta_key = hmac.new(prk_mac, b"meta-mac-v1" + b"\x01", hashlib.sha256).digest()
        self.assertEqual(storage.derive_mac_keys(kek), (status_key, meta_key))
        self.assertNotEqual(status_key, meta_key)
        self.assertNotIn(storage.derive_wrapper(kek, os.urandom(32), os.urandom(4)),
                         (status_key, meta_key))

    def test_row_mac_formula(self):
        # 13.7 item 4, an independent recomputation.
        key = os.urandom(32)
        contact, kid = os.urandom(32), os.urandom(4)
        # (correction A3): status || mark (9 B) || ver (8 B, BE)
        # (item 48): || USED mark (9 B); without used_at_ms — 0x00 and 8 zeros
        for status in storage.STATUSES:
            for dep, dep_bytes in ((None, bytes(9)),
                                   (0, b"\x01" + bytes(8)),
                                   (T0_DEP, b"\x01" + T0_DEP.to_bytes(8, "big"))):
                for ver in (1, 2, 2 ** 63 - 1):
                    expected = hmac.new(
                        key, b"myrtana-v2-keystore-row" + contact + kid
                        + status.encode("ascii") + dep_bytes + ver.to_bytes(8, "big")
                        + bytes(9),
                        hashlib.sha256).digest()
                    self.assertEqual(storage.row_mac(key, contact, kid, status, dep, ver),
                                     expected)

    def test_row_mac_depends_on_every_field(self):
        key = os.urandom(32)
        contact, kid = os.urandom(32), os.urandom(4)
        A = storage.STATUS_ACTIVE
        base = storage.row_mac(key, contact, kid, A, None, 1)
        self.assertNotEqual(base, storage.row_mac(_other(key), contact, kid, A, None, 1))
        self.assertNotEqual(base, storage.row_mac(key, _other(contact), kid, A, None, 1))
        self.assertNotEqual(base, storage.row_mac(key, contact, _other(kid), A, None, 1))
        self.assertNotEqual(base, storage.row_mac(key, contact, kid,
                                                  storage.STATUS_DEPRECATED, None, 1))
        self.assertNotEqual(base, storage.row_mac(key, contact, kid,
                                                  storage.STATUS_USED, None, 1))
        # (correction A3) the time mark and the version of the row
        self.assertNotEqual(base, storage.row_mac(key, contact, kid, A, 0, 1))
        self.assertNotEqual(storage.row_mac(key, contact, kid, A, T0_DEP, 1),
                            storage.row_mac(key, contact, kid, A, T0_DEP + 1, 1))
        self.assertNotEqual(base, storage.row_mac(key, contact, kid, A, None, 2))
        with self.assertRaises(ValueError):
            storage.row_mac(key, contact, kid, "UNKNOWN", None, 1)
        with self.assertRaises(ValueError):
            storage.row_mac(key, contact[:-1], kid, A, None, 1)
        for bad_dep in (-1, "x", 1.0, True, 2 ** 63):
            with self.assertRaises(ValueError, msg=repr(bad_dep)):
                storage.row_mac(key, contact, kid, A, bad_dep, 1)
        for bad_ver in (0, -1, None, "1", True, 2 ** 63):
            with self.assertRaises(ValueError, msg=repr(bad_ver)):
                storage.row_mac(key, contact, kid, A, None, bad_ver)
        with self.assertRaises(TypeError):
            storage.row_mac(key, contact, kid, A)  # the previous signature without the mark and the version

    def test_state_mac_formula(self):
        # 13.7 item 4 (correction A3), an independent recomputation of the MAC of the state of the prekeys table.
        key = os.urandom(32)
        macs = [os.urandom(32) for _ in range(3)]
        for subset in ([], macs[:1], macs):
            expected = hmac.new(
                key, b"myrtana-v2-keystore-prekeys-state"
                + len(subset).to_bytes(8, "big") + b"".join(subset),
                hashlib.sha256).digest()
            self.assertEqual(storage.state_mac(key, subset), expected)
        self.assertNotEqual(storage.state_mac(key, macs), storage.state_mac(key, macs[::-1]))
        self.assertNotEqual(storage.state_mac(key, macs), storage.state_mac(_other(key), macs))
        with self.assertRaises(ValueError):
            storage.state_mac(key, [macs[0][:-1]])

    def test_alice_row_mac_formula(self):
        # 12.2, 11.6, an independent recomputation: label || contact || Key_ID || status
        # || ver (8 B) || received_at_ms (8 B) || mark (9 B: 0x00 || 8 zeros if
        # deprecated_at_ms is absent; otherwise 0x01 || deprecated_at_ms, 8 B BE). The mark is set
        # if and only if the status is DEPRECATED.
        key = os.urandom(32)
        contact, kid = os.urandom(32), os.urandom(4)
        recv = 1_794_700_000_000
        for status in storage.ALICE_STATUSES:
            deps = (0, recv + 5, 2 ** 63 - 1) if status == "DEPRECATED" else (None,)
            for ver in (1, 2, 2 ** 63 - 1):
                for received in (0, recv, 2 ** 63 - 1):
                    for dep in deps:
                        mark = (b"\x00" * 9 if dep is None
                                else b"\x01" + dep.to_bytes(8, "big"))
                        expected = hmac.new(
                            key, b"myrtana-v2-alice-pool-row" + contact + kid
                            + status.encode("ascii") + ver.to_bytes(8, "big")
                            + received.to_bytes(8, "big") + mark,
                            hashlib.sha256).digest()
                        self.assertEqual(
                            storage.alice_row_mac(key, contact, kid, status, ver, received, dep),
                            expected)
        base = storage.alice_row_mac(key, contact, kid, "AVAILABLE", 1, recv, None)
        self.assertNotEqual(base, storage.alice_row_mac(key, contact, kid, "AVAILABLE", 2, recv,
                                                        None))
        self.assertNotEqual(base, storage.alice_row_mac(key, contact, kid, "USED", 1, recv, None))
        self.assertNotEqual(base, storage.alice_row_mac(key, contact, kid, "AVAILABLE", 1,
                                                        recv + 1, None))
        self.assertNotEqual(base, storage.alice_row_mac(key, _other(contact), kid, "AVAILABLE",
                                                        1, recv, None))
        self.assertNotEqual(base, storage.alice_row_mac(key, contact, _other(kid), "AVAILABLE",
                                                        1, recv, None))
        self.assertNotEqual(base, storage.alice_row_mac(_other(key), contact, kid, "AVAILABLE",
                                                        1, recv, None))
        dep_mac = storage.alice_row_mac(key, contact, kid, "DEPRECATED", 2, recv, recv + 5)
        self.assertNotEqual(dep_mac, storage.alice_row_mac(key, contact, kid, "DEPRECATED", 2,
                                                           recv, recv + 6))
        self.assertNotEqual(dep_mac, storage.alice_row_mac(key, contact, kid, "DEPRECATED", 2,
                                                           recv, 0))
        for bad in (0, -1, 2 ** 63, True, 1.0, "1", None):
            with self.subTest(kind="ver", value=repr(bad)):
                with self.assertRaises(ValueError):
                    storage.alice_row_mac(key, contact, kid, "AVAILABLE", bad, recv, None)
        for bad in (-1, 2 ** 63, True, 1.0, "1", None):
            with self.subTest(kind="received", value=repr(bad)):
                with self.assertRaises(ValueError):
                    storage.alice_row_mac(key, contact, kid, "AVAILABLE", 1, bad, None)
        for bad in (-1, 2 ** 63, True, 1.0, "1", None):
            with self.subTest(kind="deprecated_at", value=repr(bad)):
                with self.assertRaises(ValueError):   # DEPRECATED without a mark or with a wrong one
                    storage.alice_row_mac(key, contact, kid, "DEPRECATED", 2, recv, bad)
        for status in ("AVAILABLE", "USED"):
            with self.subTest(kind="mark_without_deprecated", status=status):
                with self.assertRaises(ValueError):   # the mark only for DEPRECATED
                    storage.alice_row_mac(key, contact, kid, status, 1, recv, recv)
        with self.assertRaises(ValueError):
            storage.alice_row_mac(key, contact, kid, "ACTIVE", 1, recv, None)   # the status of prekeys
        with self.assertRaises(TypeError):
            storage.alice_row_mac(key, contact, kid, "AVAILABLE", 1, recv)   # without a mark
        with self.assertRaises(TypeError):
            storage.alice_row_mac(key, contact, kid, "AVAILABLE", 1)      # without received_at_ms
        with self.assertRaises(TypeError):
            storage.alice_row_mac(key, contact, kid, "AVAILABLE")         # the previous signature without the version

    def test_alice_state_mac_formula(self):
        # 12.2: the same pattern as state_mac, with its own table label.
        key = os.urandom(32)
        macs = [os.urandom(32) for _ in range(3)]
        for subset in ([], macs[:1], macs):
            expected = hmac.new(
                key, b"myrtana-v2-alice-pool-state"
                + len(subset).to_bytes(8, "big") + b"".join(subset),
                hashlib.sha256).digest()
            self.assertEqual(storage.alice_state_mac(key, subset), expected)
            # the table labels differ: the MAC of the state of prekeys does not fit the pool and vice versa
            self.assertNotEqual(storage.alice_state_mac(key, subset),
                                storage.state_mac(key, subset))
        self.assertNotEqual(storage.alice_state_mac(key, macs),
                            storage.alice_state_mac(key, macs[::-1]))
        with self.assertRaises(ValueError):
            storage.alice_state_mac(key, [macs[0][:-1]])


class WipeKeys(StorageBase):
    """Erasing of the KEK and its derivatives (step 43, item 2): a bytearray, ctypes.memset at close().
    Residual risk: the bytes from argon2 and the copies inside HKDF/HMAC cannot be erased."""

    def test_wipe_zeroes_bytearray_in_place_and_ignores_bytes(self):
        buf = bytearray(b"Z" * 32)
        storage._wipe(buf)
        self.assertEqual(bytes(buf), bytes(32))
        self.assertEqual(len(buf), 32)
        immutable = b"" * 8
        storage._wipe(immutable)                       # a no-op, it does not fail
        self.assertEqual(immutable, b"" * 8)

    def test_close_wipes_kek_and_both_mac_keys(self):
        with KeyStore.create(self.path, self.password) as s:
            kek, status_key, meta_key = s._kek, s._status_mac_key, s._meta_mac_key
            for buf in (kek, status_key, meta_key):
                self.assertIsInstance(buf, bytearray)
                self.assertTrue(any(buf))              # before close the keys are non-zero
        for buf in (kek, status_key, meta_key):
            self.assertEqual(bytes(buf), bytes(len(buf)), "after close() the buffer must be zero")
        self.assertIsNone(s._kek)
        self.assertIsNone(s._status_mac_key)
        self.assertIsNone(s._meta_mac_key)

    def test_open_path_wipes_on_close_too(self):
        KeyStore.create(self.path, self.password).close()
        s = KeyStore.open(self.path, self.password)
        kek, status_key, meta_key = s._kek, s._status_mac_key, s._meta_mac_key
        s.close()
        self.assertEqual(bytes(kek), bytes(32))
        self.assertEqual(bytes(status_key), bytes(32))
        self.assertEqual(bytes(meta_key), bytes(32))

    def test_wrong_password_wipes_derived_buffers(self):
        KeyStore.create(self.path, self.password).close()
        wiped = []
        real = storage._wipe
        with unittest.mock.patch.object(storage, "_wipe", side_effect=lambda b: (wiped.append(len(b)), real(b))[1]):
            with self.assertRaises(storage.WrongPasswordError):
                KeyStore.open(self.path, self.password + "x")
        self.assertEqual(sorted(wiped), [32, 32, 32])  # KEK, STATUS_MAC_KEY, META_MAC_KEY


class OnDisk(StorageBase):
    def _file_bytes(self):
        data = b""
        for name in os.listdir(self._tmp.name):
            with open(os.path.join(self._tmp.name, name), "rb") as f:
                data += f.read()
        return data

    def test_no_secrets_on_disk(self):
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)
            s.set_status(self.contact, self.key_id, storage.STATUS_DEPRECATED, now_ms=T0_DEP)
            kek = bytes(s._kek)
            wrapper = storage.derive_wrapper(kek, self.contact, self.key_id)
            status_key, meta_key = storage.derive_mac_keys(kek)
        data = self._file_bytes()
        self.assertNotIn(self.prekey, data)
        self.assertNotIn(self.password.encode("utf-8"), data)
        self.assertNotIn(kek, data)
        self.assertNotIn(wrapper, data)
        self.assertNotIn(status_key, data)
        self.assertNotIn(meta_key, data)

    def test_tables_and_columns(self):
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)
        tables = sorted(r[0] for r in _sql(
            self.path, "SELECT name FROM sqlite_master WHERE type = 'table'"))
        cols = [r[1] for r in _sql(self.path, "PRAGMA table_info(prekeys)")]
        meta = sorted(r[0] for r in _sql(self.path, "SELECT name FROM meta"))
        (row,) = _sql(self.path, "SELECT contact_id, key_id, nonce, ciphertext, status,"
                                 " row_mac FROM prekeys")
        # create() creates all the tables of PROTOCOL_A_SCHEMA at once
        self.assertEqual(tables, sorted(["meta", "prekeys"] + list(storage._protocol_a_layout())))
        # deprecated_at_ms — the mark of the transition to DEPRECATED (step 47d); the status USED is allowed
        # ver — the version counter of the row; prekeys_state_mac — the MAC of the state of the table (correction A3)
        self.assertEqual(cols, ["contact_id", "key_id", "nonce", "ciphertext", "status",
                                "row_mac", "deprecated_at_ms", "ver", "used_at_ms"])   # used_at_ms — item 48
        # alice_pool_state_mac — the MAC of the state of the alice_pool table (12.2, 2026-11-17): written
        # when the store is created, together with the alice_pool table itself
        # state_mac.pending_hard_reset — the MAC of the state of pending_hard_reset in format 2
        # (integrity-layer-v1.md, section 3; item 36): written at creation (n = 0)
        # epoch_keys_state_mac — the MAC of the state of the epoch_keys table (17.3,)
        # send_queue_state_mac — the MAC of the state of the send_queue table
        self.assertEqual(meta, ["alice_pool_state_mac", "contacts_state_mac",
                                "epoch_keys_state_mac", "format_version",
                                "kek_salt", "meta_mac", "prekeys_state_mac",
                                "send_queue_state_mac", "state_mac.pending_hard_reset"])
        self.assertEqual(row[0], self.contact)
        self.assertEqual(row[1], self.key_id)
        self.assertEqual(len(row[2]), 12)
        self.assertEqual(len(row[3]), 48)  # 32 bytes of the key + 16 bytes of the tag
        self.assertEqual(row[4], "ACTIVE")
        self.assertEqual(len(row[5]), 32)

    def test_nonce_is_fresh_per_blob(self):
        other = self._other_key_id()
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.contact, self.key_id, self.prekey)
            s.put_prekey(self.contact, other, self.prekey)
        rows = _sql(self.path, "SELECT nonce, ciphertext FROM prekeys")
        self.assertNotEqual(rows[0][0], rows[1][0])
        self.assertNotEqual(rows[0][1], rows[1][1])

    def test_repr_has_no_secrets(self):
        with KeyStore.create(self.path, self.password) as s:
            text = repr(s)
            self.assertNotIn(s._kek.hex(), text)
            self.assertNotIn(s._status_mac_key.hex(), text)
            self.assertNotIn(self.password, text)


class EpochActivity(StorageBase):
    """epoch_keys.last_active_ms and created_at_ms (11.6):
    the time of the last activity and the creation time of the epoch, Unix ms. Both enter the AAD of the blob together
    with last_msg_index and into row_mac."""
    CK = bytes(range(32))
    T1 = T0_DEP
    T2 = T0_DEP + 60_000

    def setUp(self):
        super().setUp()
        self.epoch = os.urandom(16)
        self.store = KeyStore.create(self.path, self.password)
        self.addCleanup(self.store.close)
        self.db = self.store.protocol_a_db()
        with self.store.transaction():
            self.store.epoch_put(self.contact, self.epoch, self.CK, 1, self.T1)

    def _row(self):
        # the order of the columns: 0 contact_id, 1 epoch_id, 2 last_msg_index, 3 last_active_ms,
        # 4 created_at_ms, 5 nonce, 6 ciphertext, 7 row_mac, 8 ver (17.3,)
        return self.db.execute("SELECT * FROM epoch_keys").fetchone()

    def test_column_in_schema(self):
        cols = ["contact_id", "epoch_id", "last_msg_index", "last_active_ms", "created_at_ms",
                "nonce", "ciphertext", "row_mac", "ver"]
        self.assertEqual([r[1] for r in self.db.execute("PRAGMA table_info(epoch_keys)")], cols)
        self.store.close()
        self.assertEqual([r[1] for r in _sql(self.path, "PRAGMA table_info(epoch_keys)")], cols)

    def test_row_mac_formula(self):
        # 11.6 / 17.3: HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-epoch-row" || contact || epoch_id
        #       || BE16(last) || BE64(last_active_ms) || BE64(created_at_ms) || BE64(ver)
        #       || nonce || ciphertext); ver = 1 for a fresh row
        row = self._row()
        last, active, created, nonce, ct, mac = row[2], row[3], row[4], row[5], row[6], row[7]
        ver = row[8]
        body = (b"myrtana-v2-epoch-row" + self.contact + self.epoch + last.to_bytes(2, "big")
                + active.to_bytes(8, "big") + created.to_bytes(8, "big")
                + (1).to_bytes(8, "big") + nonce + ct)
        self.assertEqual(len(mac), 32)
        self.assertEqual(created, self.T1)
        self.assertEqual(ver, 1)
        self.assertEqual(mac, storage.epoch_row_mac(self.store._status_mac_key, self.contact,
                                                    self.epoch, last, active, created, 1,
                                                    nonce, ct))
        self.assertEqual(mac, hmac.new(bytes(self.store._status_mac_key), body,
                                       hashlib.sha256).digest())

    def test_row_mac_length_checked_by_schema(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE epoch_keys SET row_mac = ?", (bytes(31),))

    def test_row_mac_tamper_detected(self):
        # (b) a byte of row_mac is damaged, the blob and the columns are the previous ones
        mac = self._row()[7]
        self.db.execute("UPDATE epoch_keys SET row_mac = ?", (bytes([mac[0] ^ 1]) + mac[1:],))
        with self.assertRaisesRegex(storage.RowMacError, "row_mac"):
            self.store.epoch_get(self.contact, self.epoch)
        with self.assertRaisesRegex(storage.RowMacError, "row_mac"):
            self.store.epoch_last_active(self.contact, self.epoch)

    def test_nonce_or_ciphertext_swap_detected_by_row_mac(self):
        # (c) a substitution of the nonce or ciphertext with the old row_mac; the AEAD is not recomputed
        nonce, ct = self._row()[5], self._row()[6]
        new_nonce = bytes([nonce[0] ^ 1]) + nonce[1:]
        new_ct = bytes([ct[0] ^ 1]) + ct[1:]
        for column, value in (("nonce", new_nonce), ("ciphertext", new_ct)):
            with self.subTest(column=column):
                self.db.execute(f"UPDATE epoch_keys SET {column} = ?", (value,))
                with self.assertRaisesRegex(storage.RowMacError, "row_mac"):
                    self.store.epoch_get(self.contact, self.epoch)
                self.db.execute(f"UPDATE epoch_keys SET {column} = ?",
                                (nonce if column == "nonce" else ct,))
        self.assertEqual(self.store.epoch_get(self.contact, self.epoch), (self.CK, 1))

    def test_last_msg_index_tamper_detected_by_row_mac(self):
        # (d) a substitution of last_msg_index with the old row_mac
        self.db.execute("UPDATE epoch_keys SET last_msg_index = 2")
        with self.assertRaisesRegex(storage.RowMacError, "row_mac"):
            self.store.epoch_get(self.contact, self.epoch)
        with self.assertRaisesRegex(storage.RowMacError, "row_mac"):
            self.store.epoch_last_active(self.contact, self.epoch)

    def test_put_then_get_returns_time(self):
        self.assertEqual(self.store.epoch_last_active(self.contact, self.epoch), self.T1)
        self.assertEqual(self.store.epoch_get(self.contact, self.epoch), (self.CK, 1))

    def test_repeated_put_updates_time(self):
        with self.store.transaction():
            self.store.epoch_put(self.contact, self.epoch, self.CK, 2, self.T2)
        self.assertEqual(self.store.epoch_last_active(self.contact, self.epoch), self.T2)
        self.assertEqual(self.store.epoch_get(self.contact, self.epoch), (self.CK, 2))

    def test_created_is_written_once(self):
        # 11.6: created_at_ms is written at the first epoch_put and does not change on a repeated write
        with self.store.transaction():
            self.store.epoch_put(self.contact, self.epoch, self.CK, 2, self.T2)
        row = self._row()
        self.assertEqual(row[4], self.T1)
        self.assertEqual(row[3], self.T2)

    def test_clock_back_keeps_created_above_last_active(self):
        # clocks that went back between writes: created_at_ms > last_active_ms — the state is allowed,
        # GC_Time takes the maximum (see Collector.test_gc_time_is_max_of_created_and_last_active)
        with self.store.transaction():
            self.store.epoch_put(self.contact, self.epoch, self.CK, 2, self.T1 - 1000)
        row = self._row()
        self.assertEqual((row[4], row[3]), (self.T1, self.T1 - 1000))
        self.assertEqual(self.store.epoch_get(self.contact, self.epoch), (self.CK, 2))

    def test_boundary_values_roundtrip(self):
        for value in (0, storage.MAX_SQL_INT):
            with self.subTest(value=value):
                with self.store.transaction():
                    self.store.epoch_put(self.contact, self.epoch, self.CK, 1, value)
                self.assertEqual(self.store.epoch_last_active(self.contact, self.epoch), value)

    def test_put_rejects_bad_now_ms(self):
        for bad in (-1, storage.MAX_SQL_INT + 1, 1.0, True, None, "1"):
            with self.subTest(bad=bad):
                with self.store.transaction():
                    with self.assertRaises(ValueError):
                        self.store.epoch_put(self.contact, self.epoch, self.CK, 1, bad)
        self.assertEqual(self.store.epoch_last_active(self.contact, self.epoch), self.T1)

    def test_aad_is_contact_epoch_index_and_times(self):
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        nonce, ct, last, active, created = self.db.execute(
            "SELECT nonce, ciphertext, last_msg_index, last_active_ms, created_at_ms"
            " FROM epoch_keys").fetchone()
        key = storage.epoch_wrapper(self.store._kek, self.contact, self.epoch)
        aad = (self.contact + self.epoch + last.to_bytes(2, "big") + active.to_bytes(8, "big")
               + created.to_bytes(8, "big"))
        self.assertEqual(ChaCha20Poly1305(key).decrypt(nonce, ct, aad), self.CK)
        with self.assertRaises(InvalidTag):   # without created_at_ms in the AAD — it is not decrypted
            ChaCha20Poly1305(key).decrypt(nonce, ct,
                                          self.contact + self.epoch + last.to_bytes(2, "big")
                                          + active.to_bytes(8, "big"))

    def test_last_active_tamper_detected_by_aead(self):
        # direct SQL without the recomputation of the blob and row_mac
        self.db.execute("UPDATE epoch_keys SET last_active_ms = ?", (self.T2,))
        with self.assertRaises(storage.RowMacError):
            self.store.epoch_last_active(self.contact, self.epoch)
        with self.assertRaises(storage.RowMacError):
            self.store.epoch_get(self.contact, self.epoch)

    def test_last_active_negative_refused_by_check(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE epoch_keys SET last_active_ms = -1")

    def test_last_msg_index_tamper_still_detected(self):
        # compatibility: last_msg_index is still in the AAD
        self.db.execute("UPDATE epoch_keys SET last_msg_index = 2")
        with self.assertRaises(storage.RowMacError):
            self.store.epoch_get(self.contact, self.epoch)
        with self.assertRaises(storage.RowMacError):
            self.store.epoch_last_active(self.contact, self.epoch)

    def test_created_tamper_detected_by_row_mac(self):
        # a substitution of created_at_ms by direct SQL: row_mac does not match; epoch_put does not "legitimize" the row
        self.db.execute("UPDATE epoch_keys SET created_at_ms = ?", (self.T2,))
        with self.assertRaisesRegex(storage.RowMacError, "row_mac"):
            self.store.epoch_get(self.contact, self.epoch)
        with self.assertRaisesRegex(storage.RowMacError, "row_mac"):
            self.store.epoch_last_active(self.contact, self.epoch)
        with self.store.transaction():
            with self.assertRaises(storage.RowMacError):
                self.store.epoch_put(self.contact, self.epoch, self.CK, 2, self.T2)
        self.assertEqual(self._row()[4], self.T2)     # the direct SQL remained as it was, without a write

    def test_created_tamper_with_recomputed_row_mac_caught_by_aad(self):
        # An attacker with the KEK (beyond the threat model, section 15): row_mac is recomputed correctly, the blob and the AAD
        # are the previous ones. The second line is the AEAD: created_at_ms is in the AAD.
        last, active, nonce, ct = self.db.execute(
            "SELECT last_msg_index, last_active_ms, nonce, ciphertext FROM epoch_keys").fetchone()
        forged = storage.epoch_row_mac(self.store._status_mac_key, self.contact, self.epoch,
                                       last, active, self.T2, 1, nonce, ct)
        self.db.execute("UPDATE epoch_keys SET created_at_ms = ?, row_mac = ?",
                        (self.T2, forged))
        # the owner of the KEK recomputes the MAC of the state of the table too (17.3), otherwise it is caught by the owner
        self.db.execute("UPDATE meta SET value = ? WHERE name = 'epoch_keys_state_mac'",
                        (storage.epoch_state_mac(self.store._status_mac_key, [forged]),))
        with self.assertRaisesRegex(storage.RowMacError, "AAD"):
            self.store.epoch_get(self.contact, self.epoch)

    def test_whole_row_rollback_detected_by_state_mac(self):
        # 17.3, a rollback of the whole row (all columns, including the blob, the times, ver and
        # the previous valid row_mac) is detected by the MAC of the state of the table: the row_mac of the row
        # matches, but epoch_keys_state_mac in meta has already been computed over the new row.
        old = self._row()
        with self.store.transaction():
            self.store.epoch_put(self.contact, self.epoch, bytes(32), 3, self.T2)
        self.db.execute("INSERT OR REPLACE INTO epoch_keys (contact_id, epoch_id,"
                        " last_msg_index, last_active_ms, created_at_ms, nonce, ciphertext,"
                        " row_mac, ver) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", tuple(old))
        with self.assertRaisesRegex(storage.RowMacError, "state MAC"):
            self.store.epoch_get(self.contact, self.epoch)
        with self.assertRaises(storage.RowMacError):
            self.store.epoch_last_active(self.contact, self.epoch)
        self.store.close()
        with self.assertRaises(storage.RowMacError):
            KeyStore.open(self.path, self.password)



class _FailOnSecondDelete:
    """A connection wrapper for KeyStore._db: the second DELETE raises an error in the middle of the collection."""

    def __init__(self, conn):
        self._conn = conn
        self.deletes = 0

    def execute(self, sql, *args):
        if sql.lstrip().upper().startswith("DELETE"):
            self.deletes += 1
            if self.deletes == 2:
                raise sqlite3.OperationalError("failure on the second DELETE (test)")
        return self._conn.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self._conn, name)


class Collector(StorageBase):
    """Step 48, garbage collection (11.6): DEPRECATED by deprecated_at_ms, epochs by last_active_ms.
    The boundary is inclusive: at now == mark + W + D the row remains; at now > ... it is deleted."""
    T = T0_DEP
    RET = 604_800_000 + 300_000          # W + D, ms
    CK = bytes(range(32))

    def _add(self, s, key_id, *, contact=None, dep=None, used=None):
        # used — the mark used_at_ms (item 48); None — the row is not moved to USED
        contact = contact or self.contact
        s.put_prekey(contact, key_id, os.urandom(storage.PREKEY_LEN))
        if dep is not None:
            s.set_status(contact, key_id, storage.STATUS_DEPRECATED, now_ms=dep)
        if used is not None:
            with s.transaction():
                self.assertTrue(s.mark_prekey_used(contact, key_id, now_ms=used))

    def _create(self, fill=None):
        with KeyStore.create(self.path, self.password) as s:
            if fill is not None:
                fill(s)

    def _collect(self, now_ms):
        with KeyStore.open(self.path, self.password) as s:
            return s.collect_prekeys(now_ms)

    def _ids(self, contact=None):
        with KeyStore.open(self.path, self.password) as s:
            return sorted(s.list_key_ids(contact or self.contact))

    def test_deprecated_boundary_inclusive(self):
        self._create(lambda s: self._add(s, self.key_id, dep=self.T))
        self.assertEqual(self._collect(self.T + self.RET), 0)
        self.assertEqual(self._ids(), [self.key_id])
        self.assertEqual(self._collect(self.T + self.RET + 1), 1)
        self.assertEqual(self._ids(), [])

    def test_active_and_used_never_collected(self):
        # Item 48: USED is collected by used_at_ms + W + D. Here the DEPRECATED mark of the USED row is
        # old (it would have expired), but used_at_ms is fresh — the row remains: the period of USED is not counted
        # from deprecated_at_ms. ACTIVE is never collected.
        def fill(s):
            self._add(s, self.key_id, dep=self.T)                  # DEPRECATED, expired
            self._add(s, self.other_key_id)                        # ACTIVE
            self._add(s, self.third_key_id, dep=self.T,
                      used=self.T + 10 * self.RET)                 # USED, the DEPRECATED mark is old
        self.other_key_id = self._other_key_id()
        self.third_key_id = _other(self.key_id)
        self._create(fill)
        self.assertEqual(self._collect(self.T + 10 * self.RET), 1)
        self.assertEqual(self._ids(), sorted([self.other_key_id, self.third_key_id]))
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.get_status(self.contact, self.other_key_id), storage.STATUS_ACTIVE)
            self.assertEqual(s.get_status(self.contact, self.third_key_id), storage.STATUS_USED)

    def test_state_mac_consistent_after_collect(self):
        self.other_key_id = self._other_key_id()

        def fill(s):
            self._add(s, self.key_id, dep=self.T)
            self._add(s, self.other_key_id, dep=self.T + self.RET)  # the period has not expired yet
        self._create(fill)
        self.assertEqual(self._collect(self.T + self.RET + 1), 1)
        # reopening passes the row_mac check of all rows and the state_mac without RowMacError
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.get_prekey_meta(self.contact, self.other_key_id),
                             (storage.STATUS_DEPRECATED, self.T + self.RET))
            with s.transaction():                # item 48: into USED — only mark_prekey_used
                s.mark_prekey_used(self.contact, self.other_key_id, now_ms=self.T + self.RET + 1)
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.get_status(self.contact, self.other_key_id), storage.STATUS_USED)
        self.assertEqual(self._collect(self.T + self.RET + 1), 0)  # a repeated collection — nothing

    def test_rollback_on_failure_mid_collect(self):
        k2 = self._other_key_id()
        k3 = _other(self.key_id)
        self._create(lambda s: [self._add(s, k, dep=self.T)
                                for k in (self.key_id, k2, k3)])
        with KeyStore.open(self.path, self.password) as s:
            proxy = _FailOnSecondDelete(s._db())
            with unittest.mock.patch.object(s, "_db", return_value=proxy):
                with self.assertRaises(sqlite3.OperationalError):
                    s.collect_prekeys(self.T + self.RET + 1)
            self.assertEqual(proxy.deletes, 2)   # the first DELETE was executed and rolled back
        self.assertEqual(self._ids(), sorted([self.key_id, k2, k3]))
        self.assertEqual(self._collect(self.T + self.RET + 1), 3)
        self.assertEqual(self._ids(), [])

    def test_other_contact_fresh_rows_kept(self):
        contact_b = self._other_contact()
        k_fresh_a = self._other_key_id()
        k_fresh_b = _other(self.key_id)

        def fill(s):
            # one Key_ID for two contacts: the expired rows of both are deleted, the fresh ones remain
            self._add(s, self.key_id, dep=self.T)
            self._add(s, k_fresh_a, dep=self.T + self.RET)
            self._add(s, self.key_id, contact=contact_b, dep=self.T)
            self._add(s, k_fresh_b, contact=contact_b, dep=self.T + 1000)
        self._create(fill)
        self.assertEqual(self._collect(self.T + self.RET + 1), 2)
        self.assertEqual(self._ids(), [k_fresh_a])
        self.assertEqual(self._ids(contact_b), [k_fresh_b])

    def test_epoch_boundary(self):
        epoch = os.urandom(16)

        def fill(s):
            s.protocol_a_db()
            with s.transaction():
                s.epoch_put(self.contact, epoch, self.CK, 1, self.T)
        self._create(fill)
        with KeyStore.open(self.path, self.password) as s:
            s.protocol_a_db()
            self.assertEqual(s.collect_epoch_keys(self.T + self.RET), 0)
            self.assertTrue(s.epoch_exists(self.contact, epoch))
            self.assertEqual(s.collect_epoch_keys(self.T + self.RET + 1), 1)
            self.assertFalse(s.epoch_exists(self.contact, epoch))

    def test_active_epoch_kept(self):
        old, recent = os.urandom(16), os.urandom(16)

        def fill(s):
            s.protocol_a_db()
            with s.transaction():
                s.epoch_put(self.contact, old, self.CK, 1, self.T)
                s.epoch_put(self.contact, recent, self.CK, 2, self.T + 1_000_000)
        self._create(fill)
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.collect_epoch_keys(self.T + self.RET + 1), 1)
            self.assertFalse(s.epoch_exists(self.contact, old))
            self.assertTrue(s.epoch_exists(self.contact, recent))
            self.assertEqual(s.epoch_last_active(self.contact, recent), self.T + 1_000_000)

    def test_epoch_rollback_on_failure_mid_collect(self):
        e1, e2 = os.urandom(16), os.urandom(16)

        def fill(s):
            s.protocol_a_db()
            with s.transaction():
                s.epoch_put(self.contact, e1, self.CK, 1, self.T)
                s.epoch_put(self.contact, e2, self.CK, 1, self.T)
        self._create(fill)
        with KeyStore.open(self.path, self.password) as s:
            proxy = _FailOnSecondDelete(s._db())
            with unittest.mock.patch.object(s, "_db", return_value=proxy):
                with self.assertRaises(sqlite3.OperationalError):
                    s.collect_epoch_keys(self.T + self.RET + 1)
        with KeyStore.open(self.path, self.password) as s:
            s.protocol_a_db()
            self.assertTrue(s.epoch_exists(self.contact, e1))
            self.assertTrue(s.epoch_exists(self.contact, e2))
            self.assertEqual(s.collect_epoch_keys(self.T + self.RET + 1), 2)

    def test_tampered_epoch_row_aborts_collection(self):
        epoch = os.urandom(16)

        def fill(s):
            s.protocol_a_db()
            with s.transaction():
                s.epoch_put(self.contact, epoch, self.CK, 1, self.T)
        self._create(fill)
        # a substitution of the activity time by direct SQL: row_mac does not match, the row is not deleted
        # (17.3, the row_mac of all rows is checked already on opening)
        _sql(self.path, "UPDATE epoch_keys SET last_active_ms = ?", (self.T - 10 * self.RET,))
        with self.assertRaises(storage.RowMacError):
            KeyStore.open(self.path, self.password, now_ms=self.T + self.RET + 1)
        with self.assertRaises(storage.RowMacError):
            KeyStore.open(self.path, self.password)
        # the collection has not been run: the row is in place
        self.assertEqual(_sql(self.path, "SELECT count(*) FROM epoch_keys"), [(1,)])

    def test_gc_time_is_max_of_created_and_last_active(self):
        # GC_Time = max(created, last_active) + W + D; created > last_active (the clock went back)
        epoch = os.urandom(16)
        created = self.T + 1_000_000

        def fill(s):
            s.protocol_a_db()
            with s.transaction():
                s.epoch_put(self.contact, epoch, self.CK, 1, created)     # created = created
            with s.transaction():
                s.epoch_put(self.contact, epoch, self.CK, 2, self.T)      # last_active = T
        self._create(fill)
        with KeyStore.open(self.path, self.password) as s:
            s.protocol_a_db()
            # by last_active alone it would be deleted already at T + RET + 1: it must not be
            self.assertEqual(s.collect_epoch_keys(self.T + self.RET + 1), 0)
            self.assertEqual(s.collect_epoch_keys(created + self.RET), 0)        # inclusive
            self.assertTrue(s.epoch_exists(self.contact, epoch))
            self.assertEqual(s.collect_epoch_keys(created + self.RET + 1), 1)
            self.assertFalse(s.epoch_exists(self.contact, epoch))

    def test_gc_time_follows_last_active_when_later(self):
        epoch = os.urandom(16)
        active = self.T + 1_000_000

        def fill(s):
            s.protocol_a_db()
            with s.transaction():
                s.epoch_put(self.contact, epoch, self.CK, 1, self.T)      # created = T
            with s.transaction():
                s.epoch_put(self.contact, epoch, self.CK, 2, active)      # last_active is later
        self._create(fill)
        with KeyStore.open(self.path, self.password) as s:
            s.protocol_a_db()
            self.assertEqual(s.collect_epoch_keys(active + self.RET), 0)
            self.assertEqual(s.collect_epoch_keys(active + self.RET + 1), 1)

    def test_created_tamper_aborts_collection(self):
        epoch = os.urandom(16)

        def fill(s):
            s.protocol_a_db()
            with s.transaction():
                s.epoch_put(self.contact, epoch, self.CK, 1, self.T)
        self._create(fill)
        # a substitution of created_at_ms by direct SQL: the row is not deleted, the collection is interrupted
        # (17.3, RowMacError already comes out of open)
        _sql(self.path, "UPDATE epoch_keys SET created_at_ms = ?", (self.T - 10 * self.RET,))
        with self.assertRaises(storage.RowMacError):
            KeyStore.open(self.path, self.password, now_ms=self.T + self.RET + 1)
        with self.assertRaises(storage.RowMacError):
            KeyStore.open(self.path, self.password)
        self.assertEqual(_sql(self.path, "SELECT count(*) FROM epoch_keys"), [(1,)])

    def test_no_epoch_table_returns_zero(self):
        self._create()
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.collect_epoch_keys(self.T + self.RET + 1), 0)


class CollectorRun(StorageBase):
    """One pass of the collection in one transaction() (collect_all),
    the collection at the opening of KeyStore(now_ms=...), DEPRECATED without a mark is not created."""
    T = T0_DEP
    RET = 604_800_000 + 300_000          # W + D, ms

    def _expired_deprecated(self, s):
        key_id = os.urandom(4)
        s.put_prekey(self.contact, key_id, os.urandom(storage.PREKEY_LEN))
        s.set_status(self.contact, key_id, storage.STATUS_DEPRECATED, now_ms=self.T)
        return key_id

    def test_collect_all_returns_counts_per_table(self):
        with KeyStore.create(self.path, self.password) as s:
            self._expired_deprecated(s)
            counts = s.collect_all(self.T + self.RET + 1)
        self.assertEqual(counts, {"prekeys": 1, "epoch_keys": 0, "alice_pool": 0})

    def test_collect_all_is_one_transaction(self):
        # A failure after the collection of pre-keys: the pre-key row remains, the pass is rolled back as a whole.
        with KeyStore.create(self.path, self.password) as s:
            key_id = self._expired_deprecated(s)
            with unittest.mock.patch.object(s, "_sweep_epoch_keys",
                                   side_effect=storage.StorageError("failure between assemblies")):
                with self.assertRaises(storage.StorageError):
                    s.collect_all(self.T + self.RET + 1)
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.list_key_ids(self.contact), [key_id])

    def test_open_without_now_does_not_sweep(self):
        with KeyStore.create(self.path, self.password) as s:
            key_id = self._expired_deprecated(s)
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.list_key_ids(self.contact), [key_id])

    def test_open_with_now_sweeps_expired_prekeys(self):
        with KeyStore.create(self.path, self.password) as s:
            self._expired_deprecated(s)
        with KeyStore.open(self.path, self.password, now_ms=self.T + self.RET + 1) as s:
            self.assertEqual(s.list_key_ids(self.contact), [])

    def test_open_with_now_keeps_boundary_row(self):
        with KeyStore.create(self.path, self.password) as s:
            key_id = self._expired_deprecated(s)
        with KeyStore.open(self.path, self.password, now_ms=self.T + self.RET) as s:
            self.assertEqual(s.list_key_ids(self.contact), [key_id])

    def test_open_with_bad_now_is_refused(self):
        with KeyStore.create(self.path, self.password):
            pass
        with self.assertRaises(ValueError):
            KeyStore.open(self.path, self.password, now_ms=-1)


if __name__ == "__main__":
    unittest.main()
