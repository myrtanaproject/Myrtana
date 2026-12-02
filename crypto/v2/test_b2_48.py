"""Item 48, subpackage 35d: the collection of the used pre-keys of Bob (USED) per 11.6.

Requirement: a row prekeys in status USED is deleted when now > used_at_ms + W + D (the boundary
is inclusive); used_at_ms — the moment of the transition to USED, written by mark_prekey_used in the same UPDATE as
the status, in the transaction of the receipt of msg_index = 1 (12.1). used_at_ms is covered by row_mac (the mark USED,
9 B, after the pattern of deprecated_at_ms). USED without a mark — an integrity error (RowMacError), not
deletion. DEPRECATED — as before (from deprecated_at_ms); ACTIVE is not deleted by period.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_48 -v
"""

import hashlib
import hmac
import os
import sqlite3
import tempfile
import unittest

import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)

import storage
from storage import KeyStore
from test_epoch import EpochBase
from test_protocol_a import IK_A, T0

RET = storage.KEY_W_MS + storage.KEY_D_MS          # W + D, ms
assert RET == 604_800_000 + 300_000
TD = 1_794_700_000_000                             # the DEPRECATED mark
TU = TD + 3_600_000                                # the USED mark (an hour later)
WHERE = "contact_id = ? AND key_id = ?"


def _key(i: int) -> bytes:
    return i.to_bytes(4, "big")


class _Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "keys.sqlite")
        self.password = "password-48"
        self.contact = os.urandom(32)

    # ---------------------------------------------------- helpers
    def sql(self, query, args=()):
        conn = sqlite3.connect(self.path)
        try:
            rows = conn.execute(query, args).fetchall()
            conn.commit()
            return rows
        finally:
            conn.close()

    def add(self, s, key_id, *, dep=None, used=None):
        s.put_prekey(self.contact, key_id, os.urandom(storage.PREKEY_LEN))
        if dep is not None:
            s.set_status(self.contact, key_id, storage.STATUS_DEPRECATED, now_ms=dep)
        if used is not None:
            with s.transaction():
                self.assertTrue(s.mark_prekey_used(self.contact, key_id, now_ms=used))

    def create(self, fill):
        with KeyStore.create(self.path, self.password) as s:
            fill(s)

    def row(self, key_id):
        rows = self.sql("SELECT status, deprecated_at_ms, used_at_ms, ver FROM prekeys"
                        f" WHERE {WHERE}", (self.contact, key_id))
        return rows[0] if rows else None

    def ids(self):
        return sorted(r[0] for r in self.sql("SELECT key_id FROM prekeys"))

    def collect(self, now_ms):
        with KeyStore.open(self.path, self.password) as s:
            return s.collect_prekeys(now_ms)

    def reopen_ok(self):
        KeyStore.open(self.path, self.password).close()   # row_mac of all rows and state_mac


class UsedCollect(_Base):
    """The period of USED — from used_at_ms; the boundary is inclusive."""

    def test_used_boundary_inclusive(self):
        k = _key(1)
        self.create(lambda s: self.add(s, k, used=TU))
        self.assertEqual(self.row(k)[:3], ("USED", None, TU))
        self.assertEqual(self.collect(TU + RET), 0)        # on the boundary — it remains
        self.assertEqual(self.ids(), [k])
        self.reopen_ok()
        self.assertEqual(self.collect(TU + RET + 1), 1)    # +1 ms — deleted
        self.assertEqual(self.ids(), [])
        self.reopen_ok()                                   # state_mac matches

    def test_used_from_deprecated_counts_from_used_at_not_deprecated_at(self):
        k = _key(2)
        late = TD + 5 * RET                                # USED much later than DEPRECATED
        self.create(lambda s: self.add(s, k, dep=TD, used=late))
        self.assertEqual(self.row(k)[:3], ("USED", TD, late))   # deprecated_at_ms is kept
        # by the DEPRECATED logic the row would expire still at TD + RET + 1 — it is not deleted
        for now in (TD + RET + 1, TD + 4 * RET, late + RET):
            with self.subTest(now=now):
                self.assertEqual(self.collect(now), 0)
                self.assertEqual(self.ids(), [k])
        self.assertEqual(self.collect(late + RET + 1), 1)
        self.assertEqual(self.ids(), [])
        self.reopen_ok()

    def test_active_never_collected_deprecated_as_before(self):
        ka, kd, ku = _key(10), _key(11), _key(12)

        def fill(s):
            self.add(s, ka)                                 # ACTIVE
            self.add(s, kd, dep=TD)                         # DEPRECATED
            self.add(s, ku, used=TU)                        # USED
        self.create(fill)
        self.assertEqual(self.collect(TD + RET), 0)
        self.assertEqual(self.collect(TD + RET + 1), 1)     # DEPRECATED — by deprecated_at_ms
        self.assertEqual(self.ids(), [ka, ku])
        self.assertEqual(self.collect(TU + RET + 1), 1)     # USED — by used_at_ms
        self.assertEqual(self.ids(), [ka])
        self.assertEqual(self.collect(storage.MAX_SQL_INT - RET), 0)   # ACTIVE — never
        self.assertEqual(self.row(ka)[:3], ("ACTIVE", None, None))
        self.reopen_ok()

    def test_collect_all_and_open_with_now(self):
        ka, ku1, ku2 = _key(20), _key(21), _key(22)

        def fill(s):
            self.add(s, ka)
            self.add(s, ku1, used=TU)
            self.add(s, ku2, used=TU + 1)
        self.create(fill)
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.collect_all(TU + RET + 1)["prekeys"], 1)
        self.assertEqual(self.ids(), [ka, ku2])
        # the collection at opening (collect_all inside open)
        KeyStore.open(self.path, self.password, now_ms=TU + 1 + RET + 1).close()
        self.assertEqual(self.ids(), [ka])
        self.reopen_ok()

    def test_collect_all_inside_open_transaction(self):
        ku = _key(30)
        self.create(lambda s: self.add(s, ku, used=TU))
        with KeyStore.open(self.path, self.password) as s:
            with s.transaction():
                self.assertEqual(s.collect_all(TU + RET + 1),
                                 {"prekeys": 1, "epoch_keys": 0, "alice_pool": 0})
        self.assertEqual(self.ids(), [])
        self.reopen_ok()


class UsedMark(_Base):
    """used_at_ms: covered by row_mac; USED without a mark — an integrity error."""

    def setUp(self):
        super().setUp()
        self.k = _key(1)
        self.other = _key(2)

        def fill(s):
            self.add(s, self.k, used=TU)
            self.add(s, self.other)
        self.create(fill)

    def test_used_at_shift_rejected(self):
        for shifted in (TU - RET, TU + 1, 0, 2 ** 62):
            with self.subTest(shifted=shifted):
                self.sql(f"UPDATE prekeys SET used_at_ms = ? WHERE {WHERE}",
                         (shifted, self.contact, self.k))
                with self.assertRaises(storage.RowMacError):
                    KeyStore.open(self.path, self.password)
        self.sql(f"UPDATE prekeys SET used_at_ms = ? WHERE {WHERE}", (TU, self.contact, self.k))
        self.reopen_ok()                                    # the refusal was caused by the mark itself

    def test_used_at_shift_on_open_store_detected_and_nothing_deleted(self):
        with KeyStore.open(self.path, self.password) as s:
            # a substitution with the store open: a shift into the past, so that the row is collected "early"
            self.sql(f"UPDATE prekeys SET used_at_ms = ? WHERE {WHERE}",
                     (TU - RET, self.contact, self.k))
            with self.assertRaises(storage.RowMacError):
                s.get_prekey_meta(self.contact, self.k)
            with self.assertRaises(storage.RowMacError):
                s.collect_prekeys(TU + 1)
            with self.assertRaises(storage.RowMacError):
                s.collect_all(TU + 1)
        self.assertEqual(self.ids(), [self.k, self.other])

    def test_used_without_mark_is_integrity_error_not_deletion(self):
        self.sql(f"UPDATE prekeys SET used_at_ms = NULL WHERE {WHERE}", (self.contact, self.k))
        with self.assertRaises(storage.RowMacError):
            KeyStore.open(self.path, self.password)
        with self.assertRaises(storage.RowMacError):
            KeyStore.open(self.path, self.password, now_ms=storage.MAX_SQL_INT - RET)
        self.assertEqual(self.ids(), [self.k, self.other])  # nothing is deleted

    def _forge_with_valid_mac(self, s, key_id, status, used):
        """A row with a row_mac correctly computed under the key, and a recomputed state_mac: only the violation of the link
        "USED ⇔ used_at_ms" remains (the check of the shape, not the MAC)."""
        db = s._db()
        status_old, dep, ver = s._row_checked(db, self.contact, key_id)
        mac = storage.row_mac(bytes(s._status_mac_key), self.contact, key_id, status, dep, ver,
                              used)
        db.execute("BEGIN IMMEDIATE")
        db.execute(f"UPDATE prekeys SET status = ?, used_at_ms = ?, row_mac = ? WHERE {WHERE}",
                   (status, used, mac, self.contact, key_id))
        s._write_state(db)
        db.execute("COMMIT")

    def test_used_without_mark_rejected_even_with_valid_mac(self):
        with KeyStore.open(self.path, self.password) as s:
            self._forge_with_valid_mac(s, self.k, "USED", None)
            with self.assertRaises(storage.RowMacError):
                s.get_prekey_meta(self.contact, self.k)
            with self.assertRaises(storage.RowMacError):
                s.collect_prekeys(storage.MAX_SQL_INT - RET)
        with self.assertRaises(storage.RowMacError):
            KeyStore.open(self.path, self.password)
        self.assertEqual(self.ids(), [self.k, self.other])

    def test_active_with_mark_rejected_even_with_valid_mac(self):
        with KeyStore.open(self.path, self.password) as s:
            self._forge_with_valid_mac(s, self.other, "ACTIVE", TU)
            with self.assertRaises(storage.RowMacError):
                s.get_prekey_meta(self.contact, self.other)
        with self.assertRaises(storage.RowMacError):
            KeyStore.open(self.path, self.password)

    def test_rollback_used_to_active_rejected(self):
        # the previous ACTIVE row with its MAC: the columns status/ver/row_mac/used_at_ms are rolled back
        (old,) = self.sql(f"SELECT status, ver, row_mac, used_at_ms FROM prekeys WHERE {WHERE}",
                          (self.contact, self.other))
        with KeyStore.open(self.path, self.password) as s:
            with s.transaction():
                s.mark_prekey_used(self.contact, self.other, now_ms=TU)
        self.sql(f"UPDATE prekeys SET status = ?, ver = ?, row_mac = ?, used_at_ms = ?"
                 f" WHERE {WHERE}", (*old, self.contact, self.other))
        with self.assertRaises(storage.RowMacError):
            KeyStore.open(self.path, self.password)


class Transitions(_Base):
    """The transition to USED — only mark_prekey_used with now_ms, inside transaction()."""

    def setUp(self):
        super().setUp()
        self.k = _key(1)
        self.create(lambda s: self.add(s, self.k))

    def test_mark_requires_now_ms(self):
        with KeyStore.open(self.path, self.password) as s:
            with s.transaction():
                with self.assertRaises(TypeError):
                    s.mark_prekey_used(self.contact, self.k)
                for bad in (-1, True, "1", 1.0, None, 2 ** 63):
                    with self.subTest(bad=bad):
                        with self.assertRaises(ValueError):
                            s.mark_prekey_used(self.contact, self.k, now_ms=bad)
            with self.assertRaises(storage.StorageError):      # outside transaction()
                s.mark_prekey_used(self.contact, self.k, now_ms=TU)
        self.assertEqual(self.row(self.k), ("ACTIVE", None, None, 1))

    def test_mark_writes_used_at_once(self):
        with KeyStore.open(self.path, self.password) as s:
            with s.transaction():
                self.assertTrue(s.mark_prekey_used(self.contact, self.k, now_ms=TU))
            with s.transaction():
                self.assertFalse(s.mark_prekey_used(self.contact, self.k, now_ms=TU + RET))
        self.assertEqual(self.row(self.k), ("USED", None, TU, 2))   # the mark is not moved
        self.reopen_ok()

    def test_mark_rolled_back_with_transaction(self):
        with KeyStore.open(self.path, self.password) as s:
            with self.assertRaises(RuntimeError):
                with s.transaction():
                    s.mark_prekey_used(self.contact, self.k, now_ms=TU)
                    raise RuntimeError("test")
        self.assertEqual(self.row(self.k), ("ACTIVE", None, None, 1))
        self.reopen_ok()

    def test_other_paths_to_used_refused(self):
        with KeyStore.open(self.path, self.password) as s:
            with self.assertRaises(ValueError):
                s.set_status(self.contact, self.k, storage.STATUS_USED)
            with self.assertRaises(ValueError):
                s.set_status(self.contact, self.k, storage.STATUS_USED, now_ms=TU)
            with self.assertRaises(ValueError):
                s.put_prekey(self.contact, _key(9), os.urandom(32), storage.STATUS_USED)
        self.assertEqual(self.row(self.k), ("ACTIVE", None, None, 1))
        self.assertIsNone(self.row(_key(9)))

    def test_used_is_not_left_by_set_status(self):
        with KeyStore.open(self.path, self.password) as s:
            with s.transaction():
                s.mark_prekey_used(self.contact, self.k, now_ms=TU)
            for status, kw in ((storage.STATUS_ACTIVE, {}),
                               (storage.STATUS_DEPRECATED, {"now_ms": TU + 1})):
                with self.subTest(status=status):
                    with self.assertRaises(storage.StorageError):
                        s.set_status(self.contact, self.k, status, **kw)
        self.assertEqual(self.row(self.k), ("USED", None, TU, 2))
        self.reopen_ok()


class Format(_Base):
    """row_mac with the mark USED; a layout without the column used_at_ms does not open."""

    def test_row_mac_formula_with_used_mark(self):
        key = os.urandom(32)
        contact, kid = os.urandom(32), os.urandom(4)
        for status in storage.STATUSES:
            for dep in (None, TD):
                for used in (None, 0, TU):
                    dep_b = bytes(9) if dep is None else b"\x01" + dep.to_bytes(8, "big")
                    used_b = bytes(9) if used is None else b"\x01" + used.to_bytes(8, "big")
                    expected = hmac.new(
                        key, b"myrtana-v2-keystore-row" + contact + kid + status.encode("ascii")
                        + dep_b + (3).to_bytes(8, "big") + used_b, hashlib.sha256).digest()
                    self.assertEqual(
                        storage.row_mac(key, contact, kid, status, dep, 3, used), expected)
        base = storage.row_mac(key, contact, kid, "USED", None, 3, TU)
        self.assertNotEqual(base, storage.row_mac(key, contact, kid, "USED", None, 3, TU + 1))
        self.assertNotEqual(base, storage.row_mac(key, contact, kid, "USED", None, 3, None))
        # the marks DEPRECATED and USED are not interchangeable
        self.assertNotEqual(storage.row_mac(key, contact, kid, "USED", TU, 3, None),
                            storage.row_mac(key, contact, kid, "USED", None, 3, TU))
        for bad in (-1, "x", 1.0, True, 2 ** 63):
            with self.assertRaises(ValueError, msg=repr(bad)):
                storage.row_mac(key, contact, kid, "USED", None, 3, bad)

    def test_row_mac_on_disk_matches_formula(self):
        k = _key(1)
        self.create(lambda s: self.add(s, k, dep=TD, used=TU))
        with KeyStore.open(self.path, self.password) as s:
            key = bytes(s._status_mac_key)
        ((mac, ver),) = self.sql(f"SELECT row_mac, ver FROM prekeys WHERE {WHERE}",
                                 (self.contact, k))
        self.assertEqual(ver, 3)
        expected = hmac.new(
            key, b"myrtana-v2-keystore-row" + self.contact + k + b"USED"
            + b"\x01" + TD.to_bytes(8, "big") + ver.to_bytes(8, "big")
            + b"\x01" + TU.to_bytes(8, "big"), hashlib.sha256).digest()
        self.assertEqual(mac, expected)

    def test_store_without_used_at_column_not_opened(self):
        self.create(lambda s: self.add(s, _key(1)))
        self.sql("ALTER TABLE prekeys DROP COLUMN used_at_ms")
        with self.assertRaises(storage.CorruptedStoreError):
            KeyStore.open(self.path, self.password)

    def test_format_version_unchanged(self):
        # item 48 did not change the format; format 2 is the wrapper type tag (key-domains.md, F1)
        self.assertEqual(storage.FORMAT_VERSION, 2)


class EpochInitMarksUsedAt(EpochBase):
    """12.1: the receipt of msg_index = 1 (IS_EPOCH_INIT) moves the pre-key to USED and writes used_at_ms
    in the same commit; the collection deletes it through W + D from this moment."""

    def used_row(self):
        return self.store.protocol_a_db().execute(
            "SELECT status, used_at_ms FROM prekeys WHERE contact_id = ? AND key_id = ?",
            (IK_A, self.key_id)).fetchone()

    def test_init_writes_used_at_and_collect_uses_it(self):
        self.init(b"m1")
        status, used = self.used_row()
        self.assertEqual(status, storage.STATUS_USED)
        self.assertEqual(used, T0)                           # the time of receipt (rx_now)
        self.assertEqual(self.store.collect_prekeys(T0 + RET), 0)
        self.assertIsNotNone(self.used_row())
        self.assertEqual(self.store.collect_prekeys(T0 + RET + 1), 1)
        self.assertIsNone(self.used_row())
        self.store.close()
        storage.KeyStore.open(self.path, self.secret).close()


if __name__ == "__main__":
    unittest.main()
