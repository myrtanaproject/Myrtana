import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)

"""Section 11.6: at initialization the USED term is computed from now = max(system time, the contact floor from
time_floor), as for DEPRECATED. Outside init — from the system time.

Run from crypto/v2:  .venv/Scripts/python.exe -m unittest test_b2_88 -v
"""

import os
import sqlite3
import tempfile
import unittest

import storage
from storage import KeyStore

RET = storage.KEY_RETENTION_MS
TU = 1_794_700_000_000 + 3_600_000                 # USED mark


class UsedInitFloor(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "keys.sqlite")
        self.password = "password-88"
        self.a = os.urandom(32)
        self.key = (1).to_bytes(4, "big")
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.a, self.key, os.urandom(storage.PREKEY_LEN))
            with s.transaction():
                self.assertTrue(s.mark_prekey_used(self.a, self.key, now_ms=TU))

    def set_floor(self, value):
        conn = sqlite3.connect(self.path)
        try:
            conn.executescript(storage.PROTOCOL_A_SCHEMA)
            conn.execute("INSERT OR REPLACE INTO time_floor (contact_id, max_observed_ms)"
                         " VALUES (?, ?)", (self.a, value))
            conn.commit()
        finally:
            conn.close()

    def ids(self):
        conn = sqlite3.connect(self.path)
        try:
            return [r[0] for r in conn.execute(
                "SELECT key_id FROM prekeys WHERE contact_id = ?", (self.a,))]
        finally:
            conn.close()

    def open_init(self, now_ms):
        KeyStore.open(self.path, self.password, now_ms=now_ms).close()

    def reopen_ok(self):
        KeyStore.open(self.path, self.password).close()

    def test_a_clock_rollback_keeps_used(self):
        """The clock rolled back (system < TU), floor below the term: USED stays."""
        self.open_init(TU - 1_000_000)
        self.assertEqual(self.ids(), [self.key])
        self.set_floor(TU)                               # floor below the threshold
        self.open_init(TU - 1_000_000)
        self.assertEqual(self.ids(), [self.key])
        self.reopen_ok()

    def test_b_floor_threshold(self):
        """Floor below the threshold — stays; above — deleted."""
        self.set_floor(TU + RET - 5)
        self.open_init(TU + 1)
        self.assertEqual(self.ids(), [self.key])
        self.set_floor(TU + RET)                         # the boundary is inclusive
        self.open_init(TU + 1)
        self.assertEqual(self.ids(), [self.key])
        self.set_floor(TU + RET + 10)
        self.open_init(TU + 1)
        self.assertEqual(self.ids(), [])
        self.reopen_ok()

    def test_c_no_floor_row_is_zero(self):
        """No floor row — floor 0: the system time decides."""
        self.open_init(TU + RET - 1)
        self.assertEqual(self.ids(), [self.key])
        self.open_init(TU + RET + 1)
        self.assertEqual(self.ids(), [])
        self.reopen_ok()

    def test_d_outside_init_floor_not_used(self):
        """Outside init (collect_all at_init=False) the floor is not applied."""
        self.set_floor(TU + RET + 10)
        with KeyStore.open(self.path, self.password) as s:
            s.collect_all(TU + 1, at_init=False)
            s.collect_prekeys(TU + 1)
        self.assertEqual(self.ids(), [self.key])
        self.reopen_ok()


if __name__ == "__main__":
    unittest.main()
