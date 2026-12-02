"""Subpackage 35e: the period of DEPRECATED at init per 11.6.

Requirement: on opening of KeyStore (the collection at init) the period of a row DEPRECATED is counted
from now = max(system time, the floor of the contact), where the floor of the contact is time_floor.max_observed_ms
of this contact. A rollback of the clocks does not extend the life of the row. Outside init (collect_prekeys) and for
USED the behaviour is as before: now = the system time. The boundary is inclusive (now > dep + W + D).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_35e -v
"""

import os
import sqlite3
import tempfile
import unittest

import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)

import storage
from storage import KeyStore

RET = storage.KEY_W_MS + storage.KEY_D_MS          # W + D, ms
assert RET == 604_800_000 + 300_000
TD = 1_794_700_000_000                             # the DEPRECATED mark
TU = TD + 3_600_000                                # the USED mark
WHERE = "contact_id = ? AND key_id = ?"


def _key(i: int) -> bytes:
    return i.to_bytes(4, "big")


class InitSweep(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "keys.sqlite")
        self.password = "password-35e"
        self.a = os.urandom(32)
        self.b = os.urandom(32)
        self.dep_key = _key(1)

    # ---------------------------------------------------- helpers
    def sql(self, query, args=()):
        conn = sqlite3.connect(self.path)
        try:
            rows = conn.execute(query, args).fetchall()
            conn.commit()
            return rows
        finally:
            conn.close()

    def add_deprecated(self, s, contact, key_id, dep, used=None):
        s.put_prekey(contact, key_id, os.urandom(storage.PREKEY_LEN))
        s.set_status(contact, key_id, storage.STATUS_DEPRECATED, now_ms=dep)

    def set_floor(self, contact, value):
        conn = sqlite3.connect(self.path)
        try:
            conn.executescript(storage.PROTOCOL_A_SCHEMA)      # time_floor — from the schema of protocol_a
            conn.execute("INSERT OR REPLACE INTO time_floor (contact_id, max_observed_ms)"
                         " VALUES (?, ?)", (contact, value))
            conn.commit()
        finally:
            conn.close()

    def ids(self, contact):
        return sorted(r[0] for r in self.sql(
            "SELECT key_id FROM prekeys WHERE contact_id = ?", (contact,)))

    def create_with_dep(self):
        def fill(s):
            self.add_deprecated(s, self.a, self.dep_key, TD)
        with KeyStore.create(self.path, self.password) as s:
            fill(s)

    def open_init(self, now_ms):
        """Opening with now_ms — the collection at init (11.6)."""
        KeyStore.open(self.path, self.password, now_ms=now_ms).close()

    def reopen_ok(self):
        KeyStore.open(self.path, self.password).close()    # row_mac and state_mac match

    # ---------------------------------------------------- tests
    def test_rollback_of_clock_does_not_keep_deprecated_alive(self):
        """The system clocks went back, the floor of the contact is above the period: the row goes to init."""
        self.create_with_dep()
        self.set_floor(self.a, TD + RET + 10)               # the contact has already seen a later time
        self.open_init(TD + 1)                              # the clock shows an early time
        self.assertEqual(self.ids(self.a), [])
        self.reopen_ok()

    def test_floor_boundary_inclusive(self):
        """now = max(...) equals the boundary — the row remains; +1 ms — it is deleted."""
        self.create_with_dep()
        self.set_floor(self.a, TD + RET)                    # the effective now = TD + RET (the boundary)
        self.open_init(TD + 1)
        self.assertEqual(self.ids(self.a), [self.dep_key])
        self.reopen_ok()
        self.set_floor(self.a, TD + RET + 1)                # the effective now = TD + RET + 1
        self.open_init(TD + 1)
        self.assertEqual(self.ids(self.a), [])
        self.reopen_ok()

    def test_outside_init_floor_not_used(self):
        """collect_prekeys (not init) uses the system time: on a rollback of the clocks the row remains."""
        self.create_with_dep()
        self.set_floor(self.a, TD + RET + 10)
        with KeyStore.open(self.path, self.password) as s:
            self.assertEqual(s.collect_prekeys(TD + 1), 0)
        self.assertEqual(self.ids(self.a), [self.dep_key])
        self.reopen_ok()

    def test_floor_is_per_contact(self):
        """The floor of contact A does not affect the row of contact B."""
        with KeyStore.create(self.path, self.password) as s:
            self.add_deprecated(s, self.a, self.dep_key, TD)
            self.add_deprecated(s, self.b, self.dep_key, TD)
        self.set_floor(self.a, TD + RET + 10)               # the floor only for A
        self.open_init(TD + 1)
        self.assertEqual(self.ids(self.a), [])
        self.assertEqual(self.ids(self.b), [self.dep_key])
        self.reopen_ok()

    def test_no_floor_uses_system_time(self):
        """There is no record of time_floor — now = the system time (as before)."""
        self.create_with_dep()
        self.open_init(TD + RET + 1)                        # the system time has expired
        self.assertEqual(self.ids(self.a), [])
        self.reopen_ok()

    def test_used_removed_by_init_floor(self):
        """On initialization the period of USED is counted with the floor of the contact."""
        with KeyStore.create(self.path, self.password) as s:
            s.put_prekey(self.a, self.dep_key, os.urandom(storage.PREKEY_LEN))
            with s.transaction():
                self.assertTrue(s.mark_prekey_used(self.a, self.dep_key, now_ms=TU))
        self.set_floor(self.a, TU + RET + 10)
        self.open_init(TU + 1)
        self.assertEqual(self.ids(self.a), [])              # now_eff = TU + RET + 10 > TU + RET
        self.reopen_ok()


if __name__ == "__main__":
    unittest.main()
