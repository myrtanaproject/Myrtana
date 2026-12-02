"""Test acceleration hook (cryptographic checks do not depend on fsync).

By default in the test process the KeyStore connections work with PRAGMA synchronous = OFF:
only the fsync to disk is skipped; MAC, AEAD, row_mac, state_mac and the rollback journal (BEGIN IMMEDIATE /
ROLLBACK) behave the same. The production storage.py does not change: the hook is a wrapper over KeyStore._connect.

MYRTANA_TEST_DURABLE=1 disables the hook: a full run with full durability (before release).

A control test checks that the original connection path gives secure_delete = ON and synchronous = FULL.
"""

import os
import sqlite3
import tempfile
import unittest

import storage

_ORIG = storage.KeyStore._connect          # the original function (the staticmethod is taken out as a function)
DURABLE = bool(os.environ.get("MYRTANA_TEST_DURABLE"))

if not DURABLE:
    def _fast_connect(path):
        conn = _ORIG(path)
        try:
            conn.execute("PRAGMA synchronous = OFF")
        except sqlite3.DatabaseError:
            # the file is not a database: the hook must not change the place of the error — it arises in open(),
            # as in production; the connection is not lost
            pass
        return conn

    storage.KeyStore._connect = staticmethod(_fast_connect)


class FastSyncHook(unittest.TestCase):
    def _path(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        return os.path.join(d.name, "hook.sqlite")

    def test_original_connect_keeps_durability_pragmas(self):
        conn = _ORIG(self._path())
        try:
            self.assertEqual(conn.execute("PRAGMA secure_delete").fetchone()[0], 1)
            self.assertEqual(conn.execute("PRAGMA synchronous").fetchone()[0], 2)   # FULL
        finally:
            conn.close()

    def test_connect_used_by_keystore_matches_mode(self):
        conn = storage.KeyStore._connect(self._path())
        try:
            expected = 2 if DURABLE else 0
            self.assertEqual(conn.execute("PRAGMA synchronous").fetchone()[0], expected)
            self.assertEqual(conn.execute("PRAGMA secure_delete").fetchone()[0], 1)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
