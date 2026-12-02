import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)

"""Test module b2_35i: the limit of 100 AVAILABLE keys per contact in KeyStore.alice_store_pool (section 12.2).

Previous AVAILABLE keys are moved to DEPRECATED (alice_deprecate_available) before the new batch is written;
otherwise the write is refused with StorageError, and transaction() rolls it back as a whole.

Run from crypto\v2:  .venv\Scripts\python.exe -m unittest test_b2_35i -v
"""

import os
import tempfile
import unittest

import storage

CONTACT_A = bytes([0xA1]) * 32
CONTACT_B = bytes([0xB1]) * 32
T0 = 1_700_000_000_000


def _entries(base: int, n: int = 100):
    """n pairs (key_id, pub): key_id = base + i (4 bytes, BE), without repeats."""
    return [((base + i).to_bytes(4, "big"), bytes([i % 251 + 1]) * 32) for i in range(n)]


class PoolLimit(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "keys.sqlite")
        self.store = storage.KeyStore.create(self.path, os.urandom(24).hex())
        self.addCleanup(self._close)
        self.store.protocol_a_db()                       # creates the alice_pool table

    def _close(self):
        try:
            self.store.close()
        except Exception:
            pass

    def _store(self, contact, entries):
        with self.store.transaction():
            self.store.alice_store_pool(contact, os.urandom(32), entries, T0)

    def _count_ids(self, entries):
        return sum(self.store._conn.execute(
            "SELECT COUNT(*) FROM alice_pool WHERE key_id = ?", (k,)).fetchone()[0]
            for k, _p in entries)


class Limit(PoolLimit):
    def test_exactly_100_available_accepted(self):
        """One batch of 100 keys is accepted: AVAILABLE == 100."""
        self._store(CONTACT_A, _entries(0x1000))
        self.assertEqual(self.store.alice_count(CONTACT_A, "AVAILABLE"), 100)

    def test_second_pool_without_deprecating_rejected(self):
        """A second batch without moving the previous ones to DEPRECATED: StorageError, 100 remain."""
        self._store(CONTACT_A, _entries(0x1000))
        with self.assertRaises(storage.StorageError):
            self._store(CONTACT_A, _entries(0x2000))
        self.assertEqual(self.store.alice_count(CONTACT_A, "AVAILABLE"), 100)
        self.assertEqual(self.store.alice_count(CONTACT_A), 100)

    def test_second_pool_after_deprecate_accepted(self):
        """After alice_deprecate_available the second batch is accepted: 100 AVAILABLE, 100 DEPRECATED."""
        self._store(CONTACT_A, _entries(0x1000))
        with self.store.transaction():
            self.store.alice_deprecate_available(CONTACT_A, T0 + 1)
        self._store(CONTACT_A, _entries(0x2000))
        self.assertEqual(self.store.alice_count(CONTACT_A, "AVAILABLE"), 100)
        self.assertEqual(self.store.alice_count(CONTACT_A, "DEPRECATED"), 100)

    def test_pool_of_wrong_size_rejected(self):
        """A batch of 99 or 101 keys: ValueError (size check, before the limit check)."""
        for n in (99, 101):
            with self.subTest(n=n):
                with self.assertRaises(ValueError):
                    self._store(CONTACT_A, _entries(0x1000, n))
        self.assertEqual(self.store.alice_count(CONTACT_A), 0)

    def test_rejection_leaves_no_partial_rows(self):
        """Refusal due to the limit: not one row of the second batch in alice_pool."""
        self._store(CONTACT_A, _entries(0x1000))
        second = _entries(0x2000)
        with self.assertRaises(storage.StorageError):
            self._store(CONTACT_A, second)
        self.assertEqual(self._count_ids(second), 0)

    def test_other_contact_not_affected(self):
        """The limit is counted per contact: B is accepted when A has 100 AVAILABLE."""
        self._store(CONTACT_A, _entries(0x1000))
        self._store(CONTACT_B, _entries(0x2000))
        self.assertEqual(self.store.alice_count(CONTACT_A, "AVAILABLE"), 100)
        self.assertEqual(self.store.alice_count(CONTACT_B, "AVAILABLE"), 100)


if __name__ == "__main__":
    unittest.main()
