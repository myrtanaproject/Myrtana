import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)
r"""USED is the terminal status of Alice's pool (the transition USED → DEPRECATED is forbidden).

ALICE_TRANSITIONS contains only AVAILABLE → USED and AVAILABLE → DEPRECATED. Any transition
from USED raises ValueError before the write; the row state (status, ver, row_mac) and the table state MAC do not change.
Building USED by term (11.6) does not require a transition.

Run from crypto\v2:  .venv\Scripts\python.exe -m unittest test_b2_66 -v
"""

import unittest

import storage
import wire
from test_alice_pool import CONTACT, K0, K1, PoolBase
from test_protocol_a import KEYS, T0

RET = storage.KEY_RETENTION_MS
K2 = KEYS[72:76]


class UsedIsFinal(PoolBase):
    def setUp(self):
        super().setUp()
        self._accept(self._open(b"b66"))
        self.db = self.store.protocol_a_db()

    def _row(self, key_id=K0):
        return self.db.execute(
            "SELECT status, ver, row_mac, deprecated_at_ms FROM alice_pool"
            " WHERE contact_id = ? AND key_id = ?", (CONTACT, key_id)).fetchone()

    def _state(self):
        return self.db.execute(
            "SELECT value FROM meta WHERE name = 'alice_pool_state_mac'").fetchone()

    def _refused(self, new_status, **kw):
        self.store.alice_set_status(CONTACT, K0, "USED")
        before, state = self._row(), self._state()
        with self.assertRaises(ValueError):
            self.store.alice_set_status(CONTACT, K0, new_status, **kw)
        self.assertEqual(self._row(), before)
        self.assertEqual(self._state(), state)
        self.assertEqual(self.store.alice_get_key(CONTACT, K0)[1], "USED")

    def test_used_to_deprecated_refused(self):
        self._refused("DEPRECATED", now_ms=T0 + 5)

    def test_used_to_available_refused(self):
        self._refused("AVAILABLE")

    def test_used_to_used_refused_or_noop(self):
        self.assertNotIn(("USED", "USED"), storage.ALICE_TRANSITIONS)
        self._refused("USED")

    def test_used_row_collected_by_sweep_still_works(self):
        self.store.alice_set_status(CONTACT, K0, "USED")
        self.assertEqual(self.store.collect_alice_pool(T0 + RET), 0)
        self.assertEqual(self.store.collect_alice_pool(T0 + RET + 1), 1)
        self.assertEqual(self.db.execute(
            "SELECT COUNT(*) FROM alice_pool WHERE key_id = ?", (K0,)).fetchone()[0], 0)
        self.assertEqual(self.store.alice_count(CONTACT), wire.KEY_COUNT - 1)

    def test_available_to_used_unchanged(self):
        before = self._row()
        self.store.alice_set_status(CONTACT, K0, "USED")
        after = self._row()
        self.assertEqual(after[0], "USED")
        self.assertEqual(after[1], before[1] + 1)
        self.assertIsNone(after[3])

    def test_available_to_deprecated_unchanged(self):
        before = self._row()
        self.store.alice_set_status(CONTACT, K0, "DEPRECATED", now_ms=T0 + 7)
        after = self._row()
        self.assertEqual(after[0], "DEPRECATED")
        self.assertEqual(after[1], before[1] + 1)
        self.assertEqual(after[3], T0 + 7)

    def test_deprecate_available_pool_does_not_touch_used(self):
        self.store.alice_set_status(CONTACT, K0, "USED")
        used = self._row()
        with self.store.transaction():
            n = self.store.alice_deprecate_available(CONTACT, T0 + 9)
        self.assertEqual(n, wire.KEY_COUNT - 1)
        self.assertEqual(self._row(), used)
        self.assertEqual(self.store.alice_count(CONTACT, "USED"), 1)
        self.assertEqual(self.store.alice_count(CONTACT, "DEPRECATED"), wire.KEY_COUNT - 1)

    def test_take_available_never_returns_used(self):
        self.store.alice_set_status(CONTACT, K0, "USED")
        taken = []
        with self.store.transaction():
            for _ in range(wire.KEY_COUNT - 1):
                key_id, _pub = self.store.alice_take_available_in_tx(CONTACT)
                taken.append(key_id)
        self.assertNotIn(K0, taken)
        self.assertEqual(len(set(taken)), wire.KEY_COUNT - 1)
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), 0)
        with self.assertRaises(storage.KeyNotFoundError):
            self.store.alice_take_available(CONTACT)
        self.assertEqual(self.store.alice_get_key(CONTACT, K0)[1], "USED")


if __name__ == "__main__":
    unittest.main()
