"""Subpackage 35b: the collection on the receipt of RES_BUNDLE (specification 11.6, "Starting the collectors").

The collection of pre-keys, epochs and the pool is performed in the same transaction as the receipt of RES_BUNDLE, before the
write of the new bundle: first the expired rows, then the write. A failure of any step rolls back the receipt
as a whole (STORE_FAILED): nonce_A is not burned, nothing is deleted.
"""

import os
import unittest

import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)
from unittest import mock

import protocol_a as pa
import storage
import wire
from protocol_a import Action, Reason
import test_alice_pool as tap
from test_alice_pool import CONTACT, K0, _bundle_with_keys, _keys
from test_protocol_a import KEYS, T0, _nonce

RET = storage.KEY_RETENTION_MS


class CollectInsideAccept(tap.PoolBase):
    def setUp(self):
        super().setUp()
        # expired by T0 + RET + 1: a DEPRECATED pre-key and an epoch of another contact
        self.other = os.urandom(32)
        self.prekey_id = os.urandom(4)
        self.epoch_id = os.urandom(16)
        self.store.put_prekey(self.other, self.prekey_id, os.urandom(storage.PREKEY_LEN))
        self.store.set_status(self.other, self.prekey_id, storage.STATUS_DEPRECATED, now_ms=T0)
        with self.store.transaction():
            self.store.epoch_put(self.other, self.epoch_id, bytes(32), 1, T0)

    def _open_at(self, tag, now):
        nonce = _nonce(tag)
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, CONTACT, now)
        return nonce

    def _accept_at(self, nonce, keys, now):
        return self.node.accept_res_bundle(_bundle_with_keys(nonce, keys), now, self.store)

    def _record(self, obj, name, calls):
        original = getattr(obj, name)

        def wrapper(*a, **k):
            calls.append((name, self.store._in_tx, self.store._db().in_transaction))
            return original(*a, **k)
        return mock.patch.object(obj, name, side_effect=wrapper)

    def _collected_nothing(self):
        self.assertEqual(self.store.list_key_ids(self.other), [self.prekey_id])
        self.assertTrue(self.store.epoch_exists(self.other, self.epoch_id))

    # (a) the collection — inside the transaction of the receipt, in the order of 11.6
    def test_collect_runs_inside_accept_transaction_in_order(self):
        t = T0 + RET + 1
        nonce = self._open_at(b"a1", t)
        calls = []
        with self._record(self.node, "cancel_request", calls), \
                self._record(self.store, "collect_all", calls), \
                self._record(self.store, "_sweep_prekeys", calls), \
                self._record(self.store, "_sweep_epoch_keys", calls), \
                self._record(self.store, "_sweep_alice_pool", calls), \
                self._record(self.store, "alice_drop_expired_conflicts", calls), \
                self._record(self.store, "alice_deprecate_available", calls), \
                self._record(self.store, "alice_store_pool", calls):
            d = self._accept_at(nonce, KEYS, t)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual([c[0] for c in calls],
                         ["cancel_request", "collect_all", "_sweep_prekeys", "_sweep_epoch_keys",
                          "_sweep_alice_pool", "alice_drop_expired_conflicts",
                          "alice_deprecate_available", "alice_store_pool"])
        self.assertTrue(all(in_tx and db_tx for _n, in_tx, db_tx in calls), calls)
        self.assertEqual(self.store.list_key_ids(self.other), [])
        self.assertFalse(self.store.epoch_exists(self.other, self.epoch_id))
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)
        self.assertIsNone(self.node.get_request(nonce))
        self.store.close()
        self.store = storage.KeyStore.open(self.path, self.secret)
        self.assertEqual(self.store.alice_count(CONTACT), wire.KEY_COUNT)

    def test_collect_all_does_not_open_nested_transaction(self):
        t = T0 + RET + 1
        nonce = self._open_at(b"a2", t)
        with mock.patch.object(self.store, "transaction",
                               wraps=self.store.transaction) as tx:
            d = self._accept_at(nonce, KEYS, t)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(tx.call_count, 1)                  # only the transaction of the receipt

    # (b) a failure in the collection of pre-keys
    def test_prekey_sweep_failure_store_failed_nonce_kept_nothing_deleted(self):
        old = os.urandom(32)                                # the expired USED row of the pool
        with self.store.transaction():
            self.store.alice_store_pool(old, os.urandom(32), tap.PoolCollect.ENTRIES, T0)
        self.store.alice_set_status(old, K0, "USED")
        t = T0 + RET + 1
        nonce = self._open_at(b"b1", t)
        with mock.patch.object(self.store, "_sweep_prekeys",
                               side_effect=storage.StorageError("prekey assembly failure")), \
                mock.patch.object(self.store, "alice_store_pool") as store_pool:
            d = self._accept_at(nonce, _keys(8000), t)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        store_pool.assert_not_called()                      # the write was not reached
        self.assertIsNotNone(self.node.get_request(nonce))  # nonce_A is not burned
        self._collected_nothing()
        self.assertEqual(self.store.alice_count(old), wire.KEY_COUNT)
        self.assertEqual(self.store.alice_count(CONTACT), 0)
        # the same nonce_A is accepted after the failure is removed
        d = self._accept_at(nonce, _keys(8000), t)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(self.store.list_key_ids(self.other), [])
        self.assertEqual(self.store.alice_count(old), wire.KEY_COUNT - 1)

    # (c) an expired row with the same Key_ID is deleted by the collection before the write — ACCEPT
    def test_expired_same_key_id_removed_by_collect_before_write(self):
        first = self._open_at(b"c1", T0)
        self.assertIs(self._accept_at(first, KEYS, T0).action, Action.ACCEPT)
        for key_id, _pub in tap.PoolCollect.ENTRIES:
            self.store.alice_set_status(CONTACT, key_id, "USED")
        t = T0 + RET + 1
        nonce = self._open_at(b"c2", t)
        seen = {}
        db = self.store.protocol_a_db()
        orig_drop = self.store.alice_drop_expired_conflicts
        orig_store = self.store.alice_store_pool

        def drop(*a, **k):
            seen["dropped"] = orig_drop(*a, **k)
            return seen["dropped"]

        def store_pool(*a, **k):
            seen["rows_before_write"] = db.execute(
                "SELECT COUNT(*) FROM alice_pool WHERE contact_id = ?", (CONTACT,)).fetchone()[0]
            return orig_store(*a, **k)

        with mock.patch.object(self.store, "alice_drop_expired_conflicts", side_effect=drop), \
                mock.patch.object(self.store, "alice_store_pool", side_effect=store_pool):
            d = self._accept_at(nonce, KEYS, t)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(seen, {"dropped": 0, "rows_before_write": 0})  # the collection removed everything
        self.assertEqual(self.store.alice_get_key(CONTACT, K0), (KEYS[4:36], "AVAILABLE"))
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)
        self.assertEqual(self.store.alice_count(CONTACT), wire.KEY_COUNT)

    # (d) a failure after the write of the bundle rolls back both the collection and the write
    def test_failure_after_pool_write_rolls_back_collect_and_write(self):
        old = os.urandom(32)
        with self.store.transaction():
            self.store.alice_store_pool(old, os.urandom(32), tap.PoolCollect.ENTRIES, T0)
        self.store.alice_set_status(old, K0, "USED")
        first = self._open_at(b"d1", T0)
        self.assertIs(self._accept_at(first, KEYS, T0).action, Action.ACCEPT)
        before = self.store.protocol_a_db().execute(
            "SELECT contact_id, key_id, status, received_at_ms, deprecated_at_ms"
            " FROM alice_pool ORDER BY contact_id, key_id").fetchall()
        t = T0 + RET + 1
        nonce = self._open_at(b"d2", t)
        orig_store = self.store.alice_store_pool
        written = []

        def store_then_fail(*a, **k):
            orig_store(*a, **k)
            written.append(self.store.alice_count(CONTACT))
            raise storage.StorageError("failure after writing the bundle")

        with mock.patch.object(self.store, "alice_store_pool", side_effect=store_then_fail):
            d = self._accept_at(nonce, _keys(9000), t)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertEqual(written, [2 * wire.KEY_COUNT])     # the write was in the transaction
        self.assertIsNotNone(self.node.get_request(nonce))
        self._collected_nothing()                           # the collection is rolled back
        after = self.store.protocol_a_db().execute(
            "SELECT contact_id, key_id, status, received_at_ms, deprecated_at_ms"
            " FROM alice_pool ORDER BY contact_id, key_id").fetchall()
        self.assertEqual(after, before)                     # neither a deletion, nor DEPRECATED, nor a write
        self.store.close()
        self.store = storage.KeyStore.open(self.path, self.secret)
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)
        self.assertEqual(self.store.alice_count(old), wire.KEY_COUNT)

    def test_commit_time_failure_rolls_back_collect_and_write(self):
        # a failure of the recomputation of the MAC of the state of the pool before COMMIT — after all the steps of the receipt
        t = T0 + RET + 1
        nonce = self._open_at(b"d3", t)
        with mock.patch.object(self.store, "_alice_write_state",
                               side_effect=storage.StorageError("state MAC failure")):
            d = self._accept_at(nonce, KEYS, t)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertIsNotNone(self.node.get_request(nonce))
        self._collected_nothing()
        self.assertEqual(self.store.alice_count(CONTACT), 0)


if __name__ == "__main__":
    unittest.main()
