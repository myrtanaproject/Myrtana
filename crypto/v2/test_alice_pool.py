"""The pool of Alice's bundle (step 46, specification 12.2): the receipt of RES_BUNDLE and the write of alice_pool.

Alice is the node with own_ik = IK_A; the bundle is sent by the contact IK_B. The checks of the signature and
nonce_A are in protocol_a.check_res_bundle (consume=False); the burning of nonce_A and the write of the
100 keys are one transaction in accept_res_bundle.
"""

import os
import sqlite3
import tempfile
import unittest

import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)
from unittest import mock

import protocol_a as pa
import storage
import wire
from protocol_a import Action, Reason
from test_protocol_a import IK_A, IK_B, KEYS, T0, _flip, _nonce, res_bundle

CONTACT = IK_B


class PoolBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "keys.sqlite")
        self.secret = os.urandom(24).hex()
        self.store = storage.KeyStore.create(self.path, self.secret)
        self.addCleanup(self._close)
        self.node = pa.ProtocolA(self.store, IK_A)

    def _close(self):
        try:
            self.store.close()
        except Exception:
            pass

    def _open(self, tag):
        nonce = _nonce(tag)
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, CONTACT, T0)
        return nonce

    def _accept(self, nonce, **kw):
        return self.node.accept_res_bundle(res_bundle(nonce, **kw), T0, self.store)

    def _pool_rows(self):
        return self.store.protocol_a_db().execute("SELECT COUNT(*) FROM alice_pool").fetchone()[0]

class AlicePool(PoolBase):
    # ------------------------------------------------------------ success

    def test_success_stores_100_available_keys_and_burns_nonce(self):
        nonce = self._open(b"ok")
        d = self._accept(nonce)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(self.store.alice_count(CONTACT), wire.KEY_COUNT)
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)
        self.assertIsNone(self.node.get_request(nonce))           # nonce_A is burned
        pub, status = self.store.alice_get_key(CONTACT, KEYS[0:4])
        self.assertEqual((pub, status), (KEYS[4:36], "AVAILABLE"))
        pub, _ = self.store.alice_get_key(CONTACT, KEYS[-36:-32])
        self.assertEqual(pub, KEYS[-32:])

    # ------------------------------------------------------------ refusals without a write

    def test_bad_signature_dropped_without_write_and_request_stays_open(self):
        nonce = self._open(b"badsig")
        bad = _flip(res_bundle(nonce), 3000)                       # a byte of the signature/keys
        d = self.node.accept_res_bundle(bad, T0, self.store)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        self.assertEqual(self.store.alice_count(CONTACT), 0)
        self.assertIsNotNone(self.node.get_request(nonce))

    def test_nonce_mismatch_dropped_without_write(self):
        self._open(b"mine")
        d = self.node.accept_res_bundle(res_bundle(_nonce(b"other")), T0, self.store)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NO_PENDING))
        self.assertEqual(self.store.alice_count(CONTACT), 0)

    def test_repeat_on_same_nonce_after_success_dropped(self):
        nonce = self._open(b"rep")
        self.assertIs(self._accept(nonce).action, Action.ACCEPT)
        d = self._accept(nonce)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NO_PENDING))
        self.assertEqual(self.store.alice_count(CONTACT), wire.KEY_COUNT)   # nothing new

    # ------------------------------------------------------------ a write failure

    def test_write_failure_rolls_back_everything_and_keeps_nonce(self):
        """A failure at the 51st row: not a single key is written, nonce_A is not burned."""
        nonce = self._open(b"half")
        real = storage.alice_row_mac
        calls = {"n": 0}

        def failing(*a, **k):
            calls["n"] += 1
            if calls["n"] == 51:
                raise sqlite3.OperationalError("disk I/O error (test)")
            return real(*a, **k)

        with mock.patch.object(storage, "alice_row_mac", side_effect=failing):
            d = self._accept(nonce)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertEqual(self.store.alice_count(CONTACT), 0)
        self.assertIsNotNone(self.node.get_request(nonce))
        # a repeat after the write is restored goes through
        self.assertIs(self._accept(nonce).action, Action.ACCEPT)
        self.assertEqual(self.store.alice_count(CONTACT), wire.KEY_COUNT)

    def test_storage_error_before_any_row_keeps_nonce(self):
        nonce = self._open(b"early")
        with mock.patch.object(storage.KeyStore, "alice_store_pool",
                               side_effect=storage.StorageError("test")):
            d = self._accept(nonce)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertIsNotNone(self.node.get_request(nonce))

    def test_key_id_collision_with_stored_pool_rejected_atomically(self):
        """The same key_id for the same contact — StorageError; a new request does not burn the nonce."""
        first = self._open(b"c1")
        self.assertIs(self._accept(first).action, Action.ACCEPT)
        second = self._open(b"c2")
        d = self._accept(second)                                  # the same KEYS → a collision
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertEqual(self.store.alice_count(CONTACT), wire.KEY_COUNT)
        self.assertIsNotNone(self.node.get_request(second))

    def test_store_pool_refuses_outside_transaction(self):
        with self.assertRaises(storage.StorageError):
            self.store.alice_store_pool(CONTACT, _nonce(b"x"),
                                        [(KEYS[i:i + 4], KEYS[i + 4:i + 36])
                                         for i in range(0, wire.KEYS_LEN, 36)], T0)
        self.assertEqual(self.store.alice_count(CONTACT), 0)

    # ------------------------------------------------------------ MAC and statuses

    def test_status_tamper_without_kek_is_detected(self):
        nonce = self._open(b"tamper")
        self._accept(nonce)
        db = self.store.protocol_a_db()
        db.execute("UPDATE alice_pool SET status = 'USED' WHERE contact_id = ? AND key_id = ?",
                   (CONTACT, KEYS[0:4]))
        with self.assertRaises(storage.RowMacError):
            self.store.alice_get_key(CONTACT, KEYS[0:4])

    def test_status_transitions_recompute_mac(self):
        nonce = self._open(b"tr")
        self._accept(nonce)
        self.store.alice_set_status(CONTACT, KEYS[0:4], "USED")
        self.assertEqual(self.store.alice_get_key(CONTACT, KEYS[0:4])[1], "USED")
        db = self.store.protocol_a_db()
        q = "SELECT row_mac, ver FROM alice_pool WHERE contact_id = ? AND key_id = ?"
        st = "SELECT value FROM meta WHERE name = 'alice_pool_state_mac'"
        mac_used = db.execute(q, (CONTACT, KEYS[0:4])).fetchone()
        # USED → DEPRECATED is forbidden (66): a refusal before the write, row_mac and state_mac do not change
        state_before = db.execute(st).fetchone()
        with self.assertRaises(ValueError):
            self.store.alice_set_status(CONTACT, KEYS[0:4], "DEPRECATED", now_ms=T0)
        self.assertEqual(db.execute(q, (CONTACT, KEYS[0:4])).fetchone(), mac_used)
        self.assertEqual(db.execute(st).fetchone(), state_before)
        self.assertEqual(self.store.alice_get_key(CONTACT, KEYS[0:4])[1], "USED")
        # AVAILABLE → DEPRECATED on another row: the MAC is recomputed
        before = db.execute(q, (CONTACT, KEYS[36:40])).fetchone()
        self.store.alice_set_status(CONTACT, KEYS[36:40], "DEPRECATED", now_ms=T0)
        after = db.execute(q, (CONTACT, KEYS[36:40])).fetchone()
        self.assertNotEqual(before[0], after[0])
        self.assertEqual(after[1], before[1] + 1)
        self.assertEqual(self.store.alice_get_key(CONTACT, KEYS[36:40])[1], "DEPRECATED")

    def test_deprecated_transition_requires_time(self):
        # 11.6 (statement of 2026-11-17, item 2): DEPRECATED without deprecated_at_ms is not created
        self._accept(self._open(b"dt"))
        for bad in (None, -1, True, 1.0):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ValueError):
                    self.store.alice_set_status(CONTACT, KEYS[0:4], "DEPRECATED", now_ms=bad)
        self.assertEqual(self.store.alice_get_key(CONTACT, KEYS[0:4])[1], "AVAILABLE")
        with self.store.transaction():
            for bad in (None, -1, True):
                with self.subTest(deprecate=repr(bad)):
                    with self.assertRaises(ValueError):
                        self.store.alice_deprecate_available(CONTACT, bad)
            with self.assertRaises(TypeError):
                self.store.alice_deprecate_available(CONTACT)          # the previous signature
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)

    def test_backward_transition_refused(self):
        nonce = self._open(b"back")
        self._accept(nonce)
        self.store.alice_set_status(CONTACT, KEYS[0:4], "USED")
        with self.assertRaises(ValueError):
            self.store.alice_set_status(CONTACT, KEYS[0:4], "AVAILABLE")
        with self.assertRaises(ValueError):
            self.store.alice_set_status(CONTACT, KEYS[0:4], "BOGUS")
        self.assertEqual(self.store.alice_get_key(CONTACT, KEYS[0:4])[1], "USED")

    # ------------------------------------------------------------ collection

    def test_deprecated_is_not_removed_by_protocol_purge(self):
        """The deletion of DEPRECATED is done only by the collector of 11.6 (step 48), not by the purge of layer 2."""
        nonce = self._open(b"dep")
        self._accept(nonce)
        for key_id in (KEYS[0:4], KEYS[36:40]):
            self.store.alice_set_status(CONTACT, key_id, "DEPRECATED", now_ms=T0)
        self.node.purge(T0 + 10 * 604800 * 1000)
        self.assertEqual(self.store.alice_count(CONTACT, "DEPRECATED"), 2)
        self.assertEqual(self.store.alice_count(CONTACT), wire.KEY_COUNT)

    def test_pool_survives_reopen(self):
        nonce = self._open(b"re")
        self._accept(nonce)
        self.store.close()
        self.store = storage.KeyStore.open(self.path, self.secret)
        self.assertEqual(self.store.alice_count(CONTACT), wire.KEY_COUNT)
        self.assertEqual(self.store.alice_get_key(CONTACT, KEYS[0:4])[0], KEYS[4:36])


def _bundle_with_keys(nonce, keys, seed=None):
    """RES_BUNDLE from IK_B with an arbitrary set of keys (the signature — SEED_B)."""
    import ed25519_strict as ed
    from test_protocol_a import SEED_B
    sig = ed.sign(SEED_B, wire.signed_res_bundle(IK_A, IK_B, nonce, 0, keys))
    return (bytes([wire.VER, wire.T_RES_BUNDLE]) + IK_B + nonce
            + bytes([0, wire.KEY_COUNT]) + keys + sig)


def _keys(offset):
    import hashlib
    return b"".join((offset + i).to_bytes(4, "big")
                    + hashlib.sha256(bytes([offset % 251, i % 251])).digest()
                    for i in range(wire.KEY_COUNT))


class Deprecation(PoolBase):
    """Step 46b: on the receipt of a new bundle AVAILABLE → DEPRECATED, USED is not touched."""

    def _second(self, tag, keys):
        nonce = self._open(tag)
        d = self.node.accept_res_bundle(_bundle_with_keys(nonce, keys), T0, self.store)
        return nonce, d

    def test_new_bundle_deprecates_old_available_and_stores_new(self):
        first = self._open(b"d1")
        self.assertIs(self._accept(first).action, Action.ACCEPT)
        _, d = self._second(b"d2", _keys(1000))
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(self.store.alice_count(CONTACT, "DEPRECATED"), wire.KEY_COUNT)
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)
        self.assertEqual(self.store.alice_get_key(CONTACT, KEYS[0:4])[1], "DEPRECATED")
        self.assertEqual(self.store.alice_get_key(CONTACT, (1000).to_bytes(4, "big"))[1],
                         "AVAILABLE")

    def test_used_key_is_not_touched_by_new_bundle(self):
        first = self._open(b"u1")
        self._accept(first)
        self.store.alice_set_status(CONTACT, KEYS[0:4], "USED")
        self._second(b"u2", _keys(2000))
        self.assertEqual(self.store.alice_get_key(CONTACT, KEYS[0:4])[1], "USED")
        self.assertEqual(self.store.alice_get_key(CONTACT, KEYS[36:40])[1], "DEPRECATED")

    def test_deprecation_failure_rolls_back_whole_acceptance(self):
        first = self._open(b"f1")
        self._accept(first)
        nonce = self._open(b"f2")
        with mock.patch.object(storage.KeyStore, "alice_deprecate_available",
                               side_effect=storage.StorageError("test")):
            d = self.node.accept_res_bundle(_bundle_with_keys(nonce, _keys(3000)), T0, self.store)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertIsNotNone(self.node.get_request(nonce))            # nonce_A is not burned
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)
        self.assertEqual(self.store.alice_count(CONTACT, "DEPRECATED"), 0)

    def test_deprecated_mac_recomputed_and_tamper_detected(self):
        first = self._open(b"m1")
        self._accept(first)
        self._second(b"m2", _keys(4000))
        self.assertEqual(self.store.alice_get_key(CONTACT, KEYS[0:4])[1], "DEPRECATED")
        db = self.store.protocol_a_db()
        db.execute("UPDATE alice_pool SET status = 'AVAILABLE' WHERE contact_id = ? AND key_id = ?",
                   (CONTACT, KEYS[0:4]))
        with self.assertRaises(storage.RowMacError):
            self.store.alice_get_key(CONTACT, KEYS[0:4])

    def test_deprecated_rows_survive_purge_until_collector(self):
        first = self._open(b"p1")
        self._accept(first)
        self._second(b"p2", _keys(5000))
        self.node.purge(T0 + 10 * 604800 * 1000)
        self.assertEqual(self.store.alice_count(CONTACT, "DEPRECATED"), wire.KEY_COUNT)


_POOL_STATE = "status, ver, row_mac, deprecated_at_ms"
_POOL_WHERE = "contact_id = ? AND key_id = ?"
K0, K1 = KEYS[0:4], KEYS[36:40]


class PoolRollback(PoolBase):
    """12.2: alice_row_mac covers the status and the version counter of the
    row; the MAC of the state of the table (meta.alice_pool_state_mac) catches a rollback of one row to its
    previous state with its previous, valid row_mac, a deletion and an insertion of a row. The pattern is the same as
    for prekeys (13.7 item 4). The changes are made by direct SQL, without the KEK."""

    def setUp(self):
        super().setUp()
        self.assertIs(self._accept(self._open(b"rb")).action, Action.ACCEPT)

    def _sql(self, query, params=()):
        """Direct SQL on the connection of an open store, bypassing KeyStore (without the KEK)."""
        return self.store._conn.execute(query, params).fetchall()

    def _file_sql(self, query, params=()):
        """Direct SQL in the database file with the store closed."""
        conn = sqlite3.connect(self.path)
        try:
            rows = conn.execute(query, params).fetchall()
            conn.commit()
            return rows
        finally:
            conn.close()

    def _snapshot(self, key_id=K0):
        (row,) = self._sql(f"SELECT {_POOL_STATE} FROM alice_pool WHERE {_POOL_WHERE}",
                           (CONTACT, key_id))
        return row

    def _restore(self, row, key_id=K0):
        self._sql(f"UPDATE alice_pool SET status = ?, ver = ?, row_mac = ?, deprecated_at_ms = ?"
                  f" WHERE {_POOL_WHERE}", (*row, CONTACT, key_id))

    def _state_on_disk(self):
        return self._sql("SELECT value FROM meta WHERE name = 'alice_pool_state_mac'")[0][0]

    def _reopen(self):
        self.store.close()
        self.store = storage.KeyStore.open(self.path, self.secret)

    def _assert_open_rejected(self):
        self.store.close()
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.path, self.secret)

    def _assert_reads_and_writes_rejected(self):
        """Open store: reading by status and any write to the pool — RowMacError."""
        with self.assertRaises(storage.RowMacError):
            self.store.alice_get_key(CONTACT, K0)
        with self.assertRaises(storage.RowMacError):
            self.store.alice_get_key(CONTACT, K1)                 # a neighbouring row
        with self.assertRaises(storage.RowMacError):
            self.store.alice_count(CONTACT, "AVAILABLE")
        with self.assertRaises(storage.RowMacError):
            self.store.alice_count(CONTACT)
        with self.assertRaises(storage.RowMacError):
            self.store.alice_set_status(CONTACT, K1, "USED")
        with self.assertRaises(storage.RowMacError):
            with self.store.transaction():
                self.store.alice_deprecate_available(CONTACT, T0)
        with self.assertRaises(storage.RowMacError):
            with self.store.transaction():
                self.store.alice_store_pool(CONTACT, _nonce(b"n"),
                                            [(_keys(9000)[i:i + 4], _keys(9000)[i + 4:i + 36])
                                             for i in range(0, wire.KEYS_LEN, 36)], T0)

    # ------------------------------------------------------------ the version counter

    def test_version_counts_changes_and_is_on_disk(self):
        cols = [r[1] for r in self._sql("PRAGMA table_info(alice_pool)")]
        self.assertEqual(cols, ["contact_id", "key_id", "nonce_a", "nonce", "ciphertext",
                                "status", "row_mac", "ver", "received_at_ms",
                                "deprecated_at_ms"])
        self.assertEqual(self._snapshot()[:2], ("AVAILABLE", 1))
        self.assertIsNone(self._snapshot()[3])
        self.store.alice_set_status(CONTACT, K0, "USED")
        self.assertEqual(self._snapshot()[:2], ("USED", 2))
        self.assertIsNone(self._snapshot()[3])                        # USED: there is no mark
        with self.assertRaises(ValueError):                           # USED is final (66)
            self.store.alice_set_status(CONTACT, K0, "DEPRECATED", now_ms=T0 + 7)
        self.assertEqual(self._snapshot()[:2], ("USED", 2))           # ver did not grow
        K2 = KEYS[72:76]
        self.store.alice_set_status(CONTACT, K1, "DEPRECATED", now_ms=T0 + 7)
        self.assertEqual(self._snapshot(K1)[:2], ("DEPRECATED", 2))
        self.assertEqual(self._snapshot(K1)[3], T0 + 7)
        self.assertEqual(self._snapshot(K2)[:2], ("AVAILABLE", 1))    # the neighbour is not touched
        with self.store.transaction():
            self.assertEqual(self.store.alice_deprecate_available(CONTACT, T0 + 9),
                             wire.KEY_COUNT - 2)
        self.assertEqual(self._snapshot(K2)[:2], ("DEPRECATED", 2))
        self.assertEqual(self._snapshot(K2)[3], T0 + 9)
        self.assertEqual(self._snapshot(K1)[:2], ("DEPRECATED", 2))   # already DEPRECATED: without +1
        self.assertEqual(self._snapshot(K1)[3], T0 + 7)               # and the previous mark
        self.assertEqual(self._snapshot()[:2], ("USED", 2))           # USED is not touched
        self._reopen()
        self.assertEqual(self.store.alice_get_key(CONTACT, K0), (KEYS[4:36], "USED"))
        self.assertEqual(self.store.alice_get_key(CONTACT, K1), (KEYS[40:72], "DEPRECATED"))
        self.assertEqual(self._snapshot(K1)[:2], ("DEPRECATED", 2))   # matches on disk

    def test_row_mac_and_state_mac_on_disk_match_independent_computation(self):
        import hashlib
        import hmac
        self.store.alice_set_status(CONTACT, K0, "USED")
        self.store.alice_set_status(CONTACT, K1, "DEPRECATED", now_ms=T0 + 3)
        key = bytes(self.store._status_mac_key)
        rows = sorted(self._sql("SELECT contact_id, key_id, status, ver, received_at_ms,"
                                " deprecated_at_ms, row_mac FROM alice_pool"))
        self.assertEqual(len(rows), wire.KEY_COUNT)
        self.assertEqual(sum(1 for r in rows if r[5] is not None), 1)
        for contact, kid, status, ver, received, dep, mac in rows:
            mark = b"\x00" * 9 if dep is None else b"\x01" + dep.to_bytes(8, "big")
            self.assertEqual(mac, hmac.new(
                key, b"myrtana-v2-alice-pool-row" + contact + kid + status.encode("ascii")
                + ver.to_bytes(8, "big") + received.to_bytes(8, "big") + mark,
                hashlib.sha256).digest())
        expected = hmac.new(
            key, b"myrtana-v2-alice-pool-state" + len(rows).to_bytes(8, "big")
            + b"".join(r[6] for r in rows), hashlib.sha256).digest()
        self.assertEqual(self._state_on_disk(), expected)

    def test_changed_version_counter_rejected(self):
        self.store.alice_set_status(CONTACT, K0, "USED")              # ver = 2
        for ver in (1, 3, 2 ** 62):
            with self.subTest(ver):
                self._sql(f"UPDATE alice_pool SET ver = ? WHERE {_POOL_WHERE}", (ver, CONTACT, K0))
                with self.assertRaises(storage.RowMacError):
                    self.store.alice_get_key(CONTACT, K0)
                with self.assertRaises(storage.RowMacError):
                    self.store.alice_count(CONTACT, "USED")
                with self.assertRaises(storage.RowMacError):
                    self.store.alice_set_status(CONTACT, K0, "DEPRECATED", now_ms=T0)
        self._sql(f"UPDATE alice_pool SET ver = 2 WHERE {_POOL_WHERE}", (CONTACT, K0))
        self.assertEqual(self.store.alice_get_key(CONTACT, K0)[1], "USED")   # the refusal — because of the counter

    def test_changed_version_counter_rejected_on_open(self):
        self.store.close()
        self._file_sql(f"UPDATE alice_pool SET ver = 2 WHERE {_POOL_WHERE}", (CONTACT, K0))
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.path, self.secret)
        self._file_sql(f"UPDATE alice_pool SET ver = 1 WHERE {_POOL_WHERE}", (CONTACT, K0))
        storage.KeyStore.open(self.path, self.secret).close()

    # ------------------------------------------------------------ rollback of a row

    def test_rollback_used_to_available_with_old_mac_rejected_in_open_store(self):
        old = self._snapshot()
        self.assertEqual(old[:2], ("AVAILABLE", 1))
        self.store.alice_set_status(CONTACT, K0, "USED")
        state = self._state_on_disk()
        self._restore(old)                                # USED -> AVAILABLE, the previous MAC, valid
        self.assertEqual(self._snapshot(), old)
        self._assert_reads_and_writes_rejected()
        # the refusals wrote nothing: the recomputation of the MAC of the state did not legitimize the rollback
        self.assertEqual(self._state_on_disk(), state)
        self.assertEqual(self._snapshot(), old)
        self.assertEqual(self._snapshot(K1)[:2], ("AVAILABLE", 1))
        self._assert_open_rejected()

    def test_rollback_used_to_available_with_old_mac_rejected_on_open(self):
        old = self._snapshot()
        self.store.alice_set_status(CONTACT, K0, "USED")
        self._reopen()                                    # the normal state opens
        self._restore(old)
        self._assert_open_rejected()

    def test_rollback_deprecated_to_available_with_old_mac_rejected(self):
        old = self._snapshot()
        with self.store.transaction():
            self.store.alice_deprecate_available(CONTACT, T0)
        self.assertEqual(self._snapshot()[:2], ("DEPRECATED", 2))
        self._restore(old)
        with self.assertRaises(storage.RowMacError):
            self.store.alice_get_key(CONTACT, K0)
        self._assert_open_rejected()

    def test_rollback_of_row_with_its_old_state_mac_rejected_when_other_row_changed(self):
        old = self._snapshot()
        old_state = self._state_on_disk()
        self.store.alice_set_status(CONTACT, K0, "USED")
        self.store.alice_set_status(CONTACT, K1, "USED")
        self._restore(old)
        self._sql("UPDATE meta SET value = ? WHERE name = 'alice_pool_state_mac'", (old_state,))
        with self.assertRaises(storage.RowMacError):
            self.store.alice_get_key(CONTACT, K0)
        self._assert_open_rejected()

    def test_whole_table_rollback_is_not_detected_accepted_risk(self):
        # Accepted risk (as for prekeys, 13.7 items 4 and 8): a return of ALL rows of alice_pool and of the MAC
        # of the state to one previous moment is indistinguishable from a rollback of the file.
        old = self._snapshot()
        old_state = self._state_on_disk()
        self.store.alice_set_status(CONTACT, K0, "USED")
        self._restore(old)
        self._sql("UPDATE meta SET value = ? WHERE name = 'alice_pool_state_mac'", (old_state,))
        self.assertEqual(self.store.alice_get_key(CONTACT, K0)[1], "AVAILABLE")
        self._reopen()
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)

    # ------------------------------------------------------------ status by direct SQL

    def test_status_shifted_by_sql_rejected_everywhere(self):
        for status in ("USED", "DEPRECATED"):
            with self.subTest(status):
                self._sql(f"UPDATE alice_pool SET status = ? WHERE {_POOL_WHERE}",
                          (status, CONTACT, K0))
                with self.assertRaises(storage.RowMacError):
                    self.store.alice_get_key(CONTACT, K0)
                with self.assertRaises(storage.RowMacError):
                    self.store.alice_count(CONTACT, status)
                with self.assertRaises(storage.RowMacError):
                    self.store.alice_set_status(CONTACT, K0, "DEPRECATED", now_ms=T0)
                with self.assertRaises(storage.RowMacError):       # the row left the AVAILABLE selection
                    with self.store.transaction():
                        self.store.alice_deprecate_available(CONTACT, T0)
        self.assertEqual(self._snapshot(K1)[:2], ("AVAILABLE", 1))    # the rollback of the transaction
        self._assert_open_rejected()

    def test_status_swapped_between_rows_with_their_macs_rejected(self):
        # the status, the version and the MAC of row K1 (USED) are moved to row K0: the MAC is bound to Key_ID
        self.store.alice_set_status(CONTACT, K1, "USED")
        self._restore(self._snapshot(K1), K0)
        with self.assertRaises(storage.RowMacError):
            self.store.alice_get_key(CONTACT, K0)
        self._assert_open_rejected()

    def test_status_tamper_then_new_bundle_is_store_failed(self):
        self._sql(f"UPDATE alice_pool SET status = 'USED' WHERE {_POOL_WHERE}", (CONTACT, K0))
        nonce = self._open(b"after")
        d = self.node.accept_res_bundle(_bundle_with_keys(nonce, _keys(7000)), T0, self.store)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertIsNotNone(self.node.get_request(nonce))            # nonce_A is not burned
        self.assertEqual(self._sql("SELECT COUNT(*) FROM alice_pool")[0][0], wire.KEY_COUNT)

    # ------------------------------------------------------------ deletion and insertion of a row

    def test_row_deleted_by_sql_rejected(self):
        self._sql(f"DELETE FROM alice_pool WHERE {_POOL_WHERE}", (CONTACT, K0))
        with self.assertRaises(storage.RowMacError):
            self.store.alice_get_key(CONTACT, K1)
        with self.assertRaises(storage.RowMacError):
            self.store.alice_count(CONTACT)
        with self.assertRaises(storage.RowMacError):
            self.store.alice_set_status(CONTACT, K1, "USED")
        self._assert_open_rejected()

    def test_deleted_row_reinserted_without_kek_rejected_on_open(self):
        # The row is deleted, the MAC of the state is recomputed with the KEK (the normal deletion is the future collector,
        # 11.6; the KeyStore has no deletion method yet, so the recomputation is done here by hand).
        # Then the previous row with its own valid row_mac is inserted back without the KEK.
        (full,) = self._sql(f"SELECT * FROM alice_pool WHERE {_POOL_WHERE}", (CONTACT, K0))
        with self.store.transaction() as db:
            db.execute(f"DELETE FROM alice_pool WHERE {_POOL_WHERE}", (CONTACT, K0))
            self.store._alice_write_state(db)
        self._reopen()                                    # the state without the row — consistent
        self.assertEqual(self.store.alice_count(CONTACT), wire.KEY_COUNT - 1)
        self.store.close()
        self._file_sql("INSERT INTO alice_pool VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", full)
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.path, self.secret)

    def test_row_deleted_and_reinserted_with_older_state_rejected_on_open(self):
        # a deletion and an insertion without the KEK in a row: the previous (AVAILABLE) version of the row is returned
        (full,) = self._sql(f"SELECT * FROM alice_pool WHERE {_POOL_WHERE}", (CONTACT, K0))
        self.store.alice_set_status(CONTACT, K0, "USED")
        self.store.close()
        self._file_sql(f"DELETE FROM alice_pool WHERE {_POOL_WHERE}", (CONTACT, K0))
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.path, self.secret)             # deletion without the KEK
        self._file_sql("INSERT INTO alice_pool VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", full)
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.path, self.secret)             # insertion of the previous row

    def test_foreign_row_inserted_by_sql_rejected(self):
        (full,) = self._sql(f"SELECT * FROM alice_pool WHERE {_POOL_WHERE}", (CONTACT, K0))
        other = bytes([full[1][0] ^ 0x80]) + full[1][1:]
        self.assertNotIn(other, [KEYS[i:i + 4] for i in range(0, wire.KEYS_LEN, 36)])
        self._sql("INSERT INTO alice_pool VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                  (full[0], other, *full[2:]))
        with self.assertRaises(storage.RowMacError):
            self.store.alice_count(CONTACT)
        self._assert_open_rejected()

    def test_table_dropped_by_sql_rejected_on_open(self):
        self.store.close()
        self._file_sql("DROP TABLE alice_pool")
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.path, self.secret)

    # ------------------------------------------------------------ MAC of the state in meta

    def test_missing_or_changed_state_mac_rejected_on_open(self):
        state = self._state_on_disk()
        self.assertEqual(len(state), 32)
        self.store.close()
        self._file_sql("UPDATE meta SET value = ? WHERE name = 'alice_pool_state_mac'",
                       (bytes([state[0] ^ 1]) + state[1:],))
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.path, self.secret)
        self._file_sql("DELETE FROM meta WHERE name = 'alice_pool_state_mac'")
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.path, self.secret)

    def test_prekeys_state_mac_does_not_fit_alice_pool(self):
        # the table labels differ: the MAC of the state of one table cannot be substituted for another
        prekeys_state = self._sql("SELECT value FROM meta WHERE name = 'prekeys_state_mac'")[0][0]
        self._sql("UPDATE meta SET value = ? WHERE name = 'alice_pool_state_mac'",
                  (prekeys_state,))
        with self.assertRaises(storage.RowMacError):
            self.store.alice_get_key(CONTACT, K0)

    def test_failed_transaction_leaves_state_mac_and_rows_unchanged(self):
        state = self._state_on_disk()
        row = self._snapshot()
        with self.assertRaises(RuntimeError):
            with self.store.transaction():
                self.store.alice_deprecate_available(CONTACT, T0)
                raise RuntimeError("test")
        self.assertEqual(self._state_on_disk(), state)
        self.assertEqual(self._snapshot(), row)
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)
        self._reopen()

    def test_reads_inside_transaction_after_own_write(self):
        # after its own write in the same transaction the MAC in meta is still the previous one: reading must not refuse
        with self.store.transaction():
            self.assertEqual(self.store.alice_deprecate_available(CONTACT, T0), wire.KEY_COUNT)
            self.assertEqual(self.store.alice_get_key(CONTACT, K0)[1], "DEPRECATED")
            self.assertEqual(self.store.alice_count(CONTACT, "DEPRECATED"), wire.KEY_COUNT)
        self._reopen()
        self.assertEqual(self.store.alice_count(CONTACT, "DEPRECATED"), wire.KEY_COUNT)

    def test_fresh_store_has_empty_pool_table_and_empty_pool_state(self):
        # after create the table alice_pool exists and is empty, the MAC of the state is from
        # the empty list
        path = os.path.join(self._tmp.name, "layer1.sqlite")
        storage.KeyStore.create(path, self.secret).close()
        with storage.KeyStore.open(path, self.secret) as s:
            key = bytes(s._status_mac_key)
            (state,) = s._conn.execute(
                "SELECT value FROM meta WHERE name = 'alice_pool_state_mac'").fetchone()
            self.assertEqual(state, storage.alice_state_mac(key, []))
            self.assertEqual(s._conn.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = 'alice_pool'").fetchone()[0], 1)
            self.assertEqual(s._conn.execute("SELECT COUNT(*) FROM alice_pool").fetchone()[0], 0)


class PoolCollect(PoolBase):
    """11.6: received_at_ms — the local time of the receipt of the bundle,
    deprecated_at_ms — the time of the transition to DEPRECATED; both are covered by row_mac. The collection deletes USED with
    now_ms > received_at_ms + W + D and DEPRECATED with now_ms > deprecated_at_ms + W + D (the boundaries are
    inclusive). AVAILABLE are not deleted by period (see PoolSweepStatuses)."""
    RET = storage.KEY_RETENTION_MS
    ENTRIES = [(KEYS[i:i + 4], KEYS[i + 4:i + 36]) for i in range(0, wire.KEYS_LEN, 36)]

    def _pool(self, contact, received):
        with self.store.transaction():
            self.store.alice_store_pool(contact, os.urandom(32), self.ENTRIES, received)

    def _set_all(self, contact, status, now=T0):
        kw = {"now_ms": now} if status == "DEPRECATED" else {}
        for key_id, _pub in self.ENTRIES:
            self.store.alice_set_status(contact, key_id, status, **kw)

    def test_received_recorded_from_system_time_on_accept(self):
        self.assertIs(self._accept(self._open(b"rcv")).action, Action.ACCEPT)
        rows = self.store.protocol_a_db().execute(
            "SELECT DISTINCT received_at_ms FROM alice_pool").fetchall()
        self.assertEqual(rows, [(T0,)])

    def test_boundary_inclusive(self):
        # USED rows: deleted by period; the boundary is inclusive
        self._accept(self._open(b"gc"))
        self._set_all(CONTACT, "USED")
        self.assertEqual(self.store.collect_alice_pool(T0 + self.RET), 0)
        self.assertEqual(self._pool_rows(), wire.KEY_COUNT)
        self.assertEqual(self.store.collect_alice_pool(T0 + self.RET + 1), wire.KEY_COUNT)
        self.assertEqual(self._pool_rows(), 0)

    def test_available_before_deadline_untouched(self):
        self._accept(self._open(b"av"))
        self.assertEqual(self.store.collect_alice_pool(T0 + 1), 0)
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)
        self.assertEqual(self.store.alice_get_key(CONTACT, KEYS[0:4])[1], "AVAILABLE")

    def test_deadline_is_per_row_by_received_at(self):
        # USED: the period runs from received_at_ms of each row (DEPRECATED — see PoolDeprecatedAt)
        later = os.urandom(32)
        self._accept(self._open(b"p1"))                       # CONTACT, received = T0
        self._pool(later, T0 + 1000)
        self._set_all(CONTACT, "USED")
        self._set_all(later, "USED")
        self.assertEqual(self.store.collect_alice_pool(T0 + self.RET + 1), wire.KEY_COUNT)
        self.assertEqual(self.store.alice_count(later), wire.KEY_COUNT)
        self.assertEqual(self.store.collect_alice_pool(T0 + 1000 + self.RET), 0)
        self.assertEqual(self.store.collect_alice_pool(T0 + 1000 + self.RET + 1),
                         wire.KEY_COUNT)
        self.assertEqual(self._pool_rows(), 0)

    def test_status_decides_removal_at_deadline(self):
        # USED and DEPRECATED are deleted by period, AVAILABLE — not
        other = os.urandom(32)
        self._pool(other, T0)
        self.store.alice_set_status(other, KEYS[0:4], "USED")
        self.store.alice_set_status(other, KEYS[36:40], "DEPRECATED", now_ms=T0)
        self.assertEqual(self.store.collect_alice_pool(T0 + self.RET), 0)
        self.assertEqual(self.store.collect_alice_pool(T0 + self.RET + 1), 2)
        self.assertEqual(self.store.alice_count(other), wire.KEY_COUNT - 2)
        self.assertEqual(self.store.alice_count(other, "AVAILABLE"), wire.KEY_COUNT - 2)

    def test_received_tamper_detected_by_row_mac(self):
        self._accept(self._open(b"rt"))
        self.store.protocol_a_db().execute(
            "UPDATE alice_pool SET received_at_ms = ? WHERE contact_id = ? AND key_id = ?",
            (T0 + 1, CONTACT, KEYS[0:4]))
        with self.assertRaises(storage.RowMacError):
            self.store.alice_get_key(CONTACT, KEYS[0:4])
        with self.assertRaises(storage.RowMacError):
            self.store.alice_count(CONTACT)

    def test_received_tamper_to_expired_does_not_delete(self):
        # a substitution of received into the past (so that the row "expired") does not pass row_mac: the collection
        # is interrupted before the deletion, not a single row is erased
        self._accept(self._open(b"rx"))
        self.store.protocol_a_db().execute(
            "UPDATE alice_pool SET received_at_ms = ? WHERE contact_id = ? AND key_id = ?",
            (T0 - 10 * self.RET, CONTACT, KEYS[0:4]))
        with self.assertRaises(storage.RowMacError):
            self.store.collect_alice_pool(T0 + self.RET + 1)
        self.assertEqual(self._pool_rows(), wire.KEY_COUNT)
        self.store.close()
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.path, self.secret)

    def test_store_pool_rejects_bad_received(self):
        for bad in (-1, storage.MAX_SQL_INT + 1, True, 1.0, None, "1"):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ValueError):
                    self._pool(CONTACT, bad)
        self.assertEqual(self._pool_rows(), 0)

    def test_collect_rejects_bad_now(self):
        for bad in (-1, storage.MAX_SQL_INT + 1, True, 1.0, None):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ValueError):
                    self.store.collect_alice_pool(bad)

    def test_no_table_returns_zero(self):
        path = os.path.join(self._tmp.name, "fresh.sqlite")
        with storage.KeyStore.create(path, self.secret) as s:
            self.assertEqual(s.collect_alice_pool(T0 + self.RET + 1), 0)


class PoolSweepOnAccept(PoolBase):
    """11.6: the collection of the pool
    is performed on the receipt of RES_BUNDLE in the same transaction, before the write of the new bundle. The old bundle is moved on receipt to
    DEPRECATED (12.2) with deprecated_at_ms = the time of receipt and lives W + D from this transition, and not
    from its own received_at_ms (statement of 2026-11-17, item 2); the fresh bundle remains entirely."""

    def test_res_bundle_acceptance_keeps_freshly_deprecated_old_pool(self):
        # the previous expectation (before item 2): the old bundle (received = T0) was deleted by the same collection
        # right at the receipt at t_new = T0 + W + D + 1. Now its period is counted from the transition
        # to DEPRECATED (t_new): the rows remain up to t_new + W + D inclusive.
        nonce1 = self._open(b"sw1")
        d = self.node.accept_res_bundle(res_bundle(nonce1), T0, self.store)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(self._pool_rows(), 100)
        t_new = T0 + storage.KEY_RETENTION_MS + 1
        nonce2 = _nonce(b"sw2")
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce2, CONTACT, t_new)
        # other key_ids: the collection in the receipt transaction is checked; the Key_ID collision — see KeyIdCollision
        # (the old bundle here is AVAILABLE before the receipt; a match of Key_ID would give STORE_FAILED)
        d = self.node.accept_res_bundle(_bundle_with_keys(nonce2, _keys(5000)), t_new, self.store)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        db = self.store.protocol_a_db()
        self.assertEqual(self._pool_rows(), 200)
        self.assertEqual(db.execute(
            "SELECT COUNT(*) FROM alice_pool WHERE status = 'DEPRECATED'"
            " AND received_at_ms = ? AND deprecated_at_ms = ?", (T0, t_new)).fetchone()[0], 100)
        self.assertEqual(self.store.collect_alice_pool(t_new + storage.KEY_RETENTION_MS), 0)
        self.assertEqual(self.store.collect_alice_pool(t_new + storage.KEY_RETENTION_MS + 1), 100)
        self.assertEqual(self._pool_rows(), 100)
        self.assertEqual(db.execute(
            "SELECT COUNT(*) FROM alice_pool WHERE received_at_ms = ?", (t_new,)).fetchone()[0], 100)

    def test_res_bundle_acceptance_keeps_rows_at_boundary(self):
        nonce1 = self._open(b"sw3")
        self.node.accept_res_bundle(res_bundle(nonce1), T0, self.store)
        # a USED row (the period from received = T0) — the boundary is checked on it; the other old
        # rows become DEPRECATED at t_new and live W + D from t_new
        self.store.alice_set_status(CONTACT, KEYS[0:4], "USED")
        t_new = T0 + storage.KEY_RETENTION_MS
        nonce2 = _nonce(b"sw4")
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce2, CONTACT, t_new)
        d = self.node.accept_res_bundle(_bundle_with_keys(nonce2, _keys(5000)), t_new, self.store)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        # the boundary is inclusive: USED (received = T0) at now == T0 + W + D remains
        self.assertEqual(self._pool_rows(), 200)
        self.assertEqual(self.store.alice_get_key(CONTACT, KEYS[0:4])[1], "USED")


class PoolSweepStatuses(PoolBase):
    """The collection of the pool by status (11.6): only USED (from received_at_ms)
    and DEPRECATED (from deprecated_at_ms) are deleted by period; AVAILABLE leave only on a transition
    to USED or DEPRECATED."""
    RET = storage.KEY_RETENTION_MS

    def _accept_old(self):
        self._accept(self._open(b"sst"))                      # CONTACT, received = T0
        return self.store

    def test_available_past_deadline_is_kept(self):
        self._accept_old()
        self.assertEqual(self.store.collect_alice_pool(T0 + 10 * self.RET), 0)
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)
        self.assertEqual(self._pool_rows(), wire.KEY_COUNT)

    def test_used_past_deadline_is_removed(self):
        self._accept_old()
        self.store.alice_set_status(CONTACT, KEYS[0:4], "USED")
        self.assertEqual(self.store.collect_alice_pool(T0 + self.RET + 1), 1)
        self.assertEqual(self._pool_rows(), wire.KEY_COUNT - 1)
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT - 1)

    def test_deprecated_past_deadline_is_removed(self):
        # the previous expectation: deletion at T0 + W + D + 1 (from received_at_ms). Now the period runs from
        # deprecated_at_ms: the transition at T0 + 5000, deletion only after T0 + 5000 + W + D.
        self._accept_old()
        self.store.alice_set_status(CONTACT, KEYS[0:4], "DEPRECATED", now_ms=T0 + 5000)
        self.assertEqual(self.store.collect_alice_pool(T0 + self.RET + 1), 0)
        self.assertEqual(self.store.collect_alice_pool(T0 + 5000 + self.RET + 1), 1)
        self.assertEqual(self._pool_rows(), wire.KEY_COUNT - 1)

    def test_used_and_deprecated_boundary_inclusive(self):
        self._accept_old()
        self.store.alice_set_status(CONTACT, KEYS[0:4], "USED")
        self.store.alice_set_status(CONTACT, KEYS[36:40], "DEPRECATED", now_ms=T0)
        self.assertEqual(self.store.collect_alice_pool(T0 + self.RET), 0)
        self.assertEqual(self.store.collect_alice_pool(T0 + self.RET + 1), 2)

    def test_available_becomes_removable_only_by_transition(self):
        self._accept_old()
        self.assertEqual(self.store.collect_alice_pool(T0 + self.RET + 1), 0)
        self.assertEqual(self._pool_rows(), wire.KEY_COUNT)
        self.store.alice_set_status(CONTACT, KEYS[0:4], "USED")     # the transition after the period
        self.assertEqual(self.store.collect_alice_pool(T0 + self.RET + 1), 1)

    def test_state_mac_converges_after_sweep(self):
        self._accept_old()
        self.store.alice_set_status(CONTACT, KEYS[0:4], "USED")
        self.store.alice_set_status(CONTACT, KEYS[36:40], "DEPRECATED", now_ms=T0)
        self.assertEqual(self.store.collect_alice_pool(T0 + self.RET + 1), 2)
        self.store.close()
        self.store = storage.KeyStore.open(self.path, self.secret)
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT - 2)
        self.store.close()
        self.store = storage.KeyStore.open(self.path, self.secret, now_ms=T0 + self.RET + 1)
        self.assertEqual(self.store.alice_count(CONTACT), wire.KEY_COUNT - 2)


class PoolAcceptSweep(PoolBase):
    """The receipt of RES_BUNDLE and the collection (11.6, "Starting the collectors"; subpackage 35b): one pass
    collect_all (pre-keys, epochs, the pool) in the same transaction of the receipt, before the write of the new bundle.
    A failure of the collection rolls back the receipt as a whole (STORE_FAILED).
    The previous expectation (before 35b): the collection after the commit in its own transaction, a failure only to the log,
    the receipt ACCEPT — this diverged from the text of 11.6."""

    def _other_pool(self):
        other = os.urandom(32)
        with self.store.transaction():
            self.store.alice_store_pool(other, os.urandom(32), PoolCollect.ENTRIES, T0)
        return other

    def test_accept_runs_one_collect_all_and_no_separate_pool_sweep(self):
        with mock.patch.object(self.store, "collect_all") as collect_all, \
                mock.patch.object(self.store, "collect_alice_pool") as pool_only:
            self.assertIs(self._accept(self._open(b"nc")).action, Action.ACCEPT)
        collect_all.assert_called_once_with(T0)
        pool_only.assert_not_called()                 # the collection of the pool is not duplicated

    def test_pool_sweep_runs_inside_accept_transaction(self):
        seen = []
        original = self.store.collect_all

        def spy(now_ms):
            seen.append((self.store._in_tx, self.store._db().in_transaction))
            return original(now_ms)

        with mock.patch.object(self.store, "collect_all", side_effect=spy):
            self.assertIs(self._accept(self._open(b"ct")).action, Action.ACCEPT)
        # 35b: the call inside the transaction() of the receipt (before — (False, False), after the commit)
        self.assertEqual(seen, [(True, True)])
        self.assertEqual(self._pool_rows(), wire.KEY_COUNT)

    def test_corrupt_received_of_other_contact_refuses_accept_whole(self):
        # 35b: before — ACCEPT and a log record (the collection after the commit). By 11.6 a failure of any
        # step of the collection rolls back the receipt: STORE_FAILED, nonce_A is intact, the new bundle is not written.
        other = self._other_pool()
        self.store.alice_set_status(other, KEYS[0:4], "USED")       # a legitimate transition, the row is USED
        self.store.protocol_a_db().execute(                         # the old row, damaged by SQL
            "UPDATE alice_pool SET received_at_ms = ? WHERE contact_id = ? AND key_id = ?",
            (T0 - 10 * storage.KEY_RETENTION_MS, other, KEYS[0:4]))
        t_new = T0 + storage.KEY_RETENTION_MS + 1
        nonce = _nonce(b"cr")
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, CONTACT, t_new)
        d = self.node.accept_res_bundle(res_bundle(nonce), t_new, self.store)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertIsNotNone(self.node.get_request(nonce))         # nonce_A is not burned
        self.assertEqual(self._pool_rows(), wire.KEY_COUNT)         # only the other pool
        self.assertEqual(self.store.protocol_a_db().execute(
            "SELECT COUNT(*) FROM alice_pool WHERE contact_id = ?", (CONTACT,)).fetchone()[0], 0)

    def test_sweep_error_is_store_failed_and_nothing_written(self):
        # 35b: before — ACCEPT, a failure to the log. By 11.6 — STORE_FAILED, the receipt is rolled back as a whole.
        nonce = self._open(b"se")
        with mock.patch.object(self.store, "collect_all",
                               side_effect=storage.StorageError("assembly failure")):
            d = self._accept(nonce)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertIsNotNone(self.node.get_request(nonce))
        self.assertEqual(self._pool_rows(), 0)


RET = storage.KEY_RETENTION_MS


class KeyIdCollision(PoolBase):
    """Item 1 of the statement of 2026-11-17: a Key_ID collision on the receipt of RES_BUNDLE. In the receipt transaction,
    before the insert, only the conflicting row of the same contact with an expired period is deleted:
    USED — now > received_at_ms + W + D, DEPRECATED — now > deprecated_at_ms + W + D
    (alice_drop_expired_conflicts; the period rule of DEPRECATED — the statement of 2026-11-17, item 2).
    AVAILABLE, a row on the boundary of the period, and rows of other contacts are not deleted."""

    def _accept_at(self, tag, keys, now):
        nonce = _nonce(tag)
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, CONTACT, now)
        return nonce, self.node.accept_res_bundle(_bundle_with_keys(nonce, keys), now, self.store)

    def _set_all(self, contact, status, now=T0):
        kw = {"now_ms": now} if status == "DEPRECATED" else {}
        for key_id, _pub in PoolCollect.ENTRIES:
            self.store.alice_set_status(contact, key_id, status, **kw)

    def _rows(self, contact):
        return self.store.protocol_a_db().execute(
            "SELECT key_id, status, received_at_ms FROM alice_pool WHERE contact_id = ?"
            " ORDER BY key_id", (contact,)).fetchall()

    def _check_replaced(self, status):
        self.assertIs(self._accept(self._open(b"c1")).action, Action.ACCEPT)  # KEYS, T0
        self._set_all(CONTACT, status)
        t_new = T0 + RET + 1
        # the collection in the receipt transaction is replaced: the collision is removed exactly by
        # alice_drop_expired_conflicts, before the insert
        with mock.patch.object(self.store, "collect_all") as collect_all:
            nonce, d = self._accept_at(b"c2", KEYS, t_new)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        collect_all.assert_called_once_with(t_new)
        self.assertIsNone(self.node.get_request(nonce))                    # nonce_A is burned
        rows = self._rows(CONTACT)
        self.assertEqual(len(rows), wire.KEY_COUNT)
        self.assertEqual({(s, r) for _k, s, r in rows}, {("AVAILABLE", t_new)})
        self.assertEqual(self.store.alice_get_key(CONTACT, KEYS[0:4]), (KEYS[4:36], "AVAILABLE"))
        self.store.close()                             # the MAC of the state is recomputed by the same COMMIT
        self.store = storage.KeyStore.open(self.path, self.secret)
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)

    def test_expired_used_same_key_id_is_replaced(self):
        self._check_replaced("USED")

    def test_expired_deprecated_same_key_id_is_replaced(self):
        self._check_replaced("DEPRECATED")

    def test_partial_collision_only_conflicting_expired_row_dropped(self):
        self.assertIs(self._accept(self._open(b"p1")).action, Action.ACCEPT)   # KEYS, T0
        self.store.alice_set_status(CONTACT, K0, "USED")
        t_new = T0 + RET + 1
        new_keys = KEYS[0:36] + _keys(7000)[36:]          # common only K0
        with self.store.transaction():
            n = self.store.alice_drop_expired_conflicts(
                CONTACT, [new_keys[i:i + 4] for i in range(0, wire.KEYS_LEN, 36)], t_new)
        self.assertEqual(n, 1)
        self.assertEqual(len(self._rows(CONTACT)), wire.KEY_COUNT - 1)     # the AVAILABLE ones remained
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT - 1)

    def test_available_same_key_id_refused_and_nothing_deleted(self):
        self.assertIs(self._accept(self._open(b"a1")).action, Action.ACCEPT)   # AVAILABLE, T0
        before = self._rows(CONTACT)
        nonce, d = self._accept_at(b"a2", KEYS, T0 + 10 * RET)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertIsNotNone(self.node.get_request(nonce))                     # nonce_A is intact
        self.assertEqual(self._rows(CONTACT), before)                         # not a single one is deleted
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)

    def test_mixed_available_and_expired_used_refused_whole(self):
        # one AVAILABLE with the same Key_ID — the whole refusal: the deletion of USED is rolled back too
        self.assertIs(self._accept(self._open(b"m1")).action, Action.ACCEPT)
        for key_id, _pub in PoolCollect.ENTRIES[1:]:
            self.store.alice_set_status(CONTACT, key_id, "USED")
        before = self._rows(CONTACT)
        nonce, d = self._accept_at(b"m2", KEYS, T0 + RET + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertIsNotNone(self.node.get_request(nonce))
        self.assertEqual(self._rows(CONTACT), before)

    def test_other_contact_same_key_id_not_blocking_and_not_deleted_by_accept(self):
        other = os.urandom(32)
        with self.store.transaction():
            self.store.alice_store_pool(other, os.urandom(32), PoolCollect.ENTRIES, T0)
        self._set_all(other, "USED")                      # expired by t_new, the same Key_IDs
        t_new = T0 + RET + 1
        with mock.patch.object(self.store, "collect_all"):   # only the receipt transaction
            _nonce_a, d = self._accept_at(b"o1", KEYS, t_new)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(len(self._rows(other)), wire.KEY_COUNT)               # not deleted
        self.assertEqual(self.store.alice_count(other, "USED"), wire.KEY_COUNT)
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)

    def test_boundary_row_kept_and_collision_refused(self):
        self.assertIs(self._accept(self._open(b"b1")).action, Action.ACCEPT)   # received = T0
        self._set_all(CONTACT, "DEPRECATED")
        before = self._rows(CONTACT)
        nonce, d = self._accept_at(b"b2", KEYS, T0 + RET)                      # now == r + W + D
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertIsNotNone(self.node.get_request(nonce))
        self.assertEqual(self._rows(CONTACT), before)
        # after 1 ms the rows are already expired: the same nonce_A, the receipt goes through
        d = self.node.accept_res_bundle(_bundle_with_keys(nonce, KEYS), T0 + RET + 1, self.store)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))

    def test_tampered_conflicting_row_refuses_and_keeps_rows(self):
        self.assertIs(self._accept(self._open(b"t1")).action, Action.ACCEPT)
        self._set_all(CONTACT, "USED")
        self.store.protocol_a_db().execute(          # "expire" the row by direct SQL, without the KEK
            "UPDATE alice_pool SET received_at_ms = ? WHERE contact_id = ? AND key_id = ?",
            (T0 - 10 * RET, CONTACT, K0))
        nonce, d = self._accept_at(b"t2", KEYS, T0 + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertIsNotNone(self.node.get_request(nonce))
        self.assertEqual(len(self._rows(CONTACT)), wire.KEY_COUNT)

    def test_drop_requires_transaction_and_valid_args(self):
        with self.assertRaises(storage.StorageError):
            self.store.alice_drop_expired_conflicts(CONTACT, [K0], T0)
        with self.store.transaction():
            for bad in (-1, True, None):
                with self.subTest(bad=repr(bad)):
                    with self.assertRaises(ValueError):
                        self.store.alice_drop_expired_conflicts(CONTACT, [K0], bad)

    def test_deprecated_on_accept_conflicts_until_w_d_from_transition(self):
        # item 2: the bundle KEYS (received = T0) became DEPRECATED on the receipt of another bundle at t1;
        # a repeated KEYS after T0 + W + D, but before t1 + W + D — a collision (STORE_FAILED)
        self.assertIs(self._accept(self._open(b"e1")).action, Action.ACCEPT)   # KEYS, T0
        t1 = T0 + RET + 1
        _n, d = self._accept_at(b"e2", _keys(5000), t1)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(self.store.alice_get_key(CONTACT, K0)[1], "DEPRECATED")
        nonce, d = self._accept_at(b"e3", KEYS, t1 + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertIsNotNone(self.node.get_request(nonce))
        nonce, d = self._accept_at(b"e4", KEYS, t1 + RET)                     # the boundary
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertIsNotNone(self.node.get_request(nonce))
        nonce, d = self._accept_at(b"e5", KEYS, t1 + RET + 1)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(self.store.alice_get_key(CONTACT, K0), (KEYS[4:36], "AVAILABLE"))

    def test_drop_expired_conflicts_counts_deprecated_from_deprecated_at(self):
        self.assertIs(self._accept(self._open(b"e4")).action, Action.ACCEPT)   # received = T0
        t1 = T0 + 50_000
        self.store.alice_set_status(CONTACT, K0, "DEPRECATED", now_ms=t1)
        for now, expected in ((T0 + RET + 1, 0), (t1 + RET, 0), (t1 + RET + 1, 1)):
            with self.subTest(now=now):
                with self.store.transaction():
                    self.assertEqual(
                        self.store.alice_drop_expired_conflicts(CONTACT, [K0], now), expected)


def _ack_imports():
    """The builders of ACK_BUNDLE packets from test_helpers (common builders, without B2 logic)."""
    from test_helpers import MSG_ID, ack_block, ack_packet
    return MSG_ID, ack_block, ack_packet


class AckBundleRefill(PoolBase):
    """Item 1 of the statement of 2026-11-17: the refill of the pool through ACK_BUNDLE (flags 0x03) — the same
    rules as for RES_BUNDLE: in the transaction cancel_request → alice_drop_expired_conflicts →
    alice_deprecate_available(…, system_time) → alice_store_pool; the collection collect_all — after the commit,
    in a separate transaction; its failure — ERROR in the log "myrtana.protocol", the reply ACCEPT."""

    def setUp(self):
        super().setUp()
        self.msg_id, self.ack_block, self.ack_packet = _ack_imports()
        self.node.add_outbound(self.msg_id, IK_B, T0)

    def _ack(self, tag, now, keys=KEYS):
        nonce = _nonce(tag)
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, CONTACT, now)
        pkt = self.ack_packet(kind=0x00, flags=0x03, block=self.ack_block(nonce, keys))
        return nonce, self.node.check_ack_bundle(pkt, now, self.store)

    def _rows(self):
        return self.store.protocol_a_db().execute(
            "SELECT key_id, status, received_at_ms, deprecated_at_ms FROM alice_pool"
            " WHERE contact_id = ? ORDER BY key_id", (CONTACT,)).fetchall()

    def _outbound_status(self):
        return self.node.get_outbound(self.msg_id).status

    def _check_expired_replaced(self, status):
        self.assertIs(self._accept(self._open(b"r1")).action, Action.ACCEPT)   # KEYS, T0
        KeyIdCollision._set_all(self, CONTACT, status)                           # DEPRECATED: from T0
        t_new = T0 + RET + 1
        with mock.patch.object(self.store, "collect_all") as collect_all:      # the receipt only
            nonce, d = self._ack(b"r2", t_new)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        collect_all.assert_called_once_with(t_new)
        self.assertIsNone(self.node.get_request(nonce))                        # nonce_A is burned
        self.assertEqual(self._outbound_status(), pa.STATUS_CLOSED)
        rows = self._rows()
        self.assertEqual(len(rows), wire.KEY_COUNT)
        self.assertEqual({r[1:] for r in rows}, {("AVAILABLE", t_new, None)})
        self.store.close()                                 # the MAC of the state is recomputed by the same COMMIT
        self.store = storage.KeyStore.open(self.path, self.secret)
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)

    def test_expired_used_same_key_id_accepted(self):
        self._check_expired_replaced("USED")

    def test_expired_deprecated_same_key_id_accepted(self):
        self._check_expired_replaced("DEPRECATED")

    def test_available_same_key_id_store_failed_and_nonce_kept(self):
        self.assertIs(self._accept(self._open(b"a1")).action, Action.ACCEPT)   # AVAILABLE, T0
        before = self._rows()
        with mock.patch.object(self.store, "collect_all") as collect_all:
            nonce, d = self._ack(b"a2", T0 + 10 * RET)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        collect_all.assert_not_called()                    # a refusal — without the collection
        self.assertIsNotNone(self.node.get_request(nonce))                     # nonce_A is intact
        self.assertEqual(self._outbound_status(), pa.STATUS_OPEN)              # the rollback as a whole
        self.assertEqual(self._rows(), before)

    def test_unexpired_deprecated_same_key_id_store_failed(self):
        self.assertIs(self._accept(self._open(b"u1")).action, Action.ACCEPT)
        KeyIdCollision._set_all(self, CONTACT, "DEPRECATED", now=T0 + 1000)
        before = self._rows()
        nonce, d = self._ack(b"u2", T0 + RET + 1)          # expired from received, not from the transition
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertIsNotNone(self.node.get_request(nonce))
        self.assertEqual(self._rows(), before)

    def test_order_inside_transaction(self):
        self.assertIs(self._accept(self._open(b"o1")).action, Action.ACCEPT)
        calls = []

        def record(obj, name):
            original = getattr(obj, name)

            def wrapper(*a, **k):
                calls.append((name, self.store._in_tx))
                return original(*a, **k)
            return mock.patch.object(obj, name, side_effect=wrapper)

        t = T0 + 1000
        with record(self.node, "cancel_request"), \
                record(self.store, "alice_drop_expired_conflicts"), \
                record(self.store, "alice_deprecate_available") as dep, \
                record(self.store, "alice_store_pool"), \
                record(self.store, "collect_all") as collect_all:
            _nonce_a, d = self._ack(b"o2", t, _keys(6000))
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(calls, [("cancel_request", True), ("alice_drop_expired_conflicts", True),
                                 ("alice_deprecate_available", True), ("alice_store_pool", True),
                                 ("collect_all", False)])           # the collection — after the commit
        dep.assert_called_once_with(CONTACT, t)
        collect_all.assert_called_once_with(t)
        # the old bundle is DEPRECATED with the time mark of the receipt of the ACK
        self.assertEqual(self.store.alice_count(CONTACT, "DEPRECATED"), wire.KEY_COUNT)
        self.assertEqual({r[3] for r in self._rows() if r[1] == "DEPRECATED"}, {t})

    def test_collect_runs_after_commit_in_own_transaction(self):
        seen = []
        original = self.store.collect_all

        def spy(now_ms):
            seen.append((self.store._in_tx, self.store._db().in_transaction, now_ms))
            return original(now_ms)

        with mock.patch.object(self.store, "collect_all", side_effect=spy):
            _nonce_a, d = self._ack(b"c1", T0)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(seen, [(False, False, T0)])
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)

    def test_collect_failure_is_logged_and_ack_still_accepted(self):
        with mock.patch.object(self.store, "collect_all",
                               side_effect=storage.StorageError("assembly failure")):
            with self.assertLogs("myrtana.protocol", level="ERROR") as logs:
                nonce, d = self._ack(b"f1", T0)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertTrue(any("after receiving ACK_BUNDLE" in line for line in logs.output))
        self.assertIsNone(self.node.get_request(nonce))
        self.assertEqual(self._outbound_status(), pa.STATUS_CLOSED)
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)

    def test_ack_without_refill_runs_no_collection(self):
        with mock.patch.object(self.store, "collect_all") as collect_all:
            d = self.node.check_ack_bundle(self.ack_packet(kind=0x00), T0, self.store)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        collect_all.assert_not_called()
        self.assertEqual(self._outbound_status(), pa.STATUS_CLOSED)


    def test_cancel_failure_does_not_refill_pool(self):
        # 2026-11-17 (the permitted change): if cancel_request did not close the request, the pool is not refilled
        # and the collection is not started; the ACK in essence remains processed without a refill
        before = self._rows()
        with mock.patch.object(self.node, "cancel_request", return_value=False),                 mock.patch.object(self.store, "collect_all") as collect_all:
            nonce, d = self._ack(b"cx", T0)
        self.assertEqual(self._rows(), before)
        collect_all.assert_not_called()


class PoolDeprecatedAt(PoolBase):
    """Item 2 of the statement of 2026-11-17 (11.6): alice_pool.deprecated_at_ms — the time of the transition
    AVAILABLE → DEPRECATED, covered by row_mac. The collection: DEPRECATED — now > deprecated_at_ms + W + D,
    USED — now > received_at_ms + W + D (the boundaries are inclusive), AVAILABLE are not deleted.
    DEPRECATED without a mark — an integrity error (RowMacError), the row is not deleted."""
    T1 = T0 + 10_000

    def setUp(self):
        super().setUp()
        with self.store.transaction():
            self.store.alice_store_pool(CONTACT, os.urandom(32), PoolCollect.ENTRIES, T0)

    def _deprecate_all(self, now):
        with self.store.transaction():
            return self.store.alice_deprecate_available(CONTACT, now)

    def _sql(self, query, params=()):
        return self.store._conn.execute(query, params).fetchall()

    def test_deprecated_boundary_by_deprecated_at(self):
        self.assertEqual(self._deprecate_all(self.T1), wire.KEY_COUNT)
        self.assertEqual(self._sql("SELECT DISTINCT received_at_ms, deprecated_at_ms"
                                   " FROM alice_pool"), [(T0, self.T1)])
        self.assertEqual(self.store.collect_alice_pool(T0 + RET + 1), 0)       # not from received
        self.assertEqual(self.store.collect_alice_pool(self.T1 + RET), 0)      # the boundary
        self.assertEqual(self.store.collect_alice_pool(self.T1 + RET + 1), wire.KEY_COUNT)
        self.assertEqual(self._pool_rows(), 0)

    def test_old_available_deprecated_long_after_receipt_lives_w_d_from_transition(self):
        t_dep = T0 + 5 * RET                       # the transition after 5 periods from the receipt
        self._deprecate_all(t_dep)
        self.assertEqual(self.store.collect_alice_pool(t_dep), 0)
        self.assertEqual(self.store.collect_alice_pool(t_dep + RET), 0)
        self.assertEqual(self.store.alice_count(CONTACT, "DEPRECATED"), wire.KEY_COUNT)
        self.assertEqual(self.store.collect_alice_pool(t_dep + RET + 1), wire.KEY_COUNT)

    def test_used_by_received_deprecated_by_transition(self):
        self.store.alice_set_status(CONTACT, K0, "USED")                      # the period from T0
        self.store.alice_set_status(CONTACT, K1, "DEPRECATED", now_ms=self.T1)
        self.assertEqual(self.store.collect_alice_pool(T0 + RET), 0)
        self.assertEqual(self.store.collect_alice_pool(T0 + RET + 1), 1)       # only USED
        self.assertEqual(self.store.alice_get_key(CONTACT, K1)[1], "DEPRECATED")
        self.assertEqual(self.store.collect_alice_pool(self.T1 + RET), 0)
        self.assertEqual(self.store.collect_alice_pool(self.T1 + RET + 1), 1)
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT - 2)

    def test_used_then_deprecated_counts_from_transition(self):
        # AVAILABLE → DEPRECATED: the period from deprecated_at_ms; USED → DEPRECATED is forbidden (66)
        self.store.alice_set_status(CONTACT, K0, "DEPRECATED", now_ms=self.T1)
        self.assertEqual(self._sql("SELECT deprecated_at_ms FROM alice_pool WHERE key_id = ?",
                                   (K0,)), [(self.T1,)])
        self.assertEqual(self.store.collect_alice_pool(T0 + RET + 1), 0)
        self.assertEqual(self.store.collect_alice_pool(self.T1 + RET), 0)
        self.assertEqual(self.store.collect_alice_pool(self.T1 + RET + 1), 1)
        self.store.alice_set_status(CONTACT, K1, "USED")
        with self.assertRaises(ValueError):
            self.store.alice_set_status(CONTACT, K1, "DEPRECATED", now_ms=self.T1)
        self.assertEqual(self.store.alice_get_key(CONTACT, K1)[1], "USED")

    def test_deprecated_at_tamper_detected_by_row_mac(self):
        self.store.alice_set_status(CONTACT, K0, "DEPRECATED", now_ms=self.T1)
        for bad in (T0 - 10 * RET, self.T1 + 1, 0):
            with self.subTest(bad=bad):
                self._sql("UPDATE alice_pool SET deprecated_at_ms = ? WHERE contact_id = ?"
                          " AND key_id = ?", (bad, CONTACT, K0))
                with self.assertRaises(storage.RowMacError):
                    self.store.alice_get_key(CONTACT, K0)
                with self.assertRaises(storage.RowMacError):
                    self.store.collect_alice_pool(self.T1 + RET + 1)       # "the expiry" does not pass
                self.assertEqual(self._pool_rows(), wire.KEY_COUNT)
        self.store.close()
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.path, self.secret)

    def test_mark_on_available_row_rejected(self):
        self._sql("UPDATE alice_pool SET deprecated_at_ms = ? WHERE contact_id = ? AND key_id = ?",
                  (T0, CONTACT, K0))
        with self.assertRaises(storage.RowMacError):
            self.store.alice_get_key(CONTACT, K0)
        with self.assertRaises(storage.RowMacError):
            self.store.collect_alice_pool(T0 + RET + 1)

    def test_deprecated_without_mark_is_integrity_error_and_not_removed(self):
        # Even a row DEPRECATED with a NULL mark and a MAC computed "with the key" by the formula
        # (mark 0x00 || 8 zeros), and a recomputed MAC of the state — is not accepted: the link
        # "DEPRECATED ⇔ the mark is set" is part of the check of the row. The collection does not delete it.
        import hashlib
        import hmac
        key = bytes(self.store._status_mac_key)
        mac = hmac.new(key, b"myrtana-v2-alice-pool-row" + CONTACT + K0 + b"DEPRECATED"
                       + (2).to_bytes(8, "big") + T0.to_bytes(8, "big") + b"\x00" * 9,
                       hashlib.sha256).digest()
        with self.store.transaction() as db:
            db.execute("UPDATE alice_pool SET status = 'DEPRECATED', ver = 2, row_mac = ?,"
                       " deprecated_at_ms = NULL WHERE contact_id = ? AND key_id = ?",
                       (mac, CONTACT, K0))
            self.store._alice_write_state(db)
        for now in (T0 + RET + 1, T0 + 100 * RET):
            with self.subTest(now=now):
                with self.assertRaises(storage.RowMacError):
                    self.store.collect_alice_pool(now)
                with self.assertRaises(storage.RowMacError):
                    self.store.collect_all(now)
        self.assertEqual(self._pool_rows(), wire.KEY_COUNT)
        with self.assertRaises(storage.RowMacError):
            self.store.alice_get_key(CONTACT, K0)
        self.store.close()
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.path, self.secret)

    def test_open_after_sweep_state_mac_converges(self):
        self.store.alice_set_status(CONTACT, K0, "USED")
        self._deprecate_all(self.T1)                       # the other 99 → DEPRECATED at T1
        self.assertEqual(self.store.collect_alice_pool(T0 + RET + 1), 1)
        self.store.close()
        self.store = storage.KeyStore.open(self.path, self.secret)
        self.assertEqual(self.store.alice_count(CONTACT, "DEPRECATED"), wire.KEY_COUNT - 1)
        self.store.close()
        self.store = storage.KeyStore.open(self.path, self.secret, now_ms=self.T1 + RET + 1)
        self.assertEqual(self.store.alice_count(CONTACT), 0)
        self.store.close()
        self.store = storage.KeyStore.open(self.path, self.secret)
        self.assertEqual(self._pool_rows(), 0)

    def test_table_without_deprecated_at_column_not_opened(self):
        # format 1 without migration: a table alice_pool of the earlier layout does not open
        self.store.close()
        conn = sqlite3.connect(self.path)
        try:
            # rebuilding of the table without deprecated_at_ms (it does not need DROP COLUMN, i.e. SQLite ≥ 3.35)
            conn.execute("CREATE TABLE alice_pool_old AS SELECT contact_id, key_id, nonce_a, nonce,"
                         " ciphertext, status, row_mac, ver, received_at_ms FROM alice_pool")
            conn.execute("DROP TABLE alice_pool")
            conn.execute("ALTER TABLE alice_pool_old RENAME TO alice_pool")
            conn.commit()
        finally:
            conn.close()
        with self.assertRaises(storage.CorruptedStoreError):
            storage.KeyStore.open(self.path, self.secret)


class CollectAfterAccept(PoolBase):
    """11.6, "Starting the collectors" (subpackage 35b): on the receipt of RES_BUNDLE — the collection of pre-keys,
    epochs and the pool in one pass collect_all in the same transaction, before the write of the new bundle.
    A failure of any step rolls back the receipt as a whole: STORE_FAILED, nonce_A is intact, nothing is deleted.
    The previous expectation (item 2 of the statement of 2026-11-17): a separate transaction after the commit,
    a failure to the log, the receipt ACCEPT — this diverged from the text of 11.6."""

    def setUp(self):
        super().setUp()
        self.prekey_contact = os.urandom(32)
        self.prekey_id = os.urandom(4)
        self.epoch_id = os.urandom(16)
        self.store.put_prekey(self.prekey_contact, self.prekey_id,
                              os.urandom(storage.PREKEY_LEN))
        self.store.set_status(self.prekey_contact, self.prekey_id, storage.STATUS_DEPRECATED,
                              now_ms=T0)
        with self.store.transaction():
            self.store.epoch_put(self.prekey_contact, self.epoch_id, bytes(32), 1, T0)

    def _accept_at(self, tag, now):
        nonce = _nonce(tag)
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, CONTACT, now)
        return self.node.accept_res_bundle(res_bundle(nonce), now, self.store)

    def _prekey_ids(self):
        return self.store.list_key_ids(self.prekey_contact)

    def test_accept_collects_expired_prekey_and_epoch(self):
        d = self._accept_at(b"g1", T0 + RET + 1)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(self._prekey_ids(), [])
        self.assertFalse(self.store.epoch_exists(self.prekey_contact, self.epoch_id))
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)
        self.store.close()                           # the MAC of the state of both tables matches
        self.store = storage.KeyStore.open(self.path, self.secret)
        self.assertEqual(self.store.alice_count(CONTACT), wire.KEY_COUNT)

    def test_accept_keeps_prekey_and_epoch_at_boundary(self):
        d = self._accept_at(b"g2", T0 + RET)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(self._prekey_ids(), [self.prekey_id])
        self.assertTrue(self.store.epoch_exists(self.prekey_contact, self.epoch_id))

    def test_refused_accept_rolls_back_collection(self):
        # 35b: before — the collection was not called (it was after the commit). Now it runs in the
        # transaction of the receipt before the write; a failure of the write rolls back its deletions too.
        with mock.patch.object(self.store, "alice_store_pool",
                               side_effect=storage.StorageError("write failure")), \
                mock.patch.object(self.store, "collect_all",
                                  wraps=self.store.collect_all) as collect_all:
            d = self._accept_at(b"g3", T0 + RET + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        collect_all.assert_called_once_with(T0 + RET + 1)
        self.assertEqual(self._prekey_ids(), [self.prekey_id])
        self.assertTrue(self.store.epoch_exists(self.prekey_contact, self.epoch_id))

    def test_prekey_sweep_failure_is_store_failed(self):
        # 35b: before — ACCEPT and a log record. By 11.6 — STORE_FAILED, the bundle is not written.
        with mock.patch.object(self.store, "_sweep_prekeys",
                               side_effect=storage.StorageError("prekey assembly failure")):
            d = self._accept_at(b"g4", T0 + RET + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertEqual(self.store.alice_count(CONTACT), 0)
        self.assertEqual(self._prekey_ids(), [self.prekey_id])
        self.assertTrue(self.store.epoch_exists(self.prekey_contact, self.epoch_id))

    def test_failure_between_prekeys_and_pool_rolls_back_whole_pass(self):
        # the pre-key and the epoch are already deleted by the pass, a failure in the collection of the pool: the rollback of the whole pass
        old = os.urandom(32)
        with self.store.transaction():
            self.store.alice_store_pool(old, os.urandom(32), PoolCollect.ENTRIES, T0)
        self.store.alice_set_status(old, K0, "USED")
        # 35b: before — ACCEPT (the bundle was written), the rollback only of the pass. Now — the rollback of the receipt.
        with mock.patch.object(self.store, "_sweep_alice_pool",
                               side_effect=storage.StorageError("pool assembly failure")):
            d = self._accept_at(b"g5", T0 + RET + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertEqual(self._prekey_ids(), [self.prekey_id])
        self.assertTrue(self.store.epoch_exists(self.prekey_contact, self.epoch_id))
        self.assertEqual(self.store.alice_count(old), wire.KEY_COUNT)
        self.assertEqual(self.store.alice_count(CONTACT), 0)
        self.store.close()                           # the rollback left the MAC of the state consistent
        self.store = storage.KeyStore.open(self.path, self.secret, now_ms=T0 + RET + 1)
        self.assertEqual(self.store.list_key_ids(self.prekey_contact), [])
        self.assertEqual(self.store.alice_count(old), wire.KEY_COUNT - 1)

    def test_open_runs_collect_all_only_with_now(self):
        self.store.close()
        with mock.patch.object(storage.KeyStore, "collect_all") as collect_all:
            storage.KeyStore.open(self.path, self.secret).close()
            collect_all.assert_not_called()
            storage.KeyStore.open(self.path, self.secret, now_ms=T0 + RET + 1).close()
            collect_all.assert_called_once_with(T0 + RET + 1, at_init=True)   # 35e: the collection at init
        self.store = storage.KeyStore.open(self.path, self.secret)
        self.assertEqual(self.store.list_key_ids(self.prekey_contact), [self.prekey_id])


if __name__ == "__main__":
    unittest.main()
