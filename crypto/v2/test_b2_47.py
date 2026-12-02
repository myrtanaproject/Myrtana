"""Item 47: storage.CorruptedStoreError on the receive paths with the decision DROP STORE_FAILED.

Before item 47 accept_res_bundle, check_ack_bundle and receive_envelope caught
CorruptedStoreError by the general except storage.StorageError and returned DROP STORE_FAILED WITHOUT
an event (_drop_store_failed writes an event only for RowMacError). Now on these paths
RowMacError and CorruptedStoreError go to one handler _drop_store_integrity (the same as
in hold_hard_reset and hard_reset_prepare, item 46): DROP STORE_FAILED and exactly one event
STORE_INTEGRITY_* in "myrtana.protocol" (CorruptedStoreError — table unknown,
STORE_INTEGRITY_FAILED). Other write failures — still without an event.

The substitution is as in test_b2_46.PrepareCorruptedStore: renaming the meta table on an open store
(an attacker with file access, without the KEK); when Alice's pool or the prekey is written, the MAC check of
the state reads meta and gets CorruptedStoreError. Where the layout does not reach CorruptedStoreError at call time
(a non-INIT envelope), the substitution is done via a store method (mock, side_effect).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_47 -v
"""

import unittest

import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)
from unittest import mock

import protocol_a as pa
import storage
import wire
from protocol_a import Action, Reason
from test_alice_pool import CONTACT, PoolBase, _ack_imports
from test_b2_43 import LOGGER, _EventAsserts
from test_epoch import EpochBase
from test_protocol_a import IK_A, IK_B, KEYS, T0, _nonce

META_SPOIL = "ALTER TABLE meta RENAME TO meta_x"
META_RESTORE = "ALTER TABLE meta_x RENAME TO meta"
# phrases from the text of CorruptedStoreError / sqlite3 and table names — they must not be in the record
PHRASES = ("meta", "metadat", "sqlite", "Corrupted", "alice_pool", "prekeys", "epoch_keys",
           "cannot be read", "Traceback")


class _Corrupt(_EventAsserts):
    """Common checks: DROP STORE_FAILED, the handler _drop_store_integrity got
    CorruptedStoreError, _drop_store_failed was not called, one event, no secrets."""

    def spoil_meta(self):
        db = self.store.protocol_a_db()
        db.execute(META_SPOIL)
        self.addCleanup(self._restore_meta, db)

    @staticmethod
    def _restore_meta(db):
        try:
            db.execute(META_RESTORE)
        except Exception:
            pass                                    # already restored in the test

    def run_corrupted(self, call, forbidden, code=pa.STORE_INTEGRITY_FAILED):
        with mock.patch.object(pa, "_drop_store_integrity",
                               wraps=pa._drop_store_integrity) as h, \
                mock.patch.object(pa, "_drop_store_failed",
                                  wraps=pa._drop_store_failed) as f:
            with self.assertLogs(LOGGER, "WARNING") as logs:
                d = call()
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertEqual(h.call_count, 1)
        self.assertIsInstance(h.call_args.args[0], storage.CorruptedStoreError)
        f.assert_not_called()
        self.assert_single_event(logs, code, forbidden)
        text = "\n".join(logs.output)
        for phrase in PHRASES:
            self.assertNotIn(phrase, text)
        return d


# ============================================================ accept_res_bundle

class AcceptResBundleCorrupted(_Corrupt, PoolBase):
    def test_meta_layout_drops_with_one_event(self):
        first = self._open(b"r1")
        self.assertIs(self._accept(first).action, Action.ACCEPT)
        rows_before = self._pool_rows()
        nonce = self._open(b"r2")
        self.spoil_meta()
        self.run_corrupted(lambda: self._accept(nonce),
                           [IK_A, IK_B, CONTACT, first, nonce, KEYS[0:4], KEYS[4:36]])
        self.store.protocol_a_db().execute(META_RESTORE)
        # rollback: nonce_A not burned, pool unchanged
        self.assertIsNotNone(self.node.get_request(nonce))
        self.assertEqual(self._pool_rows(), rows_before)

    def test_store_method_raises_corrupted(self):
        nonce = self._open(b"r3")
        with mock.patch.object(self.store, "alice_store_pool",
                               side_effect=storage.CorruptedStoreError("metadata cannot be read")):
            self.run_corrupted(lambda: self._accept(nonce), [IK_A, IK_B, nonce, KEYS[0:4]])
        self.assertIsNotNone(self.node.get_request(nonce))
        self.assertEqual(self._pool_rows(), 0)

    def test_normal_and_other_store_failure_log_nothing(self):
        nonce = self._open(b"r4")
        with self.assertNoLogs(LOGGER, "WARNING"):
            with mock.patch.object(self.store, "alice_store_pool",
                                   side_effect=storage.StorageError("write failure")):
                d = self._accept(nonce)
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
            d = self._accept(nonce)                                      # normal receipt
            self.assertIs(d.action, Action.ACCEPT)


# ============================================================ check_ack_bundle

class CheckAckBundleCorrupted(_Corrupt, PoolBase):
    def setUp(self):
        super().setUp()
        self.msg_id, self.ack_block, self.ack_packet = _ack_imports()
        self.node.add_outbound(self.msg_id, IK_B, T0)

    def _refill_packet(self, tag):
        nonce = _nonce(tag)
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, CONTACT, T0)
        return nonce, self.ack_packet(kind=0x00, flags=0x03, block=self.ack_block(nonce, KEYS))

    def test_meta_layout_drops_with_one_event(self):
        nonce, pkt = self._refill_packet(b"k1")
        self.spoil_meta()
        self.run_corrupted(lambda: self.node.check_ack_bundle(pkt, T0, self.store),
                           [IK_A, IK_B, nonce, self.msg_id, KEYS[0:4], KEYS[4:36]])
        self.store.protocol_a_db().execute(META_RESTORE)
        # rollback: outbound record open, request open, pool empty
        self.assertEqual(self.node.get_outbound(self.msg_id).status, pa.STATUS_OPEN)
        self.assertIsNotNone(self.node.get_request(nonce))
        self.assertEqual(self._pool_rows(), 0)
        # layout restored — the same confirmation is accepted normally, no events
        with self.assertNoLogs(LOGGER, "WARNING"):
            d = self.node.check_ack_bundle(pkt, T0, self.store)
        self.assertIs(d.action, Action.ACCEPT)
        self.assertEqual(self._pool_rows(), wire.KEY_COUNT)

    def test_store_method_raises_corrupted(self):
        nonce, pkt = self._refill_packet(b"k2")
        with mock.patch.object(self.store, "alice_deprecate_available",
                               side_effect=storage.CorruptedStoreError("database schema cannot be read")):
            self.run_corrupted(lambda: self.node.check_ack_bundle(pkt, T0, self.store),
                               [IK_A, IK_B, nonce, self.msg_id])
        self.assertEqual(self.node.get_outbound(self.msg_id).status, pa.STATUS_OPEN)

    def test_other_store_failure_logs_nothing(self):
        nonce, pkt = self._refill_packet(b"k3")
        with self.assertNoLogs(LOGGER, "WARNING"):
            with mock.patch.object(self.store, "alice_store_pool",
                                   side_effect=storage.StorageError("write failure")):
                d = self.node.check_ack_bundle(pkt, T0, self.store)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))


# ============================================================ receive_envelope

class ReceiveEnvelopeCorrupted(_Corrupt, EpochBase):
    def _forbidden(self, pkt, extra=()):
        p = wire.parse_envelope(pkt)
        return [IK_A, IK_B, self.key_id, self.sender.epoch_id, p.msg_id, self.sender.enc,
                self.priv, *extra]

    def test_init_meta_layout_drops_with_one_event(self):
        """IS_EPOCH_INIT: mark_prekey_used checks the MAC of the prekeys state against meta —
        CorruptedStoreError; rollback: no epoch, prekey ACTIVE, msg_id not recorded."""
        row = self.prekey_row()
        pkt = self.sender.envelope(1, b"secret-text", init=True)
        self.spoil_meta()
        self.run_corrupted(lambda: self.accept(pkt),
                           self._forbidden(pkt, [row[3], b"secret-text", self.sender.ck(1)]))
        self.store.protocol_a_db().execute(META_RESTORE)
        self.assertFalse(self.store.epoch_exists(IK_A, self.sender.epoch_id))
        self.assertEqual(self.prekey_row(), row)
        p = wire.parse_envelope(pkt)
        self.assertFalse(self.node.msg_id_seen(IK_A, p.msg_id, T0))
        # layout restored — the same envelope is accepted normally
        with self.assertNoLogs(LOGGER, "WARNING"):
            d = self.accept(pkt)
        self.assertIs(d.action, Action.ACCEPT)
        self.assertEqual(d.plaintext, b"secret-text")

    def test_next_message_store_raises_corrupted(self):
        """Non-INIT envelope: the layout does not reach CorruptedStoreError at call time
        (epoch_keys without meta) — substitution of epoch_put."""
        self.assertIs(self.init(b"m1").action, Action.ACCEPT)
        pkt = self.sender.envelope(2, b"m2-secret")
        with mock.patch.object(storage.KeyStore, "epoch_put",
                               side_effect=storage.CorruptedStoreError("database schema cannot be read")):
            self.run_corrupted(lambda: self.accept(pkt),
                               self._forbidden(pkt, [b"m2-secret", self.sender.ck(2)]))
        _ck, last = self.store.epoch_get(IK_A, self.sender.epoch_id)
        self.assertEqual(last, 1)                                         # state did not move

    def test_prekey_meta_raises_corrupted(self):
        pkt = self.sender.envelope(1, b"x", init=True)
        with mock.patch.object(storage.KeyStore, "get_prekey_meta",
                               side_effect=storage.CorruptedStoreError("prekey table cannot be read")):
            self.run_corrupted(lambda: self.accept(pkt), self._forbidden(pkt))
        self.assertFalse(self.store.epoch_exists(IK_A, self.sender.epoch_id))

    def test_row_mac_error_code_unchanged(self):
        """RowMacError on this path — the previous code by table, now through the same handler."""
        self.store.protocol_a_db().execute("UPDATE prekeys SET ver = 2")
        pkt = self.sender.envelope(1, b"x", init=True)
        with mock.patch.object(pa, "_drop_store_integrity",
                               wraps=pa._drop_store_integrity) as h:
            with self.assertLogs(LOGGER, "WARNING") as logs:
                d = self.accept(pkt)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertIsInstance(h.call_args.args[0], storage.RowMacError)
        self.assert_single_event(logs, "STORE_INTEGRITY_PREKEYS", self._forbidden(pkt))

    def test_normal_and_other_store_failure_log_nothing(self):
        with self.assertNoLogs(LOGGER, "WARNING"):
            with mock.patch.object(storage.KeyStore, "epoch_put",
                                   side_effect=storage.StorageError("test")):
                d = self.init(b"x")
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
            d = self.init(b"m1")
            self.assertIs(d.action, Action.ACCEPT)
            d = self.accept(self.sender.envelope(2, b"m2"))
            self.assertIs(d.action, Action.ACCEPT)


# ============================================================ one mechanism for all paths

class OneHandler(unittest.TestCase):
    def test_handler_paths(self):
        """All paths that DROP STORE_FAILED over a damaged store refer to one handler:
        in the source of each method — except (RowMacError, CorruptedStoreError) →
        _drop_store_integrity; in hold_hard_reset and hard_reset_prepare — as in item 46."""
        import inspect
        for name in ("accept_res_bundle", "check_ack_bundle", "receive_envelope",
                     "hold_hard_reset", "hard_reset_prepare"):
            with self.subTest(method=name):
                src = inspect.getsource(getattr(pa.ProtocolA, name))
                self.assertIn("except (storage.RowMacError, storage.CorruptedStoreError) as e:",
                              src)
                self.assertIn("return _drop_store_integrity(e)", src)


if __name__ == "__main__":
    unittest.main()
