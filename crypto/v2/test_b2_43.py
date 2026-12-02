"""Item 43: a security event on STORE_FAILED caused by a damaged row.

A damaged row: STORE_FAILED caused by
storage.RowMacError (row_mac or state_mac of the tables prekeys, epoch_keys, alice_pool,
pending_hard_reset) writes an event through protocol_a.security_event: the logger
"myrtana.protocol", WARNING, the message is only the code. There is no IK of the contact, no Key_ID, no epoch_id,
no nonce, and no content of the row in the record. Other reasons of STORE_FAILED (a Key_ID collision,
a write failure) and ordinary refusals write no event.
"""

import os
import sqlite3
import unittest

import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)
from unittest import mock

import hpke
import protocol_a as pa
import storage
import wire
from protocol_a import Action, Reason
from test_alice_pool import PoolBase, _ack_imports, _bundle_with_keys, _keys
from test_epoch import EpochBase, Sender, _signed_with_flipped_body
from test_hard_reset import _Pair, hr_req
from test_protocol_a import IK_A, IK_B, IK_M, KEYS, T0, _nonce, req_bundle, res_bundle

LOGGER = "myrtana.protocol"
CONTACT = IK_B                      # in the tests of the pool Alice is IK_A, the bundle is sent by IK_B
K0 = KEYS[0:4]


def _forms(value):
    """How the value could get into the text of the record: hex (both cases), repr, the value itself."""
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value)
        return [value.hex(), value.hex().upper(), repr(value), value[:8].hex()]
    return [str(value)]


class _EventAsserts:
    """Checks of the log record: exactly one, WARNING, the message is only the code, without secrets."""

    def assert_single_event(self, logs, code, forbidden):
        self.assertEqual(len(logs.records), 1, logs.output)
        rec = logs.records[0]
        self.assertEqual(rec.name, LOGGER)
        self.assertEqual(rec.levelname, "WARNING")
        self.assertEqual(rec.getMessage(), code)
        self.assertEqual(rec.msg, code)
        self.assertFalse(rec.args)                     # nothing is substituted
        self.assertIsNone(rec.exc_info)                # neither the exception, nor the traceback
        self.assertIsNone(rec.exc_text)
        self.assert_no_secrets(logs, forbidden)

    def assert_no_secrets(self, logs, forbidden):
        text = "\n".join(logs.output) + "\n" + "\n".join(r.getMessage() for r in logs.records)
        for value in forbidden:
            for form in _forms(value):
                self.assertNotIn(form, text, f"found in the log: {form!r}")
        # the text of RowMacError (the content of the check of the row) does not get into the log
        for phrase in ("MAC", "row", "row_mac", "state_mac", "Traceback"):
            self.assertNotIn(phrase, text)


# ============================================================ (a) alice_pool on RES_BUNDLE and ACK_BUNDLE

class AlicePoolEvent(_EventAsserts, PoolBase):
    def _corrupt_first_row(self):
        """A substitution of a row of alice_pool by direct SQL with the store open (without the KEK)."""
        db = self.store.protocol_a_db()
        row = db.execute("SELECT key_id, status, row_mac FROM alice_pool WHERE contact_id = ?"
                         " AND key_id = ?", (CONTACT, K0)).fetchone()
        db.execute("UPDATE alice_pool SET status = 'USED' WHERE contact_id = ? AND key_id = ?",
                   (CONTACT, K0))
        return row

    def test_res_bundle_corrupted_alice_pool_row_logs_one_event(self):
        first = self._open(b"a1")
        self.assertIs(self._accept(first).action, Action.ACCEPT)
        row = self._corrupt_first_row()
        nonce = self._open(b"a2")
        with self.assertLogs(LOGGER, "WARNING") as logs:
            d = self._accept(nonce)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertIsNotNone(self.node.get_request(nonce))          # nonce_A is not burned
        self.assert_single_event(
            logs, "STORE_INTEGRITY_ALICE_POOL",
            [IK_A, IK_B, CONTACT, first, nonce, K0, KEYS[4:36], row[2]])

    def test_ack_bundle_corrupted_alice_pool_row_logs_one_event(self):
        msg_id, ack_block, ack_packet = _ack_imports()
        self.assertIs(self._accept(self._open(b"b1")).action, Action.ACCEPT)
        row = self._corrupt_first_row()
        self.node.add_outbound(msg_id, IK_B, T0)
        nonce = _nonce(b"b2")
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, CONTACT, T0)
        pkt = ack_packet(kind=0x00, flags=0x03, block=ack_block(nonce, KEYS))
        with self.assertLogs(LOGGER, "WARNING") as logs:
            d = self.node.check_ack_bundle(pkt, T0, self.store)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assert_single_event(
            logs, "STORE_INTEGRITY_ALICE_POOL",
            [IK_A, IK_B, nonce, msg_id, K0, KEYS[4:36], row[2]])

    # (c) the ordinary outcomes of the receipt of a bundle — without an event
    def test_normal_accept_and_ordinary_refusals_log_nothing(self):
        nonce = self._open(b"c1")
        with self.assertNoLogs(LOGGER, "WARNING"):
            d = self._accept(nonce)                                      # ACCEPT
            self.assertEqual(d.action, Action.ACCEPT)
            d = self._accept(nonce)                                      # the request is already burned
            self.assertEqual(d.action, Action.DROP)
            self.assertNotEqual(d.reason, Reason.STORE_FAILED)
            other = self._open(b"c2")
            d = self.node.accept_res_bundle(                              # the wrong signature
                res_bundle(other, seed=bytes(32)), T0, self.store)
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))

    def test_store_failed_without_corrupted_row_logs_nothing(self):
        """STORE_FAILED for another reason (a Key_ID collision with AVAILABLE, a write failure) — without an event."""
        self.assertIs(self._accept(self._open(b"d1")).action, Action.ACCEPT)
        nonce = self._open(b"d2")
        with self.assertNoLogs(LOGGER, "WARNING"):
            d = self._accept(nonce)                                      # the same Key_IDs, AVAILABLE
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
            with mock.patch.object(self.store, "alice_store_pool",
                                   side_effect=storage.StorageError("write failure")):
                d = self.node.accept_res_bundle(
                    _bundle_with_keys(
                        nonce, _keys(7000)), T0, self.store)
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
            with mock.patch.object(self.store, "alice_store_pool",
                                   side_effect=sqlite3.OperationalError("disk I/O error")):
                d = self.node.accept_res_bundle(
                    _bundle_with_keys(
                        nonce, _keys(7000)), T0, self.store)
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))


# ============================================================ (b) prekeys and epoch_keys on receive_envelope

class EnvelopeEvent(_EventAsserts, EpochBase):
    def _forbidden(self, pkt, extra=()):
        p = wire.parse_envelope(pkt)
        return [IK_A, IK_B, self.key_id, self.sender.epoch_id, p.msg_id, self.sender.enc,
                self.priv, *extra]

    def test_corrupted_prekey_row_logs_prekeys_event(self):
        row = self.prekey_row()
        self.store.protocol_a_db().execute("UPDATE prekeys SET ver = 2")   # without the KEK
        pkt = self.sender.envelope(1, b"secret-text", init=True)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            d = self.accept(pkt)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertFalse(self.store.epoch_exists(IK_A, self.sender.epoch_id))
        self.assert_single_event(logs, "STORE_INTEGRITY_PREKEYS",
                                 self._forbidden(pkt, [row[3], b"secret-text"]))

    def test_rolled_back_prekey_row_logs_prekeys_event(self):
        old = self.prekey_row()
        self.assertIs(self.init(b"m1").action, Action.ACCEPT)
        self.restore_prekey_row(old)                                 # USED -> ACTIVE, the previous MAC
        other = Sender(hpke.public_from_private(self.priv),
                       self.key_id, epoch_id=bytes(range(16, 32)))
        pkt = other.envelope(1, b"second", init=True)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            d = self.accept(pkt)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assert_single_event(logs, "STORE_INTEGRITY_PREKEYS",
                                 self._forbidden(pkt, [other.epoch_id, other.enc, old[3]]))

    def test_corrupted_epoch_row_logs_epoch_event(self):
        self.assertIs(self.init(b"m1").action, Action.ACCEPT)
        self.store.protocol_a_db().execute("UPDATE epoch_keys SET last_msg_index = 0")
        pkt = self.sender.envelope(2, b"m2")
        with self.assertLogs(LOGGER, "WARNING") as logs:
            d = self.accept(pkt)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assert_single_event(logs, "STORE_INTEGRITY_EPOCH",
                                 self._forbidden(pkt, [self.sender.ck(1)]))

    # (c) the normal work and the ordinary refusals — without an event
    def test_normal_receive_and_ordinary_refusals_log_nothing(self):
        with self.assertNoLogs(LOGGER, "WARNING"):
            d = self.init(b"m1")
            self.assertEqual(d.action, Action.ACCEPT)                     # a normal receipt
            d = self.accept(self.sender.envelope(3, b"m3"))
            self.assertEqual(d.action, Action.ACCEPT)
            d = self.accept(self.sender.envelope(2, b"m2"))               # a late one
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STALE_INDEX))
            d = self.accept(self.sender.envelope(4, b"x", sign=False))    # the signature
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
            d = self.accept(_signed_with_flipped_body(self.sender.envelope(4, b"m4"),
                                                      self.sender))       # AEAD
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_MAC))
            d = self.accept(self.sender.envelope(1, b"m1", init=True))    # a repeat: ACK DUPLICATE
            self.assertEqual(d.action, Action.REPLY_ACK)
            d = self.accept(self.sender.envelope(5, b"m5", created_at=T0 + 10 ** 9))
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.FUTURE))
            other = Sender(hpke.public_from_private(self.priv), os.urandom(4),
                           epoch_id=bytes(range(32, 48)))
            d = self.accept(other.envelope(1, b"x", init=True))           # no pre-key
            self.assertEqual((d.action, d.reason), (Action.REPLY_KEY_LOST, Reason.KEY_LOST))

    def test_store_failed_without_corrupted_row_logs_nothing(self):
        """STORE_FAILED not because of a damaged row: a failure of the write of the epoch — without an event.
        The branch A4 (a mark returned by the store as a non-integer — without RowMacError) before item 44
        also went without an event; from item 44 (b) it writes STORE_INTEGRITY_PREKEYS (in detail —
        test_b2_44)."""
        with self.assertNoLogs(LOGGER, "WARNING"):
            with mock.patch.object(storage.KeyStore, "epoch_put",
                                   side_effect=storage.StorageError("test")):
                d = self.init(b"x")
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        with self.assertLogs(LOGGER, "WARNING") as logs:                  # item 44 (b)
            with mock.patch.object(storage.KeyStore, "get_prekey_meta",
                                   return_value=(storage.STATUS_DEPRECATED, "x")):
                d = self.init(b"x")
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assert_single_event(logs, "STORE_INTEGRITY_PREKEYS", [IK_A, IK_B, self.key_id])


# ============================================================ pending_hard_reset (part B2) and the opening

class PendingHardResetEvent(_EventAsserts, _Pair):
    def test_corrupted_pending_row_on_hold_logs_event(self):
        self.hold()
        db = self.bob_store.protocol_a_db()
        (row,) = self.raw_pending()
        db.execute("UPDATE pending_hard_reset SET nonce_a = ?", (_nonce(b"x"),))
        with self.assertLogs(LOGGER, "WARNING") as logs:
            d = self.handle(hr_req(T0 + 5, b"h2"), T0 + 5)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assert_single_event(
            logs, "STORE_INTEGRITY_PENDING_HARD_RESET",
            [IK_A, IK_B, _nonce(b"h1"), _nonce(b"h2"), _nonce(b"x"), row[5], row[7]])

    def test_hold_and_ordinary_refusals_log_nothing(self):
        with self.assertNoLogs(LOGGER, "WARNING"):
            self.hold()                                                   # the normal waiting state
            self.hold(T0 + 1)                                             # a repeat of the same packet
            d = self.handle(hr_req(T0, b"bad", seed=bytes(32)), T0 + 2)   # the signature
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
            d = self.handle(req_bundle(T0 - 10 * pa.W_MS, _nonce(b"old")), T0 + 3)
            self.assertNotEqual(d.reason, Reason.STORE_FAILED)            # expired (STALE)

    def test_open_store_corrupted_file_logs_generic_event(self):
        self.hold()
        (row,) = self.raw_pending()
        self.bob_store.close()
        self.file_sql("UPDATE pending_hard_reset SET ver = 2")
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.RowMacError):
                pa.open_store(self.bob_path, self._secret)
        self.assert_single_event(logs, pa.STORE_INTEGRITY_FAILED,
                                 [IK_A, IK_B, _nonce(b"h1"), row[5], row[7]])
        self.file_sql("UPDATE pending_hard_reset SET ver = 1")
        with self.assertNoLogs(LOGGER, "WARNING"):
            self.bob_store = pa.open_store(self.bob_path, self._secret, now_ms=T0)   # in good order
            self.bob_store.close()
            with self.assertRaises(storage.WrongPasswordError):           # not a damaged row
                pa.open_store(self.bob_path, self._secret + "x")
        self.bob_store = storage.KeyStore.open(self.bob_path, self._secret)


# ============================================================ (d) conformity of the codes and the absence of data

class CodeMapping(unittest.TestCase):
    def test_codes_by_table(self):
        cases = {
            storage.TABLE_PREKEYS: "STORE_INTEGRITY_PREKEYS",
            storage.TABLE_EPOCH_KEYS: "STORE_INTEGRITY_EPOCH",
            storage.TABLE_ALICE_POOL: "STORE_INTEGRITY_ALICE_POOL",
            storage.TABLE_PENDING_HARD_RESET: "STORE_INTEGRITY_PENDING_HARD_RESET",
            None: "STORE_INTEGRITY_FAILED",
            "unknown": "STORE_INTEGRITY_FAILED",
        }
        for table, code in cases.items():
            with self.subTest(table=table):
                self.assertEqual(pa._store_integrity_code(
                    storage.RowMacError("row MAC does not match", table=table)), code)
        self.assertEqual(pa._store_integrity_code(storage.RowMacError("x")),
                         "STORE_INTEGRITY_FAILED")
        for exc in (storage.StorageError("x"), storage.CorruptedStoreError("x"),
                    storage.KeyNotFoundError("x"), sqlite3.OperationalError("x"),
                    ValueError("x")):
            with self.subTest(exc=type(exc).__name__):
                self.assertIsNone(pa._store_integrity_code(exc))

    def test_event_text_is_code_only_for_any_exception_text(self):
        secret_ik, key_id, nonce, epoch_id = (os.urandom(32), os.urandom(4),
                                              os.urandom(32), os.urandom(16))
        exc = storage.RowMacError(f"{secret_ik.hex()} {key_id.hex()} {nonce.hex()}"
                                  f" {epoch_id.hex()}", table=storage.TABLE_EPOCH_KEYS)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            d = pa._drop_store_failed(exc)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertEqual(logs.output, ["WARNING:myrtana.protocol:STORE_INTEGRITY_EPOCH"])
        text = "\n".join(logs.output)
        for value in (secret_ik, key_id, nonce, epoch_id, IK_M):
            for form in _forms(value):
                self.assertNotIn(form, text)

    def test_codes_differ_from_hard_reset_events(self):
        codes = set(pa.STORE_INTEGRITY_CODES.values()) | {pa.STORE_INTEGRITY_FAILED}
        self.assertEqual(len(codes), 5)
        self.assertFalse({c for c in codes if c.startswith("HARD_RESET_")})
        self.assertFalse(codes & {r.value for r in Reason})


if __name__ == "__main__":
    unittest.main()
