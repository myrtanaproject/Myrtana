"""Item 44: the security events on the remaining paths of a damaged store.

(a) list_pending_hard_reset, reject_hard_reset, "Accept" (hard_reset_prepare,
    BobIssuer.confirm_hard_reset) and purge on storage.RowMacError: the event by table
    (STORE_INTEGRITY_PENDING_HARD_RESET; an unknown table — STORE_INTEGRITY_FAILED).
    "Accept" returns DROP STORE_FAILED; the list, "Reject" and purge — an exception, the event
    before the raise.
(b) The branch A4 of receive_envelope (the DEPRECATED mark is not an integer) — STORE_INTEGRITY_PREKEYS.
(c) CorruptedStoreError on opening through protocol_a.open_store — STORE_INTEGRITY_FAILED;
    the direct storage.KeyStore.open writes no event.
(d) InvalidTag from get_prekey (a damaged blob of the pre-key) in receive_envelope — DROP
    STORE_FAILED, STORE_INTEGRITY_PREKEYS, the state does not change.

In all records — only the code: neither the IK, nor the Key_ID, nor the nonce, nor the epoch_id, nor the msg_id, nor the
mark, nor the content of the row.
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
from test_b2_43 import LOGGER, _EventAsserts
from test_epoch import EpochBase
from test_hard_reset import COOLDOWN, _Pair, hr_req
from test_protocol_a import IK_A, IK_B, T0, W, _nonce, req_bundle

PHR = "STORE_INTEGRITY_PENDING_HARD_RESET"
PREKEYS = "STORE_INTEGRITY_PREKEYS"


# ============================================================ (a) pending_hard_reset: the list, refusal, "Accept", purge

class HardResetOperationsEvent(_EventAsserts, _Pair):
    def _corrupt(self):
        """The waiting state h1, then a substitution of nonce_a by direct SQL with the store open (without the KEK)."""
        self.hold()
        (row,) = self.raw_pending()
        self.bob_store.protocol_a_db().execute(
            "UPDATE pending_hard_reset SET nonce_a = ?", (_nonce(b"x"),))
        return row, self.raw_pending()

    def _forbidden(self, row):
        return [IK_A, IK_B, _nonce(b"h1"), _nonce(b"x"), row[5], row[7]]

    def test_list_reject_purge_raise_after_one_event(self):
        row, before = self._corrupt()
        calls = (
            ("list", lambda: self.bob.list_pending_hard_reset(T0)),
            ("reject", lambda: self.bob.reject_hard_reset(IK_A, _nonce(b"x"))),
            ("purge", lambda: self.bob.purge(T0 + 10 * W)),
        )
        for name, call in calls:
            with self.subTest(op=name):
                with self.assertLogs(LOGGER, "WARNING") as logs:
                    with self.assertRaises(storage.RowMacError):
                        call()
                self.assert_single_event(logs, PHR, self._forbidden(row))
        self.assertEqual(self.raw_pending(), before)                      # nothing has changed
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"x")))
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h1")))

    def test_confirm_returns_store_failed_with_one_event(self):
        """"Accept": DROP/STORE_FAILED (the method returns the decision), one event — not two
        (hard_reset_prepare and confirm_hard_reset); neither the issue, nor HARD_RESET_CONFIRMED."""
        row, before = self._corrupt()
        with self.assertLogs(LOGGER, "WARNING") as logs:
            d = self.confirm(IK_A, b"x", T0 + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assert_single_event(logs, PHR, self._forbidden(row))
        with self.assertLogs(LOGGER, "WARNING") as logs:                  # a direct call of prepare
            d = self.bob.hard_reset_prepare(IK_A, _nonce(b"x"), T0 + 1, self.known)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assert_single_event(logs, PHR, self._forbidden(row))
        self.assertEqual(self.raw_pending(), before)
        self.assertEqual(self.keys(), 0)
        self.assertEqual(self.rows("bob_cooldown"), [])

    def test_confirm_corrupted_prekey_at_issue_logs_prekeys_event(self):
        """The waiting row is intact, the row of prekeys of the contact is damaged: RowMacError in the issue
        (_issue) — the rollback, DROP/STORE_FAILED, the event STORE_INTEGRITY_PREKEYS; the waiting state in place."""
        first = self.handle(req_bundle(T0, _nonce(b"plain")), T0)        # the previous bundle
        self.assertIs(first.action, Action.ACCEPT)
        t = T0 + COOLDOWN + 1
        self.hold(t, created_at=t)
        self.bob_store.protocol_a_db().execute("UPDATE prekeys SET ver = 9")   # without the KEK
        before = self.raw_pending()
        with self.assertLogs(LOGGER, "WARNING") as logs:
            d = self.confirm(IK_A, b"h1", t + 1)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assert_single_event(logs, PREKEYS,
                                 [IK_A, IK_B, _nonce(b"h1"), before[0][5], before[0][7],
                                  *first.packet.key_ids[:5]])
        self.assertEqual(self.raw_pending(), before)
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"h1")))

    def test_unknown_table_logs_generic_code(self):
        self.hold()
        with mock.patch.object(storage.KeyStore, "pending_hard_reset_rows",
                               side_effect=storage.RowMacError("row MAC does not match")):
            with self.assertLogs(LOGGER, "WARNING") as logs:
                with self.assertRaises(storage.RowMacError):
                    self.bob.list_pending_hard_reset(T0)
        self.assert_single_event(logs, pa.STORE_INTEGRITY_FAILED, [IK_A, _nonce(b"h1")])

    def test_normal_operations_log_no_integrity_event(self):
        self.hold()
        with self.assertNoLogs(LOGGER, "WARNING"):
            self.assertEqual(len(self.bob.list_pending_hard_reset(T0)), 1)
            self.bob.purge(T0 + 1)
            d = self.bob.hard_reset_prepare(IK_A, _nonce(b"h1"), T0 + 1, self.known)
            self.assertIs(d.action, Action.ACCEPT)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            self.assertIs(self.bob.reject_hard_reset(IK_A, _nonce(b"h1")), True)
        self.assertEqual([r.getMessage() for r in logs.records], ["HARD_RESET_REJECTED"])
        self.hold(T0 + 2, b"h2", created_at=T0 + 2)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            d = self.confirm(IK_A, b"h2", T0 + 3)
        self.assertIs(d.action, Action.ACCEPT)
        self.assertEqual([r.getMessage() for r in logs.records], ["HARD_RESET_CONFIRMED"])


# ============================================================ (b) and (d) receive_envelope

class EnvelopePrekeyEvent(_EventAsserts, EpochBase):
    def _forbidden(self, pkt, extra=()):
        p = wire.parse_envelope(pkt)
        return [IK_A, IK_B, self.key_id, self.sender.epoch_id, p.msg_id, self.sender.enc,
                self.priv, *extra]

    def test_a4_non_integer_mark_logs_prekeys_event(self):
        """(b) The branch A4: a DEPRECATED mark returned by the store not as an integer (without
        RowMacError) — DROP/STORE_FAILED and one event; the value of the mark is not in the record."""
        mark = T0 + 0.25
        pkt = self.sender.envelope(1, b"secret-text", init=True)
        with mock.patch.object(storage.KeyStore, "get_prekey_meta",
                               return_value=(storage.STATUS_DEPRECATED, mark)):
            with self.assertLogs(LOGGER, "WARNING") as logs:
                d = self.accept(pkt)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assert_single_event(logs, PREKEYS,
                                 self._forbidden(pkt, [mark, int(mark), b"secret-text"]))
        self.assertFalse(self.store.epoch_exists(IK_A, self.sender.epoch_id))

    def test_a4_integer_mark_logs_nothing(self):
        """(b) An integer mark within the period — the ordinary receipt; an expired one — KEY_LOST; without an event."""
        with self.assertNoLogs(LOGGER, "WARNING"):
            with mock.patch.object(storage.KeyStore, "get_prekey_meta",
                                   return_value=(storage.STATUS_DEPRECATED, T0 - 10 * W)):
                d = self.init(b"x")
            self.assertEqual((d.action, d.reason), (Action.REPLY_KEY_LOST, Reason.KEY_LOST))
            with mock.patch.object(storage.KeyStore, "get_prekey_meta",
                                   return_value=(storage.STATUS_DEPRECATED, T0)):
                d = self.init(b"x")
            self.assertIs(d.action, Action.ACCEPT)

    def test_corrupted_prekey_blob_drops_with_event_and_no_state_change(self):
        """(d) A damaged ciphertext (row_mac does not cover it): InvalidTag from get_prekey does not
        leave — DROP/STORE_FAILED, one event, the transaction is rolled back."""
        db = self.store.protocol_a_db()
        (blob,) = db.execute("SELECT ciphertext FROM prekeys WHERE contact_id = ? AND key_id = ?",
                             (IK_A, self.key_id)).fetchone()
        bad = bytes([blob[0] ^ 0x01]) + blob[1:]
        db.execute("UPDATE prekeys SET ciphertext = ? WHERE contact_id = ? AND key_id = ?",
                   (bad, IK_A, self.key_id))
        row = self.prekey_row()
        floor = db.execute("SELECT * FROM time_floor ORDER BY contact_id").fetchall()
        pkt = self.sender.envelope(1, b"secret-text", init=True)
        msg_id = wire.parse_envelope(pkt).msg_id
        with self.assertLogs(LOGGER, "WARNING") as logs:
            d = self.accept(pkt, clock=T0 + 1000)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assert_single_event(logs, PREKEYS,
                                 self._forbidden(pkt, [blob, bad, row[3], b"secret-text"]))
        self.assertNotIn("InvalidTag", "\n".join(logs.output))
        # the state of the transaction did not change: neither the epoch, nor USED, nor the msg_id, nor the own
        # floor (_local_view inside the transaction). The floor of the contact IK_A is raised by check_envelope
        # after the signature BEFORE the transaction — it was so before item 44 too.
        self.assertFalse(self.store.epoch_exists(IK_A, self.sender.epoch_id))
        self.assertEqual(self.prekey_row(), row)
        self.assertFalse(self.node.msg_id_seen(IK_A, msg_id, T0 + 1000))
        after = db.execute("SELECT contact_id FROM time_floor ORDER BY contact_id").fetchall()
        self.assertEqual(floor, [])
        self.assertEqual(after, [(IK_A,)])
        # the blob is restored — the same packet is accepted
        db.execute("UPDATE prekeys SET ciphertext = ? WHERE contact_id = ? AND key_id = ?",
                   (blob, IK_A, self.key_id))
        with self.assertNoLogs(LOGGER, "WARNING"):
            self.assertIs(self.accept(pkt, clock=T0 + 1000).action, Action.ACCEPT)


# ============================================================ (c) CorruptedStoreError on opening

class OpenCorruptedEvent(_EventAsserts, unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.secret = os.urandom(24).hex()
        self.path = os.path.join(self._tmp.name, "store-44.sqlite")
        storage.KeyStore.create(self.path, self.secret).close()

    def _sql(self, sql, params=()):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(sql, params)
            conn.commit()
        finally:
            conn.close()

    def test_open_store_corrupted_structure_logs_generic_event(self):
        self._sql("UPDATE meta SET value = ? WHERE name = 'format_version'", (bytes([99]),))
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.CorruptedStoreError):
                pa.open_store(self.path, self.secret)
        self.assert_single_event(logs, pa.STORE_INTEGRITY_FAILED,
                                 [self.path, os.path.basename(self.path), self._tmp.name])
        text = "\n".join(logs.output)
        for phrase in ("metadat", "format", "sqlite", "99"):
            self.assertNotIn(phrase, text)

    def test_direct_open_and_other_errors_log_nothing(self):
        """A direct storage.KeyStore.open on damage writes one event (item 69); a missing file and
        a wrong password through open_store — also without an event."""
        self._sql("UPDATE meta SET value = ? WHERE name = 'format_version'", (bytes([99]),))
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.CorruptedStoreError):
                storage.KeyStore.open(self.path, self.secret)
        self.assert_single_event(logs, pa.STORE_INTEGRITY_FAILED,
                                 [self.path, os.path.basename(self.path), self._tmp.name])
        with self.assertNoLogs(LOGGER, "WARNING"):
            with self.assertRaises(storage.StorageError) as ctx:
                pa.open_store(os.path.join(self._tmp.name, "none.sqlite"), self.secret)
            self.assertNotIsInstance(ctx.exception, storage.CorruptedStoreError)
        self._sql("UPDATE meta SET value = ? WHERE name = 'format_version'",
                  (bytes([storage.FORMAT_VERSION]),))
        with self.assertNoLogs(LOGGER, "WARNING"):
            with self.assertRaises(storage.WrongPasswordError):
                pa.open_store(self.path, self.secret + "x")
            pa.open_store(self.path, self.secret).close()

    def test_storage_does_not_import_protocol_a(self):
        import inspect
        src = inspect.getsource(storage)
        self.assertNotIn("import protocol_a", src)
        self.assertNotIn("from protocol_a", src)


if __name__ == "__main__":
    unittest.main()
