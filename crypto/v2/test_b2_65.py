import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)
"""Metadata of a prekey is found, but the row is missing (receive_envelope, IS_EPOCH_INIT).

get_prekey_meta found the prekey, but get_prekey returned KeyNotFoundError in the same transaction —
this is storage damage, not a missing prekey: exactly one STORE_INTEGRITY_PREKEYS event and
DROP STORE_FAILED, without ERR_KEY_LOST, without a write to err_throttle, without a state change. A genuine
absence of the prekey, status USED, and DEPRECATED with an expired term still give REPLY_KEY_LOST (KEY_LOST)
without an event.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_65 -v
"""

import unittest
from unittest import mock

import storage
from protocol_a import Action, Reason, W_MS, D_MS
from test_b2_43 import LOGGER, _EventAsserts
from test_epoch import EpochBase
from test_protocol_a import IK_A, IK_B, T0

PREKEYS = "STORE_INTEGRITY_PREKEYS"


class PrekeyRowGone(_EventAsserts, EpochBase):
    def _throttle_count(self):
        return self.store.protocol_a_db().execute(
            "SELECT COUNT(*) FROM err_throttle WHERE ik = ?", (IK_A,)).fetchone()[0]

    def _snapshot(self):
        return (self.epoch_row(), self.prekey_row(),
                self.store.epoch_exists(IK_A, self.sender.epoch_id),
                self.store.protocol_a_db().execute(
                    "SELECT COUNT(*) FROM msg_id_cache").fetchone()[0])

    def _desync(self):
        """Metadata is in place, the row (get_prekey) is gone."""
        return mock.patch.object(storage.KeyStore, "get_prekey",
                                 side_effect=storage.KeyNotFoundError("no row"))

    def _run_desync(self):
        pkt = self.sender.envelope(1, b"secret-text", init=True)
        before = self._snapshot()
        with self._desync():
            with self.assertLogs(LOGGER, "WARNING") as logs:
                d = self.accept(pkt)
        return d, logs, before

    def test_desync_metadata_without_row_drops_store_failed_with_event(self):
        d, logs, before = self._run_desync()
        self.assertIs(d.action, Action.DROP)
        self.assertIs(d.reason, Reason.STORE_FAILED)
        self.assertIsNot(d.reason, Reason.KEY_LOST)
        self.assertIsNone(getattr(d, "ack", None))
        self.assert_single_event(logs, PREKEYS, [IK_A, IK_B, self.key_id, b"secret-text"])
        self.assertEqual(self._snapshot(), before)
        self.assertEqual(self.epoch_row(), [])

    def test_desync_does_not_call_err_allowed(self):
        self.assertEqual(self._throttle_count(), 0)
        with mock.patch.object(type(self.node), "_err_allowed",
                               side_effect=AssertionError("_err_allowed called")) as spy:
            d, logs, _ = self._run_desync()
        spy.assert_not_called()
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertEqual(self._throttle_count(), 0)

    def test_real_absence_still_key_lost(self):
        with self.store.transaction():
            self.store.delete_prekey(IK_A, self.key_id)
        pkt = self.sender.envelope(1, b"hello", init=True)
        with self.assertNoLogs(LOGGER, "WARNING"):
            d = self.accept(pkt)
        self.assertEqual((d.action, d.reason), (Action.REPLY_KEY_LOST, Reason.KEY_LOST))
        self.assertEqual(self._throttle_count(), 1)

    def test_used_status_still_key_lost(self):
        d = self.init(b"first")
        self.assertIs(d.action, Action.ACCEPT)
        self.assertEqual(self.store.get_prekey_meta(IK_A, self.key_id)[0], storage.STATUS_USED)
        # the same prekey, another epoch
        other = type(self.sender)(self.sender_pub(), self.key_id, epoch_id=bytes(range(16, 32)))
        pkt = other.envelope(1, b"again", init=True)
        with self.assertNoLogs(LOGGER, "WARNING"):
            d = self.accept(pkt)
        self.assertEqual((d.action, d.reason), (Action.REPLY_KEY_LOST, Reason.KEY_LOST))

    def sender_pub(self):
        import hpke
        return hpke.public_from_private(self.priv)

    def test_expired_deprecated_still_key_lost(self):
        with self.store.transaction():
            self.store.set_status(IK_A, self.key_id, storage.STATUS_DEPRECATED,
                                  now_ms=T0 - W_MS - D_MS - 1)
        with self.assertNoLogs(LOGGER, "WARNING"):
            d = self.init(b"hello")
        self.assertEqual((d.action, d.reason), (Action.REPLY_KEY_LOST, Reason.KEY_LOST))


if __name__ == "__main__":
    unittest.main()
