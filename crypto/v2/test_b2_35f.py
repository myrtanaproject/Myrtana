"""Subpackage 35f: silent drop of an invalid HPKE enc per 17.3.

Requirement: an IS_EPOCH_INIT envelope with an invalid enc (a point that HPKE does not accept)
is dropped as DROP BAD_MAC — without ERR_KEY_LOST, without ACK, without a write to the state.
The prekey is not consumed (it does not move to USED), epoch_keys is not created, the msg_id cache is not
filled. After this, a correct envelope with the same prekey is accepted.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_35f -v
"""

import unittest

import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)

import hpke
import protocol_a as pa
import storage
from test_epoch import EpochBase

ZERO_ENC = bytes(32)            # u = 0: the common DH point gives a zero secret, HPKE rejects it
ONE_ENC = (1).to_bytes(32, "little")  # u = 1: a small-order point


class InvalidEncDropped(EpochBase):
    """Invalid enc at IS_EPOCH_INIT: silent DROP BAD_MAC, the state does not change."""

    def _state(self):
        db = self.store.protocol_a_db()
        return {
            "prekey": self.prekey_row(),
            "epoch": self.epoch_row(),
            "msg_id": db.execute("SELECT COUNT(*) FROM msg_id_cache").fetchone()[0],
        }

    def _bad_init(self, enc):
        good = self.sender.enc
        self.sender.enc = enc
        try:
            return self.sender.envelope(1, b"hello", init=True)
        finally:
            self.sender.enc = good

    def test_zero_enc_dropped_as_bad_mac_silently(self):
        before = self._state()
        d = self.accept(self._bad_init(ZERO_ENC))
        self.assertIs(d.action, pa.Action.DROP)
        self.assertIs(d.reason, pa.Reason.BAD_MAC)
        self.assertIsNone(d.ack)                          # silently: neither ACK nor ERR_KEY_LOST
        self.assertEqual(self._state(), before)

    def test_small_order_enc_dropped_as_bad_mac(self):
        """Small-order point: if HPKE accepts it, the test will show this explicitly."""
        before = self._state()
        try:
            hpke.setup_base_r(ONE_ENC, self.priv, b"x")
        except hpke.HpkeError:
            d = self.accept(self._bad_init(ONE_ENC))
            self.assertIs(d.action, pa.Action.DROP)
            self.assertIs(d.reason, pa.Reason.BAD_MAC)
            self.assertIsNone(d.ack)
            self.assertEqual(self._state(), before)
        else:
            self.fail("HPKE accepted the low-order point u = 1 (no exception from setup_base_r), so the "
                      "drop of this initial message cannot be checked; the test expects HPKE to reject it")

    def test_prekey_not_consumed_then_valid_envelope_accepted(self):
        """After the drop the same prekey stays ACTIVE and accepts a correct envelope."""
        self.accept(self._bad_init(ZERO_ENC))
        self.assertEqual(self.prekey_row()[0], storage.STATUS_ACTIVE)
        d = self.init(b"hello")                            # correct enc
        self.assertIs(d.action, pa.Action.ACCEPT)
        self.assertEqual(self.prekey_row()[0], storage.STATUS_USED)   # consumed only now 


if __name__ == "__main__":
    unittest.main()
