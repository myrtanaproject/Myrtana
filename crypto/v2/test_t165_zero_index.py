"""Security fix: check_envelope, msg_index == 0 is dropped silently before ERR_EXPIRED (12.1).

An expired DATA_ENVELOPE with msg_index == 0 and a valid signature must give
DROP EPOCH_INDEX_ZERO, not REPLY_EXPIRED, and must not spend the ERR_* window of the IK.
An expired envelope with msg_index != 0 still gives REPLY_EXPIRED.
Run from crypto\\v2:  python -m unittest test_t165_zero_index -v
"""

import os
import tempfile
import unittest

import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)
from unittest import mock

import ed25519_strict as ed
import protocol_a as pa
import storage
import wire
from protocol_a import Action, Reason
from test_protocol_a import IK_A, IK_B, SEED_A, T0

EPOCH_ID = bytes(range(16))
MSG_ID = bytes(range(16, 32))
EXPIRED_AT = T0 - pa.W_MS - 1          # created_at < max_observed - W: Window.EXPIRED


def envelope(msg_index, created_at=EXPIRED_AT):
    """A DATA_ENVELOPE signed by IK_A (the body is not decrypted by check_envelope)."""
    header = wire.build_envelope_header(IK_A, EPOCH_ID, msg_index, MSG_ID, created_at, 0)
    payload = bytes(16)
    return header + payload + ed.sign(SEED_A, wire.signed_envelope(header, payload))


class ZeroIndexBeforeExpired(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = storage.KeyStore.create(os.path.join(self._tmp.name, "keys.sqlite"),
                                             os.urandom(24).hex())
        self.addCleanup(self.store.close)
        self.node = pa.ProtocolA(self.store, IK_B)

    def throttle_row(self):
        return self.store.err_throttle_get(IK_A)

    def test_expired_zero_index_is_silent_drop_without_err_window(self):
        before = self.throttle_row()
        with mock.patch.object(self.node, "_err_allowed",
                               wraps=self.node._err_allowed) as spy:
            d = self.node.check_envelope(envelope(0), T0)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.EPOCH_INDEX_ZERO))
        spy.assert_not_called()
        self.assertEqual(self.throttle_row(), before)
        # the window is still free: the next expired envelope gets ERR_EXPIRED
        d = self.node.check_envelope(envelope(1), T0)
        self.assertEqual((d.action, d.reason), (Action.REPLY_EXPIRED, Reason.EXPIRED))

    def test_expired_zero_index_still_advances_floor_after_signature(self):
        d = self.node.check_envelope(envelope(0), T0 + 5)
        self.assertEqual(d.reason, Reason.EPOCH_INDEX_ZERO)
        self.assertEqual(self.node.peek(IK_A, 0).max_observed, T0 + 5)

    def test_expired_nonzero_index_still_replies_expired(self):
        with mock.patch.object(self.node, "_err_allowed",
                               wraps=self.node._err_allowed) as spy:
            d = self.node.check_envelope(envelope(1), T0)
        self.assertEqual((d.action, d.reason), (Action.REPLY_EXPIRED, Reason.EXPIRED))
        spy.assert_called_once()
        self.assertIsNotNone(self.throttle_row())
        d = self.node.check_envelope(envelope(2), T0)          # the shared window is spent
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.ERR_THROTTLED))

    def test_zero_index_in_window_still_silent(self):
        d = self.node.check_envelope(envelope(0, created_at=T0), T0)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.EPOCH_INDEX_ZERO))

    def test_bad_signature_zero_index_is_bad_signature(self):
        data = bytearray(envelope(0))
        data[-1] ^= 1
        d = self.node.check_envelope(bytes(data), T0)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))


if __name__ == "__main__":
    unittest.main()
