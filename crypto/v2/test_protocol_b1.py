"""Tests of layer 2, part B1 (protocol_a.py): Alice's reaction to errors by nonce_A.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_protocol_b1 -v

Specification: docs\\protocol-v2.md, sections 9, 11.2, 12.2.
Rule 6 of part B: ERR_RATE_LIMITED does not change
the request; ERR_STALE_REQUEST cancels the request.
Bob's cooldown scenarios (the cooldown record when a pool is issued) — in test_protocol_b1b.
"""

import os
import tempfile
import unittest

import protocol_a as pa
import storage
import wire
from protocol_a import Action, Reason
from test_protocol_a import (
    IK_A, IK_B, IK_M, SEED_M, T0,
    _flip, _nonce, error_packet, res_bundle,
)


class AliceErrors(unittest.TestCase):
    """Alice (IK_A): reaction to ERR_RATE_LIMITED and ERR_STALE_REQUEST (rule 6)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        store = storage.KeyStore.create(
            os.path.join(self._tmp.name, "keys.sqlite"), os.urandom(24).hex())
        self.addCleanup(lambda: store.close())
        self.node = pa.ProtocolA(store, IK_A)
        self.nonce = _nonce(b"req")
        self.node.open_request(pa.KIND_REQ_BUNDLE, self.nonce, IK_B, T0)

    def test_rate_limited_keeps_request_and_nonce(self):
        d = self.node.check_error(error_packet(wire.T_ERR_RATE_LIMITED, nonce=self.nonce), T0 + 1000)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(d.packet.ref["retry_after_s"], 60)
        self.assertIsNotNone(self.node.get_request(self.nonce))

    def test_response_with_same_nonce_accepted_after_rate_limit(self):
        self.node.check_error(error_packet(wire.T_ERR_RATE_LIMITED, nonce=self.nonce), T0 + 1000)
        d = self.node.check_res_bundle(res_bundle(self.nonce), T0 + 61_000)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertIsNone(self.node.get_request(self.nonce))  # nonce burned after the response

    def test_rate_limited_bad_signature_keeps_request(self):
        bad = _flip(error_packet(wire.T_ERR_RATE_LIMITED, nonce=self.nonce), -1)
        d = self.node.check_error(bad, T0 + 1000)
        self.assertEqual(d.reason, Reason.BAD_SIGNATURE)
        self.assertIsNotNone(self.node.get_request(self.nonce))

    def test_stale_request_cancels_request(self):
        d = self.node.check_error(error_packet(wire.T_ERR_STALE_REQUEST, nonce=self.nonce), T0 + 1000)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertIsNone(self.node.get_request(self.nonce))
        late = self.node.check_res_bundle(res_bundle(self.nonce), T0 + 2000)
        self.assertEqual(late.reason, Reason.NO_PENDING)

    def test_stale_request_from_wrong_signer_keeps_request(self):
        pkt = error_packet(wire.T_ERR_STALE_REQUEST, nonce=self.nonce, seed=SEED_M, signer=IK_M)
        d = self.node.check_error(pkt, T0 + 1000)
        self.assertEqual(d.reason, Reason.SIGNER_MISMATCH)
        self.assertIsNotNone(self.node.get_request(self.nonce))

    def test_stale_request_bad_signature_keeps_request(self):
        bad = _flip(error_packet(wire.T_ERR_STALE_REQUEST, nonce=self.nonce), -1)
        d = self.node.check_error(bad, T0 + 1000)
        self.assertEqual(d.reason, Reason.BAD_SIGNATURE)
        self.assertIsNotNone(self.node.get_request(self.nonce))

    def test_stale_request_for_unknown_nonce_dropped(self):
        other = _nonce(b"other")
        d = self.node.check_error(error_packet(wire.T_ERR_STALE_REQUEST, nonce=other), T0 + 1000)
        self.assertEqual(d.reason, Reason.NO_PENDING)
        self.assertIsNotNone(self.node.get_request(self.nonce))


if __name__ == "__main__":
    unittest.main()
