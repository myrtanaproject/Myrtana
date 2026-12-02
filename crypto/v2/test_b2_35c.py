"""Subpackage 35c: the field flags and the bundle block in ACK_BUNDLE (specification 11.4, section 6, 17.2).

11.4: the order of the checks of the receipt of ACK_BUNDLE (length, the outbound_pending record, the signature, the floor) does not
depend on flags. The bundle block is accepted only if flags & 0x03 == 0x03 and its nonce_A matches an
open REQ_BUNDLE request; other values of flags discard only the block, the confirmation by msg_id
goes through normally. The outgoing ACK_BUNDLE for NEW and DUPLICATE — flags = 0, without the bundle block
(the block is deferred to step 48).
"""

import hashlib
import os
import unittest

import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)
from unittest import mock

import ed25519_strict as ed
import protocol_a as pa
import wire
import wire_verify
from protocol_a import Action, Reason
import test_alice_pool as tap
import test_epoch as tep
from test_alice_pool import CONTACT, _keys
from test_helpers import MSG_ID, ack_block, ack_packet
from test_protocol_a import IK_A, IK_B, KEYS, SEED_B, T0, _nonce

ALL_FLAGS = (0x00, 0x01, 0x02, 0x03)


def _ack(flags, nonce=None, kind=0x00, msg_id=MSG_ID, keys=KEYS):
    """ACK_BUNDLE from IK_B; the bundle block — if bit 0 is set (the length is given by bit 0, section 6)."""
    block = ack_block(nonce if nonce is not None else _nonce(b"none"), keys) if flags & 0x01 else b""
    return ack_packet(msg_id=msg_id, kind=kind, flags=flags, block=block)


def _flip_sig(pkt):
    return pkt[:-1] + bytes([pkt[-1] ^ 0x01])


class AckFlagsBase(tap.PoolBase):
    def setUp(self):
        super().setUp()
        self.node.add_outbound(MSG_ID, IK_B, T0)

    def _open_req(self, tag, now=T0):
        nonce = _nonce(tag)
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, CONTACT, now)
        return nonce

    def _check(self, pkt, now=T0):
        return self.node.check_ack_bundle(pkt, now, self.store)

    def _outbound_status(self, msg_id=MSG_ID):
        return self.node.get_outbound(msg_id).status


class BlockOnlyWithFlags03(AckFlagsBase):
    """(a) The bundle block is accepted as a refill only if flags & 0x03 == 0x03."""

    def test_flags_03_with_open_request_refills_pool(self):
        nonce = self._open_req(b"a1")
        d = self._check(_ack(0x03, nonce))
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(self._outbound_status(), pa.STATUS_CLOSED)
        self.assertIsNone(self.node.get_request(nonce))                 # nonce_A is burned
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)
        self.assertEqual(self.store.alice_get_key(CONTACT, KEYS[0:4]), (KEYS[4:36], "AVAILABLE"))

    def test_flags_03_with_duplicate_kind_also_refills(self):
        # the rule of 11.4 / section 6 does not depend on ack_kind
        nonce = self._open_req(b"a2")
        d = self._check(_ack(0x03, nonce, kind=0x01))
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertIsNone(self.node.get_request(nonce))
        self.assertEqual(self.store.alice_count(CONTACT, "AVAILABLE"), wire.KEY_COUNT)

    def test_only_flags_03_of_all_values_refills(self):
        refilled = {}
        for flags in ALL_FLAGS:
            with self.subTest(flags=flags):
                msg_id = hashlib.sha256(b"35c-a" + bytes([flags])).digest()[:16]
                self.node.add_outbound(msg_id, IK_B, T0)
                nonce = self._open_req(b"a3" + bytes([flags]))
                before = self.store.alice_count(CONTACT)
                d = self._check(_ack(flags, nonce, msg_id=msg_id, keys=_keys(1000 + 200 * flags)))
                self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
                self.assertEqual(self._outbound_status(msg_id), pa.STATUS_CLOSED)
                refilled[flags] = self.store.alice_count(CONTACT) > before
                self.assertEqual(self.node.get_request(nonce) is None, refilled[flags])
                self.node.cancel_request(nonce)
        self.assertEqual(refilled, {0x00: False, 0x01: False, 0x02: False, 0x03: True})


class BlockIgnoredOtherwise(AckFlagsBase):
    """(b) If flags & 0x03 != 0x03, the block is ignored, the confirmation of the delivery goes through normally."""

    def _assert_delivery_only(self, d, nonce):
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(self._outbound_status(), pa.STATUS_CLOSED)     # the delivery is confirmed
        self.assertIsNotNone(self.node.get_request(nonce))              # the request is not touched
        self.assertEqual(self.store.alice_count(CONTACT), 0)            # the block is not stored

    def test_flags_01_block_attached_without_request_bit_is_ignored(self):
        nonce = self._open_req(b"b1")                                   # nonce_A matches
        pkt = _ack(0x01, nonce)
        self.assertEqual(len(pkt), wire.ACK_LEN_WITH_BLOCK)
        with mock.patch.object(self.store, "alice_store_pool") as store_pool, \
                mock.patch.object(self.store, "collect_all") as collect_all:
            d = self._check(pkt)
        store_pool.assert_not_called()
        collect_all.assert_not_called()
        self._assert_delivery_only(d, nonce)

    def test_flags_01_duplicate_kind_block_ignored(self):
        nonce = self._open_req(b"b2")
        self._assert_delivery_only(self._check(_ack(0x01, nonce, kind=0x01)), nonce)

    def test_flags_02_without_block_is_plain_ack(self):
        nonce = self._open_req(b"b3")
        pkt = _ack(0x02)
        self.assertEqual(len(pkt), wire.ACK_LEN_NO_BLOCK)
        self._assert_delivery_only(self._check(pkt), nonce)

    def test_flags_00_plain_ack(self):
        nonce = self._open_req(b"b4")
        self._assert_delivery_only(self._check(_ack(0x00)), nonce)

    def test_flags_03_nonce_mismatch_drops_only_block(self):
        nonce = self._open_req(b"b5")
        d = self._check(_ack(0x03, _nonce(b"other")))                   # there is no request with this nonce
        self._assert_delivery_only(d, nonce)

    def test_flags_03_expired_request_drops_only_block(self):
        nonce = self._open_req(b"b6")
        late = self.node.get_request(nonce).expires_at + 1
        d = self._check(_ack(0x03, nonce), now=late)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(self._outbound_status(), pa.STATUS_CLOSED)
        self.assertEqual(self.store.alice_count(CONTACT), 0)

    def test_flags_03_request_of_other_contact_drops_only_block(self):
        nonce = _nonce(b"b7")
        self.node.open_request(pa.KIND_REQ_BUNDLE, nonce, os.urandom(32), T0)
        d = self._check(_ack(0x03, nonce))
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertIsNotNone(self.node.get_request(nonce))
        self.assertEqual(self.store.alice_count(CONTACT), 0)


class CheckOrderIndependentOfFlags(AckFlagsBase):
    """(c) The order of the checks (length, outbound_pending, signature, floor) does not depend on flags."""

    def _trace(self, pkt, now=T0):
        calls = []
        orig_get = self.node.get_outbound
        orig_verify = pa.wv.verify_ack_bundle
        orig_adv = self.node.advance

        def get(*a, **k):
            calls.append("get_outbound")
            return orig_get(*a, **k)

        def verify(*a, **k):
            calls.append("verify")
            return orig_verify(*a, **k)

        def adv(*a, **k):
            calls.append("advance")
            return orig_adv(*a, **k)

        with mock.patch.object(self.node, "get_outbound", side_effect=get), \
                mock.patch.object(pa.wv, "verify_ack_bundle", side_effect=verify), \
                mock.patch.object(self.node, "advance", side_effect=adv):
            d = self._check(pkt, now)
        return d, calls

    def test_same_check_sequence_for_all_flags(self):
        seqs = {}
        for flags in ALL_FLAGS:
            msg_id = hashlib.sha256(b"35c-v" + bytes([flags])).digest()[:16]
            self.node.add_outbound(msg_id, IK_B, T0)
            d, calls = self._trace(_ack(flags, msg_id=msg_id))
            self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
            seqs[flags] = calls[:3]
        self.assertEqual(set(map(tuple, seqs.values())),
                         {("get_outbound", "verify", "advance")})

    def test_bad_signature_drops_for_all_flags_nothing_changes(self):
        for flags in ALL_FLAGS:
            with self.subTest(flags=flags):
                nonce = self._open_req(b"v2" + bytes([flags]))
                floor = self.node.max_observed(IK_B)
                d = self._check(_flip_sig(_ack(flags, nonce)), now=T0 + 1000 + flags)
                self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
                self.assertEqual(self._outbound_status(), pa.STATUS_OPEN)
                self.assertIsNotNone(self.node.get_request(nonce))
                self.assertEqual(self.node.max_observed(IK_B), floor)   # the floor — only after the signature
                self.assertEqual(self.store.alice_count(CONTACT), 0)
                self.node.cancel_request(nonce)

    def test_signature_covers_block_tampered_block_drops_whole_ack(self):
        nonce = self._open_req(b"v3")
        pkt = bytearray(_ack(0x03, nonce))
        pkt[52 + wire.NONCE_LEN + 1 + 10] ^= 0x01                       # the byte of the key in the block
        d = self._check(bytes(pkt))
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        self.assertEqual(self._outbound_status(), pa.STATUS_OPEN)
        self.assertIsNotNone(self.node.get_request(nonce))
        self.assertEqual(self.store.alice_count(CONTACT), 0)

    def test_no_outbound_drops_before_signature_for_all_flags(self):
        for flags in ALL_FLAGS:
            with self.subTest(flags=flags):
                pkt = _ack(flags, msg_id=os.urandom(16))
                with mock.patch.object(pa.wv, "verify_ack_bundle") as verify:
                    d = self._check(pkt)
                self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NO_OUTBOUND))
                verify.assert_not_called()

    def test_closed_outbound_drops_for_all_flags(self):
        self.assertIs(self._check(_ack(0x00)).action, Action.ACCEPT)
        for flags in ALL_FLAGS:
            with self.subTest(flags=flags):
                nonce = self._open_req(b"v5" + bytes([flags]))
                d = self._check(_ack(flags, nonce))
                self.assertEqual((d.action, d.reason), (Action.DROP, Reason.OUTBOUND_CLOSED))
                self.assertIsNotNone(self.node.get_request(nonce))
                self.assertEqual(self.store.alice_count(CONTACT), 0)
                self.node.cancel_request(nonce)

    def test_signer_mismatch_drops_before_signature_for_all_flags(self):
        for flags in ALL_FLAGS:
            with self.subTest(flags=flags):
                msg_id = os.urandom(16)
                self.node.add_outbound(msg_id, os.urandom(32), T0)       # the addressee — another IK
                with mock.patch.object(pa.wv, "verify_ack_bundle") as verify:
                    d = self._check(_ack(flags, msg_id=msg_id))
                self.assertEqual((d.action, d.reason), (Action.DROP, Reason.SIGNER_MISMATCH))
                verify.assert_not_called()

    def test_reserved_bits_and_length_mismatch_are_malformed(self):
        ok = _ack(0x00)
        reserved = ok[:51] + bytes([0x04]) + ok[52:]
        self.assertEqual(self._check(reserved).reason, Reason.MALFORMED)
        no_block_but_bit0 = ok[:51] + bytes([0x01]) + ok[52:]          # length 116 with bit 0
        self.assertEqual(self._check(no_block_but_bit0).reason, Reason.MALFORMED)
        self.assertEqual(self._outbound_status(), pa.STATUS_OPEN)


class OutgoingAckFlagsZero(tep.EpochBase):
    """(d) The outgoing ACK_BUNDLE for NEW and DUPLICATE: flags = 0, without the bundle block (116 bytes)."""

    def setUp(self):
        super().setUp()
        self.node = pa.ProtocolA(self.store, IK_B, ack_signer=lambda m: ed.sign(SEED_B, m))

    def _assert_plain(self, raw, kind, msg_id):
        self.assertEqual(len(raw), wire.ACK_LEN_NO_BLOCK)
        self.assertEqual(raw[51], 0x00)
        ack = wire_verify.verify_ack_bundle(raw, IK_A)
        self.assertEqual((ack.ack_kind, ack.flags, ack.block, ack.msg_id), (kind, 0x00, b"", msg_id))

    def test_new_ack_has_flags_zero(self):
        pkt = self.sender.envelope(1, b"hello", init=True)
        d = self.accept(pkt)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self._assert_plain(d.ack, 0x00, tep.first_msg_id(pkt))

    def test_duplicate_ack_has_flags_zero(self):
        pkt = self.sender.envelope(1, b"hello", init=True)
        self.accept(pkt)
        d = self.accept(pkt)
        self.assertEqual((d.action, d.reason), (Action.REPLY_ACK, Reason.DUPLICATE_MSG_ID))
        self._assert_plain(d.ack, 0x01, tep.first_msg_id(pkt))

    def test_duplicate_on_lost_key_has_flags_zero(self):
        first = self.sender.envelope(1, b"hello", init=True)
        self.accept(first)
        d = self.accept(self.sender.envelope(1, b"x", init=True, key_id=os.urandom(4),
                                             msg_id=tep.first_msg_id(first)))
        self.assertEqual(d.action, Action.REPLY_ACK)
        self._assert_plain(d.ack, 0x01, tep.first_msg_id(first))

    def test_open_req_bundle_does_not_add_block_to_outgoing_ack(self):
        # Bob's open REQ_BUNDLE of Alice does not turn the ACK into an ACK with a bundle (11.4: the block — step 48)
        self.node.open_request(pa.KIND_REQ_BUNDLE, _nonce(b"g4"), IK_A, T0)
        pkt = self.sender.envelope(1, b"hello", init=True)
        d = self.accept(pkt)
        self._assert_plain(d.ack, 0x00, tep.first_msg_id(pkt))

    def test_signer_receives_flags_zero_payload(self):
        seen = []
        self.node = pa.ProtocolA(self.store, IK_B,
                                 ack_signer=lambda m: seen.append(m) or ed.sign(SEED_B, m))
        pkt = self.sender.envelope(1, b"hello", init=True)
        self.accept(pkt)
        self.assertEqual(seen, [wire.signed_ack_bundle(IK_A, IK_B, tep.first_msg_id(pkt),
                                                       0x00, 0x00, b"")])


if __name__ == "__main__":
    unittest.main()
