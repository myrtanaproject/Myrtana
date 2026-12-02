"""Tests of connecting strict Ed25519 verification to the wire.py parser.

Run from crypto\\v2:  python -m unittest test_wire_verify -v
"""

import hashlib
import unittest

import ed25519_strict as ed
import wire
import wire_verify as wv

SEED_A = hashlib.sha256(b"myrtana-test-A").digest()
SEED_B = hashlib.sha256(b"myrtana-test-B").digest()
IK_A = ed.public_from_seed(SEED_A)
IK_B = ed.public_from_seed(SEED_B)
SEED_C = hashlib.sha256(b"myrtana-test-C").digest()
IK_C = ed.public_from_seed(SEED_C)       # a third node (Carol), M1
NONCE = bytes(range(32))
MSG_ID = bytes(range(16, 32))
EPOCH = bytes(range(100, 116))
KEYS = b"".join(i.to_bytes(4, "big") + hashlib.sha256(bytes([i])).digest() for i in range(wire.KEY_COUNT))
TS = 1794700000


def _p(v, n):
    return v.to_bytes(n, "big")


def req_bundle(sig=None, ik=IK_A, seed=SEED_A, to=IK_B, signed_to=None):
    """REQ_BUNDLE from ik to the recipient `to`; signed_to (default: `to`) is the recipient in the signed data."""
    sig = sig or ed.sign(seed, wire.signed_req_bundle(ik, signed_to or to, TS, NONCE, 0))
    return wire.build_req_bundle(ik, to, TS, NONCE, 0, sig)


def res_bundle():
    sig = ed.sign(SEED_B, wire.signed_res_bundle(IK_A, IK_B, NONCE, 1, KEYS))
    return bytes([wire.VER, wire.T_RES_BUNDLE]) + IK_B + NONCE + bytes([1, wire.KEY_COUNT]) + KEYS + sig


def ack_bundle(with_block):
    flags = 0x03 if with_block else 0x00
    block = NONCE + bytes([wire.KEY_COUNT]) + KEYS if with_block else b""
    sig = ed.sign(SEED_B, wire.signed_ack_bundle(IK_A, IK_B, MSG_ID, 0, flags, block))
    return bytes([wire.VER, wire.T_ACK_BUNDLE]) + IK_B + MSG_ID + bytes([0, flags]) + block + sig


def req_contact():
    sig = ed.sign(SEED_A, wire.signed_req_contact(IK_A, TS, NONCE))
    return bytes([wire.VER, wire.T_REQ_CONTACT]) + IK_A + _p(TS, 8) + NONCE + sig


def res_contact():
    sig = ed.sign(SEED_B, wire.signed_res_contact(IK_A, IK_B, NONCE, KEYS))
    return bytes([wire.VER, wire.T_RES_CONTACT]) + IK_B + NONCE + bytes([wire.KEY_COUNT]) + KEYS + sig


def error_packet(ptype):
    """The signer is B (its key at offset 2), the addressee is A."""
    if ptype == wire.T_ERR_RATE_LIMITED:
        ref, body = {"nonce_a": NONCE, "retry_after_s": 60}, NONCE + _p(60, 4)
    elif ptype == wire.T_ERR_STALE_REQUEST:
        ref, body = {"nonce_a": NONCE}, NONCE
    elif ptype == wire.T_ERR_EPOCH_EXCEEDED:
        ref, body = {"msg_id": MSG_ID, "epoch_id": EPOCH, "msg_index": 7}, MSG_ID + EPOCH + _p(7, 2)
    elif ptype == wire.T_ERR_KEY_LOST:
        ref, body = {"msg_id": MSG_ID, "epoch_id": EPOCH, "key_id": 9}, MSG_ID + EPOCH + _p(9, 4)
    else:
        ref, body = {"msg_id": MSG_ID}, MSG_ID
    signed = wire.signed_error(ptype, ik_a=IK_A, ik_b=IK_B, ik_s=IK_B, ik_r=IK_A, ref=ref)
    return bytes([wire.VER, ptype]) + IK_B + body + ed.sign(SEED_B, signed)


def envelope(epoch_init=False):
    flags = wire.FLAG_EPOCH_INIT if epoch_init else 0
    header = bytes([wire.VER, wire.T_DATA_ENVELOPE]) + IK_A + EPOCH + _p(3, 2) + MSG_ID + _p(TS, 8) + bytes([flags])
    payload = (_p(5, 4) + b"\x11" * 32 if epoch_init else b"") + b"\x22" * 40
    return header + payload + ed.sign(SEED_A, wire.signed_envelope(header, payload))


def _flip(data, index):
    out = bytearray(data)
    out[index] ^= 0x01
    return bytes(out)


class ValidPackets(unittest.TestCase):
    def test_req_bundle(self):
        p = wv.verify_req_bundle(req_bundle(), IK_B)
        self.assertEqual((p.ik_a, p.ik_b, p.created_at, p.nonce_a), (IK_A, IK_B, TS, NONCE))

    def test_res_bundle(self):
        self.assertEqual(wv.verify_res_bundle(res_bundle(), IK_A).ik_b, IK_B)

    def test_ack_bundle(self):
        self.assertEqual(wv.verify_ack_bundle(ack_bundle(False), IK_A).block, b"")
        self.assertEqual(len(wv.verify_ack_bundle(ack_bundle(True), IK_A).block), 33 + wire.KEYS_LEN)

    def test_req_contact(self):
        self.assertEqual(wv.verify_req_contact(req_contact()).ik_a, IK_A)

    def test_res_contact(self):
        self.assertEqual(wv.verify_res_contact(res_contact(), IK_A).keys, KEYS)

    def test_errors(self):
        for ptype in wire.ERR_LEN:
            with self.subTest(hex(ptype)):
                p = wv.verify_error(error_packet(ptype), IK_A)
                self.assertEqual((p.ptype, p.signer), (ptype, IK_B))

    def test_envelope(self):
        self.assertIsNone(wv.verify_envelope(envelope()).key_id)
        self.assertEqual(wv.verify_envelope(envelope(True)).key_id, 5)


class Rejections(unittest.TestCase):
    def _bad(self, fn, *args, reason=ed.R_BAD_SIGNATURE):
        with self.assertRaises(wv.SignatureError) as cm:
            fn(*args)
        self.assertEqual(cm.exception.reason, reason)

    def test_tampered_fields(self):
        """Changing any signed field (except the key itself and the signature) — rejection."""
        self._bad(wv.verify_req_bundle, _flip(req_bundle(), 73), IK_B)   # created_at
        self._bad(wv.verify_req_bundle, _flip(req_bundle(), 106), IK_B)  # flags
        self._bad(wv.verify_req_bundle, _flip(req_bundle(), 80), IK_B)   # nonce_A
        self._bad(wv.verify_res_bundle, _flip(res_bundle(), 100), IK_A)  # keys
        self._bad(wv.verify_ack_bundle, _flip(ack_bundle(False), 40), IK_A)  # msg_id
        self._bad(wv.verify_ack_bundle, _flip(ack_bundle(True), 60), IK_A)   # the pool block
        self._bad(wv.verify_req_contact, _flip(req_contact(), 50))
        self._bad(wv.verify_res_contact, _flip(res_contact(), 70), IK_A)
        self._bad(wv.verify_envelope, _flip(envelope(), 51))           # msg_index (AAD)
        self._bad(wv.verify_envelope, _flip(envelope(), 80))           # payload
        for ptype in wire.ERR_LEN:
            self._bad(wv.verify_error, _flip(error_packet(ptype), 40), IK_A)

    def test_wrong_peer_key(self):
        self._bad(wv.verify_res_bundle, res_bundle(), IK_B)
        self._bad(wv.verify_ack_bundle, ack_bundle(False), IK_B)
        self._bad(wv.verify_res_contact, res_contact(), IK_B)
        for ptype in wire.ERR_LEN:
            self._bad(wv.verify_error, error_packet(ptype), IK_B)
        self._bad(wv.verify_req_bundle, req_bundle(), IK_C, reason=wv.R_WRONG_RECIPIENT)
        with self.assertRaises(ValueError):
            wv.verify_res_bundle(res_bundle(), IK_A[:31])
        with self.assertRaises(ValueError):
            wv.verify_req_bundle(req_bundle(), IK_B[:31])

    def test_wrong_signer(self):
        sig = ed.sign(SEED_B, wire.signed_req_bundle(IK_A, IK_B, TS, NONCE, 0))
        self._bad(wv.verify_req_bundle, req_bundle(sig=sig), IK_B)

    def test_malleated_S_rejected(self):
        """S + L passes non-strict checks; here — rejection."""
        pkt = req_bundle()
        s = int.from_bytes(pkt[-32:], "little") + ed.L
        self._bad(wv.verify_req_bundle, pkt[:-32] + s.to_bytes(32, "little"), IK_B, reason=ed.R_S_RANGE)

    def test_small_order_and_noncanonical_signer_rejected(self):
        ident = (1).to_bytes(32, "little")
        forged = ident + bytes(32)            # R = neutral, S = 0: valid for A of small order 1
        self._bad(wv.verify_req_bundle, req_bundle(sig=forged, ik=ident), IK_B, reason=ed.R_A_SMALL_ORDER)
        noncanon = (ed.P + 1).to_bytes(32, "little")
        self._bad(wv.verify_req_bundle, req_bundle(sig=forged, ik=noncanon), IK_B, reason=ed.R_A_NONCANONICAL)
        self._bad(wv.verify_req_bundle, req_bundle(sig=noncanon + bytes(32)), IK_B, reason=ed.R_R_NONCANONICAL)
        self._bad(wv.verify_req_bundle, req_bundle(sig=forged), IK_B, reason=ed.R_R_SMALL_ORDER)

    def test_parse_errors_come_first(self):
        with self.assertRaises(wire.ParseError):
            wv.verify_req_bundle(req_bundle()[:-1], IK_B)
        with self.assertRaises(wire.ParseError):
            wv.verify_res_bundle(_flip(res_bundle(), 67), IK_A)   # count != 100
        with self.assertRaises(wire.ParseError):
            wv.verify_envelope(envelope()[:100])
        with self.assertRaises(wire.ParseError):
            wv.verify_error(b"\x02\x15" + bytes(120), IK_A)


class RecipientBinding(unittest.TestCase):
    """Pre-audit item M1: the signature of REQ_BUNDLE covers the recipient IK_B."""

    def _bad(self, data, own_ik, reason=ed.R_BAD_SIGNATURE):
        with self.assertRaises(wv.SignatureError) as cm:
            wv.verify_req_bundle(data, own_ik)
        self.assertEqual(cm.exception.reason, reason)

    def test_a_request_addressed_to_bob_is_accepted(self):
        p = wv.verify_req_bundle(req_bundle(to=IK_B), IK_B)
        self.assertEqual((p.ik_a, p.ik_b), (IK_A, IK_B))

    def test_b_request_forwarded_to_carol_is_rejected(self):
        """Bob forwards the packet of Alice unchanged to Carol: the recipient field is not Carol."""
        self._bad(req_bundle(to=IK_B), IK_C, reason=wv.R_WRONG_RECIPIENT)

    def test_b_recipient_field_rewritten_to_carol_is_rejected(self):
        """The IK_B field is rewritten to Carol, the signature is still over Bob: Carol rejects
        the signature, and Bob rejects the packet as addressed to another node."""
        forwarded = wire.build_req_bundle(IK_A, IK_C, TS, NONCE, 0,
                                          wire.parse_req_bundle(req_bundle(to=IK_B)).sig)
        self.assertEqual(wire.parse_req_bundle(forwarded).ik_b, IK_C)
        self._bad(forwarded, IK_C)
        self._bad(forwarded, IK_B, reason=wv.R_WRONG_RECIPIENT)

    def test_c_signature_for_another_recipient_does_not_verify(self):
        """The packet names Bob, but the signature was made over Carol as the recipient."""
        self._bad(req_bundle(to=IK_B, signed_to=IK_C), IK_B)
        # the reverse: the packet names Carol, the signature is over Bob — Carol rejects it
        self._bad(req_bundle(to=IK_C, signed_to=IK_B), IK_C)

    def test_flipping_any_recipient_byte_is_rejected(self):
        """A damaged recipient field: the node it now names rejects the signature."""
        pkt = req_bundle()
        for i in (34, 50, 65):
            with self.subTest(offset=i):
                bad = _flip(pkt, i)
                self._bad(bad, wire.parse_req_bundle(bad).ik_b)
                self._bad(bad, IK_B, reason=wv.R_WRONG_RECIPIENT)


if __name__ == "__main__":
    unittest.main()
