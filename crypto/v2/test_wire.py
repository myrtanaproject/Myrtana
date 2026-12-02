"""Tests of the binary parser of Myrtana v2 (layout: docs\\protocol-v2.md).

No cryptography here: signatures are arbitrary bytes, only the format is checked.
Run: cd crypto\\v2; python -m unittest test_wire -v
"""

import unittest

import wire
from wire import (
    DOMAIN, ParseError, VER,
    T_REQ_BUNDLE, T_RES_BUNDLE, T_ACK_BUNDLE, T_REQ_CONTACT, T_RES_CONTACT,
    T_DATA_ENVELOPE, T_ERR_RATE_LIMITED, T_ERR_STALE_REQUEST,
    T_ERR_EPOCH_EXCEEDED, T_ERR_KEY_LOST, T_ERR_EXPIRED,
)

IK_A = bytes(range(32))
IK_B = bytes(range(32, 64))
NONCE = b"\x11" * 32
MSG_ID = b"\x22" * 16
EPOCH = b"\x33" * 16
SIG = b"\x44" * 64
KEYS = bytes((i * 7) & 0xFF for i in range(3600))


def res_bundle_raw(count=100, flags=0, keys=KEYS):
    return bytes([VER, T_RES_BUNDLE]) + IK_B + NONCE + bytes([flags, count]) + keys + SIG


def res_contact_raw(count=100):
    return bytes([VER, T_RES_CONTACT]) + IK_B + NONCE + bytes([count]) + KEYS + SIG


def ack_raw(flags=0, ack_kind=0, count=100):
    head = bytes([VER, T_ACK_BUNDLE]) + IK_B + MSG_ID + bytes([ack_kind, flags])
    if flags & wire.FLAG_BUNDLE_ATTACHED:
        block = NONCE + bytes([count]) + KEYS
        return head + block + SIG
    return head + SIG


class ConstantsTest(unittest.TestCase):
    def test_domain_is_ten_bytes(self):
        self.assertEqual(len(DOMAIN), 10)
        self.assertEqual(DOMAIN, b"MYRTANA-v2")

    def test_fixed_lengths_match_spec(self):
        self.assertEqual(wire.REQ_BUNDLE_LEN, 171)
        self.assertEqual(wire.REQ_CONTACT_LEN, 138)
        self.assertEqual(wire.RES_CONTACT_LEN, 3731)
        self.assertEqual(wire.RES_BUNDLE_LEN, 3732)
        self.assertEqual(wire.ACK_LEN_NO_BLOCK, 116)
        self.assertEqual(wire.ACK_LEN_WITH_BLOCK, 3749)
        self.assertEqual(wire.KEYS_LEN, 3600)
        self.assertEqual(wire.ERR_LEN, {0x10: 134, 0x11: 130, 0x12: 132, 0x13: 134, 0x14: 114})
        self.assertEqual(wire.ENVELOPE_MIN_LEN, 157)
        self.assertEqual(wire.EPOCH_INIT_MIN_PAYLOAD, 52)


class ReqBundleTest(unittest.TestCase):
    def test_roundtrip_and_fields(self):
        pkt = wire.build_req_bundle(IK_A, IK_B, 1234567890123, NONCE, 0x01, SIG)
        self.assertEqual(len(pkt), 171)
        r = wire.parse_req_bundle(pkt)
        self.assertEqual(r.ik_a, IK_A)
        self.assertEqual(r.ik_b, IK_B)
        self.assertEqual(r.created_at, 1234567890123)
        self.assertEqual(r.nonce_a, NONCE)
        self.assertEqual(r.flags, 0x01)
        self.assertEqual(r.sig, SIG)

    def test_packet_offsets(self):
        """M1: IK_B sits right after IK_A; every later field moves by 32 bytes."""
        pkt = wire.build_req_bundle(IK_A, IK_B, 0x0102030405060708, NONCE, 0x01, SIG)
        self.assertEqual(pkt[0:2], bytes([VER, T_REQ_BUNDLE]))
        self.assertEqual(pkt[2:34], IK_A)
        self.assertEqual(pkt[34:66], IK_B)
        self.assertEqual(pkt[66:74], bytes.fromhex("0102030405060708"))
        self.assertEqual(pkt[74:106], NONCE)
        self.assertEqual(pkt[106], 0x01)
        self.assertEqual(pkt[107:171], SIG)

    def test_signed_data_layout(self):
        s = wire.signed_req_bundle(IK_A, IK_B, 5, NONCE, 0x01)
        self.assertEqual(len(s), 116)
        self.assertEqual(s[:10], DOMAIN)
        self.assertEqual(s[10], T_REQ_BUNDLE)
        self.assertEqual(s[11:43], IK_A)
        self.assertEqual(s[43:75], IK_B)
        self.assertEqual(s[75:83], (5).to_bytes(8, "big"))
        self.assertEqual(s[83:115], NONCE)
        self.assertEqual(s[115], 0x01)

    def test_signed_data_depends_on_recipient(self):
        """M1: the same request for another recipient gives different signed data."""
        self.assertNotEqual(wire.signed_req_bundle(IK_A, IK_B, 5, NONCE, 0),
                            wire.signed_req_bundle(IK_A, EPOCH * 2, 5, NONCE, 0))

    def test_recipient_field_size_enforced(self):
        with self.assertRaises(ParseError):
            wire.build_req_bundle(IK_A, IK_B[:31], 0, NONCE, 0, SIG)
        with self.assertRaises(ParseError):
            wire.signed_req_bundle(IK_A, IK_B + b"\x00", 0, NONCE, 0)

    def test_wrong_length_rejected(self):
        pkt = wire.build_req_bundle(IK_A, IK_B, 0, NONCE, 0, SIG)
        with self.assertRaises(ParseError):
            wire.parse_req_bundle(pkt + b"\x00")
        with self.assertRaises(ParseError):
            wire.parse_req_bundle(pkt[:-1])
        with self.assertRaises(ParseError):              # the old 139-byte layout
            wire.parse_req_bundle(pkt[:34] + pkt[66:])

    def test_wrong_version_and_type_rejected(self):
        pkt = bytearray(wire.build_req_bundle(IK_A, IK_B, 0, NONCE, 0, SIG))
        pkt[0] = 0x01
        with self.assertRaises(ParseError):
            wire.parse_req_bundle(bytes(pkt))
        pkt = bytearray(wire.build_req_bundle(IK_A, IK_B, 0, NONCE, 0, SIG))
        pkt[1] = 0x04
        with self.assertRaises(ParseError):
            wire.parse_req_bundle(bytes(pkt))


class ReqContactTest(unittest.TestCase):
    def test_parse_and_signed_length(self):
        pkt = bytes([VER, T_REQ_CONTACT]) + IK_A + (7).to_bytes(8, "big") + NONCE + SIG
        self.assertEqual(len(pkt), 138)
        r = wire.parse_req_contact(pkt)
        self.assertEqual((r.ik_a, r.created_at, r.nonce_a, r.sig), (IK_A, 7, NONCE, SIG))
        self.assertEqual(len(wire.signed_req_contact(IK_A, 7, NONCE)), 83)


class ResBundleTest(unittest.TestCase):
    def test_parse_fixed_count(self):
        r = wire.parse_res_bundle(res_bundle_raw())
        self.assertEqual(r.ik_b, IK_B)
        self.assertEqual(r.nonce_a, NONCE)
        self.assertEqual(r.keys, KEYS)
        self.assertEqual(r.sig, SIG)

    def test_count_must_be_100(self):
        with self.assertRaises(ParseError):
            wire.parse_res_bundle(res_bundle_raw(count=99))

    def test_reserved_flag_bits_rejected(self):
        with self.assertRaises(ParseError):
            wire.parse_res_bundle(res_bundle_raw(flags=0x02))

    def test_reset_flag_accepted(self):
        self.assertEqual(wire.parse_res_bundle(res_bundle_raw(flags=0x01)).flags, 0x01)

    def test_signed_length(self):
        s = wire.signed_res_bundle(IK_A, IK_B, NONCE, 0, KEYS)
        self.assertEqual(len(s), 3709)


class ResContactTest(unittest.TestCase):
    def test_parse_and_signed_length(self):
        r = wire.parse_res_contact(res_contact_raw())
        self.assertEqual((r.ik_b, r.nonce_a, r.keys, r.sig), (IK_B, NONCE, KEYS, SIG))
        self.assertEqual(len(wire.signed_res_contact(IK_A, IK_B, NONCE, KEYS)), 3708)

    def test_count_must_be_100(self):
        with self.assertRaises(ParseError):
            wire.parse_res_contact(res_contact_raw(count=1))


class AckBundleTest(unittest.TestCase):
    def test_no_block(self):
        pkt = ack_raw(flags=0, ack_kind=1)
        self.assertEqual(len(pkt), 116)
        r = wire.parse_ack_bundle(pkt)
        self.assertEqual((r.ack_kind, r.flags, r.block), (1, 0, b""))
        self.assertEqual(r.msg_id, MSG_ID)

    def test_with_block(self):
        pkt = ack_raw(flags=0x03)
        self.assertEqual(len(pkt), 3749)
        r = wire.parse_ack_bundle(pkt)
        self.assertEqual(len(r.block), 3633)
        self.assertEqual(r.block[:32], NONCE)
        self.assertEqual(r.block[32], 100)

    def test_length_must_match_flag(self):
        # bit 0 is set, but there is no block — length 116 does not match 3749
        bad = bytearray(ack_raw(flags=0))
        bad[51] = 0x03
        with self.assertRaises(ParseError):
            wire.parse_ack_bundle(bytes(bad))

    def test_invalid_ack_kind_rejected(self):
        with self.assertRaises(ParseError):
            wire.parse_ack_bundle(ack_raw(ack_kind=2))

    def test_block_count_must_be_100(self):
        with self.assertRaises(ParseError):
            wire.parse_ack_bundle(ack_raw(flags=0x03, count=50))

    def test_signed_length_without_and_with_block(self):
        self.assertEqual(len(wire.signed_ack_bundle(IK_A, IK_B, MSG_ID, 0, 0, b"")), 93)
        block = NONCE + bytes([100]) + KEYS
        self.assertEqual(len(wire.signed_ack_bundle(IK_A, IK_B, MSG_ID, 0, 1, block)), 93 + 3633)


class ErrorTest(unittest.TestCase):
    def _raw(self, ptype, ref_bytes):
        length = wire.ERR_LEN[ptype]
        raw = bytes([VER, ptype]) + IK_B + ref_bytes + SIG
        self.assertEqual(len(raw), length)
        return raw

    def test_each_error_parses(self):
        cases = {
            T_ERR_RATE_LIMITED: (NONCE + (60).to_bytes(4, "big"), {"nonce_a": NONCE, "retry_after_s": 60}),
            T_ERR_STALE_REQUEST: (NONCE, {"nonce_a": NONCE}),
            T_ERR_EPOCH_EXCEEDED: (MSG_ID + EPOCH + (3).to_bytes(2, "big"),
                                   {"msg_id": MSG_ID, "epoch_id": EPOCH, "msg_index": 3}),
            T_ERR_KEY_LOST: (MSG_ID + EPOCH + (0xDEADBEEF).to_bytes(4, "big"),
                             {"msg_id": MSG_ID, "epoch_id": EPOCH, "key_id": 0xDEADBEEF}),
            T_ERR_EXPIRED: (MSG_ID, {"msg_id": MSG_ID}),
        }
        for ptype, (ref_bytes, expected) in cases.items():
            with self.subTest(ptype=hex(ptype)):
                e = wire.parse_error(self._raw(ptype, ref_bytes))
                self.assertEqual(e.ptype, ptype)
                self.assertEqual(e.signer, IK_B)
                self.assertEqual(e.ref, expected)
                self.assertEqual(e.sig, SIG)

    def test_wrong_length_rejected(self):
        raw = self._raw(T_ERR_STALE_REQUEST, NONCE)
        with self.assertRaises(ParseError):
            wire.parse_error(raw + b"\x00")

    def test_unknown_error_type_rejected(self):
        with self.assertRaises(ParseError):
            wire.parse_error(bytes([VER, 0x15]) + bytes(200))

    def test_signed_order_rate_limited_addressee_first(self):
        s = wire.signed_error(T_ERR_RATE_LIMITED, IK_A, IK_B, b"", b"",
                              {"nonce_a": NONCE, "retry_after_s": 60})
        self.assertEqual(s[:10], DOMAIN)
        self.assertEqual(s[10], 0x10)
        self.assertEqual(s[11:43], IK_A)
        self.assertEqual(s[43:75], IK_B)

    def test_signed_order_key_lost_signer_first(self):
        s = wire.signed_error(T_ERR_KEY_LOST, b"", b"", IK_B, IK_A,
                              {"msg_id": MSG_ID, "epoch_id": EPOCH, "key_id": 1})
        self.assertEqual(s[11:43], IK_B)   # IK_S — the signer
        self.assertEqual(s[43:75], IK_A)   # IK_R — the addressee

    def test_signed_lengths(self):
        self.assertEqual(len(wire.signed_error(T_ERR_STALE_REQUEST, IK_A, IK_B, b"", b"", {"nonce_a": NONCE})), 11 + 32 + 32 + 32)
        self.assertEqual(len(wire.signed_error(T_ERR_EXPIRED, b"", b"", IK_B, IK_A, {"msg_id": MSG_ID})), 11 + 32 + 32 + 16)


class EnvelopeTest(unittest.TestCase):
    def _header(self, flags, created_at=1000):
        return (bytes([VER, T_DATA_ENVELOPE]) + IK_B + EPOCH + (5).to_bytes(2, "big")
                + MSG_ID + created_at.to_bytes(8, "big") + bytes([flags]))

    def test_minimal_no_epoch_init(self):
        payload = b"\x55" * 16
        pkt = self._header(0) + payload + SIG
        self.assertEqual(len(pkt), 157)
        e = wire.parse_envelope(pkt)
        self.assertEqual(e.ik_s, IK_B)
        self.assertEqual(e.epoch_id, EPOCH)
        self.assertEqual(e.msg_index, 5)
        self.assertEqual(e.msg_id, MSG_ID)
        self.assertEqual(e.created_at, 1000)
        self.assertEqual(e.flags, 0)
        self.assertIsNone(e.key_id)
        self.assertEqual(e.body, payload)
        self.assertEqual(e.header, pkt[:77])

    def test_too_short_rejected(self):
        with self.assertRaises(ParseError):
            wire.parse_envelope((self._header(0) + b"\x55" * 15 + SIG))

    def test_epoch_init_parses_key_id_and_encap(self):
        payload = (0xCAFEBABE).to_bytes(4, "big") + b"\x66" * 32 + b"\x77" * 16
        pkt = self._header(0x01) + payload + SIG
        e = wire.parse_envelope(pkt)
        self.assertEqual(e.key_id, 0xCAFEBABE)
        self.assertEqual(e.hpke_encap, b"\x66" * 32)
        self.assertEqual(e.body, b"\x77" * 16)

    def test_epoch_init_payload_too_short_rejected(self):
        payload = b"\x00" * 51  # 4 + 32 + 16 = 52 minimum
        with self.assertRaises(ParseError):
            wire.parse_envelope(self._header(0x01) + payload + SIG)

    def test_signed_envelope_length(self):
        header = self._header(0)
        s = wire.signed_envelope(header, b"\x55" * 16)
        self.assertEqual(s[:10], DOMAIN)
        self.assertEqual(s[10], T_DATA_ENVELOPE)
        self.assertEqual(len(s), 10 + 1 + 77 + 16)

    def test_signed_envelope_header_size_enforced(self):
        with self.assertRaises(ParseError):
            wire.signed_envelope(b"\x00" * 76, b"")


class ReservedFlagsTest(unittest.TestCase):
    """Non-zero reserved bits of flags are rejected in all
    packets where they are present; ack_kind outside {0x00, 0x01} is rejected."""

    def _env_header(self, flags):
        return (bytes([VER, T_DATA_ENVELOPE]) + IK_B + EPOCH + (5).to_bytes(2, "big")
                + MSG_ID + (1000).to_bytes(8, "big") + bytes([flags]))

    def test_req_bundle_reserved_bits_rejected(self):
        for bad in (0x02, 0x04, 0x80, 0xFE):
            with self.subTest(flags=hex(bad)):
                pkt = wire.build_req_bundle(IK_A, IK_B, 0, NONCE, bad, SIG)
                with self.assertRaises(ParseError):
                    wire.parse_req_bundle(pkt)
        self.assertEqual(wire.parse_req_bundle(wire.build_req_bundle(IK_A, IK_B, 0, NONCE, 0x01, SIG)).flags, 0x01)

    def test_envelope_reserved_bits_rejected(self):
        payload = b"\x55" * 16
        for bad in (0x02, 0x80, 0xFE):
            with self.subTest(flags=hex(bad)):
                with self.assertRaises(ParseError):
                    wire.parse_envelope(self._env_header(bad) + payload + SIG)
        ok = wire.parse_envelope(self._env_header(0x00) + payload + SIG)
        self.assertEqual(ok.flags, 0x00)

    def test_ack_reserved_bits_rejected(self):
        for bad in (0x04, 0x08, 0x80):
            with self.subTest(flags=hex(bad)):
                with self.assertRaises(ParseError):
                    wire.parse_ack_bundle(ack_raw(flags=bad))
        # bits 0 and 1 are defined; with a block (0x03) and without (0x02, bit 1 without bit 0) — allowed by format
        self.assertEqual(wire.parse_ack_bundle(ack_raw(flags=0x03)).flags, 0x03)

    def test_res_bundle_reserved_bits_rejected(self):
        for bad in (0x02, 0x80):
            with self.subTest(flags=hex(bad)):
                with self.assertRaises(ParseError):
                    wire.parse_res_bundle(res_bundle_raw(flags=bad))

    def test_ack_kind_outside_0_and_1_rejected(self):
        with self.assertRaises(ParseError):
            wire.parse_ack_bundle(ack_raw(ack_kind=0x02))

if __name__ == "__main__":
    unittest.main()
