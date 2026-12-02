"""Encoding boundary tests for protocol-v2 sections 3–9 and 14.

Translated from the pytest original (audit copy) to unittest: pytest.param ids ->
subTest labels, pytest.raises -> assertRaises, assert -> assertEqual. The checks are unchanged.
"""

import unittest

import wire
from test_wire import EPOCH, IK_A, IK_B, MSG_ID, NONCE, SIG, ack_raw, res_bundle_raw, res_contact_raw


FIXED_PACKETS = [
    ("req-bundle", wire.parse_req_bundle, wire.build_req_bundle(IK_A, IK_B, 0, NONCE, 0, SIG)),
    ("res-bundle", wire.parse_res_bundle, res_bundle_raw()),
    ("ack", wire.parse_ack_bundle, ack_raw()),
    ("ack-with-bundle", wire.parse_ack_bundle, ack_raw(flags=3)),
    ("req-contact", wire.parse_req_contact, b"\x02\x04" + IK_A + bytes(8) + NONCE + SIG),
    ("res-contact", wire.parse_res_contact, res_contact_raw()),
    ("err-rate-limited", wire.parse_error, b"\x02\x10" + IK_B + NONCE + bytes(4) + SIG),
    ("err-stale", wire.parse_error, b"\x02\x11" + IK_B + NONCE + SIG),
    ("err-epoch", wire.parse_error, b"\x02\x12" + IK_B + MSG_ID + EPOCH + bytes(2) + SIG),
    ("err-key-lost", wire.parse_error, b"\x02\x13" + IK_B + MSG_ID + EPOCH + bytes(4) + SIG),
    ("err-expired", wire.parse_error, b"\x02\x14" + IK_B + MSG_ID + SIG),
]


class WireBoundariesTest(unittest.TestCase):
    def test_fixed_packet_boundaries(self):
        for name, parse, packet in FIXED_PACKETS:
            with self.subTest(name):
                self.assertEqual(parse(packet).sig, SIG)
                for malformed in (b"", packet[:1], packet[:-1], packet + b"\x00"):
                    with self.assertRaises(wire.ParseError):
                        parse(malformed)

    def test_invalid_fixed_packet_header(self):
        for name, parse, packet in FIXED_PACKETS:
            for offset, value in [(0, 1), (1, 255)]:
                with self.subTest(name, offset=offset, value=value):
                    malformed = packet[:offset] + bytes([value]) + packet[offset + 1:]
                    with self.assertRaises(wire.ParseError):
                        parse(malformed)

    def test_zero_bundle_count(self):
        for parse, packet in [
            (wire.parse_res_bundle, res_bundle_raw(count=0)),
            (wire.parse_res_contact, res_contact_raw(count=0)),
            (wire.parse_ack_bundle, ack_raw(flags=3, count=0)),
        ]:
            with self.subTest(parse.__name__):
                with self.assertRaises(wire.ParseError):
                    parse(packet)

    def test_envelope_payload_boundaries(self):
        for flags, minimum in [(0, 16), (wire.FLAG_EPOCH_INIT, 52)]:
            with self.subTest(flags=flags, minimum=minimum):
                header = wire.build_envelope_header(IK_A, EPOCH, 1, MSG_ID, 0, flags)
                for payload in (b"", bytes(minimum - 1)):
                    with self.assertRaises(wire.ParseError):
                        wire.parse_envelope(header + payload + SIG)
                for size in (minimum, minimum + 1):
                    packet = header + bytes(size) + SIG
                    self.assertEqual(wire.parse_envelope(packet).payload, bytes(size))

    def test_invalid_envelope_header(self):
        for offset, value in [(0, 1), (1, 255), (76, 128)]:
            with self.subTest(offset=offset, value=value):
                header = wire.build_envelope_header(IK_A, EPOCH, 1, MSG_ID, 0, 0)
                header = header[:offset] + bytes([value]) + header[offset + 1:]
                with self.assertRaises(wire.ParseError):
                    wire.parse_envelope(header + bytes(16) + SIG)


if __name__ == "__main__":
    unittest.main()
