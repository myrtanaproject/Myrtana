"""KAT of the signed errors 0x10-0x14 (section 9 of protocol-v2.md), package E, item 1.

Run from crypto\v2:  .venv\Scripts\python.exe -m unittest test_b2_pkgE_kat -v

Input: vectors\errors_0x10_0x14.json (test seeds, not project secrets).
Byte corruption: the error must be SignatureError or ParseError; the actual
behavior is recorded below (corruption of the signed part -> SignatureError).
"""

import json
import os
import unittest

import ed25519_lib
import wire
import wire_verify

_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors", "errors_0x10_0x14.json")
with open(_PATH, encoding="utf-8") as _f:
    V = json.load(_f)

A = bytes.fromhex(V["alice_ik_hex"])
B = bytes.fromhex(V["bob_ik_hex"])
CASES = V["cases"]
REFTYPES = {"msg_index": int, "retry_after_s": int, "key_id": int}


def _ref(case):
    return {k: (v if k in REFTYPES else bytes.fromhex(v)) for k, v in case["ref"].items()}


def _flip(data: bytes, i: int) -> bytes:
    b = bytearray(data)
    b[i] ^= 0x01
    return bytes(b)


class ErrorKat(unittest.TestCase):
    def test_vector_meta(self):
        self.assertEqual([c["type"] for c in CASES], ["0x10", "0x11", "0x12", "0x13", "0x14"])
        self.assertEqual([c["length"] for c in CASES], [134, 130, 132, 134, 114])
        self.assertEqual(ed25519_lib.public_from_seed(bytes.fromhex(V["bob_seed_hex"])), B)

    def test_lengths_match_err_len(self):
        for c in CASES:
            t = int(c["type"], 16)
            with self.subTest(t=c["type"]):
                self.assertEqual(wire.ERR_LEN[t], c["length"])
                self.assertEqual(len(bytes.fromhex(c["packet_hex"])), c["length"])

    def test_build_and_signature_kat(self):
        seed = bytes.fromhex(V["bob_seed_hex"])
        for c in CASES:
            t = int(c["type"], 16)
            with self.subTest(t=c["type"]):
                signed = wire.signed_error(t, ik_a=A, ik_b=B, ik_s=B, ik_r=A, ref=_ref(c))
                self.assertEqual(signed.hex(), c["signed_data_hex"])
                sig = ed25519_lib.sign(seed, signed)
                self.assertEqual(sig.hex(), c["signature_hex"])
                pkt = bytes([wire.VER, t]) + B + bytes.fromhex(c["packet_hex"])[34:-64] + sig
                self.assertEqual(pkt.hex(), c["packet_hex"])

    def test_parse(self):
        for c in CASES:
            t = int(c["type"], 16)
            with self.subTest(t=c["type"]):
                p = wire.parse_error(bytes.fromhex(c["packet_hex"]))
                self.assertEqual(p.ptype, t)
                self.assertEqual(p.signer, B)
                self.assertEqual(p.sig.hex(), c["signature_hex"])
                self.assertEqual(p.ref, _ref(c))

    def test_verify_ok(self):
        for c in CASES:
            with self.subTest(t=c["type"]):
                p = wire_verify.verify_error(bytes.fromhex(c["packet_hex"]), A)
                self.assertEqual(p.signer, B)

    def test_verify_wrong_addressee(self):
        for c in CASES:
            with self.subTest(t=c["type"]):
                with self.assertRaises(wire_verify.SignatureError):
                    wire_verify.verify_error(bytes.fromhex(c["packet_hex"]), B)

    def test_tamper_signed_part(self):
        # Corruption in the ref fields (offsets 34 .. len-65) -> SignatureError (the signature does not match).
        for c in CASES:
            pkt = bytes.fromhex(c["packet_hex"])
            for i in range(34, len(pkt) - 64):
                with self.subTest(t=c["type"], byte=i):
                    with self.assertRaises(wire_verify.SignatureError):
                        wire_verify.verify_error(_flip(pkt, i), A)

    def test_tamper_signer_key(self):
        # Corruption of the signer's IK (offset 2..33): SignatureError or ParseError.
        for c in CASES:
            pkt = bytes.fromhex(c["packet_hex"])
            for i in (2, 33):
                with self.subTest(t=c["type"], byte=i):
                    with self.assertRaises((wire_verify.SignatureError, wire.ParseError)):
                        wire_verify.verify_error(_flip(pkt, i), A)

    def test_tamper_type_and_version(self):
        for c in CASES:
            pkt = bytes.fromhex(c["packet_hex"])
            for i in (0, 1):
                with self.subTest(t=c["type"], byte=i):
                    with self.assertRaises((wire_verify.SignatureError, wire.ParseError)):
                        wire_verify.verify_error(_flip(pkt, i), A)

    def test_tamper_signature(self):
        for c in CASES:
            pkt = bytes.fromhex(c["packet_hex"])
            for i in (len(pkt) - 64, len(pkt) - 33, len(pkt) - 1):
                with self.subTest(t=c["type"], byte=i):
                    with self.assertRaises(wire_verify.SignatureError):
                        wire_verify.verify_error(_flip(pkt, i), A)

    def test_wrong_length(self):
        for c in CASES:
            pkt = bytes.fromhex(c["packet_hex"])
            for bad in (pkt[:-1], pkt + b"\x00"):
                with self.subTest(t=c["type"], n=len(bad)):
                    with self.assertRaises(wire.ParseError):
                        wire.parse_error(bad)


if __name__ == "__main__":
    unittest.main()
