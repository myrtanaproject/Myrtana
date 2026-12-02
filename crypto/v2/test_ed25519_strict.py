"""Tests of strict Ed25519 verification (items 1.7 and 17.4 of the specification).

Run from crypto\\v2:  python -m unittest test_ed25519_strict -v
"""

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest

import ed25519_strict as ed
import gen_negative_vectors as gen

# RFC 8032, section 7.1: (secret seed, public key, message, signature).
RFC8032 = [
    ("TEST 1",
     "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
     "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("TEST 2",
     "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
     "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("TEST 3",
     "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
     "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    ("TEST SHA(abc)",
     "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
     "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
     hashlib.sha512(b"abc").hexdigest(),
     "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
     "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"),
]

# Canonical encodings of the eight points of small order (a well-known list).
SMALL_ORDER = {
    "0100000000000000000000000000000000000000000000000000000000000000": 1,
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": 2,
    "0000000000000000000000000000000000000000000000000000000000000000": 4,
    "0000000000000000000000000000000000000000000000000000000000000080": 4,
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05": 8,
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85": 8,
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a": 8,
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa": 8,
}


def _find_openssl():
    for cand in (os.environ.get("MYRTANA_OPENSSL"), shutil.which("openssl"),
                 r"C:\Program Files\Git\usr\bin\openssl.exe",
                 r"C:\Program Files\Git\mingw64\bin\openssl.exe"):
        if cand and os.path.isfile(cand):
            return cand
    return None


class Rfc8032Vectors(unittest.TestCase):
    def test_public_key_from_seed(self):
        for name, sk, pk, _, _ in RFC8032:
            with self.subTest(name):
                self.assertEqual(ed.public_from_seed(bytes.fromhex(sk)).hex(), pk)

    def test_sign_matches(self):
        for name, sk, _, msg, sig in RFC8032:
            with self.subTest(name):
                self.assertEqual(ed.sign(bytes.fromhex(sk), bytes.fromhex(msg)).hex(), sig)

    def test_strict_verify_accepts(self):
        for name, _, pk, msg, sig in RFC8032:
            with self.subTest(name):
                ed.check_signature(bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig))
                self.assertTrue(ed.verify_strict(bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)))

    def test_rejects_wrong_message_key_and_bitflips(self):
        _, _, pk, msg, sig = RFC8032[2]
        pk, msg, sig = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
        self.assertFalse(ed.verify_strict(pk, msg + b"\x00", sig))
        self.assertFalse(ed.verify_strict(bytes.fromhex(RFC8032[0][2]), msg, sig))
        for i in range(64):
            bad = bytearray(sig)
            bad[i] ^= 0x01
            self.assertFalse(ed.verify_strict(pk, msg, bytes(bad)), f"signature byte {i}")
        for i in range(32):
            bad = bytearray(pk)
            bad[i] ^= 0x01
            self.assertFalse(ed.verify_strict(bad, msg, sig), f"key byte {i}")

    def test_bad_lengths(self):
        _, _, pk, msg, sig = RFC8032[0]
        pk, msg, sig = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
        for p, s in ((pk[:31], sig), (pk + b"\x00", sig), (pk, sig[:63]), (pk, sig + b"\x00"), (b"", b"")):
            with self.assertRaises(ed.Ed25519Error) as cm:
                ed.check_signature(p, msg, s)
            self.assertEqual(cm.exception.reason, ed.R_BAD_LENGTH)


class CurveConstants(unittest.TestCase):
    def test_base_point_and_order(self):
        self.assertEqual(ed.encode_point(ed._B).hex(), "58" + "66" * 31)
        self.assertTrue(ed._eq(ed._mul(ed.L, ed._B), ed._IDENTITY))
        self.assertFalse(ed.is_small_order(ed._B))

    def test_small_order_list(self):
        computed = {ed.encode_point(t).hex() for t in gen.torsion_points()}
        self.assertEqual(computed, set(SMALL_ORDER))
        for enc, order in SMALL_ORDER.items():
            with self.subTest(enc):
                pt = ed.decode_point(bytes.fromhex(enc))
                self.assertTrue(ed.is_small_order(pt))
                self.assertTrue(ed._eq(ed._mul(order, pt), ed._IDENTITY))
                if order > 1:
                    self.assertFalse(ed._eq(ed._mul(order // 2, pt), ed._IDENTITY))
                with self.assertRaises(ed.Ed25519Error) as cm:
                    ed.check_public_key(bytes.fromhex(enc))
                self.assertEqual(cm.exception.reason, ed.R_A_SMALL_ORDER)

    def test_decode_rejects_noncanonical_y(self):
        for k in range(19):  # y = p + k, all 19 non-canonical values of y, both signs
            for sign in (0, 1):
                enc = ((ed.P + k) | (sign << 255)).to_bytes(32, "little")
                with self.subTest(k=k, sign=sign):
                    with self.assertRaises(ed.Ed25519Error):
                        ed.decode_point(enc)

    def test_decode_rejects_negative_zero_x(self):
        for y in (1, ed.P - 1):
            with self.assertRaises(ed.Ed25519Error) as cm:
                ed.decode_point((y | (1 << 255)).to_bytes(32, "little"))
            self.assertEqual(str(cm.exception), "point_noncanonical")

    def test_encode_decode_roundtrip(self):
        for i in range(1, 20):
            enc = ed.encode_point(ed._mul(i * 0x1234567 + 1, ed._B))
            self.assertEqual(ed.encode_point(ed.decode_point(enc)), enc)

    def test_check_public_key_accepts_valid(self):
        for _, _, pk, _, _ in RFC8032:
            ed.check_public_key(bytes.fromhex(pk))


class NegativeVectors(unittest.TestCase):
    """Item 17.4: non-canonical R and A, small order, S >= L."""

    @classmethod
    def setUpClass(cls):
        with open(gen.VECTORS_FILE, "r", encoding="ascii") as f:
            cls.text = f.read()
        cls.vectors = json.loads(cls.text)

    def _run_class(self, cls_name, min_count, min_forgeries):
        chosen = [v for v in self.vectors if v["class"] == cls_name]
        self.assertGreaterEqual(len(chosen), min_count)
        self.assertGreaterEqual(sum(v["lenient_accepts"] for v in chosen), min_forgeries)
        for v in chosen:
            with self.subTest(v["name"]):
                pub, msg, sig = (bytes.fromhex(v[k]) for k in ("public", "message", "signature"))
                self.assertFalse(ed.verify_strict(pub, msg, sig))
                with self.assertRaises(ed.Ed25519Error) as cm:
                    ed.check_signature(pub, msg, sig)
                self.assertEqual(cm.exception.reason, v["reason"])
                # the flag in the file matches the behavior of the non-strict check
                self.assertEqual(gen.lenient_verify(pub, msg, sig), v["lenient_accepts"])

    def test_file_matches_generator(self):
        self.assertEqual(self.text, gen.render())

    def test_names_unique(self):
        names = [v["name"] for v in self.vectors]
        self.assertEqual(len(names), len(set(names)))

    def test_S_not_less_than_L(self):
        self._run_class("S_range", 6, 4)

    def test_noncanonical_A(self):
        self._run_class("A_noncanonical", 16, 6)

    def test_noncanonical_R(self):
        self._run_class("R_noncanonical", 16, 6)

    def test_small_order_A(self):
        self._run_class("A_small_order", 8, 8)
        self.assertEqual({v["public"] for v in self.vectors if v["class"] == "A_small_order"}, set(SMALL_ORDER))

    def test_small_order_R(self):
        self._run_class("R_small_order", 9, 9)
        self.assertEqual({v["signature"][:64] for v in self.vectors if v["class"] == "R_small_order"},
                         set(SMALL_ORDER))

    def test_not_on_curve(self):
        self._run_class("not_on_curve", 2, 0)

    def test_S_boundary(self):
        """S = L - 1 is allowed by range (rejection is by the equation), S = L is not."""
        _, _, pk, msg, sig = RFC8032[0]
        pk, msg, sig = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
        for s, reason in ((ed.L - 1, ed.R_BAD_SIGNATURE), (ed.L, ed.R_S_RANGE), (ed.L + 1, ed.R_S_RANGE)):
            with self.assertRaises(ed.Ed25519Error) as cm:
                ed.check_signature(pk, msg, sig[:32] + s.to_bytes(32, "little"))
            self.assertEqual(cm.exception.reason, reason)

    def test_lenient_verifier_accepts_valid_signatures(self):
        """Control of the test tool: the non-strict check is correct on the RFC vectors."""
        for name, _, pk, msg, sig in RFC8032:
            with self.subTest(name):
                self.assertTrue(gen.lenient_verify(bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)))
        _, _, pk, msg, sig = RFC8032[1]
        self.assertFalse(gen.lenient_verify(bytes.fromhex(pk), b"x", bytes.fromhex(sig)))


class OpenSslCrossCheck(unittest.TestCase):
    """Independent implementation (OpenSSL CLI): the public key and signature from the seed."""

    def test_public_key_and_signature(self):
        openssl = _find_openssl()
        if openssl is None:
            self.fail("openssl not found; cross-check with the independent implementation not done")
        seeds = [bytes.fromhex(v[1]) for v in RFC8032]
        seeds += [hashlib.sha256(b"myrtana-openssl-cross-check-%d" % i).digest() for i in range(4)]
        with tempfile.TemporaryDirectory() as d:
            key, msgf, sigf = (os.path.join(d, n) for n in ("key.der", "msg.bin", "sig.bin"))
            for i, seed in enumerate(seeds):
                with self.subTest(i):
                    msg = b"myrtana cross-check " + bytes([i]) * i
                    with open(key, "wb") as f:  # PKCS#8 (RFC 8410)
                        f.write(bytes.fromhex("302e020100300506032b657004220420") + seed)
                    with open(msgf, "wb") as f:
                        f.write(msg)
                    pub = subprocess.run([openssl, "pkey", "-inform", "DER", "-in", key, "-pubout",
                                          "-outform", "DER"], capture_output=True, check=True).stdout
                    self.assertEqual(len(pub), 44)
                    self.assertEqual(pub[-32:], ed.public_from_seed(seed))
                    subprocess.run([openssl, "pkeyutl", "-sign", "-inkey", key, "-keyform", "DER", "-rawin",
                                    "-in", msgf, "-out", sigf], capture_output=True, check=True)
                    with open(sigf, "rb") as f:
                        sig = f.read()
                    self.assertEqual(sig, ed.sign(seed, msg))
                    ed.check_signature(pub[-32:], msg, sig)


if __name__ == "__main__":
    unittest.main()
