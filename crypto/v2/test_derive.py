"""Tests of the derivation from the master seed of the mnemonic (section 13 of the specification).

Run from crypto\\v2:  python -m unittest test_derive -v

The check against the reference:
  * HKDF — RFC 5869 vectors (appendix A, cases 1 and 3);
  * the key and the address of Tor v3 — a regression of our own implementation (REGRESSION, not a reference);
    tor.exe is not run;
  * the official Tor v3 address from the Tor tests (vectors\\test_hs_common.c, test_build_address)
    and the script vectors\\hs_build_address.py (run with -I). The expected values are taken from the files.

Restored 2026-11-15 after an accidental deletion: the expected
values are taken from the earlier version of the module (the bytecode of 22:50), the checks are written again.
"""

import hashlib
import hmac
import os
import re
import subprocess
import sys
import tempfile
import unittest

import derive
import ed25519_strict as ed

HERE = os.path.dirname(os.path.abspath(__file__))
TOR_TEST_C = os.path.join(HERE, "vectors", "test_hs_common.c")
BUILD_SCRIPT = os.path.join(HERE, "vectors", "hs_build_address.py")
TOR_TEST_C_SHA256 = "881dcf675fff70135de671618bad17db42574a5b958bfa12581c452644b4bd16"
BUILD_SCRIPT_SHA256 = "f4065d8a72c4ed86d723cf80672bdad0338430acbad265182a4a8f0faaaabd68"

MASTER_SEEDS = [bytes([i]) * 32 for i in range(4)] + [b"myrtana test master seed", bytes(range(64))]

# The regression values of our own implementation (NOT a reference). Earlier checked against
# a local tor 0.4.9.15 (that test is no longer part of the suite).
REGRESSION = {
    bytes(32): ("bbe9d16323749a3cd278be6626b5fc26ae96008e80e314888c627c26aaefee3c",
                "qnoaxndcgogtgh3meln2odtki7n45p3p2hafxr3db2jfbt3trxj6idad.onion"),
    b"\x01" * 32: ("b5bed206b92882e48b0a999915f002d1256e97ab0ba4c062eadd0209489d6935",
                   "bihv7hkesajjzaoatbx33mg3444i4dpewldgxa73idan644e4ripwiqd.onion"),
}

# Well-known public v3 addresses (the Tor Project, DuckDuckGo). Not official
# test vectors: they check only the encoding and the checksum of the address.
PUBLIC_ADDRESSES = [
    "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion",
    "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
]

# RFC 5869, appendix A.1 (case 1) and A.3 (case 3, the empty salt and info).
RFC_IKM = b"\x0b" * 22
RFC1_SALT = bytes(range(0x00, 0x0d))
RFC1_INFO = bytes(range(0xf0, 0xfa))
RFC1_PRK = "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
RFC1_OKM = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
RFC3_PRK = "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
RFC3_OKM = "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"


class HkdfRfc5869(unittest.TestCase):
    def test_case_1(self):
        prk = derive.hkdf_extract(RFC1_SALT, RFC_IKM)
        self.assertEqual(prk.hex(), RFC1_PRK)
        self.assertEqual(derive.hkdf_expand(prk, RFC1_INFO, 42).hex(), RFC1_OKM)

    def test_case_3_empty_salt_and_info(self):
        prk = derive.hkdf_extract(b"", RFC_IKM)
        self.assertEqual(prk.hex(), RFC3_PRK)
        self.assertEqual(derive.hkdf_expand(prk, b"", 42).hex(), RFC3_OKM)

    def test_length_limits(self):
        prk = derive.hkdf_extract(b"s", b"k")
        with self.assertRaises(ValueError):
            derive.hkdf_expand(prk, b"", 0)
        with self.assertRaises(ValueError):
            derive.hkdf_expand(prk, b"", 255 * 32 + 1)
        self.assertEqual(len(derive.hkdf_expand(prk, b"", 255 * 32)), 255 * 32)


class Derivation(unittest.TestCase):
    def test_labels_are_the_approved_constants(self):
        self.assertEqual(derive.SALT_MNEMONIC_ROOT, b"myrtana-v2-mnemonic-root")
        self.assertEqual(derive.INFO_IDENTITY_KEY, b"myrtana-v2-identity-key-v1")
        self.assertEqual(derive.INFO_TOR_ONION, b"myrtana-v2-tor-onion-v3-v1")

    def test_seeds_follow_the_spec_formula(self):
        """A manual computation by the formula of section 13 (HKDF-Extract + T(1) = HMAC(PRK, info || 0x01))."""
        for ms in MASTER_SEEDS:
            with self.subTest(ms.hex()):
                prk = hmac.new(b"myrtana-v2-mnemonic-root", ms, hashlib.sha256).digest()
                ik = hmac.new(prk, b"myrtana-v2-identity-key-v1\x01", hashlib.sha256).digest()
                onion = hmac.new(prk, b"myrtana-v2-tor-onion-v3-v1\x01", hashlib.sha256).digest()
                self.assertEqual(derive.derive_seeds(ms), (ik, onion))

    def test_expanded_key_clamping_and_public_key(self):
        for ms in MASTER_SEEDS:
            with self.subTest(ms.hex()):
                k = derive.derive_from_master_seed(ms)
                e = k.onion_expanded_secret
                self.assertEqual(len(e), 64)
                self.assertEqual(e[0] & 0x07, 0)          # h[0] &= 248
                self.assertEqual(e[31] & 0x80, 0)         # h[31] &= 127
                self.assertEqual(e[31] & 0x40, 0x40)      # h[31] |= 64
                self.assertEqual(k.onion_public, ed.public_from_scalar(e[:32]))

    def test_domain_separation_and_determinism(self):
        for ms in MASTER_SEEDS:
            with self.subTest(ms.hex()):
                a = derive.derive_from_master_seed(ms)
                b = derive.derive_from_master_seed(ms)
                self.assertEqual(a, b)
                self.assertNotEqual(a.ik_seed, a.onion_seed)

    def test_ik_signs_and_verifies_strictly(self):
        k = derive.derive_from_master_seed(MASTER_SEEDS[4])
        msg = b"myrtana identity check"
        sig = ed.sign(k.ik_seed, msg)
        ed.check_signature(k.ik_public, msg, sig)  # does not raise
        with self.assertRaises(ed.Ed25519Error):
            ed.check_signature(k.ik_public, msg + b"!", sig)

    def test_rejects_empty_master_seed(self):
        with self.assertRaises(ValueError):
            derive.derive_seeds(b"")
        with self.assertRaises(ValueError):
            derive.derive_seeds("not bytes")

    def test_repr_hides_secrets(self):
        k = derive.derive_from_master_seed(MASTER_SEEDS[0])
        r = repr(k)
        self.assertIn(k.ik_public.hex(), r)
        self.assertIn(k.onion_address, r)
        self.assertNotIn(k.ik_seed.hex(), r)
        self.assertNotIn(k.onion_seed.hex(), r)
        self.assertNotIn(k.onion_expanded_secret.hex(), r)

    def test_regression_values(self):
        """A regression of our own implementation: NOT a reference. The values — see the comment at REGRESSION."""
        for ms, (pub_hex, addr) in REGRESSION.items():
            with self.subTest(ms.hex()):
                k = derive.derive_from_master_seed(ms)
                self.assertEqual(k.onion_address, addr)
                self.assertEqual(k.ik_public.hex(), pub_hex)  # the first field of REGRESSION — the IK (ik_public)


class OnionAddress(unittest.TestCase):
    def test_format(self):
        pattern = re.compile(r"^[a-z2-7]{56}\.onion$")
        for ms in MASTER_SEEDS:
            with self.subTest(ms.hex()):
                self.assertRegex(derive.derive_from_master_seed(ms).onion_address, pattern)
        for addr in PUBLIC_ADDRESSES:
            self.assertRegex(addr, pattern)

    def test_checksum_formula(self):
        pk = derive.derive_from_master_seed(MASTER_SEEDS[0]).onion_public
        expected = hashlib.sha3_256(b".onion checksum" + pk + b"\x03").digest()[:2]
        self.assertEqual(derive.onion_checksum(pk), expected)

    def test_roundtrip_and_rejections(self):
        for ms in MASTER_SEEDS:
            with self.subTest(ms.hex()):
                pk = derive.derive_from_master_seed(ms).onion_public
                addr = derive.onion_address(pk)
                self.assertEqual(derive.onion_pubkey_from_address(addr), pk)
        zero_pk = bytes(32)
        self.assertEqual(derive.onion_pubkey_from_address(derive.onion_address(zero_pk)), zero_pk)
        good = derive.onion_address(zero_pk)
        # A damaged checksum: we change the last character of the body of the address to another valid one.
        body = good[:-len(".onion")]
        flipped = body[:-1] + ("b" if body[-1] != "b" else "c")
        bad_cases = [
            good.upper(),                       # a non-canonical record
            flipped + ".onion",                 # the checksum
            good[:-len(".onion")],              # no suffix
            body + ".onio",                     # a wrong suffix
            "a" * 55 + ".onion",                # a short body
        ]
        for bad in bad_cases:
            with self.subTest(bad):
                with self.assertRaises(ValueError):
                    derive.onion_pubkey_from_address(bad)
        with self.assertRaises(ValueError):
            derive.onion_address(b"\x00" * 31)

    def test_known_public_addresses_checksum(self):
        """An auxiliary check of the encoding on real addresses; not reference vectors."""
        for addr in PUBLIC_ADDRESSES:
            with self.subTest(addr):
                self.assertEqual(derive.onion_address(derive.onion_pubkey_from_address(addr)), addr)


class TorReference(unittest.TestCase):
    """The official Tor v3 address from the Tor tests (vectors\test_hs_common.c, test_build_address)
    and the script hs_build_address.py. The expected address is taken from the file, not from memory."""

    def test_official_address_vector_from_tor_tests(self):
        self.assertEqual(hashlib.sha256(open(TOR_TEST_C, "rb").read()).hexdigest(), TOR_TEST_C_SHA256)
        self.assertEqual(hashlib.sha256(open(BUILD_SCRIPT, "rb").read()).hexdigest(), BUILD_SCRIPT_SHA256)
        with open(TOR_TEST_C, "r", encoding="utf-8") as f:
            src = f.read()
        start = src.index("test_build_address(void *arg)")
        body = src[start:start + 2500]
        m_pk = re.search(r'pubkey_hex\[\]\s*=\s*"([0-9a-f]{64})"', body)
        m_addr = re.search(r'test_addr\s*=\s*"([a-z2-7]{56})"', body)
        self.assertIsNotNone(m_pk, "pubkey_hex not found in test_hs_common.c")
        self.assertIsNotNone(m_addr, "test_addr not found in test_hs_common.c")
        pub = bytes.fromhex(m_pk.group(1))
        expected = m_addr.group(1)  # without the suffix .onion, as the script prints it
        self.assertEqual(derive.onion_address(pub), expected + ".onion")
        out = subprocess.run(
            [sys.executable, "-I", BUILD_SCRIPT], cwd=tempfile.gettempdir(),
            capture_output=True, text=True, check=True, timeout=60).stdout.strip()
        self.assertEqual(out, expected)

if __name__ == "__main__":
    unittest.main()
