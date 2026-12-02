"""Test "mnemonic -> master seed" on the official BIP-39 vectors (section 13 of the specification).

Vector file: vectors\\bip39_vectors.json (repository trezor/python-mnemonic),
SHA-256 fa3b937b7cff9c9b8ecd3aa011faeb8d6dd67993174b72326e83f4de8fdb30f8.

Important: the official vectors are computed with the passphrase "TREZOR". The project uses
an empty passphrase; it is not covered by an official vector. For it, below there is
only a regression value (NOT a reference).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_bip39 -v
"""

import hashlib
import json
import os
import unittest

import derive

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "vectors", "bip39_vectors.json")
VECTORS_SHA256 = "fa3b937b7cff9c9b8ecd3aa011faeb8d6dd67993174b72326e83f4de8fdb30f8"

# Regression of our own implementation for the empty passphrase (NOT a reference):
# the first English vector (entropy 00..00, 12 words).
EMPTY_PASSPHRASE_REGRESSION = (
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4",
)


def _load_english():
    with open(VECTORS, "rb") as f:
        raw = f.read()
    import hashlib as _h
    if _h.sha256(raw).hexdigest() != VECTORS_SHA256:
        raise AssertionError("bip39_vectors.json: SHA-256 does not match the record")
    data = json.loads(raw.decode("utf-8"))
    return data["english"]


class Bip39Official(unittest.TestCase):
    def test_file_is_the_recorded_one(self):
        self.assertTrue(os.path.isfile(VECTORS))
        _load_english()  # checks SHA-256

    def test_all_english_vectors_with_trezor_passphrase(self):
        entries = _load_english()
        self.assertEqual(len(entries), 24)
        for i, entry in enumerate(entries):
            entropy, mnemonic, seed_hex, _xprv = entry
            with self.subTest(i=i, words=len(mnemonic.split())):
                self.assertEqual(
                    derive.mnemonic_to_master_seed(mnemonic, "TREZOR").hex(), seed_hex)

    def test_passphrase_changes_the_seed(self):
        entries = _load_english()
        m = entries[0][1]
        self.assertNotEqual(derive.mnemonic_to_master_seed(m, "TREZOR"),
                            derive.mnemonic_to_master_seed(m, ""))

    def test_pbkdf2_formula_matches_manual_call(self):
        """Manual BIP-39 computation without our function: the same result."""
        entries = _load_english()
        m = entries[1][1]
        manual = hashlib.pbkdf2_hmac("sha512", m.encode(), b"mnemonicTREZOR", 2048, 64)
        self.assertEqual(derive.mnemonic_to_master_seed(m, "TREZOR"), manual)

    def test_rejects_empty_mnemonic(self):
        with self.assertRaises(ValueError):
            derive.mnemonic_to_master_seed("   ")
        with self.assertRaises(ValueError):
            derive.mnemonic_to_master_seed(None)


class Bip39EmptyPassphraseRegression(unittest.TestCase):
    """Regression, NOT a reference: empty passphrase (the passphrase the project uses)."""

    def test_empty_passphrase_regression(self):
        mnemonic, seed_hex = EMPTY_PASSPHRASE_REGRESSION
        self.assertEqual(derive.mnemonic_to_master_seed(mnemonic).hex(), seed_hex)


if __name__ == "__main__":
    unittest.main()
