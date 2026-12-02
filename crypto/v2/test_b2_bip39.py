"""Packet D, step B: BIP-39 (bip39.py). The dictionary and the official English vectors.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_bip39 -v
"""

import hashlib
import json
import os
import unittest

import bip39
import derive

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS_FILE = os.path.join(HERE, "vectors", "bip39_vectors.json")
EXPECTED_SHA = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
PASSPHRASE = "TREZOR"


def _load_vectors():
    with open(VECTORS_FILE, encoding="utf-8") as f:
        return json.load(f)["english"]


class WordlistFileTests(unittest.TestCase):
    def test_file_hash_and_shape(self):
        """The dictionary file: it is there, the hash is correct, 2048 unique words in lower case."""
        path = bip39.WORDLIST_FILE
        self.assertTrue(os.path.isfile(path))
        with open(path, "rb") as f:
            raw = f.read()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), EXPECTED_SHA)
        self.assertEqual(bip39.WORDLIST_SHA256, EXPECTED_SHA)
        words = raw.decode("utf-8").split()
        self.assertEqual(len(words), 2048)
        self.assertEqual(len(set(words)), 2048)
        for w in words:
            self.assertEqual(w, w.lower())
            self.assertEqual(w, w.strip())
            self.assertNotIn(" ", w)

    def test_load_wordlist(self):
        """load_wordlist(): a tuple of 2048 words, abandon ... zoo."""
        wl = bip39.load_wordlist()
        self.assertIsInstance(wl, tuple)
        self.assertEqual(len(wl), 2048)
        self.assertEqual(wl[0], "abandon")
        self.assertEqual(wl[-1], "zoo")


class OfficialVectorTests(unittest.TestCase):
    def test_vectors_roundtrip(self):
        """All 24 official vectors: entropy <-> mnemonic."""
        vectors = _load_vectors()
        self.assertEqual(len(vectors), 24)
        for i, rec in enumerate(vectors):
            with self.subTest(i=i):
                ent = bytes.fromhex(rec[0])
                self.assertEqual(bip39.entropy_to_mnemonic(ent), rec[1])
                self.assertEqual(bip39.mnemonic_to_entropy(rec[1]), ent)

    def test_master_seed_trezor(self):
        """Entry 0: the master seed with the passphrase TREZOR matches the vector."""
        rec = _load_vectors()[0]
        seed = derive.mnemonic_to_master_seed(rec[1], PASSPHRASE)
        self.assertEqual(seed.hex(), rec[2])


class InvalidInputTests(unittest.TestCase):
    def setUp(self):
        self.rec = _load_vectors()[0]
        self.words = self.rec[1].split()

    def test_bad_checksum(self):
        """Replacing the last word breaks the checksum -> ValueError."""
        wl = bip39.load_wordlist()
        orig = bytes.fromhex(self.rec[0])
        bad_word = "abandon"
        self.assertNotEqual(self.words[-1], bad_word)
        bad = " ".join(self.words[:-1] + [bad_word])
        # we make sure the result will not return the original entropy
        self.assertIn(bad_word, wl)
        with self.assertRaises(ValueError) as cm:
            bip39.mnemonic_to_entropy(bad)
        self.assertNotEqual(bad, self.rec[1])
        self.assertNotIn(bad, str(cm.exception))
        self.assertNotEqual(orig, b"")

    def test_unknown_word(self):
        """An unknown word -> ValueError; the word does not get into the message."""
        m = " ".join(self.words[:-1] + ["qwerty"])
        with self.assertRaises(ValueError) as cm:
            bip39.mnemonic_to_entropy(m)
        self.assertNotIn("qwerty", str(cm.exception))
        self.assertNotIn(m, str(cm.exception))

    def test_wrong_word_count(self):
        """11 words -> ValueError."""
        with self.assertRaises(ValueError):
            bip39.mnemonic_to_entropy(" ".join(self.words[:11]))

    def test_entropy_bad_length(self):
        """entropy_to_mnemonic: 15 and 33 bytes -> ValueError."""
        for n in (15, 33):
            with self.subTest(n=n):
                with self.assertRaises(ValueError):
                    bip39.entropy_to_mnemonic(bytes(n))


class NormalizationTests(unittest.TestCase):
    def setUp(self):
        rec = _load_vectors()[0]
        self.ent = bytes.fromhex(rec[0])
        self.mn = rec[1]

    def test_extra_spaces(self):
        """Extra spaces at the ends and between the words are allowed."""
        m = "  " + self.mn.replace(" ", "   ") + "  "
        self.assertEqual(bip39.mnemonic_to_entropy(m), self.ent)

    def test_uppercase_rejected(self):
        """Capital letters are not normalized: the dictionary is in lower case; a word outside the dictionary — ValueError."""
        m = "  " + self.mn.upper() + " "
        with self.assertRaises(ValueError):
            bip39.mnemonic_to_entropy(m)


class GenerateTests(unittest.TestCase):
    def test_generate_12(self):
        """generate_mnemonic(12): 12 words from the dictionary; the parsing passes."""
        wl = set(bip39.load_wordlist())
        m = bip39.generate_mnemonic(12)
        words = m.split()
        self.assertEqual(len(words), 12)
        self.assertTrue(all(w in wl for w in words))
        self.assertEqual(len(bip39.mnemonic_to_entropy(m)), 16)

    def test_generate_24(self):
        """generate_mnemonic(24): 24 words; the parsing passes."""
        m = bip39.generate_mnemonic(24)
        self.assertEqual(len(m.split()), 24)
        self.assertEqual(len(bip39.mnemonic_to_entropy(m)), 32)

    def test_generate_distinct(self):
        """Two generations differ."""
        self.assertNotEqual(bip39.generate_mnemonic(12), bip39.generate_mnemonic(12))

    def test_default_is_12(self):
        """By default 12 words."""
        self.assertEqual(len(bip39.generate_mnemonic().split()), 12)


class ErrorLeakTests(unittest.TestCase):
    def test_no_mnemonic_in_errors(self):
        """The error messages do not contain the entered mnemonic."""
        words = _load_vectors()[0][1].split()
        bad_sum = " ".join(words[:-1] + ["abandon"])
        bad_word = " ".join(words[:-1] + ["zzzunknown"])
        for m, token in ((bad_sum, bad_sum), (bad_word, "zzzunknown")):
            with self.subTest(token=token):
                with self.assertRaises(ValueError) as cm:
                    bip39.mnemonic_to_entropy(m)
                self.assertNotIn(token, str(cm.exception))
                self.assertNotIn(m, str(cm.exception))


if __name__ == "__main__":
    unittest.main()
