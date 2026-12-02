"""The contact card of myrtana (card.py): encoding, parsing, the onion address, the check of the IK, the address book.

Run from the folder crypto/v2: python -m unittest test_b2_card -v
Without the network and without tor.exe; the database is fresh in each test (a temporary folder).
"""

import base64
import hashlib
import logging
import os
import tempfile
import unittest

import test_fastsync  # noqa: F401  the test hook synchronous
import card
import derive
import ed25519_strict
import storage
from storage import KeyStore

PASSWORD = "test-node-password-12"
SALT = bytes(range(16))
PREFIX = "myrtana:"
BODY_LEN = 106
MNEMONIC = ("abandon abandon abandon abandon abandon abandon abandon abandon "
            "abandon abandon abandon about")
_KEYS = derive.derive_from_master_seed(derive.mnemonic_to_master_seed(MNEMONIC))
ONION_PUB = _KEYS.onion_public
IK_PUB = _KEYS.ik_public
T0 = 1_794_700_000_000


def _bad_point() -> bytes:
    """32 bytes that are not a canonical code of an Ed25519 point (a search by y)."""
    for y in range(2, 1000):
        data = y.to_bytes(32, "little")
        try:
            ed25519_strict.decode_point(data)
        except ValueError:
            return data
    raise AssertionError("no unsuitable point was found")


def _manual_card(onion_pub: bytes, ik_pub: bytes) -> str:
    """A card assembled by hand per the format, without a check of the points."""
    chk = hashlib.sha3_256(b"myrtana-card-v1" + onion_pub + ik_pub).digest()[:2]
    raw = onion_pub + ik_pub + chk
    return PREFIX + base64.b32encode(raw).decode("ascii").rstrip("=")


class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.texts = []

    def emit(self, record):
        try:
            self.texts.append(record.getMessage())
        except Exception:
            self.texts.append(str(record.msg) + " " + str(record.args))


class CardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "node.sqlite")
        self.store = KeyStore.create(path, PASSWORD, salt=SALT)
        self.addCleanup(self.store.close)

    def test_1_roundtrip(self):
        """encode_card -> decode_card returns the same keys."""
        text = card.encode_card(ONION_PUB, IK_PUB)
        self.assertEqual(card.decode_card(text), (ONION_PUB, IK_PUB))

    def test_2_length_and_prefix(self):
        """The length 8 + 106 = 114, the prefix myrtana:, upper case, without padding."""
        text = card.encode_card(ONION_PUB, IK_PUB)
        self.assertEqual(len(text), len(PREFIX) + BODY_LEN)
        self.assertEqual(len(text), 114)
        self.assertTrue(text.startswith(PREFIX))
        body = text[len(PREFIX):]
        self.assertEqual(body, body.upper())
        self.assertNotIn("=", body)

    def test_3_lowercase_accepted(self):
        """A card in lower case (with the prefix) is parsed."""
        text = card.encode_card(ONION_PUB, IK_PUB).lower()
        self.assertEqual(card.decode_card(text), (ONION_PUB, IK_PUB))

    def test_4_wrong_length(self):
        """A body of 105 and 107 characters: ValueError."""
        text = card.encode_card(ONION_PUB, IK_PUB)
        with self.assertRaises(ValueError):
            card.decode_card(text[:-1])
        with self.assertRaises(ValueError):
            card.decode_card(text + "A")

    def test_5_corrupted_letter(self):
        """One letter is damaged in the middle: ValueError (the checksum)."""
        text = card.encode_card(ONION_PUB, IK_PUB)
        i = len(PREFIX) + BODY_LEN // 2
        repl = "B" if text[i] != "B" else "C"
        bad = text[:i] + repl + text[i + 1:]
        with self.assertRaises(ValueError):
            card.decode_card(bad)

    def test_6_empty_and_no_prefix(self):
        """An empty string and a string without the prefix: ValueError."""
        text = card.encode_card(ONION_PUB, IK_PUB)
        with self.assertRaises(ValueError):
            card.decode_card("")
        with self.assertRaises(ValueError):
            card.decode_card(text[len(PREFIX):])

    def test_7_invalid_point(self):
        """The IK is not a point of Ed25519, the sum is correct: ValueError."""
        bad = _bad_point()
        with self.assertRaises(ValueError):
            ed25519_strict.decode_point(bad)
        with self.assertRaises(ValueError):
            card.decode_card(_manual_card(ONION_PUB, bad))
        with self.assertRaises(ValueError):
            card.decode_card(_manual_card(bad, IK_PUB))
        # the manual assembly is correct: on good keys it matches encode_card
        self.assertEqual(_manual_card(ONION_PUB, IK_PUB), card.encode_card(ONION_PUB, IK_PUB))

    def test_8_error_has_no_card_echo(self):
        """The error message contains no pieces of the entered card."""
        text = card.encode_card(ONION_PUB, IK_PUB)
        i = len(PREFIX) + BODY_LEN // 2
        repl = "B" if text[i] != "B" else "C"
        bad = text[:i] + repl + text[i + 1:]
        with self.assertRaises(ValueError) as cm:
            card.decode_card(bad)
        msg = str(cm.exception)
        self.assertNotIn(bad, msg)
        body = bad[len(PREFIX):]
        for start in range(0, len(body) - 10 + 1, 5):
            self.assertNotIn(body[start:start + 10], msg)
            self.assertNotIn(body[start:start + 10].lower(), msg)

    def test_9_onion_address(self):
        """onion_address_from_pubkey: 62 characters, the suffix .onion."""
        addr = card.onion_address_from_pubkey(ONION_PUB)
        self.assertEqual(len(addr), 62)
        self.assertTrue(addr.endswith(".onion"))
        self.assertEqual(addr, derive.onion_address(ONION_PUB))

    def test_10_verify_against_card(self):
        """Equal IKs: True; a difference in one byte: False; without exceptions."""
        self.assertIs(card.verify_against_card(IK_PUB, IK_PUB), True)
        other = bytearray(IK_PUB)
        other[7] ^= 1
        self.assertIs(card.verify_against_card(IK_PUB, bytes(other)), False)
        self.assertIs(card.verify_against_card(IK_PUB, IK_PUB[:-1]), False)
        self.assertIs(card.verify_against_card(IK_PUB, b""), False)

    def test_11_import_into_address_book(self):
        """The import of a card into the address book: has and list see the contact."""
        ik, onion = card.decode_card(card.encode_card(ONION_PUB, IK_PUB))
        addr = card.onion_address_from_pubkey(onion)
        self.assertFalse(self.store.address_book_has(ik))
        self.store.address_book_add(ik, addr, "Test", T0)
        self.assertTrue(self.store.address_book_has(ik))
        rows = self.store.address_book_list()
        self.assertTrue(any(r[0] == ik and r[2] == "Test" for r in rows))

    def test_12_conflict_keeps_row(self):
        """A repeat of the same IK: KeyExistsError, the row does not change."""
        addr = card.onion_address_from_pubkey(ONION_PUB)
        self.store.address_book_add(IK_PUB, addr, "Test", T0)
        with self.assertRaises(storage.KeyExistsError):
            self.store.address_book_add(IK_PUB, addr, "Other name", T0 + 1)
        rows = self.store.address_book_list()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][2], "Test")
        self.assertEqual(rows[0][3], T0)

    def test_13_log_has_no_secrets(self):
        """In the log (DEBUG) there is no IK in hex, no card and no onion address."""
        handler = _ListHandler()
        root = logging.getLogger()
        old_level = root.level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        self.addCleanup(root.setLevel, old_level)
        self.addCleanup(root.removeHandler, handler)

        text = card.encode_card(ONION_PUB, IK_PUB)
        addr = card.onion_address_from_pubkey(ONION_PUB)
        ik, onion = card.decode_card(text)
        self.store.address_book_add(ik, addr, "Test", T0)
        self.store.address_book_has(ik)
        card.verify_against_card(ik, IK_PUB)
        i = len(PREFIX) + BODY_LEN // 2
        repl = "B" if text[i] != "B" else "C"
        bad = text[:i] + repl + text[i + 1:]
        for src in (bad, text[:-1], "", _manual_card(ONION_PUB, _bad_point())):
            with self.assertRaises(ValueError):
                card.decode_card(src)
        with self.assertRaises(storage.KeyExistsError):
            self.store.address_book_add(ik, addr, "Test", T0)

        joined = "\n".join(handler.texts).lower()
        self.assertNotIn(IK_PUB.hex(), joined)
        self.assertNotIn(ONION_PUB.hex(), joined)
        self.assertNotIn(text.lower(), joined)
        self.assertNotIn(text[len(PREFIX):].lower(), joined)
        self.assertNotIn(bad.lower(), joined)
        self.assertNotIn(addr.lower(), joined)
        self.assertNotIn(addr.lower()[:-len(".onion")], joined)


if __name__ == "__main__":
    unittest.main()
