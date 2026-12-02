"""Pre-audit I2: an imported IK of small order is rejected (contact card and contacts file) with a
constant error text that carries no values.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -B -m unittest test_ik_small_order -v
"""

import unittest

import card
import contacts_file
import derive
import ed25519_strict

# Encodings of points of small order ([8]P = neutral): order 1, 2 and 4.
SMALL_ORDER = [
    bytes([1]) + bytes(31),                                  # the neutral element (y = 1)
    bytes([0xEC]) + b"\xff" * 30 + bytes([0x7F]),            # y = -1, order 2
    bytes(32),                                               # y = 0, order 4
    bytes(31) + bytes([0x80]),                               # y = 0, x negative, order 4
]
ONION = ed25519_strict.public_from_seed(b"\x01" * 32)
GOOD_IK = ed25519_strict.public_from_seed(b"\x02" * 32)
ONION_TEXT = derive.onion_address(ONION)


class Fixtures(unittest.TestCase):
    def test_points_are_small_order(self):
        for p in SMALL_ORDER:
            self.assertTrue(ed25519_strict.is_small_order(ed25519_strict.decode_point(p)))


class CardSmallOrder(unittest.TestCase):
    def test_good_card_accepted(self):
        self.assertEqual(card.decode_card(card.encode_card(ONION, GOOD_IK)), (ONION, GOOD_IK))

    def test_small_order_ik_rejected(self):
        for p in SMALL_ORDER:
            text = card.encode_card(ONION, p)
            with self.assertRaises(ValueError) as cm:
                card.decode_card(text)
            msg = str(cm.exception)
            self.assertEqual(msg, card._ERR_CARD_IK)
            self.assertNotIn(p.hex(), msg)
            self.assertNotIn(text[len(card.CARD_PREFIX):], msg.upper())
            self.assertIsNone(cm.exception.__cause__)


class ContactsFileSmallOrder(unittest.TestCase):
    def test_good_entry_accepted(self):
        ik, onion, name = contacts_file._check_entry(GOOD_IK, ONION_TEXT, "Alice")
        self.assertEqual(ik, GOOD_IK)

    def test_small_order_entry_rejected(self):
        for p in SMALL_ORDER:
            with self.assertRaises(ValueError) as cm:
                contacts_file._check_entry(p, ONION_TEXT, "Alice")
            self.assertNotIn(p.hex(), str(cm.exception))
            self.assertIsNone(cm.exception.__cause__)

    def test_small_order_in_file_plaintext_is_bad_file(self):
        good = contacts_file._pack([(GOOD_IK, ONION_TEXT, "Alice")])
        bad = bytearray(good)
        bad[4:4 + 32] = SMALL_ORDER[0]
        self.assertEqual(len(contacts_file._unpack(good)), 1)
        with self.assertRaises(Exception) as cm:
            contacts_file._unpack(bytes(bad))
        self.assertEqual(getattr(cm.exception, "code", None), contacts_file.BAD_FILE)
        self.assertNotIn(SMALL_ORDER[0].hex(), str(cm.exception))


if __name__ == "__main__":
    unittest.main()
