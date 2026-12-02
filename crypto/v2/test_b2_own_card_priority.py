"""Priority of OWN_CARD over book conflicts: our own pair, already written into the book, gives OWN_CARD.
Run from crypto/v2: python -m unittest test_b2_own_card_priority -v
"""

import unittest

import card
import core_entry
from test_b2_card_import import Base, K1, ONION1, SEEDS
import ed25519_lib

IK_NODE = ed25519_lib.public_from_seed(SEEDS[0])
OWN = card.encode_card(K1.onion_public, IK_NODE)


class OwnCardPriorityTests(Base):
    def setUp(self):
        super().setUp()
        self.open_ok()
        self.t = 1_000_000
        self.state.clock = lambda: self.t

    def test_own_pair_already_in_book_gives_own_card(self):
        # Our own pair (the node IK + onion K1) is already written into the book: before the fix it gave CONTACT_EXISTS.
        self.state.node.run(
            lambda s: s.address_book_add(IK_NODE, ONION1, "own", 1))
        before = self.book()
        self.assertEqual(len(before), 1)
        self.assertEqual(self.code("card_import_prepare", card=OWN), "OWN_CARD")
        self.assertEqual(self.book(), before)
        self.assertEqual(len(self.state.card_imports._items), 0)


if __name__ == "__main__":
    unittest.main()
