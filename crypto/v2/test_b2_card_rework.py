"""Rework of the card import: a name with spaces, own card, token expiry, cleanup.
Run from crypto/v2: python -m unittest test_b2_card_rework -v
"""

import unittest

import card
import core_entry
import core_ipc
import derive
from test_b2_card_import import (Base, CARD1, CARD2, K1, K2, ONION1, PASSWORD, SALT, SEEDS)

TTL = core_entry.TOKEN_TTL_MS
# the node IK = ik_public of the first seed (SEEDS[0]); we check it through ed25519_lib
import ed25519_lib  # noqa: E402

IK_NODE = ed25519_lib.public_from_seed(SEEDS[0])
# a card with the node's IK (a foreign onion — K1, the IK — the node's)
OWN = card.encode_card(K1.onion_public, IK_NODE)


class Clocked(Base):
    def setUp(self):
        super().setUp()
        self.open_ok()
        self.t = 1_000_000
        self.state.clock = lambda: self.t


class NameTests(Clocked):
    def test_01_blank_names_use_onion(self):
        for name in ("   ", "\t", " \t\n "):
            t = self.prepare(CARD1)["token"]
            self.assertEqual(self.confirm(t, name), {"added": True})
            got = self.state.node.run(lambda s: s.address_book_get(K1.ik_public))
            self.assertEqual(got[1], ONION1)
            self.state.node.run(lambda s: s.address_book_remove(K1.ik_public))
            self.assertEqual(self.book(), [])

    def test_02_padded_name_kept(self):
        t = self.prepare(CARD1)["token"]
        self.assertEqual(self.confirm(t, " Anna "), {"added": True})
        got = self.state.node.run(lambda s: s.address_book_get(K1.ik_public))
        self.assertEqual(got[1], " Anna ")


class OwnCardTests(Clocked):
    def test_03_own_card(self):
        self.assertEqual(self.code("card_import_prepare", card=OWN), "OWN_CARD")
        self.assertEqual(self.book(), [])
        self.assertEqual(len(self.state.card_imports._items), 0)

    def test_04_other_node_card_ok(self):
        self.assertNotEqual(K2.ik_public, IK_NODE)
        r = self.prepare(CARD2)
        self.assertIn("token", r)
        self.assertEqual(len(self.state.card_imports._items), 1)


class TtlTests(Clocked):
    def test_05_expired(self):
        t = self.prepare(CARD1)["token"]
        self.t += TTL
        self.assertEqual(self.code("card_import_confirm", token=t, display_name="A"),
                         "TOKEN_EXPIRED")
        self.assertEqual(self.code("card_import_confirm", token=t, display_name="A"),
                         "BAD_ARG")
        self.assertEqual(self.book(), [])

    def test_06_boundary(self):
        t = self.prepare(CARD1)["token"]
        self.t += TTL - 1
        self.assertEqual(self.confirm(t, "Anna"), {"added": True})
        self.assertEqual(len(self.book()), 1)

    def test_07_purge_on_add(self):
        for _ in range(core_entry.CARD_IMPORT_MAX):
            self.prepare(CARD1)
        self.assertEqual(self.code("card_import_prepare", card=CARD1), "QUEUE_FULL")
        self.t += TTL
        r = self.prepare(CARD1)
        self.assertIn("token", r)
        self.assertEqual(len(self.state.card_imports._items), 1)


class CleanupTests(Clocked):
    def test_08_close_all(self):
        t = self.prepare(CARD1)["token"]
        self.assertEqual(len(self.state.card_imports._items), 1)
        self.state.close_all()
        self.assertEqual(len(self.state.card_imports._items), 0)
        self.open_ok_again()
        self.assertEqual(self.code("card_import_confirm", token=t, display_name="A"),
                         "BAD_ARG")
        self.assertEqual(self.book(), [])

    def open_ok_again(self):
        with self.env():
            self.assertEqual(self.h["open_node"](password=PASSWORD), {})

    def test_09_autoclose(self):
        t = self.prepare(CARD1)["token"]
        self.assertEqual(len(self.state.card_imports._items), 1)
        core_entry._autoclose_node(self.state)
        self.assertEqual(len(self.state.card_imports._items), 0)
        self.assertFalse(self.state.node_open())
        self.open_ok_again()
        self.assertEqual(self.code("card_import_confirm", token=t, display_name="A"),
                         "BAD_ARG")


if __name__ == "__main__":
    unittest.main()
