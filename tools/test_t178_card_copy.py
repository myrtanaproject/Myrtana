"""Tests for the key filter of the read-only card field (pure function, no Tk).

Run from tools:  python -B -m unittest test_t178_card_copy
"""

import unittest

import myrtana_app as A  # puts the crypto\v2 folder on sys.path
import ui_card

CTRL = ui_card._CONTROL_MASK
VK_C = ui_card._VK_C
VK_A = ui_card._VK_A
VK_INSERT = ui_card._VK_INSERT
ON_WINDOWS = ui_card._USE_VK
SHIFT = 0x0001


def act(keysym, keycode=0, state=0):
    return ui_card.card_key_action(keysym, keycode, state)


class CardKeyActionTests(unittest.TestCase):
    def test_ctrl_c_copies(self):
        self.assertEqual(act("c", VK_C, CTRL), "copy")
        self.assertEqual(act("C", VK_C, CTRL), "copy")

    def test_ctrl_insert_copies(self):
        self.assertEqual(act("Insert", VK_INSERT, CTRL), "copy")

    def test_ctrl_a_selects_all(self):
        self.assertEqual(act("a", VK_A, CTRL), "select_all")

    def test_paste_cut_and_edit_keys_blocked(self):
        self.assertEqual(act("v", 86, CTRL), "block")
        self.assertEqual(act("x", 88, CTRL), "block")
        self.assertEqual(act("Insert", VK_INSERT, SHIFT), "block")
        self.assertEqual(act("Delete", 46), "block")
        self.assertEqual(act("BackSpace", 8), "block")
        self.assertEqual(act("Return", 13), "block")
        self.assertEqual(act("Tab", 9), "block")
        self.assertEqual(act("q", 81), "block")
        self.assertEqual(act("5", 53), "block")
        self.assertEqual(act("space", 32), "block")

    def test_plain_insert_blocked(self):
        self.assertEqual(act("Insert", VK_INSERT, 0), "block")

    def test_navigation_allowed(self):
        for key in ("Left", "Right", "Up", "Down", "Home", "End", "Prior", "Next"):
            self.assertEqual(act(key, 0, 0), "allow", key)
            self.assertEqual(act(key, 0, SHIFT), "allow", key + " with Shift")
            self.assertEqual(act(key, 0, CTRL), "allow", key + " with Ctrl")

    def test_bare_modifiers_allowed(self):
        for key in ("Shift_L", "Control_L", "Alt_L"):
            self.assertEqual(act(key), "allow", key)

    def test_bad_arguments_do_not_raise(self):
        self.assertEqual(act(None, None, None), "block")
        self.assertEqual(act("c", 67, "x"), "block")

    @unittest.skipUnless(ON_WINDOWS, "virtual key codes are used on Windows only")
    def test_cyrillic_layout_uses_key_code(self):
        self.assertEqual(act("\u0441", VK_C, CTRL), "copy")
        self.assertEqual(act("\u0444", VK_A, CTRL), "select_all")
        self.assertEqual(act("\u043c", 86, CTRL), "block")


if __name__ == "__main__":
    unittest.main()
