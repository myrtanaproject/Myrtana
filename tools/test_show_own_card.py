r""" tests: "Show my card" logic (own_card reply, error texts, secrecy of errors).
No window, no real core, no Tk root.

Run from tools:  ..\crypto\v2\.venv\Scripts\python.exe -B -m unittest test_show_own_card
"""

import re
import unittest

import myrtana_app as A  # puts the crypto\v2 folder on sys.path
import ui_card

CYRILLIC = re.compile("[\u0410-\u044f\u0401\u0451]")
CARD = "myrtana:CARD-SECRET-TEXT-0123456789abcdef-QWERTY"


class CoreErr(Exception):
    """Fake core error: code plus a message that carries a path (must never be shown)."""

    def __init__(self, code):
        super().__init__("failure at C:\\secret\\keys.sqlite")
        self.code = code


class FakeClient:
    def __init__(self, reply=None, exc=None):
        self._reply = reply
        self._exc = exc
        self.calls = []

    def call(self, name, **kwargs):
        self.calls.append((name, kwargs))
        if self._exc is not None:
            raise self._exc
        return self._reply


class CardFromReplyTests(unittest.TestCase):
    def test_card_is_returned_stripped(self):
        ok, text = ui_card.card_from_reply({"card": "  " + CARD + "\n"})
        self.assertTrue(ok)
        self.assertEqual(text, CARD)

    def test_missing_or_empty_card_is_bad_reply(self):
        for reply in ({}, {"card": ""}, {"card": "   "}, {"card": None}, None, "text", 5):
            ok, text = ui_card.card_from_reply(reply)
            self.assertFalse(ok, reply)
            self.assertEqual(text, ui_card.ERR_CARD_BAD_REPLY)


class CardErrorTextTests(unittest.TestCase):
    def test_known_codes_have_their_text(self):
        self.assertEqual(ui_card.card_error_text("NODE_NOT_OPEN"), ui_card.ERR_CARD_NOT_OPEN)
        self.assertEqual(ui_card.card_error_text("NODE_NEEDS_MNEMONIC"),
                         ui_card.ERR_CARD_NEEDS_MNEMONIC)

    def test_unknown_or_missing_code_is_generic(self):
        for code in ("SOMETHING_NEW", "", None, 7):
            self.assertEqual(ui_card.card_error_text(code), ui_card.ERR_CARD_UNKNOWN)

    def test_error_texts_are_english(self):
        for text in (ui_card.CARD_BUTTON, ui_card.CARD_TITLE, ui_card.CARD_HINT,
                     ui_card.ERR_CARD_NOT_OPEN, ui_card.ERR_CARD_NEEDS_MNEMONIC,
                     ui_card.ERR_CARD_BAD_REPLY, ui_card.ERR_CARD_UNKNOWN):
            self.assertIsNone(CYRILLIC.search(text), text)


class FetchCardTests(unittest.TestCase):
    def test_success_calls_own_card_and_returns_card(self):
        client = FakeClient(reply={"card": CARD})
        ok, text = ui_card.fetch_card(client)
        self.assertTrue(ok)
        self.assertEqual(text, CARD)
        self.assertEqual(client.calls, [("own_card", {})])

    def test_core_error_gives_code_text_without_exception_text(self):
        client = FakeClient(exc=CoreErr("NODE_NOT_OPEN"))
        ok, text = ui_card.fetch_card(client)
        self.assertFalse(ok)
        self.assertEqual(text, ui_card.ERR_CARD_NOT_OPEN)
        self.assertNotIn("secret", text)
        self.assertNotIn("keys.sqlite", text)

    def test_channel_failure_is_not_connected(self):
        class LocalIPCError(Exception):
            pass

        client = FakeClient(exc=LocalIPCError("pipe broken"))
        ok, text = ui_card.fetch_card(client)
        self.assertFalse(ok)
        self.assertEqual(text, ui_card.card_error_text("NOT_CONNECTED"))

    def test_other_exception_is_generic(self):
        client = FakeClient(exc=RuntimeError("C:\\secret path"))
        ok, text = ui_card.fetch_card(client)
        self.assertFalse(ok)
        self.assertEqual(text, ui_card.ERR_CARD_UNKNOWN)
        self.assertNotIn("secret", text)


class AppWiringTests(unittest.TestCase):
    def test_app_module_imports_card_module(self):
        self.assertIs(A.ui_card, ui_card)


if __name__ == "__main__":
    unittest.main()
