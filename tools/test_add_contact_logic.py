r""" tests: add-contact logic (card check/confirm, name check, error texts, secrecy)
and the "open" status of the node list row. No window, no real core, no Tk root.

Run from tools:  ..\crypto\v2\.venv\Scripts\python.exe -m unittest test_add_contact_logic
"""

import logging
import os
import re
import tempfile
import unittest

import myrtana_app as A  # puts the crypto\v2 folder on sys.path
import node_list
import ui_chat
import ui_node_select as S

CYRILLIC = re.compile("[\u0410-\u044f\u0401\u0451]")

CARD = "CARD-SECRET-TEXT-0123456789abcdef-QWERTY"
TOKEN = "0123456789abcdef0123456789abcdef"
SAFETY = "11111 22222 33333 44444"


class CoreErr(Exception):
    """Fake core error: code plus a message that carries secrets (must never be shown)."""

    def __init__(self, code, secret=""):
        super().__init__("failure %s" % secret)
        self.code = code


class FakeClient:
    def __init__(self, reply=None, err=None):
        self.calls = []
        self.reply = reply
        self.err = err

    def call(self, name, **kw):
        self.calls.append((name, dict(kw)))
        if self.err is not None:
            raise self.err
        if callable(self.reply):
            return self.reply(name, **kw)
        return dict(self.reply) if isinstance(self.reply, dict) else self.reply


class ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.messages = []

    def emit(self, record):
        try:
            self.messages.append(record.getMessage())
        except Exception:  # noqa: BLE001
            self.messages.append(str(record.msg))


class CheckCardTests(unittest.TestCase):
    def test_1_empty_card_no_call(self):
        for text in ("", "   \n", None):
            c = FakeClient(reply={"token": TOKEN, "safety_number": SAFETY})
            ok, res = ui_chat.check_card(c, text)
            self.assertFalse(ok)
            self.assertIsInstance(res, str)
            self.assertEqual(c.calls, [])

    def test_2_check_returns_safety_and_token(self):
        c = FakeClient(reply={"token": TOKEN, "safety_number": SAFETY})
        ok, res = ui_chat.check_card(c, CARD)
        self.assertTrue(ok)
        self.assertEqual(res["token"], TOKEN)
        self.assertEqual(res["safety_number"], SAFETY)
        self.assertEqual(len(c.calls), 1)
        name, kw = c.calls[0]
        self.assertEqual(name, "card_import_prepare")
        self.assertEqual(kw.get("card"), CARD)


class ConfirmCardTests(unittest.TestCase):
    def test_3_no_token_no_call(self):
        for tok in (None, "", "short"):
            c = FakeClient(reply={"added": True})
            ok, text, keep = ui_chat.confirm_card(c, tok, "Bob")
            self.assertFalse(ok)
            self.assertEqual(text, ui_chat.ERR_NO_TOKEN)
            self.assertEqual(c.calls, [])

    def test_4_confirm_calls_core_with_token(self):
        c = FakeClient(reply={"added": True})
        ok, text, keep = ui_chat.confirm_card(c, TOKEN, " Bob ")
        self.assertTrue(ok)
        self.assertEqual(text, ui_chat.MSG_CONTACT_ADDED)
        self.assertFalse(keep)
        self.assertEqual(len(c.calls), 1)
        name, kw = c.calls[0]
        self.assertEqual(name, "card_import_confirm")
        self.assertEqual(kw.get("token"), TOKEN)
        self.assertEqual(kw.get("display_name"), "Bob")

    def test_4b_bad_name_no_call_keeps_token(self):
        c = FakeClient(reply={"added": True})
        ok, text, keep = ui_chat.confirm_card(c, TOKEN, "")
        self.assertFalse(ok)
        self.assertEqual(text, ui_chat.ERR_NAME_LENGTH)
        self.assertTrue(keep)
        self.assertEqual(c.calls, [])


class ErrorMappingTests(unittest.TestCase):
    def test_5_error_texts(self):
        cases = {
            "BAD_ARG": "Card not recognized",
            "NODE_NOT_OPEN": "Open a node first.",
            "CONTACT_EXISTS": "Contact already exists",
            "PIN_MISMATCH": "Contact already exists",
            "TOKEN_EXPIRED": "Check the card again",
        }
        for code, expected in cases.items():
            self.assertEqual(ui_chat.card_error_text(CoreErr(code)), expected, code)
            ok, res = ui_chat.check_card(FakeClient(err=CoreErr(code)), CARD)
            self.assertFalse(ok)
            self.assertEqual(res, expected, code)
            ok, text, keep = ui_chat.confirm_card(FakeClient(err=CoreErr(code)), TOKEN, "Bob")
            self.assertFalse(ok)
            self.assertEqual(text, expected, code)
            self.assertEqual(keep, code == "NODE_NOT_OPEN", code)


class NameTests(unittest.TestCase):
    def test_6_validate_name(self):
        self.assertFalse(ui_chat.validate_contact_name("")[0])
        self.assertFalse(ui_chat.validate_contact_name("   ")[0])
        self.assertFalse(ui_chat.validate_contact_name("a" * 65)[0])
        self.assertTrue(ui_chat.validate_contact_name("a")[0])
        self.assertTrue(ui_chat.validate_contact_name("a" * 64)[0])
        # spaces are stripped before the length check
        self.assertTrue(ui_chat.validate_contact_name("  " + "a" * 64 + "  ")[0])
        self.assertFalse(ui_chat.validate_contact_name(" " + "a" * 65 + " ")[0])
        self.assertEqual(ui_chat.validate_contact_name("a" * 65)[1], ui_chat.ERR_NAME_LENGTH)
        # the name sent to the core is stripped
        c = FakeClient(reply={"added": True})
        ui_chat.confirm_card(c, TOKEN, "  Bob  ")
        self.assertEqual(c.calls[0][1]["display_name"], "Bob")


class SecrecyTests(unittest.TestCase):
    def test_7_no_card_or_token_in_logs_or_errors(self):
        handler = ListHandler()
        loggers = [logging.getLogger(), logging.getLogger(ui_chat.__name__)]
        old = [(lg, lg.level) for lg in loggers]
        for lg in loggers:
            lg.addHandler(handler)
            lg.setLevel(logging.DEBUG)
        texts = []
        try:
            c = FakeClient(reply={"token": TOKEN, "safety_number": SAFETY})
            ok, res = ui_chat.check_card(c, CARD)
            self.assertTrue(ok)
            c2 = FakeClient(reply={"added": True})
            ok, text, _ = ui_chat.confirm_card(c2, TOKEN, "Bob")
            self.assertTrue(ok)
            texts.append(text)
            # failures whose exception text carries the secrets
            for code in ("BAD_ARG", "NODE_NOT_OPEN", "CONTACT_EXISTS", "PIN_MISMATCH",
                         "TOKEN_EXPIRED", "SOMETHING_ELSE", None):
                err = CoreErr(code, CARD + " " + TOKEN)
                ok, res = ui_chat.check_card(FakeClient(err=err), CARD)
                self.assertFalse(ok)
                texts.append(res)
                ok, text, _ = ui_chat.confirm_card(FakeClient(err=err), TOKEN, "Bob")
                self.assertFalse(ok)
                texts.append(text)
            ok, text, _ = ui_chat.confirm_card(FakeClient(err=RuntimeError(CARD + TOKEN)),
                                               TOKEN, "Bob")
            texts.append(text)
        finally:
            for lg, lvl in old:
                lg.removeHandler(handler)
                lg.setLevel(lvl)
        for t in texts + handler.messages:
            self.assertNotIn(CARD, t)
            self.assertNotIn(TOKEN, t)


class StatusRowTests(unittest.TestCase):
    def test_8_open_and_ready_rows(self):
        self.assertEqual(S.STATUS_OPEN_TEXT, "open")
        with tempfile.TemporaryDirectory() as d:
            e_open = node_list.make_entry(os.path.join(d, "nodeA", "node.store"),
                                          node_id="A" * 8, removable=False)
            e_other = node_list.make_entry(os.path.join(d, "nodeB", "node.store"),
                                           node_id="B" * 8, removable=False)
            open_path = e_open["path"]
            ready = node_list.STATUS_READY
            self.assertTrue(S.is_open_row(e_open, None, open_path))
            self.assertFalse(S.is_open_row(e_other, None, open_path))
            self.assertFalse(S.is_open_row(e_open, None, None))
            # normcase / normpath equivalence of the compare
            variant = os.path.join(d, "nodeA", ".", "NODE.STORE").replace("\\", "/")
            if os.name == "nt":
                self.assertTrue(S.is_open_row(e_open, None, variant))
            # resolved path may match instead of the entry path
            self.assertTrue(S.is_open_row({"path": os.path.join(d, "old")}, open_path,
                                          open_path))

            txt_open = S.row_text(e_open, ready, None, open_path)
            self.assertTrue(txt_open.endswith(S.STATUS_OPEN_TEXT), txt_open)
            self.assertNotIn(node_list.status_text(ready), txt_open)
            txt_closed = S.row_text(e_other, ready, None, open_path)
            self.assertEqual(txt_closed, node_list.display_row(e_other, ready))
            self.assertIn(node_list.status_text(ready), txt_closed)
            self.assertEqual(node_list.status_text(ready), "ready")
            self.assertNotIn(S.STATUS_OPEN_TEXT, txt_closed.split(" — ")[-1])

            # after close (open_path None) the row no longer shows the open text
            txt_after = S.row_text(e_open, ready, None, None)
            self.assertEqual(txt_after, node_list.display_row(e_open, ready))
            self.assertNotEqual(txt_after, txt_open)
            self.assertTrue(txt_after.endswith(node_list.status_text(ready)))


class EnglishOnlyTests(unittest.TestCase):
    def _names(self, module):
        return [n for n in dir(module)
                if n.startswith("ERR_") or n.startswith("MSG_")
                or "CARD" in n or "CONTACT" in n or "STATUS_OPEN" in n]

    def test_9_no_cyrillic_in_new_constants(self):
        checked = 0
        for module in (ui_chat, S, A):
            for name in self._names(module):
                val = getattr(module, name)
                if isinstance(val, str):
                    checked += 1
                    self.assertIsNone(CYRILLIC.search(val), "%s.%s" % (module.__name__, name))
                elif isinstance(val, dict):
                    for v in val.values():
                        if isinstance(v, str):
                            checked += 1
                            self.assertIsNone(CYRILLIC.search(v), name)
        self.assertGreater(checked, 10)
        for t in ui_chat._CARD_ERROR_TEXTS.values():
            self.assertIsNone(CYRILLIC.search(t))


if __name__ == "__main__":
    unittest.main()
