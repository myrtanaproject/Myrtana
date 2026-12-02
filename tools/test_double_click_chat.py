r""" tests: double click on the open node's row shows the Chat tab (no Tk windows).

Run from tools:  ..\crypto\v2\.venv\Scripts\python.exe -B -m unittest test_double_click_chat
"""

import logging
import re
import unittest

import myrtana_app as A  # puts crypto\v2 on sys.path
import ui_node_select as S


class FakeListbox:
    def __init__(self, sel):
        self._sel = sel

    def curselection(self):
        return self._sel


class Res:
    def __init__(self, path):
        self.path = path


def make_screen(on_show_chat, open_path, entry_path="E:\\node", sel=(0,)):
    """NodeSelectScreen built without Tk: __init__ only stores attributes."""
    scr = S.NodeSelectScreen(None, "nodes.json", lambda p: None, lambda: None,
                             on_show_chat=on_show_chat)
    scr.state.open_path = open_path
    scr._listbox = FakeListbox(sel)
    scr._rows = [({"path": entry_path, "name": "n", "node_id": "id1"}, Res(entry_path))]
    return scr


class IsOpenRowTest(unittest.TestCase):
    def test_same_path_true(self):
        self.assertTrue(S.is_open_row({"path": "E:\\node"}, None, "E:\\node"))

    def test_different_path_false(self):
        self.assertFalse(S.is_open_row({"path": "E:\\a"}, Res("E:\\a").path, "F:\\b"))

    def test_open_path_none_false(self):
        self.assertFalse(S.is_open_row({"path": "E:\\node"}, "E:\\node", None))


class ShowChatTest(unittest.TestCase):
    def test_callback_called_on_open_row_activation(self):
        calls = []
        scr = make_screen(lambda: calls.append(1), "E:\\node")
        scr._open_selected()
        self.assertEqual(calls, [1])

    def test_raising_callback_does_not_propagate(self):
        def boom():
            raise RuntimeError("x")
        scr = make_screen(boom, "E:\\node")
        with self.assertLogs(S._log, level=logging.WARNING):
            scr._open_selected()
            scr._show_chat()

    def test_no_callback_does_nothing(self):
        scr = make_screen(None, "E:\\node")
        scr._show_chat()
        scr._open_selected()


class FakeNb:
    def __init__(self):
        self.calls = []

    def select(self, x):
        self.calls.append(x)


class AppShowChatTabTest(unittest.TestCase):
    def test_selects_chat_frame(self):
        app = A.App.__new__(A.App)
        app._nb = FakeNb()
        app._chat_frame = object()
        app.show_chat_tab()
        self.assertEqual(app._nb.calls, [app._chat_frame])

    def test_no_notebook_does_nothing(self):
        app = A.App.__new__(A.App)
        app._chat_frame = object()
        app.show_chat_tab()

    def test_no_chat_frame_does_nothing(self):
        app = A.App.__new__(A.App)
        app._nb = FakeNb()
        app.show_chat_tab()
        self.assertEqual(app._nb.calls, [])


class EnglishOnlyTest(unittest.TestCase):
    def test_failure_log_message_is_english(self):
        # The only new text of is the warning logged when the chat callback fails.
        def boom():
            raise RuntimeError("secret detail")

        scr = make_screen(boom, open_path="E:\\node")
        with self.assertLogs("myrtana.ui_node_select", level="WARNING") as cm:
            scr._show_chat()
        self.assertEqual(len(cm.records), 1)
        msg = cm.records[0].getMessage()
        self.assertEqual(msg, "show chat callback failed")
        self.assertNotIn("secret detail", msg)
        self.assertIsNone(re.search("[\u0410-\u042f\u0430-\u044f\u0401\u0451]", msg))


if __name__ == "__main__":
    unittest.main()
