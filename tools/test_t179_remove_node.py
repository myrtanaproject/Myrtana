"""Tests for removing a node from the list (list only; node files stay).

Run from tools:  python -B -m unittest test_t179_remove_node
"""

import os
import shutil
import tempfile
import unittest

import myrtana_app as A  # puts the crypto\v2 folder on sys.path
import node_list
import ui_node_select as S


def entry_for(path, name=None):
    return node_list.make_entry(path, node_id=None, name=name)


class RemoveEntryTests(unittest.TestCase):
    def test_removes_entry_and_keeps_original(self):
        a = entry_for(os.path.abspath("nodeA\\keys.sqlite"))
        b = entry_for(os.path.abspath("nodeB\\keys.sqlite"))
        original = [a, b]
        out = node_list.remove_entry(original, a["path"])
        self.assertEqual(out, [b])
        self.assertEqual(original, [a, b])
        self.assertIsNot(out, original)

    def test_unknown_path_changes_nothing(self):
        a = entry_for(os.path.abspath("nodeA\\keys.sqlite"))
        out = node_list.remove_entry([a], os.path.abspath("other\\keys.sqlite"))
        self.assertEqual(out, [a])

    def test_empty_list(self):
        self.assertEqual(node_list.remove_entry([], os.path.abspath("x")), [])


class CanRemoveTests(unittest.TestCase):
    def setUp(self):
        self.entry = entry_for(os.path.abspath("nodeA\\keys.sqlite"))

    def test_allowed_when_idle(self):
        self.assertEqual(S.can_remove(self.entry, self.entry["path"], S.SelectorState()),
                         (True, ""))

    def test_no_selection(self):
        self.assertEqual(S.can_remove(None, None, S.SelectorState()),
                         (False, S.MSG_SELECT_ROW))

    def test_refused_for_open_node(self):
        st = S.SelectorState()
        st.open_path = self.entry["path"]
        self.assertEqual(S.can_remove(self.entry, self.entry["path"], st),
                         (False, S.MSG_CLOSE_FIRST))

    def test_other_row_allowed_while_a_node_is_open(self):
        st = S.SelectorState()
        st.open_path = os.path.abspath("other\\keys.sqlite")
        ok, _ = S.can_remove(self.entry, self.entry["path"], st)
        self.assertTrue(ok)

    def test_refused_while_password_window_open(self):
        st = S.SelectorState()
        st.busy = True
        self.assertEqual(S.can_remove(self.entry, self.entry["path"], st),
                         (False, S.MSG_FINISH_WINDOW))


class RemovePromptTests(unittest.TestCase):
    def test_prompt_contains_name(self):
        e = entry_for(os.path.abspath("n\\keys.sqlite"), name="My node")
        self.assertEqual(S.remove_prompt(e), S.ASK_REMOVE % "My node")
        self.assertIn("My node", S.remove_prompt(e))


class ForgetTests(unittest.TestCase):
    def test_saves_list_and_keeps_node_files(self):
        tmp = tempfile.mkdtemp(prefix="forget_test_")
        try:
            node_dir = os.path.join(tmp, "node1")
            other_dir = os.path.join(tmp, "node2")
            for d in (node_dir, other_dir):
                os.makedirs(d)
                for fn in ("keys.sqlite", "myrtana.id"):
                    with open(os.path.join(d, fn), "wb") as f:
                        f.write(b"data")
            e1 = entry_for(os.path.join(node_dir, "keys.sqlite"))
            e2 = entry_for(os.path.join(other_dir, "keys.sqlite"))
            list_path = os.path.join(tmp, "lists", "nodes.json")
            node_list.save_nodes(list_path, [e1, e2])

            new, err = S.forget(list_path, [e1, e2], e1)

            self.assertIsNone(err)
            self.assertEqual([e["path"] for e in new], [e2["path"]])
            loaded, lerr = node_list.load_nodes(list_path)
            self.assertIsNone(lerr)
            self.assertEqual([e["path"] for e in loaded], [e2["path"]])
            self.assertTrue(os.path.isdir(node_dir))
            self.assertTrue(os.path.isfile(os.path.join(node_dir, "keys.sqlite")))
            self.assertTrue(os.path.isfile(os.path.join(node_dir, "myrtana.id")))
            self.assertTrue(os.path.isfile(os.path.join(other_dir, "keys.sqlite")))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
