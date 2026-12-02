"""Tests of without a display: ui_node (the storage path is read-only, no Browse),
expected_store_path, moving the storage by copying the file (at the storage.KeyStore level).
The full core (core_entry) is not started: which file the core opens cannot be checked by the window.
Test values only; there are no real passwords, mnemonics or user paths.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -B -m unittest test_node_store_move -v
"""

import ast
import inspect
import os
import re
import shutil
import tempfile
import unittest
import unittest.mock

import derive
import storage
import ui_node

TEST_PW = "test-password-123"
DOC_PATH = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                         "..", "..", "docs", "node-move.md"))


class _Stub:
    def call(self, name, **kw):
        raise AssertionError("must not be called")


def _source():
    return inspect.getsource(ui_node)


class NoBrowseTests(unittest.TestCase):
    def test_no_browse_names_in_module(self):
        self.assertFalse(hasattr(ui_node, "BROWSE_BUTTON"))
        for name in dir(ui_node):
            self.assertNotIn("browse", name.lower(), name)

    def test_no_browse_in_classes(self):
        for cls in (ui_node._NodeScreenBase, ui_node.CreateNodeScreen,
                    ui_node.OpenNodeScreen, ui_node.NodeMnemonicScreen):
            self.assertFalse(hasattr(cls, "_browse"), cls.__name__)
            self.assertFalse(hasattr(cls, "BROWSE_BUTTON"), cls.__name__)

    def test_no_filedialog_and_no_browse_text_in_code(self):
        tree = ast.parse(_source())
        docstrings = {id(n.body[0].value) for n in ast.walk(tree)
                      if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef))
                      and n.body and isinstance(n.body[0], ast.Expr)
                      and isinstance(n.body[0].value, ast.Constant)}
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and id(node) in docstrings:
                continue
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.assertNotIn("filedialog", a.name)
            if isinstance(node, ast.ImportFrom):
                self.assertNotIn("filedialog", node.module or "")
                for a in node.names:
                    self.assertNotEqual(a.name, "filedialog")
            if isinstance(node, ast.Attribute):
                self.assertNotEqual(node.attr, "filedialog")
            if isinstance(node, ast.Name):
                self.assertNotIn("filedialog", node.id)
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                self.assertNotIn("Browse", node.value)
        # method name _browse
        names = {n.name for n in ast.walk(tree)
                 if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
        self.assertNotIn("_browse", names)

    def test_entries_are_password_only(self):
        """Every tk.Entry on the screens is a password field (show='*'); there is no path input field."""
        tree = ast.parse(_source())
        entries = []
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "Entry"):
                entries.append(node)
        self.assertGreaterEqual(len(entries), 1)
        for call in entries:
            kws = {k.arg: k.value for k in call.keywords}
            self.assertIn("show", kws)
            self.assertIsInstance(kws["show"], ast.Constant)
            self.assertEqual(kws["show"].value, "*")


class StoreLabelTests(unittest.TestCase):
    def test_label_prefix_and_path_unchanged(self):
        p = os.path.join("D:" + os.sep, "Myrtana", "keys.sqlite")
        self.assertEqual(ui_node.store_label(p), "Storage: " + p)
        self.assertTrue(ui_node.store_label(p).startswith("Storage: "))

    def test_label_not_set(self):
        self.assertEqual(ui_node.store_label(""), "Storage: (not set)")
        self.assertEqual(ui_node.store_label(None), "Storage: (not set)")

    def test_screen_store_path_is_expected_path(self):
        p = os.path.join("X:" + os.sep, "t142", "keys.sqlite")
        for cls in (ui_node.CreateNodeScreen, ui_node.OpenNodeScreen):
            s = cls(None, _Stub(), expected_path=p)
            self.assertEqual(s.store_path, p)

    def test_screen_without_expected_uses_expected_store_path(self):
        env = {ui_node.STORE_PATH_ENV: os.path.join("Y:" + os.sep, "z", "keys.sqlite")}
        with unittest.mock.patch.dict(os.environ, env, clear=False):
            for cls in (ui_node.CreateNodeScreen, ui_node.OpenNodeScreen):
                s = cls(None, _Stub())
                self.assertEqual(s.store_path, ui_node.expected_store_path())
                self.assertEqual(s.store_path, env[ui_node.STORE_PATH_ENV])


class ExpectedStorePathTests(unittest.TestCase):
    def test_env_override(self):
        p = os.path.join("D:" + os.sep, "Elsewhere", "keys.sqlite")
        self.assertEqual(ui_node.expected_store_path({"MYRTANA_STORE_PATH": p}), p)

    def test_default_under_localappdata(self):
        base = os.path.join("C:" + os.sep, "FakeLocal")
        got = ui_node.expected_store_path({"LOCALAPPDATA": base})
        self.assertEqual(got, os.path.join(base, "Myrtana", "keys.sqlite"))

    def test_empty_override_falls_back_to_default(self):
        base = os.path.join("C:" + os.sep, "FakeLocal")
        got = ui_node.expected_store_path({"MYRTANA_STORE_PATH": "", "LOCALAPPDATA": base})
        self.assertEqual(got, os.path.join(base, "Myrtana", "keys.sqlite"))

    def test_real_environ_not_touched(self):
        before = dict(os.environ)
        ui_node.expected_store_path({"MYRTANA_STORE_PATH": "q"})
        self.assertEqual(dict(os.environ), before)

    def test_store_path_in_folder(self):
        self.assertEqual(ui_node.store_path_in_folder(os.path.join("D:" + os.sep, "M")),
                         os.path.join("D:" + os.sep, "M", "keys.sqlite"))
        self.assertEqual(ui_node.store_path_in_folder("  "), "")


class StoreMoveTests(unittest.TestCase):
    """Move: create in A, write a contact and a message, close, copy only
    keys.sqlite to B, open at path B with the same password."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        self.a = os.path.join(self._tmp.name, "A")
        self.b = os.path.join(self._tmp.name, "B")
        os.makedirs(self.a)
        os.makedirs(self.b)
        self.path_a = os.path.join(self.a, "keys.sqlite")
        self.path_b = os.path.join(self.b, "keys.sqlite")

    def _populate(self):
        ik_seed, onion_seed = bytes([1]) * 32, bytes([2]) * 32
        self.ik = bytes([7]) * 32
        self.onion = derive.onion_address(bytes([9]) * 32)
        self.msg_id = bytes([5]) * 16
        st = storage.KeyStore.create(self.path_a, TEST_PW, node_seeds=(ik_seed, onion_seed))
        try:
            st.address_book_add(self.ik, self.onion, "Peer-142", 1000)
            st.messages_put(self.ik, self.msg_id, "IN", "RECEIVED", 2000, "hello-142")
        finally:
            st.close()
        self.seeds = (ik_seed, onion_seed)

    def test_move_by_copying_only_keys_sqlite(self):
        self._populate()
        shutil.copyfile(self.path_a, self.path_b)
        self.assertEqual(os.listdir(self.b), ["keys.sqlite"])
        # the old file remains
        self.assertTrue(os.path.isfile(self.path_a))
        st = storage.KeyStore.open(self.path_b, TEST_PW)
        try:
            seeds = st.node_seeds()
            self.assertEqual(bytes(seeds[0]), self.seeds[0])     # the same IK (IK seed)
            self.assertEqual(bytes(seeds[1]), self.seeds[1])
            rows = st.address_book_list()
            self.assertEqual(len(rows), 1)
            self.assertEqual(bytes(rows[0][0]), self.ik)
            self.assertEqual(rows[0][1], self.onion)
            self.assertEqual(rows[0][2], "Peer-142")
            self.assertTrue(st.address_book_has(self.ik))
            msgs = st.messages_list(self.ik, 10)
            self.assertEqual(len(msgs), 1)
            self.assertEqual(bytes(st.messages_get(self.ik, self.msg_id)), b"hello-142")
        finally:
            st.close()
        # after opening the copy the old file is still there and opens
        self.assertTrue(os.path.isfile(self.path_a))
        st = storage.KeyStore.open(self.path_a, TEST_PW)
        st.close()

    def test_wrong_password_on_copy(self):
        self._populate()
        shutil.copyfile(self.path_a, self.path_b)
        with self.assertRaises(storage.WrongPasswordError):
            storage.KeyStore.open(self.path_b, TEST_PW + "x")

    def test_open_missing_target_file_refused(self):
        with self.assertRaises(storage.StorageError):
            storage.KeyStore.open(self.path_b, TEST_PW)

    def test_create_does_not_overwrite_existing_file(self):
        self._populate()
        with self.assertRaises(storage.StorageError):
            storage.KeyStore.create(self.path_a, TEST_PW)

    def test_closed_store_leaves_no_journal(self):
        self._populate()
        self.assertFalse(os.path.exists(self.path_a + "-journal"))


class DocTests(unittest.TestCase):
    """Checks the instruction (docs\\node-move.md), not the code."""

    @classmethod
    def setUpClass(cls):
        with open(DOC_PATH, encoding="utf-8") as f:
            cls.text = f.read()

    def test_journal_not_copied_instruction(self):
        self.assertIn("keys.sqlite-journal", self.text)
        m = re.search(r"If `keys\.sqlite-journal` is next to it, do not copy it", self.text)
        self.assertIsNotNone(m)
        self.assertIn("Do not copy auxiliary files", self.text)

    def test_no_false_claim_about_launcher_check(self):
        self.assertNotIn("the launcher checks that the paths match", self.text)
        self.assertNotIn("and refuses", self.text)

    def test_honest_path_description(self):
        self.assertIn("MYRTANA_STORE_PATH", self.text)
        self.assertIn("--store", self.text)
        self.assertIn("Storage:", self.text)
        self.assertIn("the core opened another file", self.text)

    def test_old_file_not_deleted_automatically(self):
        self.assertIn("Do not delete it automatically", self.text)


if __name__ == "__main__":
    unittest.main()
