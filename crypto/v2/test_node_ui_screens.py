"""Tests of pure logic of the node creation/opening screens (ui_node), without tkinter and a display.
Test values only; there are no real passwords, mnemonics or user paths."""

import contextlib
import importlib
import io
import logging
import os
import sys
import tempfile
import unittest
from unittest import mock

import ui_node

TEST_PW = "test-password-123"
TEST_WORDS = ["zq%dx" % i for i in range(1, 13)]      # 12 short placeholder words
TEST_MNEMONIC = " ".join(TEST_WORDS)


class CoreErr(Exception):
    """A core error with a code (as core_ipc.CoreError); the text contains secrets, to check for leaks."""

    def __init__(self, code, text=""):
        super().__init__(text)
        self.code = code


class LocalIPCError(Exception):
    pass


class StubClient:
    def __init__(self, reply=None, exc=None):
        self.reply = reply
        self.exc = exc
        self.calls = []

    def call(self, name, **kwargs):
        self.calls.append((name, kwargs))
        if self.exc is not None:
            raise self.exc
        return self.reply


class ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


class ImportTests(unittest.TestCase):
    def test_import_without_tkinter(self):
        with mock.patch.dict(sys.modules, {"tkinter": None}):
            sys.modules.pop("ui_node", None)
            try:
                mod = importlib.import_module("ui_node")
                self.assertTrue(callable(mod.do_create))
                self.assertTrue(callable(mod.do_open))
            finally:
                sys.modules["ui_node"] = ui_node

    def test_constants(self):
        self.assertEqual(ui_node.MODE_CREATE, "create")
        self.assertEqual(ui_node.MODE_OPEN, "open")
        self.assertEqual(ui_node.STORE_FILE_NAME, "keys.sqlite")
        self.assertEqual(ui_node.MIN_PASSWORD_CHARS, 12)
        self.assertIn(str(ui_node.MIN_PASSWORD_CHARS), ui_node.ERR_PASSWORD_SHORT)

    def test_texts_are_english_ascii_keywords(self):
        for name in dir(ui_node):
            if name.startswith("ERR_") or name in ("OPEN_DONE", "CREATE_DONE"):
                val = getattr(ui_node, name)
                self.assertIsInstance(val, str)
                self.assertTrue(val)
                self.assertFalse(any("\u0400" <= ch <= "\u04ff" for ch in val), name)


class StorePathHelpersTests(unittest.TestCase):
    def test_expected_override(self):
        self.assertEqual(ui_node.expected_store_path({"MYRTANA_STORE_PATH": "x.db"}), "x.db")

    def test_expected_localappdata(self):
        p = ui_node.expected_store_path({"LOCALAPPDATA": "base"})
        self.assertEqual(p, os.path.join("base", "Myrtana", ui_node.STORE_FILE_NAME))

    def test_expected_empty_override_ignored(self):
        p = ui_node.expected_store_path({"MYRTANA_STORE_PATH": "", "LOCALAPPDATA": "base"})
        self.assertEqual(p, os.path.join("base", "Myrtana", ui_node.STORE_FILE_NAME))

    def test_expected_home_fallback(self):
        p = ui_node.expected_store_path({})
        self.assertTrue(p.endswith(os.path.join("Myrtana", ui_node.STORE_FILE_NAME)))

    def test_expected_uses_os_environ_by_default(self):
        with mock.patch.dict(os.environ, {"MYRTANA_STORE_PATH": "from-env.db"}):
            self.assertEqual(ui_node.expected_store_path(), "from-env.db")

    def test_store_path_in_folder(self):
        self.assertEqual(ui_node.store_path_in_folder("dir"),
                         os.path.join("dir", ui_node.STORE_FILE_NAME))
        self.assertEqual(ui_node.store_path_in_folder("  dir  "),
                         os.path.join("dir", ui_node.STORE_FILE_NAME))

    def test_store_path_in_folder_empty(self):
        for v in ("", "   ", None, 5):
            self.assertEqual(ui_node.store_path_in_folder(v), "")

    def test_same_store_path(self):
        with tempfile.TemporaryDirectory() as d:
            a = os.path.join(d, "keys.sqlite")
            self.assertTrue(ui_node.same_store_path(a, a))
            self.assertTrue(ui_node.same_store_path(a, os.path.join(d, ".", "keys.sqlite")))
            self.assertTrue(ui_node.same_store_path(a, os.path.join(d, "sub", "..", "keys.sqlite")))
            self.assertFalse(ui_node.same_store_path(a, os.path.join(d, "other.sqlite")))

    @unittest.skipUnless(os.name == "nt", "path case matters only on Windows")
    def test_same_store_path_case_windows(self):
        with tempfile.TemporaryDirectory() as d:
            a = os.path.join(d, "keys.sqlite")
            self.assertTrue(ui_node.same_store_path(a, a.upper()))

    def test_same_store_path_bad_types(self):
        self.assertFalse(ui_node.same_store_path(None, "a"))
        self.assertFalse(ui_node.same_store_path("a", 5))


class PasswordTests(unittest.TestCase):
    def test_new_empty(self):
        self.assertEqual(ui_node.validate_new_password("", ""), (False, ui_node.ERR_PASSWORD_EMPTY))
        self.assertEqual(ui_node.validate_new_password(None, "x"),
                         (False, ui_node.ERR_PASSWORD_EMPTY))

    def test_new_again_empty(self):
        self.assertEqual(ui_node.validate_new_password(TEST_PW, ""),
                         (False, ui_node.ERR_PASSWORD_AGAIN_EMPTY))

    def test_new_mismatch(self):
        self.assertEqual(ui_node.validate_new_password(TEST_PW, TEST_PW + "x"),
                         (False, ui_node.ERR_PASSWORD_MISMATCH))

    def test_new_short_11(self):
        pw = "a" * 11
        self.assertEqual(ui_node.validate_new_password(pw, pw),
                         (False, ui_node.ERR_PASSWORD_SHORT))

    def test_new_exactly_12(self):
        pw = "a" * 12
        self.assertEqual(ui_node.validate_new_password(pw, pw), (True, ""))

    def test_new_ok(self):
        self.assertEqual(ui_node.validate_new_password(TEST_PW, TEST_PW), (True, ""))

    def test_new_nfc_length(self):
        # 11 characters + "e" with a combining accent = 12 after NFC
        pw = "a" * 11 + "é"
        self.assertEqual(ui_node.validate_new_password(pw, pw), (True, ""))
        pw2 = "a" * 10 + "é"        # 11 after NFC
        self.assertFalse(ui_node.validate_new_password(pw2, pw2)[0])

    def test_error_texts_do_not_contain_password(self):
        for pw, again in (("short-pw", "short-pw"), (TEST_PW, TEST_PW + "!")):
            ok, text = ui_node.validate_new_password(pw, again)
            self.assertFalse(ok)
            self.assertNotIn(pw, text)

    def test_open_password(self):
        self.assertEqual(ui_node.validate_open_password(""), (False, ui_node.ERR_PASSWORD_EMPTY))
        self.assertEqual(ui_node.validate_open_password(None), (False, ui_node.ERR_PASSWORD_EMPTY))
        self.assertEqual(ui_node.validate_open_password("x"), (True, ""))   # the core checks the length
        self.assertEqual(ui_node.validate_open_password(TEST_PW), (True, ""))


class ValidatePathTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name
        self.store = os.path.join(self.dir, ui_node.STORE_FILE_NAME)

    def _make_file(self):
        with open(self.store, "wb") as f:
            f.write(b"x")

    def test_bad_mode(self):
        with self.assertRaises(ValueError):
            ui_node.validate_store_path(self.store, "other")

    def test_empty_path(self):
        for mode in (ui_node.MODE_CREATE, ui_node.MODE_OPEN):
            for p in ("", "   ", None):
                self.assertEqual(ui_node.validate_store_path(p, mode),
                                 (False, ui_node.ERR_PATH_EMPTY))

    def test_create_new_file_ok(self):
        self.assertEqual(ui_node.validate_store_path(self.store, ui_node.MODE_CREATE), (True, ""))

    def test_create_existing_file_rejected(self):
        self._make_file()
        self.assertEqual(ui_node.validate_store_path(self.store, ui_node.MODE_CREATE),
                         (False, ui_node.ERR_PATH_EXISTS))

    def test_create_dir_rejected(self):
        self.assertEqual(ui_node.validate_store_path(self.dir, ui_node.MODE_CREATE),
                         (False, ui_node.ERR_PATH_IS_DIR))

    def test_create_no_folder(self):
        p = os.path.join(self.dir, "nofolder", "keys.sqlite")
        self.assertEqual(ui_node.validate_store_path(p, ui_node.MODE_CREATE),
                         (False, ui_node.ERR_PATH_NO_FOLDER))

    def test_open_existing_ok(self):
        self._make_file()
        self.assertEqual(ui_node.validate_store_path(self.store, ui_node.MODE_OPEN), (True, ""))

    def test_open_missing(self):
        self.assertEqual(ui_node.validate_store_path(self.store, ui_node.MODE_OPEN),
                         (False, ui_node.ERR_PATH_NOT_FOUND))

    def test_open_dir_rejected(self):
        self.assertEqual(ui_node.validate_store_path(self.dir, ui_node.MODE_OPEN),
                         (False, ui_node.ERR_PATH_IS_DIR))

    def test_expected_match_and_mismatch(self):
        other = os.path.join(self.dir, "other.sqlite")
        self.assertEqual(ui_node.validate_store_path(self.store, ui_node.MODE_CREATE, self.store),
                         (True, ""))
        self.assertEqual(ui_node.validate_store_path(self.store, ui_node.MODE_CREATE, other),
                         (False, ui_node.ERR_PATH_MISMATCH))
        self._make_file()
        self.assertEqual(ui_node.validate_store_path(self.store, ui_node.MODE_OPEN, other),
                         (False, ui_node.ERR_PATH_MISMATCH))
        self.assertEqual(ui_node.validate_store_path(self.store, ui_node.MODE_OPEN, self.store),
                         (True, ""))

    def test_path_not_in_error_text(self):
        self._make_file()
        _, text = ui_node.validate_store_path(self.store, ui_node.MODE_CREATE)
        self.assertNotIn(self.dir, text)
        _, text = ui_node.validate_store_path(self.store, ui_node.MODE_CREATE,
                                              os.path.join(self.dir, "x"))
        self.assertNotIn(self.dir, text)


class ErrorTextTests(unittest.TestCase):
    def test_common_codes(self):
        for code in ("WRONG_PASSWORD", "NODE_ALREADY_OPEN", "NODE_BUSY", "TOR_START_FAILED",
                     "BAD_ARG", "NOT_CONNECTED", "INTERNAL", "FORBIDDEN_ROLE"):
            for mode in (ui_node.MODE_CREATE, ui_node.MODE_OPEN):
                text = ui_node.node_error_text(code, mode)
                self.assertTrue(text)
                self.assertNotIn(code, text)
                self.assertNotIn(text, (ui_node.ERR_CREATE_UNKNOWN, ui_node.ERR_OPEN_UNKNOWN))

    def test_policy_code_uses_short_text(self):
        self.assertEqual(ui_node.node_error_text("PASSWORD_POLICY"), ui_node.ERR_PASSWORD_SHORT)

    def test_mode_specific(self):
        self.assertNotEqual(ui_node.node_error_text("STORE_EXISTS", ui_node.MODE_CREATE),
                            ui_node.ERR_CREATE_UNKNOWN)
        self.assertEqual(ui_node.node_error_text("NO_STORE_FILE", ui_node.MODE_CREATE),
                         ui_node.ERR_CREATE_UNKNOWN)
        self.assertNotEqual(ui_node.node_error_text("NO_STORE_FILE", ui_node.MODE_OPEN),
                            ui_node.ERR_OPEN_UNKNOWN)
        self.assertNotEqual(ui_node.node_error_text("STORAGE_ERROR", ui_node.MODE_CREATE),
                            ui_node.node_error_text("STORAGE_ERROR", ui_node.MODE_OPEN))

    def test_unknown_and_bad_types(self):
        self.assertEqual(ui_node.node_error_text("NOPE", ui_node.MODE_CREATE),
                         ui_node.ERR_CREATE_UNKNOWN)
        self.assertEqual(ui_node.node_error_text("NOPE", ui_node.MODE_OPEN),
                         ui_node.ERR_OPEN_UNKNOWN)
        self.assertEqual(ui_node.node_error_text(None, ui_node.MODE_OPEN), ui_node.ERR_OPEN_UNKNOWN)
        self.assertEqual(ui_node.node_error_text(5), ui_node.ERR_OPEN_UNKNOWN)
        self.assertNotIn("NOPE", ui_node.node_error_text("NOPE"))

    def test_error_code(self):
        self.assertEqual(ui_node.error_code(CoreErr("WRONG_PASSWORD")), "WRONG_PASSWORD")
        self.assertEqual(ui_node.error_code(LocalIPCError("x")), "NOT_CONNECTED")
        self.assertEqual(ui_node.error_code(RuntimeError("x")), "INTERNAL")
        e = RuntimeError("x")
        e.code = 5
        self.assertEqual(ui_node.error_code(e), "INTERNAL")


class DoCreateTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, ui_node.STORE_FILE_NAME)

    def test_success_string_mnemonic(self):
        c = StubClient({"mnemonic": TEST_MNEMONIC})
        ok, words = ui_node.do_create(c, self.path, TEST_PW, TEST_PW)
        self.assertTrue(ok)
        self.assertEqual(words, TEST_WORDS)
        self.assertEqual(c.calls, [("create_node", {"password": TEST_PW})])

    def test_success_list_mnemonic(self):
        c = StubClient({"mnemonic": list(TEST_WORDS)})
        ok, words = ui_node.do_create(c, self.path, TEST_PW, TEST_PW, expected=self.path)
        self.assertTrue(ok)
        self.assertEqual(words, TEST_WORDS)

    def test_no_call_on_invalid_input(self):
        c = StubClient({"mnemonic": TEST_MNEMONIC})
        cases = [
            ((self.path, "", ""), ui_node.ERR_PASSWORD_EMPTY),
            ((self.path, TEST_PW, ""), ui_node.ERR_PASSWORD_AGAIN_EMPTY),
            ((self.path, TEST_PW, TEST_PW + "x"), ui_node.ERR_PASSWORD_MISMATCH),
            ((self.path, "a" * 11, "a" * 11), ui_node.ERR_PASSWORD_SHORT),
            (("", TEST_PW, TEST_PW), ui_node.ERR_PATH_EMPTY),
            ((os.path.join(self._tmp.name, "no", "k.sqlite"), TEST_PW, TEST_PW),
             ui_node.ERR_PATH_NO_FOLDER),
        ]
        for args, text in cases:
            self.assertEqual(ui_node.do_create(c, *args), (False, text))
        self.assertEqual(c.calls, [])

    def test_existing_file_no_call(self):
        with open(self.path, "wb") as f:
            f.write(b"x")
        c = StubClient({"mnemonic": TEST_MNEMONIC})
        self.assertEqual(ui_node.do_create(c, self.path, TEST_PW, TEST_PW),
                         (False, ui_node.ERR_PATH_EXISTS))
        self.assertEqual(c.calls, [])
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), b"x")

    def test_expected_mismatch_no_call(self):
        c = StubClient({"mnemonic": TEST_MNEMONIC})
        other = os.path.join(self._tmp.name, "other.sqlite")
        self.assertEqual(ui_node.do_create(c, self.path, TEST_PW, TEST_PW, expected=other),
                         (False, ui_node.ERR_PATH_MISMATCH))
        self.assertEqual(c.calls, [])

    def test_core_error_codes(self):
        for code in ("STORE_EXISTS", "NODE_ALREADY_OPEN", "WRONG_PASSWORD", "STORAGE_ERROR"):
            c = StubClient(exc=CoreErr(code, TEST_PW + " " + TEST_MNEMONIC + " " + self.path))
            ok, text = ui_node.do_create(c, self.path, TEST_PW, TEST_PW)
            self.assertFalse(ok)
            self.assertEqual(text, ui_node.node_error_text(code, ui_node.MODE_CREATE))

    def test_channel_and_internal_errors(self):
        ok, text = ui_node.do_create(StubClient(exc=LocalIPCError(TEST_PW)),
                                     self.path, TEST_PW, TEST_PW)
        self.assertEqual((ok, text), (False, ui_node.node_error_text("NOT_CONNECTED",
                                                                    ui_node.MODE_CREATE)))
        ok, text = ui_node.do_create(StubClient(exc=RuntimeError(TEST_PW)),
                                     self.path, TEST_PW, TEST_PW)
        self.assertEqual((ok, text), (False, ui_node.node_error_text("INTERNAL",
                                                                    ui_node.MODE_CREATE)))

    def test_bad_replies(self):
        replies = [None, {}, "x", {"mnemonic": 5}, {"mnemonic": "a b c"},
                   {"mnemonic": TEST_MNEMONIC + " extra"}, {"mnemonic": TEST_WORDS[:11]},
                   {"mnemonic": TEST_WORDS[:11] + [5]}]
        for r in replies:
            ok, text = ui_node.do_create(StubClient(r), self.path, TEST_PW, TEST_PW)
            self.assertEqual((ok, text), (False, ui_node.ERR_BAD_REPLY))

    def test_no_leak_in_error_texts(self):
        secrets = [TEST_PW, self.path, self._tmp.name] + TEST_WORDS
        clients = [StubClient(exc=CoreErr(c, " ".join(secrets)))
                   for c in ("STORE_EXISTS", "WRONG_PASSWORD", "NOPE")]
        clients.append(StubClient({"mnemonic": TEST_WORDS[:5]}))
        for c in clients:
            ok, text = ui_node.do_create(c, self.path, TEST_PW, TEST_PW)
            self.assertFalse(ok)
            for s in secrets:
                self.assertNotIn(s, text)


class DoOpenTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, ui_node.STORE_FILE_NAME)
        with open(self.path, "wb") as f:
            f.write(b"x")

    def test_success(self):
        c = StubClient({})
        self.assertEqual(ui_node.do_open(c, self.path, TEST_PW), (True, ui_node.OPEN_DONE))
        self.assertEqual(c.calls, [("open_node", {"password": TEST_PW})])

    def test_success_with_expected(self):
        c = StubClient({})
        self.assertEqual(ui_node.do_open(c, self.path, TEST_PW, expected=self.path),
                         (True, ui_node.OPEN_DONE))

    def test_no_call_on_invalid_input(self):
        c = StubClient({})
        missing = os.path.join(self._tmp.name, "missing.sqlite")
        self.assertEqual(ui_node.do_open(c, missing, TEST_PW),
                         (False, ui_node.ERR_PATH_NOT_FOUND))
        self.assertEqual(ui_node.do_open(c, self.path, ""), (False, ui_node.ERR_PASSWORD_EMPTY))
        self.assertEqual(ui_node.do_open(c, "", TEST_PW), (False, ui_node.ERR_PATH_EMPTY))
        self.assertEqual(ui_node.do_open(c, self._tmp.name, TEST_PW),
                         (False, ui_node.ERR_PATH_IS_DIR))
        self.assertEqual(ui_node.do_open(c, self.path, TEST_PW,
                                         expected=os.path.join(self._tmp.name, "o.sqlite")),
                         (False, ui_node.ERR_PATH_MISMATCH))
        self.assertEqual(c.calls, [])

    def test_core_error_codes(self):
        for code in ("WRONG_PASSWORD", "NODE_ALREADY_OPEN", "NODE_BUSY", "NO_STORE_FILE",
                     "TOR_START_FAILED"):
            c = StubClient(exc=CoreErr(code, TEST_PW + " " + self.path))
            ok, text = ui_node.do_open(c, self.path, TEST_PW)
            self.assertFalse(ok)
            self.assertEqual(text, ui_node.node_error_text(code, ui_node.MODE_OPEN))

    def test_channel_and_internal_errors(self):
        self.assertEqual(ui_node.do_open(StubClient(exc=LocalIPCError(TEST_PW)),
                                         self.path, TEST_PW),
                         (False, ui_node.node_error_text("NOT_CONNECTED")))
        self.assertEqual(ui_node.do_open(StubClient(exc=ValueError(TEST_PW)), self.path, TEST_PW),
                         (False, ui_node.node_error_text("INTERNAL")))

    def test_no_leak_in_error_texts(self):
        for code in ("WRONG_PASSWORD", "NOPE", "STORE_EXISTS"):
            c = StubClient(exc=CoreErr(code, TEST_PW + " " + self.path))
            ok, text = ui_node.do_open(c, self.path, TEST_PW)
            self.assertFalse(ok)
            self.assertNotIn(TEST_PW, text)
            self.assertNotIn(self.path, text)
            self.assertNotIn(self._tmp.name, text)


class NoLeakToLogsTests(unittest.TestCase):
    """The password, mnemonic words and path do not get into the logging, stdout or stderr."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, ui_node.STORE_FILE_NAME)

    def _run_all(self):
        scenarios = [
            lambda: ui_node.do_create(StubClient({"mnemonic": TEST_MNEMONIC}),
                                      self.path, TEST_PW, TEST_PW),
            lambda: ui_node.do_create(StubClient(exc=CoreErr("STORE_EXISTS", TEST_PW)),
                                      self.path, TEST_PW, TEST_PW),
            lambda: ui_node.do_create(StubClient({"mnemonic": "bad"}), self.path, TEST_PW, TEST_PW),
            lambda: ui_node.do_create(StubClient({}), self.path, TEST_PW, TEST_PW + "x"),
        ]
        for s in scenarios:
            s()
        with open(self.path, "wb") as f:
            f.write(b"x")
        for c in (StubClient({}), StubClient(exc=CoreErr("WRONG_PASSWORD", TEST_PW)),
                  StubClient(exc=CoreErr("NODE_ALREADY_OPEN"))):
            ui_node.do_open(c, self.path, TEST_PW)

    def test_logging_and_streams(self):
        handler = ListHandler()
        root = logging.getLogger()
        old_level = root.level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        out, errs = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(errs):
                self._run_all()
        finally:
            root.removeHandler(handler)
            root.setLevel(old_level)
        blob = "\n".join(handler.lines) + out.getvalue() + errs.getvalue()
        for secret in [TEST_PW, self.path, self._tmp.name] + TEST_WORDS:
            self.assertNotIn(secret, blob)

    def test_no_logging_records_at_all(self):
        # assertNoLogs exists in Python 3.10+
        with self.assertNoLogs(level=logging.DEBUG):
            self._run_all()


if __name__ == "__main__":
    unittest.main()
