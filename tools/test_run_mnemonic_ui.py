"""Tests of tools\\run_mnemonic_ui.py. Without tkinter windows, network and core."""

import io
import os
import subprocess
import sys
import unittest

import run_mnemonic_ui as r

_ui_mnemonic = r._ui_mnemonic()

WORDS = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot",
         "golf", "hotel", "india", "juliet", "kilo", "lima"]
MNEMONIC = " ".join(WORDS)
PASSWORD = "pw-Zq7!secretXY"


class FakeCoreError(Exception):
    """Like core_ipc.CoreError: the core code is in .code."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class LocalIPCError(Exception):
    """The class name matches local_ipc.LocalIPCError (the code catches it by name)."""


class FakeClient:
    def __init__(self, reply=None, exc=None):
        self.reply, self.exc = reply, exc
        self.calls = []
        self.entered = 0
        self.exited = 0

    def __enter__(self):
        self.entered += 1
        return self

    def __exit__(self, *a):
        self.exited += 1
        return False

    def call(self, name, **kw):
        self.calls.append(name)
        if self.exc is not None:
            raise self.exc
        return self.reply


class FakeUi:
    def __init__(self, restored=True):
        self.restored = restored
        self.backup_words = None
        self.backup_calls = 0
        self.restore_calls = 0
        self.closed = 0

    def show_backup(self, words):
        self.backup_calls += 1
        self.backup_words = list(words)

    def show_restore(self, client):
        self.restore_calls += 1
        return self.restored

    def close(self):
        self.closed += 1


def _prompt(*answers):
    it = iter(answers)
    return lambda text: next(it)


def _ok_reply():
    return {"mnemonic": MNEMONIC, "warning": "w"}


def _backup(client=None, ui=None, prompt=None, client_factory=None, ui_factory=None):
    client = client if client is not None else FakeClient(_ok_reply())
    ui = ui if ui is not None else FakeUi()
    err = io.StringIO()
    code = r.run_backup(
        "pipe1",
        client_factory=client_factory or (lambda pipe: client),
        prompt=prompt or _prompt(PASSWORD, PASSWORD),
        ui_factory=ui_factory or (lambda: ui),
        err=err)
    return code, err.getvalue(), client, ui


class _NoSecret:
    def assertNoSecrets(self, text):
        for w in WORDS:
            self.assertNotIn(w, text)
        self.assertNotIn(PASSWORD, text)


class ParseArgsTest(unittest.TestCase):
    def test_1_parse_args(self):
        self.assertIsNone(r.parse_args([]))
        self.assertIsNone(r.parse_args(["bogus", "--pipe", "p"]))
        self.assertIsNone(r.parse_args(["backup"]))
        self.assertIsNone(r.parse_args(["backup", "--pipe", "a b"]))
        self.assertIsNone(r.parse_args(["backup", "--pipe", "a" * 129]))
        self.assertIsNone(r.parse_args(["restore", "--pipe", "a/b"]))
        self.assertEqual(r.parse_args(["backup", "--pipe", "my.pipe-1"]), ("backup", "my.pipe-1"))
        self.assertEqual(r.parse_args(["restore", "--pipe", "p_2"]), ("restore", "p_2"))

    def test_2_main_usage(self):
        for argv in ([], ["bogus", "--pipe", "p"], ["backup"], ["restore", "--pipe", "a b"]):
            err = io.StringIO()
            code = r.main(argv, client_factory=lambda p: self.fail("client"),
                          prompt=lambda t: self.fail("prompt"),
                          ui_factory=lambda: self.fail("ui"), err=err)
            self.assertEqual(code, 2)
            self.assertTrue(err.getvalue().strip())
            self.assertIn(r.USAGE, err.getvalue())

    def test_14_constants(self):
        self.assertEqual(r.EXIT_OK, 0)
        self.assertEqual(r.EXIT_FAILED, 1)
        self.assertEqual(r.EXIT_ARGS, 2)


class BackupTest(_NoSecret, unittest.TestCase):
    def test_3_success(self):
        code, err, client, ui = _backup()
        self.assertEqual(code, r.EXIT_OK)
        self.assertEqual(ui.backup_words, WORDS)
        self.assertEqual(len(ui.backup_words), 12)
        self.assertEqual(ui.closed, 1)
        self.assertEqual(client.calls, ["create_node"])
        self.assertEqual(client.exited, 1)
        self.assertIn(r.MSG_BACKUP_CLOSED, err)
        self.assertNoSecrets(err)

    def test_3b_main_backup_success(self):
        client, ui, err = FakeClient(_ok_reply()), FakeUi(), io.StringIO()
        code = r.main(["backup", "--pipe", "p"], client_factory=lambda p: client,
                      prompt=_prompt(PASSWORD, PASSWORD), ui_factory=lambda: ui, err=err)
        self.assertEqual(code, 0)
        self.assertEqual(ui.backup_words, WORDS)
        self.assertNoSecrets(err.getvalue())

    def test_4_mismatch(self):
        code, err, client, ui = _backup(prompt=_prompt(PASSWORD, PASSWORD + "x"))
        self.assertEqual(code, r.EXIT_ARGS)
        self.assertEqual(client.calls, [])
        self.assertEqual(ui.backup_calls, 0)
        self.assertIn(r.ERR_PASSWORD_MISMATCH, err)
        self.assertNoSecrets(err)

    def test_5_empty_password(self):
        code, err, client, ui = _backup(prompt=_prompt("", ""))
        self.assertEqual(code, r.EXIT_ARGS)
        self.assertEqual(client.calls, [])
        self.assertEqual(client.entered, 0)
        self.assertEqual(ui.backup_calls, 0)
        self.assertIn(_ui_mnemonic.ERR_PASSWORD_EMPTY, err)

    def test_6_store_exists(self):
        client = FakeClient(exc=FakeCoreError("STORE_EXISTS"))
        code, err, client, ui = _backup(client=client)
        self.assertEqual(code, r.EXIT_FAILED)
        self.assertEqual(ui.backup_calls, 0)
        self.assertIn(_ui_mnemonic.backup_error_text("STORE_EXISTS"), err)
        self.assertNotIn(_ui_mnemonic.restore_error_text("STORE_EXISTS"), err)
        self.assertEqual(client.exited, 1)
        self.assertEqual(ui.closed, 1)
        self.assertNoSecrets(err)

    def test_7_bad_reply(self):
        code, err, client, ui = _backup(client=FakeClient({}))
        self.assertEqual(code, r.EXIT_FAILED)
        self.assertIn(_ui_mnemonic.ERR_BAD_REPLY, err)
        self.assertEqual(ui.backup_calls, 0)
        self.assertEqual(ui.closed, 1)
        self.assertNoSecrets(err)

    def test_8_ui_factory_fails(self):
        client = FakeClient(_ok_reply())

        def bad_ui():
            raise RuntimeError("no display " + MNEMONIC + PASSWORD)

        code, err, client, _ = _backup(client=client, ui_factory=bad_ui)
        self.assertEqual(code, r.EXIT_FAILED)
        self.assertEqual(client.calls, [])
        self.assertEqual(client.entered, 0)
        self.assertIn(r.ERR_NO_WINDOW, err)
        self.assertNoSecrets(err)

    def test_9_no_connection(self):
        def factory(pipe):
            raise LocalIPCError("pipe " + PASSWORD)

        code, err, client, ui = _backup(client_factory=factory)
        self.assertEqual(code, r.EXIT_FAILED)
        self.assertIn("No connection to the core.", err)
        self.assertEqual(ui.backup_calls, 0)
        self.assertEqual(ui.closed, 1)
        self.assertNoSecrets(err)

    def test_10_generic_error_no_secrets(self):
        client = FakeClient(exc=RuntimeError("boom " + MNEMONIC + " " + PASSWORD))
        code, err, client, ui = _backup(client=client)
        self.assertEqual(code, r.EXIT_FAILED)
        self.assertIn(r.ERR_EXCHANGE, err)
        self.assertNoSecrets(err)


class RestoreTest(unittest.TestCase):
    def _run(self, restored):
        client, ui, err = FakeClient(), FakeUi(restored), io.StringIO()
        code = r.run_restore("p", client_factory=lambda p: client, ui_factory=lambda: ui, err=err)
        return code, err.getvalue(), client, ui

    def test_11_restored(self):
        code, err, client, ui = self._run(True)
        self.assertEqual(code, 0)
        self.assertIn(r.MSG_RESTORED, err)
        self.assertNotIn(r.MSG_NOT_RESTORED, err)
        self.assertEqual((client.entered, client.exited, ui.closed), (1, 1, 1))

    def test_12_not_restored(self):
        # by code: the window was closed without restoring -> EXIT_FAILED (1); the outcome as the MSG_NOT_RESTORED line
        code, err, client, ui = self._run(False)
        self.assertEqual(code, r.EXIT_FAILED)
        self.assertIn(r.MSG_NOT_RESTORED, err)
        self.assertEqual((client.exited, ui.closed), (1, 1))

    def test_12b_no_connection(self):
        def factory(pipe):
            raise LocalIPCError()

        ui, err = FakeUi(), io.StringIO()
        code = r.run_restore("p", client_factory=factory, ui_factory=lambda: ui, err=err)
        self.assertEqual(code, r.EXIT_FAILED)
        self.assertIn("No connection to the core.", err.getvalue())
        self.assertEqual(ui.restore_calls, 0)
        self.assertEqual(ui.closed, 1)


class ErrorTextTest(unittest.TestCase):
    def test_backup_error_text_store_exists_is_specific(self):
        self.assertNotEqual(_ui_mnemonic.backup_error_text("STORE_EXISTS"),
                            _ui_mnemonic.restore_error_text("STORE_EXISTS"))
        self.assertEqual(_ui_mnemonic.backup_error_text("BAD_ARG"),
                         _ui_mnemonic.restore_error_text("BAD_ARG"))


class ImportTest(unittest.TestCase):
    def test_13_import_no_tkinter(self):
        here = os.path.dirname(os.path.abspath(__file__))
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        out = subprocess.run(
            [sys.executable, "-B", "-c",
             "import run_mnemonic_ui, sys; print('tkinter' in sys.modules)"],
            cwd=here, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0)
        self.assertEqual(out.stdout.strip(), "False")


if __name__ == "__main__":
    unittest.main()
