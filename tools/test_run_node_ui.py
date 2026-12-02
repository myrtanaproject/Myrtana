"""Tests of tools\\run_node_ui.py (argument parsing, run_ui, main, exit codes) without
windows, the core and tkinter. Test values only."""

import importlib
import io
import os
import sys
import unittest
from unittest import mock

import run_node_ui as R

TEST_PW = "test-password-123"


class CoreErr(Exception):
    def __init__(self, code, text=""):
        super().__init__(text)
        self.code = code


class FakeClient:
    def __init__(self):
        self.entered = 0
        self.exited = 0

    def __enter__(self):
        self.entered += 1
        return self

    def __exit__(self, *a):
        self.exited += 1
        return False

    def call(self, name, **kw):
        raise AssertionError("must not be called")


class FakeUi:
    def __init__(self, outcome=None, run_exc=None):
        self.outcome = outcome
        self.run_exc = run_exc
        self.run_args = None
        self.closed = 0

    def run(self, client, expected_path):
        self.run_args = (client, expected_path)
        if self.run_exc is not None:
            raise self.run_exc
        return self.outcome

    def close(self):
        self.closed += 1


class FakeCore:
    """Substitution of the core started by the launcher: the real core is not started."""

    def __init__(self, pipe, store):
        self.pipe, self.store = pipe, store

    def alive(self):
        return True

    def stop(self, client=None):
        pass


class Harness:
    def __init__(self, outcome=None, client_exc=None, ui_exc=None, run_exc=None):
        self.client = FakeClient()
        self.ui = FakeUi(outcome, run_exc)
        self.client_exc = client_exc
        self.ui_exc = ui_exc
        self.pipes = []
        self.err = io.StringIO()

    def client_factory(self, pipe):
        self.pipes.append(pipe)
        if self.client_exc is not None:
            raise self.client_exc
        return self.client

    def ui_factory(self):
        if self.ui_exc is not None:
            raise self.ui_exc
        return self.ui

    def main(self, argv, environ=None):
        return R.main(argv, client_factory=self.client_factory, ui_factory=self.ui_factory,
                      err=self.err, environ=environ if environ is not None else {},
                      core_factory=FakeCore)


class ImportTests(unittest.TestCase):
    def test_import_without_tkinter(self):
        with mock.patch.dict(sys.modules, {"tkinter": None}):
            saved = sys.modules.pop("run_node_ui", None)
            try:
                mod = importlib.import_module("run_node_ui")
                self.assertTrue(callable(mod.main))
                self.assertEqual(mod.EXIT_ARGS, 2)
            finally:
                sys.modules["run_node_ui"] = saved

    def test_ui_node_importable_without_tkinter(self):
        with mock.patch.dict(sys.modules, {"tkinter": None}):
            sys.modules.pop("ui_node", None)
            try:
                un = R._ui_node()
                self.assertTrue(callable(un.do_create))
            finally:
                sys.modules.pop("ui_node", None)

    def test_constants(self):
        self.assertEqual((R.EXIT_OK, R.EXIT_FAILED, R.EXIT_ARGS), (0, 1, 2))
        self.assertIn("--pipe", R.USAGE)
        self.assertIn("--store", R.USAGE)
        self.assertTrue(os.path.isfile(os.path.join(R.V2_DIR, "ui_node.py")))


class ParseArgsTests(unittest.TestCase):
    def test_empty(self):
        self.assertIsNone(R.parse_args([]))

    def test_pipe_only(self):
        self.assertEqual(R.parse_args(["--pipe", "myrtana-test"]), ("myrtana-test", None))

    def test_pipe_and_store(self):
        self.assertEqual(R.parse_args(["--pipe", "p1", "--store", "  some.db  "]),
                         ("p1", "some.db"))

    def test_equals_form(self):
        self.assertEqual(R.parse_args(["--pipe=p1"]), ("p1", None))

    def test_invalid(self):
        bad = [["--store", "x.db"], ["--pipe"], ["--pipe", ""], ["--pipe", "bad name"],
               ["--pipe", "a\\b"], ["--pipe", "a" * 129], ["--pipe", "p", "--store", ""],
               ["--pipe", "p", "--store", "   "], ["--pipe", "p", "--unknown"],
               ["--pipe", "p", "extra"], ["--pipe", "p", "--password", TEST_PW], ["-h"]]
        for argv in bad:
            self.assertIsNone(R.parse_args(argv), argv)

    def test_pipe_max_len_ok(self):
        self.assertEqual(R.parse_args(["--pipe", "a" * 128])[0], "a" * 128)

    def test_accepts_tuple(self):
        self.assertEqual(R.parse_args(("--pipe", "p")), ("p", None))


class MainArgsTests(unittest.TestCase):
    def test_no_args(self):
        h = Harness()
        self.assertEqual(h.main([]), R.EXIT_ARGS)
        self.assertIn(R.USAGE, h.err.getvalue())
        self.assertEqual(h.pipes, [])
        self.assertEqual(h.ui.closed, 0)

    def test_bad_args(self):
        for argv in (["--pipe"], ["--pipe", "bad name"], ["--bogus"], ["--store", "x"]):
            h = Harness()
            self.assertEqual(h.main(argv), R.EXIT_ARGS)
            self.assertIn(R.USAGE, h.err.getvalue())
            self.assertEqual(h.pipes, [])

    def test_argv_none_uses_sys_argv(self):
        h = Harness(outcome=R.RESULT_OPENED)
        with mock.patch.object(sys, "argv", ["run_node_ui.py", "--pipe", "pp"]):
            code = R.main(None, client_factory=h.client_factory, ui_factory=h.ui_factory,
                          err=h.err, environ={})
        self.assertEqual(code, R.EXIT_OK)
        self.assertEqual(h.pipes, ["pp"])


class MainRunTests(unittest.TestCase):
    def test_created(self):
        h = Harness(outcome=R.RESULT_CREATED)
        self.assertEqual(h.main(["--pipe", "p1"]), R.EXIT_OK)
        self.assertIn(R.MSG_CREATED, h.err.getvalue())
        self.assertEqual(h.pipes, ["p1"])
        self.assertEqual((h.client.entered, h.client.exited, h.ui.closed), (1, 1, 1))
        self.assertIs(h.ui.run_args[0], h.client)

    def test_opened(self):
        h = Harness(outcome=R.RESULT_OPENED)
        self.assertEqual(h.main(["--pipe", "p1"]), R.EXIT_OK)
        self.assertIn(R.MSG_OPENED, h.err.getvalue())

    def test_closed_without_result(self):
        h = Harness(outcome=None)
        self.assertEqual(h.main(["--pipe", "p1"]), R.EXIT_FAILED)
        self.assertIn(R.MSG_NOTHING, h.err.getvalue())
        self.assertEqual((h.client.exited, h.ui.closed), (1, 1))

    def test_unknown_outcome_is_failure(self):
        h = Harness(outcome="something")
        self.assertEqual(h.main(["--pipe", "p1"]), R.EXIT_FAILED)

    def test_no_window(self):
        h = Harness(ui_exc=RuntimeError("secret " + TEST_PW))
        self.assertEqual(h.main(["--pipe", "p1"]), R.EXIT_FAILED)
        text = h.err.getvalue()
        self.assertIn(R.ERR_NO_WINDOW, text)
        self.assertNotIn(TEST_PW, text)
        self.assertEqual(h.pipes, [])

    def test_connect_error_with_code(self):
        h = Harness(client_exc=CoreErr("NOT_CONNECTED", TEST_PW))
        self.assertEqual(h.main(["--pipe", "p1"]), R.EXIT_FAILED)
        text = h.err.getvalue()
        self.assertNotIn(TEST_PW, text)
        un = R._ui_node()
        self.assertIn(un.node_error_text("NOT_CONNECTED", un.MODE_OPEN), text)
        self.assertEqual(h.ui.closed, 1)
        self.assertIsNone(h.ui.run_args)

    def test_connect_error_without_code(self):
        h = Harness(client_exc=OSError(TEST_PW))
        self.assertEqual(h.main(["--pipe", "p1"]), R.EXIT_FAILED)
        text = h.err.getvalue()
        self.assertIn(R.ERR_EXCHANGE, text)
        self.assertNotIn(TEST_PW, text)
        self.assertEqual(h.ui.closed, 1)

    def test_run_exception_closes_everything(self):
        h = Harness(run_exc=RuntimeError("boom"))
        with self.assertRaises(RuntimeError):
            h.main(["--pipe", "p1"])
        self.assertEqual((h.client.exited, h.ui.closed), (1, 1))

    def test_client_exit_error_ignored(self):
        h = Harness(outcome=R.RESULT_OPENED)
        h.client.__class__ = type("BadExit", (FakeClient,),
                                  {"__exit__": lambda self, *a: (_ for _ in ()).throw(OSError())})
        self.assertEqual(h.main(["--pipe", "p1"]), R.EXIT_OK)

    def test_err_output_has_no_secrets(self):
        for outcome in (R.RESULT_CREATED, R.RESULT_OPENED, None):
            h = Harness(outcome=outcome)
            h.main(["--pipe", "p1", "--store", "some-path.db"])
            self.assertNotIn("some-path.db", h.err.getvalue())
            self.assertNotIn(TEST_PW, h.err.getvalue())


class ExpectedPathTests(unittest.TestCase):
    def test_store_arg_wins(self):
        h = Harness(outcome=R.RESULT_OPENED)
        h.main(["--pipe", "p1", "--store", " given.db "],
               environ={"MYRTANA_STORE_PATH": "env.db"})
        self.assertEqual(h.ui.run_args[1], os.path.abspath("given.db"))

    def test_env_override(self):
        h = Harness(outcome=R.RESULT_OPENED)
        h.main(["--pipe", "p1"], environ={"MYRTANA_STORE_PATH": "env.db"})
        self.assertEqual(h.ui.run_args[1], "env.db")

    def test_localappdata_default(self):
        h = Harness(outcome=R.RESULT_OPENED)
        h.main(["--pipe", "p1"], environ={"LOCALAPPDATA": "base"})
        un = R._ui_node()
        self.assertEqual(h.ui.run_args[1], os.path.join("base", "Myrtana", un.STORE_FILE_NAME))


class RunUiTests(unittest.TestCase):
    def test_direct_call(self):
        h = Harness(outcome=R.RESULT_CREATED)
        code = R.run_ui("p1", "exp.db", client_factory=h.client_factory,
                        ui_factory=h.ui_factory, err=h.err)
        self.assertEqual(code, R.EXIT_OK)
        self.assertEqual(h.ui.run_args, (h.client, "exp.db"))

    def test_ui_close_error_not_masked_ok(self):
        h = Harness(outcome=None)
        self.assertEqual(R.run_ui("p1", None, client_factory=h.client_factory,
                                  ui_factory=h.ui_factory, err=h.err), R.EXIT_FAILED)


if __name__ == "__main__":
    unittest.main()
