"""Tests of tools\\run_node_ui.py — --store as the expected path of the window; without windows, the core and
tkinter. Test values only.

Run from tools:  C:\\Python314\\python.exe -B -m unittest test_run_node_ui_store_path -v
"""

import io
import os
import unittest

import run_node_ui as R


class FakeClient:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeUi:
    def __init__(self):
        self.calls = []

    def run(self, client, expected_path):
        self.calls.append(expected_path)
        return R.RESULT_OPENED

    def close(self):
        pass


class FakeCore:
    """Substitution of the core for --store (spawn_core is not called): alive() and stop()."""

    def alive(self):
        return True

    def stop(self, client=None):
        pass


def run_main(argv, environ=None, core_factory=None):
    ui = FakeUi()
    err = io.StringIO()
    code = R.main(argv, client_factory=lambda pipe: FakeClient(),
                  ui_factory=lambda: ui, err=err, environ=environ,
                  core_factory=core_factory)
    return code, ui, err.getvalue()


class StoreArgTests(unittest.TestCase):
    def test_parse_store(self):
        p = os.path.join("D:" + os.sep, "M", "keys.sqlite")
        self.assertEqual(R.parse_args(["--pipe", "p1", "--store", p]), ("p1", p))

    def test_parse_without_store_is_none(self):
        self.assertEqual(R.parse_args(["--pipe", "p1"]), ("p1", None))

    def test_parse_blank_store_rejected(self):
        self.assertIsNone(R.parse_args(["--pipe", "p1", "--store", "  "]))

    def test_store_passed_as_expected_path(self):
        p = os.path.join("D:" + os.sep, "M", "keys.sqlite")
        code, ui, _ = run_main(["--pipe", "p1", "--store", p],
                               environ={"MYRTANA_STORE_PATH": "ignored-by-store"},
                               core_factory=lambda pipe, store: FakeCore())
        self.assertEqual(code, R.EXIT_OK)
        self.assertEqual(ui.calls, [p])

    def test_without_store_uses_env(self):
        env_path = os.path.join("E:" + os.sep, "fromenv", "keys.sqlite")
        code, ui, _ = run_main(["--pipe", "p1"], environ={"MYRTANA_STORE_PATH": env_path})
        self.assertEqual(code, R.EXIT_OK)
        self.assertEqual(ui.calls, [env_path])

    def test_without_store_and_env_uses_default_path(self):
        base = os.path.join("C:" + os.sep, "FakeLocal")
        code, ui, _ = run_main(["--pipe", "p1"], environ={"LOCALAPPDATA": base})
        self.assertEqual(code, R.EXIT_OK)
        self.assertEqual(ui.calls, [os.path.join(base, "Myrtana", "keys.sqlite")])

    def test_bad_args_exit_2_no_window(self):
        code, ui, text = run_main(["--store", "x"])
        self.assertEqual(code, R.EXIT_ARGS)
        self.assertEqual(ui.calls, [])
        self.assertIn("--store", text)
        self.assertIn("MYRTANA_STORE_PATH", text)


if __name__ == "__main__":
    unittest.main()
