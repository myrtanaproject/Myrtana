""" tests: run_node_ui._take_store_lock and main(--store) take a same-identity node lock.

No windows, no real core. Only test values. Run from tools:
    python -B -m unittest test_run_node_ui_store_lock
"""

import io
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest

import run_node_ui as R

if R.V2_DIR not in sys.path:
    sys.path.insert(0, R.V2_DIR)

import node_lock as NLK     # noqa: E402
import node_marker as NM    # noqa: E402

TOOLS_DIR = os.path.dirname(os.path.abspath(R.__file__))


def make_store(folder, with_marker):
    """Create a node-like store file in folder; with_marker -> real marker. Returns (path, id)."""
    path = os.path.join(folder, "node.db")
    conn = sqlite3.connect(path)
    for t in NM.STORE_TABLES:
        if t == "meta":
            conn.execute("CREATE TABLE meta (name TEXT PRIMARY KEY, value BLOB)")
        else:
            conn.execute("CREATE TABLE %s (id INTEGER PRIMARY KEY)" % t)
    for n in NM.STORE_META_ROWS:
        conn.execute("INSERT INTO meta VALUES (?, ?)", (n, b"x"))
    conn.commit()
    conn.close()
    node_id = NM.write_marker(folder) if with_marker else None
    return path, node_id


class StoreLockTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.folder = self._tmp.name
        self.held = []
        self.addCleanup(self._release_all)

    def _release_all(self):
        for lock in self.held:
            NLK.release(lock)

    def _take(self, store, err=None):
        err = io.StringIO() if err is None else err
        lock, code = R._take_store_lock(store, err)
        if lock is not None:
            self.held.append(lock)
        return lock, code

    def test_second_take_blocked_then_works_after_release(self):
        store, _ = make_store(self.folder, True)
        lock, code = self._take(store)
        self.assertIsNotNone(lock)
        self.assertIsNone(code)
        err = io.StringIO()
        lock2, code2 = R._take_store_lock(store, err)
        self.assertIsNone(lock2)
        self.assertEqual(code2, R.EXIT_NODE_OPEN_ELSEWHERE)
        self.assertIn(R.ERR_NODE_OPEN_ELSEWHERE, err.getvalue())
        NLK.release(lock)
        lock3, code3 = self._take(store)
        self.assertIsNotNone(lock3)
        self.assertIsNone(code3)

    def test_no_marker_locks_folder(self):
        store, node_id = make_store(self.folder, False)
        self.assertIsNone(node_id)
        err = io.StringIO()
        lock, code = R._take_store_lock(store, err)
        self.assertIsNotNone(lock)
        self.assertIsNone(code)
        self.assertEqual(err.getvalue(), "")
        self.held.append(lock)
        err2 = io.StringIO()
        lock2, code2 = R._take_store_lock(store, err2)
        self.assertIsNone(lock2)
        self.assertEqual(code2, R.EXIT_NODE_OPEN_ELSEWHERE)
        self.assertIn(R.ERR_NODE_OPEN_ELSEWHERE, err2.getvalue())
        NLK.release(lock)
        lock3, code3 = self._take(store)
        self.assertIsNotNone(lock3)
        self.assertIsNone(code3)

    def test_main_no_marker_store_locked_elsewhere(self):
        store, node_id = make_store(self.folder, False)
        self.assertIsNone(node_id)
        lock, _c = self._take(store)
        self.assertIsNotNone(lock)
        calls = []

        class FakeClient:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def call(self, name, **kw):
                return {}

        class FakeCore:
            def alive(self):
                return True

            def stop(self, client=None):
                pass

        class FakeUi:
            def run(self, client, expected):
                return None

        def core_factory(pipe, st):
            calls.append((pipe, st))
            return FakeCore()

        err = io.StringIO()
        rc = R.main(["--pipe", "p", "--store", store], client_factory=lambda p: FakeClient(),
                    ui_factory=lambda: FakeUi(), err=err, core_factory=core_factory)
        self.assertEqual(rc, R.EXIT_NODE_OPEN_ELSEWHERE)
        self.assertEqual(calls, [])
        self.assertIn(R.ERR_NODE_OPEN_ELSEWHERE, err.getvalue())

    def test_not_a_node_no_lock_no_error(self):
        err = io.StringIO()
        self.assertEqual(R._take_store_lock(self.folder, err), (None, None))
        # A missing store file means a node is being created: the folder is locked.
        lock, code = R._take_store_lock(os.path.join(self.folder, "missing.db"), err)
        self.assertIsNotNone(lock)
        self.assertIsNone(code)
        NLK.release(lock)
        junk = os.path.join(self.folder, "junk.db")
        with open(junk, "wb") as f:
            f.write(b"this is not sqlite")
        self.assertEqual(R._take_store_lock(junk, err), (None, None))
        self.assertEqual(err.getvalue(), "")

    @unittest.skipUnless(sys.platform == "win32", "named mutex across processes is Windows-only")
    def test_two_processes(self):
        store, _ = make_store(self.folder, True)
        code = (
            "import sys, io\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import run_node_ui as R\n"
            "lock, c = R._take_store_lock(sys.argv[2], io.StringIO())\n"
            "if c is not None:\n"
            "    print(c)\n"
            "elif lock is not None:\n"
            "    print('ok')\n"
            "else:\n"
            "    print('none')\n"
        )

        def child():
            p = subprocess.Popen([sys.executable, "-c", code, TOOLS_DIR, store],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                out, errs = p.communicate(timeout=30)
            except BaseException:
                p.kill()
                p.communicate()
                raise
            return out.strip(), errs

        lock, c = self._take(store)
        self.assertIsNotNone(lock)
        out, errs = child()
        self.assertEqual(out, str(R.EXIT_NODE_OPEN_ELSEWHERE), errs)
        NLK.release(lock)
        out, errs = child()
        self.assertEqual(out, "ok", errs)

    def test_main_store_locked_elsewhere(self):
        store, _ = make_store(self.folder, True)
        lock, _c = self._take(store)
        self.assertIsNotNone(lock)
        calls = []

        class FakeClient:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def call(self, name, **kw):
                return {}

        class FakeCore:
            def alive(self):
                return True

            def stop(self, client=None):
                pass

        class FakeUi:
            def run(self, client, expected):
                return None

        def core_factory(pipe, st):
            calls.append((pipe, st))
            return FakeCore()

        err = io.StringIO()
        rc = R.main(["--pipe", "p", "--store", store], client_factory=lambda p: FakeClient(),
                    ui_factory=lambda: FakeUi(), err=err, core_factory=core_factory)
        self.assertEqual(rc, R.EXIT_NODE_OPEN_ELSEWHERE)
        self.assertEqual(calls, [])
        self.assertIn(R.ERR_NODE_OPEN_ELSEWHERE, err.getvalue())


if __name__ == "__main__":
    unittest.main()
