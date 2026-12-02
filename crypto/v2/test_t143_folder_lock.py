"""Tests for node_lock.acquire_folder (folder lock for a node being created) and
run_node_ui._take_store_lock on a store path whose file does not exist yet.

Only temporary directories and test values. Run from crypto\\v2:
    python -B -m unittest test_t143_folder_lock
"""

import io
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS_DIR = os.path.abspath(os.path.join(HERE, "..", "..", "tools"))
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import node_lock as NLK        # noqa: E402
import run_node_ui as R        # noqa: E402


class FolderLockBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.folder = self._tmp.name
        self.held = []
        self.addCleanup(self._release_all)

    def _release_all(self):
        for lock in self.held:
            NLK.release(lock)

    def _lock(self, folder):
        lock = NLK.acquire_folder(folder)
        if lock is not None:
            self.held.append(lock)
        return lock


class AcquireFolderTests(FolderLockBase):
    def test_second_acquire_blocked_until_release(self):
        first = self._lock(self.folder)
        self.assertIsNotNone(first)
        self.assertIsNone(NLK.acquire_folder(self.folder))
        NLK.release(first)
        again = self._lock(self.folder)
        self.assertIsNotNone(again)

    def test_trailing_separator_is_same_folder(self):
        first = self._lock(self.folder)
        self.assertIsNotNone(first)
        self.assertIsNone(NLK.acquire_folder(self.folder + os.sep))

    @unittest.skipUnless(sys.platform == "win32", "case-insensitive paths are Windows only")
    def test_different_case_is_same_folder(self):
        first = self._lock(self.folder)
        self.assertIsNotNone(first)
        self.assertIsNone(NLK.acquire_folder(self.folder.upper()))
        self.assertIsNone(NLK.acquire_folder(self.folder.lower()))

    def test_different_folders_do_not_block(self):
        other = tempfile.TemporaryDirectory()
        self.addCleanup(other.cleanup)
        a = self._lock(self.folder)
        b = self._lock(other.name)
        self.assertIsNotNone(a)
        self.assertIsNotNone(b)

    def test_empty_and_none_give_non_blocking_token(self):
        for value in ("", "   ", None):
            first = self._lock(value)
            second = self._lock(value)
            self.assertIsNotNone(first, repr(value))
            self.assertIsNotNone(second, repr(value))
            self.assertFalse(first.is_real)
            self.assertIsNone(first.node_id)

    def test_mutex_name_matches_hash(self):
        self.assertEqual(NLK.folder_mutex_name(self.folder),
                         NLK.FOLDER_MUTEX_PREFIX + NLK.folder_hash(self.folder))
        self.assertEqual(NLK.folder_hash(self.folder), NLK.folder_hash(self.folder + os.sep))
        self.assertEqual(len(NLK.folder_hash(self.folder)), 32)


CHILD_CODE = (
    "import sys\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "import node_lock\n"
    "lock = node_lock.acquire_folder(sys.argv[2])\n"
    "print('blocked' if lock is None else 'ok')\n"
    "node_lock.release(lock)\n"
)


@unittest.skipUnless(sys.platform == "win32", "cross-process mutex test is Windows only")
class CrossProcessTests(FolderLockBase):
    def _child(self):
        proc = subprocess.Popen([sys.executable, "-c", CHILD_CODE, HERE, self.folder],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            out, err = proc.communicate(timeout=30)
        except Exception:
            proc.kill()
            proc.communicate()
            raise
        self.assertEqual(proc.returncode, 0, err)
        return out.strip()

    def test_child_blocked_while_parent_holds(self):
        lock = self._lock(self.folder)
        self.assertIsNotNone(lock)
        self.assertEqual(self._child(), "blocked")
        NLK.release(lock)
        self.assertEqual(self._child(), "ok")


class TakeStoreLockTests(FolderLockBase):
    def _take(self, store, err=None):
        err = io.StringIO() if err is None else err
        lock, code = R._take_store_lock(store, err)
        if lock is not None:
            self.held.append(lock)
        return lock, code, err

    def test_missing_store_locks_folder(self):
        store = os.path.join(self.folder, "node.db")
        lock, code, _ = self._take(store)
        self.assertIsNotNone(lock)
        self.assertIsNone(code)
        err = io.StringIO()
        lock2, code2, err2 = self._take(store, err)
        self.assertIsNone(lock2)
        self.assertEqual(code2, R.EXIT_NODE_OPEN_ELSEWHERE)
        self.assertEqual(code2, 4)
        self.assertIn(R.ERR_NODE_OPEN_ELSEWHERE, err2.getvalue())
        NLK.release(lock)
        lock3, code3, _ = self._take(store)
        self.assertIsNotNone(lock3)
        self.assertIsNone(code3)

    def test_marker_locks_by_node_id_and_no_marker_by_folder(self):
        import sqlite3
        import node_marker as NM
        # Node WITH marker: locked by node id.
        with tempfile.TemporaryDirectory() as marked:
            node_id = NM.write_marker(marked)
            first = NLK.acquire(node_id)
            self.assertIsNotNone(first)
            self.held.append(first)
            self.assertIsNone(NLK.acquire(node_id))
            NLK.release(first)
            again = NLK.acquire(node_id)
            self.assertIsNotNone(again)
            self.held.append(again)
        # Store WITHOUT marker: locked by folder.
        with tempfile.TemporaryDirectory() as bare:
            path = os.path.join(bare, "node.db")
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
            self.assertFalse(os.path.exists(os.path.join(bare, "myrtana.id")))
            first = self._lock(bare)
            self.assertIsNotNone(first)
            self.assertIsNone(NLK.acquire_folder(bare))

    def test_non_node_file_keeps_old_error_path(self):
        store = os.path.join(self.folder, "keys.sqlite")
        with open(store, "w", encoding="utf-8") as f:
            f.write("this is plain text, not a store")
        err = io.StringIO()
        lock, code, _ = self._take(store, err)
        self.assertIsNone(lock)
        self.assertIsNone(code)
        self.assertEqual(err.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
