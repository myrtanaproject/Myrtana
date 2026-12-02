"""Tests for node_lock: one open node per computer session."""

import os
import secrets
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import node_lock  # noqa: E402

WIN = sys.platform == "win32"
TIMEOUT = 30

# Child: try to acquire the id; print "ok" or "blocked". With HOLD the child exits
# without releasing (simulates a crash).
CHILD_CODE = (
    "import sys\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "import node_lock\n"
    "lock = node_lock.acquire(sys.argv[2])\n"
    "print('blocked' if lock is None else 'ok')\n"
    "sys.stdout.flush()\n"
)


def run_child(node_id):
    """Run a child that tries to acquire node_id; return its stripped stdout."""
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.Popen(
        [sys.executable, "-c", CHILD_CODE, HERE, node_id],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    try:
        out, err = proc.communicate(timeout=TIMEOUT)
    except Exception:
        proc.kill()
        proc.communicate()
        raise
    if proc.returncode != 0:
        raise AssertionError("child failed: " + err)
    return out.strip()


class SameProcessTests(unittest.TestCase):
    def test_second_acquire_refused_then_reacquire_after_release(self):
        node_id = secrets.token_hex(8)
        first = node_lock.acquire(node_id)
        self.assertIsNotNone(first)
        try:
            self.assertIsNone(node_lock.acquire(node_id))
        finally:
            node_lock.release(first)
        again = node_lock.acquire(node_id)
        self.assertIsNotNone(again)
        node_lock.release(again)

    def test_release_is_idempotent_and_accepts_none(self):
        node_id = secrets.token_hex(8)
        lock = node_lock.acquire(node_id)
        node_lock.release(lock)
        node_lock.release(lock)
        node_lock.release(None)

    def test_none_node_id_never_blocks(self):
        a = node_lock.acquire(None)
        b = node_lock.acquire(None)
        try:
            self.assertIsNotNone(a)
            self.assertIsNotNone(b)
        finally:
            node_lock.release(a)
            node_lock.release(b)


@unittest.skipUnless(WIN, "named mutex across processes is Windows-only")
class CrossProcessTests(unittest.TestCase):
    def test_child_blocked_while_parent_holds_then_ok_after_release(self):
        node_id = secrets.token_hex(8)
        lock = node_lock.acquire(node_id)
        self.assertIsNotNone(lock)
        try:
            self.assertEqual(run_child(node_id), "blocked")
        finally:
            node_lock.release(lock)
        self.assertEqual(run_child(node_id), "ok")

    def test_different_ids_do_not_block(self):
        id_a = secrets.token_hex(8)
        id_b = secrets.token_hex(8)
        lock = node_lock.acquire(id_a)
        self.assertIsNotNone(lock)
        try:
            self.assertEqual(run_child(id_b), "ok")
        finally:
            node_lock.release(lock)

    def test_process_exit_without_release_frees_lock(self):
        node_id = secrets.token_hex(8)
        # The child acquires and exits without release (no cleanup of the lock).
        self.assertEqual(run_child(node_id), "ok")
        lock = node_lock.acquire(node_id)
        self.assertIsNotNone(lock, "lock must be free after the owner process exited")
        node_lock.release(lock)


if __name__ == "__main__":
    unittest.main()
