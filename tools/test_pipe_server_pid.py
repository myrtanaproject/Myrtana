"""Pre-audit L8: the window checks that the named pipe is held by the core it started, and the default
pipe name of the app is not predictable. No real named pipe: fake core and client objects."""

import os
import sys
import unittest

import myrtana_app as A
import run_node_ui as R


class FakeCore:
    def __init__(self, pid, alive=True):
        self._pid = pid
        self._alive = alive

    def alive(self):
        return self._alive

    def pid(self):
        return self._pid


class FakeClient:
    def __init__(self, server_pid):
        self._server_pid = server_pid
        self.exited = 0

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.exited += 1
        return False

    def server_pid(self):
        if isinstance(self._server_pid, Exception):
            raise self._server_pid
        return self._server_pid


class ServerPidMatches(unittest.TestCase):
    def test_same_pid(self):
        self.assertTrue(R.server_pid_matches(1234, 1234))

    def test_other_pid_refused(self):
        self.assertFalse(R.server_pid_matches(4321, 1234))

    def test_direct_child_accepted(self):
        self.assertTrue(R.server_pid_matches(4321, 1234, parent_of=lambda p: 1234))

    def test_child_of_other_refused(self):
        self.assertFalse(R.server_pid_matches(4321, 1234, parent_of=lambda p: 999))

    def test_parent_lookup_failure_refused(self):
        def boom(p):
            raise OSError("snapshot failed")
        self.assertFalse(R.server_pid_matches(4321, 1234, parent_of=boom))
        self.assertFalse(R.server_pid_matches(4321, 1234, parent_of=lambda p: None))

    def test_invalid_values_refused(self):
        for actual, expected in ((None, 1), (1, None), (0, 0), (-1, -1), (True, True),
                                 ("1", "1"), (1.0, 1.0)):
            self.assertFalse(R.server_pid_matches(actual, expected), (actual, expected))


class ConnectSpawnedPidCheck(unittest.TestCase):
    def test_matching_server_returned(self):
        client = FakeClient(1234)
        got = R.connect_spawned(FakeCore(1234), "p1", lambda pipe: client, timeout=1,
                                sleep=lambda s: None)
        self.assertIs(got, client)
        self.assertEqual(client.exited, 0)

    def test_foreign_server_refused_and_closed(self):
        client = FakeClient(os.getpid())   # a real process that is not a child of pid 1234
        with self.assertRaises(R.CoreStartError):
            R.connect_spawned(FakeCore(1234), "p1", lambda pipe: client, timeout=1,
                              sleep=lambda s: None)
        self.assertEqual(client.exited, 1)

    def test_unknown_server_pid_refused(self):
        for value in (None, OSError("Win32 code 5")):
            client = FakeClient(value)
            with self.assertRaises(R.CoreStartError):
                R.connect_spawned(FakeCore(1234), "p1", lambda pipe: client, timeout=1,
                                  sleep=lambda s: None)
            self.assertEqual(client.exited, 1)

    def test_spawned_server_ok_uses_parent_lookup(self):
        self.assertTrue(R._spawned_server_ok(FakeCore(10), FakeClient(11),
                                             parent_of=lambda p: 10))
        self.assertFalse(R._spawned_server_ok(FakeCore(10), FakeClient(11),
                                              parent_of=lambda p: 12))

    def test_core_process_pid(self):
        class P:
            pid = 777

            def poll(self):
                return None
        self.assertEqual(R.CoreProcess(P()).pid(), 777)

    @unittest.skipUnless(sys.platform == "win32", "Windows only")
    def test_parent_pid_of_this_process(self):
        self.assertEqual(R._parent_pid(os.getpid()), os.getppid())


class DefaultPipeName(unittest.TestCase):
    def test_random_suffix_and_valid_name(self):
        pipe = A.default_pipe()
        self.assertEqual(pipe, A.default_pipe(), "stable within the process")
        self.assertTrue(R.PIPE_NAME_RE.match(pipe))
        self.assertIn(str(os.getpid()), pipe)
        suffix = pipe.rsplit("-", 1)[1]
        self.assertEqual(len(suffix), 2 * A.PIPE_SUFFIX_BYTES)
        int(suffix, 16)
        self.assertNotEqual(pipe, "myrtana-app-%d" % os.getpid())


if __name__ == "__main__":
    unittest.main()
