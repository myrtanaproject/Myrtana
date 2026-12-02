"""Tests: a thread stuck in a system call is not terminated forcibly.

Run from the project root (PowerShell):
    python -m unittest channel.test_b2_76 -v

Checked: the channel sources contain no TerminateThread (the THREAD_TERMINATE right on a thread
handle is allowed: CancelSynchronousIo needs it); cancellation goes through CancelIoEx and
CancelSynchronousIo; the pipe handle is closed only after the worker
thread finishes; a thread that did not finish is counted as a leak (WindowsListener._connection_leaked);
at the leak limit the listener closes the waiting instance and accepts no clients, the manager
moves to the LEAK_LIMIT state, which RESET_LIMIT does not clear; the channel process exits
with code EXIT_LEAK_LIMIT. Timeouts and limits are patched with small values (restored via
addCleanup); hung test threads are daemons and are released via an Event.
"""

import logging
import pathlib
import re
import sys
import threading
import time
import unittest
from unittest import mock

from channel import manager, process, protocol, windows_pipe
from channel.manager import ChannelManager
from channel.server import ListenerClosed
from channel.test_windows_pipe import JOIN_SECONDS, WINDOW, unique_pipe_name

IS_WINDOWS = sys.platform == "win32"
CHANNEL_DIR = pathlib.Path(__file__).resolve().parent
_null_handler = logging.NullHandler()


def setUpModule():
    logging.getLogger("channel").addHandler(_null_handler)


def tearDownModule():
    logging.getLogger("channel").removeHandler(_null_handler)


def source_files():
    return sorted(p for p in CHANNEL_DIR.glob("*.py") if not p.name.startswith("test_"))


def read_source(name):
    return (CHANNEL_DIR / name).read_text(encoding="utf-8")


class SourceTextTests(unittest.TestCase):
    """Checks of the source text (platform-independent)."""

    # 1
    def test_no_terminate_thread_in_channel_sources(self):
        files = source_files()
        self.assertIn("windows_pipe.py", [p.name for p in files])
        for path in files:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("TerminateThread", text, path.name)
        for name in ("windows_pipe.py", "process.py"):
            self.assertEqual(read_source(name).count("TerminateProcess"), 0, name)
        # TerminateProcess is allowed only in manager.py: a comment next to proc.kill().
        text = read_source("manager.py")
        self.assertGreaterEqual(text.count("TerminateProcess"), 1)
        for match in re.finditer("TerminateProcess", text):
            line_start = text.rfind("\n", 0, match.start()) + 1
            line = text[line_start:text.index("\n", match.start())]
            context = text[max(0, line_start - 300):match.end()]
            self.assertTrue("proc.kill()" in line or "proc.kill()" in context
                            or line.lstrip().startswith(("#", "*", "(")) or "task" in line
                            or "restart" in context, line)
        self.assertIn("proc.kill()  # TerminateProcess", text)
        # ctypes together with TerminateThread is not used anywhere.
        for path in files:
            self.assertIsNone(re.search(r"ctypes[^\n]*TerminateThread|TerminateThread[^\n]*ctypes",
                                        path.read_text(encoding="utf-8")), path.name)

    # 2
    def test_no_terminate_thread_in_windows_pipe_api(self):
        text = read_source("windows_pipe.py")
        self.assertIn("THREAD_TERMINATE", text, "thread handle right for CancelSynchronousIo")
        self.assertEqual(windows_pipe.THREAD_TERMINATE, 0x0001)
        self.assertNotIn("TerminateThread", text)
        self.assertNotIn("_k32.TerminateThread", text)
        self.assertNotIn('"TerminateThread"', text, "the TerminateThread prototype is not declared")
        self.assertIn('"CancelIoEx"', text)
        self.assertIn('"CancelSynchronousIo"', text)
        self.assertFalse(hasattr(windows_pipe, "TerminateThread"))


@unittest.skipUnless(IS_WINDOWS, "Windows named pipes")
class Task76Tests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.me = windows_pipe.current_user_sid()

    def setUp(self):
        self.name = unique_pipe_name()
        self._cleanup = []
        self.release = threading.Event()
        # Runs first (LIFO): hung threads are released before the connections are closed.
        self.addCleanup(self._close_all)
        self.addCleanup(self.release.set)
        for const, value in (("PEER_SID_TIMEOUT_S", 0.1), ("PEER_SID_CANCEL_WAIT_S", 0.3)):
            patcher = mock.patch.object(windows_pipe, const, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _close_all(self):
        for item in reversed(self._cleanup):
            try:
                item.close()
            except Exception:  # noqa: BLE001
                pass

    def listener(self, **kwargs):
        lst = windows_pipe.WindowsListener(WINDOW, self.me, self.name, **kwargs)
        self._cleanup.append(lst)
        return lst

    def accepted(self, lst):
        client = windows_pipe.connect_client(self.name)
        self._cleanup.append(client)
        conn = lst.accept()
        self._cleanup.append(conn)
        return conn

    def hanging(self, seen=None):
        def hang(conn_, handle, result):
            if seen is not None:
                seen.append(threading.current_thread())
            self.release.wait(JOIN_SECONDS)

        return mock.patch.object(windows_pipe.WindowsConnection, "_query_peer_sid", hang)

    @staticmethod
    def wait_for(condition, what, timeout=JOIN_SECONDS):
        deadline = time.monotonic() + timeout
        while not condition():
            if time.monotonic() > deadline:
                raise AssertionError(what)
            time.sleep(0.01)

    def leak_one(self, lst, seen=None):
        conn = self.accepted(lst)
        with self.hanging(seen), self.assertLogs("channel.windows_pipe", level="ERROR"):
            self.assertIsNone(conn.peer_sid())
        return conn

    def hold_manager(self, limit):
        """Manager without starting the channel process; supervision is only _hold_leak_limit in a thread."""
        patcher = mock.patch.object(manager, "LEAK_LIMIT", limit)
        patcher.start()
        self.addCleanup(patcher.stop)
        mgr = ChannelManager(WINDOW, self.me, self.me)

        def stop_holding():
            with mgr._cond:
                mgr._stopping = True
                mgr._cond.notify_all()

        thread = threading.Thread(target=mgr._hold_leak_limit, daemon=True)

        def finish():
            stop_holding()
            thread.join(JOIN_SECONDS)

        self.addCleanup(finish)
        return mgr, thread

    # 3
    def test_leak_counted_when_sid_thread_stays_alive(self):
        reports = []
        lst = self.listener(on_leak=reports.append)
        seen = []
        conn = self.accepted(lst)
        self.assertEqual(lst.leak_count, 0)
        with self.hanging(seen), self.assertLogs("channel.windows_pipe", level="ERROR"):
            self.assertIsNone(conn.peer_sid())
        self.assertTrue(seen[0].is_alive(), "the thread did not finish after cancellation")
        self.assertTrue(seen[0].daemon)
        self.assertTrue(conn._sid_leaked)
        self.assertFalse(conn._sid_result.done)
        self.assertEqual(lst._leaks, 1)
        self.assertEqual(lst.leak_count, 1)
        self.assertEqual(reports, [1])
        self.assertFalse(lst.leak_limit_reached)
        self.assertEqual(lst._live, 1, "the leaked connection stays open")

    # 4
    def test_close_deferred_until_done(self):
        lst = self.listener()
        seen = []
        conn = self.accepted(lst)
        pipe_handle = conn._h
        closed = []
        real_close = windows_pipe._close_handle

        def recording(handle):
            closed.append(handle)
            real_close(handle)

        with mock.patch.object(windows_pipe, "_close_handle", recording):
            with self.hanging(seen), self.assertLogs("channel.windows_pipe", level="ERROR"):
                self.assertIsNone(conn.peer_sid())
            self.assertTrue(seen[0].is_alive())
            conn.close()  # the thread is still running: closing is deferred
            conn.close()
            self.assertTrue(conn._close_deferred)
            self.assertEqual(conn._h, pipe_handle)
            self.assertNotIn(pipe_handle, closed, "the handle was closed under a live thread")
            self.release.set()
            self.wait_for(lambda: not seen[0].is_alive(), "the thread did not finish")
            self.wait_for(lambda: conn._h is None, "the handle was not closed after the thread finished")
            conn.close()  # a repeat does nothing
        self.assertEqual(closed.count(pipe_handle), 1, "closed exactly once")
        self.assertTrue(conn._sid_result.done)
        self.wait_for(lambda: lst._live == 0, "the connection counter was not decreased")

    # 5
    def test_cancel_io_called_for_pending_operations(self):
        lst = self.listener()
        conn = self.accepted(lst)
        handle = conn._h
        seen = []
        counting = []
        real = windows_pipe._cancel_sid_io_calls

        def spy(h, result):
            counting.append((time.monotonic(), h, result.thread_handle))
            real(h, result)

        wrapped = mock.Mock(wraps=windows_pipe._k32)
        with self.hanging(seen), \
                mock.patch.object(windows_pipe, "PEER_SID_CANCEL_WAIT_S", 0.5), \
                mock.patch.object(windows_pipe, "_cancel_sid_io_calls", spy), \
                mock.patch.object(windows_pipe, "_k32", wrapped):
            with self.assertLogs("channel.windows_pipe", level="ERROR"):
                self.assertIsNone(conn.peer_sid())
        self.assertGreaterEqual(len(counting), 2, "first cancellation and a repeat within the window")
        self.assertLess(counting[-1][0] - counting[0][0], 0.5 + 0.5)
        self.assertTrue(all(item[1] == handle for item in counting))
        self.assertGreaterEqual(wrapped.CancelIoEx.call_count, 2)
        self.assertGreaterEqual(wrapped.CancelSynchronousIo.call_count, 2)
        self.assertEqual(wrapped.CancelIoEx.call_args_list[0].args[0], handle)
        self.assertIsNone(wrapped.CancelIoEx.call_args_list[0].args[1])
        self.assertEqual([c for c in wrapped.mock_calls if "TerminateThread" in c[0]], [])

    # 6
    def test_leak_limit_reached_moves_channel_to_leak_limit(self):
        mgr, hold = self.hold_manager(2)
        lst = self.listener(leak_limit=2, on_leak=mgr._note_leaks)
        self.assertEqual(lst._leak_limit, 2)
        seen = []
        self.leak_one(lst, seen)
        self.assertFalse(lst.leak_limit_reached)
        self.assertEqual(windows_pipe._k32.WaitForSingleObject(lst._limit_event, 0), 0x102,
                         "the event is not set before the limit")
        self.assertEqual(mgr.leaks_total, 1)
        self.assertFalse(mgr.leak_limit_reached)
        self.leak_one(lst, seen)
        self.assertEqual(len(seen), 2)
        self.assertTrue(lst.leak_limit_reached)
        self.assertEqual(lst.leak_count, 2)
        self.assertEqual(windows_pipe._k32.WaitForSingleObject(lst._limit_event, 0), 0,
                         "_limit_event is set at the limit")
        self.assertEqual(mgr.leaks_total, 2)
        self.assertTrue(mgr.leak_limit_reached)
        with self.assertLogs("channel.manager", level="ERROR"):
            hold.start()
            self.assertTrue(mgr.wait_for_state(manager.STATE_LEAK_LIMIT, JOIN_SECONDS))
        # New connections are not accepted: accept() sleeps, the waiting instance is closed.
        accepted = []
        errors = []

        def accepting():
            try:
                accepted.append(lst.accept())
            except ListenerClosed:
                errors.append("closed")

        thread = threading.Thread(target=accepting, daemon=True)
        thread.start()
        thread.join(0.3)
        self.assertTrue(thread.is_alive(), "accept() does not return a connection after the limit")
        self.assertEqual(accepted, [])
        self.wait_for(lambda: lst._pending is None, "the waiting instance was not closed")
        with self.assertRaises(OSError):
            windows_pipe.connect_client(self.name, timeout_ms=200)
        lst.close()
        thread.join(JOIN_SECONDS)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, ["closed"])
        self.assertEqual(accepted, [])

    # 7
    def test_leak_limit_state_survives_until_core_restart(self):
        mgr, hold = self.hold_manager(2)
        mgr._note_leaks(2)
        with self.assertLogs("channel.manager", level="ERROR"):
            hold.start()
            self.assertTrue(mgr.wait_for_state(manager.STATE_LEAK_LIMIT, JOIN_SECONDS))
        self.assertEqual(mgr.reset_limit(), manager.STATE_LEAK_LIMIT)
        time.sleep(0.3)
        self.assertEqual(mgr.state, manager.STATE_LEAK_LIMIT)
        self.assertFalse(mgr._reset_requested)
        self.assertTrue(hold.is_alive(), "the state holds until the core stops")
        self.assertFalse(mgr.is_available)
        self.assertTrue(mgr.leak_limit_reached)
        self.assertIsNone(mgr.refusal_code)
        text = read_source("manager.py")
        self.assertIn("RESET_LIMIT does not clear the leak-limit state", text)
        self.assertIn("RESET_LIMIT does not clear this state", text)

    # 8
    def test_process_exit_on_leak_limit(self):
        patcher = mock.patch.object(windows_pipe, "PEER_SID_LEAK_LIMIT", 2)
        patcher.start()
        self.addCleanup(patcher.stop)
        proc = process.ChannelProcess(WINDOW, self.me, "token", pipe_name=unique_pipe_name(),
                                      ctl_pipe_name=unique_pipe_name())
        self.assertIsNone(proc._exit_code)
        proc._on_leak(1)
        self.assertIsNone(proc._exit_code, "the process works before the limit")
        self.assertFalse(proc._done.is_set())
        proc._on_leak(2)
        self.assertEqual(proc._exit_code, protocol.EXIT_LEAK_LIMIT)
        self.assertTrue(proc._done.is_set())
        proc._on_leak(3)
        self.assertEqual(proc._exit_code, protocol.EXIT_LEAK_LIMIT)


if __name__ == "__main__":
    unittest.main()
