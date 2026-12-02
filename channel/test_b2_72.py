"""Tests: regular completion of SID check threads (Windows transport).

Run from the project root (PowerShell):
    python -m unittest channel.test_b2_72 -v

Checked: the result.done flag, the deferred _close_abandoned close, repeated I/O
cancellation within the PEER_SID_CANCEL_WAIT_S window, the result.cancelled flag, closing from the worker
thread, a thread start failure, the temporary leak limit (the temporary safeguard marker).
TerminateThread is not used. All timeouts are small (module constants are patched).
"""

import pathlib
import sys
import threading
import time
import unittest
from unittest import mock

from channel import manager, windows_pipe
from channel.test_windows_pipe import JOIN_SECONDS, WINDOW, unique_pipe_name

IS_WINDOWS = sys.platform == "win32"


@unittest.skipUnless(IS_WINDOWS, "Windows named pipes")
class Task72Tests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.me = windows_pipe.current_user_sid()

    def setUp(self):
        self.name = unique_pipe_name()
        self._cleanup = []
        self.release = threading.Event()
        self.addCleanup(self.release.set)  # runs before the tearDown closes (LIFO)
        for const, value in (("PEER_SID_TIMEOUT_S", 0.1), ("PEER_SID_CANCEL_WAIT_S", 0.3)):
            patcher = mock.patch.object(windows_pipe, const, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self):
        for item in reversed(self._cleanup):
            try:
                item.close()
            except Exception:  # noqa: BLE001
                pass

    def accepted(self):
        lst = windows_pipe.WindowsListener(WINDOW, self.me, self.name)
        self._cleanup.append(lst)
        client = windows_pipe.connect_client(self.name)
        self._cleanup.append(client)
        conn = lst.accept()
        self._cleanup.append(conn)
        return lst, conn

    def hanging(self, seen):
        def hang(conn_, handle, result):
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

    # 1
    def test_worker_finishes_after_timeout_without_external_close(self):
        lst, conn = self.accepted()
        seen = []
        with self.hanging(seen):
            with self.assertLogs("channel.windows_pipe", level="WARNING"):
                self.assertIsNone(conn.peer_sid())
                self.assertTrue(conn._sid_leaked)
                self.assertTrue(seen[0].is_alive())
                self.assertFalse(conn._sid_result.done)
                self.assertEqual(lst._live, 1)
                self.release.set()  # the thread finishes by itself; close() is not called from outside
                self.wait_for(lambda: not seen[0].is_alive(), "the thread did not finish")
                self.wait_for(lambda: lst._live == 0, "the connection was not released")
        self.assertTrue(conn._sid_result.done)
        self.assertIsNone(conn._h, "_close_abandoned closed the handle")
        self.assertIsNone(conn._sid_result.thread_handle)

    # 2
    def test_cancel_retry_within_window(self):
        _, conn = self.accepted()
        seen = []
        calls = []
        real = windows_pipe._cancel_sid_io_calls

        def counting(handle, result):
            calls.append(time.monotonic())
            real(handle, result)

        with self.hanging(seen), \
                mock.patch.object(windows_pipe, "PEER_SID_CANCEL_WAIT_S", 0.5), \
                mock.patch.object(windows_pipe, "_cancel_sid_io_calls", counting):
            with self.assertLogs("channel.windows_pipe", level="ERROR"):
                self.assertIsNone(conn.peer_sid())
        self.assertGreaterEqual(len(calls), 2, calls)
        self.assertLess(calls[-1] - calls[0], 0.5 + 0.5)
        self.release.set()
        self.wait_for(lambda: conn._h is None, "the leaked connection was not closed by the thread")

    # 3
    def test_no_impersonation_after_timeout(self):
        _, conn = self.accepted()
        handle = conn._h
        fake = mock.Mock(return_value=0)
        with mock.patch.object(windows_pipe._adv, "ImpersonateNamedPipeClient", fake):
            # direct call: the timeout has already expired
            result = windows_pipe._PeerSidResult()
            result.cancelled = True
            conn._query_peer_sid(handle, result)
            self.assertEqual(fake.call_count, 0)
            self.assertIsNotNone(result.failure)
            self.assertTrue(result.reverted)
            # through the worker thread body
            result = windows_pipe._PeerSidResult()
            result.cancelled = True
            conn._peer_sid_worker(handle, result)
            self.assertEqual(fake.call_count, 0)
            self.assertTrue(result.done)
            # control: without cancellation the call happens
            result = windows_pipe._PeerSidResult()
            conn._query_peer_sid(handle, result)
            self.assertEqual(fake.call_count, 1)

    # 4
    def test_close_from_worker_thread_does_not_deadlock(self):
        _, conn = self.accepted()
        closed = []

        def closing(conn_, handle, result):
            conn_.close()  # from the worker thread, result.done is still false
            closed.append(conn_._h is not None)

        answers = []
        with mock.patch.object(windows_pipe.WindowsConnection, "_query_peer_sid", closing):
            caller = threading.Thread(target=lambda: answers.append(conn.peer_sid()), daemon=True)
            caller.start()
            caller.join(JOIN_SECONDS)
            self.assertFalse(caller.is_alive(), "close() from the worker thread hung")
        self.assertEqual(closed, [True], "under a live thread closing is deferred")
        self.assertEqual(answers, [None])
        self.assertIsNone(conn._h, "the deferred close was performed by the calling thread")

    # 5
    def test_thread_start_failure_closes_deferred(self):
        lst, conn = self.accepted()

        class FailingThread:
            def __init__(self, *args, **kwargs):
                pass

            def start(self):
                conn.close()  # deferred: the thread is still "alive" from the result.done point of view
                raise RuntimeError("can't start new thread")

        fake_threading = mock.Mock(wraps=threading)
        fake_threading.Thread = FailingThread
        with mock.patch.object(windows_pipe, "threading", fake_threading):
            with self.assertLogs("channel.windows_pipe", level="ERROR"):
                self.assertIsNone(conn.peer_sid())
        self.assertTrue(conn._sid_result.done)
        self.assertIsNone(conn._h, "the deferred close was performed")
        self.assertEqual(lst._live, 0)

        # Without a deferred close(): done is set, a late close() closes at once.
        lst2_name = unique_pipe_name()
        self.name = lst2_name
        lst2, conn2 = self.accepted()

        class PlainFailingThread(FailingThread):
            def start(self):
                raise RuntimeError("can't start new thread")

        fake_threading.Thread = PlainFailingThread
        with mock.patch.object(windows_pipe, "threading", fake_threading):
            with self.assertLogs("channel.windows_pipe", level="ERROR"):
                self.assertIsNone(conn2.peer_sid())
        self.assertTrue(conn2._sid_result.done)
        conn2.close()
        self.assertIsNone(conn2._h)
        self.assertEqual(lst2._live, 0)

    # 6
    def test_leak_limit_is_temporary_and_equals_five(self):
        self.assertEqual(windows_pipe.PEER_SID_LEAK_LIMIT, 5)
        self.assertEqual(manager.LEAK_LIMIT, 5)
        for module, marker in ((windows_pipe, "PEER_SID_LEAK_LIMIT = 5"),
                               (manager, "LEAK_LIMIT = windows_pipe.PEER_SID_LEAK_LIMIT")):
            text = pathlib.Path(module.__file__).read_text(encoding="utf-8")
            self.assertEqual(text.count(marker), 1, marker)
            near = text[max(0, text.index(marker) - 2500):text.index(marker)]
            self.assertIn("TEMPORARY SAFEGUARD", near, module.__name__)
            self.assertIn("temporary safeguard", near, module.__name__)
            self.assertIn("to be removed after the fix", near, module.__name__)

    # 7
    def test_worker_exception_is_logged_not_raised(self):
        _, conn = self.accepted()
        seen = []

        def broken_cancel(conn_, handle, result):
            raise RuntimeError("cancel hook failure")

        with self.hanging(seen), \
                mock.patch.object(windows_pipe.WindowsConnection, "_cancel_peer_sid_io", broken_cancel):
            with self.assertLogs("channel.windows_pipe", level="ERROR") as logs:
                self.assertIsNone(conn.peer_sid())  # the exception did not escape
        text = "\n".join(logs.output)
        self.assertIn("SID check I/O cancellation failure", text)
        self.assertIn("cancel hook failure", text)
        self.release.set()
        self.wait_for(lambda: conn._h is None, "the leaked connection was not closed by the thread")


if __name__ == "__main__":
    unittest.main()
