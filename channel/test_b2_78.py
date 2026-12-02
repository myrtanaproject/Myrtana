"""Tests: bounded waiting for overlapped I/O (Windows transport).

Run from the project root (PowerShell):
    python -m unittest channel.test_b2_78 -v

Checked: GetOverlappedResult is never called with waiting (bWait = TRUE); an operation timeout
with a confirmed cancellation is not a leak; with an unconfirmed cancellation it is a leak
(on_leak, _io_leaked, handle not closed); the deferred close and the channel-io-reaper thread;
a leaked connection is no longer used; for the listener - _leak_connect, the counter
(_connection_leaked), the limit event, a bounded wait time; normal I/O is
unchanged. The "no TerminateThread" item is already covered in test_b2_76 (Source tests) and is not
duplicated here. Patches of module constants and functions are restored in addCleanup; hung
test operations are released by closing the client or by a real CancelIoEx.
"""

import ast
import ctypes
import math
import pathlib
import sys
import threading
import time
import unittest
from ctypes import byref
from unittest import mock

from channel import windows_pipe
from channel.server import ListenerClosed
from channel.test_windows_pipe import WINDOW, unique_pipe_name

IS_WINDOWS = sys.platform == "win32"
SOURCE = pathlib.Path(windows_pipe.__file__)


class SourceTests(unittest.TestCase):
    """Checks of the source (platform-independent)."""

    # 1
    def test_bounded_wait_constant_is_finite_and_moderate(self):
        value = windows_pipe.IO_WAIT_TIMEOUT_S
        self.assertTrue(math.isfinite(value))
        self.assertGreater(value, 0)
        self.assertLessEqual(value, 60)
        tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
        calls = [n for n in ast.walk(tree)
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                 and n.func.attr == "GetOverlappedResult"]
        self.assertGreaterEqual(len(calls), 3)
        for call in calls:
            self.assertEqual(len(call.args), 4, ast.dump(call))
            wait = call.args[3]
            self.assertIsInstance(wait, ast.Constant, "bWait must be a literal")
            self.assertIs(wait.value, False, f"line {call.lineno}: GetOverlappedResult with waiting")
        # Text check: no code line (not a comment) with GetOverlappedResult(..., True).
        for number, line in enumerate(SOURCE.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("#", 1)[0]
            if "GetOverlappedResult(" in code and "True)" in code:
                self.fail(f"line {number}: {line.strip()}")


@unittest.skipUnless(IS_WINDOWS, "Windows named pipes")
class Task78Tests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        windows_pipe._load()
        cls.me = windows_pipe.current_user_sid()
        cls.real_k32 = windows_pipe._k32

    def setUp(self):
        self.name = unique_pipe_name()
        self.leaks = []
        self.closers = []
        self.addCleanup(self._close_all)

    def _close_all(self):
        for item in reversed(self.closers):
            try:
                item.close()
            except Exception:  # noqa: BLE001
                pass

    def patch(self, target, attr, value):
        patcher = mock.patch.object(target, attr, value)
        patcher.start()
        self.addCleanup(patcher.stop)  # runs before the closes added before it

    def listener(self, **kwargs):
        lst = windows_pipe.WindowsListener(WINDOW, self.me, self.name, on_leak=self.leaks.append, **kwargs)
        self.addCleanup(self._tidy_listener, lst)
        return lst

    def _tidy_listener(self, lst):
        """Release leaked waits by a real cancellation, close them and the listener."""
        real = self.real_k32
        for handle, ov, _event in list(lst._leaked_connects):
            real.CancelIoEx(handle, byref(ov))
        deadline = time.monotonic() + 1.0
        while lst._leaked_connects and time.monotonic() < deadline:
            if all(windows_pipe._io_finished(h, ov) for h, ov, _e in lst._leaked_connects):
                break
            time.sleep(0.01)
        try:
            lst._reap_leaked_connects()
        except Exception:  # noqa: BLE001
            pass
        lst.close()

    def accepted(self, **kwargs):
        lst = self.listener(**kwargs)
        client = windows_pipe.connect_client(self.name)
        self.closers.append(client)
        conn = lst.accept()
        self.closers.append(conn)
        return lst, conn, client

    def fake_k32(self, **overrides):
        fake = mock.Mock(wraps=self.real_k32)
        for name, value in overrides.items():
            setattr(fake, name, value)
        self.patch(windows_pipe, "_k32", fake)
        return fake

    def pending_read(self, conn, timeout_ms=100):
        buf = ctypes.create_string_buffer(64)
        return conn._io(windows_pipe._k32.ReadFile, buf, 64, conn._read_event, timeout_ms)

    def leaked_conn(self):
        """A connection with a leaked read operation: CancelIoEx "succeeds" but cancels nothing."""
        lst, conn, client = self.accepted()
        self.patch(windows_pipe, "IO_WAIT_TIMEOUT_S", 0.2)
        fake = self.fake_k32(CancelIoEx=mock.Mock(return_value=1))
        with self.assertLogs("channel.windows_pipe", level="ERROR"):
            result = self.pending_read(conn)
        return lst, conn, client, fake, result

    @staticmethod
    def wait_for(condition, what, timeout=2.0):
        deadline = time.monotonic() + timeout
        while not condition():
            if time.monotonic() > deadline:
                raise AssertionError(what)
            time.sleep(0.01)

    # 2
    def test_io_timeout_with_successful_cancel_is_not_leak(self):
        lst, conn, _client = self.accepted()
        self.patch(windows_pipe, "IO_WAIT_TIMEOUT_S", 0.2)
        fake = self.fake_k32()  # real CancelIoEx: the cancellation is confirmed
        result = self.pending_read(conn)
        self.assertEqual(result, (0, windows_pipe._IO_TIMED_OUT))
        self.assertGreaterEqual(fake.CancelIoEx.call_count, 1)
        self.assertEqual(lst.leak_count, 0)
        self.assertEqual(self.leaks, [])
        self.assertEqual(conn._io_leaked, [])
        conn.close()
        self.assertIsNone(conn._h, "handle closed")
        self.assertEqual(lst._live, 0)

    # 3
    def test_io_timeout_with_failed_cancel_is_leak(self):
        lst, conn, _client, _fake, result = self.leaked_conn()
        self.assertEqual(result, (0, windows_pipe._IO_TIMED_OUT))
        self.assertEqual(self.leaks, [1], "on_leak called once")
        self.assertEqual(lst.leak_count, 1)
        self.assertEqual(len(conn._io_leaked), 1)
        ov, buf, event = conn._io_leaked[0]
        self.assertIsInstance(ov, windows_pipe.OVERLAPPED)
        self.assertIsNotNone(buf)
        self.assertEqual(event, conn._read_event)
        self.assertIsNotNone(conn._h, "handle NOT closed")
        self.assertEqual(lst._live, 1)

    # 4
    def test_close_deferred_while_io_pending(self):
        lst, conn, client = self.accepted()
        handle = conn._h
        closing = mock.Mock(side_effect=windows_pipe._close_handle)
        self.patch(windows_pipe, "_close_handle", closing)
        self.patch(windows_pipe, "IO_WAIT_TIMEOUT_S", 0.2)
        self.fake_k32(CancelIoEx=mock.Mock(return_value=1))
        with self.assertLogs("channel.windows_pipe", level="ERROR"):
            self.pending_read(conn)

        def closed_count():
            return sum(1 for c in closing.call_args_list if c.args[0] == handle)

        conn.close()
        self.assertTrue(conn._io_close_deferred)
        self.assertEqual(conn._h, handle)
        self.assertEqual(closed_count(), 0, "while the operation is in progress, the handle is not closed")
        self.assertIsNotNone(conn._io_reaper)
        self.assertEqual(conn._io_reaper.name, "channel-io-reaper")
        client.close()  # the read operation completes (broken pipe)
        self.wait_for(lambda: conn._h is None, "the channel-io-reaper thread did not close the connection")
        self.wait_for(lambda: not conn._io_reaper.is_alive(), "the reaper thread did not finish")
        self.assertEqual(closed_count(), 1, "closed exactly once")
        conn.close()
        self.assertEqual(closed_count(), 1)

    # 5
    def test_leaked_io_next_read_returns_not_connected(self):
        _lst, conn, _client, _fake, _result = self.leaked_conn()
        start = time.monotonic()
        result = self.pending_read(conn, timeout_ms=1000)
        self.assertEqual(result, (0, windows_pipe.ERROR_PIPE_NOT_CONNECTED))
        self.assertEqual(conn.recv_bytes(), b"")
        self.assertLess(time.monotonic() - start, 0.5, "a repeated read must not wait")

    # 6
    def test_listener_leak_counted_and_limit_sets_event(self):
        lst = self.listener(leak_limit=1)
        self.patch(windows_pipe, "IO_WAIT_TIMEOUT_S", 0.3)
        # Client wait failure: cancellation "succeeds" but is not confirmed.
        self.fake_k32(CancelIoEx=mock.Mock(return_value=1),
                      WaitForMultipleObjects=mock.Mock(return_value=0xFFFFFFFF))
        counted = mock.Mock(wraps=lst._connection_leaked)
        self.patch(lst, "_connection_leaked", counted)
        self.assertEqual(self.real_k32.WaitForSingleObject(lst._limit_event, 0), windows_pipe.WAIT_TIMEOUT)
        with self.assertLogs("channel.windows_pipe", level="ERROR"):
            with self.assertRaises(Exception) as ctx:
                lst.accept()
        self.assertNotIsInstance(ctx.exception, ListenerClosed)
        counted.assert_called_once_with()
        self.assertEqual(lst.leak_count, 1)
        self.assertEqual(self.leaks, [1])
        self.assertEqual(len(lst._leaked_connects), 1)
        self.assertTrue(lst.leak_limit_reached)
        self.assertEqual(self.real_k32.WaitForSingleObject(lst._limit_event, 0), windows_pipe.WAIT_OBJECT_0,
                         "_limit_event is set")

    # 7
    def test_listener_bounded_wait_returns(self):
        lst = self.listener()
        limit = 0.3
        self.patch(windows_pipe, "IO_WAIT_TIMEOUT_S", limit)
        self.fake_k32(CancelIoEx=mock.Mock(return_value=1))
        outcome = []

        def run():
            try:
                lst.accept()
            except ListenerClosed:
                outcome.append("closed")
            except Exception as exc:  # noqa: BLE001
                outcome.append(repr(exc))

        thread = threading.Thread(target=run, daemon=True)
        start = time.monotonic()
        with self.assertLogs("channel.windows_pipe", level="ERROR"):
            thread.start()
            time.sleep(0.1)  # accept waits for a client
            lst.close()      # wakes the wait; the cancellation is not confirmed
            thread.join(limit + 2.0)
        elapsed = time.monotonic() - start
        self.assertFalse(thread.is_alive(), "accept hung on an unconfirmed cancellation")
        self.assertEqual(outcome, ["closed"])
        self.assertLess(elapsed, limit + 2.0)
        self.assertEqual(lst.leak_count, 1)

    # 8
    def test_normal_io_unchanged(self):
        lst, conn, client = self.accepted()
        fake = self.fake_k32()
        # Data arrives within the timeout (the operation is in progress first).
        conn.set_read_timeout(1500)
        timer = threading.Timer(0.1, client.send_bytes, args=(b"hello",))
        timer.daemon = True
        timer.start()
        self.addCleanup(timer.cancel)
        self.assertEqual(conn.recv_bytes(), b"hello")
        # The operation completes at once: the data is already in the pipe.
        client.send_bytes(b"world")
        time.sleep(0.05)
        self.assertEqual(conn.recv_bytes(), b"world")
        conn.send_bytes(b"ok")
        self.assertEqual(client.recv_bytes(), b"ok")
        self.assertEqual(lst.leak_count, 0)
        self.assertEqual(self.leaks, [])
        self.assertEqual(conn._io_leaked, [])
        calls = fake.GetOverlappedResult.call_args_list
        self.assertGreaterEqual(len(calls), 4)
        for call in calls:
            self.assertFalse(call.args[3], "GetOverlappedResult must be called with bWait = False")
        self.assertEqual(fake.CancelIoEx.call_count, 0, "no cancellation without a timeout")


if __name__ == "__main__":
    unittest.main()
