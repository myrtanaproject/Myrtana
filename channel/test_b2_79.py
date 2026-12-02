"""Tests: the data wait limit on the client end of the pipe (CLIENT_DATA_WAIT_S).

Run from the project root (PowerShell):
    python -m unittest channel.test_b2_79 -v

Checked: the 60 s constant and the client's _data_wait_ms; a silent server gives TimeoutError with
CLIENT_DATA_TIMEOUT without closing the handle and without leak accounting; exactly one WARNING record
without SID, Contact_ID and data; data within the limit gives no record; an explicit
set_read_timeout takes precedence; the server end with None is still unbounded; with an
unconfirmed cancellation the leak path is still used. Small limits are substituted
via mock.patch.object with a restore in addCleanup; hanging operations are released by closing
the pipe ends.
"""

import logging
import re
import sys
import time
import unittest
from unittest import mock

from channel import windows_pipe
from channel.test_windows_pipe import WINDOW, unique_pipe_name

IS_WINDOWS = sys.platform == "win32"
LOGGER = "channel.windows_pipe"


class _Collect(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)


@unittest.skipUnless(IS_WINDOWS, "Windows named pipes")
class Task79Tests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        windows_pipe._load()
        cls.me = windows_pipe.current_user_sid()
        cls.real_k32 = windows_pipe._k32

    def setUp(self):
        self.name = unique_pipe_name()
        self.leaks = []
        self.client_leaks = []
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
        self.addCleanup(patcher.stop)

    def pair(self, data_wait_ms=200):
        """(listener, server end, client). The client limit is replaced with data_wait_ms."""
        if data_wait_ms is not None:
            self.patch(windows_pipe.ClientConnection, "_data_wait_ms", data_wait_ms)
        lst = windows_pipe.WindowsListener(WINDOW, self.me, self.name, on_leak=self.leaks.append)
        self.closers.append(lst)
        client = windows_pipe.connect_client(self.name)
        self.closers.append(client)
        client._on_leak = lambda: self.client_leaks.append(1)
        conn = lst.accept()
        self.closers.append(conn)
        return lst, conn, client

    def fake_k32(self, **overrides):
        fake = mock.Mock(wraps=self.real_k32)
        for name, value in overrides.items():
            setattr(fake, name, value)
        self.patch(windows_pipe, "_k32", fake)
        return fake

    def timed_out_log(self):
        """The client is silent: return the pipe log records (WARNING and above)."""
        _lst, _conn, client = self.pair()
        with self.assertLogs(LOGGER, level="WARNING") as cm:
            with self.assertRaises(TimeoutError):
                client.recv_bytes()
        return cm.records

    # 1
    def test_default_client_data_wait_is_60s_and_finite(self):
        self.assertEqual(windows_pipe.CLIENT_DATA_WAIT_S, 60.0)
        self.assertEqual(windows_pipe.ClientConnection._data_wait_ms,
                         int(windows_pipe.CLIENT_DATA_WAIT_S * 1000))
        self.assertEqual(windows_pipe.ClientConnection._data_wait_ms, 60000)

    # 2
    def test_client_silent_closes_without_leak_accounting(self):
        lst, _conn, client = self.pair()
        closing = mock.Mock()
        self.patch(windows_pipe, "_close_handle", closing)
        handle = client._h
        start = time.monotonic()
        with self.assertLogs(LOGGER, level="WARNING"):
            with self.assertRaises(TimeoutError) as ctx:
                client.recv_bytes()
        self.assertLess(time.monotonic() - start, 2.0)
        self.assertTrue(str(ctx.exception).startswith("CLIENT_DATA_TIMEOUT"), str(ctx.exception))
        self.assertEqual(self.leaks, [])
        self.assertEqual(self.client_leaks, [])
        self.assertEqual(lst.leak_count, 0)
        self.assertEqual(client._io_leaked, [])
        self.assertEqual(closing.call_count, 0, "recv_bytes does not close the handle itself")
        self.assertEqual(client._h, handle)

    # 3
    def test_timeout_writes_exactly_one_log_record(self):
        records = self.timed_out_log()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].levelno, logging.WARNING)
        self.assertIn("CLIENT_DATA_TIMEOUT", records[0].getMessage())

    # 4
    def test_timeout_log_has_no_secrets(self):
        _lst, conn, client = self.pair()
        secret = b"SECRET-PAYLOAD-xyz"
        conn.send_bytes(secret)
        self.assertEqual(client.recv_bytes(), secret)  # the client data went through, then silence
        with self.assertLogs(LOGGER, level="DEBUG") as cm:
            with self.assertRaises(TimeoutError):
                client.recv_bytes()
        text = "\n".join(r.getMessage() for r in cm.records)
        self.assertIn("CLIENT_DATA_TIMEOUT", text)
        self.assertIsNone(re.search(r"S-1-\d", text), text)
        self.assertIsNone(re.search(r"\b[0-9a-fA-F]{64}\b", text), text)
        self.assertNotIn(self.me, text)
        self.assertNotIn("SECRET", text)
        self.assertNotIn("Contact", text)
        self.assertIn(str(windows_pipe.CLIENT_DATA_WAIT_S), text)

    # 5
    def test_data_arriving_before_limit_no_log(self):
        _lst, conn, client = self.pair(data_wait_ms=1500)
        handler = _Collect()
        logger = logging.getLogger(LOGGER)
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)
        import threading
        timer = threading.Timer(0.1, conn.send_bytes, args=(b"hello",))
        timer.daemon = True
        timer.start()
        self.addCleanup(timer.cancel)
        self.assertEqual(client.recv_bytes(), b"hello")
        timeouts = [r for r in handler.records if "CLIENT_DATA_TIMEOUT" in r.getMessage()]
        self.assertEqual(timeouts, [])
        self.assertEqual(self.client_leaks, [])

    # 6
    def test_explicit_read_timeout_has_priority(self):
        _lst, _conn, client = self.pair(data_wait_ms=60000)
        client.set_read_timeout(150)
        seen = []
        real_io = client._io

        def spy(fn, buf, size, event, timeout_ms=None):
            seen.append(timeout_ms)
            return real_io(fn, buf, size, event, timeout_ms)

        client._io = spy
        start = time.monotonic()
        with self.assertRaises(TimeoutError) as ctx:
            client.recv_bytes()
        self.assertLess(time.monotonic() - start, 2.0)
        self.assertEqual(seen, [150])
        self.assertFalse(str(ctx.exception).startswith("CLIENT_DATA_TIMEOUT"))

    # 7
    def test_server_side_read_none_still_infinite_path(self):
        self.assertIsNone(windows_pipe.WindowsConnection._data_wait_ms)
        self.assertIsNone(windows_pipe._PipeEnd._data_wait_ms)
        self.assertNotEqual(windows_pipe.ClientConnection._data_wait_ms, None)
        _lst, conn, client = self.pair()
        self.assertIsNone(conn._data_wait_ms)
        conn.set_read_timeout(None)
        seen = []
        real_io = conn._io

        def spy(fn, buf, size, event, timeout_ms=None):
            seen.append(timeout_ms)
            return real_io(fn, buf, size, event, timeout_ms)

        conn._io = spy
        client.send_bytes(b"ping")
        self.assertEqual(conn.recv_bytes(), b"ping")
        self.assertEqual(seen, [None], "the server end does not get the client limit")

    # 8
    def test_unconfirmed_cancel_still_uses_leak_path(self):
        lst, conn, client = self.pair()
        self.patch(windows_pipe, "IO_WAIT_TIMEOUT_S", 0.2)
        self.fake_k32(CancelIoEx=mock.Mock(return_value=1))  # cancellation "succeeds" but cancels nothing
        closing = mock.Mock()
        self.patch(windows_pipe, "_close_handle", closing)
        handle = client._h
        start = time.monotonic()
        with self.assertLogs(LOGGER, level="WARNING"):
            with self.assertRaises(TimeoutError) as ctx:
                client.recv_bytes()
        self.assertLess(time.monotonic() - start, 0.2 + 0.2 + 2.0)
        self.assertTrue(str(ctx.exception).startswith("CLIENT_DATA_TIMEOUT"))
        self.assertEqual(len(client._io_leaked), 1, "operation in _io_leaked")
        self.assertEqual(self.client_leaks, [1], "leak counted (leak path)")
        self.assertEqual(client._h, handle)
        self.assertEqual(closing.call_count, 0, "handle not closed")


if __name__ == "__main__":
    unittest.main()
