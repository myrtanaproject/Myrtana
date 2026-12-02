"""Tests: nothing is logged from a thread that stayed in the client impersonation.

Checked: the _NoLogUnderClientToken filter on the channel.windows_pipe module logger and the
_impersonation.active mark, which _query_peer_sid sets after ImpersonateNamedPipeClient and
leaves (not reverted) on a failed revert. The worker thread is one-shot, the mark is a property
of the thread: the calling thread and non-leaked connections log as before.

Patching RevertToSelf and SetThreadToken to 0 leaves the worker thread in impersonation until it
finishes; tests that call _query_peer_sid directly do so in a separate thread.
"""

import logging
import re
import sys
import threading
import time
import unittest
from unittest import mock

from channel import windows_pipe
from channel.test_windows_pipe import JOIN_SECONDS, WINDOW, unique_pipe_name

IS_WINDOWS = sys.platform == "win32"
LOGGER = "channel.windows_pipe"
WORKER_NAME = "channel-peer-sid"
SID_RE = re.compile(r"S-1-\d")


class _Capture(logging.Handler):
    """Collects the module logger records (after its filters)."""

    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)


class _K32Proxy:
    """kernel32 wrapper: DisconnectNamedPipe and CloseHandle "report" an error.

    The real calls are made (the handles are closed), but the 0 result makes the close code
    log warnings. Remembers from which threads they were called.
    """

    def __init__(self, real):
        self._real = real
        self.calls = []  # (name, thread identifier)

    def __getattr__(self, name):
        return getattr(self._real, name)

    def DisconnectNamedPipe(self, handle):  # noqa: N802
        self.calls.append(("DisconnectNamedPipe", threading.get_ident()))
        self._real.DisconnectNamedPipe(handle)
        return 0

    def CloseHandle(self, handle):  # noqa: N802
        self.calls.append(("CloseHandle", threading.get_ident()))
        self._real.CloseHandle(handle)
        return 0


@unittest.skipUnless(IS_WINDOWS, "Windows named pipes")
class Task82Tests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.me = windows_pipe.current_user_sid()

    def setUp(self):
        self.name = unique_pipe_name()
        self._cleanup = []
        self.release = threading.Event()
        self.addCleanup(self._close_all)
        self.addCleanup(self.release.set)  # runs first: hung threads are released

    def _close_all(self):
        for item in reversed(self._cleanup):
            try:
                item.close()
            except Exception:  # noqa: BLE001
                pass

    def patch(self, *args, **kwargs):
        patcher = mock.patch.object(*args, **kwargs)
        patcher.start()
        self.addCleanup(patcher.stop)

    def accepted(self):
        lst = windows_pipe.WindowsListener(WINDOW, self.me, self.name)
        self._cleanup.append(lst)
        client = windows_pipe.connect_client(self.name)
        self._cleanup.append(client)
        conn = lst.accept()
        self._cleanup.append(conn)
        return conn, client

    def revert_fails(self, set_thread_token_result=0):
        self.patch(windows_pipe._adv, "RevertToSelf", return_value=0)
        self.patch(windows_pipe._adv, "SetThreadToken", return_value=set_thread_token_result)

    def in_thread(self, fn):
        """fn in a separate thread; returns (result, error, thread)."""
        out = {}

        def run():
            try:
                out["value"] = fn()
            except BaseException as exc:  # noqa: BLE001
                out["error"] = exc
            out["active"] = getattr(windows_pipe._impersonation, "active", False)

        thread = threading.Thread(target=run, name="test-b2-82", daemon=True)
        thread.start()
        thread.join(JOIN_SECONDS)
        self.assertFalse(thread.is_alive(), "the thread did not finish in time")
        if "error" in out:
            raise out["error"]
        return out

    @staticmethod
    def wait_for(condition, what, timeout=JOIN_SECONDS):
        deadline = time.monotonic() + timeout
        while not condition():
            if time.monotonic() > deadline:
                raise AssertionError(what)
            time.sleep(0.01)

    def probe_under_token(self):
        """Patched _token_user_sid: logs from the worker thread between Impersonate and Revert."""
        probed = []
        real = windows_pipe._token_user_sid

        def probe(token):
            probed.append(threading.current_thread().name)
            windows_pipe.log.warning("probe under impersonation")
            windows_pipe.log.error("probe ERROR under impersonation")
            return real(token)

        self.patch(windows_pipe, "_token_user_sid", probe)
        return probed

    # 1
    def test_revert_failure_normal_path_closes_and_suppresses_log_under_token(self):
        conn, _client = self.accepted()
        probed = self.probe_under_token()
        self.revert_fails()
        with self.assertLogs(LOGGER, level="DEBUG") as logs:
            self.assertIsNone(conn.peer_sid())
        self.assertIsNone(conn._h, "connection closed")
        self.assertEqual(probed, [WORKER_NAME], "the probe from the worker thread ran")
        errors = [r for r in logs.records if r.levelno == logging.ERROR]
        self.assertTrue(any("impersonation revert failure" in r.getMessage() for r in errors),
                        [r.getMessage() for r in logs.records])
        for record in logs.records:
            self.assertNotEqual(record.threadName, WORKER_NAME, record.getMessage())
            self.assertNotEqual(record.thread, conn._sid_worker.ident, record.getMessage())
            self.assertNotIn("probe", record.getMessage())
        self.assertEqual(threading.current_thread().name, logs.records[0].threadName)

    # 2
    def test_revert_failure_leaked_path_closes_without_log_from_worker(self):
        self.patch(windows_pipe, "PEER_SID_TIMEOUT_S", 0.1)
        self.patch(windows_pipe, "PEER_SID_CANCEL_WAIT_S", 0.3)
        conn, _client = self.accepted()
        pipe_handle = conn._h
        workers = []
        real = windows_pipe._token_user_sid

        def hanging(token):
            workers.append(threading.current_thread())
            self.release.wait(JOIN_SECONDS)
            return real(token)

        self.patch(windows_pipe, "_token_user_sid", hanging)
        self.revert_fails()
        proxy = _K32Proxy(windows_pipe._k32)
        self.patch(windows_pipe, "_k32", proxy)
        with self.assertLogs(LOGGER, level="ERROR"):
            self.assertIsNone(conn.peer_sid())
        self.assertTrue(conn._sid_leaked)
        self.assertEqual(conn._h, pipe_handle, "the handle is open until the thread is released")
        capture = _Capture()
        windows_pipe.log.addHandler(capture)
        self.addCleanup(windows_pipe.log.removeHandler, capture)
        self.release.set()
        self.wait_for(lambda: conn._h is None, "the handle was not closed by the worker thread")
        worker = workers[0]
        worker.join(JOIN_SECONDS)
        self.assertFalse(worker.is_alive())
        self.assertFalse(conn._sid_result.reverted)
        by_worker = {name for name, ident in proxy.calls if ident == worker.ident}
        self.assertIn("CloseHandle", by_worker, "the worker thread performed the close")
        self.assertIn("DisconnectNamedPipe", by_worker)
        self.assertEqual([r.getMessage() for r in capture.records if r.thread == worker.ident], [],
                         "nothing is logged from the worker thread")

    # 3
    def test_revert_failure_setthreadtoken_same_behavior(self):
        # Normal path: RevertToSelf and SetThreadToken(NULL) fail.
        conn, _client = self.accepted()
        self.revert_fails(set_thread_token_result=0)
        seen = []
        real_query = windows_pipe.WindowsConnection._query_peer_sid

        def spy(conn_, handle, result):
            real_query(conn_, handle, result)
            seen.append(result)

        self.patch(windows_pipe.WindowsConnection, "_query_peer_sid", spy)
        with self.assertLogs(LOGGER, level="DEBUG") as logs:
            self.assertIsNone(conn.peer_sid())
        self.assertIsNone(conn._h)
        self.assertIn("SetThreadToken(NULL): error", seen[0].failure)
        self.assertFalse(seen[0].reverted)
        self.assertTrue(any("impersonation revert failure" in r.getMessage() and r.levelno == logging.ERROR
                            for r in logs.records))
        self.assertTrue(all(r.threadName != WORKER_NAME for r in logs.records))

        # Leaked connection path with the same failure.
        self.patch(windows_pipe, "PEER_SID_TIMEOUT_S", 0.1)
        self.patch(windows_pipe, "PEER_SID_CANCEL_WAIT_S", 0.3)
        conn2, _client2 = self.accepted_again()
        workers = []
        real_sid = windows_pipe._token_user_sid

        def hanging(token):
            workers.append(threading.current_thread())
            self.release.wait(JOIN_SECONDS)
            return real_sid(token)

        self.patch(windows_pipe, "_token_user_sid", hanging)
        proxy = _K32Proxy(windows_pipe._k32)
        self.patch(windows_pipe, "_k32", proxy)
        with self.assertLogs(LOGGER, level="ERROR"):
            self.assertIsNone(conn2.peer_sid())
        capture = _Capture()
        windows_pipe.log.addHandler(capture)
        self.addCleanup(windows_pipe.log.removeHandler, capture)
        self.release.set()
        self.wait_for(lambda: conn2._h is None, "the handle was not closed by the worker thread")
        workers[0].join(JOIN_SECONDS)
        self.assertTrue(any(ident == workers[0].ident for _name, ident in proxy.calls))
        self.assertEqual([r for r in capture.records if r.thread == workers[0].ident], [])

    def accepted_again(self):
        self.name = unique_pipe_name()
        return self.accepted()

    # 4
    def test_normal_path_unchanged(self):
        conn, client = self.accepted()
        with self.assertLogs(LOGGER, level="DEBUG") as logs:
            windows_pipe.log.warning("marker: logging works")
            self.assertEqual(conn.peer_sid(), self.me)
        self.assertFalse(any("revert failure" in r.getMessage() for r in logs.records))
        self.assertTrue(any("marker" in r.getMessage() for r in logs.records))
        self.assertIsNotNone(conn._h)
        conn.send_bytes(b"pong")
        self.assertEqual(client.recv_bytes(), b"pong")
        # Direct call in a separate thread: the mark is cleared after finally, records are visible.
        conn2, _client2 = self.accepted_again()
        result = windows_pipe._PeerSidResult()
        out = self.in_thread(lambda: windows_pipe.WindowsConnection._query_peer_sid(
            conn2, conn2._h, result))
        self.assertTrue(result.reverted)
        self.assertEqual(clean_or_none(result.sid), self.me)
        self.assertFalse(out["active"], "after a successful revert the mark is False")
        self.assertIs(windows_pipe._impersonation.__dict__.get("active", False), False)

    # 5
    def test_filter_flag_is_per_thread(self):
        conn, _client = self.accepted()
        self.revert_fails()
        result = windows_pipe._PeerSidResult()
        out = self.in_thread(lambda: windows_pipe.WindowsConnection._query_peer_sid(
            conn, conn._h, result))
        self.assertFalse(result.reverted)
        self.assertTrue(out["active"], "the mark stayed in the worker thread")
        self.assertFalse(getattr(windows_pipe._impersonation, "active", False),
                         "there is no mark in the test thread")
        with self.assertLogs(LOGGER, level="ERROR") as logs:
            windows_pipe.log.error("error from the calling thread")
        self.assertEqual([r.getMessage() for r in logs.records], ["error from the calling thread"])

    # 6
    def test_filter_is_attached_to_module_logger(self):
        filters = [f for f in windows_pipe.log.filters
                   if isinstance(f, windows_pipe._NoLogUnderClientToken)]
        self.assertEqual(len(filters), 1)
        self.assertEqual(windows_pipe.log.name, LOGGER)
        flt = filters[0]
        record = logging.LogRecord(LOGGER, logging.ERROR, __file__, 1, "x", None, None)

        def check():
            windows_pipe._impersonation.active = True
            suppressed = flt.filter(record)
            windows_pipe._impersonation.active = False
            passed = flt.filter(record)
            del windows_pipe._impersonation.active
            return suppressed, passed, flt.filter(record)

        suppressed, passed, no_attr = self.in_thread(check)["value"]
        self.assertFalse(suppressed)
        self.assertTrue(passed)
        self.assertTrue(no_attr, "without the mark the record passes")

    # 7
    def test_no_secrets_in_suppressed_or_logged_records(self):
        messages = []
        # Normal path with a revert failure.
        conn, _client = self.accepted()
        self.revert_fails()
        with self.assertLogs(LOGGER, level="DEBUG") as logs:
            self.assertIsNone(conn.peer_sid())
        messages += [r.getMessage() + (r.exc_text or "") for r in logs.records]
        # Leaked path.
        self.patch(windows_pipe, "PEER_SID_TIMEOUT_S", 0.1)
        self.patch(windows_pipe, "PEER_SID_CANCEL_WAIT_S", 0.3)
        conn2, _client2 = self.accepted_again()
        real_sid = windows_pipe._token_user_sid

        def hanging(token):
            self.release.wait(JOIN_SECONDS)
            return real_sid(token)

        self.patch(windows_pipe, "_token_user_sid", hanging)
        capture = _Capture()
        windows_pipe.log.addHandler(capture)
        self.addCleanup(windows_pipe.log.removeHandler, capture)
        self.patch(windows_pipe, "_k32", _K32Proxy(windows_pipe._k32))
        with self.assertLogs(LOGGER, level="ERROR") as logs2:
            self.assertIsNone(conn2.peer_sid())
        messages += [r.getMessage() for r in logs2.records]
        self.release.set()
        self.wait_for(lambda: conn2._h is None, "handle not closed")
        messages += [r.getMessage() for r in capture.records]
        self.assertTrue(messages)
        for text in messages:
            self.assertIsNone(SID_RE.search(text), text)
            self.assertNotIn(self.me, text)
            self.assertNotIn(WINDOW, text)
            self.assertNotIn("token", text.lower().replace("setthreadtoken", ""), text)


def clean_or_none(value):
    return windows_pipe.clean_sid(value)


if __name__ == "__main__":
    unittest.main()
