"""Tests: the LEAK_REVERT_FAILED event on a failed impersonation revert in the leaked path.

After close() the SID check worker thread of a leaked connection only passes the failure
to the listener (on_revert_failed -> WindowsListener._leak_revert_failed, without logging); the event
is logged by the listener thread (accept/_wait_for_client/_refuse_until_closed/_release) via
_flush_revert_failures: log.error with the text "LEAK_REVERT_FAILED: ..." and
extra={"code": "LEAK_REVERT_FAILED"}, without SID and Contact_ID, with the revert error codes and the current
leak counter. The counter grows only in _connection_leaked (once per connection).
The _NoLogUnderClientToken filter is unchanged and not weakened.

Patching RevertToSelf and SetThreadToken to 0 leaves the worker thread in impersonation until it
finishes. SID check timeouts are reduced.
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
CODE = "LEAK_REVERT_FAILED"
SID_RE = re.compile(r"S-1-\d")
HEX32_RE = re.compile(r"[0-9a-fA-F]{64}")  # 32 bytes in hex


class _Capture(logging.Handler):
    """Collects the module logger records (after its filters)."""

    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)

    def events(self):
        return [r for r in list(self.records) if getattr(r, "code", None) == CODE]


@unittest.skipUnless(IS_WINDOWS, "Windows named pipes")
class Task83Tests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.me = windows_pipe.current_user_sid()

    def setUp(self):
        self.name = unique_pipe_name()
        self._cleanup = []
        self.release = threading.Event()
        self.leak_calls = []
        self.capture = _Capture()
        windows_pipe.log.addHandler(self.capture)
        self.addCleanup(windows_pipe.log.removeHandler, self.capture)
        self.addCleanup(self._close_all)
        self.addCleanup(self.release.set)  # runs first: hung threads are released
        self.patch(windows_pipe, "PEER_SID_TIMEOUT_S", 0.1)
        self.patch(windows_pipe, "PEER_SID_CANCEL_WAIT_S", 0.3)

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

    def revert_fails(self):
        self.patch(windows_pipe._adv, "RevertToSelf", return_value=0)
        self.patch(windows_pipe._adv, "SetThreadToken", return_value=0)

    def hang_sid(self):
        real = windows_pipe._token_user_sid

        def hanging(token):
            self.release.wait(JOIN_SECONDS)
            return real(token)

        self.patch(windows_pipe, "_token_user_sid", hanging)

    def listener(self):
        lst = windows_pipe.WindowsListener(WINDOW, self.me, self.name,
                                           on_leak=self.leak_calls.append)
        self._cleanup.append(lst)
        return lst

    def accepted(self, lst):
        client = windows_pipe.connect_client(self.name)
        self._cleanup.append(client)
        conn = lst.accept()
        self._cleanup.append(conn)
        return conn, client

    def leaked(self, lst):
        """A connection whose SID check hung: it leaked, the worker thread waits for release."""
        conn, _client = self.accepted(lst)
        self.assertIsNone(conn.peer_sid())
        self.assertTrue(conn._sid_leaked)
        return conn

    def accept_in_thread(self, lst):
        """The listener's accept() in the background: waits for a client (listener thread). Returns (thread, outcome)."""
        out = {}

        def run():
            out["thread"] = threading.current_thread()
            try:
                out["conn"] = lst.accept()
            except BaseException as exc:  # noqa: BLE001
                out["error"] = exc

        thread = threading.Thread(target=run, name="test-b2-83-accept", daemon=True)
        thread.start()
        return thread, out

    @staticmethod
    def wait_for(condition, what, timeout=3):
        deadline = time.monotonic() + timeout
        while not condition():
            if time.monotonic() > deadline:
                raise AssertionError(what)
            time.sleep(0.01)

    def finish_accept(self, thread, out):
        """Connect a client to the waiting accept() and wait for it to finish."""
        client = windows_pipe.connect_client(self.name)
        self._cleanup.append(client)
        thread.join(JOIN_SECONDS)
        self.assertFalse(thread.is_alive(), "accept did not finish")
        if "conn" in out:
            self._cleanup.append(out["conn"])

    # 1
    def test_revert_failure_leaked_path_emits_one_event_from_listener(self):
        lst = self.listener()
        self.hang_sid()
        self.leaked(lst)
        self.revert_fails()
        thread, out = self.accept_in_thread(lst)
        time.sleep(0.1)
        self.release.set()
        self.wait_for(lambda: self.capture.events(), "the LEAK_REVERT_FAILED event was not logged")
        time.sleep(0.2)
        events = self.capture.events()
        self.assertEqual(len(events), 1)
        record = events[0]
        self.assertTrue(record.getMessage().startswith("LEAK_REVERT_FAILED:"), record.getMessage())
        self.assertEqual(record.code, CODE)
        self.assertEqual(record.levelno, logging.ERROR)
        self.assertNotEqual(record.threadName, WORKER_NAME)
        self.assertIn(record.threadName, (threading.current_thread().name, "test-b2-83-accept"))
        self.assertEqual(record.thread, out["thread"].ident, "logged by the listener's accept thread")
        self.finish_accept(thread, out)
        self.assertEqual(len(self.capture.events()), 1)

    # 2
    def test_leaked_path_counts_leak_once(self):
        lst = self.listener()
        self.hang_sid()
        conn = self.leaked(lst)
        self.assertEqual(lst.leak_count, 1)
        self.assertEqual(self.leak_calls, [1])
        self.revert_fails()
        thread, out = self.accept_in_thread(lst)
        self.release.set()
        self.wait_for(lambda: self.capture.events(), "the event was not logged")
        self.wait_for(lambda: conn._h is None, "the connection was not closed")
        self.assertEqual(lst.leak_count, 1, "the leak is not counted twice")
        self.assertEqual(self.leak_calls, [1], "on_leak called once")
        self.assertEqual(len(self.capture.events()), 1)
        self.assertIn("leak count: 1", self.capture.events()[0].getMessage())
        self.finish_accept(thread, out)
        self.assertEqual(lst.leak_count, 1)

    # 3
    def test_event_has_no_sid_or_contact(self):
        lst = self.listener()
        self.hang_sid()
        self.leaked(lst)
        self.revert_fails()
        thread, out = self.accept_in_thread(lst)
        self.release.set()
        self.wait_for(lambda: self.capture.events(), "the event was not logged")
        record = self.capture.events()[0]
        texts = [record.getMessage()]
        for key, value in record.__dict__.items():
            if key in ("args", "msg"):
                continue
            texts.append(f"{key}={value}")
        for text in texts:
            self.assertIsNone(SID_RE.search(text), text)
            self.assertNotIn(self.me, text)
            self.assertIsNone(HEX32_RE.search(text), text)
            self.assertNotIn("Contact_ID", text)
        self.assertEqual(record.code, CODE)
        self.assertRegex(record.getMessage(), r"RevertToSelf: error \d+; SetThreadToken\(NULL\): error \d+")
        self.finish_accept(thread, out)

    # 4
    def test_normal_path_no_event(self):
        # Normal path without a leak: the revert succeeded.
        lst = self.listener()
        conn, _client = self.accepted(lst)
        self.assertEqual(conn.peer_sid(), self.me)
        lst._flush_revert_failures()
        self.assertEqual(self.capture.events(), [])

        # Leaked path, but the revert succeeded (regular RevertToSelf).
        name2 = unique_pipe_name()
        self.name = name2
        lst2 = self.listener()
        with mock.patch.object(windows_pipe, "_token_user_sid", self._hanging_real()):
            conn2 = self.leaked(lst2)
        self.release.set()
        self.wait_for(lambda: conn2._h is None, "the connection was not closed")
        self.assertTrue(conn2._sid_result.reverted)
        lst2._flush_revert_failures()
        self.assertEqual(lst2._revert_failures, [])

        # Leaked path: RevertToSelf failed, SetThreadToken succeeded.
        self.release.clear()
        self.name = unique_pipe_name()
        lst3 = self.listener()
        self.hang_sid()
        conn3 = self.leaked(lst3)
        self.patch(windows_pipe._adv, "RevertToSelf", return_value=0)
        self.patch(windows_pipe._adv, "SetThreadToken", return_value=1)
        self.release.set()
        self.wait_for(lambda: conn3._h is None, "the connection was not closed")
        self.assertTrue(conn3._sid_result.reverted)
        self.assertIsNone(conn3._sid_result.revert_errors)
        lst3._flush_revert_failures()
        lst3.close()
        lst.close()
        lst2.close()
        self.assertEqual(self.capture.events(), [])

    def _hanging_real(self):
        real = windows_pipe._token_user_sid

        def hanging(token):
            self.release.wait(JOIN_SECONDS)
            return real(token)

        return hanging

    # 5
    def test_event_not_duplicated_on_repeated_wakeups(self):
        lst = self.listener()
        self.hang_sid()
        self.leaked(lst)
        self.revert_fails()
        thread, out = self.accept_in_thread(lst)
        self.release.set()
        self.wait_for(lambda: self.capture.events(), "the event was not logged")
        for _ in range(3):
            lst._flush_revert_failures()
            lst._flush_revert_failures(reset=True)
        self.finish_accept(thread, out)
        # One more accept and closing the listener: _release also flushes the accumulated failures.
        thread2, out2 = self.accept_in_thread(lst)
        self.finish_accept(thread2, out2)
        lst.close()
        self.assertEqual(len(self.capture.events()), 1)

    # 6
    def test_two_failures_two_events(self):
        lst = self.listener()
        self.hang_sid()
        self.leaked(lst)
        self.leaked(lst)
        self.assertEqual(lst.leak_count, 2)
        self.revert_fails()
        thread, out = self.accept_in_thread(lst)
        self.release.set()
        self.wait_for(lambda: len(self.capture.events()) >= 2, "two events were not logged")
        time.sleep(0.2)
        events = self.capture.events()
        self.assertEqual(len(events), 2)
        for record in events:
            self.assertNotEqual(record.threadName, WORKER_NAME)
            self.assertEqual(record.thread, out["thread"].ident)
            self.assertTrue(record.getMessage().startswith("LEAK_REVERT_FAILED:"))
        self.assertEqual(lst.leak_count, 2)
        self.assertEqual(self.leak_calls, [1, 2])
        self.finish_accept(thread, out)
        self.assertEqual(len(self.capture.events()), 2)

    # 7
    def test_filter_still_suppresses_worker_records(self):
        filters = [f for f in windows_pipe.log.filters
                   if isinstance(f, windows_pipe._NoLogUnderClientToken)]
        self.assertEqual(len(filters), 1)
        flt = filters[0]
        record = logging.LogRecord(LOGGER, logging.ERROR, __file__, 1,
                                   "LEAK_REVERT_FAILED: x", None, None)
        record.code = CODE
        out = {}

        def run():
            windows_pipe._impersonation.active = True
            out["flagged"] = flt.filter(record)
            windows_pipe.log.error("record under the client token", extra={"code": CODE})
            windows_pipe._impersonation.active = False
            out["clear"] = flt.filter(record)
            del windows_pipe._impersonation.active

        thread = threading.Thread(target=run, name="test-b2-83-filter", daemon=True)
        thread.start()
        thread.join(JOIN_SECONDS)
        self.assertFalse(thread.is_alive())
        self.assertFalse(out["flagged"], "a record from a marked thread is dropped")
        self.assertTrue(out["clear"])
        self.assertEqual(self.capture.events(), [], "a record from impersonation did not reach the log")

    # 8
    def test_no_event_after_listener_closed_is_not_required(self):
        lst = self.listener()
        self.hang_sid()
        conn = self.leaked(lst)
        self.revert_fails()
        started = time.monotonic()
        closer = threading.Thread(target=lst.close, daemon=True)
        closer.start()
        closer.join(3)
        self.assertFalse(closer.is_alive(), "the listener's close() hung")
        self.assertLess(time.monotonic() - started, 3)
        self.release.set()
        self.wait_for(lambda: conn._h is None, "the connection was not closed")
        # An event after closing is not required (it may be absent): only the count is checked.
        self.assertEqual(lst.leak_count, 1)
        self.assertEqual(self.leak_calls, [1])
        self.assertLessEqual(len(self.capture.events()), 1)


if __name__ == "__main__":
    unittest.main()
