"""Window refusal creation while the window pipe name is still taken.

The first pipe instance cannot be created while another instance of the same name exists
(access denied). The manager must keep retrying in RESTARTING instead of switching to
UNAVAILABLE without a refusal, and a reset command or stop must interrupt the retries.
"""

import logging
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

from channel import manager, windows_pipe
from channel.manager import ChannelManager
from channel.test_manager import IS_WINDOWS, WINDOW, unique_pipe_name

WAIT_S = 20

_null_handler = logging.NullHandler()


def setUpModule():
    # Without a handler, logged retry failures would flood stderr.
    logging.getLogger("channel").addHandler(_null_handler)


def tearDownModule():
    logging.getLogger("channel").removeHandler(_null_handler)


@unittest.skipUnless(IS_WINDOWS, "Windows required")
class PipeBusyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.me = windows_pipe.current_user_sid()

    def setUp(self):
        self.pipe = unique_pipe_name("busy")
        self.holder = None
        self.threads = []
        self.managers = []
        # Short pauses keep the tests fast; the grace period is set per test.
        for name, value in (("REFUSER_RETRY_PAUSE_S", 0.02), ("REFUSER_RETRY_SLOW_PAUSE_S", 0.05)):
            patcher = mock.patch.object(manager, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        for mgr in self.managers:
            mgr.stop(WAIT_S)
        for thread in self.threads:
            thread.join(WAIT_S)
        self.release()

    def occupy(self):
        self.holder = windows_pipe.WindowsListener(WINDOW, self.me, self.pipe)

    def release(self):
        holder, self.holder = self.holder, None
        if holder is not None:
            holder.close()

    def make(self):
        mgr = ChannelManager(WINDOW, self.me, self.me, command=[sys.executable, "-c", "pass"],
                             pipe_name=self.pipe, ctl_pipe_name=unique_pipe_name("ctl"),
                             allowed_window_sids=[self.me], restart_delay=0.1,
                             stop_timeout=5.0, child_output=subprocess.DEVNULL)
        self.managers.append(mgr)
        return mgr

    def run_hold(self, mgr):
        """Run _hold_unavailable in a thread; the event is set when it returns."""
        done = threading.Event()

        def target():
            try:
                mgr._hold_unavailable()
            finally:
                done.set()

        thread = threading.Thread(target=target, name="test-hold", daemon=True)
        self.threads.append(thread)
        thread.start()
        return done

    def wait_until(self, condition, what, timeout=WAIT_S):
        deadline = time.monotonic() + timeout
        while not condition():
            self.assertLess(time.monotonic(), deadline, what)
            time.sleep(0.005)

    def pending(self, mgr):
        with mgr._cond:
            return mgr._refusal_pending

    def test_refuser_creation_fails_while_name_is_taken(self):
        self.occupy()
        mgr = self.make()
        with self.assertRaises(OSError):  # PermissionError: access denied
            manager._Refuser(WINDOW, self.me, self.pipe, [self.me], 1.0)
        self.release()
        refuser = manager._Refuser(WINDOW, self.me, self.pipe, [self.me], 1.0)
        refuser.stop()
        self.assertIsNotNone(mgr)

    def test_retries_in_restarting_then_unavailable_when_name_is_released(self):
        self.occupy()
        mgr = self.make()
        done = self.run_hold(mgr)
        self.wait_until(lambda: self.pending(mgr), "creation failure must be noted")
        self.assertEqual(mgr.state, manager.STATE_RESTARTING)
        self.assertFalse(done.is_set())
        self.release()
        self.assertTrue(mgr.wait_for_state(manager.STATE_UNAVAILABLE, WAIT_S),
                        "the refusal must be created once the name is free")
        self.assertFalse(self.pending(mgr))
        # The refusal now holds the name: a new first instance cannot be created.
        with self.assertRaises(OSError):
            windows_pipe.WindowsListener(WINDOW, self.me, self.pipe)
        mgr.stop(WAIT_S)
        self.assertTrue(done.wait(WAIT_S))

    def test_reset_limit_interrupts_retries(self):
        self.occupy()
        mgr = self.make()
        done = self.run_hold(mgr)
        self.wait_until(lambda: self.pending(mgr), "creation failure must be noted")
        self.assertEqual(mgr.reset_limit(), manager.STATE_RESTARTING)
        self.assertTrue(done.wait(WAIT_S), "reset must end the wait")
        self.assertFalse(mgr._reset_requested, "the reset request must be consumed")
        self.assertFalse(self.pending(mgr))
        self.assertNotEqual(mgr.state, manager.STATE_UNAVAILABLE)

    def test_stop_interrupts_retries(self):
        self.occupy()
        mgr = self.make()
        done = self.run_hold(mgr)
        self.wait_until(lambda: self.pending(mgr), "creation failure must be noted")
        mgr.stop(WAIT_S)
        self.assertTrue(done.wait(WAIT_S), "stop must end the wait")
        self.assertFalse(self.pending(mgr))
        self.assertNotEqual(mgr.state, manager.STATE_UNAVAILABLE)

    def test_one_error_logged_after_grace_period(self):
        self.occupy()
        mgr = self.make()
        with mock.patch.object(manager, "REFUSER_CREATE_GRACE_S", 0.1):
            with self.assertLogs("channel.manager", level="ERROR") as logs:
                done = self.run_hold(mgr)
                # Several slow retries pass after the grace period; the error is logged once.
                self.wait_until(lambda: any("within" in r.getMessage() for r in logs.records),
                                "the overdue error must be logged")
                attempts = []
                real = manager._Refuser

                def counting(*args, **kwargs):
                    attempts.append(1)
                    return real(*args, **kwargs)

                with mock.patch.object(manager, "_Refuser", counting):
                    self.wait_until(lambda: len(attempts) >= 5, "retries must continue")
                self.assertFalse(done.is_set())
                mgr.stop(WAIT_S)
                self.assertTrue(done.wait(WAIT_S))
        overdue = [r for r in logs.records
                   if r.levelno == logging.ERROR and r.exc_info is None and "within" in r.getMessage()]
        self.assertEqual(len(overdue), 1, [r.getMessage() for r in logs.records])


if __name__ == "__main__":
    unittest.main()
