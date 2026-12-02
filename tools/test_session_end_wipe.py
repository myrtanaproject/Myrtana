""" tests: end-session hook (win_shutdown) and the core command "shutdown".

No Tk windows, no real ctypes subclassing, no real os._exit.
Run from tools: ..\\crypto\\v2\\.venv\\Scripts\\python.exe -B -m unittest test_session_end_wipe
"""

import contextlib
import io
import logging
import os
import re
import sys
import threading
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(_HERE), "crypto", "v2"))
sys.path.insert(0, _HERE)

import win_shutdown  # noqa: E402
import core_entry  # noqa: E402
import core_ipc  # noqa: E402
import local_ipc  # noqa: E402

WINDOW = core_ipc.Peer(role=local_ipc.ROLE_WINDOW)
CHANNEL = core_ipc.Peer(role=local_ipc.ROLE_CHANNEL)
CORE = core_ipc.Peer(role=local_ipc.ROLE_CORE)
SECRET = "SECRET-EXC-TEXT-158"
CYRILLIC = re.compile("[\u0400-\u04ff]")


class _Records(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)

    def text(self):
        return "\n".join(r.getMessage() + " " + str(r.exc_info) + " " + str(r.args)
                         for r in self.records)


class _LogCase(unittest.TestCase):
    def setUp(self):
        self.rec = _Records()
        self.logger = logging.getLogger("myrtana.win_shutdown")
        self.old_level = self.logger.level
        self.logger.setLevel(logging.DEBUG)
        self.logger.addHandler(self.rec)
        self.addCleanup(self.logger.removeHandler, self.rec)
        self.addCleanup(self.logger.setLevel, self.old_level)
        n = len(win_shutdown._installed)
        self.addCleanup(lambda: win_shutdown._installed.__delitem__(slice(n, None)))


class InstallTests(_LogCase):
    def test_non_windows_returns_false_and_calls_nothing(self):
        calls = []
        ok = win_shutdown.install(
            object(), lambda: None, platform="linux",
            get_hwnd=lambda r: calls.append("hwnd") or 1,
            subclass=lambda h, d: calls.append("sub") or True)
        self.assertIs(ok, False)
        self.assertEqual(calls, [])

    def test_zero_hwnd_returns_false(self):
        sub = []
        ok = win_shutdown.install(
            object(), lambda: None, platform="win32",
            get_hwnd=lambda r: 0, subclass=lambda h, d: sub.append(1) or True)
        self.assertIs(ok, False)
        self.assertEqual(sub, [])

    def test_subclass_error_returns_false_without_exception_text(self):
        def boom(h, d):
            raise RuntimeError(SECRET)
        ok = win_shutdown.install(object(), lambda: None, platform="win32",
                                  get_hwnd=lambda r: 1234, subclass=boom)
        self.assertIs(ok, False)
        self.assertTrue(self.rec.records)
        self.assertNotIn(SECRET, self.rec.text())
        self.assertNotIn("RuntimeError", self.rec.text())

    def test_install_true_and_callback_wired(self):
        seen = {}
        stops = []

        def sub(hwnd, dispatch):
            seen["hwnd"] = hwnd
            seen["dispatch"] = dispatch
            return True
        ok = win_shutdown.install(object(), lambda: stops.append(1), platform="win32",
                                  get_hwnd=lambda r: 1234, subclass=sub)
        self.assertIs(ok, True)
        self.assertEqual(seen["hwnd"], 1234)
        res = seen["dispatch"](win_shutdown.WM_QUERYENDSESSION, 0, 0, lambda: 7)
        self.assertEqual(res, 1)
        self.assertEqual(stops, [1])


class DispatchTests(_LogCase):
    def test_endsession_runs_stop_once_and_query_afterwards_is_guarded(self):
        stops = []
        hook = win_shutdown.EndSessionHook(lambda: stops.append(1))
        self.assertEqual(hook.dispatch(win_shutdown.WM_ENDSESSION, 1, 0, lambda: 5), 5)
        self.assertEqual(stops, [1])
        hook.dispatch(win_shutdown.WM_ENDSESSION, 1, 0, lambda: 5)
        self.assertEqual(stops, [1])
        # run_once is shared: WM_QUERYENDSESSION after the stop does not call it again
        self.assertEqual(hook.dispatch(win_shutdown.WM_QUERYENDSESSION, 0, 0, lambda: 5), 1)
        self.assertEqual(stops, [1])

    def test_endsession_false_wparam_does_not_stop(self):
        stops = []
        hook = win_shutdown.EndSessionHook(lambda: stops.append(1))
        hook.dispatch(win_shutdown.WM_ENDSESSION, 0, 0, lambda: 0)
        self.assertEqual(stops, [])

    def test_other_messages_go_to_call_old(self):
        stops = []
        hook = win_shutdown.EndSessionHook(lambda: stops.append(1))
        calls = []
        res = hook.dispatch(0x0001, 3, 4, lambda: calls.append(1) or 42)
        self.assertEqual(res, 42)
        self.assertEqual(calls, [1])
        self.assertEqual(stops, [])

    def test_failing_stop_still_allows_session_end_and_hides_text(self):
        def bad():
            raise RuntimeError(SECRET)
        hook = win_shutdown.EndSessionHook(bad)
        res = hook.dispatch(win_shutdown.WM_QUERYENDSESSION, 0, 0, lambda: 9)
        self.assertEqual(res, 1)
        self.assertTrue(hook.done)
        self.assertTrue(self.rec.records)
        self.assertNotIn(SECRET, self.rec.text())
        self.assertNotIn("RuntimeError", self.rec.text())


class ShutdownCommandTests(unittest.TestCase):
    def _run(self, peer):
        done = threading.Event()
        codes = []

        def fake_exit(code):
            codes.append(code)
            done.set()
        state = core_entry.CoreState()
        h = core_entry.handlers(state, shutdown_exit=fake_exit)
        fn = h["shutdown"]
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            reply = fn(peer) if getattr(fn, "core_wants_peer", False) else fn()
            fired = done.wait(2)
        return reply, fired, codes, err.getvalue()

    def test_window_shutdown_replies_empty_and_exits_with_zero(self):
        reply, fired, codes, err = self._run(WINDOW)
        self.assertEqual(reply, {})
        self.assertTrue(fired)
        self.assertEqual(codes, [0])
        self.assertIn(core_entry.SHUTDOWN_LOG, err)

    def test_shutdown_log_is_english(self):
        self.assertFalse(CYRILLIC.search(core_entry.SHUTDOWN_LOG))
        self.assertTrue(core_entry.SHUTDOWN_LOG.strip())

    def test_non_window_roles_are_refused_and_do_not_exit(self):
        state = core_entry.CoreState()
        codes = []
        h = core_entry.handlers(state, shutdown_exit=codes.append)
        fn = h["shutdown"]
        self.assertTrue(getattr(fn, "core_wants_peer", False))
        for peer in (CHANNEL, CORE):
            with self.assertRaises(core_ipc.CoreError) as cm:
                fn(peer)
            self.assertEqual(cm.exception.code, "FORBIDDEN_ROLE")
        threading.Event().wait(0.6)  # longer than SHUTDOWN_EXIT_DELAY_S
        self.assertEqual(codes, [])


if __name__ == "__main__":
    unittest.main()
