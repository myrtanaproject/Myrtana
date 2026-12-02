"""Tests for core spawning in tools\\run_node_ui.py (spawn_core, connect_spawned,
CoreProcess.stop, main with/without --store). No real core, no real signals, no tkinter.
Only test values."""

import io
import os
import signal
import subprocess
import sys
import unittest
from unittest import mock

import run_node_ui as R

TEST_PW = "test-password-123"
TEST_MNEMONIC = "alpha bravo charlie delta echo foxtrot"
STORE = os.path.abspath(os.path.join("some_dir", "secret-store.db"))


class FakeProc:
    def __init__(self, log=None, polls=None, wait_exc=None):
        self.log = [] if log is None else log
        self.polls = polls          # None -> running; else value of poll()
        self.wait_exc = wait_exc    # exception for the first wait() (hang)
        self.waits = 0
        self.signals = []

    def poll(self):
        return self.polls

    def send_signal(self, sig):
        self.signals.append(sig)
        self.log.append(("signal", sig))

    def terminate(self):
        self.log.append(("terminate",))

    def kill(self):
        self.log.append(("kill",))

    def wait(self, timeout=None):
        self.waits += 1
        self.log.append(("wait", timeout))
        if self.wait_exc is not None and self.waits == 1:
            raise self.wait_exc
        return 0


class FakeClient:
    def __init__(self, log=None, enter_exc=None):
        self.log = [] if log is None else log
        self.enter_exc = enter_exc
        self.entered = 0
        self.exited = 0

    def __enter__(self):
        if self.enter_exc is not None:
            raise self.enter_exc
        self.entered += 1
        return self

    def __exit__(self, *a):
        self.exited += 1
        return False

    def call(self, name, **kw):
        self.log.append(("call", name))
        return {}


class FakeCore:
    def __init__(self, alive=True):
        self._alive = alive
        self.stops = []

    def alive(self):
        return self._alive

    def stop(self, client=None):
        self.stops.append(client)


class SpawnCoreTests(unittest.TestCase):
    def spawn(self, **env):
        with mock.patch.object(R.subprocess, "Popen") as popen, \
                mock.patch.dict(os.environ, env):
            popen.return_value = FakeProc()
            core = R.spawn_core("pipe1", STORE)
        return popen, core

    def test_popen_called_once_and_returns_core_process(self):
        popen, core = self.spawn()
        self.assertEqual(popen.call_count, 1)
        self.assertIsInstance(core, R.CoreProcess)

    def test_argv_has_pipe_and_name(self):
        popen, _ = self.spawn()
        argv = popen.call_args[0][0]
        self.assertEqual(argv[0], sys.executable)
        self.assertEqual(argv[1], R.CORE_SCRIPT)
        self.assertEqual(argv[2:], ["--pipe", "pipe1"])

    def test_store_path_in_env_only(self):
        popen, _ = self.spawn()
        kw = popen.call_args[1]
        self.assertEqual(kw["env"]["MYRTANA_STORE_PATH"], STORE)
        self.assertNotIn(STORE, popen.call_args[0][0])

    def test_env_keeps_parent_env(self):
        popen, _ = self.spawn(T142B_MARK="1")
        self.assertEqual(popen.call_args[1]["env"].get("T142B_MARK"), "1")

    def test_cwd_is_crypto_v2(self):
        popen, _ = self.spawn()
        cwd = popen.call_args[1]["cwd"]
        self.assertEqual(os.path.normcase(cwd), os.path.normcase(R.V2_DIR))
        self.assertEqual(os.path.basename(cwd), "v2")
        self.assertEqual(os.path.basename(os.path.dirname(cwd)), "crypto")

    def test_std_streams_devnull(self):
        popen, _ = self.spawn()
        kw = popen.call_args[1]
        for name in ("stdin", "stdout", "stderr"):
            self.assertEqual(kw[name], subprocess.DEVNULL)

    @unittest.skipUnless(sys.platform == "win32", "Windows only")
    def test_new_process_group_on_windows(self):
        popen, _ = self.spawn()
        self.assertEqual(popen.call_args[1]["creationflags"],
                         subprocess.CREATE_NEW_PROCESS_GROUP)

    def test_popen_failure_raises_core_start_error_without_text(self):
        with mock.patch.object(R.subprocess, "Popen", side_effect=OSError(STORE)):
            with self.assertRaises(R.CoreStartError) as cm:
                R.spawn_core("pipe1", STORE)
        self.assertEqual(str(cm.exception), "")
        self.assertIsNone(cm.exception.__cause__)


class ConnectSpawnedTests(unittest.TestCase):
    def test_success_returns_client(self):
        client = FakeClient()
        got = R.connect_spawned(FakeCore(), "p1", lambda pipe: client, timeout=0.05,
                                sleep=lambda s: None)
        self.assertIs(got, client)
        self.assertEqual(client.entered, 1)

    def test_retries_then_success(self):
        client = FakeClient()
        calls = []

        def factory(pipe):
            calls.append(pipe)
            if len(calls) < 3:
                raise OSError("not yet")
            return client

        got = R.connect_spawned(FakeCore(), "p1", factory, timeout=5, sleep=lambda s: None)
        self.assertIs(got, client)
        self.assertEqual(calls, ["p1"] * 3)

    def test_timeout_raises_core_start_error(self):
        t = [0.0]

        def clock():
            t[0] += 0.5
            return t[0]

        def factory(pipe):
            raise OSError(STORE)

        with self.assertRaises(R.CoreStartError) as cm:
            R.connect_spawned(FakeCore(), "p1", factory, timeout=1.0,
                              sleep=lambda s: None, clock=clock)
        self.assertEqual(str(cm.exception), "")

    def test_default_timeout_uses_module_constant(self):
        def factory(pipe):
            raise OSError("no")

        with mock.patch.object(R, "CORE_START_TIMEOUT_S", 0.05), \
                mock.patch.object(R, "CORE_POLL_S", 0.01):
            with self.assertRaises(R.CoreStartError):
                R.connect_spawned(FakeCore(), "p1", factory)

    def test_core_dead_before_connect(self):
        called = []
        with self.assertRaises(R.CoreStartError):
            R.connect_spawned(FakeCore(alive=False), "p1",
                              lambda pipe: called.append(pipe), timeout=1,
                              sleep=lambda s: None)
        self.assertEqual(called, [])

    def test_core_dies_after_connect_closes_client(self):
        client = FakeClient()
        core = FakeCore()
        state = iter([True, False])
        core.alive = lambda: next(state)
        with self.assertRaises(R.CoreStartError):
            R.connect_spawned(core, "p1", lambda pipe: client, timeout=1,
                              sleep=lambda s: None)
        self.assertEqual((client.entered, client.exited), (1, 1))

    def test_core_dies_while_retrying(self):
        core = FakeCore()
        state = iter([True, True, False])
        core.alive = lambda: next(state)

        def factory(pipe):
            raise OSError("no")

        with self.assertRaises(R.CoreStartError):
            R.connect_spawned(core, "p1", factory, timeout=100, sleep=lambda s: None)


class CoreProcessTests(unittest.TestCase):
    def test_alive_follows_poll(self):
        self.assertTrue(R.CoreProcess(FakeProc(polls=None)).alive())
        self.assertFalse(R.CoreProcess(FakeProc(polls=0)).alive())

    @unittest.skipUnless(sys.platform == "win32", "Windows only")
    def test_stop_order_close_node_then_ctrl_break(self):
        log = []
        proc = FakeProc(log)
        client = FakeClient(log)
        R.CoreProcess(proc).stop(client)
        self.assertEqual(log[0], ("call", "close_node"))
        self.assertEqual(log[1], ("signal", signal.CTRL_BREAK_EVENT))
        self.assertEqual(log[2][0], "wait")
        self.assertNotIn(("kill",), log)

    @unittest.skipUnless(sys.platform == "win32", "Windows only")
    def test_stop_hang_leads_to_kill(self):
        log = []
        proc = FakeProc(log, wait_exc=subprocess.TimeoutExpired("core", 10))
        client = FakeClient(log)
        R.CoreProcess(proc).stop(client)
        kinds = [e[0] for e in log]
        self.assertEqual(kinds[:2], ["call", "signal"])
        self.assertLess(kinds.index("signal"), kinds.index("kill"))
        self.assertEqual(log[-1][0], "wait")      # waited for the exit after kill
        self.assertEqual(log[kinds.index("kill") + 1][1], R.CORE_STOP_TIMEOUT_S)

    @unittest.skipUnless(sys.platform == "win32", "Windows only")
    def test_stop_signal_failure_leads_to_kill(self):
        log = []
        proc = FakeProc(log)
        proc.send_signal = mock.Mock(side_effect=OSError("no"))
        R.CoreProcess(proc).stop(FakeClient(log))
        self.assertIn(("kill",), log)

    def test_stop_non_windows_uses_terminate(self):
        log = []
        proc = FakeProc(log)
        with mock.patch.object(R.sys, "platform", "linux"):
            R.CoreProcess(proc).stop(FakeClient(log))
        self.assertEqual(log[0], ("call", "close_node"))
        self.assertEqual(log[1], ("terminate",))
        self.assertEqual(proc.signals, [])

    def test_stop_close_node_error_ignored(self):
        log = []
        client = FakeClient(log)
        client.call = mock.Mock(side_effect=RuntimeError(TEST_PW))
        proc = FakeProc(log)
        R.CoreProcess(proc).stop(client)       # does not raise
        self.assertTrue(any(e[0] in ("signal", "terminate") for e in log))

    def test_stop_without_client_skips_close_node(self):
        log = []
        R.CoreProcess(FakeProc(log)).stop(None)
        self.assertNotIn(("call", "close_node"), log)
        self.assertTrue(log)

    def test_stop_already_exited_sends_nothing(self):
        log = []
        client = FakeClient(log)
        R.CoreProcess(FakeProc(log, polls=0)).stop(client)
        self.assertEqual(log, [("call", "close_node")])

    def test_stop_does_not_send_real_signals(self):
        with mock.patch.object(os, "kill") as k:
            R.CoreProcess(FakeProc()).stop(FakeClient())
        k.assert_not_called()

    def test_stop_waits_with_stop_timeout_not_real_time(self):
        log = []
        with mock.patch.object(R.time, "sleep") as sl:
            R.CoreProcess(FakeProc(log)).stop(None)
        sl.assert_not_called()
        self.assertIn(("wait", R.CORE_STOP_TIMEOUT_S), log)


class MainSpawnTests(unittest.TestCase):
    class Ui:
        def __init__(self, outcome=R.RESULT_OPENED):
            self.outcome = outcome
            self.run_args = None
            self.closed = 0

        def run(self, client, expected):
            self.run_args = (client, expected)
            return self.outcome

        def close(self):
            self.closed += 1

    def run_main(self, argv, *, core=None, client=None, client_exc=None, environ=None,
                 outcome=R.RESULT_OPENED):
        err = io.StringIO()
        ui = self.Ui(outcome)
        client = FakeClient() if client is None else client
        core_calls = []
        client_calls = []

        def core_factory(pipe, store):
            core_calls.append((pipe, store))
            return core

        def client_factory(pipe):
            client_calls.append(pipe)
            if client_exc is not None:
                raise client_exc
            return client

        with mock.patch.object(R.subprocess, "Popen") as popen, \
                mock.patch.object(R, "CORE_START_TIMEOUT_S", 0.05), \
                mock.patch.object(R, "CORE_POLL_S", 0.01):
            code = R.main(argv, client_factory=client_factory, ui_factory=lambda: ui,
                          err=err, environ=environ or {}, core_factory=core_factory)
        return code, err.getvalue(), ui, core_calls, client_calls, popen

    def test_with_store_core_started_and_stopped(self):
        core = FakeCore()
        client = FakeClient()
        code, text, ui, core_calls, _, _ = self.run_main(
            ["--pipe", "p1", "--store", STORE], core=core, client=client)
        self.assertEqual(code, R.EXIT_OK)
        self.assertEqual(core_calls, [("p1", STORE)])
        self.assertEqual(core.stops, [client])
        self.assertEqual(ui.run_args, (client, STORE))
        self.assertEqual(client.exited, 1)

    def test_relative_store_becomes_absolute(self):
        core = FakeCore()
        _, _, _, core_calls, _, _ = self.run_main(
            ["--pipe", "p1", "--store", "rel.db"], core=core)
        self.assertEqual(core_calls, [("p1", os.path.abspath("rel.db"))])

    def test_core_stopped_when_ui_raises(self):
        core = FakeCore()
        ui_err = io.StringIO()

        class BadUi(self.Ui):
            def run(self, client, expected):
                raise RuntimeError("boom")

        ui = BadUi()
        with self.assertRaises(RuntimeError):
            R.main(["--pipe", "p1", "--store", STORE], client_factory=lambda p: FakeClient(),
                   ui_factory=lambda: ui, err=ui_err, core_factory=lambda p, s: core)
        self.assertEqual(len(core.stops), 1)
        self.assertEqual(ui.closed, 1)

    def test_timeout_gives_err_core_start_exit_1(self):
        core = FakeCore()
        code, text, ui, _, client_calls, _ = self.run_main(
            ["--pipe", "p1", "--store", STORE], core=core,
            client_exc=OSError(STORE + TEST_PW))
        self.assertEqual(code, 1)
        self.assertEqual(text.strip(), R.ERR_CORE_START)
        self.assertGreaterEqual(len(client_calls), 1)
        self.assertIsNone(ui.run_args)
        self.assertEqual(core.stops, [None])       # started process is cleaned up
        self.assertEqual(ui.closed, 1)

    def test_core_process_died_gives_err_core_start_exit_1(self):
        core = FakeCore(alive=False)
        code, text, ui, _, client_calls, _ = self.run_main(
            ["--pipe", "p1", "--store", STORE], core=core)
        self.assertEqual(code, 1)
        self.assertEqual(text.strip(), R.ERR_CORE_START)
        self.assertEqual(client_calls, [])
        self.assertIsNone(ui.run_args)

    def test_spawn_failure_gives_err_core_start_exit_1(self):
        err = io.StringIO()

        def core_factory(pipe, store):
            raise R.CoreStartError()

        code = R.main(["--pipe", "p1", "--store", STORE],
                      client_factory=lambda p: FakeClient(), ui_factory=lambda: self.Ui(),
                      err=err, core_factory=core_factory)
        self.assertEqual(code, 1)
        self.assertEqual(err.getvalue().strip(), R.ERR_CORE_START)

    def test_real_spawn_core_with_mocked_popen_via_main(self):
        err = io.StringIO()
        proc = FakeProc()
        client = FakeClient()
        with mock.patch.object(R.subprocess, "Popen", return_value=proc) as popen:
            code = R.main(["--pipe", "p1", "--store", STORE],
                          client_factory=lambda p: client, ui_factory=lambda: self.Ui(),
                          err=err)
        self.assertEqual(code, R.EXIT_OK)
        self.assertEqual(popen.call_count, 1)
        self.assertEqual(popen.call_args[1]["env"]["MYRTANA_STORE_PATH"], STORE)
        self.assertTrue(proc.log)                   # stop() was applied to the stub process

    def test_without_store_no_process_no_stop(self):
        core = FakeCore()
        client = FakeClient()
        code, _, ui, core_calls, _, popen = self.run_main(
            ["--pipe", "p1"], core=core, client=client,
            environ={"MYRTANA_STORE_PATH": "env.db"})
        self.assertEqual(code, R.EXIT_OK)
        self.assertEqual(core_calls, [])
        popen.assert_not_called()
        self.assertEqual(core.stops, [])
        self.assertEqual(ui.run_args[1], "env.db")

    def test_without_store_real_spawn_not_called(self):
        err = io.StringIO()
        with mock.patch.object(R, "spawn_core") as sc, \
                mock.patch.object(R.subprocess, "Popen") as popen:
            R.main(["--pipe", "p1"], client_factory=lambda p: FakeClient(),
                   ui_factory=lambda: self.Ui(), err=err, environ={})
        sc.assert_not_called()
        popen.assert_not_called()


class ErrorTextTests(unittest.TestCase):
    def test_err_core_start_is_english_ascii(self):
        R.ERR_CORE_START.encode("ascii")
        self.assertTrue(R.ERR_CORE_START.startswith("The core did not start"))

    def test_err_core_start_has_no_secrets(self):
        text = R.ERR_CORE_START
        for secret in (TEST_PW, TEST_MNEMONIC, STORE, os.path.expanduser("~"),
                       os.environ.get("USERNAME", "\0")):
            self.assertNotIn(secret, text)
        self.assertNotIn(".onion", text)

    def test_all_output_of_failed_start_has_no_secrets(self):
        t = MainSpawnTests()
        code, text, *_ = t.run_main(["--pipe", "p1", "--store", STORE], core=FakeCore(),
                                    client_exc=OSError(TEST_PW + STORE + TEST_MNEMONIC))
        self.assertEqual(code, 1)
        for secret in (TEST_PW, TEST_MNEMONIC, STORE, "secret-store.db",
                       os.path.expanduser("~")):
            self.assertNotIn(secret, text)


if __name__ == "__main__":
    unittest.main()
