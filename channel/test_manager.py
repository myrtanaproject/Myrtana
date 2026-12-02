"""Tests: the channel process, the colony-ctl service pipe, the manager in the core, core_ctl.

Run from the project root (PowerShell):
    python -m unittest channel.test_channel channel.test_manager channel.test_windows_pipe -v

All pipes use random test names (\\\\.\\pipe\\myrtana-test-...), the production names
colony / colony-ctl are not taken. The tests run on a single account: it plays
the role of the core, and is admitted to the window pipe only from test code: via the allowed_sids /
allowed_window_sids parameter and the TEST_CHILD test entry point (test_allowed_sids). The channel
process has no --allow-sid command-line argument.
Real channel processes live only inside a test; tearDown checks that none are left.
"""

import base64
import contextlib
import inspect
import io
import logging
import os
import re
import subprocess
import sys
import threading
import time
import unittest
import uuid
from unittest import mock

from channel import core_ctl, frames, manager, process, protocol, windows_pipe
from channel.manager import ChannelManager, RestartBudget
from channel.server import CMD_SHUTDOWN, CMD_STATUS, ListenerClosed

WINDOW = "S-1-5-21-111-222-333-1005"    # window account (test value)
STRANGER = "S-1-5-21-111-222-333-1999"  # a SID nobody has
CORE = "S-1-5-21-111-222-333-1006"      # core account (test value, variant B)
CHAN = "S-1-5-21-111-222-333-1007"      # myrtana-chan channel process account (test value)
TASK = r"\Myrtana\MyrtanaChannel"

IS_WINDOWS = sys.platform == "win32"
JOIN_SECONDS = 20

# A channel process that connects to the core but does not answer PING (hung).
# The sleep is bounded so that the process does not outlive an aborted test run.
HUNG_CHILD = ("import sys, time\n"
              "from channel import process\n"
              "process.ChannelProcess._on_ping = lambda self, link, args: time.sleep(30)\n"
              "process.run_and_exit(sys.argv[1:])\n")

# Test channel process: the same python -m channel, but the current account is admitted to the window
# pipe via the test_allowed_sids code parameter (there is no such command-line argument).
# argv: [-c, <test SID>, <manager arguments>...].
TEST_CHILD = ("import sys\n"
              "from channel import process\n"
              "process.run_and_exit(sys.argv[2:], test_allowed_sids=[sys.argv[1]])\n")

# A channel process where every client SID check hangs and the connection leaks.
# The sleep is bounded for the same reason. argv as for TEST_CHILD.
LEAKY_CHILD = ("import sys, time\n"
               "from channel import process, windows_pipe\n"
               "windows_pipe.PEER_SID_TIMEOUT_S = 0.1\n"
               "windows_pipe.PEER_SID_CANCEL_WAIT_S = 0.1\n"
               "windows_pipe.WindowsConnection._query_peer_sid = lambda self, handle, result: time.sleep(30)\n"
               "process.run_and_exit(sys.argv[2:], test_allowed_sids=[sys.argv[1]])\n")

_null_handler = logging.NullHandler()


def setUpModule():
    # Without a handler, warnings of the channel modules would flood the stderr of the run.
    logging.getLogger("channel").addHandler(_null_handler)


def tearDownModule():
    logging.getLogger("channel").removeHandler(_null_handler)


def unique_pipe_name(kind: str) -> str:
    return rf"\\.\pipe\myrtana-test-{kind}-{os.getpid()}-{uuid.uuid4().hex}"


def request(cmd, args=None) -> bytes:
    return frames.encode(frames.T_REQUEST, {"cmd": cmd, "args": args or {}})


def read_frames(conn, want: int) -> list:
    dec = frames.Decoder()
    out = []
    while len(out) < want:
        data = conn.recv_bytes()
        if not data:
            break
        out.extend(dec.feed(data))
    return out


# A window command that needs the core. The channel answers STATUS itself.
CMD_WORK = "WORK"

# Stage 0 stub refusal for a window command other than STATUS.
STAGE0_REFUSAL = [(frames.T_ERROR, {
    "cmd": CMD_WORK, "error": "handler_failed", "detail": "STAGE0_NOT_IMPLEMENTED"})]


def assert_status(test, got, core_alive=True):
    """STATUS answer: the channel answers itself and reports the link to the core."""
    test.assertEqual(len(got), 1, got)
    frame_type, payload = got[0]
    test.assertEqual(frame_type, frames.T_RESPONSE, got)
    test.assertEqual(payload["cmd"], CMD_STATUS)
    result = payload["result"]
    test.assertEqual(set(result), {"state", "core_alive", "last_core_seen_ms"}, result)
    test.assertEqual(result["state"], "ok")
    test.assertIs(result["core_alive"], core_alive, result)
    test.assertIs(type(result["last_core_seen_ms"]), int, result)
    test.assertGreaterEqual(result["last_core_seen_ms"], 0)
    return result

def connect_when_present(pipe_name, timeout_s=JOIN_SECONDS):
    """Connect while the refusal pipe name is temporarily free (prepare_next=False).

    Between window refusal connections the pipe name is free for a short time (see _Refuser):
    the client gets FileNotFoundError. This is normal; retry until the name appears.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return windows_pipe.connect_client(pipe_name, timeout_ms=5000)
        except FileNotFoundError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.02)


def ask_raw(pipe_name, data: bytes) -> list:
    """One request as a ready frame: connect, send, read one frame."""
    conn = windows_pipe.connect_client(pipe_name, timeout_ms=5000)
    try:
        conn.set_read_timeout(15000)
        conn.send_bytes(data)
        return read_frames(conn, 1)
    finally:
        conn.close()


def ask(pipe_name, cmd=CMD_STATUS, args=None) -> list:
    """One client request over the pipe: connect, ask, read one frame."""
    return ask_raw(pipe_name, request(cmd, args))


def ask_refused(pipe_name, cmd=CMD_STATUS, args=None) -> list:
    """Like ask(), but for the window refusal in the core: the refusal pipe name is created by the refusal thread lazily
    (prepare_next=False), so right after the UNAVAILABLE state it may still be free."""
    conn = connect_when_present(pipe_name)
    try:
        conn.set_read_timeout(15000)
        conn.send_bytes(request(cmd, args))
        return read_frames(conn, 1)
    finally:
        conn.close()


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class RestartBudgetTests(unittest.TestCase):
    """Restart limit: pure logic, no processes and no Windows."""

    def test_five_restarts_within_hour_pass_and_sixth_is_denied(self):
        """Five restarts per hour are performed, the sixth is refused."""
        clock = FakeClock()
        budget = RestartBudget(5, 3600.0, clock)
        for number in range(1, 6):
            clock.now += 60
            self.assertTrue(budget.request(), f"restart {number} allowed")
            self.assertEqual(budget.count, number)
        clock.now += 60
        self.assertFalse(budget.request(), "the sixth within an hour is not performed")
        self.assertFalse(budget.request())
        self.assertEqual(budget.count, 5, "a refusal does not count")

    def test_default_limit_allows_five_and_denies_sixth(self):
        """The same with the default values (RESTART_LIMIT, RESTART_WINDOW_S)."""
        clock = FakeClock()
        budget = RestartBudget(clock=clock)
        self.assertEqual([budget.request() for _ in range(6)], [True] * 5 + [False])

    def test_limit_one_allows_one_restart(self):
        budget = RestartBudget(1, 3600.0, FakeClock())
        self.assertTrue(budget.request())
        self.assertFalse(budget.request())
        with self.assertRaises(ValueError):
            RestartBudget(0, 3600.0, FakeClock())

    def test_window_slides_by_time(self):
        clock = FakeClock()
        budget = RestartBudget(5, 3600.0, clock)
        for _ in range(5):
            self.assertTrue(budget.request())
            clock.now += 600  # marks at 0, 10, 20, 30, 40 min
        clock.now = 1000.0 + 3599
        self.assertFalse(budget.request(), "an hour since the first restart has not passed yet")
        clock.now = 1000.0 + 3600
        self.assertTrue(budget.request(), "the first restart left the window")
        self.assertEqual(budget.count, 5)
        self.assertFalse(budget.request())
        clock.now = 1000.0 + 3600 + 600
        self.assertTrue(budget.request(), "the window slides: the second one left")
        self.assertFalse(budget.request())

    def test_reset_clears_count(self):
        clock = FakeClock()
        budget = RestartBudget(5, 3600.0, clock)
        for _ in range(5):
            self.assertTrue(budget.request())
        self.assertFalse(budget.request())
        budget.reset()
        self.assertEqual(budget.count, 0)
        self.assertTrue(budget.request())

    def test_approved_values(self):
        """Production values are the approved ones."""
        self.assertEqual(manager.PING_INTERVAL_S, 2.0)
        self.assertEqual(manager.PING_TIMEOUT_S, 3.0)
        self.assertEqual(manager.MAX_MISSED_PINGS, 3)
        self.assertEqual(manager.RESTART_DELAY_S, 10.0)
        self.assertEqual(manager.RESTART_LIMIT, 5)
        self.assertEqual(manager.RESTART_WINDOW_S, 3600.0)
        self.assertEqual(windows_pipe.PEER_SID_LEAK_LIMIT, 5)
        defaults = {name: param.default
                    for name, param in inspect.signature(ChannelManager.__init__).parameters.items()}
        self.assertEqual(defaults["ping_interval"], 2.0)
        self.assertEqual(defaults["ping_timeout"], 3.0)
        self.assertEqual(defaults["max_missed_pings"], 3)
        self.assertEqual(defaults["restart_delay"], 10.0)
        self.assertEqual(defaults["restart_limit"], 5)
        self.assertEqual(defaults["restart_window"], 3600.0)
        self.assertEqual(defaults["pipe_name"], r"\\.\pipe\colony")
        self.assertEqual(defaults["ctl_pipe_name"], r"\\.\pipe\colony-ctl")
        self.assertEqual(protocol.ERR_CHANNEL_UNAVAILABLE, "CHANNEL_UNAVAILABLE")
        self.assertEqual(manager.LEAK_LIMIT, 5, "leak limit per core run")
        self.assertEqual(frames.MAX_FRAME_BYTES, 256 * 1024, "the 256 KiB frame limit is kept")

    def test_core_silence_timeout_is_one_proposed_constant(self):
        """10 s; the value lives in a single constant."""
        self.assertEqual(process.CORE_SILENCE_TIMEOUT_S, 10.0)
        params = inspect.signature(process.ChannelProcess.__init__).parameters
        self.assertIs(params["core_silence_timeout"].default, process.CORE_SILENCE_TIMEOUT_S)
        for bad in (0, -1.0):
            with self.assertRaises(ValueError):
                process.ChannelProcess(WINDOW, STRANGER, "t", core_silence_timeout=bad)

    def test_forwarding_code_is_removed(self):
        """There is no forwarding to the core and no internal core pipe in the stage 0 code."""
        manager_params = inspect.signature(ChannelManager.__init__).parameters
        process_params = inspect.signature(process.ChannelProcess.__init__).parameters
        for name in ("core_pipe_name", "request_handler"):
            self.assertNotIn(name, manager_params)
        for name in ("core_pipe_name", "core_timeout"):
            self.assertNotIn(name, process_params)
        # The core does not set the window command list,
        # the channel process takes the static list itself.
        self.assertIsNone(manager_params["window_commands"].default)
        self.assertIs(process_params["commands"].default, protocol.WINDOW_KNOWN_COMMANDS)
        self.assertFalse(hasattr(windows_pipe, "CORE_PIPE_NAME"))
        self.assertFalse(hasattr(process.ChannelProcess, "_forward"))
        self.assertFalse(hasattr(process, "CORE_ERROR"))
        self.assertFalse(hasattr(protocol, "ERR_CORE_ERROR"))
        self.assertFalse(hasattr(ChannelManager, "_core_request"))
        mgr = ChannelManager(WINDOW, STRANGER, STRANGER)
        self.assertFalse(hasattr(mgr, "_core_listener"))
        seen = []
        mgr._popen = lambda cmd, **kw: seen.append((cmd, kw))
        mgr._spawn("token")
        self.assertFalse([arg for arg in seen[0][0] if "core-pipe" in arg], seen[0][0])
        with self.assertRaises(TypeError):
            ChannelManager(WINDOW, STRANGER, STRANGER, request_handler=lambda cmd, args: {})
        with self.assertRaises(TypeError):
            process.ChannelProcess(WINDOW, STRANGER, "t", core_pipe_name=unique_pipe_name("core"))
        # The stage 0 sources no longer have the internal pipe name and flag.
        folder = os.path.dirname(os.path.abspath(__file__))
        for name in ("manager.py", "process.py", "protocol.py", "windows_pipe.py", "core_ctl.py", "__main__.py"):
            with open(os.path.join(folder, name), encoding="utf-8") as src:
                text = src.read()
            for gone in ("colony-core", "core-pipe", "core_pipe"):
                self.assertNotIn(gone, text, name)

    def test_command_line_rejects_core_pipe(self):
        """`--core-pipe` and `--core-timeout` are argument errors (code 2), like any unknown flag."""
        base = ["--window-sid", WINDOW, "--chan-sid", STRANGER]
        for extra in (["--core-pipe", unique_pipe_name("core")], ["--core-timeout", "1"]):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
                process.main([*base, *extra])
            self.assertEqual(caught.exception.code, 2, extra)
            self.assertIn("unrecognized arguments: " + extra[0], err.getvalue())

    def test_spawn_passes_leak_count_and_does_not_inherit_handles(self):
        mgr = ChannelManager(WINDOW, STRANGER, STRANGER)
        seen = []
        mgr._popen = lambda cmd, **kw: seen.append((cmd, kw))
        mgr._spawn("token")
        cmd, kw = seen[0]
        self.assertEqual(cmd[cmd.index("--leaks-before") + 1], "0")
        self.assertIs(kw["close_fds"], True, "the channel process does not inherit core handles")
        mgr._note_leaks(3)
        mgr._spawn("token")
        cmd = seen[1][0]
        self.assertEqual(cmd[cmd.index("--leaks-before") + 1], "3")

    def test_leak_total_only_grows_and_ignores_junk(self):
        """Total leak count per core run - a total that only grows."""
        mgr = ChannelManager(WINDOW, STRANGER, STRANGER)
        self.assertEqual(mgr.leaks_total, 0)
        self.assertFalse(mgr.leak_limit_reached)
        for value, expected in ((2, 2), (1, 2), (None, 2), ("4", 2), (True, 2), (-1, 2), (3.0, 2),
                                (4, 4), (0, 4)):
            mgr._note_leaks(value)
            self.assertEqual(mgr.leaks_total, expected, repr(value))
        self.assertFalse(mgr.leak_limit_reached)
        self.assertTrue(mgr.is_available)
        mgr._note_leaks(99)
        self.assertEqual(mgr.leaks_total, 5, "the count does not rise above the limit")
        self.assertTrue(mgr.leak_limit_reached)
        # Resetting the restart limit does not touch the leak count.
        mgr.reset_limit()
        self.assertEqual(mgr.leaks_total, 5)

    def test_leaks_before_is_validated(self):
        for bad in (5, 6, -1, True, "1", None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                process.ChannelProcess(WINDOW, STRANGER, "t", leaks_before=bad)
        self.assertEqual(process.ChannelProcess(WINDOW, STRANGER, "t", leaks_before=4)._leaks_before, 4)
        self.assertEqual(inspect.signature(process.ChannelProcess.__init__).parameters["leaks_before"].default, 0)

    def test_stage0_refusal_code_names(self):
        self.assertEqual(protocol.ERR_STAGE0_NOT_IMPLEMENTED, "STAGE0_NOT_IMPLEMENTED")
        self.assertEqual(process.STAGE0_NOT_IMPLEMENTED.__name__, protocol.ERR_STAGE0_NOT_IMPLEMENTED)
        self.assertEqual(process.CORE_UNAVAILABLE.__name__, protocol.ERR_CORE_UNAVAILABLE)

    def test_window_known_commands_are_static_list(self):
        """The list of known window commands is a constant in protocol.py."""
        self.assertEqual(protocol.WINDOW_KNOWN_COMMANDS, frozenset({
            "STATUS", "START_NODE", "STOP_NODE", "SEND", "HISTORY", "DELETE_HISTORY", "CONTACTS",
            "LIST_KEYS", "CHECK_KEY", "ADD_CONTACT", "CONFIRM_NODE", "XMPP_CONNECT", "XMPP_DISCONNECT"}))
        self.assertIsInstance(protocol.WINDOW_KNOWN_COMMANDS, frozenset)
        self.assertEqual(protocol.WINDOW_CMD_STATUS, CMD_STATUS)
        self.assertNotIn(CMD_SHUTDOWN, protocol.WINDOW_KNOWN_COMMANDS)
        self.assertIs(process.WINDOW_COMMANDS, protocol.WINDOW_KNOWN_COMMANDS)
        self.assertEqual(process.ChannelProcess(WINDOW, STRANGER, "t")._commands,
                         protocol.WINDOW_KNOWN_COMMANDS)
        # Without an explicit list the manager imposes nothing; an explicit list is kept.
        self.assertEqual(ChannelManager(WINDOW, STRANGER, STRANGER)._window_commands, ())
        self.assertEqual(ChannelManager(WINDOW, STRANGER, STRANGER, window_commands=[CMD_STATUS, "X"])._window_commands,
                         (CMD_STATUS, "X"))

    def test_window_never_gets_shutdown(self):
        self.assertNotIn(CMD_SHUTDOWN, process.WINDOW_COMMANDS)
        with self.assertRaises(ValueError):
            process.ChannelProcess(WINDOW, STRANGER, "t", commands=[CMD_STATUS, CMD_SHUTDOWN])
        with self.assertRaises(ValueError):
            ChannelManager(WINDOW, STRANGER, STRANGER, window_commands=[CMD_SHUTDOWN])
        self.assertEqual(protocol.CTL_OPERATOR_COMMANDS, {"STOP", "RESET_LIMIT"})


class AllowSidTests(unittest.TestCase):
    """The list of allowed window SIDs comes only from test code, not from the command line."""

    BASE_ARGS = ["--window-sid", WINDOW, "--chan-sid", STRANGER]

    def test_command_line_rejects_allow_sid(self):
        """`python -m channel --allow-sid ...` is an argument error, code 2, before any pipes."""
        env = dict(os.environ)
        env[protocol.TOKEN_ENV] = "token"  # with a token: the refusal is due to the argument, not to a missing token
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for extra in (["--allow-sid", STRANGER], ["--allow-sid=" + STRANGER], ["--allow", STRANGER]):
            done = subprocess.run(
                [sys.executable, "-m", "channel", *self.BASE_ARGS,
                 "--pipe", unique_pipe_name("win"), "--ctl-pipe", unique_pipe_name("ctl"), *extra],
                cwd=root, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
            self.assertEqual(done.returncode, protocol.EXIT_CONFIG, extra)
            self.assertEqual(done.returncode, 2)
            self.assertIn(b"unrecognized arguments", done.stderr, extra)
            self.assertIn(b"--allow", done.stderr, extra)

    def test_parser_has_no_allow_sid(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            process.main([*self.BASE_ARGS, "--allow-sid", STRANGER])
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("unrecognized arguments: --allow-sid", err.getvalue())

    def test_main_entry_does_not_pass_allowed_sids(self):
        """__main__.py calls run_and_exit() without parameters: test_allowed_sids stays None."""
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "__main__.py")
        with open(path, encoding="utf-8") as src:
            text = src.read()
        self.assertIn("run_and_exit()", text)
        self.assertNotIn("allowed", text)
        for func in (process.main, process.run_and_exit):
            param = inspect.signature(func).parameters["test_allowed_sids"]
            self.assertIsNone(param.default)
            self.assertEqual(param.kind, inspect.Parameter.KEYWORD_ONLY)

    def test_default_allows_only_window_account(self):
        proc = process.ChannelProcess(WINDOW, STRANGER, "t")
        self.assertEqual(proc._allowed, frozenset({WINDOW}))
        mgr = ChannelManager(WINDOW, STRANGER, STRANGER)
        self.assertEqual(mgr._allowed_window, (WINDOW,))

    def test_manager_never_puts_allowed_sids_on_command_line(self):
        mgr = ChannelManager(WINDOW, STRANGER, STRANGER, allowed_window_sids=[STRANGER])
        seen = []
        mgr._popen = lambda cmd, **kw: seen.append(cmd)
        mgr._spawn("token")
        self.assertFalse([arg for arg in seen[0] if "allow" in arg], seen[0])
        self.assertEqual(seen[0].count(STRANGER), 1, "only as --chan-sid")


class CoreSddlTests(unittest.TestCase):
    def test_exactly_one_ace_for_core(self):
        core = "S-1-5-21-111-222-333-1006"
        self.assertEqual(windows_pipe.build_core_sddl(core), f"D:P(A;;0x12019f;;;{core})")

    def test_bad_sids_rejected(self):
        for bad in ("", None, "WD", "S-1-1-0", "S-1-5-32-544", "S-1-5-21-1)(A;;GA;;;S-1-1-0"):
            with self.assertRaises(ValueError, msg=bad):
                windows_pipe.build_core_sddl(bad)


class FakeCtlConn:
    """Service pipe connection without Windows: the client SID and one incoming frame."""

    def __init__(self, sid, data):
        self.sid = sid
        self._chunks = [data]
        self.sent = []
        self.closed = False

    def peer_sid(self):
        return self.sid

    def recv_bytes(self):
        return self._chunks.pop(0) if self._chunks else b""

    def send_bytes(self, data):
        self.sent.append(data)

    def set_read_timeout(self, _ms):
        pass

    def close(self):
        self.closed = True

    def frames(self):
        dec = frames.Decoder()
        out = []
        for data in self.sent:
            out.extend(dec.feed(data))
        return out


def decoded_script(argv) -> str:
    """PowerShell script text from -EncodedCommand."""
    return base64.b64decode(argv[argv.index("-EncodedCommand") + 1]).decode("utf-16-le")


class VariantBManagerTests(unittest.TestCase):
    """Variant B: without Windows accounts and the task."""

    def make(self, **kwargs):
        return ChannelManager(WINDOW, CORE, CHAN, task_path=TASK, **kwargs)

    def ctl(self, mgr, sid, cmd, args=None):
        conn = FakeCtlConn(sid, request(cmd, args))
        mgr._ctl_connection(conn)
        return conn

    # --- three accounts and the task ---

    def test_separate_chan_account_requires_task_and_three_sids(self):
        with self.assertRaises(ValueError, msg="a separate account cannot be started without a scheduler task"):
            ChannelManager(WINDOW, CORE, CHAN)
        with self.assertRaises(ValueError, msg="a single account is not started by a task"):
            ChannelManager(WINDOW, STRANGER, STRANGER, task_path=TASK)
        for window, core, chan in ((WINDOW, CORE, WINDOW), (WINDOW, WINDOW, CHAN), (WINDOW, CORE, "S-1-5-11"),
                                   (WINDOW, CORE, "WD"), (WINDOW, CORE, None)):
            with self.assertRaises(ValueError, msg=(window, core, chan)):
                ChannelManager(window, core, chan, task_path=TASK)
        for bad in ("Myrtana", "\\Myrtana\\", "\\My\\x;calc", '\\My\\"x"', "", 5):
            with self.assertRaises(ValueError, msg=repr(bad)):
                ChannelManager(WINDOW, CORE, CHAN, task_path=bad)
        mgr = self.make()
        self.assertEqual(mgr.task_path, TASK)
        self.assertEqual(mgr.chan_sid, CHAN)
        self.assertIsNone(ChannelManager(WINDOW, STRANGER, STRANGER).task_path)
        self.assertEqual(manager.DEFAULT_CHAN_TASK, TASK, "the same value as the script's -TaskPath")

    def test_task_scripts_have_no_placeholders_and_do_not_change_the_task(self):
        for script in (manager._TASK_RUN_SCRIPT, manager._TASK_STOP_SCRIPT):
            text = manager._render_script(script)
            self.assertIsNone(re.search(r"@[A-Z_]+@", text), text)
            # The core only runs and stops the task: it does not create, modify or delete it.
            for banned in ("RegisterTask", "SetSecurityDescriptor", "DeleteTask", "Definition", "Password"):
                self.assertNotIn(banned, text)
        self.assertIn("RunEx([object[]]@($token, $leaks)", manager._render_script(manager._TASK_RUN_SCRIPT))
        self.assertIn(".Stop(0)", manager._render_script(manager._TASK_STOP_SCRIPT))

    def test_spawn_runs_task_and_keeps_token_off_command_lines(self):
        """The token is in the watcher environment and in the RunEx parameter, but not on the core's command line."""
        mgr = self.make()
        mgr._note_leaks(3)
        calls = []
        watcher = mock.Mock(pid=4242, returncode=None)

        def popen(argv, **kw):
            calls.append((list(argv), kw))
            return watcher

        mgr._popen = popen
        run = mgr._spawn("token-123")
        argv, kw = calls[0]
        self.assertTrue(os.path.isabs(argv[0]), argv[0])
        self.assertTrue(argv[0].lower().endswith(os.path.join("windowspowershell", "v1.0", "powershell.exe")))
        for flag in ("-NoProfile", "-NonInteractive", "-EncodedCommand"):
            self.assertIn(flag, argv)
        script = decoded_script(argv)
        for text in argv + [script]:
            self.assertNotIn("token-123", text)
        self.assertNotIn("--window-sid", argv, "the channel process arguments are set by the task, not by the core")
        env = kw["env"]
        self.assertEqual(env[protocol.TOKEN_ENV], "token-123")
        self.assertEqual(env["MYRTANA_LEAKS_BEFORE"], "3")
        self.assertEqual(env["MYRTANA_CHAN_TASK"], TASK)
        self.assertIs(kw["close_fds"], True)
        self.assertIs(kw["stdin"], subprocess.DEVNULL)
        self.assertEqual(run.pid, 4242)

    def test_kill_stops_task_then_waits_for_watcher(self):
        mgr = self.make()
        calls = []
        watcher = mock.Mock(pid=1, returncode=None)
        watcher.wait.return_value = 0
        stopper = mock.Mock(pid=2)
        stopper.wait.return_value = 0
        procs = [watcher, stopper]

        def popen(argv, **kw):
            calls.append((list(argv), kw))
            return procs.pop(0)

        mgr._popen = popen
        mgr._spawn("token").kill()
        self.assertEqual(len(calls), 2)
        stop_argv, stop_kw = calls[1]
        self.assertIn(".Stop(0)", decoded_script(stop_argv))
        self.assertNotIn(protocol.TOKEN_ENV, stop_kw["env"], "stopping does not need the token")
        self.assertEqual(stop_kw["env"]["MYRTANA_CHAN_TASK"], TASK)
        watcher.wait.assert_called()
        watcher.kill.assert_not_called()

    def test_kill_takes_down_watcher_that_does_not_exit(self):
        mgr = self.make(stop_timeout=0.1)
        watcher = mock.Mock(pid=1, returncode=None)
        watcher.wait.side_effect = subprocess.TimeoutExpired("powershell", 0.1)
        stopper = mock.Mock(pid=2)
        stopper.wait.return_value = 1
        procs = [watcher, stopper]
        mgr._popen = lambda argv, **kw: procs.pop(0)
        with self.assertLogs("channel.manager", level="ERROR") as logs:
            mgr._spawn("token").kill()
        watcher.kill.assert_called_once()
        self.assertTrue(any("channel task stop: code 1" in line for line in logs.output), logs.output)

    def test_start_builds_ctl_pipe_for_core_and_chan(self):
        made = []

        class FakeCtl:
            def __init__(self, *args, **kwargs):
                made.append(args)
                self.sddl = windows_pipe.build_ctl_sddl(args[0], args[1])

            def accept(self):
                raise ListenerClosed()

            def close(self):
                pass

        mgr = self.make(ctl_pipe_name=unique_pipe_name("ctl"))
        mgr._supervise = lambda: None
        with mock.patch.object(windows_pipe, "CtlListener", FakeCtl):
            mgr.start()
            mgr.stop(JOIN_SECONDS)
        self.assertEqual(made[0][:2], (CORE, CHAN))
        self.assertEqual(mgr._ctl_listener.sddl, f"D:P(A;;0x12019f;;;{CORE})(A;;0x12008b;;;{CHAN})")
        self.assertNotIn(WINDOW, mgr._ctl_listener.sddl)

    # --- service pipe: role by SID ---

    def test_chan_account_may_only_send_hello(self):
        stopped = threading.Event()
        mgr = self.make(on_stop=stopped.set)
        with self.assertLogs("channel.manager", level="WARNING") as logs:
            for cmd in ("STOP", "RESET_LIMIT", "PING", "NOPE"):
                conn = self.ctl(mgr, CHAN, cmd)
                self.assertEqual(conn.frames(), [(frames.T_ERROR, {"cmd": cmd, "error": "forbidden"})], cmd)
                self.assertTrue(conn.closed)
            # HELLO from the channel account passes the role check; the refusal is only due to the token.
            conn = self.ctl(mgr, CHAN, "HELLO", {"token": "foreign", "pid": 1})
            self.assertEqual(conn.frames(), [(frames.T_ERROR, {"cmd": "HELLO", "error": "bad_token"})])
        self.assertEqual(len([line for line in logs.output if "is not accepted from this account" in line]), 4)
        self.assertFalse(stopped.is_set())
        self.assertFalse(mgr._stopping, "STOP from the channel account is not performed")
        mgr._token = "valid"
        conn = self.ctl(mgr, CHAN, "HELLO", {"token": "valid", "pid": 77})
        self.assertEqual(conn.frames(), [(frames.T_RESPONSE, {"cmd": "HELLO", "result": {"ok": True}})])
        self.assertFalse(conn.closed, "the connection is handed to supervision")
        self.assertIs(mgr._link, conn)
        self.assertEqual(mgr.hello_pid, 77)

    def test_hello_only_from_chan_account(self):
        mgr = self.make()
        mgr._token = "valid"
        with self.assertLogs("channel.manager", level="WARNING"):
            conn = self.ctl(mgr, CORE, "HELLO", {"token": "valid", "pid": 1})
        self.assertEqual(conn.frames(), [(frames.T_ERROR, {"cmd": "HELLO", "error": "forbidden"})])
        self.assertIsNone(mgr._link)

    def test_core_account_gets_reset_and_stop(self):
        stopped = threading.Event()
        mgr = self.make(on_stop=stopped.set)
        conn = self.ctl(mgr, CORE, "RESET_LIMIT")
        self.assertEqual(conn.frames(), [(frames.T_RESPONSE, {
            "cmd": "RESET_LIMIT", "result": {"reset": True, "state_before": manager.STATE_STOPPED}})])
        conn = self.ctl(mgr, CORE, "STOP")
        self.assertEqual(conn.frames(), [(frames.T_RESPONSE, {"cmd": "STOP", "result": {"stopping": True}})])
        self.assertTrue(stopped.wait(JOIN_SECONDS), "STOP from the core is performed")

    def test_other_accounts_get_no_answer(self):
        mgr = self.make()
        for sid in (WINDOW, STRANGER, None):
            with self.assertLogs("channel.manager", level="WARNING"):
                conn = self.ctl(mgr, sid, "STOP")
            self.assertEqual(conn.frames(), [])
            self.assertTrue(conn.closed)
        self.assertFalse(mgr._stopping)

    # --- window refusal: window pipe DACL, without the core account ---

    def test_refuser_has_chan_dacl_without_core(self):
        made = []

        class FakeListener:
            def __init__(self, *args, **kwargs):
                made.append((args, kwargs))
                self.sddl = windows_pipe.build_sddl(args[0], args[1])

            def accept(self):
                raise ListenerClosed()

            def close(self):
                pass

        with mock.patch.object(windows_pipe, "WindowsListener", FakeListener):
            refuser = manager._Refuser(WINDOW, CHAN, unique_pipe_name("win"), [WINDOW], 0.1)
            refuser.stop()
        args, kwargs = made[0]
        self.assertEqual(args[:2], (WINDOW, CHAN))
        self.assertIs(kwargs["prepare_next"], False, "the core has no right to create window pipe instances")
        self.assertEqual(refuser.sddl, f"D:P(A;;0x12008b;;;{WINDOW})(A;;0x12019f;;;{CHAN})")
        self.assertNotIn(CORE, refuser.sddl)

    def test_hold_unavailable_gives_refuser_chan_sid(self):
        mgr = self.make()
        seen = []

        class FakeRefuser:
            def __init__(self, *args, **kwargs):
                seen.append(args)

            def stop(self):
                pass

        mgr._stopping = True  # the refusal wait ends at once
        with mock.patch.object(manager, "_Refuser", FakeRefuser):
            mgr._hold_unavailable()
        self.assertEqual(seen[0][:2], (WINDOW, CHAN))
        self.assertNotIn(CORE, seen[0])
        self.assertEqual(mgr.state, manager.STATE_UNAVAILABLE)


@unittest.skipUnless(IS_WINDOWS, "Windows required")
class ProcessAccountTests(unittest.TestCase):
    """The channel process runs only under the --chan-sid account; the token comes from the environment or --launch-token."""

    def test_wrong_account_exits_with_config_code_without_pipe(self):
        pipe = unique_pipe_name("win")
        proc = process.ChannelProcess(WINDOW, STRANGER, "token", pipe_name=pipe,
                                      ctl_pipe_name=unique_pipe_name("ctl"))
        with self.assertLogs("channel.process", level="ERROR") as logs:
            self.assertEqual(proc.run(), protocol.EXIT_CONFIG)
        self.assertTrue(any("not under the channel account" in line for line in logs.output), logs.output)
        self.assertFalse(any(STRANGER in line for line in logs.output), "the SID is not logged")
        with self.assertRaises(OSError):
            windows_pipe.connect_client(pipe, timeout_ms=200)

    def run_main(self, extra):
        argv = ["--window-sid", WINDOW, "--chan-sid", STRANGER, "--pipe", unique_pipe_name("win"),
                "--ctl-pipe", unique_pipe_name("ctl"), *extra]
        env = {k: v for k, v in os.environ.items() if k != protocol.TOKEN_ENV}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch("logging.basicConfig"), \
                self.assertLogs("channel.process", level="ERROR") as logs:
            code = process.main(argv)
        return code, "\n".join(logs.output)

    def test_launch_token_argument_is_accepted(self):
        code, text = self.run_main(["--launch-token", "token"])
        self.assertEqual(code, protocol.EXIT_CONFIG)
        self.assertIn("not under the channel account", text, "the token was accepted, the refusal is due to the account")
        self.assertNotIn("no launch token", text)

    def test_no_token_anywhere_is_refused(self):
        code, text = self.run_main([])
        self.assertEqual(code, protocol.EXIT_CONFIG)
        self.assertIn("no launch token", text)

    def test_core_sid_argument_is_gone(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            process.main(["--window-sid", WINDOW, "--core-sid", STRANGER])
        self.assertEqual(caught.exception.code, 2)


class _WindowsCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.me = windows_pipe.current_user_sid()

    def wait_until(self, condition, what, timeout=JOIN_SECONDS):
        deadline = time.monotonic() + timeout
        while not condition():
            self.assertLess(time.monotonic(), deadline, what)
            time.sleep(0.01)


class FakeCore:
    """The core side of the service pipe: accepts HELLO from the channel process and sends it commands."""

    def __init__(self, core_sid, name):
        self.listener = windows_pipe.CoreOnlyListener(core_sid, name)
        self.conn = None
        self.hello = None
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    def _accept(self):
        try:
            conn = self.listener.accept()
        except ListenerClosed:
            return
        got = read_frames(conn, 1)
        self.hello = got[0] if got else None
        conn.send_bytes(frames.encode(frames.T_RESPONSE, {"cmd": "HELLO", "result": {"ok": True}}))
        self.conn = conn
        self.ready.set()

    def command(self, cmd, args=None):
        self.conn.send_bytes(request(cmd, args))
        return read_frames(self.conn, 1)

    def close(self):
        self.listener.close()
        self.thread.join(JOIN_SECONDS)
        if self.conn is not None:
            self.conn.close()


@unittest.skipUnless(IS_WINDOWS, "Windows required")
class ChannelProcessTests(_WindowsCase):
    """Channel process logic run in a test thread (without a separate process)."""

    def setUp(self):
        self.pipe = unique_pipe_name("win")
        self.ctl = unique_pipe_name("ctl")
        self.core = FakeCore(self.me, self.ctl)
        self.addCleanup(self.core.close)

    def start_process(self, **kwargs):
        # These tests do not send PING: the core silence timeout is pushed back, except in tests about it.
        kwargs.setdefault("core_silence_timeout", 120.0)
        proc = process.ChannelProcess(WINDOW, self.me, "token", pipe_name=self.pipe,
                                      ctl_pipe_name=self.ctl, allowed_sids=[self.me], **kwargs)
        result = []
        thread = threading.Thread(target=lambda: result.append(proc.run()), daemon=True)
        thread.start()
        self.assertTrue(self.core.ready.wait(JOIN_SECONDS), "the channel process must send HELLO")
        return proc, thread, result

    def finish(self, thread, result):
        thread.join(JOIN_SECONDS)
        self.assertFalse(thread.is_alive(), "the channel process must finish")
        return result[0]

    def test_hello_carries_token_and_pid(self):
        _, thread, result = self.start_process()
        self.assertEqual(self.core.hello, (frames.T_REQUEST, {
            "cmd": "HELLO", "args": {"token": "token", "pid": os.getpid()}}))
        self.core.command("STOP")
        self.finish(thread, result)

    def test_ping_is_answered_with_pong(self):
        _, thread, result = self.start_process()
        for seq in (1, 2, 3):
            self.assertEqual(self.core.command("PING", {"seq": seq}), [(frames.T_RESPONSE, {
                "cmd": "PING", "result": {"reply": "PONG", "seq": seq, "leaks": 0}})])
        self.assertEqual(self.core.command("NOPE")[0], (frames.T_ERROR, {
            "cmd": "NOPE", "error": "unknown_command"}))
        self.core.command("STOP")
        self.finish(thread, result)

    def test_stop_closes_pipes_and_exits_with_zero(self):
        _, thread, result = self.start_process()
        self.assertEqual(ask(self.pipe)[0][0], frames.T_RESPONSE)
        self.assertEqual(self.core.command("STOP"), [(frames.T_RESPONSE, {
            "cmd": "STOP", "result": {"stopping": True}})])
        self.assertEqual(self.finish(thread, result), protocol.EXIT_STOPPED)
        self.assertEqual(protocol.EXIT_STOPPED, 0)
        with self.assertRaises(OSError):
            windows_pipe.connect_client(self.pipe, timeout_ms=200)
        self.assertEqual(self.core.conn.recv_bytes(), b"", "the service connection was closed by the process")

    def test_window_gets_status_but_cannot_shutdown(self):
        _, thread, result = self.start_process()
        assert_status(self, ask(self.pipe))
        self.assertEqual(ask(self.pipe, CMD_SHUTDOWN), [(frames.T_ERROR, {
            "cmd": CMD_SHUTDOWN, "error": "unknown_command"})])
        self.assertTrue(thread.is_alive(), "SHUTDOWN from the window does not stop the channel process")
        self.assertEqual(ask(self.pipe)[0][0], frames.T_RESPONSE)
        self.core.command("STOP")
        self.finish(thread, result)

    def test_foreign_window_client_is_refused(self):
        proc = process.ChannelProcess(WINDOW, self.me, "token", pipe_name=self.pipe,
                                      ctl_pipe_name=self.ctl)  # only the window account is admitted
        result = []
        thread = threading.Thread(target=lambda: result.append(proc.run()), daemon=True)
        thread.start()
        self.assertTrue(self.core.ready.wait(JOIN_SECONDS))
        with self.assertLogs("channel.server", level="WARNING") as logs:
            conn = windows_pipe.connect_client(self.pipe, timeout_ms=5000)
            try:
                conn.set_read_timeout(15000)
                with contextlib.suppress(OSError):
                    conn.send_bytes(request(CMD_STATUS))
                self.assertEqual(read_frames(conn, 1), [])
            finally:
                conn.close()
        self.assertTrue(any("client refusal" in line for line in logs.output))
        self.core.command("STOP")
        self.finish(thread, result)

    def test_core_link_loss_makes_process_exit(self):
        _, thread, result = self.start_process()
        with self.assertLogs("channel.process", level="ERROR"):
            self.core.conn.close()  # the core is gone
            self.assertEqual(self.finish(thread, result), protocol.EXIT_CORE_LOST)
        with self.assertRaises(OSError):
            windows_pipe.connect_client(self.pipe, timeout_ms=200)

    def test_no_core_at_start_exits_without_serving(self):
        proc = process.ChannelProcess(WINDOW, self.me, "token", pipe_name=self.pipe,
                                      ctl_pipe_name=unique_pipe_name("none"))
        with self.assertLogs("channel.process", level="ERROR"):
            self.assertEqual(proc.run(), protocol.EXIT_CORE_LOST)

    def test_busy_window_pipe_name_exits_with_pipe_code(self):
        holder = windows_pipe.WindowsListener(WINDOW, self.me, self.pipe)
        self.addCleanup(holder.close)
        proc = process.ChannelProcess(WINDOW, self.me, "token", pipe_name=self.pipe, ctl_pipe_name=self.ctl)
        with self.assertLogs("channel.process", level="ERROR"):
            self.assertEqual(proc.run(), protocol.EXIT_PIPE_FAILED)

    def test_leak_limit_five_logs_error_and_exits_with_restart_code(self):
        """Five leaks (none before the start): ERROR, accepting stopped, code EXIT_LEAK_LIMIT."""
        proc, thread, result = self.start_process()
        release = threading.Event()
        seen = []
        conns = []
        clients = []

        def hang(conn_, handle, res):
            conns.append(conn_)
            seen.append(threading.current_thread())
            release.wait(JOIN_SECONDS)

        try:
            with mock.patch.object(windows_pipe.WindowsConnection, "_query_peer_sid", hang), \
                    mock.patch.object(windows_pipe, "PEER_SID_TIMEOUT_S", 0.1), \
                    mock.patch.object(windows_pipe, "PEER_SID_CANCEL_WAIT_S", 0.1):
                with self.assertLogs("channel", level="ERROR") as logs:
                    for number in range(1, 6):
                        self.assertTrue(thread.is_alive(), "the process works until the fifth leak")
                        clients.append(windows_pipe.connect_client(self.pipe, timeout_ms=5000))
                        self.wait_until(lambda: proc._listener.leak_count == number, f"leak {number}")
                    code = self.finish(thread, result)
            self.assertEqual(code, protocol.EXIT_LEAK_LIMIT)
            self.assertEqual(protocol.EXIT_LEAK_LIMIT, 3)
            mine = [line for line in logs.output if line.startswith("ERROR:channel.process:")]
            self.assertEqual(len(mine), 1, logs.output)
            self.assertTrue(mine[0].endswith(
                "reached the leak limit (5): the channel accepts no clients until the core restarts"), mine)
            with self.assertRaises(OSError):
                windows_pipe.connect_client(self.pipe, timeout_ms=200)
        finally:
            release.set()
            for worker in seen:
                worker.join(JOIN_SECONDS)
            for conn in conns + clients:
                conn.close()
        self.assertEqual(len(seen), 5)

    def test_silent_core_gives_explicit_refusal_and_channel_keeps_working(self):
        """The core is silent longer than the timeout: a window command that needs the core gets CORE_UNAVAILABLE;
        the channel answers STATUS itself; the process is alive; a PING restores operation."""
        silence = 1.5
        ok = STAGE0_REFUSAL  # the core is connected: the command reaches the stage 0 stub
        refusal = [(frames.T_ERROR, {
            "cmd": CMD_WORK, "error": "handler_failed", "detail": protocol.ERR_CORE_UNAVAILABLE})]
        _, thread, result = self.start_process(
            core_silence_timeout=silence, commands=[CMD_STATUS, CMD_WORK])
        self.assertEqual(self.core.command("PING", {"seq": 1})[0][1]["result"]["reply"], "PONG")
        self.assertEqual(ask(self.pipe, CMD_WORK), ok, "before the timeout - the stub refusal, not CORE_UNAVAILABLE")
        self.assertLess(assert_status(self, ask(self.pipe), core_alive=True)["last_core_seen_ms"],
                        silence * 1000)
        time.sleep(silence + 0.5)  # the core is silent: not a single PING
        with self.assertLogs("channel", level="WARNING") as logs:
            for _ in range(3):
                started = time.monotonic()
                self.assertEqual(ask(self.pipe, CMD_WORK), refusal)
                self.assertLess(time.monotonic() - started, 5, "refusal at once, without waiting")
                # STATUS answers with a silent core and reports the silence itself.
                seen_ms = assert_status(self, ask(self.pipe), core_alive=False)["last_core_seen_ms"]
                self.assertGreaterEqual(seen_ms, silence * 1000)
        mine = [line for line in logs.output if line.startswith("WARNING:channel.process:")]
        self.assertEqual(len(mine), 1, "silence is logged once")
        self.assertIn("core silent", mine[0])
        self.assertTrue(thread.is_alive(), "the channel process does not exit because of core silence")
        self.assertEqual(result, [])
        # The channel keeps accepting and answering: an unknown command gets the normal step A answer.
        self.assertEqual(ask(self.pipe, CMD_SHUTDOWN), [(frames.T_ERROR, {
            "cmd": CMD_SHUTDOWN, "error": "unknown_command"})])
        # A core PING restores normal operation.
        self.assertEqual(self.core.command("PING", {"seq": 2}), [(frames.T_RESPONSE, {
            "cmd": "PING", "result": {"reply": "PONG", "seq": 2, "leaks": 0}})])
        self.assertEqual(ask(self.pipe, CMD_WORK), ok)
        self.assertLess(assert_status(self, ask(self.pipe), core_alive=True)["last_core_seen_ms"],
                        silence * 1000)
        # And silence is counted again from the last PING.
        time.sleep(silence + 0.5)
        with self.assertLogs("channel", level="WARNING"):
            self.assertEqual(ask(self.pipe, CMD_WORK), refusal)
        self.assertTrue(thread.is_alive())
        self.assertEqual(self.core.command("STOP"), [(frames.T_RESPONSE, {
            "cmd": "STOP", "result": {"stopping": True}})])
        self.assertEqual(self.finish(thread, result), protocol.EXIT_STOPPED)


    def test_silence_is_counted_from_hello_when_core_never_pings(self):
        _, thread, result = self.start_process(core_silence_timeout=0.5, commands=[CMD_STATUS, CMD_WORK])
        time.sleep(1.0)
        with self.assertLogs("channel", level="WARNING"):
            self.assertEqual(ask(self.pipe, CMD_WORK)[0][1].get("detail"), protocol.ERR_CORE_UNAVAILABLE)
        self.assertTrue(thread.is_alive())
        self.core.command("STOP")
        self.assertEqual(self.finish(thread, result), protocol.EXIT_STOPPED)

    # --- STATUS: core_alive and last_core_seen_ms ---

    def test_status_reports_core_alive_and_last_seen(self):
        proc, thread, result = self.start_process(core_silence_timeout=1.0)
        first = assert_status(self, ask(self.pipe), core_alive=True)  # counted from the HELLO answer
        time.sleep(0.3)
        later = assert_status(self, ask(self.pipe), core_alive=True)
        self.assertGreaterEqual(later["last_core_seen_ms"], first["last_core_seen_ms"] + 200)
        self.core.command("PING", {"seq": 1})
        self.assertLess(assert_status(self, ask(self.pipe), core_alive=True)["last_core_seen_ms"],
                        later["last_core_seen_ms"], "a core PING resets the count")
        time.sleep(1.3)
        with self.assertNoLogs("channel.process", level="WARNING"):
            silent = assert_status(self, ask(self.pipe), core_alive=False)
        self.assertGreaterEqual(silent["last_core_seen_ms"], 1000)
        self.assertFalse(proc._core_silent, "STATUS does not set the silence mark and does not log")
        self.core.command("PING", {"seq": 2})
        assert_status(self, ask(self.pipe), core_alive=True)
        self.core.command("STOP")
        self.finish(thread, result)

    def test_status_before_any_core_contact(self):
        proc = process.ChannelProcess(WINDOW, STRANGER, "t")
        self.assertEqual(proc._handle(CMD_STATUS, {}), (
            {"state": "ok", "core_alive": False, "last_core_seen_ms": None}, False))

    # --- validation of stage 0 commands ---

    def test_other_commands_get_explicit_stage0_refusal(self):
        """A window command other than STATUS: an explicit stub refusal, arguments are not parsed."""
        _, thread, result = self.start_process(commands=[CMD_STATUS, CMD_WORK])
        with self.assertLogs("channel.server", level="ERROR"):
            for args in (None, {"q": 1}, {"deep": {"a": [1, {"b": None}]}, "x": "y" * 1000}):
                self.assertEqual(ask(self.pipe, CMD_WORK, args), STAGE0_REFUSAL)
        # args is not a dict: parsing is never reached, the answer is the same. Each request
        # gets its own connection.
        with self.assertLogs("channel.server", level="ERROR"):
            for bad_args in ([1, 2], "string", 7, None):
                self.assertEqual(ask_raw(self.pipe, frames.encode(
                    frames.T_REQUEST, {"cmd": CMD_WORK, "args": bad_args})), STAGE0_REFUSAL)
        # STATUS arguments are not read either.
        assert_status(self, ask_raw(self.pipe, frames.encode(
            frames.T_REQUEST, {"cmd": CMD_STATUS, "args": [None]})))
        # A command not on the channel list gets the normal step A answer.
        self.assertEqual(ask(self.pipe, "NOPE"), [(frames.T_ERROR, {"cmd": "NOPE", "error": "unknown_command"})])
        self.assertTrue(thread.is_alive())
        self.core.command("STOP")
        self.assertEqual(self.finish(thread, result), protocol.EXIT_STOPPED)

    def test_default_commands_known_get_stage0_refusal_unknown_get_unknown_command(self):
        """Without an explicit list the channel knows the static command list.

        A known command other than STATUS gets handler_failed / STAGE0_NOT_IMPLEMENTED; a command
        not on the list and SHUTDOWN get unknown_command without detail.
        """
        _, thread, result = self.start_process()
        with self.assertLogs("channel.server", level="ERROR"):
            for cmd in sorted(protocol.WINDOW_KNOWN_COMMANDS - {CMD_STATUS}):
                self.assertEqual(ask(self.pipe, cmd, {"peer": "x"}), [(frames.T_ERROR, {
                    "cmd": cmd, "error": "handler_failed", "detail": "STAGE0_NOT_IMPLEMENTED"})], cmd)
        assert_status(self, ask(self.pipe))
        for cmd in ("NOPE", CMD_WORK, "send", CMD_SHUTDOWN, "HELLO", "STOP"):
            self.assertEqual(ask(self.pipe, cmd), [(frames.T_ERROR, {"cmd": cmd, "error": "unknown_command"})], cmd)
        self.assertTrue(thread.is_alive())
        self.core.command("STOP")
        self.assertEqual(self.finish(thread, result), protocol.EXIT_STOPPED)

    def test_window_connection_serves_one_request(self):
        """The window pipe closes the connection after one answer.

        A second request on the same connection gets no answer - neither after STATUS nor after
        a refusal; the next connection is served at once, without waiting for the read timeout.
        """
        _, thread, result = self.start_process()
        for first in (CMD_STATUS, "SEND", "NOPE"):
            conn = windows_pipe.connect_client(self.pipe, timeout_ms=5000)
            try:
                conn.set_read_timeout(15000)
                started = time.monotonic()
                with contextlib.ExitStack() as stack:
                    if first == "SEND":
                        stack.enter_context(self.assertLogs("channel.server", level="ERROR"))
                    conn.send_bytes(request(first))
                    got = read_frames(conn, 1)
                    self.assertEqual(len(got), 1, first)
                    self.assertEqual(got[0][1]["cmd"], first)
                with contextlib.suppress(OSError):
                    conn.send_bytes(request(CMD_STATUS))
                self.assertEqual(read_frames(conn, 1), [], "the second request on a connection is not served")
                self.assertLess(time.monotonic() - started, 5, "the server closed the connection itself, without a timeout")
            finally:
                conn.close()
            assert_status(self, ask(self.pipe))
        # Two requests in one chunk: only the first is answered.
        conn = windows_pipe.connect_client(self.pipe, timeout_ms=5000)
        try:
            conn.set_read_timeout(15000)
            conn.send_bytes(request(CMD_STATUS) + request(CMD_STATUS))
            self.assertEqual(len(read_frames(conn, 2)), 1)
        finally:
            conn.close()
        self.assertTrue(thread.is_alive())
        self.core.command("STOP")
        self.assertEqual(self.finish(thread, result), protocol.EXIT_STOPPED)

    def test_handler_never_confirms_unimplemented_command(self):
        proc = process.ChannelProcess(WINDOW, STRANGER, "t", commands=[CMD_STATUS, CMD_WORK])
        proc._last_core_ping = time.monotonic()
        with self.assertRaises(process.STAGE0_NOT_IMPLEMENTED):
            proc._handle(CMD_WORK, {"a": 1})
        proc._last_core_ping = None
        with self.assertLogs("channel.process", level="WARNING"), self.assertRaises(process.CORE_UNAVAILABLE):
            proc._handle(CMD_WORK, {})

    def test_frame_is_checked_by_length_and_type(self):
        """A frame longer than the limit or not a REQUEST: the connection is closed without an answer, the channel works."""
        _, thread, result = self.start_process()
        too_long = (frames.MAX_FRAME_BYTES + 1).to_bytes(4, "big") + bytes([frames.T_REQUEST])
        zero = (0).to_bytes(4, "big")
        wrong_type = frames.encode(frames.T_RESPONSE, {"cmd": CMD_STATUS, "result": {}})
        not_json = (6).to_bytes(4, "big") + bytes([frames.T_REQUEST]) + b"{oops"
        with self.assertLogs("channel.server", level="WARNING") as logs:
            for bad in (too_long, zero, wrong_type, not_json):
                conn = windows_pipe.connect_client(self.pipe, timeout_ms=5000)
                try:
                    conn.set_read_timeout(15000)
                    conn.send_bytes(bad)
                    self.assertEqual(read_frames(conn, 1), [], bad[:8])
                finally:
                    conn.close()
                assert_status(self, ask(self.pipe))  # the channel answers after a bad frame
        self.assertEqual(len([line for line in logs.output if "frame error" in line]), 3, logs.output)
        self.assertEqual(len([line for line in logs.output if "unexpected frame type" in line]), 1, logs.output)
        self.assertTrue(thread.is_alive())
        self.core.command("STOP")
        self.assertEqual(self.finish(thread, result), protocol.EXIT_STOPPED)

    # --- leak limit per core run ---

    def test_leaks_before_continue_the_count(self):
        """3 leaks accumulated before the start: two more and the process exits with the limit code; PONG carries the total."""
        proc, thread, result = self.start_process(leaks_before=3)
        self.assertEqual(self.core.command("PING", {"seq": 1})[0][1]["result"]["leaks"], 3)
        release = threading.Event()
        seen = []
        conns = []
        clients = []

        def hang(conn_, handle, res):
            conns.append(conn_)
            seen.append(threading.current_thread())
            release.wait(JOIN_SECONDS)

        try:
            with mock.patch.object(windows_pipe.WindowsConnection, "_query_peer_sid", hang), \
                    mock.patch.object(windows_pipe, "PEER_SID_TIMEOUT_S", 0.1), \
                    mock.patch.object(windows_pipe, "PEER_SID_CANCEL_WAIT_S", 0.1):
                with self.assertLogs("channel", level="ERROR") as logs:
                    clients.append(windows_pipe.connect_client(self.pipe, timeout_ms=5000))
                    self.wait_until(lambda: proc._listener.leak_count == 4, "the fourth leak per core run")
                    self.assertTrue(thread.is_alive(), "the process works before the limit")
                    self.assertEqual(self.core.command("PING", {"seq": 2})[0][1]["result"]["leaks"], 4)
                    clients.append(windows_pipe.connect_client(self.pipe, timeout_ms=5000))
                    code = self.finish(thread, result)
            self.assertEqual(code, protocol.EXIT_LEAK_LIMIT)
            mine = [line for line in logs.output if line.startswith("ERROR:channel.process:")]
            self.assertEqual(len(mine), 1, logs.output)
            self.assertTrue(mine[0].endswith(
                "reached the leak limit (5): the channel accepts no clients until the core restarts"), mine)
        finally:
            release.set()
            for worker in seen:
                worker.join(JOIN_SECONDS)
            for conn in conns + clients:
                conn.close()
        self.assertEqual(len(seen), 2, "the process has two leaks of its own")


@unittest.skipUnless(IS_WINDOWS, "Windows required")
class ControlPipeDaclTests(_WindowsCase):
    def test_real_dacl_has_only_core_sid(self):
        lst = windows_pipe.CoreOnlyListener(self.me, unique_pipe_name("ctl"))
        self.addCleanup(lst.close)
        actual = lst.dacl_sddl()
        self.assertTrue(actual.startswith("D:P"), actual)
        entries = [ace.split(";") for ace in actual[3:].strip("()").split(")(")]
        self.assertEqual(len(entries), 1, actual)
        self.assertEqual(entries[0][0], "A")
        self.assertEqual(entries[0][5], self.me)

    def test_dacl_denies_account_that_is_not_core(self):
        """Only a foreign SID in the DACL: the current account cannot open the service pipe."""
        name = unique_pipe_name("ctl")
        lst = windows_pipe.CoreOnlyListener(STRANGER, name)
        self.addCleanup(lst.close)
        with self.assertRaises(PermissionError):
            windows_pipe.connect_client(name, timeout_ms=200)
        with self.assertRaises(core_ctl.CtlError) as caught:
            core_ctl.send_command("STOP", name, timeout=1.0)
        self.assertIn("access denied", str(caught.exception))


@unittest.skipUnless(IS_WINDOWS, "Windows required")
class ManagerTests(_WindowsCase):
    """Manager with real channel processes on test pipe names."""

    def setUp(self):
        self.procs = []
        self.spawned = []  # channel process start commands
        self.managers = []

    def tearDown(self):
        for mgr in self.managers:
            mgr.stop(60)
        leftover = []
        for proc in self.procs:
            if proc.poll() is None:
                leftover.append(proc.pid)
                proc.kill()
                proc.wait(10)
        self.assertEqual(leftover, [], "channel processes are left after the test")
        for mgr in self.managers:
            self.assertEqual(mgr.state, manager.STATE_STOPPED)

    def make(self, **kwargs):
        # The default channel process is TEST_CHILD: the current account is admitted to the window pipe
        # from test code. The manager itself does not pass the list of allowed SIDs to the process.
        params = dict(command=[sys.executable, "-c", TEST_CHILD, self.me],
                      pipe_name=unique_pipe_name("win"), ctl_pipe_name=unique_pipe_name("ctl"),
                      allowed_window_sids=[self.me],
                      ping_interval=0.1, ping_timeout=1.0, max_missed_pings=3, restart_delay=0.1,
                      start_timeout=30.0, stop_timeout=10.0, child_output=subprocess.DEVNULL)
        params.update(kwargs)
        mgr = ChannelManager(WINDOW, self.me, self.me, **params)
        mgr.pipe_name = params["pipe_name"]
        mgr.ctl_pipe_name = params["ctl_pipe_name"]

        def tracking_popen(*args, **kw):
            self.spawned.append(list(args[0]))
            proc = subprocess.Popen(*args, **kw)
            self.procs.append(proc)
            return proc

        mgr._popen = tracking_popen
        self.managers.append(mgr)
        return mgr

    def start_running(self, **kwargs):
        mgr = self.make(**kwargs)
        mgr.start()
        self.assertTrue(mgr.wait_for_state(manager.STATE_RUNNING, 60), "the channel process must connect")
        return mgr

    # --- start, ping, stop ---

    def test_child_serves_window_and_answers_pings(self):
        mgr = self.start_running()
        assert_status(self, ask(mgr.pipe_name))
        self.assertEqual(ask(mgr.pipe_name, CMD_SHUTDOWN)[0][1]["error"], "unknown_command")
        # The manager does not set the command list (like core_entry.py), and
        # the window, through a real channel process, gets the stage 0 refusal for a known command,
        # and unknown_command for an unknown one.
        self.assertFalse([cmd for cmd in self.spawned if "--command" in cmd], self.spawned)
        self.assertEqual(ask(mgr.pipe_name, "SEND", {"peer": "x", "text": "y"}), [(frames.T_ERROR, {
            "cmd": "SEND", "error": "handler_failed", "detail": "STAGE0_NOT_IMPLEMENTED"})])
        self.assertEqual(ask(mgr.pipe_name, "DELETE_HISTORY")[0][1].get("detail"), "STAGE0_NOT_IMPLEMENTED")
        self.assertEqual(ask(mgr.pipe_name, "NOPE"), [(frames.T_ERROR, {"cmd": "NOPE", "error": "unknown_command"})])
        self.wait_until(lambda: mgr.pings_ok >= 5, "the core must receive PONG")
        self.assertEqual(mgr.state, manager.STATE_RUNNING)
        self.assertEqual(mgr.spawn_count, 1)
        self.assertEqual(mgr.restart_count, 0)
        self.assertEqual(mgr.child_pid, self.procs[0].pid)
        self.assertTrue(mgr.is_available)
        self.assertIsNone(mgr.refusal_code)
        mgr.stop(60)
        self.assertEqual(mgr.state, manager.STATE_STOPPED)
        self.assertEqual(self.procs[0].returncode, protocol.EXIT_STOPPED, "exit on STOP, without a kill")
        for name in (mgr.pipe_name, mgr.ctl_pipe_name):
            with self.assertRaises(OSError):
                windows_pipe.connect_client(name, timeout_ms=200)

    def test_second_start_is_rejected_and_restart_after_stop_works(self):
        mgr = self.start_running()
        with self.assertRaises(RuntimeError):
            mgr.start()
        mgr.stop(60)
        mgr.start()
        self.assertTrue(mgr.wait_for_state(manager.STATE_RUNNING, 60))
        self.assertEqual(mgr.spawn_count, 2)
        self.assertEqual(ask(mgr.pipe_name)[0][0], frames.T_RESPONSE)

    def test_default_child_admits_only_window_account(self):
        """Production start (python -m channel, without test parameters): the current account is not the window, refusal."""
        mgr = self.make(command=None, allowed_window_sids=None)
        commands = []
        popen = mgr._popen

        def recording_popen(cmd, **kw):
            commands.append(list(cmd))
            return popen(cmd, **kw)

        mgr._popen = recording_popen
        mgr.start()
        self.assertTrue(mgr.wait_for_state(manager.STATE_RUNNING, 60))
        self.assertEqual(commands[0][:3], [sys.executable, "-m", "channel"])
        self.assertFalse([arg for arg in commands[0] if "allow" in arg], commands[0])
        self.assertNotIn("--core-pipe", commands[0], "no forwarding at stage 0")
        self.assertNotIn("--command", commands[0], "the core does not pass the window command list")
        self.assertEqual(commands[0][commands[0].index("--leaks-before") + 1], "0")
        conn = windows_pipe.connect_client(mgr.pipe_name, timeout_ms=5000)
        try:
            conn.set_read_timeout(15000)
            with contextlib.suppress(OSError):
                conn.send_bytes(request(CMD_STATUS))
            self.assertEqual(read_frames(conn, 1), [], "a non-window account gets no answer")
        finally:
            conn.close()
        self.wait_until(lambda: mgr.pings_ok >= 3, "the channel process is connected after the refusal")
        self.assertEqual(mgr.spawn_count, 1)

    def test_allowed_window_sids_do_not_reach_default_child(self):
        """The manager's allowed_window_sids is not passed to the production channel process: it admits only the window."""
        mgr = self.make(command=None)  # allowed_window_sids=[self.me], the process is python -m channel
        with self.assertLogs("channel.manager", level="WARNING") as logs:
            mgr.start()
            self.assertTrue(mgr.wait_for_state(manager.STATE_RUNNING, 60))
        self.assertTrue(any("tests only" in line for line in logs.output), logs.output)
        conn = windows_pipe.connect_client(mgr.pipe_name, timeout_ms=5000)
        try:
            conn.set_read_timeout(15000)
            with contextlib.suppress(OSError):
                conn.send_bytes(request(CMD_STATUS))
            self.assertEqual(read_frames(conn, 1), [])
        finally:
            conn.close()

    def test_non_status_window_command_gets_stage0_refusal(self):
        """Through a real channel process: STATUS answers, everything else gets an explicit refusal."""
        mgr = self.start_running(window_commands=(CMD_STATUS, CMD_WORK))
        self.wait_until(lambda: mgr.pings_ok >= 1, "the core is connected")
        self.assertEqual(ask(mgr.pipe_name, CMD_WORK, {"n": 7}), STAGE0_REFUSAL)
        assert_status(self, ask(mgr.pipe_name), core_alive=True)
        self.assertEqual(mgr.state, manager.STATE_RUNNING)
        self.assertEqual(mgr.spawn_count, 1)

    # --- restart ---

    def test_crashed_child_is_restarted(self):
        mgr = self.start_running()
        first = self.procs[0]
        with self.assertLogs("channel.manager", level="WARNING") as logs:
            first.kill()  # the channel process crashed
            self.wait_until(lambda: mgr.restart_count == 1 and mgr.state == manager.STATE_RUNNING
                            and mgr.child_pid not in (None, first.pid), "the manager must start a new process")
        self.assertEqual(len(self.procs), 2)
        self.assertEqual(mgr.spawn_count, 2)
        self.assertEqual(mgr.restarts_in_window, 1)
        self.assertIn("exited with code", mgr.last_failure)
        self.assertTrue(any("restart 1 within the hour" in line for line in logs.output), logs.output)
        self.assertEqual(ask(mgr.pipe_name)[0][0], frames.T_RESPONSE, "the new process serves the window")

    def test_restart_waits_for_delay(self):
        mgr = self.start_running(restart_delay=1.5)
        first = self.procs[0]
        with self.assertLogs("channel.manager", level="WARNING"):
            first.kill()
            self.assertTrue(mgr.wait_for_state(manager.STATE_RESTARTING, JOIN_SECONDS))
            began = time.monotonic()
            self.wait_until(lambda: len(self.procs) == 2, "restart after the pause")
        self.assertGreaterEqual(time.monotonic() - began, 1.2, "restart not before the pause")

    def test_missed_pings_terminate_and_restart(self):
        mgr = self.make(command=[sys.executable, "-c", HUNG_CHILD], ping_timeout=0.3, stop_timeout=2.0)
        with self.assertLogs("channel.manager", level="WARNING") as logs:
            mgr.start()
            self.wait_until(lambda: mgr.restart_count >= 1 and len(self.procs) >= 2,
                            "three missed PINGs must lead to a restart", timeout=60)
        first = self.procs[0]
        self.assertIsNotNone(first.poll(), "the hung process was killed")
        self.assertNotEqual(first.returncode, 0)
        self.assertIn("no answer to PING 3 times in a row", " ".join(logs.output))
        misses = [line for line in logs.output if "did not answer PING" in line]
        self.assertIn("(1 in a row of 3)", misses[0])
        self.assertIn("(2 in a row of 3)", misses[1])
        self.assertIn("(3 in a row of 3)", misses[2])
        self.assertEqual(mgr.pings_ok, 0)

    # --- leak limit per core run ---

    def test_leak_limit_exit_code_stops_channel_until_core_restart(self):
        """The process exited with the "leak limit" code: no restart, the window pipe is not served,
        the core works, RESET_LIMIT does not clear the limit, STOP via the service pipe is accepted."""
        code = f"import sys; sys.exit({protocol.EXIT_LEAK_LIMIT})"
        stopped = threading.Event()
        mgr = self.make(command=[sys.executable, "-c", code], restart_delay=0.05, on_stop=stopped.set)
        with self.assertLogs("channel.manager", level="ERROR") as logs:
            mgr.start()
            self.assertTrue(mgr.wait_for_state(manager.STATE_LEAK_LIMIT, 60))
            time.sleep(0.5)
        self.assertEqual(mgr.last_exit_code, protocol.EXIT_LEAK_LIMIT)
        self.assertIn("reached the leak limit", mgr.last_failure)
        self.assertEqual(mgr.leaks_total, 5)
        self.assertTrue(mgr.leak_limit_reached)
        self.assertEqual(mgr.spawn_count, 1, "after the limit the channel process is not started")
        self.assertEqual(mgr.restart_count, 0)
        self.assertEqual(mgr.restarts_in_window, 0, "the restart limit is not consumed")
        self.assertFalse(mgr.is_available)
        self.assertIsNone(mgr.refusal_code, "no refusal frame: there is no window pipe")
        limit_lines = [line for line in logs.output if "reached the leak limit per core run (5 of 5)" in line]
        self.assertEqual(len(limit_lines), 1, logs.output)
        self.assertIn("until the core restarts", limit_lines[0])
        with self.assertRaises(OSError):
            windows_pipe.connect_client(mgr.pipe_name, timeout_ms=200)
        # The core keeps working; resetting the restart limit does not clear the leak limit.
        self.assertTrue(mgr._supervisor.is_alive())
        self.assertEqual(core_ctl.send_command("RESET_LIMIT", mgr.ctl_pipe_name),
                         {"reset": True, "state_before": manager.STATE_LEAK_LIMIT})
        time.sleep(0.5)
        self.assertEqual(mgr.state, manager.STATE_LEAK_LIMIT)
        self.assertEqual(mgr.spawn_count, 1)
        # Stopping through the core always works.
        self.assertEqual(core_ctl.send_command("STOP", mgr.ctl_pipe_name), {"stopping": True})
        self.assertTrue(stopped.wait(60))
        self.assertEqual(mgr.state, manager.STATE_STOPPED)
        # The same core run: a repeated start() does not reset the count and does not start the channel process.
        mgr.start()
        self.assertTrue(mgr.wait_for_state(manager.STATE_LEAK_LIMIT, 60))
        self.assertEqual(mgr.spawn_count, 1)
        self.assertEqual(mgr.leaks_total, 5)

    def test_leaks_are_summed_across_channel_process_restarts(self):
        """2 leaks in the first channel process + 3 in the second = the limit per core run."""
        mgr = self.make(command=[sys.executable, "-c", LEAKY_CHILD, self.me], restart_delay=0.05)
        commands = []
        popen = mgr._popen

        def recording_popen(cmd, **kw):
            commands.append(list(cmd))
            return popen(cmd, **kw)

        mgr._popen = recording_popen
        clients = []
        self.addCleanup(lambda: [conn.close() for conn in clients])

        def leak_one(expected_total):
            clients.append(windows_pipe.connect_client(mgr.pipe_name, timeout_ms=5000))
            self.wait_until(lambda: mgr.leaks_total == expected_total,
                            f"the core must learn about leak {expected_total}", timeout=60)

        with self.assertLogs("channel.manager", level="WARNING") as logs:
            mgr.start()
            self.assertTrue(mgr.wait_for_state(manager.STATE_RUNNING, 60))
            leak_one(1)
            leak_one(2)
            self.assertEqual(mgr.state, manager.STATE_RUNNING, "the channel works before the limit")
            first = self.procs[0]
            first.kill()  # the channel process crashed: the leak count must not be reset
            self.wait_until(lambda: mgr.restart_count == 1 and mgr.state == manager.STATE_RUNNING
                            and mgr.child_pid not in (None, first.pid), "channel process restart")
            self.assertEqual(mgr.leaks_total, 2, "a channel process restart does not reset the count")
            self.assertEqual(commands[0][commands[0].index("--leaks-before") + 1], "0")
            self.assertEqual(commands[1][commands[1].index("--leaks-before") + 1], "2")
            leak_one(3)
            leak_one(4)
            self.assertEqual(mgr.state, manager.STATE_RUNNING)
            clients.append(windows_pipe.connect_client(mgr.pipe_name, timeout_ms=5000))  # the fifth per core run
            self.assertTrue(mgr.wait_for_state(manager.STATE_LEAK_LIMIT, 60))
            time.sleep(0.5)
        self.assertEqual(mgr.leaks_total, 5)
        self.assertEqual(self.procs[1].returncode, protocol.EXIT_LEAK_LIMIT, "the second process exited by itself, at the limit")
        self.assertEqual(mgr.spawn_count, 2, "there is no third channel process")
        self.assertEqual(mgr.restart_count, 1)
        self.assertEqual(len([line for line in logs.output if "leak limit per core run (5 of 5)" in line]), 1,
                         logs.output)
        with self.assertRaises(OSError):
            windows_pipe.connect_client(mgr.pipe_name, timeout_ms=200)
        self.assertEqual(core_ctl.send_command("STOP", mgr.ctl_pipe_name), {"stopping": True})
        self.assertTrue(mgr.wait_for_state(manager.STATE_STOPPED, 60))

    def test_refuser_leaks_count_toward_core_run_limit(self):
        """Window pipe leaks in the core itself (CHANNEL_UNAVAILABLE refusal) go into the same count."""
        mgr = self.make(command=[sys.executable, "-c", "import sys; sys.exit(7)"], restart_limit=1,
                        restart_delay=0.05)
        release = threading.Event()
        seen = []
        clients = []

        def hang(conn_, handle, res):
            seen.append(threading.current_thread())
            release.wait(JOIN_SECONDS * 3)

        try:
            with self.assertLogs("channel", level="ERROR") as logs:
                mgr.start()
                self.assertTrue(mgr.wait_for_state(manager.STATE_UNAVAILABLE, 120))
                self.assertEqual(ask_refused(mgr.pipe_name), [(frames.T_ERROR, {"error": "CHANNEL_UNAVAILABLE"})])
                self.assertEqual(mgr.leaks_total, 0, "a normal window refusal is not a leak")
                with mock.patch.object(windows_pipe.WindowsConnection, "_query_peer_sid", hang), \
                        mock.patch.object(windows_pipe, "PEER_SID_TIMEOUT_S", 0.1), \
                        mock.patch.object(windows_pipe, "PEER_SID_CANCEL_WAIT_S", 0.1):
                    for number in range(1, 6):
                        clients.append(connect_when_present(mgr.pipe_name))
                        self.wait_until(lambda: mgr.leaks_total == number, f"leak {number}")
                    self.assertTrue(mgr.wait_for_state(manager.STATE_LEAK_LIMIT, 60))
                spawned = mgr.spawn_count
                # Resetting the restart limit does not bring the channel back: the leak limit holds until the core restarts.
                self.assertEqual(mgr.reset_limit(), manager.STATE_LEAK_LIMIT)
                time.sleep(0.5)
                self.assertEqual(mgr.state, manager.STATE_LEAK_LIMIT)
                self.assertEqual(mgr.spawn_count, spawned)
                with self.assertRaises(OSError):
                    windows_pipe.connect_client(mgr.pipe_name, timeout_ms=200)
                self.assertEqual(core_ctl.send_command("STOP", mgr.ctl_pipe_name), {"stopping": True})
                self.assertTrue(mgr.wait_for_state(manager.STATE_STOPPED, 60))
            self.assertEqual(len([line for line in logs.output
                                  if "leak limit per core run (5 of 5)" in line]), 1, logs.output)
        finally:
            release.set()
            for worker in seen:
                worker.join(JOIN_SECONDS)
            for conn in clients:
                conn.close()
        self.assertEqual(len(seen), 5)

    def test_control_pipe_has_no_leak_limit_and_stop_always_works(self):
        """Service pipe leaks do not stop it and are not part of the limit."""
        stopped = threading.Event()
        mgr = self.start_running(on_stop=stopped.set)
        release = threading.Event()
        seen = []
        clients = []

        def hang(conn_, handle, res):
            seen.append(threading.current_thread())
            release.wait(JOIN_SECONDS * 3)

        try:
            with self.assertLogs("channel", level="ERROR") as logs:
                with mock.patch.object(windows_pipe.WindowsConnection, "_query_peer_sid", hang), \
                        mock.patch.object(windows_pipe, "PEER_SID_TIMEOUT_S", 0.1), \
                        mock.patch.object(windows_pipe, "PEER_SID_CANCEL_WAIT_S", 0.1):
                    for number in range(1, 8):  # more than the window pipe limit
                        clients.append(windows_pipe.connect_client(mgr.ctl_pipe_name, timeout_ms=5000))
                        self.wait_until(lambda: mgr._ctl_listener.leak_count == number,
                                        f"service pipe leak {number}")
            self.assertFalse(any("reached the leak limit" in line for line in logs.output), logs.output)
            self.assertFalse(mgr._ctl_listener.leak_limit_reached)
            self.assertEqual(mgr.leaks_total, 0, "the service pipe is not part of the limit per core run")
            self.assertEqual(mgr.state, manager.STATE_RUNNING)
            self.assertEqual(mgr.spawn_count, 1)
            assert_status(self, ask(mgr.pipe_name))
            # The service pipe accepts commands even after seven leaks.
            self.assertEqual(core_ctl.send_command("RESET_LIMIT", mgr.ctl_pipe_name)["reset"], True)
            self.assertEqual(core_ctl.send_command("STOP", mgr.ctl_pipe_name), {"stopping": True})
            self.assertTrue(stopped.wait(60), "stopping through the core works")
            self.assertEqual(mgr.state, manager.STATE_STOPPED)
        finally:
            release.set()
            for worker in seen:
                worker.join(JOIN_SECONDS)
            for conn in clients:
                conn.close()
        self.assertEqual(len(seen), 7)

    # --- restart limit and CHANNEL_UNAVAILABLE ---

    def test_five_restarts_pass_and_sixth_marks_channel_unavailable(self):
        """Five restarts per hour are performed; the sixth gets CHANNEL_UNAVAILABLE."""
        mgr = self.make(command=[sys.executable, "-c", "import sys; sys.exit(7)"], restart_delay=0.05)
        with self.assertLogs("channel.manager", level="WARNING") as logs:
            mgr.start()
            self.assertTrue(mgr.wait_for_state(manager.STATE_UNAVAILABLE, 120))
            self.assertEqual(mgr.spawn_count, 6, "the first start and five restarts")
            self.assertEqual(mgr.restart_count, 5, "five restarts performed, the sixth is not")
            self.assertEqual(mgr.restarts_in_window, 5)
            done = [line for line in logs.output if "restart " in line and " within the hour in" in line]
            self.assertEqual(len(done), 5, logs.output)
            for number, line in enumerate(done, 1):
                self.assertIn(f"restart {number} within the hour", line)
            self.assertFalse(mgr.is_available)
            self.assertEqual(mgr.refusal_code, "CHANNEL_UNAVAILABLE")
            # The window gets an explicit refusal, not a hang and not "no pipe".
            started = time.monotonic()
            for _ in range(2):
                self.assertEqual(ask_refused(mgr.pipe_name), [(frames.T_ERROR, {"error": "CHANNEL_UNAVAILABLE"})])
            self.assertLess(time.monotonic() - started, 5)
            # The core keeps working and no longer restarts the channel itself.
            time.sleep(0.5)
            self.assertEqual(mgr.spawn_count, 6)
            self.assertEqual(mgr.state, manager.STATE_UNAVAILABLE)
            self.assertTrue(mgr._supervisor.is_alive())
            self.assertTrue(mgr._ctl_thread.is_alive())
            errors = [line for line in logs.output if line.startswith("ERROR:") and "CHANNEL_UNAVAILABLE" in line]
            self.assertEqual(len(errors), 1, logs.output)
            # Reset by a core command: count from zero, start at once.
            self.assertEqual(mgr.reset_limit(), manager.STATE_UNAVAILABLE)
            self.wait_until(lambda: mgr.spawn_count == 12 and mgr.state == manager.STATE_UNAVAILABLE,
                            "after the reset - five restarts again and the limit", timeout=120)
            self.assertEqual(mgr.restart_count, 10)
            self.assertEqual(mgr.restarts_in_window, 5)
            self.assertEqual(ask_refused(mgr.pipe_name), [(frames.T_ERROR, {"error": "CHANNEL_UNAVAILABLE"})])
            time.sleep(0.5)
            self.assertEqual(mgr.spawn_count, 12, "no new starts without a reset")
        self.assertEqual(len(self.procs), 12)

    def test_reset_limit_restores_working_channel(self):
        """After a limit reset the refusal is lifted and a working channel process serves the window."""
        mgr = self.make(restart_limit=1, restart_delay=0.05)  # limit 1: one restart, unavailable on the second
        mgr.start()
        self.assertTrue(mgr.wait_for_state(manager.STATE_RUNNING, 60))
        with self.assertLogs("channel.manager", level="WARNING"):
            first = self.procs[0]
            first.kill()
            self.wait_until(lambda: mgr.restart_count == 1 and mgr.state == manager.STATE_RUNNING
                            and mgr.child_pid not in (None, first.pid), "one restart allowed")
            self.assertTrue(mgr.is_available)
            self.procs[1].kill()
            self.assertTrue(mgr.wait_for_state(manager.STATE_UNAVAILABLE, 60))
            self.assertEqual(mgr.restart_count, 1, "the second restart is not performed")
            self.assertEqual(ask_refused(mgr.pipe_name), [(frames.T_ERROR, {"error": "CHANNEL_UNAVAILABLE"})])
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = core_ctl.main(["reset-limit", "--pipe", mgr.ctl_pipe_name])
            self.assertEqual(code, 0)
            self.assertIn("RESET_LIMIT: accepted by the core", out.getvalue())
            self.assertIn("UNAVAILABLE", out.getvalue())
            self.assertTrue(mgr.wait_for_state(manager.STATE_RUNNING, 60))
        self.assertTrue(mgr.is_available)
        assert_status(self, ask(mgr.pipe_name))
        self.assertEqual(mgr.spawn_count, 3)

    def test_stop_works_while_unavailable(self):
        mgr = self.make(command=[sys.executable, "-c", "import sys; sys.exit(7)"], restart_delay=0.05)
        with self.assertLogs("channel.manager", level="WARNING"):
            mgr.start()
            self.assertTrue(mgr.wait_for_state(manager.STATE_UNAVAILABLE, 120))
            self.assertEqual(core_ctl.send_command("STOP", mgr.ctl_pipe_name), {"stopping": True})
            self.assertTrue(mgr.wait_for_state(manager.STATE_STOPPED, 60))
        with self.assertRaises(OSError):
            windows_pipe.connect_client(mgr.pipe_name, timeout_ms=200)

    # --- service pipe and core_ctl ---

    def test_core_ctl_stop_stops_channel_and_notifies_core(self):
        stopped = threading.Event()
        mgr = self.start_running(on_stop=stopped.set)
        self.assertEqual(core_ctl.send_command("STOP", mgr.ctl_pipe_name), {"stopping": True})
        self.assertTrue(stopped.wait(60), "the core must get the on_stop call")
        self.assertEqual(mgr.state, manager.STATE_STOPPED)
        self.assertEqual(self.procs[0].wait(10), protocol.EXIT_STOPPED)
        self.assertEqual(len(self.procs), 1, "no restart after STOP")
        for name in (mgr.pipe_name, mgr.ctl_pipe_name):
            with self.assertRaises(OSError):
                windows_pipe.connect_client(name, timeout_ms=200)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(core_ctl.main(["stop", "--pipe", mgr.ctl_pipe_name]), 1)
        self.assertIn("unavailable", err.getvalue())

    def test_core_ctl_reset_limit_clears_count(self):
        mgr = self.start_running()
        with self.assertLogs("channel.manager", level="WARNING"):
            self.procs[0].kill()
            self.wait_until(lambda: mgr.restart_count == 1 and mgr.state == manager.STATE_RUNNING, "restart")
        self.assertEqual(mgr.restarts_in_window, 1)
        self.assertEqual(core_ctl.send_command("RESET_LIMIT", mgr.ctl_pipe_name),
                         {"reset": True, "state_before": manager.STATE_RUNNING})
        self.assertEqual(mgr.restarts_in_window, 0)
        self.assertEqual(mgr.state, manager.STATE_RUNNING, "a reset does not touch a working channel")
        self.assertEqual(len(self.procs), 2)

    def test_control_pipe_accepts_only_stop_and_reset(self):
        mgr = self.start_running()
        with self.assertLogs("channel.manager", level="WARNING") as logs:
            for cmd in ("PING", CMD_STATUS, CMD_SHUTDOWN, "RESTART"):
                self.assertEqual(ask(mgr.ctl_pipe_name, cmd), [(frames.T_ERROR, {
                    "cmd": cmd, "error": "unknown_command"})])
            # A foreign HELLO (wrong launch token) does not take the channel process slot.
            self.assertEqual(ask(mgr.ctl_pipe_name, "HELLO", {"token": "foreign", "pid": 1}), [(frames.T_ERROR, {
                "cmd": "HELLO", "error": "bad_token"})])
        self.assertEqual(len([line for line in logs.output if "not accepted" in line]), 4)
        with self.assertRaises(core_ctl.CtlError):
            core_ctl.send_command("PING", mgr.ctl_pipe_name)
        before = mgr.pings_ok
        self.wait_until(lambda: mgr.pings_ok > before + 2, "the link to the channel process is not broken")
        self.assertEqual(mgr.state, manager.STATE_RUNNING)
        self.assertEqual(mgr.spawn_count, 1)

    def test_control_pipe_refuses_foreign_sid(self):
        """The caller SID is not the core account: the command is not performed, there is no answer."""
        stopped = threading.Event()
        mgr = self.start_running(on_stop=stopped.set)
        with mock.patch.object(windows_pipe.WindowsConnection, "peer_sid", return_value=STRANGER):
            with self.assertLogs("channel.manager", level="WARNING") as logs:
                for cmd in ("STOP", "RESET_LIMIT"):
                    with self.assertRaises(core_ctl.CtlError):
                        core_ctl.send_command(cmd, mgr.ctl_pipe_name, timeout=5.0)
        refusals = [line for line in logs.output if "client refusal on the service pipe" in line]
        self.assertEqual(len(refusals), 2, logs.output)
        self.assertIn("client refusal on the service pipe", refusals[0])
        self.assertNotIn(STRANGER, refusals[0])
        self.assertFalse(stopped.is_set())
        self.assertEqual(mgr.state, manager.STATE_RUNNING, "the core and the channel keep working")
        self.assertEqual(ask(mgr.pipe_name)[0][0], frames.T_RESPONSE)
        # The core account is still accepted.
        self.assertEqual(core_ctl.send_command("RESET_LIMIT", mgr.ctl_pipe_name)["reset"], True)

    def test_control_pipe_dacl_is_core_only(self):
        mgr = self.start_running()
        # The actual DACL of such a listener is read by ControlPipeDaclTests; here - that the manager
        # builds the service pipe exactly so (dacl_sddl() would wait for a thread blocked in accept()).
        self.assertIsInstance(mgr._ctl_listener, windows_pipe.CtlListener)
        self.assertEqual(mgr._ctl_listener.sddl, f"D:P(A;;0x12019f;;;{self.me})")
        self.assertNotIn(WINDOW, mgr._ctl_listener.sddl, "the window has no access to the service pipe")


if __name__ == "__main__":
    unittest.main()
