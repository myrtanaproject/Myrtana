"""Channel process manager - part of the core.

The core creates a ChannelManager, calls start() on startup and stop() on shutdown.
The manager lives in the core process and:

- holds the colony-ctl service pipe and checks the SID of every client (as in step B).
  Variant B: DACL - core (server) + channel account H (client
  only, windows_pipe.build_ctl_sddl). By SID:
    * the channel account H may only send HELLO (with the launch token); after it the core sends
      the process PING and waits for PONG, and on shutdown - STOP. Other commands from H are refused;
    * the core account (core_ctl.py) sends STOP and RESET_LIMIT. The core accepts no other commands;
- starts the channel process and supervises it. Variant B: the process runs under the
  myrtana-chan account and is started by a SCHEDULER TASK (ScheduledTaskLauncher). The task is created by
  the account setup script; the core does not create or modify the task, it
  only runs it (RunEx with the launch token and the leak count as parameters) and stops it.
  Direct start of `python -m channel` via subprocess remains only for a single account
  (channel SID = core SID: tests); core_entry.py does not allow this mode. Supervision:
    * PING every 2 s, waits 3 s for the answer; 3 misses in a row - the process is killed
      (TerminateProcess; when started by the task - the task is stopped) and started again;
    * the process exited by itself - it is started again (except an exit on the leak limit, see below);
    * before a restart - a 10 s pause;
    * limit: 5 restarts per sliding hour. Five are performed, the sixth
      within the hour is not: the channel is marked unavailable, the core takes the window pipe itself and answers any
      window request with an ERROR frame with code CHANNEL_UNAVAILABLE. The core keeps
      running. Reset only by a core command: reset_limit() (or RESET_LIMIT via core_ctl.py);
- keeps a total leak count for the whole core run: the channel
  process reports its count in every PONG, and the core passes the accumulated
  number to a new process (--leaks-before). Leaks of the window pipe in the core itself (CHANNEL_UNAVAILABLE refusal)
  go into the same count. When the total reaches the limit (5), the channel process is no longer
  started and the window pipe is not served until the core restarts (state LEAK_LIMIT);
  RESET_LIMIT does not clear this state. The core keeps running;
- the colony-ctl service pipe is not part of the leak limit and has no limit of its own:
  STOP via the core is accepted in any state, including
  after the leak limit.

There is no forwarding of window commands to the core at stage 0: its code and the core's internal pipe
were removed. The core has two pipes: the service pipe and (only while refusing with
CHANNEL_UNAVAILABLE) the window pipe. The CHANNEL_UNAVAILABLE refusal holds the window pipe with the same
DACL as the channel process: window + channel account;
the core account is not in it.

All numbers are constructor parameters; the defaults are the approved values.
"""

import base64
import collections
import logging
import os
import re
import secrets
import subprocess
import sys
import threading
import time

from . import frames, windows_pipe
from .protocol import (CMD_HELLO, CMD_PING, CMD_RESET_LIMIT, CMD_STOP, ERR_CHANNEL_UNAVAILABLE,
                       EXIT_LEAK_LIMIT, TOKEN_ENV)
from .server import CMD_SHUTDOWN, ListenerClosed

log = logging.getLogger("channel.manager")

# --- Approved values -------------------------------------------------------------------
PING_INTERVAL_S = 2.0      # PING interval
PING_TIMEOUT_S = 3.0       # wait for PONG
MAX_MISSED_PINGS = 3       # misses in a row before a restart
RESTART_DELAY_S = 10.0     # pause before a restart
RESTART_LIMIT = 5          # restarts allowed per hour; the sixth is refused: CHANNEL_UNAVAILABLE
RESTART_WINDOW_S = 3600.0  # sliding window of the limit, by time

# --- Working values (constructor parameters) -------------------------------------------
START_TIMEOUT_S = 15.0         # how long to wait for HELLO from a started channel process
STOP_TIMEOUT_S = 5.0           # how long to wait for the process to exit after STOP, then kill it
REFUSAL_READ_TIMEOUT_S = 2.0   # how long to wait for a window request before the CHANNEL_UNAVAILABLE refusal
TASK_STOP_TIMEOUT_S = 15.0     # how long to wait for the scheduler task stop command

# Scheduler task of the channel process (variant B). The name is created by the
# account setup script (parameter -TaskPath); the default value is shared by both places.
DEFAULT_CHAN_TASK = r"\Myrtana\MyrtanaChannel"

STATE_STOPPED = "STOPPED"          # manager not started or stopped
STATE_STARTING = "STARTING"        # channel process started, no HELLO yet
STATE_RUNNING = "RUNNING"          # channel process is connected
STATE_RESTARTING = "RESTARTING"    # pause before a restart
STATE_UNAVAILABLE = "UNAVAILABLE"  # restart limit: the window gets the CHANNEL_UNAVAILABLE refusal
STATE_LEAK_LIMIT = "LEAK_LIMIT"    # leak limit per core run: the window pipe is not served

# Leak limit for the whole core run. Same value as in the channel.
# TEMPORARY SAFEGUARD: temporary safeguard, to be removed after the fix.
# The value is 5 (windows_pipe.PEER_SID_LEAK_LIMIT).
LEAK_LIMIT = windows_pipe.PEER_SID_LEAK_LIMIT

# Taking the window pipe for the refusal: the name may still be held by an instance of the
# channel process that has just been killed. Retries go every REFUSER_RETRY_PAUSE_S within
# REFUSER_CREATE_GRACE_S, then every REFUSER_RETRY_SLOW_PAUSE_S until a reset command or stop.
REFUSER_CREATE_GRACE_S = 5.0
REFUSER_RETRY_PAUSE_S = 0.15
REFUSER_RETRY_SLOW_PAUSE_S = 1.0


class RestartBudget:
    """Restart limit over a sliding time window. Pure logic, no threads.

    request() asks permission for the next restart. limit is how many restarts
    per window are allowed: with limit=5 the first five are performed, the sixth is not.
    Marks older than the window do not count; a refusal does not count.
    """

    def __init__(self, limit=RESTART_LIMIT, window=RESTART_WINDOW_S, clock=time.monotonic):
        if limit < 1:
            raise ValueError("restart limit is less than 1")
        self._limit = limit
        self._window = window
        self._clock = clock
        self._times = collections.deque()

    def _prune(self) -> None:
        horizon = self._clock() - self._window
        while self._times and self._times[0] <= horizon:
            self._times.popleft()

    @property
    def count(self) -> int:
        """How many performed restarts are currently in the window."""
        self._prune()
        return len(self._times)

    def request(self) -> bool:
        self._prune()
        if len(self._times) >= self._limit:
            return False
        self._times.append(self._clock())
        return True

    def reset(self) -> None:
        self._times.clear()


class _LinkLost(Exception):
    """The service connection to the channel process is broken."""


def _read_frame(conn):
    """One frame or None: connection closed, read timeout or frame error."""
    decoder = frames.Decoder()
    try:
        while True:
            data = conn.recv_bytes()
            if not data:
                return None
            got = decoder.feed(data)
            if got:
                return got[0]
    except (TimeoutError, frames.FrameError):
        return None


def _ms(seconds: float) -> int:
    return max(1, int(seconds * 1000))


def _close_quietly(obj) -> None:
    if obj is None:
        return
    try:
        obj.close()
    except Exception:  # noqa: BLE001
        log.exception("close error")


# --- Starting the channel process with a scheduler task (variant B) --------------------
#
# The core does not create or modify the task: its action (python, arguments, working directory),
# account (myrtana-chan) and permissions (the core gets read and run only)
# are set by the account setup script. The core runs two short Windows PowerShell scripts via the
# Schedule.Service COM object: run with watching, and stop. The script texts are constants
# below (no secrets) and are passed via -EncodedCommand; the launch token, the leak count and the
# task name go in the environment of the child powershell.exe, not on its command line. The task
# receives them as RunEx parameters: $(Arg0) - token, $(Arg1) - leak count.

_TASK_ENV = "MYRTANA_CHAN_TASK"
_LEAKS_ENV = "MYRTANA_LEAKS_BEFORE"

# Watcher exit codes that the channel process itself cannot produce (it uses 0-6).
TASK_EXIT_BAD_ARGS = 90     # invalid parameters or the task is already running
TASK_EXIT_SCHEDULER = 91    # scheduler error (no task, no permissions, COM)
TASK_EXIT_FOREIGN = 92      # the task ended with a result outside 0..255

_TASK_RUN_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    $token = [Environment]::GetEnvironmentVariable('@TOKEN_ENV@', 'Process')
    [Environment]::SetEnvironmentVariable('@TOKEN_ENV@', $null, 'Process')
    $leaks = [Environment]::GetEnvironmentVariable('@LEAKS_ENV@', 'Process')
    $path = [Environment]::GetEnvironmentVariable('@TASK_ENV@', 'Process')
    if (-not $token -or -not $path -or $leaks -notmatch '^[0-9]{1,3}$') {
        [Console]::Error.WriteLine('channel task: bad launch parameters')
        exit @EXIT_BAD@
    }
    $svc = New-Object -ComObject Schedule.Service
    $svc.Connect()
    $task = $svc.GetFolder('\').GetTask($path)
    if ($task.State -eq 4) {
        # The previous run was not stopped (e.g. the watcher crashed): the core holds one run at a time,
        # the previous one cannot connect with its token any more. Stop it and wait up to 5 s.
        [Console]::Error.WriteLine('channel task: previous run still active, stopping it')
        $task.Stop(0)
        for ($i = 0; $i -lt 50 -and $task.State -eq 4; $i++) { Start-Sleep -Milliseconds 100 }
        if ($task.State -eq 4) {
            [Console]::Error.WriteLine('channel task: previous run did not stop')
            exit @EXIT_BAD@
        }
    }
    $run = $task.RunEx([object[]]@($token, $leaks), 0, 0, '')
    $token = $null
    $guid = $run.InstanceGuid
    while ($true) {
        Start-Sleep -Milliseconds 500
        $alive = $false
        foreach ($item in @($task.GetInstances(0))) {
            if ($item.InstanceGuid -eq $guid) { $alive = $true }
        }
        if (-not $alive) { break }
    }
    $result = 0
    for ($i = 0; $i -lt 20; $i++) {
        $result = [int64]$svc.GetFolder('\').GetTask($path).LastTaskResult
        if ($result -ne 0x41301) { break }
        Start-Sleep -Milliseconds 100
    }
    if ($result -ge 0 -and $result -le 255) { exit ([int]$result) }
    [Console]::Error.WriteLine(('channel task: result 0x{0:X8}' -f ($result -band 0xFFFFFFFFL)))
    exit @EXIT_FOREIGN@
} catch {
    [Console]::Error.WriteLine('channel task: ' + $_.Exception.Message)
    exit @EXIT_SCHED@
}
"""

_TASK_STOP_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    $path = [Environment]::GetEnvironmentVariable('@TASK_ENV@', 'Process')
    $svc = New-Object -ComObject Schedule.Service
    $svc.Connect()
    $svc.GetFolder('\').GetTask($path).Stop(0)
    exit 0
} catch {
    [Console]::Error.WriteLine('channel task stop: ' + $_.Exception.Message)
    exit @EXIT_SCHED@
}
"""


def _render_script(text: str) -> str:
    for key, value in (("@TOKEN_ENV@", TOKEN_ENV), ("@LEAKS_ENV@", _LEAKS_ENV), ("@TASK_ENV@", _TASK_ENV),
                       ("@EXIT_BAD@", str(TASK_EXIT_BAD_ARGS)), ("@EXIT_SCHED@", str(TASK_EXIT_SCHEDULER)),
                       ("@EXIT_FOREIGN@", str(TASK_EXIT_FOREIGN))):
        text = text.replace(key, value)
    return text


def _encode_script(text: str) -> str:
    """Script for powershell.exe -EncodedCommand: UTF-16LE in base64."""
    return base64.b64encode(_render_script(text).encode("utf-16-le")).decode("ascii")


# Task path: from the root, folders and name of Latin letters, digits, dot, hyphen, underscore and space.
_TASK_PATH_RE = re.compile(r"(?:\\[A-Za-z0-9_.\- ]{1,100}){1,4}")


def check_task_path(value) -> str:
    """Scheduler task path of the form \\Folder\\Name. Failure raises ValueError."""
    if not isinstance(value, str) or not _TASK_PATH_RE.fullmatch(value) or value.endswith(" "):
        raise ValueError(f"scheduler task path is malformed: {value!r} (expected \\Folder\\Name)")
    return value


def _powershell_exe() -> str:
    """Absolute path to Windows PowerShell 5.1: not via PATH."""
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    return os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")


class _TaskRun:
    """One run of the channel task as seen by the supervisor. Interface like subprocess.Popen.

    The channel process runs under another account, the core cannot open it. The core sees
    a watcher process (powershell.exe under the core account): it runs the task and exits
    when this task run has ended, with the channel process exit code. kill() is
    stopping the task via the scheduler (IRegisteredTask.Stop), then the watcher.
    """

    def __init__(self, launcher, watcher, popen):
        self._launcher = launcher
        self._watcher = watcher
        self._popen = popen

    @property
    def pid(self):
        return self._watcher.pid  # watcher PID; the channel process PID arrives in HELLO

    @property
    def returncode(self):
        return self._watcher.returncode

    def poll(self):
        return self._watcher.poll()

    def wait(self, timeout=None):
        return self._watcher.wait(timeout)

    def kill(self) -> None:
        try:
            self._launcher.stop_task(self._popen)
        except Exception:  # noqa: BLE001
            log.exception("could not stop the channel process task")
        try:
            self._watcher.wait(self._launcher.stop_timeout)
        except subprocess.TimeoutExpired:
            log.error("the channel task watcher did not finish after the task was stopped: killing it")
            self._watcher.kill()


class ScheduledTaskLauncher:
    """Starting the channel process with a scheduler task."""

    def __init__(self, task_path=DEFAULT_CHAN_TASK, *, powershell=None, stop_timeout=TASK_STOP_TIMEOUT_S):
        self.task_path = check_task_path(task_path)
        self.powershell = powershell or _powershell_exe()
        self.stop_timeout = stop_timeout

    def _argv(self, script: str) -> list:
        # -OutputFormat Text: without it powershell with -EncodedCommand writes stderr as CLIXML.
        return [self.powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-OutputFormat", "Text", "-EncodedCommand", _encode_script(script)]

    def _env(self) -> dict:
        env = dict(os.environ)
        env.pop(TOKEN_ENV, None)
        env[_TASK_ENV] = self.task_path
        return env

    def start(self, token: str, leaks_before: int, popen=subprocess.Popen, output=None) -> _TaskRun:
        """Run the task with the token and the leak count. OSError - the watcher did not start."""
        env = self._env()
        env[TOKEN_ENV] = token
        env[_LEAKS_ENV] = str(int(leaks_before))
        watcher = popen(self._argv(_TASK_RUN_SCRIPT), env=env, stdin=subprocess.DEVNULL,
                        stdout=output, stderr=output, close_fds=True)
        return _TaskRun(self, watcher, popen)

    def stop_task(self, popen=subprocess.Popen) -> None:
        """Stop all runs of the task. Waits no longer than stop_timeout; failure goes to the log."""
        proc = popen(self._argv(_TASK_STOP_SCRIPT), env=self._env(), stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=None, close_fds=True)
        try:
            code = proc.wait(self.stop_timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            log.error("channel task stop did not finish within %s s", self.stop_timeout)
            return
        if code != 0:
            log.error("channel task stop: code %s", code)


class _Refuser:
    """Refusal to the window while the channel is unavailable: the core holds the window pipe itself.

    For each connection: SID check, waiting for a request (without parsing), one ERROR frame
    {"error": "CHANNEL_UNAVAILABLE"}, close. The core does not parse the window request contents.

    DACL is the same as the window pipe in the channel process: window + channel account
    (build_sddl(window, channel)). The core account is not in the DACL,
    so the core has no right to create instances either: the listener works without a pre-created
    next instance (prepare_next=False). After each connection
    the instance is created anew as the first one - without a DACL check. The cost: while the core answers
    one window, a second connection gets a connect error, and between connections the pipe
    name is free for a short time.
    """

    def __init__(self, window_sid, chan_sid, pipe_name, allowed, read_timeout_s,
                 initial_leaks=0, on_leak=None):
        self._allowed = frozenset(allowed)
        self._closed = threading.Event()
        # Leaks of this listener go to the total count per core run.
        self._listener = windows_pipe.WindowsListener(window_sid, chan_sid, pipe_name,
                                                      read_timeout_ms=_ms(read_timeout_s),
                                                      write_timeout_ms=_ms(read_timeout_s),
                                                      initial_leaks=initial_leaks, on_leak=on_leak,
                                                      prepare_next=False)
        self._join_s = read_timeout_s + windows_pipe.PEER_SID_TIMEOUT_S + windows_pipe.PEER_SID_CANCEL_WAIT_S + 1
        self._thread = threading.Thread(target=self._loop, name="channel-refuser", daemon=True)
        self._thread.start()

    @property
    def sddl(self) -> str:
        return self._listener.sddl

    def _loop(self) -> None:
        failures = 0
        while True:
            try:
                conn = self._listener.accept()
            except ListenerClosed:
                return
            except Exception:  # noqa: BLE001
                # For example, a leaked connection holds the instance and the core has no way
                # to create another one (no right in the DACL). Logged once per series, the pause grows up to 2 s.
                failures += 1
                if failures == 1:
                    log.exception("window refusal: connection accept error (repeats are not logged)")
                if self._closed.wait(min(0.2 * failures, 2.0)):
                    return
                continue
            failures = 0
            try:
                sid = conn.peer_sid()
                if sid is None or sid not in self._allowed:
                    log.warning("client refusal: SID is not in the allowed list")
                    continue
                try:
                    data = conn.recv_bytes()
                except TimeoutError:
                    data = None
                if data != b"":
                    conn.send_bytes(frames.encode(frames.T_ERROR, {"error": ERR_CHANNEL_UNAVAILABLE}))
            except Exception:  # noqa: BLE001
                log.exception("window refusal: connection error")
            finally:
                _close_quietly(conn)

    def stop(self) -> None:
        self._closed.set()
        self._listener.close()
        self._thread.join(self._join_s)
        if self._thread.is_alive():
            log.error("the window refusal thread did not finish: the window pipe name may be taken")


class ChannelManager:
    def __init__(self, window_sid, core_sid, chan_sid, *,
                 task_path=None,
                 pipe_name=windows_pipe.DEFAULT_PIPE_NAME,
                 ctl_pipe_name=windows_pipe.CTL_PIPE_NAME,
                 window_commands=None,
                 allowed_window_sids=None,
                 ping_interval=PING_INTERVAL_S, ping_timeout=PING_TIMEOUT_S,
                 max_missed_pings=MAX_MISSED_PINGS, restart_delay=RESTART_DELAY_S,
                 restart_limit=RESTART_LIMIT, restart_window=RESTART_WINDOW_S,
                 start_timeout=START_TIMEOUT_S, stop_timeout=STOP_TIMEOUT_S,
                 refusal_read_timeout=REFUSAL_READ_TIMEOUT_S,
                 on_stop=None, command=None, cwd=None, child_output=None,
                 clock=time.monotonic):
        """
        window_sid, core_sid, chan_sid: accounts of the window (W), the core (C) and the channel process (H).
            Variant B: all three are different, the channel process is started by the scheduler task
            task_path (created by the account setup script). A single account (chan_sid == core_sid) is
            for tests only: then task_path is not set, the channel process is started
            directly (command) under the core account, the service pipe is for the core only.
        task_path: scheduler task path of the channel process (for example,
            DEFAULT_CHAN_TASK). Required if the channel SID differs from the core SID.
            command and cwd are not used then: the task action is set by the script.
        window_commands: commands the channel process accepts from the window. By default
            (None) no list is passed to the process: it takes the static list
            protocol.WINDOW_KNOWN_COMMANDS itself, without the core.
            Production core code (core_entry.py) does not set this parameter; an explicit
            list is needed by tests. At stage 0 only STATUS is executed; the other listed commands
            get a stub refusal from the channel.
        allowed_window_sids: FOR TESTS ONLY. Whom the CHANNEL_UNAVAILABLE
            refusal in the manager itself serves. This list is NOT passed to the channel process:
            `python -m channel` has no such argument, the production channel process allows only
            the window account. Production core code does not set this parameter.
        on_stop(): called after a stop by the STOP command from core_ctl - here the core
            finishes the rest of its work.
        command: command to start the channel process; by default [python, -m, channel].
        clock: clock of the restart limit (replaced in tests).
        """
        windows_pipe.build_sddl(window_sid, core_sid)  # early check of the window and core SIDs
        windows_pipe.build_sddl(window_sid, chan_sid)  # and of the window and channel SIDs
        self._window_sid = windows_pipe.clean_sid(window_sid)
        self._core_sid = windows_pipe.clean_sid(core_sid)
        self._chan_sid = windows_pipe.clean_sid(chan_sid)
        self._single_account = self._chan_sid == self._core_sid
        if self._single_account:
            if task_path is not None:
                raise ValueError("a scheduler task is needed only for a separate channel account")
            self._launcher = None
        else:
            windows_pipe.check_three_sids(window_sid, core_sid, chan_sid)
            if task_path is None:
                raise ValueError("a channel process under a separate account is started only by a scheduler "
                                 "task: task_path is not set")
            self._launcher = ScheduledTaskLauncher(task_path, stop_timeout=max(stop_timeout,
                                                                               TASK_STOP_TIMEOUT_S))
        self._pipe_name = pipe_name
        self._ctl_pipe_name = ctl_pipe_name
        self._window_commands = tuple(window_commands) if window_commands is not None else ()
        if CMD_SHUTDOWN in self._window_commands:
            raise ValueError("SHUTDOWN is not given to the window: stopping only through the core")
        self._allowed_window = tuple(allowed_window_sids) if allowed_window_sids else (self._window_sid,)
        self._ping_interval = ping_interval
        self._ping_timeout = ping_timeout
        self._max_missed = max_missed_pings
        self._restart_delay = restart_delay
        self._start_timeout = start_timeout
        self._stop_timeout = stop_timeout
        self._refusal_read_timeout = refusal_read_timeout
        self._on_stop = on_stop
        self._command = list(command) if command else [sys.executable, "-m", "channel"]
        self._cwd = cwd or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self._child_output = child_output
        self._popen = subprocess.Popen  # wrapped in tests to account for all processes

        self._cond = threading.Condition()
        self._budget = RestartBudget(restart_limit, restart_window, clock)  # under _cond
        self._state = STATE_STOPPED
        self._stopping = False
        self._reset_requested = False
        self._refusal_pending = False  # restart limit reached, the window refusal is not set up yet
        self._token = None         # token of the current channel process run
        self._link = None          # service connection to the current channel process
        self._child_exited = False
        self._proc = None
        self._supervisor = None
        self._ctl_listener = None
        self._ctl_thread = None
        # Window pipe leaks for the whole core run (under _cond). Reset neither by stop(),
        # nor by start(), nor by reset_limit(): only a new core run starts counting from zero.
        self._leaks_total = 0
        self._leak_limit_logged = False

        # Observable counters (may be read from any thread).
        self.spawn_count = 0       # how many times the channel process was started
        self.restart_count = 0     # how many restarts were performed
        self.pings_ok = 0          # how many PONGs were received
        self.last_failure = None   # reason of the last kill or exit of the process
        self.last_exit_code = None
        self.hello_pid = None      # channel process PID from the last accepted HELLO

    @property
    def chan_sid(self) -> str:
        return self._chan_sid

    @property
    def task_path(self):
        return self._launcher.task_path if self._launcher is not None else None

    # --- state ---

    @property
    def state(self) -> str:
        with self._cond:
            return self._state

    @property
    def is_available(self) -> bool:
        """False - the channel is marked unavailable (restart limit or leak limit)."""
        return self.state not in (STATE_UNAVAILABLE, STATE_LEAK_LIMIT)

    @property
    def refusal_code(self):
        """Refusal code for the window or None: CHANNEL_UNAVAILABLE while the restart limit is in effect.

        After the leak limit there is no refusal frame: the window pipe does not exist, the window gets
        a connect error.
        """
        return ERR_CHANNEL_UNAVAILABLE if self.state == STATE_UNAVAILABLE else None

    @property
    def leaks_total(self) -> int:
        """Window pipe leaks for the whole core run (the service pipe is not included)."""
        with self._cond:
            return self._leaks_total

    @property
    def leak_limit_reached(self) -> bool:
        with self._cond:
            return self._leaks_total >= LEAK_LIMIT

    def _note_leaks(self, count) -> None:
        """Account for the reported leak total per core run. The count only grows.

        count is a total, not an increment: it is reported by the channel process (PONG) or by the
        window pipe listener in the core. A value of the wrong kind is discarded.
        """
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            return
        with self._cond:
            if count > self._leaks_total:
                self._leaks_total = min(count, LEAK_LIMIT)
                self._cond.notify_all()

    @property
    def child_pid(self):
        proc = self._proc
        return proc.pid if proc is not None else None

    @property
    def restarts_in_window(self) -> int:
        with self._cond:
            return self._budget.count

    def wait_for_state(self, state, timeout=None) -> bool:
        with self._cond:
            return self._cond.wait_for(lambda: self._state == state, timeout)

    def _set_state(self, state) -> None:
        with self._cond:
            self._state = state
            self._cond.notify_all()

    # --- start and stop ---

    def start(self) -> None:
        """Take the service pipes and start supervision. Does not wait for the channel process to be ready."""
        with self._cond:
            if self._supervisor is not None and self._supervisor.is_alive():
                raise RuntimeError("the channel process manager is already running")
            self._stopping = False
            self._reset_requested = False
        if self._allowed_window != (self._window_sid,):
            log.warning("allowed_window_sids is set explicitly (tests only): the %s refusal will go not "
                        "only to the window account; the list is not passed to the channel process",
                        ERR_CHANNEL_UNAVAILABLE)
        # Service pipe: core + channel account (build_ctl_sddl; on a single account - core only),
        # no leak limit, reads and writes with a timeout.
        self._ctl_listener = windows_pipe.CtlListener(
            self._core_sid, self._chan_sid, self._ctl_pipe_name, read_timeout_ms=_ms(self._ping_timeout),
            write_timeout_ms=_ms(self._ping_timeout))
        self._ctl_thread = threading.Thread(target=self._ctl_accept_loop, args=(self._ctl_listener,),
                                            name="channel-ctl-accept", daemon=True)
        self._ctl_thread.start()
        with self._cond:
            self._budget.reset()
            self._supervisor = threading.Thread(target=self._supervise, name="channel-supervisor",
                                                daemon=True)
            self._supervisor.start()

    def stop(self, timeout=None) -> None:
        """Stop the channel process (STOP, then kill) and release the core pipes."""
        with self._cond:
            self._stopping = True
            self._cond.notify_all()
            supervisor = self._supervisor
        if supervisor is not None and supervisor is not threading.current_thread():
            supervisor.join(timeout)

    def reset_limit(self) -> str:
        """Core command: reset the restart limit. Returns the state before the reset.

        If the channel was marked unavailable, the window refusal is lifted and the channel process
        is started at once. The leak limit is not reset by this command: the
        LEAK_LIMIT state holds until the core restarts.
        """
        with self._cond:
            before = self._state
            self._budget.reset()
            if before == STATE_UNAVAILABLE or self._refusal_pending:
                self._reset_requested = True
            self._cond.notify_all()
        log.info("restart limit reset by a core command (state was %s)", before)
        return before

    # --- colony-ctl service pipe ---

    def _ctl_accept_loop(self, listener) -> None:
        while True:
            try:
                conn = listener.accept()
            except ListenerClosed:
                return
            except Exception:  # noqa: BLE001
                log.exception("service pipe: connection accept error")
                time.sleep(0.2)
                continue
            threading.Thread(target=self._ctl_connection, args=(conn,), name="channel-ctl-conn",
                             daemon=True).start()

    def _ctl_connection(self, conn) -> None:
        keep = False
        try:
            sid = conn.peer_sid()
            if sid is None or sid not in (self._core_sid, self._chan_sid):
                log.warning("client refusal on the service pipe: SID is neither the core account nor the channel account")
                return
            frame = _read_frame(conn)
            if frame is None:
                return
            frame_type, payload = frame
            if frame_type != frames.T_REQUEST:
                return
            cmd = payload.get("cmd")
            args = payload.get("args")
            if not isinstance(args, dict):
                args = {}
            # The channel account may only send HELLO; HELLO only from
            # the channel account; STOP and RESET_LIMIT only from the core account. On a single account
            # (tests) the core and channel SIDs are equal, and there are no role restrictions.
            from_core = sid == self._core_sid
            from_chan = sid == self._chan_sid
            if (cmd == CMD_HELLO and not from_chan) or (cmd != CMD_HELLO and not from_core):
                # cmd comes from the client and may be anything: only a known code goes to the log.
                log.warning("service pipe: command %r is not accepted from this account",
                            cmd if cmd in (CMD_HELLO, CMD_STOP, CMD_RESET_LIMIT) else "<unknown>")
                conn.send_bytes(frames.encode(frames.T_ERROR, {"cmd": cmd, "error": "forbidden"}))
                return
            if cmd == CMD_HELLO:
                keep = self._accept_link(conn, args)
            elif cmd == CMD_STOP:
                log.info("service pipe: STOP command")
                conn.send_bytes(frames.encode(frames.T_RESPONSE, {
                    "cmd": CMD_STOP, "result": {"stopping": True}}))
                threading.Thread(target=self._stop_by_command, name="channel-manager-stop",
                                 daemon=True).start()
            elif cmd == CMD_RESET_LIMIT:
                log.info("service pipe: RESET_LIMIT command")
                before = self.reset_limit()
                conn.send_bytes(frames.encode(frames.T_RESPONSE, {
                    "cmd": CMD_RESET_LIMIT, "result": {"reset": True, "state_before": before}}))
            else:
                log.warning("service pipe: command is not accepted: %r", cmd)
                conn.send_bytes(frames.encode(frames.T_ERROR, {"cmd": cmd, "error": "unknown_command"}))
        except Exception:  # noqa: BLE001
            log.exception("service pipe: connection error")
        finally:
            if not keep:
                _close_quietly(conn)

    def _accept_link(self, conn, args) -> bool:
        """HELLO from the channel process. True - the connection is accepted and handed to supervision."""
        token = args.get("token")
        with self._cond:
            expected = self._token
            ok = (expected is not None and isinstance(token, str) and self._link is None
                  and secrets.compare_digest(token.encode(), expected.encode()))
        if not ok:
            log.warning("service pipe: HELLO with a wrong launch token rejected")
            conn.send_bytes(frames.encode(frames.T_ERROR, {"cmd": CMD_HELLO, "error": "bad_token"}))
            return False
        conn.send_bytes(frames.encode(frames.T_RESPONSE, {"cmd": CMD_HELLO, "result": {"ok": True}}))
        with self._cond:
            if self._token != expected or self._link is not None:
                return False  # while we were answering, this run was already written off
            self._link = conn
            pid = args.get("pid")
            self.hello_pid = pid if isinstance(pid, int) and not isinstance(pid, bool) else None
            self._cond.notify_all()
        log.info("channel process connected: pid=%s", self.hello_pid)
        return True

    def _stop_by_command(self) -> None:
        self.stop()
        if self._on_stop is not None:
            try:
                self._on_stop()
            except Exception:  # noqa: BLE001
                log.exception("core stop handler error")

    # --- supervision ---

    def _supervise(self) -> None:
        try:
            while True:
                with self._cond:
                    if self._stopping:
                        break
                    leak_limit = self._leaks_total >= LEAK_LIMIT
                if leak_limit:
                    self._hold_leak_limit()
                    break
                reason = self._run_child_once()
                with self._cond:
                    if self._stopping:
                        break
                    self.last_failure = reason
                    if self._leaks_total >= LEAK_LIMIT:
                        continue  # no restart: at the top of the loop - the LEAK_LIMIT state
                    allowed = self._budget.request()
                    in_window = self._budget.count
                if not allowed:
                    log.error("channel process is not working (%s); restart limit per hour reached: "
                              "channel unavailable (%s) until a reset command", reason, ERR_CHANNEL_UNAVAILABLE)
                    self._hold_unavailable()
                    continue
                self.restart_count += 1
                log.warning("channel process is not running (%s); restart %d within the hour in %s s",
                            reason, in_window, self._restart_delay)
                self._set_state(STATE_RESTARTING)
                with self._cond:
                    if self._cond.wait_for(lambda: self._stopping, self._restart_delay):
                        break
        except Exception:  # noqa: BLE001
            log.exception("channel process supervision crashed")
        finally:
            _close_quietly(self._ctl_listener)
            if self._ctl_thread is not None:
                self._ctl_thread.join(self._stop_timeout)
            self._set_state(STATE_STOPPED)

    def _hold_unavailable(self) -> None:
        """Channel unavailable: refuse the window until the core resets the limit or stops.

        The UNAVAILABLE state is set only once the refusal holds the window pipe. Until then
        the state is RESTARTING (see _take_refusal_pipe).
        """
        refuser = self._take_refusal_pipe()
        if refuser is None:
            return  # stop, reset command or leak limit before the window pipe was taken
        self._set_state(STATE_UNAVAILABLE)
        with self._cond:
            # A leak limit reached by the window refusal itself also lifts the refusal: then
            # supervision moves to the LEAK_LIMIT state.
            self._cond.wait_for(lambda: self._stopping or self._reset_requested
                                or self._leaks_total >= LEAK_LIMIT)
            self._reset_requested = False
        if refuser is not None:
            refuser.stop()

    def _take_refusal_pipe(self):
        """Create the window refusal, retrying while the window pipe name is still taken.

        Right after the channel process is killed its pipe instance may still exist, and
        creating the first instance fails (access denied). Retries go every
        REFUSER_RETRY_PAUSE_S; after REFUSER_CREATE_GRACE_S an error is logged and retries
        continue every REFUSER_RETRY_SLOW_PAUSE_S. Meanwhile the state is RESTARTING, not
        UNAVAILABLE, so the state never claims a refusal that is not being served.

        Returns the refusal, or None on stop, a reset command or the leak limit (the reset
        request is consumed here: supervision restarts the channel process).
        """
        deadline = time.monotonic() + REFUSER_CREATE_GRACE_S
        attempts = 0
        overdue_logged = False
        try:
            while True:
                try:
                    refuser = _Refuser(self._window_sid, self._chan_sid, self._pipe_name,
                                       self._allowed_window, self._refusal_read_timeout,
                                       initial_leaks=self.leaks_total, on_leak=self._note_leaks)
                    if attempts:
                        log.info("window pipe taken for the %s refusal after %d failed attempts",
                                 ERR_CHANNEL_UNAVAILABLE, attempts)
                    return refuser
                except Exception as exc:  # noqa: BLE001
                    attempts += 1
                    if attempts == 1:
                        log.exception("could not take the window pipe for the %s refusal; retrying "
                                      "while the name is released", ERR_CHANNEL_UNAVAILABLE)
                        with self._cond:
                            self._refusal_pending = True
                        self._set_state(STATE_RESTARTING)
                    overdue = time.monotonic() >= deadline
                    if overdue and not overdue_logged:
                        overdue_logged = True
                        log.error("could not take the window pipe for the %s refusal within %s s "
                                  "(%d attempts, last error: %s); the channel stays in %s, retries "
                                  "continue until a reset command or stop", ERR_CHANNEL_UNAVAILABLE,
                                  REFUSER_CREATE_GRACE_S, attempts, exc, STATE_RESTARTING)
                pause = REFUSER_RETRY_SLOW_PAUSE_S if overdue else REFUSER_RETRY_PAUSE_S
                with self._cond:
                    if self._cond.wait_for(lambda: self._stopping or self._reset_requested
                                           or self._leaks_total >= LEAK_LIMIT, pause):
                        self._reset_requested = False
                        return None
        finally:
            with self._cond:
                self._refusal_pending = False

    def _hold_leak_limit(self) -> None:
        """Leak limit per core run: the channel process is not started until the core stops.

        Nobody holds the window pipe: the window gets a connect error. The service pipe
        works: STOP is accepted. RESET_LIMIT does not clear the leak-limit state.
        """
        with self._cond:
            first, self._leak_limit_logged = not self._leak_limit_logged, True
            total = self._leaks_total
        if first:
            log.error("reached the leak limit per core run (%d of %d): the channel process is no longer "
                      "started, the channel accepts no clients until the core restarts; the core keeps running, "
                      "stop via the service pipe is available", total, LEAK_LIMIT)
        self._set_state(STATE_LEAK_LIMIT)
        with self._cond:
            self._cond.wait_for(lambda: self._stopping)

    def _spawn(self, token):
        if self._launcher is not None:
            # Variant B: scheduler task under the channel account. The token and the leak count are in
            # the task run parameters; the process takes the window command list itself (by default).
            if self._window_commands:
                log.warning("window_commands is not passed when started by the task: the task action "
                            "is set by the account setup script")
            return self._launcher.start(token, self.leaks_total, popen=self._popen,
                                        output=self._child_output)
        cmd = self._command + ["--window-sid", self._window_sid, "--chan-sid", self._chan_sid,
                               "--pipe", self._pipe_name, "--ctl-pipe", self._ctl_pipe_name,
                               "--leaks-before", str(self.leaks_total)]
        for name in self._window_commands:
            cmd += ["--command", name]
        # The list of allowed window SIDs is not passed to the channel process: `python -m channel`
        # has no such argument, only the window account is allowed.
        env = dict(os.environ)
        env[TOKEN_ENV] = token
        # close_fds=True (explicit): the channel process does not inherit core handles except
        # the standard streams. Pipe handles are non-inheritable anyway (bInheritHandle = False).
        return self._popen(cmd, cwd=self._cwd, env=env, stdin=subprocess.DEVNULL,
                           stdout=self._child_output, stderr=self._child_output, close_fds=True)

    def _watch_exit(self, proc) -> None:
        proc.wait()
        with self._cond:
            if self._proc is proc:
                self._child_exited = True
                self._cond.notify_all()

    def _run_child_once(self) -> str:
        """One run of the channel process from start to end. Returns the reason of the end.

        On return the process is guaranteed not running and the service connection is closed.
        """
        token = secrets.token_hex(16)
        with self._cond:
            self._token = token
            self._link = None
            self._child_exited = False
            self._proc = None
            self.hello_pid = None
        self._set_state(STATE_STARTING)
        try:
            proc = self._spawn(token)
        except OSError as exc:
            with self._cond:
                self._token = None
            return f"could not start the channel process: {exc}"
        self.spawn_count += 1
        with self._cond:
            self._proc = proc
        watcher = threading.Thread(target=self._watch_exit, args=(proc,), name="channel-exit-watch",
                                   daemon=True)
        watcher.start()
        log.info("channel process started: pid=%d", proc.pid)
        try:
            return self._watch_child(proc)
        finally:
            with self._cond:
                self._token = None
                link, self._link = self._link, None
            if proc.poll() is None:
                proc.kill()  # TerminateProcess
            try:
                proc.wait(self._stop_timeout)
            except subprocess.TimeoutExpired:
                log.error("channel process pid=%d did not finish after kill", proc.pid)
            watcher.join(self._stop_timeout)
            self.last_exit_code = proc.returncode
            if proc.returncode == EXIT_LEAK_LIMIT:
                # The process exited at the limit: the last leak may not have made it into a PONG.
                self._note_leaks(LEAK_LIMIT)
            _close_quietly(link)

    def _exit_reason(self, proc) -> str:
        code = proc.returncode
        if code == EXIT_LEAK_LIMIT:
            return f"exited with code {code}: reached the leak limit per core run"
        return f"exited with code {code}"

    def _watch_child(self, proc) -> str:
        with self._cond:
            self._cond.wait_for(lambda: self._stopping or self._child_exited or self._link is not None,
                                self._start_timeout)
            stopping, exited, link = self._stopping, self._child_exited, self._link
        if stopping:
            return self._stop_child(proc, link)
        if link is None:
            if exited:
                return self._exit_reason(proc) + " before connecting to the service pipe"
            return f"did not connect to the service pipe within {self._start_timeout} s"
        self._set_state(STATE_RUNNING)
        decoder = frames.Decoder()
        missed = 0
        seq = 0
        while True:
            seq += 1
            started = time.monotonic()
            try:
                answered = self._ping(link, seq, decoder)
            except _LinkLost:
                try:
                    proc.wait(1.0)
                    return self._exit_reason(proc)
                except subprocess.TimeoutExpired:
                    return "service connection broken, process killed"
            if answered:
                missed = 0
                self.pings_ok += 1
            else:
                missed += 1
                log.warning("channel process did not answer PING within %s s (%d in a row of %d)",
                            self._ping_timeout, missed, self._max_missed)
                if missed >= self._max_missed:
                    return f"no answer to PING {missed} times in a row, process killed"
            pause = max(0.0, self._ping_interval - (time.monotonic() - started))
            with self._cond:
                self._cond.wait_for(lambda: self._stopping or self._child_exited, pause)
                stopping, exited = self._stopping, self._child_exited
            if stopping:
                return self._stop_child(proc, link)
            if exited:
                return self._exit_reason(proc)

    def _ping(self, link, seq, decoder) -> bool:
        """PING and waiting for a PONG with the same number. False - no answer within ping_timeout."""
        try:
            link.send_bytes(frames.encode(frames.T_REQUEST, {"cmd": CMD_PING, "args": {"seq": seq}}))
        except OSError as exc:
            raise _LinkLost(str(exc)) from None
        deadline = time.monotonic() + self._ping_timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            link.set_read_timeout(_ms(remaining))
            try:
                data = link.recv_bytes()
            except TimeoutError:
                return False
            except OSError as exc:
                raise _LinkLost(str(exc)) from None
            if not data:
                raise _LinkLost("closed by the channel process")
            try:
                incoming = decoder.feed(data)
            except frames.FrameError as exc:
                raise _LinkLost(f"frame error: {exc}") from None
            for frame_type, payload in incoming:
                result = payload.get("result")
                if (frame_type == frames.T_RESPONSE and payload.get("cmd") == CMD_PING
                        and isinstance(result, dict)):
                    # The leak count is taken from a late PONG too: the total only grows.
                    self._note_leaks(result.get("leaks"))
                    if result.get("seq") == seq:
                        return True
                # A late answer to a previous PING or an unrelated frame: skip.

    def _stop_child(self, proc, link) -> str:
        """Stop by a core command: STOP to the channel process, waiting for exit; kill is in the caller."""
        if link is not None:
            try:
                link.send_bytes(frames.encode(frames.T_REQUEST, {"cmd": CMD_STOP, "args": {}}))
                proc.wait(self._stop_timeout)
            except subprocess.TimeoutExpired:
                log.warning("channel process did not exit on STOP within %s s: killing it", self._stop_timeout)
            except OSError as exc:
                log.warning("could not pass STOP to the channel process: %s", exc)
        return "stopped by a core command"
