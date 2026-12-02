"""Channel process: serves the window separately from the core.

Variant B: the process runs under a separate channel account
(myrtana-chan, H). It is started by a Task Scheduler task created by the account setup
script; the core (channel.manager.ChannelManager) only starts the
task and passes the launch token:
    python -m channel --window-sid S-1-... --chan-sid S-1-... [--pipe ...] [--ctl-pipe ...]
                      [--launch-token <token>] [--leaks-before N]
The launch token comes from the environment (MYRTANA_CHANNEL_TOKEN; direct start by the core on a single
account - tests) or from --launch-token (scheduler task: the $(Arg0) run parameter).
Before creating the pipe the process checks its own account against --chan-sid: wrong account - exit with
code EXIT_CONFIG (otherwise it could not create further instances of the window pipe).

What it does:
- holds the window pipe (WindowsListener, DACL window + channel account, build_sddl) and serves it
  with the Server class from step A in "one request per connection" mode:
  after the reply the connection is closed, the window opens a new one for each request.
  The SHUTDOWN command is not registered for the window: the window stops neither the
  channel nor the core;
- connects to the core's colony-ctl service pipe (as a client), introduces itself with a HELLO frame
  carrying the launch token and then answers the core's commands: PING -> PONG, STOP -> close
  the pipes and exit;
- counts leaks. The limit is 5 in total per core run, not
  per run of this process: the core passes how many leaks have already accumulated (--leaks-before),
  the listener's count continues from that number and is returned to the core in every PONG. When
  the total reaches the limit, the process logs an ERROR and exits with code EXIT_LEAK_LIMIT; the core
  then no longer starts the channel process;
- answers STATUS itself: it is a health check of the channel itself. The core is not
  needed for the answer. The answer contains core_alive and last_core_seen_ms: from them
  the window learns that the core is silent, if it polls STATUS itself;
- watches for core silence: if no core PING arrived within CORE_SILENCE_TIMEOUT_S,
  a window request that needs the core (any window command except STATUS) gets an explicit
  refusal (ERROR, error=handler_failed, detail=CORE_UNAVAILABLE). The check is lazy - at the
  moment of such a request. The process does not exit because of silence and does not close the pipe;
  the very first core PING restores normal operation;
- does not execute the other window commands at stage 0: a stub with an explicit
  refusal (ERROR, error=handler_failed, detail=STAGE0_NOT_IMPLEMENTED). Which commands the window
  can issue is set by the static list protocol.WINDOW_KNOWN_COMMANDS; the core does not
  take part in it; a command not on the list gets
  unknown_command. Command arguments are not parsed. Frame length and type are checked by step A (frames.Decoder and Server): a frame
  longer than the limit or not a REQUEST - the connection is closed without a reply.

There is no forwarding of window commands to the core at stage 0: its code and the core's internal pipe were
removed. The process has two pipes: the window pipe and the core service pipe.

Allowed clients of the window pipe: only the window account. There is no command-line argument for
another list; the allowed_sids / test_allowed_sids parameter is available
only from test code.

No keys, history or Tor here.
"""

import argparse
import logging
import os
import sys
import threading
import time

from . import frames, windows_pipe
from .protocol import (CMD_HELLO, CMD_PING, CMD_STOP, EXIT_CONFIG, EXIT_CORE_LOST, EXIT_INTERNAL,
                       EXIT_LEAK_LIMIT, EXIT_PIPE_FAILED, EXIT_SERVE_ENDED, EXIT_STOPPED, REPLY_PONG,
                       TOKEN_ENV, WINDOW_KNOWN_COMMANDS)
from .server import CMD_SHUTDOWN, CMD_STATUS, Server

log = logging.getLogger("channel.process")

# Commands available to the window: the static list of known commands (protocol.py). Only
# STATUS is executed, the others get the STAGE0_NOT_IMPLEMENTED refusal. SHUTDOWN is not included
# and cannot be added.
WINDOW_COMMANDS = WINDOW_KNOWN_COMMANDS

CTL_CONNECT_TIMEOUT_S = 5.0   # wait for a free colony-ctl instance
HELLO_TIMEOUT_S = 10.0        # wait for the core's answer to HELLO
CTL_WRITE_TIMEOUT_S = 5.0     # writing to the service pipe: the core does not read - connection lost
SERVE_JOIN_S = 2.0            # how long to wait for the window serving thread on exit

# Core silence timeout: how long to wait for the next core PING before refusing the window
# with CORE_UNAVAILABLE for commands that need the core (STATUS is not one of them).
# 10 s with a 2 s ping / 3 s timeout,
# about 3 s of margin over the legitimate 7 s pause.
# The only place of this value.
CORE_SILENCE_TIMEOUT_S = 10.0

# Service thread: waiting for PING, timeout for a regular shutdown. How long the
# colony-ctl thread waits for any core frame before considering the connection lost and exiting
# (code EXIT_CORE_LOST). The core sends PING every 2 s (manager.PING_INTERVAL_S) and waits for PONG up to
# 3 s (manager.PING_TIMEOUT_S): the legitimate pause between PINGs is up to ~7 s (see above); after
# MAX_MISSED_PINGS = 3 misses the core kills the process itself. The value is a multiple of
# CORE_SILENCE_TIMEOUT_S (x6 = 60 s): regular PINGs give no false timeout (margin ~8 times over
# 7 s), and the soft silence phase (CORE_UNAVAILABLE refusal, the process keeps working) is kept and
# ends in an exit only when the core is definitely lost.
CTL_IDLE_TIMEOUT_S = 6 * CORE_SILENCE_TIMEOUT_S


# Class names are refusal codes: Server (step A) puts the exception class name
# into the detail field of the ERROR frame. The window gets {"error": "handler_failed", "detail": "<code>"}.
class CORE_UNAVAILABLE(Exception):  # noqa: N801,N818
    """The core is silent: no PING for longer than the timeout."""


class STAGE0_NOT_IMPLEMENTED(Exception):  # noqa: N801,N818
    """Stage 0 stub: the window command is accepted by the channel but not executed."""


def _read_frame(conn):
    """One frame from the connection or None (closed). Timeout and frame errors are exceptions."""
    decoder = frames.Decoder()
    while True:
        data = conn.recv_bytes()
        if not data:
            return None
        got = decoder.feed(data)
        if got:
            return got[0]


def _ms(seconds: float) -> int:
    return max(1, int(seconds * 1000))


class ChannelProcess:
    def __init__(self, window_sid, chan_sid, token, pipe_name=windows_pipe.DEFAULT_PIPE_NAME,
                 ctl_pipe_name=windows_pipe.CTL_PIPE_NAME, allowed_sids=None,
                 commands=WINDOW_COMMANDS, hello_timeout=HELLO_TIMEOUT_S,
                 core_silence_timeout=CORE_SILENCE_TIMEOUT_S, leaks_before=0,
                 ctl_idle_timeout=CTL_IDLE_TIMEOUT_S):
        """
        chan_sid: the channel process account (H). The window pipe is created with DACL window + H, and
            the process must run under this account (checked in run()).
        allowed_sids: FOR TESTS ONLY on a single account. Not set from the command line;
            the production start (python -m channel) allows only the window account.
        commands: commands the channel accepts from the window; by default the static
            list protocol.WINDOW_KNOWN_COMMANDS. Only STATUS is executed; the others
            get the stage 0 stub refusal. A command not on the list gets unknown_command
            (answered by step A).
        core_silence_timeout: how many seconds without a core PING mean the core is silent.
        leaks_before: how many leaks have already accumulated in this core run before the process started.
        ctl_idle_timeout: how many seconds the service thread waits for a core frame; after that -
            regular shutdown. The production value is larger than core_silence_timeout.
        """
        windows_pipe.build_sddl(window_sid, chan_sid)  # early check of both SIDs
        self._window_sid = windows_pipe.clean_sid(window_sid)
        self._chan_sid = windows_pipe.clean_sid(chan_sid)
        if not isinstance(token, str) or not token:
            raise ValueError("launch token is empty")
        self._token = token
        self._pipe = pipe_name
        self._ctl_pipe = ctl_pipe_name
        self._commands = frozenset(commands)
        if not self._commands:
            raise ValueError("window command list is empty")
        if CMD_SHUTDOWN in self._commands:
            raise ValueError("SHUTDOWN is not given to the window: stopping only through the core")
        if allowed_sids:
            allowed = []
            for sid in allowed_sids:
                clean = windows_pipe.clean_sid(sid)
                if clean is None:
                    raise ValueError(f"allowed SID is malformed: {sid!r}")
                allowed.append(clean)
            self._allowed = frozenset(allowed)
        else:
            self._allowed = frozenset({self._window_sid})
        self._hello_timeout = hello_timeout
        if not core_silence_timeout > 0:
            raise ValueError("core silence timeout must be greater than zero")
        self._core_silence_timeout = core_silence_timeout
        if not ctl_idle_timeout > 0:
            raise ValueError("service thread timeout must be greater than zero")
        self._ctl_idle_timeout = ctl_idle_timeout
        if (isinstance(leaks_before, bool) or not isinstance(leaks_before, int)
                or not 0 <= leaks_before < windows_pipe.PEER_SID_LEAK_LIMIT):
            raise ValueError(f"leak count before start out of range (0..{windows_pipe.PEER_SID_LEAK_LIMIT - 1}): "
                             f"{leaks_before!r}")
        self._leaks_before = leaks_before
        self._silence_lock = threading.Lock()
        self._last_core_ping = None   # time of the last core PING (or of the HELLO answer)
        self._core_silent = False     # silence already noted in the log
        self._listener = None
        self._done = threading.Event()
        self._exit_lock = threading.Lock()
        self._exit_code = None
        self._ctl_finishing = threading.Event()  # the service thread has left its loop and is closing link

    # --- exit ---

    def _request_exit(self, code: int) -> None:
        """Request process exit. The first reason wins."""
        with self._exit_lock:
            if self._exit_code is None:
                self._exit_code = code
        self._done.set()

    def _on_leak(self, count: int) -> None:
        """Leak in the window pipe. count is the total per core run; at the limit the process exits."""
        if count >= windows_pipe.PEER_SID_LEAK_LIMIT:
            self._request_exit(EXIT_LEAK_LIMIT)

    # --- main thread ---

    def run(self) -> int:
        """Runs until an exit reason, closes the window pipe and returns the exit code."""
        try:
            me = windows_pipe.current_user_sid()
        except OSError as exc:
            log.error("could not determine the channel process account: %s", exc)
            return EXIT_CONFIG
        if windows_pipe.clean_sid(me) != self._chan_sid:
            # The SID is not logged: the fact of the mismatch is enough.
            log.error("channel process started not under the channel account (--chan-sid): the window pipe is not created")
            return EXIT_CONFIG
        try:
            self._listener = windows_pipe.WindowsListener(
                self._window_sid, self._chan_sid, self._pipe,
                initial_leaks=self._leaks_before, on_leak=self._on_leak)
        except (OSError, ValueError) as exc:
            log.error("could not create the window pipe %s: %s", self._pipe, exc)
            return EXIT_PIPE_FAILED
        serve_thread = None
        ctl_thread = None
        try:
            try:
                link = self._connect_ctl()
            except Exception as exc:  # noqa: BLE001 - any reason: the core is not there for us
                log.error("no service connection to the core (%s): %s", self._ctl_pipe, exc)
                return EXIT_CORE_LOST
            if self._allowed != frozenset({self._window_sid}):
                log.warning("the allowed client list is set explicitly and differs from the window account")
            # One request per connection: the window opens a new connection for each request,
            # the server closes it after the reply and does not wait for the next request until the timeout.
            server = Server(self._listener, self._allowed, self._handle, commands=self._commands,
                            one_request_per_connection=True)
            serve_thread = threading.Thread(target=self._serve, args=(server,),
                                            name="channel-serve", daemon=True)
            ctl_thread = threading.Thread(target=self._ctl_loop, args=(link,),
                                          name="channel-ctl", daemon=True)
            serve_thread.start()
            ctl_thread.start()
            log.info("channel process started: pid=%d, window pipe %s, leaks per core run: %d",
                     os.getpid(), self._pipe, self._leaks_before)
            self._done.wait()
            code = self._exit_code
            if code == EXIT_LEAK_LIMIT:
                log.error("reached the leak limit (%d): the channel accepts no clients until the core restarts",
                          self._listener.leak_count)
            else:
                log.info("channel process is shutting down, code %d", code)
            return code
        finally:
            # The service connection is closed by its own thread (or by process exit): closing
            # a handle under a thread that is reading from it is not allowed.
            # Waiting for threads is bounded: we never wait for any of them forever.
            self._listener.close()
            if serve_thread is not None:
                serve_thread.join(SERVE_JOIN_S)
                if serve_thread.is_alive():
                    log.warning("SERVE_JOIN_TIMEOUT: the window serving thread did not finish within %s s; "
                                "the process exits without it", SERVE_JOIN_S)
            # The service thread is awaited only if it has already left its loop (STOP, break, timeout) and
            # is closing the connection. Otherwise it is blocked in a read (exit on leaks or on the window pipe):
            # link cannot be closed under it, and it will end by the read timeout or with the process.
            if ctl_thread is not None and self._ctl_finishing.is_set():
                ctl_thread.join(SERVE_JOIN_S)
                if ctl_thread.is_alive():
                    log.warning("CTL_JOIN_TIMEOUT: the service thread did not finish within %s s; "
                                "the process exits without it", SERVE_JOIN_S)

    def _serve(self, server) -> None:
        try:
            server.serve()
        except Exception:  # noqa: BLE001
            log.exception("window serving loop crashed")
        finally:
            self._request_exit(EXIT_SERVE_ENDED)  # no effect if a reason already exists

    # --- service pipe ---

    def _connect_ctl(self):
        link = windows_pipe.connect_client(self._ctl_pipe, timeout_ms=_ms(CTL_CONNECT_TIMEOUT_S))
        try:
            link.set_read_timeout(_ms(self._hello_timeout))
            link.set_write_timeout(_ms(CTL_WRITE_TIMEOUT_S))
            link.send_bytes(frames.encode(frames.T_REQUEST, {
                "cmd": CMD_HELLO, "args": {"token": self._token, "pid": os.getpid()}}))
            answer = _read_frame(link)
            if answer is None:
                raise OSError("the core closed the service connection without answering HELLO")
            frame_type, payload = answer
            if frame_type != frames.T_RESPONSE or payload.get("cmd") != CMD_HELLO:
                raise OSError(f"the core rejected HELLO: {payload.get('error')}")
            # From here on reads are bounded: the thread does not wait for the core's PING forever.
            link.set_read_timeout(_ms(self._ctl_idle_timeout))
            with self._silence_lock:
                self._last_core_ping = time.monotonic()  # silence is counted from the HELLO answer
            return link
        except BaseException:
            link.close()
            raise

    def _ctl_loop(self, link) -> None:
        code = EXIT_CORE_LOST
        try:
            decoder = frames.Decoder()
            while True:
                try:
                    data = link.recv_bytes()
                except TimeoutError:
                    # Regular shutdown. The log gets only the code and the timeout:
                    # no launch token, frame contents or identifiers.
                    log.warning("CTL_IDLE_TIMEOUT: no core frames on the service connection "
                                "for longer than %s s; the channel process exits", self._ctl_idle_timeout)
                    return
                if not data:
                    log.error("service connection to the core closed")
                    return
                for frame_type, payload in decoder.feed(data):
                    if frame_type != frames.T_REQUEST:
                        continue
                    cmd = payload.get("cmd")
                    args = payload.get("args")
                    if not isinstance(args, dict):
                        args = {}
                    if cmd == CMD_PING:
                        self._on_ping(link, args)
                    elif cmd == CMD_STOP:
                        log.info("STOP command from the core")
                        link.send_bytes(frames.encode(frames.T_RESPONSE, {
                            "cmd": CMD_STOP, "result": {"stopping": True}}))
                        code = EXIT_STOPPED
                        return
                    else:
                        link.send_bytes(frames.encode(frames.T_ERROR, {
                            "cmd": cmd, "error": "unknown_command"}))
        except Exception:  # noqa: BLE001
            log.exception("service connection to the core failed")
        finally:
            self._ctl_finishing.set()  # before _request_exit: run() will see it and wait for link to close
            self._request_exit(code)
            try:
                link.close()
            except Exception:  # noqa: BLE001
                log.exception("service connection close error")

    def _on_ping(self, link, args) -> None:
        with self._silence_lock:
            self._last_core_ping = time.monotonic()
            was_silent, self._core_silent = self._core_silent, False
        if was_silent:
            log.info("the core is back: window requests are served")
        # leaks is the total per core run (including leaks_before): the core keeps the overall count by it.
        link.send_bytes(frames.encode(frames.T_RESPONSE, {"cmd": CMD_PING, "result": {
            "reply": REPLY_PONG, "seq": args.get("seq"), "leaks": self._listener.leak_count}}))

    # --- window commands ---

    def _core_status(self) -> dict:
        """Core link information for STATUS. Does not touch the log or the silence mark."""
        with self._silence_lock:
            last = self._last_core_ping
        if last is None:
            return {"core_alive": False, "last_core_seen_ms": None}
        age = max(0.0, time.monotonic() - last)
        return {"core_alive": age <= self._core_silence_timeout, "last_core_seen_ms": int(age * 1000)}

    def _check_core_alive(self) -> None:
        """The core has been silent longer than the timeout - CORE_UNAVAILABLE refusal. The process keeps working.

        Called only for commands that need the core; STATUS does not come here.
        """
        with self._silence_lock:
            last = self._last_core_ping
            if last is not None and time.monotonic() - last <= self._core_silence_timeout:
                return
            first, self._core_silent = not self._core_silent, True
        if first:
            log.warning("core silent for more than %s s (no PING): the window is refused with CORE_UNAVAILABLE "
                        "until the next PING, the channel keeps working", self._core_silence_timeout)
        raise CORE_UNAVAILABLE("the core is silent: no PING for longer than the timeout")

    def _handle(self, cmd, args):
        """Window command handler. Arguments (args) are not read for any command."""
        if cmd == CMD_STATUS:
            # STATUS is the health of the channel itself. The channel process answers:
            # without contacting the core and without a refusal when it is silent.
            # The answer contains core_alive and last_core_seen_ms (ms since the last core PING).
            result = {"state": "ok"}
            result.update(self._core_status())
            return result, False
        # The other window commands need the core: when it is silent - CORE_UNAVAILABLE refusal.
        self._check_core_alive()
        # Stage 0: commands are not executed. An explicit refusal, not a confirmation.
        raise STAGE0_NOT_IMPLEMENTED(f"command {cmd} is not executed at stage 0")


def main(argv=None, *, test_allowed_sids=None) -> int:
    """test_allowed_sids comes only from test code; __main__.py and the core do not pass it.

    There is no command-line argument for the list of allowed SIDs: --allow-sid is rejected
    by argument parsing (code 2).
    """
    parser = argparse.ArgumentParser(prog="python -m channel", allow_abbrev=False,
                                     description="Myrtana channel process. Started by the core.")
    parser.add_argument("--window-sid", required=True, help="SID of the window account")
    parser.add_argument("--chan-sid", required=True,
                        help="SID of the channel process account (myrtana-chan); the process must run under it")
    parser.add_argument("--pipe", default=windows_pipe.DEFAULT_PIPE_NAME, help="window pipe")
    parser.add_argument("--ctl-pipe", default=windows_pipe.CTL_PIPE_NAME, help="core service pipe")
    parser.add_argument("--command", action="append", default=None,
                        help="command the channel accepts from the window (may be repeated); by default "
                             "the static list of known window commands (channel/protocol.py). At stage 0 "
                             "only STATUS is executed, the others get a refusal")
    parser.add_argument("--leaks-before", type=int, default=0,
                        help="how many leaks have already accumulated in this core run (passed by the core)")
    parser.add_argument("--launch-token", default=None,
                        help="launch token from the core; the scheduler task substitutes it from the run parameter "
                             "$(Arg0). On a direct start by the core the token comes in the environment")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # The environment is cleared of the token in any case: child processes do not need it.
    token = os.environ.pop(TOKEN_ENV, "") or (args.launch_token or "")
    if not token:
        log.error("no launch token (%s or --launch-token): only the core starts the channel process",
                  TOKEN_ENV)
        return EXIT_CONFIG
    try:
        process = ChannelProcess(
            args.window_sid, args.chan_sid, token, pipe_name=args.pipe, ctl_pipe_name=args.ctl_pipe,
            allowed_sids=test_allowed_sids, commands=args.command or WINDOW_COMMANDS,
            leaks_before=args.leaks_before)
    except ValueError as exc:
        log.error("invalid launch parameters: %s", exc)
        return EXIT_CONFIG
    return process.run()


def run_and_exit(argv=None, *, test_allowed_sids=None) -> None:
    """Process entry point: exit via os._exit so that hung threads do not hold it.

    test_allowed_sids comes only from test code; __main__.py does not pass it.
    """
    try:
        code = main(argv, test_allowed_sids=test_allowed_sids)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_CONFIG
    except BaseException:  # noqa: BLE001
        log.exception("unhandled channel process error")
        code = EXIT_INTERNAL
    try:
        logging.shutdown()
        sys.stdout.flush()
        sys.stderr.flush()
    except Exception:  # noqa: BLE001
        pass
    os._exit(code)
