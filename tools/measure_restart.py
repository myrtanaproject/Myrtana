"""Measurement: the time until the node is available after a restart of the process (scenario
docs\\scenario-measure-restart-2026-11-26.md, revision 2).

Run from crypto\\v2 with the venv interpreter:
  .venv\\Scripts\\python.exe ..\\..\\tools\\measure_restart.py --seed-file <file> --init-seed
  .venv\\Scripts\\python.exe ..\\..\\tools\\measure_restart.py --seed-file <file> --variant plain

Roles:
  driver (default) — sender A (SocksTor in this process) and the control of the processes of B;
  node — process B: TorNode + OnionListener + publish; it lives until stdin is closed.

Not printed and not written: the onion address, the seed, keys, bridge lines, the value of
MYRTANA_BRIDGES, Tor logs. The address is passed from B to the driver through a file in a temporary
folder (deleted at once after reading and at the end); the stdout of the node carries only READY / ERROR.
Exceptions are printed only by type.
Deviation from the public API: the private OnionSender._socks_connect is used.
"""
# Definitions of the fields of the report:
#   N_fail    — the number of probes that ended in failure (a timeout or a CONNECT refusal) before the first
#               success t_first_ok; if there was no success — up to the end of the window of 900 s.
#   in_flight — probes still running at the moment of the success (or the end of the window); they are not in N_fail.
#   READY     — process B has published the address (this is not the download of the descriptor by the client).
#   T_up      — computed only from a successful CONNECT (t_first_ok - t_restart).
import argparse
import hashlib
import os
import queue
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
V2_DIR = os.path.normpath(os.path.join(HERE, "..", "crypto", "v2"))
sys.path.insert(0, V2_DIR)
sys.path.insert(0, os.getcwd())

import onion_transport as ot  # noqa: E402
import tor_bridges  # noqa: E402
import tor_control  # noqa: E402

SEED_LEN = 32
READY_TIMEOUT_S = 120       # waiting for the publication of the address by process B
SOCKS_STARTUP_S = 120       # the start of the client tor
PROBE_TIMEOUT_S = 60        # the timeout of one probe
CONTROL_STEP_S = 10         # control before the restart: a repeat every 10 s (section 3)
CONTROL_WINDOW_S = 300      # ... up to 300 s
PROBE_STEP_S = 5            # after the restart: a new probe every 5 s
PROBE_WINDOW_S = 900        # ... up to 900 s
HSFETCH_DELAY_S = 60        # HSFETCH at t_restart + 60 s
PAUSE_BETWEEN_RUNS_S = 120  # the pause between runs
NODE_EXIT_TIMEOUT_S = 60    # waiting for the old B to exit after stdin is closed

OK, TIMEOUT, INVALID, STAND = "OK", "TIMEOUT", "INVALID", "STAND"


class StandError(Exception):
    """A failure of the stand (Tor did not start, READY did not come): the run is repeated once."""


class InvalidRun(Exception):
    """The run is invalid (the control did not pass, the address did not match)."""


class SeedError(Exception):
    """The seed file is missing or of the wrong length: the series is stopped, the seed is not generated."""


# --- seed ----------------------------------------------------------------------

def read_seed(path):
    """Check the presence and the length of the seed file, return the bytes. The value is not printed."""
    if not os.path.isfile(path):
        raise SeedError("seed file not found")
    with open(path, "rb") as f:
        data = f.read()
    if len(data) != SEED_LEN:
        raise SeedError("seed file has the wrong length (32 bytes expected)")
    return data


def init_seed(path):
    if os.path.exists(path):
        print("error: the seed file already exists, regenerating is forbidden")
        return 2
    d = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(d):
        print("error: the directory for the seed file does not exist")
        return 2
    # 'xb' — do not overwrite an existing file even in a race
    with open(path, "xb") as f:
        f.write(os.urandom(SEED_LEN))
    print("seed file created (32 bytes)")
    return 0


REPO_ROOT = os.path.normpath(os.path.join(HERE, ".."))
PROBE_LABEL_TIMEOUT = "timeout"


def watch_hs_uploaded(node, say):
    """Diagnostics: a subscription to HS_DESC of the node. On UPLOADED — the line "HSDESC UPLOADED" in stdout
    (without the address and without the content of the event). No control channel — the line "HSDESC NA"."""
    ctl = getattr(node, "_ctl", None)
    if ctl is None:
        say("HSDESC NA")
        return
    try:
        from stem.control import EventType

        def on_event(ev):
            if str(getattr(ev, "action", "")) == "UPLOADED":
                say("HSDESC UPLOADED")

        ctl.add_event_listener(on_event, EventType.HS_DESC)
    except Exception:  # noqa: BLE001
        say("HSDESC NA")


def _safe_token(value):
    """The name of the type/code from a Tor event: only letters, digits, "_", not longer than 40."""
    s = "".join(c for c in str(value)[:40] if c.isalnum() or c == "_")
    return s or "?"


class ClientHsWatch:
    """Diagnostics: the HS_DESC events of the client Tor (SocksTor) on the scale of the run.
    Only the event type (action), the time from the start of the run and the reason code
    go into the line. The service address, HSDir and the content of the descriptor are not written.
    Writing under self.lock; after close() no lines go to the scale."""

    def __init__(self, tl):
        self.tl = tl
        self.lock = threading.Lock()
        self.closed = False
        self.n_events = 0
        self._ctl = None
        self._listener = None

    def _on_event(self, ev):
        t = time.monotonic()
        try:
            action = _safe_token(getattr(ev, "action", None))
            reason = getattr(ev, "reason", None)
            reason = _safe_token(reason) if reason else None
        except Exception:  # noqa: BLE001
            return
        with self.lock:
            if self.closed:
                return
            self.n_events += 1
            self.tl.ev("client HS_DESC %s%s" % (action, "" if reason is None
                                                  else ", reason " + reason), t_abs=t)

    def attach(self, client):
        """Subscribe to HS_DESC of the client. No channel or a failure — one line on the scale."""
        ctl = getattr(client, "_ctl", None)
        if ctl is None:
            self.tl.ev("HS_DESC of the client not visible")
            return False
        try:
            from stem.control import EventType
            ctl.add_event_listener(self._on_event, EventType.HS_DESC)
        except Exception:  # noqa: BLE001
            self.tl.ev("HS_DESC of the client not visible")
            return False
        self._ctl = ctl
        self._listener = self._on_event
        return True

    def close(self):
        """Close the scale for the events of the client and unsubscribe (before client.stop())."""
        with self.lock:
            self.closed = True
        if self._ctl is not None:
            try:
                self._ctl.remove_event_listener(self._listener)
            except Exception:  # noqa: BLE001
                pass
            self._ctl = None


class ClientCircWatch:
    """Diagnostics: the CIRC events of the client Tor (SocksTor) on the scale of the run.
    Circuits whose purpose contains "HS" (the client circuits of onion services:
    HSDir, the entry point, the rendezvous): the statuses LAUNCHED, BUILT, FAILED, CLOSED are written.
    Common circuits (a purpose without "HS", for example GENERAL): only BUILT and FAILED are written.
    EXTENDED and any other statuses are not written. Circuits without a purpose are not written.
    Only status, purpose, the reason code and the time from the start of the run go into the line. The number/identifier of the
    circuit, the path (the fingerprints of the relays), the service address, the cookie of the rendezvous, remote_reason and the other
    fields of the event are not read.
    Writing under self.lock; after close() no lines go to the scale."""

    _HS_STATUSES = frozenset(("LAUNCHED", "BUILT", "FAILED", "CLOSED"))
    _GENERAL_STATUSES = frozenset(("BUILT", "FAILED"))

    def __init__(self, tl):
        self.tl = tl
        self.lock = threading.Lock()
        self.closed = False
        self.n_events = 0
        self._ctl = None
        self._listener = None

    def _on_event(self, ev):
        t = time.monotonic()
        try:
            purpose = getattr(ev, "purpose", None)
            if not purpose:
                return
            raw_status = getattr(ev, "status", None)
            allowed = (self._HS_STATUSES if "HS" in str(purpose)
                       else self._GENERAL_STATUSES)
            if raw_status is None or str(raw_status) not in allowed:
                return
            purpose = _safe_token(purpose)
            status = _safe_token(raw_status)
            reason = getattr(ev, "reason", None)
            reason = _safe_token(reason) if reason else None
        except Exception:  # noqa: BLE001
            return
        with self.lock:
            if self.closed:
                return
            self.n_events += 1
            self.tl.ev("client CIRC %s %s%s" % (status, purpose, "" if reason is None
                                                 else ", reason " + reason), t_abs=t)

    def attach(self, client):
        """Subscribe to CIRC of the client. No channel or a failure — one line on the scale."""
        ctl = getattr(client, "_ctl", None)
        if ctl is None:
            self.tl.ev("client circuits not visible")
            return False
        try:
            from stem.control import EventType
            ctl.add_event_listener(self._on_event, EventType.CIRC)
        except Exception:  # noqa: BLE001
            self.tl.ev("client circuits not visible")
            return False
        self._ctl = ctl
        self._listener = self._on_event
        return True

    def close(self):
        """Close the scale for the events of the circuits and unsubscribe (before client.stop())."""
        with self.lock:
            self.closed = True
        if self._ctl is not None:
            try:
                self._ctl.remove_event_listener(self._listener)
            except Exception:  # noqa: BLE001
                pass
            self._ctl = None


def timeline_path_ok(path):
    """The scale file: outside the repository and not yet existing (one cannot append to an old file)."""
    ap = os.path.abspath(path)
    if os.path.exists(ap):
        return False
    try:
        return os.path.commonpath([ap, REPO_ROOT]) != REPO_ROOT
    except ValueError:  # another drive — certainly outside the repository
        return True


class Timeline:
    """The scale of one run: seconds from the start of the run and the label of the event.
    The addresses, the seed, keys, bridge lines and exception texts do not get here."""

    def __init__(self, t0):
        self.t0 = t0
        self.lines = []

    def ev(self, text, t_abs=None):
        t = time.monotonic() if t_abs is None else t_abs
        self.lines.append("%8.1f s  %s" % (t - self.t0, text))


def write_timeline(path, header, tl):
    with open(path, "a", encoding="utf-8") as f:
        f.write("== %s ==\n" % header)
        f.write("\n".join(tl.lines) + "\n\n")


# --- the node role (process B) ------------------------------------------------------

def node_main(seed_file, addr_file):
    def say(line):
        sys.stdout.write(line + "\n")
        sys.stdout.flush()

    try:
        seed = read_seed(seed_file)
    except SeedError:
        say("ERROR seed")
        return 2
    node = tor_control.TorNode(seed, network=True)
    listener = None
    try:
        try:
            node.start()
            watch_hs_uploaded(node, say)
            listener = ot.OnionListener(lambda packet: None)
            listener.start()
            addr = listener.publish(node)
        except Exception as e:  # noqa: BLE001
            say("ERROR " + type(e).__name__)
            return 3
        # The service channel: the address goes to a file (atomically, through a rename), not to stdout.
        tmp = addr_file + ".tmp"
        with open(tmp, "w", encoding="ascii") as f:
            f.write(addr)
        os.replace(tmp, addr_file)
        del addr
        say("READY")
        # Live until stdin is closed by the driver (or until the driver dies).
        try:
            sys.stdin.read()
        except Exception:  # noqa: BLE001
            pass
        return 0
    finally:
        if listener is not None:
            try:
                listener.stop()
            except Exception:  # noqa: BLE001
                pass
        node.stop()


# --- the driver role ----------------------------------------------------------------

class NodeProc:
    """Process B, started by the driver."""

    def __init__(self, seed_file, workdir, tag):
        self.addr_file = os.path.join(workdir, "addr-%s" % tag)
        for p in (self.addr_file, self.addr_file + ".tmp"):
            if os.path.exists(p):
                os.remove(p)
        cmd = [sys.executable, "-u", os.path.abspath(__file__), "--role", "node",
               "--seed-file", seed_file, "--addr-file", self.addr_file]
        self.proc = subprocess.Popen(
            cmd, cwd=V2_DIR, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,  # the traces of the node are not printed
            text=True, encoding="ascii", errors="replace")
        self.hsdesc = []        # the moments of UPLOADED (the driver's monotonic clock), only for the scale
        self.hsdesc_na = False  # the node did not give a control channel
        self.error_type = None  # the name of the type from the line "ERROR <type>" of the node (only for the scale)
        self.eof = False        # the reader saw the end of the stdout stream
        self._lines = queue.Queue()
        t = threading.Thread(target=self._reader, daemon=True)
        t.start()

    def _reader(self):
        try:
            for line in self.proc.stdout:
                line = line.strip()
                if line == "HSDESC UPLOADED":
                    self.hsdesc.append(time.monotonic())
                    continue
                if line == "HSDESC NA":
                    self.hsdesc_na = True
                    continue
                if line.startswith("ERROR ") and self.error_type is None:
                    # only the characters of a type name, not longer than 40
                    self.error_type = "".join(
                        c for c in line[6:46] if c.isalnum() or c == "_") or "?"
                self._lines.put(line)
        except Exception:  # noqa: BLE001
            pass
        self.eof = True
        self._lines.put(None)

    def wait_ready(self, timeout):
        """Return the address (only into memory) or raise StandError with a fixed reason."""
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise StandError("READY did not arrive within %d s" % timeout)
            try:
                line = self._lines.get(timeout=left)
            except queue.Empty:
                raise StandError("READY did not arrive within %d s" % timeout) from None
            if line is None:
                raise StandError("process B finished before READY")
            if line == "READY":
                break
            if line == "ERROR seed":
                raise SeedError("process B: seed file not read")
            if line.startswith("ERROR "):
                # after ERROR — only the type name of the exception (without the text)
                raise StandError("process B: start failed (%s)" % line[6:40])
        try:
            with open(self.addr_file, encoding="ascii") as f:
                addr = f.read().strip()
        except OSError:
            raise StandError("process B: service address file not read") from None
        finally:
            try:
                os.remove(self.addr_file)
            except OSError:
                pass
        return addr

    def stop(self, timeout=NODE_EXIT_TIMEOUT_S):
        """Stop process B as a whole: close stdin (the node itself calls listener.stop()
        and TorNode.stop(), that is it kills its own tor), wait for the exit. If it did not exit —
        kill. Returns True on a normal exit, False on a kill."""
        if self.proc.poll() is not None:
            return True
        try:
            self.proc.stdin.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            self.proc.wait(timeout=timeout)
            return True
        except subprocess.TimeoutExpired:
            self.proc.kill()
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                pass
            return False


def probe_outcome(sender, host, deadline):
    """One probe of SOCKS5 CONNECT to <onion>:80: (success, label). Labels: OK, "timeout", "error of type <type>".
    The text of the exception is not returned. On success the connection is closed at once."""
    try:
        s = sender._socks_connect(host, ot.VIRTUAL_PORT, deadline)
    except Exception as e:  # noqa: BLE001 — the text is not printed, only the type
        if time.monotonic() >= deadline - 0.5:
            return False, PROBE_LABEL_TIMEOUT
        return False, "error type " + type(e).__name__
    try:
        s.close()
    except Exception:  # noqa: BLE001
        pass
    return True, OK


def probe_once(sender, host, deadline):
    """One probe: True — success, False — failure."""
    return probe_outcome(sender, host, deadline)[0]


def control_probe(sender, host, tl=None):
    """The control before the restart (section 5, step 3) with the repeats of section 3: every 10 s up to 300 s.
    Returns (success, the number of attempts). tl — the scale of the run (optional)."""
    t0 = time.monotonic()
    attempts = 0
    while time.monotonic() - t0 < CONTROL_WINDOW_S:
        attempts += 1
        started = time.monotonic()
        ok, label = probe_outcome(sender, host, started + PROBE_TIMEOUT_S)
        if tl is not None:
            tl.ev("control probe %d: duration %.1f s, outcome: %s"
                  % (attempts, time.monotonic() - started, label), t_abs=started)
        if ok:
            return True, attempts
        rest = CONTROL_STEP_S - (time.monotonic() - started)
        if rest > 0:
            time.sleep(rest)
    return False, attempts


class ParallelProber:
    """The probes after the restart: a new one every 5 s in its own thread, it does not wait for the previous one;
    the timeout of a probe is 60 s (but not later than t_restart + 900 s).
    tl — the scale of the run (optional): a line for each completed probe, as it completes; writing under self.lock.
    After close_log() no lines go to the scale."""

    def __init__(self, sender, host, t_restart, tl=None):
        self.sender = sender
        self.host = host
        self.t_restart = t_restart
        self.end = t_restart + PROBE_WINDOW_S
        self.lock = threading.Lock()
        self.done = threading.Event()
        self.closed = False
        self.t_first_ok = None
        self.n_fail = 0
        self.n_started = 0
        self.n_finished = 0   # probes whose outcome was counted before the count was closed
        self.in_flight = None  # probes still running at the moment the count was closed
        self.tl = tl
        self.log_closed = False  # the scale of the run is closed (before stopping A and B)
        self.n_logged_late = 0   # "probes after the closing of the count" that got into the scale

    def _log(self, num, start, now, label, note=""):
        """A line of a probe on the scale. Call under self.lock."""
        if self.tl is None or self.log_closed:
            return
        self.tl.ev("probe after restart %s: duration %.1f s, outcome: %s%s"
                   % ("?" if num is None else num, now - start, label, note), t_abs=start)

    def close_log(self):
        """Close the scale for the threads of the probes; return the number of probes that have not yet completed
        (there will be no lines for them on the scale)."""
        with self.lock:
            self.log_closed = True
            return self.n_started - self.n_finished - self.n_logged_late

    def _one(self, num=None):
        start = time.monotonic()
        ok, label = probe_outcome(self.sender, self.host, min(start + PROBE_TIMEOUT_S, self.end))
        now = time.monotonic()
        with self.lock:
            if self.closed:
                if self.tl is not None and not self.log_closed:
                    self.n_logged_late += 1
                    self._log(num, start, now, label, " (after counting closed, not in N_fail)")
                return
            self.n_finished += 1
            if ok and now <= self.end:
                if self.t_first_ok is None:
                    self.t_first_ok = now
                    self.closed = True
                    # probes that did not complete by the success — "in flight", not in N_fail
                    self.in_flight = self.n_started - self.n_finished
                    self.done.set()
                    self._log(num, start, now, label)
                    if self.tl is not None:
                        self.tl.ev("first OK after restart (T_up %.1f s, in flight %d)"
                                   % (now - self.t_restart, self.in_flight), t_abs=now)
            else:
                self.n_fail += 1
                self._log(num, start, now, label,
                          " (after the window end, in N_fail)" if ok else "")

    def run(self):
        """Blocks until the first success or up to 900 s."""
        k = 0
        while not self.done.is_set():
            at = self.t_restart + k * PROBE_STEP_S
            if at >= self.end:
                break
            wait = at - time.monotonic()
            if wait > 0 and self.done.wait(wait):
                break
            with self.lock:  # the count until the thread starts: in_flight does not go negative
                self.n_started += 1
                num = self.n_started
            threading.Thread(target=self._one, args=(num,), daemon=True).start()
            k += 1
        #We wait for the first success up to the end of the window (the last probes may still be running).
        left = self.end - time.monotonic()
        if left > 0:
            self.done.wait(left)
        with self.lock:
            if not self.closed:
                self.closed = True  # late outcomes are not counted
                self.in_flight = self.n_started - self.n_finished
            return self.t_first_ok, self.n_fail


def send_hsfetch(client, addr):
    """HSFETCH through the control port of SocksTor. Returns a fixed text of the outcome."""
    ctl = getattr(client, "_ctl", None)
    if ctl is None:
        return "no control port"
    try:
        resp = ctl.msg("HSFETCH " + addr)
        return "250 OK" if resp.is_ok() else "controller refusal"
    except Exception as e:  # noqa: BLE001
        return "exception " + type(e).__name__


def log_new_node(tl, node2, box):
    """The lines of the scale about the new process B (after the restart): READY or the reason, HS_DESC.
    Call after node2.stop(): the exit code and the HS_DESC events are known by then.
    box — a dictionary ready_waiter: "t_ready" (the moment of READY), "err" (the exception), "exited"
    (B finished before READY). The text of the exception and the output of the process are not written."""
    err = box.get("err")
    if "t_ready" in box:
        tl.ev("B after restart: READY (address published)", t_abs=box["t_ready"])
    elif err is not None and box.get("exited"):
        etype = node2.error_type if node2.error_type not in (None, "seed") \
            else type(err).__name__
        rc = node2.proc.poll()
        tl.ev("B after restart: finished before READY, error type %s, exit code %s"
              % (etype, "unknown" if rc is None else rc), t_abs=box.get("t_err"))
    elif err is not None:
        if isinstance(err, StandError) and str(err) == "READY did not arrive within %d s" % READY_TIMEOUT_S:
            text = "READY did not arrive within %d s" % READY_TIMEOUT_S
        else:
            text = "READY not received (%s)" % type(err).__name__
        tl.ev("B after restart: " + text, t_abs=box.get("t_err"))
    else:
        tl.ev("B after restart: READY not received before the stop")
    if node2.hsdesc_na:
        tl.ev("HS_DESC UPLOADED of the new B: not visible")
    elif node2.hsdesc:
        hs = list(node2.hsdesc)
        tl.ev("HS_DESC UPLOADED of the new B: count %d, first at %.1f s" % (len(hs), hs[0] - tl.t0))
    else:
        tl.ev("HS_DESC UPLOADED of the new B: count 0")


def one_run(variant, seed_file, workdir, run_tag, timeline_path=None):
    """One run. Returns a dict with the outcome; StandError goes outward (for the repeat).
    timeline_path — the file of the scale (appended to); None — the scale is not written."""
    tl = Timeline(time.monotonic())
    res = {"t_up": None, "n_fail": None, "in_flight": None, "outcome": None, "reason": "",
           "hsfetch": "", "t_up_after_hsfetch": None}
    node = None
    client = None
    prober = None
    node2 = None  # the new process B (for the lines of the scale)
    client_hs = None  # the HS_DESC events of the client (for the lines of the scale)
    client_circ = None  # the CIRC events of the client, only the HS circuits (for the lines of the scale)
    box = {}
    try:
        # step 1: process B
        read_seed(seed_file)
        node = NodeProc(seed_file, workdir, run_tag + "-1")
        tl.ev("B: process started")
        try:
            addr1 = node.wait_ready(READY_TIMEOUT_S)
        except Exception as e:  # noqa: BLE001
            tl.ev("B: READY not received (%s)" % type(e).__name__)
            raise
        tl.ev("B: READY (address published)")
        # step 2: sender A
        client = ot.SocksTor(network=True, startup_timeout=SOCKS_STARTUP_S, control=True)
        tl.ev("A: client.start() begins")
        try:
            client.start()
        except Exception as e:  # noqa: BLE001
            client = None
            tl.ev("A: client.start() ends, outcome: error type %s" % type(e).__name__)
            raise StandError("client Tor did not start (%s)" % type(e).__name__) from None
        tl.ev("A: client.start() ends, outcome: OK")
        # diagnostics: HS_DESC of the client — before the first network request (the control)
        client_hs = ClientHsWatch(tl)
        client_hs.attach(client)
        # diagnostics: the circuits of the client (the entry points, the rendezvous) — also before the control
        client_circ = ClientCircWatch(tl)
        client_circ.attach(client)
        sender = client.sender(timeout=PROBE_TIMEOUT_S)
        host = ot._onion_host(addr1)
        # step 3: the control before the restart
        ok, attempts = control_probe(sender, host, tl)
        hsdesc = getattr(node, "hsdesc", [])
        if getattr(node, "hsdesc_na", False):
            tl.ev("HS_DESC UPLOADED of the node before the restart: not visible")
        elif hsdesc:
            tl.ev("HS_DESC UPLOADED of the node before the restart: count %d, first at %.1f s"
                  % (len(hsdesc), hsdesc[0] - tl.t0))
        else:
            tl.ev("HS_DESC UPLOADED of the node before the restart: count 0")
        if not ok:
            raise InvalidRun("control before the restart did not pass (%d attempts in %d s)"
                             % (attempts, CONTROL_WINDOW_S))
        # step 4: the restart of B as a whole
        clean = node.stop()
        t_restart = time.monotonic()
        tl.ev("restart: the old process B finished (cleanly: %s), this is t_restart"
              % ("yes" if clean else "no, kill"), t_abs=t_restart)
        node = None
        if not clean:
            raise InvalidRun("the old process B did not exit cleanly (kill), its tor may have remained")
        read_seed(seed_file)
        node = NodeProc(seed_file, workdir, run_tag + "-2")
        node2 = node
        tl.ev("B after restart: process started")
        # step 5: the probes in parallel, READY of the new B is awaited at the same time
        prober = ParallelProber(sender, host, t_restart, tl=tl)

        def ready_waiter():
            try:
                box["addr"] = node.wait_ready(READY_TIMEOUT_S)
                box["t_ready"] = time.monotonic()
            except Exception as e:  # noqa: BLE001
                box["t_err"] = time.monotonic()
                # finished before READY: the reader saw the end of the stream or the line ERROR
                box["exited"] = node.eof or node.error_type is not None
                box["err"] = e
                prober.done.set()  # the stand failed: the probes are not awaited further

        rt = threading.Thread(target=ready_waiter, daemon=True)
        rt.start()
        hs_timer = None
        if variant == "hsfetch":
            def do_hsfetch():
                # box["err"] is written into ready_waiter before prober.done.set()
                if "err" in box:
                    res["hsfetch"] = "not sent: the bench did not respond"
                elif prober.done.is_set():
                    res["hsfetch"] = "not sent: the measurement finished before 60 s"
                else:
                    res["hsfetch"] = send_hsfetch(client, addr1)
            hs_timer = threading.Timer(
                max(0.0, t_restart + HSFETCH_DELAY_S - time.monotonic()), do_hsfetch)
            hs_timer.daemon = True
            hs_timer.start()
        t_first_ok, n_fail = prober.run()
        if hs_timer is not None:
            hs_timer.cancel()
            if not res["hsfetch"]:
                res["hsfetch"] = "not sent"
        rt.join(timeout=READY_TIMEOUT_S + 5)
        err = box.get("err")
        if isinstance(err, SeedError):
            raise err
        if err is not None:
            raise StandError("new process B: " + (str(err) if isinstance(err, StandError)
                                                    else type(err).__name__))
        if "addr" not in box:
            raise StandError("new process B: READY not received")
        if box["addr"] != addr1:
            raise InvalidRun("the address of B after restart did not match")
        res["n_fail"] = n_fail
        res["in_flight"] = prober.in_flight
        if t_first_ok is None:
            res["outcome"] = TIMEOUT
            res["reason"] = "no success within %d s" % PROBE_WINDOW_S
        else:
            res["outcome"] = OK
            res["t_up"] = t_first_ok - t_restart
            if variant == "hsfetch" and res["hsfetch"] == "250 OK":
                res["t_up_after_hsfetch"] = res["t_up"] - HSFETCH_DELAY_S
        return res
    except InvalidRun as e:
        res["outcome"] = INVALID
        res["reason"] = str(e)
        return res
    except Exception as e:  # noqa: BLE001 — attach the text of HSFETCH to the exception, raise it further
        try:
            e.partial_hsfetch = res["hsfetch"]
        except Exception:  # noqa: BLE001
            pass
        raise
    finally:
        # step 6: stop A and B; the logs of Tor are not printed
        # The scale: close the writing from the threads of the probes before stopping A (otherwise the outcomes of the probes
        # interrupted by the stop would get into the scale and mix with the total).
        close_log = getattr(prober, "close_log", None)
        if close_log is not None:
            pending = close_log()
            if pending:
                tl.ev("probes after restart without a line on the scale (still running at the stop of A): %d"
                      % pending)
        # HS_DESC of the client: close the scale and unsubscribe before stopping A (late events,
        # arriving during client.stop(), do not get into the scale).
        if client_hs is not None:
            client_hs.close()
        if client_circ is not None:
            client_circ.close()
        if client is not None:
            try:
                client.stop()
            except Exception:  # noqa: BLE001
                pass
        if node is not None:
            node.stop()
        if node2 is not None:
            log_new_node(tl, node2, box)
        if timeline_path:
            if res["outcome"] == OK and res["t_up"] is not None:
                tl.ev("result: %s, T_up %.1f s" % (res["outcome"], res["t_up"]))
            else:
                tl.ev("result: %s" % (res["outcome"] or "exception"))
            try:
                write_timeline(timeline_path, run_tag, tl)
            except OSError as e:
                print("error writing the scale (%s)" % type(e).__name__)


def fmt_s(v):
    return "—" if v is None else ("%.1f" % v)


def stand_hsfetch(variant, e):
    """The text of HSFETCH for the outcome STAND: written before the failure (from one_run) or fixed."""
    text = getattr(e, "partial_hsfetch", "") or ""
    if not text and variant == "hsfetch":
        text = "not sent: failure before HSFETCH"
    return text


def bridges_fingerprint():
    """The fingerprint of MYRTANA_BRIDGES: the first 16 characters of SHA-256 (UTF-8, the raw value, without strip), lower case.
    The value of the variable is not printed."""
    raw = os.environ.get(tor_bridges.ENV_BRIDGES, "")
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16].lower()


def run_variant(variant, args, workdir, out):
    rows = []
    for i in range(1, args.runs + 1):
        if i > 1 or rows_total[0] > 0:
            out("pause %d s before the run" % PAUSE_BETWEEN_RUNS_S)
            time.sleep(PAUSE_BETWEEN_RUNS_S)
        for attempt in (1, 2):
            label = str(i) if attempt == 1 else "%d (repeat)" % i
            rows_total[0] += 1
            out("variant %s, run %s: start" % (variant, label))
            try:
                r = one_run(variant, args.seed_file, workdir, "%s-%d-%d" % (variant, i, attempt),
                            getattr(args, "timeline", None))
            except StandError as e:
                r = {"t_up": None, "n_fail": None, "in_flight": None, "outcome": STAND, "reason": str(e),
                     "hsfetch": stand_hsfetch(variant, e), "t_up_after_hsfetch": None}
            except (SeedError, KeyboardInterrupt):
                raise
            except Exception as e:  # noqa: BLE001 — unexpected: only the type
                r = {"t_up": None, "n_fail": None, "in_flight": None, "outcome": STAND,
                     "reason": "unexpected exception %s" % type(e).__name__,
                     "hsfetch": stand_hsfetch(variant, e), "t_up_after_hsfetch": None}
            r["label"] = label
            rows.append(r)
            out("variant %s, run %s: %s" % (variant, label, r["outcome"]))
            if r["outcome"] != STAND:
                break
            if attempt == 1:
                out("pause %d s before the repeat" % PAUSE_BETWEEN_RUNS_S)
                time.sleep(PAUSE_BETWEEN_RUNS_S)
    return rows


rows_total = [0]  # the number of started runs (for the pause between variants)


def table(variant, rows):
    lines = ["", "Variant: %s" % variant]
    hs = variant == "hsfetch"
    head = "| run | T_up, s | N_fail | in flight | outcome |"
    sep = "|---|---|---|---|---|"
    if hs:
        head += " controller reply | T_up_after_hsfetch, s |"
        sep += "---|---|"
    head += " reason |"
    sep += "---|"
    lines += [head, sep]
    for r in rows:
        inf = r.get("in_flight")
        line = "| %s | %s | %s | %s | %s |" % (
            r["label"], fmt_s(r["t_up"]), "—" if r["n_fail"] is None else r["n_fail"],
            "—" if inf is None else inf, r["outcome"])
        if hs:
            line += " %s | %s |" % (r["hsfetch"] or "—", fmt_s(r["t_up_after_hsfetch"]))
        line += " %s |" % (r["reason"] or "")
        lines.append(line)
    ups = [r["t_up"] for r in rows if r["outcome"] == OK]
    if ups:
        lines.append("T_up for OK outcomes (%d): median %.1f s, maximum %.1f s"
                     % (len(ups), statistics.median(ups), max(ups)))
    else:
        lines.append("T_up: no runs with the OK outcome")
    if hs:
        after = [r["t_up_after_hsfetch"] for r in rows if r["t_up_after_hsfetch"] is not None]
        if after:
            lines.append("T_up_after_hsfetch: median %.1f s, maximum %.1f s"
                         % (statistics.median(after), max(after)))
    return lines


def driver_main(args):
    if not args.seed_file:
        print("error: --seed-file not given")
        return 2
    if args.init_seed:
        return init_seed(args.seed_file)
    timeline = getattr(args, "timeline", None)
    if timeline and not timeline_path_ok(timeline):
        print("error: the scale file must be outside the repository and must not exist yet")
        return 2
    try:
        read_seed(args.seed_file)
    except SeedError as e:
        print("error: " + str(e))
        return 2
    try:
        cfg = tor_bridges.bridge_config()
    except Exception as e:  # noqa: BLE001
        print("error: bridge configuration not read (%s)" % type(e).__name__)
        return 2
    if cfg is None:
        print("error: no bridge set (the measurement is only with a bridge)")
        return 2
    try:
        ver = ".".join(str(x) for x in tor_control.tor_version())
    except Exception as e:  # noqa: BLE001
        print("error: Tor version not obtained (%s)" % type(e).__name__)
        return 2

    report = []

    def out(line, keep=False):
        print(line, flush=True)
        if keep:
            report.append(line)

    out("bridge: yes (number of bridges %d)" % cfg.count, keep=True)
    out("fingerprint of the bridge: %s" % bridges_fingerprint(), keep=True)
    out("machine: this one", keep=True)
    out("Tor version: %s" % ver, keep=True)
    out("runs per variant: %d; pause between runs %d s" % (args.runs, PAUSE_BETWEEN_RUNS_S),
        keep=True)

    variants = ["plain", "hsfetch"] if args.variant == "both" else [args.variant]
    workdir = tempfile.mkdtemp(prefix="myrt_measure_")
    results = {}
    aborted = None
    try:
        for v in variants:
            try:
                results[v] = run_variant(v, args, workdir, out)
            except SeedError as e:
                aborted = "series interrupted: " + str(e)
                break
            except KeyboardInterrupt:
                aborted = "series interrupted by the user"
                break
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    for v in variants:
        if v in results:
            for line in table(v, results[v]):
                out(line, keep=True)
    if aborted:
        out(aborted, keep=True)
    out("", keep=True)
    out("T_up accuracy: no more than %d s (probe step) plus the duration of one CONNECT "
        "(up to %d s)" % (PROBE_STEP_S, PROBE_TIMEOUT_S), keep=True)
    out("deviation: probe via the private OnionSender._socks_connect "
        "(the host goes through a function from onion_transport with the suffix added)", keep=True)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write("\n".join(report) + "\n")
        print("result written to the file")
    return 1 if aborted else 0


def main():
    try:
        sys.stdout.reconfigure(errors="replace")
    except Exception:  # noqa: BLE001
        pass
    p = argparse.ArgumentParser(description="Measures the time the node takes to become available after a restart.")
    p.add_argument("--role", choices=["driver", "node"], default="driver")
    p.add_argument("--seed-file", help="seed file (32 bytes), outside the repository")
    p.add_argument("--init-seed", action="store_true",
                   help="create the seed file once (if the file exists — error)")
    p.add_argument("--variant", choices=["plain", "hsfetch", "both"], default="plain")
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--out", default=os.path.join(HERE, "measure_results.txt"),
                   help="result file; an empty string — do not write")
    p.add_argument("--timeline", default=None,
                   help="scale file: control and probes after restart (outside the repository, new); not written without this option")
    p.add_argument("--addr-file", help=argparse.SUPPRESS)  # the service channel for the node role
    args = p.parse_args()
    if args.role == "node":
        if not args.seed_file or not args.addr_file:
            print("ERROR args")
            return 2
        return node_main(args.seed_file, args.addr_file)
    if args.runs < 1:
        print("error: --runs must be >= 1")
        return 2
    return driver_main(args)


if __name__ == "__main__":
    sys.exit(main())
