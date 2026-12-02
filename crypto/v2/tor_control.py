"""Stage 2 package A: control of a local Tor process via Stem.

Only the Stem control interface. There is no HSDir code of its own
here: the permanent v3 address is created by the ADD_ONION command with the ED25519-V3 key, which
derive.derive_from_master_seed derives from the master seed of the mnemonic.

Invariants:
  * each node is a separate tor process with an isolated DataDirectory in a temporary directory;
    the directory is deleted on stop;
  * the address is compared with the address derived from the master seed; on mismatch — TorError;
  * the address and keys do not get into the module log or into exception texts;
  * the network is disabled by default (DisableNetwork 1): nothing is published to the Tor network.

Running the tests from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_99 -v
"""

import base64
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

import derive
from stem.control import Controller
from stem.util import log as stem_log

MIN_TOR_VERSION = (0, 4, 9, 16)  # minimum supported version
ENV_TOR_PATH = "MYRTANA_TOR_PATH"
VIRTUAL_PORT = 80

# Proof-of-work defence of the onion service (Tor proposal 327). When the service is under load,
# tor orders the incoming introduction requests by the PoW effort the client has solved, so a
# flood of cheap requests does not starve honest clients. Sent as named ADD_ONION arguments
# (PoWDefensesEnabled / PoWQueueRate / PoWQueueBurst), never as a Flags= value.
POW_DEFENSES_ENABLED = True
# The token bucket of the introduction request queue: POW_QUEUE_RATE is the number of requests
# per second taken from the queue, POW_QUEUE_BURST the size of the bucket. These are the tor
# defaults (250 and 2500). tor checks burst >= rate only for the torrc options
# HiddenServicePoWQueueRate / HiddenServicePoWQueueBurst, not for ADD_ONION, so the values are
# checked here by pow_add_onion_args before the command is sent.
POW_QUEUE_RATE = 250
POW_QUEUE_BURST = 2500
POW_QUEUE_MAX = 0xFFFFFFFF  # 32-bit unsigned: tor 0.4.9.17 refuses 2**32 in ADD_ONION

_log = logging.getLogger("myrtana.tor")
_VERSION_RE = re.compile(r"Tor version (\d+)\.(\d+)\.(\d+)\.(\d+)")

# Audit finding (HIGH): stem 1.8 logs every control command it sends ("Sent to tor: ...",
# stem/socket.py send_message) and every reply at the TRACE runlevel of the "stem" logger, which
# stem itself sets to TRACE. ADD_ONION carries the expanded onion key, so a TRACE handler (or the
# root logger with a low level) would receive the key. A filter on the "stem" logger drops every
# TRACE record before any handler or propagation sees it, whatever level the logger is given.
_STEM_TRACE_LEVEL = stem_log.logging_level(stem_log.TRACE)


class _StemTraceFilter(logging.Filter):
    """Drops the records of the TRACE runlevel of stem (the control commands and replies)."""

    def filter(self, record):
        return record.levelno > _STEM_TRACE_LEVEL


def install_stem_trace_filter():
    """Installs _StemTraceFilter on stem's logger once (idempotent). Returns the filter."""
    logger = stem_log.get_logger()
    for f in logger.filters:
        if isinstance(f, _StemTraceFilter):
            return f
    f = _StemTraceFilter()
    logger.addFilter(f)
    return f


install_stem_trace_filter()  # at import: before any Controller of this module sends a command


class TorError(Exception):
    """Tor control error. The text contains no addresses or keys."""


def parse_version(text):
    """'Tor version 0.4.9.16 (git-…)' -> (0, 4, 9, 16). Otherwise TorError."""
    m = _VERSION_RE.search(text)
    if not m:
        raise TorError("Tor version not recognized")
    return tuple(int(x) for x in m.groups())


def version_ok(version):
    return tuple(version) >= MIN_TOR_VERSION


TOR_EXE_NAME = "tor"
# Pre-audit L10: the executable extensions tried on Windows when PATHEXT is not set.
DEFAULT_PATHEXT = ".COM;.EXE;.BAT;.CMD"


def find_in_path(name, environ=None, platform=None):
    """The executable `name` from the PATH entries that are ABSOLUTE directories, in PATH order.

    L10: unlike shutil.which on Windows, the current directory is never searched first, and relative
    PATH entries ("", ".", "bin") are skipped, so a tor placed in the working folder is not picked.
    On Windows the PATHEXT extensions are tried (DEFAULT_PATHEXT if not set). None — not found."""
    env = os.environ if environ is None else environ
    plat = sys.platform if platform is None else platform
    if os.path.dirname(name):
        return None                       # only a bare name is searched
    if plat == "win32":
        exts = [e for e in (env.get("PATHEXT") or DEFAULT_PATHEXT).split(";") if e]
        if os.path.splitext(name)[1].upper() in (e.upper() for e in exts):
            candidates = [name]
        else:
            candidates = [name + e for e in exts]
    else:
        candidates = [name]
    for entry in (env.get("PATH") or "").split(os.pathsep):
        entry = entry.strip().strip('"')
        if not entry or not os.path.isabs(entry):
            continue
        for cand in candidates:
            full = os.path.join(entry, cand)
            if os.path.isfile(full) and (plat == "win32" or os.access(full, os.X_OK)):
                return full
    return None


def tor_path():
    """Search order: MYRTANA_TOR_PATH, then tor from the absolute PATH entries (find_in_path: never
    the current directory). Otherwise TorError."""
    path = os.environ.get(ENV_TOR_PATH, "").strip()
    if path:
        if not os.path.isfile(path):
            raise TorError("Tor not found: MYRTANA_TOR_PATH points to a file that does not exist")
        return path
    found = find_in_path(TOR_EXE_NAME)
    if found:
        return found
    raise TorError("Tor not found: set MYRTANA_TOR_PATH or add tor to PATH")


def tor_version(path=None):
    path = path or tor_path()
    out = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=60)
    return parse_version(out.stdout)


def _free_port():
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
    finally:
        s.close()


COOKIE_FILE = "control_auth_cookie"  # tor writes it into DataDirectory (CookieAuthentication 1)


def authenticate_safecookie(ctl, cookie_path, timeout=10):
    """Authenticate the Stem controller only by SAFECOOKIE with the cookie of our own DataDirectory.

    No PROTOCOLINFO and no fallback to NULL / HASHEDPASSWORD / COOKIE: the port number comes from
    _free_port and may be taken by a foreign process before tor starts; such a process does not know
    the cookie, Stem checks its server hash before AUTHENTICATE, so it gets neither the cookie nor
    (later) the onion key. A missing cookie (tor has not written it yet) is waited for up to timeout.
    Errors — TorError without paths.
"""
    import stem
    import stem.connection as sc
    deadline = time.monotonic() + timeout
    while True:
        try:
            sc.authenticate_safecookie(ctl, cookie_path, suppress_ctl_errors=True)
            break
        except sc.UnreadableCookieFile:
            if time.monotonic() > deadline:
                raise TorError("Tor control port: the authentication cookie did not appear") from None
            time.sleep(0.25)
        except (sc.AuthenticationFailure, stem.ControllerError):
            raise TorError("Tor control port: SAFECOOKIE authentication failed") from None
    ctl._post_authentication()  # as stem.connection.authenticate does after a success


def _listener_pids(port):
    """PIDs of the processes listening on TCP 127.0.0.1:port or 0.0.0.0:port (IPv4).

    Windows only (GetExtendedTcpTable, TCP_TABLE_OWNER_PID_LISTENER); None if unknown.
"""
    if os.name != "nt":
        return None
    try:
        import ctypes
        import struct
        from ctypes import wintypes
        fn = ctypes.windll.iphlpapi.GetExtendedTcpTable
        fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL,
                       wintypes.ULONG, ctypes.c_int, wintypes.ULONG]
        fn.restype = wintypes.DWORD
        size = wintypes.DWORD(0)
        buf = None
        for _ in range(8):
            buf = ctypes.create_string_buffer(max(size.value, 4))
            size = wintypes.DWORD(len(buf))
            rc = fn(buf, ctypes.byref(size), False, socket.AF_INET, 3, 0)
            if rc == 0:
                break
            if rc != 122:  # ERROR_INSUFFICIENT_BUFFER
                return None
        else:
            return None
        raw = buf.raw
        count = struct.unpack_from("<I", raw, 0)[0]
        if 4 + 24 * count > len(raw):
            return None
        pids = set()
        for i in range(count):
            _state, laddr, lport, _ra, _rp, pid = struct.unpack_from("<6I", raw, 4 + 24 * i)
            if socket.ntohs(lport & 0xFFFF) != port:
                continue
            if socket.inet_ntoa(struct.pack("<I", laddr)) in ("127.0.0.1", "0.0.0.0"):
                pids.add(pid)
        return pids
    except Exception:
        return None


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def pow_add_onion_args(enabled=None, rate=None, burst=None):
    """The PoW arguments of ADD_ONION: ["PoWDefensesEnabled=1", "PoWQueueRate=<n>",
    "PoWQueueBurst=<n>"], or [] when the defence is disabled. None means the module constant.

    TorError when a value is not valid: enabled not a bool, rate or burst not an integer in
    1..POW_QUEUE_MAX, or burst < rate (tor does not check this for ADD_ONION)."""
    enabled = POW_DEFENSES_ENABLED if enabled is None else enabled
    rate = POW_QUEUE_RATE if rate is None else rate
    burst = POW_QUEUE_BURST if burst is None else burst
    if not isinstance(enabled, bool):
        raise TorError("PoW setting is not valid: PoWDefensesEnabled must be a bool")
    if not enabled:
        return []
    for name, value in (("PoWQueueRate", rate), ("PoWQueueBurst", burst)):
        if not _is_int(value) or not 1 <= value <= POW_QUEUE_MAX:
            raise TorError(f"PoW setting is not valid: {name} must be an integer "
                           f"in 1..{POW_QUEUE_MAX}")
    if burst < rate:
        raise TorError("PoW setting is not valid: PoWQueueBurst must be >= PoWQueueRate")
    return ["PoWDefensesEnabled=1", f"PoWQueueRate={rate}", f"PoWQueueBurst={burst}"]


_ARG_RE = re.compile(r"[\x21-\x7e]+")  # one control-protocol argument: printable ASCII, no space


def build_add_onion_command(key_b64, ports, pow_args=None):
    """The raw ADD_ONION command for the ED25519-V3 key (base64 of the expanded secret).

    The same command stem's create_ephemeral_hidden_service(ports, key_type="ED25519-V3",
    key_content=key, discard_key=True) sends, followed by the PoW arguments:
      ADD_ONION ED25519-V3:<key> Flags=DiscardPK Port=<v>,<target> ... PoWDefensesEnabled=1 ...
    ports: {virtual_port: "127.0.0.1:local"}. pow_args: default pow_add_onion_args().
    TorError (without the key) when a port or target is not a single protocol argument."""
    pow_args = pow_add_onion_args() if pow_args is None else list(pow_args)
    if not isinstance(ports, dict) or not ports:
        raise TorError("ADD_ONION: ports must be a non-empty dict")
    parts = ["ADD_ONION", f"ED25519-V3:{key_b64}", "Flags=DiscardPK"]
    for virtual, target in ports.items():
        if not _is_int(virtual) or not 1 <= virtual <= 65535:
            raise TorError("ADD_ONION: the virtual port is not valid")
        if not isinstance(target, str) or not _ARG_RE.fullmatch(target):
            raise TorError("ADD_ONION: the port target is not valid")
        parts.append(f"Port={virtual},{target}")
    if not _ARG_RE.fullmatch(key_b64):
        raise TorError("ADD_ONION: the key is not valid")
    parts.extend(pow_args)
    return " ".join(parts)


def parse_add_onion_response(response):
    """stem ControlMessage of ADD_ONION -> AddOnionResponse (service_id, private_key ...), parsed
    by stem as create_ephemeral_hidden_service does. A refusal -> TorError with the status code
    only: the text of the reply is not copied (it may contain the address)."""
    import stem
    import stem.response
    try:
        if not response.is_ok():
            code = response.content()[0][0] if response.content() else "?"
            raise TorError(f"tor refused ADD_ONION (status {code})")
        stem.response.convert("ADD_ONION", response)
    except TorError:
        raise
    except (stem.ControllerError, ValueError, TypeError, IndexError):
        raise TorError("ADD_ONION reply is not valid") from None
    if not response.service_id:
        raise TorError("ADD_ONION reply has no ServiceID")
    return response


def check_port_owner(port, pid):
    """TorError if 127.0.0.1:port is not held by the process pid alone (a foreign process took the
    port given by _free_port). Without the table (not Windows, API failure) — no check."""
    pids = _listener_pids(port)
    if pids is None:
        _log.debug("tor: the owner of the port is not checked")
        return
    if pids != {pid}:
        raise TorError("the tor port is held by another process")


class TorNode:
    """One local Tor node. Use it as a context manager."""

    def __init__(self, master_seed=None, network=False, startup_timeout=60, *, onion_seed=None):
        # onion_seed (32 bytes from the node storage) — the input by password; master_seed — from the mnemonic.
        # Both variants give onion_expanded_secret and onion_address, which publish() uses.
        if onion_seed is not None:
            self._keys = derive.derive_onion_keys(onion_seed)  # not 32 bytes — ValueError
        elif master_seed is not None:
            self._keys = derive.derive_from_master_seed(master_seed)
        else:
            raise TorError("neither master_seed nor onion_seed is given")
        # The public address is kept apart: stop() drops self._keys (the secrets), the address stays.
        self._onion_address = self._keys.onion_address
        self._network = network
        self._timeout = startup_timeout
        self._proc = None
        self._ctl = None
        self._dir = None
        self._service_ids = []

    # --- life cycle -------------------------------------------------
    def __enter__(self):
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.stop()
        return False

    def _rekey(self, master_seed, onion_seed):
        """The keys again from a seed given by the caller (stop() erased ours). The seed must
        give the same address as at construction — a TorNode does not change its identity."""
        if onion_seed is not None:
            keys = derive.derive_onion_keys(onion_seed)  # not 32 bytes — ValueError
        else:
            keys = derive.derive_from_master_seed(master_seed)
        if keys.onion_address != self._onion_address:
            keys.wipe()
            raise TorError("the given seed does not match the address of this node")
        if self._keys is None:
            self._keys = keys
        else:
            keys.wipe()  # our keys are still intact: the extra copy is not needed

    def start(self, *, master_seed=None, onion_seed=None):
        """Start tor. After stop() the secrets are erased: a repeated start() needs the
        seed again (master_seed= or onion_seed=, the same as at construction); without it — TorError.
        TorNode keeps no copy of the seed between stop() and start()."""
        if master_seed is not None or onion_seed is not None:
            self._rekey(master_seed, onion_seed)
        if self._keys is None:
            raise TorError("node was stopped and its keys were erased: "
                           "pass master_seed= or onion_seed= to start() to start it again")
        if self._proc is not None or self._ctl is not None:
            raise TorError("node is already started")
        install_stem_trace_filter()  # again, in case the filters of stem's logger were reset
        path = tor_path()
        version = tor_version(path)
        if not version_ok(version):
            raise TorError("Tor version is below the minimum 0.4.9.16")
        import tor_bridges  # here: tor_bridges imports TorError from this module
        # Bridges (obfs4) — only with MYRTANA_BRIDGES and network; otherwise the torrc stays as before.
        bridges = None
        if self._network:
            bridges = tor_bridges.bridge_config()
        self._dir = tempfile.mkdtemp(prefix="myrt_tor_")
        try:
            # the torrc is ASCII: a non-ASCII %TEMP% (Cyrillic profile) -> the 8.3 name of the same directory
            tdir = tor_bridges.torrc_dir(self._dir)
        except TorError:
            self.stop()
            raise
        port = _free_port()
        torrc = os.path.join(tdir, "torrc")
        with open(torrc, "w", encoding="ascii") as f:
            f.write(
                f"DataDirectory {os.path.join(tdir, 'data')}\n"
                "SocksPort 0\n"
                f"ControlPort 127.0.0.1:{port}\n"
                "CookieAuthentication 1\n"
                f"DisableNetwork {0 if self._network else 1}\n"
                f"Log notice file {os.path.join(tdir, 'tor.log')}\n"
            )
            if bridges is not None:
                f.write(bridges.text)
        # no console window for tor.exe (see onion_transport.py).
        self._proc = subprocess.Popen(
            [path, "-f", torrc],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd=bridges.cwd if bridges is not None else None,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if bridges is not None:
            _log.info("tor: bridges enabled (%d)", bridges.count)
        deadline = time.monotonic() + self._timeout
        while True:
            # First check the port with our own socket (closed by with), so as not to create
            # unclosed stem sockets on every failed attempt (ResourceWarning).
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    pass
                check_port_owner(port, self._proc.pid)  # the port from _free_port may be taken
                self._ctl = Controller.from_port(port=port)
                break
            except TorError:
                self.stop()
                raise
            except Exception:
                if self._proc.poll() is not None or time.monotonic() > deadline:
                    self.stop()
                    raise TorError("Tor does not respond on the control port")
                time.sleep(0.25)
        # only SAFECOOKIE with the cookie of our DataDirectory (never NULL by PROTOCOLINFO)
        try:
            authenticate_safecookie(self._ctl, os.path.join(self._dir, "data", COOKIE_FILE),
                                    timeout=max(1.0, deadline - time.monotonic()))
        except TorError:
            self.stop()
            raise
        _log.info("tor: node started")

    def publish(self, ports=None):
        """Create an ADD_ONION service with the key from the master seed. Returns the address without '.onion'.

        ports: {virtual_port: "127.0.0.1:local"}; default {80: "127.0.0.1:1"}.
        The command is sent raw through the Stem controller (stem 1.8 cannot pass the PoW
        arguments): see build_add_onion_command and pow_add_onion_args. The key is discarded
        by tor (Flags=DiscardPK). Errors — TorError without the key or the address.
"""
        if self._ctl is None or self._keys is None:
            raise TorError("node not started")
        import stem
        install_stem_trace_filter()  # the command below carries the key: no TRACE record of it
        ports = ports or {VIRTUAL_PORT: "127.0.0.1:1"}
        key = base64.b64encode(self._keys.onion_expanded_secret).decode("ascii")
        try:
            command = build_add_onion_command(key, ports)
            try:
                reply = self._ctl.msg(command)
            except stem.ControllerError:
                raise TorError("ADD_ONION failed on the control port") from None
        finally:
            key = command = None  # str copies cannot be erased; only the references are dropped
        r =parse_add_onion_response(reply)
        self._service_ids.append(r.service_id)
        expected = self._onion_address[: -len(".onion")]
        if r.service_id != expected:
            raise TorError("service address does not match the one derived from the mnemonic")
        _log.info("tor: service published")
        return r.service_id

    def log_text(self):
        """Text of the tor log (to check that the address is not there)."""
        path = os.path.join(self._dir, "tor.log") if self._dir else None
        if not path or not os.path.exists(path):
            return ""
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()

    def stop(self):
        if self._ctl is not None:
            for sid in self._service_ids:
                try:
                    self._ctl.remove_ephemeral_hidden_service(sid)
                except Exception:
                    pass
            try:
                self._ctl.close()
            except Exception:
                pass
            self._ctl = None
        if self._proc is not None:
            self._proc.kill()
            try:
                self._proc.wait(timeout=30)
            except Exception:
                pass
        if self._dir is not None:
            shutil.rmtree(self._dir, ignore_errors=True)
            self._dir = None
        self._proc = None
        self._service_ids = []
        # The secrets (onion_seed, onion_expanded_secret; ik_seed for
        # DerivedKeys) are bytearrays of derive, erased in place here; then the reference is
        # dropped. The public address stays. A repeated start() needs the seed again.
        if self._keys is not None:
            self._keys.wipe()
        self._keys = None
