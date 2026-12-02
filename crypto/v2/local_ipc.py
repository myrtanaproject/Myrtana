"""Local channel of the window and the core: a transport interface without OS binding (package D, step 2).

The interface does not depend on the OS; differences are only in the implementation:
  * Windows — named pipe: local_ipc_win.py, written anew behind this interface. The old
    channel\\windows_pipe.py is not imported and not adapted.
  * Linux and macOS — domain socket. Moved to a separate package.

The module does not work with storage. Accesses to node storage go through the owning thread
(onion_transport.OnionListener.run_owner), as elsewhere in the project.
"""

import os
import re
import sys
from abc import ABC, abstractmethod

NOT_IMPLEMENTED_TEXT = "not implemented in package D"


class LocalIPCError(Exception):
    """Local channel error or missing platform implementation. Text without secrets."""


class LocalConnection(ABC):
    """One local channel connection: whole messages, bytes."""

    @abstractmethod
    def recv_bytes(self) -> bytes:
        ...

    @abstractmethod
    def send_bytes(self, data: bytes) -> None:
        ...

    @abstractmethod
    def peer_sid(self):
        """Client identifier, if the platform knows it; otherwise None."""

    @abstractmethod
    def close(self) -> None:
        ...


class LocalListener(ABC):
    """Receiver of the local channel: accept() returns a LocalConnection."""

    @abstractmethod
    def accept(self) -> LocalConnection:
        ...

    @abstractmethod
    def close(self) -> None:
        ...


ROLE_WINDOW = "window"
ROLE_CORE = "core"
ROLE_CHANNEL = "channel"
ROLES = (ROLE_WINDOW, ROLE_CORE, ROLE_CHANNEL)

# Environment variable with the list of allowed SIDs of the role: MYRTANA_SIDS_WINDOW, MYRTANA_SIDS_CORE,
# MYRTANA_SIDS_CHANNEL. The value is SIDs separated by commas. SIDs are not written to files.
SIDS_ENV_PREFIX = "MYRTANA_SIDS_"
_SID_RE = re.compile(r"^S-1-[0-9]+(-[0-9]+)*$")


def check_role(role: str) -> str:
    """Check the role name. Error — without the role value in the text."""
    if role not in ROLES:
        raise LocalIPCError("unknown channel role")
    return role


def allowed_sids_from_env(role: str, environ=None):
    """Allowed SIDs of the role from the environment. None — the variable is not set (the process account is used).

    An invalid SID — LocalIPCError without its text (the value does not go into logs).
"""
    check_role(role)
    env = os.environ if environ is None else environ
    raw = env.get(SIDS_ENV_PREFIX + role.upper())
    if raw is None or raw.strip() == "":
        return None
    sids = [s.strip() for s in raw.split(",") if s.strip()]
    if not sids:
        raise LocalIPCError("empty SID list in %s%s" % (SIDS_ENV_PREFIX, role.upper()))
    for s in sids:
        if not _SID_RE.match(s):
            raise LocalIPCError("invalid SID in %s%s" % (SIDS_ENV_PREFIX, role.upper()))
    return sids


def check_sids(sids):
    """List of allowed SIDs: a non-empty list or tuple of strings of the form S-1-…; otherwise LocalIPCError."""
    if isinstance(sids, (str, bytes)) or not isinstance(sids, (list, tuple, set, frozenset)) or not sids:
        raise LocalIPCError("the list of allowed SIDs must be a non-empty list, tuple or set")
    for s in sids:
        if not isinstance(s, str) or not _SID_RE.match(s):
            raise LocalIPCError("invalid SID in the list of allowed SIDs")
    return list(sids)


def _unavailable(platform_label: str, detail: str) -> LocalIPCError:
    return LocalIPCError("local channel (%s): %s — %s" % (platform_label, NOT_IMPLEMENTED_TEXT,
                                                           detail))


def connect_client(name: str, role: str, platform: str | None = None,
                   allowed_server_sids=None) -> LocalConnection:
    """Client connection to the channel of the same platform (Windows — named pipe).

    role — the role of the channel SERVER (window, core, channel). The owner of the server must be in the list
    of this role: allowed_server_sids (parameter) or the variable MYRTANA_SIDS_<ROLE>; if neither — the
    process account. A server with another SID — refusal, the connection is closed.
"""
    check_role(role)
    sids = check_sids(allowed_server_sids) if allowed_server_sids is not None \
        else allowed_sids_from_env(role)
    p = sys.platform if platform is None else platform
    if p == "win32":
        import local_ipc_win
        return local_ipc_win.connect(name, allowed_server_sids=sids)
    if p.startswith("linux") or p == "darwin":
        raise _unavailable("domain socket", "moved to a separate package")
    raise _unavailable("platform %s" % p, "unknown platform")


def open_listener(name: str, role: str, platform: str | None = None,
                  allowed_sids=None) -> LocalListener:
    """Create a receiver of role `role` for the current platform (or for `platform` in tests).

    Allowed SIDs: `allowed_sids` (parameter) or the role's environment variable; if neither —
    the account of the current process.
    Windows — named pipe (local_ipc_win, written anew; channel\\ is not used).
    Linux and macOS — a stub: the domain socket is moved to a separate package.
    `name` does not get into error texts (so that it does not leak into logs).
"""
    check_role(role)
    p = sys.platform if platform is None else platform
    if p == "win32":
        import local_ipc_win
        sids = check_sids(allowed_sids) if allowed_sids is not None \
            else allowed_sids_from_env(role)
        return local_ipc_win.WindowsPipeListener(name, allowed_sids=sids)
    if p.startswith("linux") or p == "darwin":
        raise _unavailable("domain socket", "moved to a separate package")
    raise _unavailable("platform %s" % p, "unknown platform")
