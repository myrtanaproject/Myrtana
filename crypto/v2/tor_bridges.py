"""Tor bridges (obfs4) for class B: reading the environment variables and the torrc lines.

Variables (set by the owner; the values do not get into code, logs or exceptions):
  * MYRTANA_BRIDGES     — bridge lines separated by ';' or a line break;
  * MYRTANA_OBFS4_PATH  — path to the executable of the obfs4 client
                          (obfs4proxy, lyrebird.exe — the name does not matter).

If MYRTANA_BRIDGES is not set (or is empty), bridge_config() returns None,
and the torrc of TorNode / SocksTor remains as before.

Tor splits the ClientTransportPlugin value by spaces, so a path with spaces
(for example, '...\\Tor Browser\\...') is passed as follows:
  1) on Windows — the 8.3 short name (GetShortPathNameW), if it has no spaces;
  2) otherwise — tor is started with the working directory = the file's directory, and only
     the file name is written into the torrc.
"""

import os
import re
import sys

from tor_control import TorError

__all__ = ["ENV_BRIDGES", "ENV_OBFS4_PATH", "BridgeConfig", "bridge_config",
           "bridges_requested", "parse_bridges", "scrub_log"]

ENV_BRIDGES = "MYRTANA_BRIDGES"
ENV_OBFS4_PATH = "MYRTANA_OBFS4_PATH"

# Allowed characters of a bridge line and a path in the torrc: printable ASCII without '#' and '"'
# ('#' in torrc starts a comment, '"' is the quote of the value).
_SAFE_RE = re.compile(r'^[\x21-\x7e]+(?: [\x21-\x7e]+)*$')
_BAD_CHARS = ('#', '"')
_BRIDGE_PREFIX_RE = re.compile(r'^bridge(?:\s+|$)', re.IGNORECASE)


class BridgeConfig:
    """text — torrc lines (ending with '\\n'); cwd — the working directory of tor, or None."""

    __slots__ = ("text", "cwd", "count", "bridges")

    def __init__(self, text, cwd, bridges):
        self.text = text
        self.cwd = cwd
        self.bridges = tuple(bridges)  # only in memory: for scrub_log
        self.count = len(self.bridges)

    def __repr__(self):  # without bridge values and paths
        return "BridgeConfig(bridges=%d, cwd=%s)" % (self.count, "set" if self.cwd else "None")


def _short_name(path):
    """For messages: only '…\\<file name>' (without the user's directory)."""
    return "…\\" + os.path.basename(path.rstrip("\\/")) if path else "…"


def bridges_requested():
    """True if MYRTANA_BRIDGES is set and not empty."""
    return bool(parse_bridges(os.environ.get(ENV_BRIDGES, "")))


def parse_bridges(raw):
    """Variable string -> list of bridge lines without the 'Bridge ' prefix.

    Separators are ';' and the line break; empty parts are skipped.
    Error (TorError) — without the string value, only its number.
"""
    if not raw:
        return []
    out = []
    parts = re.split(r'[;\r\n]+', raw)
    n = 0
    for part in parts:
        line = " ".join(part.split())  # collapse spaces/tabs
        if not line:
            continue
        n += 1
        line = _BRIDGE_PREFIX_RE.sub("", line, count=1)
        if not line:
            raise TorError("%s: line No. %d is empty after the Bridge prefix" % (ENV_BRIDGES, n))
        if not _SAFE_RE.match(line) or any(c in line for c in _BAD_CHARS):
            raise TorError("%s: bridge line No. %d contains invalid characters" % (ENV_BRIDGES, n))
        out.append(line)
    return out


def _win_short_path(path):
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes
        fn = ctypes.windll.kernel32.GetShortPathNameW
        fn.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
        fn.restype = wintypes.DWORD
        size = fn(path, None, 0)
        if not size:
            return None
        buf = ctypes.create_unicode_buffer(size)
        if not fn(path, buf, size):
            return None
        return buf.value
    except Exception:
        return None


def _torrc_token_ok(s):
    return bool(s) and " " not in s and _SAFE_RE.match(s) is not None \
        and not any(c in s for c in _BAD_CHARS)


def torrc_dir(path):
    """A directory path for DataDirectory / Log / -f in the torrc (the torrc is written in ASCII).

    Tor on Windows opens files through the ANSI API, so a path with non-ASCII characters
    (a Cyrillic user name in %TEMP%) cannot be passed reliably either in the torrc or on the
    command line. ASCII paths are returned unchanged (spaces are allowed, as before); otherwise
    the 8.3 short name of the same directory (GetShortPathNameW) is used: the directory and its
    ACL stay the same. If there is no short ASCII name — TorError without the path.
"""
    full = os.path.abspath(path)

    def ok(s):
        return bool(s) and _SAFE_RE.match(s) is not None and not any(c in s for c in _BAD_CHARS)

    if ok(full):
        return full
    short = _win_short_path(full)
    if short and ok(short):
        return short
    raise TorError("the temporary directory for tor has non-ASCII characters in its path and "
                   "no 8.3 short name (%s): set TEMP/TMP to a directory with an ASCII path"
                   % _short_name(full))


def _plugin_exec(path):
    """Path to the obfs4 client -> (value for 'exec', cwd or None)."""
    full = os.path.abspath(path)
    if _torrc_token_ok(full):
        return full, None
    short = _win_short_path(full)
    if short and _torrc_token_ok(short):
        return short, None
    name = os.path.basename(full)
    rel = name if sys.platform == "win32" else "./" + name
    if _torrc_token_ok(rel):
        return rel, os.path.dirname(full)
    raise TorError("%s: the path to the obfs4 client cannot be written to the torrc (%s): "
                   "rename the file without spaces and non-ASCII characters"
                   % (ENV_OBFS4_PATH, _short_name(full)))


def bridge_config():
    """None if no bridges are set. Otherwise BridgeConfig. Errors — TorError without values."""
    bridges = parse_bridges(os.environ.get(ENV_BRIDGES, ""))
    if not bridges:
        return None
    path = os.environ.get(ENV_OBFS4_PATH, "").strip().strip('"')
    if not path:
        raise TorError("%s is set, but %s is not: give the path to the obfs4 client"
                       % (ENV_BRIDGES, ENV_OBFS4_PATH))
    if not os.path.isfile(path):
        raise TorError("%s points to a file that does not exist (%s)"
                       % (ENV_OBFS4_PATH, _short_name(path)))
    exec_value, cwd = _plugin_exec(path)
    lines = ["UseBridges 1", "ClientTransportPlugin obfs4 exec " + exec_value]
    lines.extend("Bridge " + b for b in bridges)
    return BridgeConfig("\n".join(lines) + "\n", cwd, bridges)


# --- cleaning the tor log (for log_text with bridges) ----------------------------
_IPV4_RE = re.compile(r'\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b')
_IPV6_RE = re.compile(r'\[[0-9A-Fa-f:]{2,}\](?::\d+)?')
_FP_RE = re.compile(r'\$?\b[0-9A-Fa-f]{40}\b(?:[~=][A-Za-z0-9]+)?')
_ONION_RE = re.compile(r'\b[a-z2-7]{16,56}\.onion\b', re.IGNORECASE)
_CERT_RE = re.compile(r'\b(cert|iat-mode)=\S+')


def scrub_log(text, bridges=None):
    """Remove from the tor log the bridge lines, fingerprints, IP addresses and .onion names."""
    for b in bridges or ():
        for token in b.split():
            if len(token) >= 8:
                text = text.replace(token, "[bridge]")
    text = _FP_RE.sub("[fp]", text)
    text = _ONION_RE.sub("[onion]", text)
    text = _CERT_RE.sub(r"\1=[x]", text)
    text = _IPV6_RE.sub("[addr]", text)
    text = _IPV4_RE.sub("[addr]", text)
    return text
