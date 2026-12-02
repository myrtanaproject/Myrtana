"""Windows named pipe for the local channel of the window and the core (package D, step 2).

Written anew behind the interface local_ipc.LocalListener / LocalConnection. The old
channel\\windows_pipe.py is not imported and not adapted (plan, section 4.3).
Only the idea was taken from the old code: client SID check and channel restriction.

Protection:
  * the channel DACL — protected (P), with one entry: full access for the current process account.
  * FILE_FLAG_FIRST_PIPE_INSTANCE: if the name is taken, creation fails rather than joining someone else's.
  * PIPE_REJECT_REMOTE_CLIENTS: network connections are rejected.
  * the client SID is determined by impersonation (ImpersonateNamedPipeClient) and checked against the list
    of allowed ones; a foreign client is disconnected, its messages are not read.
  * Handles are not inherited (bInheritHandle = False).

Frame: 4 bytes of length (big-endian) + message; the message length is limited by MAX_MESSAGE.
Errors — LocalIPCError without the channel name and without a SID (only the Win32 code in the text).
The module is importable on any OS; the Win32 calls themselves — only on Windows.
"""

import ctypes
import os
import re
import struct
import threading
from ctypes import POINTER, byref, c_char_p, c_void_p, c_wchar_p, wintypes

import local_ipc as li

NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
PIPE_PREFIX = "\\\\.\\pipe\\"
MAX_MESSAGE = 1 << 20
BUF_SIZE = 65536
_HDR = struct.Struct(">I")

PIPE_ACCESS_DUPLEX = 0x00000003
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
PIPE_TYPE_BYTE = 0x0
PIPE_READMODE_BYTE = 0x0
PIPE_WAIT = 0x0
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
PIPE_UNLIMITED_INSTANCES = 255
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
ERROR_BROKEN_PIPE = 109
ERROR_PIPE_CONNECTED = 535
SECURITY_SQOS_PRESENT = 0x00100000
SECURITY_IMPERSONATION = 0x00020000
SECURITY_IDENTIFICATION = 0x00010000
TOKEN_QUERY = 0x0008
PROCESS_QUERY_LIMITED_INFORMATION = 0x00001000
THREAD_TERMINATE = 0x0001          # the access right CancelSynchronousIo requires
TokenUser = 1
SDDL_REVISION_1 = 1
INVALID_HANDLE = ctypes.c_void_p(-1).value


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("nLength", wintypes.DWORD),
                ("lpSecurityDescriptor", c_void_p),
                ("bInheritHandle", wintypes.BOOL)]


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", c_void_p), ("Attributes", wintypes.DWORD)]


class TOKEN_USER(ctypes.Structure):
    _fields_ = [("User", SID_AND_ATTRIBUTES)]


_api_cache = None


def _api():
    """Win32 functions with argument types. Loaded only on Windows, on first access."""
    global _api_cache
    if _api_cache is not None:
        return _api_cache
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    D = wintypes.DWORD
    B = wintypes.BOOL

    def fn(lib, name, restype, *argtypes):
        f = getattr(lib, name)
        f.restype = restype
        f.argtypes = list(argtypes)
        return f

    class Api:
        pass

    a = Api()
    a.CreateNamedPipeW = fn(k32, "CreateNamedPipeW", c_void_p, c_wchar_p, D, D, D, D, D, D,
                            c_void_p)
    a.ConnectNamedPipe = fn(k32, "ConnectNamedPipe", B, c_void_p, c_void_p)
    a.DisconnectNamedPipe = fn(k32, "DisconnectNamedPipe", B, c_void_p)
    a.WaitNamedPipeW = fn(k32, "WaitNamedPipeW", B, c_wchar_p, D)
    a.CreateFileW = fn(k32, "CreateFileW", c_void_p, c_wchar_p, D, D, c_void_p, D, D, c_void_p)
    a.ReadFile = fn(k32, "ReadFile", B, c_void_p, c_void_p, D, POINTER(D), c_void_p)
    a.WriteFile = fn(k32, "WriteFile", B, c_void_p, c_char_p, D, POINTER(D), c_void_p)
    a.CloseHandle = fn(k32, "CloseHandle", B, c_void_p)
    a.GetCurrentProcess = fn(k32, "GetCurrentProcess", c_void_p)
    a.GetCurrentThread = fn(k32, "GetCurrentThread", c_void_p)
    a.LocalFree = fn(k32, "LocalFree", c_void_p, c_void_p)
    a.OpenProcessToken = fn(adv, "OpenProcessToken", B, c_void_p, D, POINTER(c_void_p))
    a.OpenThreadToken = fn(adv, "OpenThreadToken", B, c_void_p, D, B, POINTER(c_void_p))
    a.GetTokenInformation = fn(adv, "GetTokenInformation", B, c_void_p, D, c_void_p, D,
                               POINTER(D))
    a.ConvertSidToStringSidW = fn(adv, "ConvertSidToStringSidW", B, c_void_p,
                                  POINTER(c_void_p))
    a.ConvertStringSecurityDescriptorToSecurityDescriptorW = fn(
        adv, "ConvertStringSecurityDescriptorToSecurityDescriptorW", B, c_wchar_p, D,
        POINTER(c_void_p), POINTER(D))
    a.ImpersonateNamedPipeClient = fn(adv, "ImpersonateNamedPipeClient", B, c_void_p)
    a.RevertToSelf = fn(adv, "RevertToSelf", B)
    a.GetNamedPipeServerProcessId = fn(k32, "GetNamedPipeServerProcessId", B, c_void_p,
                                       POINTER(D))
    a.OpenProcess = fn(k32, "OpenProcess", c_void_p, D, B, D)
    a.OpenThread = fn(k32, "OpenThread", c_void_p, D, B, D)
    a.CancelSynchronousIo = fn(k32, "CancelSynchronousIo", B, c_void_p)
    _api_cache = a
    return a


def _win_error(what):
    # Only the operation name and the Win32 code: without the channel name and SID.
    return li.LocalIPCError("%s (Win32 code %d)" % (what, ctypes.get_last_error()))


def _check_name(name):
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise li.LocalIPCError("invalid channel name")


def _sid_to_string(api, psid):
    out = c_void_p()
    if not api.ConvertSidToStringSidW(psid, byref(out)):
        raise _win_error("SID conversion")
    try:
        return ctypes.wstring_at(out.value)
    finally:
        api.LocalFree(out)


def _token_user_sid(api, token):
    need = wintypes.DWORD(0)
    api.GetTokenInformation(token, TokenUser, None, 0, byref(need))
    if need.value == 0:
        raise _win_error("user information size")
    buf = ctypes.create_string_buffer(need.value)
    if not api.GetTokenInformation(token, TokenUser, buf, need.value, byref(need)):
        raise _win_error("user information")
    tu = TOKEN_USER.from_buffer(buf)
    return _sid_to_string(api, tu.User.Sid)


def current_user_sid():
    """SID of the current process account as a string (S-1-…)."""
    api = _api()
    tok = c_void_p()
    if not api.OpenProcessToken(api.GetCurrentProcess(), TOKEN_QUERY, byref(tok)):
        raise _win_error("process token")
    try:
        return _token_user_sid(api, tok)
    finally:
        api.CloseHandle(tok)


def _client_sid(api, handle):
    """SID of the channel client: impersonation, reading the thread token, return to self — always."""
    if not api.ImpersonateNamedPipeClient(handle):
        raise _win_error("client impersonation")
    try:
        tok = c_void_p()
        if not api.OpenThreadToken(api.GetCurrentThread(), TOKEN_QUERY, False, byref(tok)):
            raise _win_error("client token")
        try:
            return _token_user_sid(api, tok)
        finally:
            api.CloseHandle(tok)
    finally:
        if not api.RevertToSelf():
            # The thread stays with the client's rights: continuing is not allowed in any form.
            os._exit(70)


class WindowsPipeConnection(li.LocalConnection):
    """One connection: messages with a 4-byte length. server=True — the server end."""

    def __init__(self, handle, peer_sid=None, server=False):
        self._h = handle
        self._peer = peer_sid
        self._server = server
        self._server_pid = None
        self._aborted = False
        self._reader_tid = None     # native id of the thread blocked in ReadFile, if any

    def peer_sid(self):
        return self._peer

    def server_pid(self):
        """Client end: the process identifier of the channel server read at connect time; None on
        the server end."""
        return self._server_pid

    def _read_exact(self, n):
        api = _api()
        out = bytearray()
        self._reader_tid = threading.get_native_id()
        try:
            while len(out) < n:
                if self._aborted:
                    raise li.LocalIPCError("connection aborted")
                want = n - len(out)
                chunk = ctypes.create_string_buffer(want)
                got = wintypes.DWORD(0)
                if not api.ReadFile(self._h, ctypes.cast(chunk, c_void_p), want, byref(got),
                                    None):
                    if self._aborted:
                        raise li.LocalIPCError("connection aborted")
                    if ctypes.get_last_error() == ERROR_BROKEN_PIPE:
                        raise li.LocalIPCError("connection closed")
                    raise _win_error("channel read")
                if got.value == 0:
                    raise li.LocalIPCError("connection closed")
                out += chunk.raw[: got.value]
            return bytes(out)
        finally:
            self._reader_tid = None

    def abort(self):
        """L9: unblock a read waiting in another thread (CancelSynchronousIo on that thread); later
        reads fail with LocalIPCError. The handle stays open: close() is still called by the owner.
        A read that has not yet entered ReadFile may be missed: the caller repeats abort()."""
        self._aborted = True
        tid = self._reader_tid
        if tid is None or self._h is None:
            return
        api = _api()
        th = api.OpenThread(THREAD_TERMINATE, False, tid)
        if not th:
            return
        try:
            api.CancelSynchronousIo(th)
        finally:
            api.CloseHandle(th)

    def recv_bytes(self) -> bytes:
        (n,) = _HDR.unpack(self._read_exact(_HDR.size))
        if n > MAX_MESSAGE:
            raise li.LocalIPCError("message exceeds the limit")
        return self._read_exact(n)

    def send_bytes(self, data: bytes) -> None:
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("data must be bytes")
        if len(data) > MAX_MESSAGE:
            raise li.LocalIPCError("message exceeds the limit")
        api = _api()
        frame = _HDR.pack(len(data)) + bytes(data)
        off = 0
        while off < len(frame):
            part = frame[off:]
            written = wintypes.DWORD(0)
            if not api.WriteFile(self._h, part, len(part), byref(written), None):
                raise _win_error("channel write")
            if written.value == 0:
                raise li.LocalIPCError("channel write made no progress")
            off += written.value

    def close(self) -> None:
        h, self._h = self._h, None
        if h is None:
            return
        api = _api()
        if self._server:
            api.DisconnectNamedPipe(h)
        api.CloseHandle(h)


class WindowsPipeListener(li.LocalListener):
    """Receiver: one waiting channel instance; accept() hands over a client with an allowed SID."""

    def __init__(self, name, allowed_sids=None):
        _check_name(name)
        self._path = PIPE_PREFIX + name
        self._own = current_user_sid()
        self._allowed = set(li.check_sids(allowed_sids)) if allowed_sids is not None \
            else {self._own}
        self._lock = threading.Lock()
        self._closed = False
        self._pending = self._create(first=True)

    def _create(self, first):
        api = _api()
        # DACL: the process account and each SID from the role list. The list is checked by format,
        # so only S-1-… values get into the SDDL string.
        sids = [self._own] + sorted(s for s in self._allowed if s != self._own)
        sddl = "D:P" + "".join("(A;;GA;;;%s)" % s for s in sids)
        psd = c_void_p()
        size = wintypes.DWORD(0)
        if not api.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, SDDL_REVISION_1, byref(psd), byref(size)):
            raise _win_error("channel security descriptor")
        try:
            sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), psd, False)
            mode = PIPE_ACCESS_DUPLEX | (FILE_FLAG_FIRST_PIPE_INSTANCE if first else 0)
            pipe_mode = (PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT
                         | PIPE_REJECT_REMOTE_CLIENTS)
            h = api.CreateNamedPipeW(self._path, mode, pipe_mode, PIPE_UNLIMITED_INSTANCES,
                                     BUF_SIZE, BUF_SIZE, 0, byref(sa))
        finally:
            api.LocalFree(psd)
        if h in (None, INVALID_HANDLE):
            raise _win_error("channel creation")
        return h

    def accept(self):
        api = _api()
        while True:
            with self._lock:
                if self._closed:
                    raise li.LocalIPCError("channel closed")
                h, self._pending = self._pending, None
            if h is None:
                raise li.LocalIPCError("channel is not ready to receive")
            if not api.ConnectNamedPipe(h, None) and \
                    ctypes.get_last_error() != ERROR_PIPE_CONNECTED:
                err = ctypes.get_last_error()
                api.CloseHandle(h)
                if self._closed:
                    raise li.LocalIPCError("channel closed")
                raise li.LocalIPCError("waiting for a client (Win32 code %d)" % err)
            with self._lock:
                if self._closed:
                    api.DisconnectNamedPipe(h)
                    api.CloseHandle(h)
                    raise li.LocalIPCError("channel closed")
                try:
                    self._pending = self._create(first=False)
                except li.LocalIPCError:
                    api.DisconnectNamedPipe(h)
                    api.CloseHandle(h)
                    raise
            try:
                sid = _client_sid(api, h)
            except li.LocalIPCError:
                sid = None
            if sid is None or sid not in self._allowed:
                # A foreign or unknown client: disconnect, messages are not read.
                api.DisconnectNamedPipe(h)
                api.CloseHandle(h)
                continue
            return WindowsPipeConnection(h, peer_sid=sid, server=True)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        # Wake a possibly waiting accept: a short connection to the current instance.
        api = _api()
        poke = api.CreateFileW(self._path, GENERIC_READ | GENERIC_WRITE, 0, None,
                               OPEN_EXISTING, 0, None)
        if poke not in (None, INVALID_HANDLE):
            api.CloseHandle(poke)
        with self._lock:
            h, self._pending = self._pending, None
        if h is not None:
            api.DisconnectNamedPipe(h)
            api.CloseHandle(h)


def _server_pid(api, handle):
    """Process identifier of the channel server (GetNamedPipeServerProcessId). If it cannot be read —
    refusal (closed mode)."""
    pid = wintypes.DWORD(0)
    if not api.GetNamedPipeServerProcessId(handle, byref(pid)):
        raise _win_error("channel server process identifier")
    return pid.value


def _server_sid(api, handle, pid=None):
    """SID of the owner of the process holding the channel: the server process identifier from the channel,
    then its token. If it cannot be read — refusal (closed mode)."""
    if pid is None:
        pid = _server_pid(api, handle)
    proc = api.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not proc:
        raise _win_error("channel server process")
    try:
        tok = c_void_p()
        if not api.OpenProcessToken(proc, TOKEN_QUERY, byref(tok)):
            raise _win_error("channel server token")
        try:
            return _token_user_sid(api, tok)
        finally:
            api.CloseHandle(tok)
    finally:
        api.CloseHandle(proc)


def connect(name, timeout_ms=5000, allowed_server_sids=None):
    """Client connection to the channel.

    allowed_server_sids — list of SIDs allowed to own the channel server (the server role).
    None — only the account of the current process. A server with a foreign SID — refusal, the connection is closed.
"""
    _check_name(name)
    sids = set(li.check_sids(allowed_server_sids)) if allowed_server_sids is not None         else {current_user_sid()}
    api = _api()
    path = PIPE_PREFIX + name
    api.WaitNamedPipeW(path, timeout_ms)
    # Identification level: the server can learn the client's SID but cannot act on its behalf.
    flags = SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION
    h = api.CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, flags, None)
    if h in (None, INVALID_HANDLE):
        raise _win_error("connection to the channel")
    try:
        server_pid = _server_pid(api, h)
        server = _server_sid(api, h, server_pid)
    except li.LocalIPCError:
        api.CloseHandle(h)
        raise
    if server not in sids:
        api.CloseHandle(h)
        raise li.LocalIPCError("channel server is not in the list of allowed SIDs")
    conn = WindowsPipeConnection(h, server=False)
    # L8: the server process identifier, so that a caller that started the server itself can
    # check that the channel is held by that process and not by another process of the same user.
    conn._server_pid = server_pid
    return conn
