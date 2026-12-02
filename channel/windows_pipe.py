"""Windows transport of the window/core channel (stage 0, step B).

Win32 named pipe via ctypes (standard library only).
Implements the Listener / Connection interfaces from channel.server.

Protection:
- The DACL of the window pipe (colony) is built from SDDL and contains exactly two SIDs: the window account (W) and
  the channel process account (H, myrtana-chan; variant B).
  Flag P (protected) - inherited entries are not added. The same DACL is also used by the
  CHANNEL_UNAVAILABLE refusal in the core (manager._Refuser): the core account (C) is not in it.
- DACL of the service pipe (colony-ctl, build_ctl_sddl): the core (C) is the server, the channel process
  (H) is a client only, without the right to create instances.
- The window is given only data read and write (FILE_GENERIC_READ | FILE_WRITE_DATA).
  FILE_GENERIC_WRITE is deliberately NOT given to the window: it includes FILE_APPEND_DATA,
  and for pipes this is the same bit as FILE_CREATE_PIPE_INSTANCE - the right to create
  its own pipe instances (server spoofing). So the client must open the pipe
  with GENERIC_READ | FILE_WRITE_DATA access (see connect_client), not GENERIC_WRITE.
- The pipe server (H for colony, C for colony-ctl) is given FILE_GENERIC_READ |
  FILE_GENERIC_WRITE: without FILE_CREATE_PIPE_INSTANCE it could not create the second and
  further instances of its own pipe. The constant names (CORE_ACCESS) are historical:
  this is the pipe server mask.
- The first instance is created with FILE_FLAG_FIRST_PIPE_INSTANCE: if the name is already taken
  by a foreign process, creation fails instead of joining the foreign pipe.
- PIPE_REJECT_REMOTE_CLIENTS: network connections are rejected.
- Pipe and event handles are not inherited by child processes
  (bInheritHandle = False); for pipes this is checked with the system right after creation.
- Reads and writes of the server end are time-bounded: a client that is silent or
  does not read the answer does not hold the server thread forever.
- The client SID is determined by impersonation (ImpersonateNamedPipeClient) and checked
  by the server against the allowed list - a second check, independent of the DACL.
  Impersonation runs in a separate one-shot thread per connection:
  the server thread never runs on behalf of the client.

The module can be imported on any OS; an error is raised only when creating objects outside Windows.
"""

import ctypes
import logging
import re
import sys
import threading
import time
from ctypes import POINTER, byref, c_int, c_uint32, c_void_p, c_wchar_p

from .server import Connection, Listener, ListenerClosed

log = logging.getLogger("channel.windows_pipe")

# "We never log on behalf of the client." The SID check thread, while it impersonates the
# client (ImpersonateNamedPipeClient succeeded, revert failed), is marked here; the module's
# log filter drops all records of such a thread - both when closing a leaked connection
# (_before_close, _close_handle, _after_close) and anywhere else. The mark is a property of
# the thread; the SID check thread is one-shot, and the mark goes away with it.
_impersonation = threading.local()


class _NoLogUnderClientToken(logging.Filter):
    def filter(self, record) -> bool:
        return not getattr(_impersonation, "active", False)


log.addFilter(_NoLogUnderClientToken())

DEFAULT_PIPE_NAME = r"\\.\pipe\colony"
# Service pipe (channel in a separate process): the server is the core; clients are
# the core (core_ctl: STOP, RESET_LIMIT) and the channel process (only HELLO, then the core's PING/STOP).
CTL_PIPE_NAME = r"\\.\pipe\colony-ctl"    # HELLO, PING, STOP, RESET_LIMIT
PIPE_PREFIX = "\\\\.\\pipe\\"

# --- Access rights -------------------------------------------------------------------

FILE_READ_DATA = 0x0001
FILE_WRITE_DATA = 0x0002
FILE_CREATE_PIPE_INSTANCE = 0x0004  # also FILE_APPEND_DATA
FILE_GENERIC_READ = 0x00120089
FILE_GENERIC_WRITE = 0x00120116
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000

WINDOW_ACCESS = FILE_GENERIC_READ | FILE_WRITE_DATA  # 0x12008B: data read and write (client)
CORE_ACCESS = FILE_GENERIC_READ | FILE_GENERIC_WRITE  # 0x12019F: plus instance creation (server)
CLIENT_ACCESS = WINDOW_ACCESS  # client of any pipe: the window in colony, the channel process in colony-ctl
SERVER_ACCESS = CORE_ACCESS    # pipe server: H in colony, C in colony-ctl
CLIENT_DESIRED_ACCESS = GENERIC_READ | FILE_WRITE_DATA

_SID_RE = re.compile(r"S-1-\d{1,15}(?:-\d{1,10}){1,15}")

# Broad groups and service SIDs that do not belong in the pipe DACL.
FORBIDDEN_SIDS = frozenset({
    "S-1-0-0",        # Nobody
    "S-1-1-0",        # Everyone
    "S-1-2-0",        # Local
    "S-1-2-1",        # Console Logon
    "S-1-3-0",        # Creator Owner
    "S-1-3-1",        # Creator Group
    "S-1-3-4",        # Owner Rights
    "S-1-5-2",        # Network
    "S-1-5-4",        # Interactive
    "S-1-5-6",        # Service
    "S-1-5-7",        # Anonymous
    "S-1-5-11",       # Authenticated Users
    "S-1-5-13",       # Terminal Server Users
    "S-1-5-32-544",   # Administrators
    "S-1-5-32-545",   # Users
    "S-1-5-32-546",   # Guests
    "S-1-5-32-547",   # Power Users
    "S-1-15-2-1",     # All Application Packages
})


def clean_sid(value):
    """SID string in canonical form or None if the value is empty or does not look like a SID."""
    if not isinstance(value, str):
        return None
    value = value.strip().upper()
    if not value or not _SID_RE.fullmatch(value):
        return None
    return value


def _checked_sid(value, role: str) -> str:
    sid = clean_sid(value)
    if sid is None:
        raise ValueError(f"account SID ({role}) is empty or malformed: {value!r}")
    if sid in FORBIDDEN_SIDS:
        raise ValueError(f"account SID ({role}) is a shared group, forbidden in the pipe DACL: {sid}")
    return sid


def build_sddl(window_sid: str, chan_sid: str) -> str:
    """SDDL string of the window pipe DACL (colony). Pure function, no Windows API.

    Exactly two allow entries: window W (data read/write) and pipe server H -
    the channel process account (read/write + instance creation). The core account is not here
    (variant B). Only numeric SIDs (S-1-...) are accepted, SDDL aliases like
    WD/BA and shared groups are rejected.
    """
    window = _checked_sid(window_sid, "window")
    chan = _checked_sid(chan_sid, "channel")
    if window == chan:
        raise ValueError("window SID and channel SID are equal: the accounts must differ")
    return f"D:P(A;;{CLIENT_ACCESS:#x};;;{window})(A;;{SERVER_ACCESS:#x};;;{chan})"


def build_ctl_sddl(core_sid: str, chan_sid: str) -> str:
    """SDDL string of the colony-ctl service pipe DACL (variant B). Pure function.

    Exactly two allow entries: core C is the server (read/write + instance creation,
    as now) and channel process H is a client only (data read/write, 0x12008b): H cannot
    create its own colony-ctl instance and spoof the core. Which commands H may
    send (only HELLO) is decided by the manager by the client SID, not by the DACL.
    """
    core = _checked_sid(core_sid, "core")
    chan = _checked_sid(chan_sid, "channel")
    if core == chan:
        raise ValueError("core SID and channel SID are equal: the accounts must differ")
    return f"D:P(A;;{SERVER_ACCESS:#x};;;{core})(A;;{CLIENT_ACCESS:#x};;;{chan})"


def check_three_sids(window_sid: str, core_sid: str, chan_sid: str) -> tuple:
    """Check the window, core and channel SIDs: each is valid for a DACL, all three differ.

    Returns (window, core, channel) in canonical form. Failure raises ValueError with the role.
    """
    window = _checked_sid(window_sid, "window")
    core = _checked_sid(core_sid, "core")
    chan = _checked_sid(chan_sid, "channel")
    if window == core:
        raise ValueError("window SID and core SID are equal: the accounts must differ")
    if window == chan:
        raise ValueError("window SID and channel SID are equal: the accounts must differ")
    if core == chan:
        raise ValueError("core SID and channel SID are equal: the accounts must differ")
    return window, core, chan


def build_core_sddl(core_sid: str) -> str:
    """SDDL string of the DACL of a pipe available only to the core account (colony-ctl on a single account).

    Exactly one allow entry: the core (read/write + instance creation).
    The SID rules are the same as in build_sddl. Needed when the channel process runs under
    the core account (single account: tests and the former stage 0 mode); in variant B the service
    pipe is built by build_ctl_sddl.
    """
    core = _checked_sid(core_sid, "core")
    return f"D:P(A;;{CORE_ACCESS:#x};;;{core})"


# --- Win32 via ctypes ----------------------------------------------------------------

DWORD = c_uint32
BOOL = c_int
HANDLE = c_void_p
INVALID_HANDLE_VALUE = c_void_p(-1).value

PIPE_ACCESS_DUPLEX = 0x00000003
FILE_FLAG_OVERLAPPED = 0x40000000
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
PIPE_TYPE_BYTE = 0x00000000
PIPE_READMODE_BYTE = 0x00000000
PIPE_WAIT = 0x00000000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
PIPE_UNLIMITED_INSTANCES = 255
PIPE_BUFFER_BYTES = 64 * 1024

OPEN_EXISTING = 3
SECURITY_SQOS_PRESENT = 0x00100000
SECURITY_IDENTIFICATION = 0x00010000

ERROR_ACCESS_DENIED = 5
ERROR_BROKEN_PIPE = 109
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_PIPE_BUSY = 231
ERROR_NO_DATA = 232
ERROR_PIPE_NOT_CONNECTED = 233
ERROR_PIPE_CONNECTED = 535
ERROR_OPERATION_ABORTED = 995
ERROR_NOT_FOUND = 1168  # CancelIoEx / CancelSynchronousIo: there was nothing to cancel
THREAD_TERMINATE = 0x0001  # right required by CancelSynchronousIo
WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102
INFINITE = 0xFFFFFFFF
# Read timeout of the server end, ms. The client end (window)
# has no timeout by default.
DEFAULT_READ_TIMEOUT_MS = 30000
# Write timeout of the server end, ms: for the whole send_bytes call.
# A write stalls only if the client does not read the answer.
# The client end has no timeout by default.
DEFAULT_WRITE_TIMEOUT_MS = 5000
_IO_TIMED_OUT = -1  # internal _io code: the operation was cancelled by timeout
# Limit for waiting on overlapped I/O; on expiry - cancel and count a leak.
# This is the limit for waiting for an already cancelled operation (CancelIoEx) to complete: earlier
# GetOverlappedResult(..., TRUE) was used here without a limit. Cancellation of pipe I/O is usually
# confirmed within microseconds; 5 s is a large margin for a loaded system, of the order of
# DEFAULT_WRITE_TIMEOUT_MS and more than PEER_SID_CANCEL_WAIT_S. If not confirmed, the operation
# is considered leaked: the handle, event, buffer and OVERLAPPED are not freed until
# the system completes the operation, and the leak counter grows.
IO_WAIT_TIMEOUT_S = 5.0
# Step of repeated cancellation within IO_WAIT_TIMEOUT_S, s (like PEER_SID_CANCEL_RETRY_S).
IO_CANCEL_RETRY_S = 0.05
# Limit for waiting for client data; on expiry the connection is closed normally
# without counting a leak; the same scale as CTL_IDLE_TIMEOUT_S. Applies only
# to the client end (ClientConnection) and only when read_timeout_ms = None: an explicit
# read timeout (set_read_timeout, DEFAULT_READ_TIMEOUT_MS on the server) takes precedence.
CLIENT_DATA_WAIT_S = 60.0
ERROR_IO_INCOMPLETE = 996  # GetOverlappedResult(..., FALSE): the operation is not finished yet
HANDLE_FLAG_INHERIT = 0x00000001
INHERIT_HANDLE = 0  # bInheritHandle = False: pipe handles are not passed to child processes
ERROR_IO_PENDING = 997

_CLOSED_ERRORS = frozenset({ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED, ERROR_OPERATION_ABORTED})

WAIT_OBJECT_0 = 0
INFINITE = 0xFFFFFFFF

TOKEN_QUERY = 0x0008
TOKEN_USER_CLASS = 1  # TokenUser
SDDL_REVISION_1 = 1
SE_KERNEL_OBJECT = 6
DACL_SECURITY_INFORMATION = 0x00000004


class OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", c_void_p),
        ("InternalHigh", c_void_p),
        ("Offset", DWORD),
        ("OffsetHigh", DWORD),
        ("hEvent", HANDLE),
    ]


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", DWORD),
        ("lpSecurityDescriptor", c_void_p),
        ("bInheritHandle", BOOL),
    ]


_k32 = None
_adv = None
_load_lock = threading.Lock()


def _proto(dll, name, restype, *argtypes):
    fn = getattr(dll, name)
    fn.restype = restype
    fn.argtypes = list(argtypes)
    return fn


def _load() -> None:
    """Loading kernel32/advapi32 with explicit types. Not on Windows - OSError."""
    global _k32, _adv
    if _k32 is not None:
        return
    if sys.platform != "win32":
        raise OSError("channel.windows_pipe works only on Windows")
    with _load_lock:
        if _k32 is not None:
            return
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        a = ctypes.WinDLL("advapi32", use_last_error=True)
        LPOV = POINTER(OVERLAPPED)
        LPSA = POINTER(SECURITY_ATTRIBUTES)
        LPDWORD = POINTER(DWORD)
        PHANDLE = POINTER(HANDLE)

        _proto(k, "CreateNamedPipeW", HANDLE, c_wchar_p, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, LPSA)
        _proto(k, "ConnectNamedPipe", BOOL, HANDLE, LPOV)
        _proto(k, "DisconnectNamedPipe", BOOL, HANDLE)
        _proto(k, "CloseHandle", BOOL, HANDLE)
        _proto(k, "GetHandleInformation", BOOL, HANDLE, LPDWORD)
        _proto(k, "ReadFile", BOOL, HANDLE, c_void_p, DWORD, LPDWORD, LPOV)
        _proto(k, "WriteFile", BOOL, HANDLE, c_void_p, DWORD, LPDWORD, LPOV)
        _proto(k, "GetOverlappedResult", BOOL, HANDLE, LPOV, LPDWORD, BOOL)
        _proto(k, "CancelIoEx", BOOL, HANDLE, LPOV)
        _proto(k, "CancelSynchronousIo", BOOL, HANDLE)
        _proto(k, "DuplicateHandle", BOOL, HANDLE, HANDLE, HANDLE, PHANDLE, DWORD, BOOL, DWORD)
        _proto(k, "WaitForSingleObject", DWORD, HANDLE, DWORD)
        _proto(k, "CreateEventW", HANDLE, LPSA, BOOL, BOOL, c_wchar_p)
        _proto(k, "SetEvent", BOOL, HANDLE)
        _proto(k, "ResetEvent", BOOL, HANDLE)
        _proto(k, "WaitForMultipleObjects", DWORD, DWORD, PHANDLE, BOOL, DWORD)
        _proto(k, "GetCurrentThread", HANDLE)
        _proto(k, "GetCurrentProcess", HANDLE)
        _proto(k, "LocalFree", c_void_p, c_void_p)
        _proto(k, "CreateFileW", HANDLE, c_wchar_p, DWORD, DWORD, LPSA, DWORD, DWORD, HANDLE)
        _proto(k, "WaitNamedPipeW", BOOL, c_wchar_p, DWORD)

        _proto(a, "ConvertStringSecurityDescriptorToSecurityDescriptorW", BOOL,
               c_wchar_p, DWORD, POINTER(c_void_p), LPDWORD)
        _proto(a, "ConvertSecurityDescriptorToStringSecurityDescriptorW", BOOL,
               c_void_p, DWORD, DWORD, POINTER(c_void_p), LPDWORD)
        _proto(a, "GetSecurityInfo", DWORD, HANDLE, c_int, DWORD,
               POINTER(c_void_p), POINTER(c_void_p), POINTER(c_void_p), POINTER(c_void_p), POINTER(c_void_p))
        _proto(a, "ImpersonateNamedPipeClient", BOOL, HANDLE)
        _proto(a, "RevertToSelf", BOOL)
        _proto(a, "SetThreadToken", BOOL, PHANDLE, HANDLE)
        _proto(a, "OpenThreadToken", BOOL, HANDLE, DWORD, BOOL, PHANDLE)
        _proto(a, "OpenProcessToken", BOOL, HANDLE, DWORD, PHANDLE)
        _proto(a, "GetTokenInformation", BOOL, HANDLE, c_int, c_void_p, DWORD, LPDWORD)
        _proto(a, "ConvertSidToStringSidW", BOOL, c_void_p, POINTER(c_void_p))
        _adv = a
        _k32 = k


def _win_error(what: str, code=None) -> OSError:
    if code is None:
        code = ctypes.get_last_error()
    return ctypes.WinError(code, f"{what}: {ctypes.FormatError(code).strip()}")


def _close_handle(handle) -> None:
    if handle and handle != INVALID_HANDLE_VALUE:
        if not _k32.CloseHandle(handle):
            log.warning("CloseHandle: error %d", ctypes.get_last_error())


def handle_is_inheritable(handle) -> bool:
    """Whether a child process would inherit this handle (the system's HANDLE_FLAG_INHERIT flag)."""
    _load()
    flags = DWORD(0)
    if not _k32.GetHandleInformation(handle, byref(flags)):
        raise _win_error("GetHandleInformation")
    return bool(flags.value & HANDLE_FLAG_INHERIT)


def _require_not_inheritable(handle, what: str) -> None:
    """Explicit check of bInheritHandle = False. An inheritable pipe handle is refused."""
    if handle_is_inheritable(handle):
        raise OSError(f"{what}: the pipe handle is inheritable, using it is forbidden")


def _io_finished(handle, ov) -> bool:
    """Whether an overlapped operation has finished. Does not wait: GetOverlappedResult(..., FALSE). Does not raise.

    Call only while the handle is open. ERROR_IO_INCOMPLETE - the operation is still in progress;
    any other outcome (success or operation error) - finished, OVERLAPPED is free.
    """
    try:
        done = DWORD(0)
        if _k32.GetOverlappedResult(handle, byref(ov), byref(done), False):
            return True
        return ctypes.get_last_error() != ERROR_IO_INCOMPLETE
    except Exception:  # noqa: BLE001
        log.exception("I/O completion check failed")
        return False


def _await_cancelled_io(handle, ov, event) -> bool:
    """After CancelIoEx wait for the operation to complete no longer than IO_WAIT_TIMEOUT_S.

    Replaces GetOverlappedResult(..., TRUE): waiting is WaitForSingleObject on the operation event
    in IO_CANCEL_RETRY_S steps with repeated cancellation; completion is confirmed by
    GetOverlappedResult(..., FALSE) (_io_finished). True - the operation finished, the buffer and
    OVERLAPPED are no longer used by the system. False - not confirmed: the caller counts a
    leak and does not close the handle. Does not raise.
    """
    deadline = time.monotonic() + IO_WAIT_TIMEOUT_S
    while True:
        if _io_finished(handle, ov):
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        step_ms = max(1, int(min(remaining, IO_CANCEL_RETRY_S) * 1000))
        try:
            rc = _k32.WaitForSingleObject(event, step_ms)
        except Exception:  # noqa: BLE001
            log.exception("waiting for cancelled I/O failed")
            rc = None
        if rc not in (WAIT_OBJECT_0, WAIT_TIMEOUT):
            time.sleep(min(remaining, IO_CANCEL_RETRY_S))  # wait failure: no busy loop
        if rc != WAIT_OBJECT_0:
            try:
                _k32.CancelIoEx(handle, byref(ov))  # the operation may have started after the cancellation
            except Exception:  # noqa: BLE001
                log.exception("repeated I/O cancellation failed")


def _create_event():
    """Manual-reset event, unnamed, non-inheritable (NULL security attributes)."""
    handle = _k32.CreateEventW(None, True, False, None)
    if not handle:
        raise _win_error("CreateEventW")
    return handle


def _token_user_sid(token) -> str:
    """SID string of the token user. Does not close the token."""
    size = DWORD(0)
    if _adv.GetTokenInformation(token, TOKEN_USER_CLASS, None, 0, byref(size)):
        raise OSError("GetTokenInformation: unexpected success with a zero buffer")
    err = ctypes.get_last_error()
    if err != ERROR_INSUFFICIENT_BUFFER or size.value == 0:
        raise _win_error("GetTokenInformation(size)", err)
    buf = ctypes.create_string_buffer(size.value)
    if not _adv.GetTokenInformation(token, TOKEN_USER_CLASS, buf, size.value, byref(size)):
        raise _win_error("GetTokenInformation")
    # TOKEN_USER starts with SID_AND_ATTRIBUTES, whose first field is a pointer to the SID.
    psid = ctypes.cast(buf, POINTER(c_void_p))[0]
    if not psid:
        raise OSError("GetTokenInformation: null SID pointer")
    text = c_void_p()
    if not _adv.ConvertSidToStringSidW(psid, byref(text)):
        raise _win_error("ConvertSidToStringSidW")
    try:
        return ctypes.wstring_at(text.value)
    finally:
        _k32.LocalFree(text)


def current_user_sid() -> str:
    """SID of the current process account (for tests and diagnostics)."""
    _load()
    token = HANDLE()
    if not _adv.OpenProcessToken(_k32.GetCurrentProcess(), TOKEN_QUERY, byref(token)):
        raise _win_error("OpenProcessToken")
    try:
        return _token_user_sid(token)
    finally:
        _close_handle(token.value)


# --- Connections ---------------------------------------------------------------------

class _PipeEnd(Connection):
    """Common part of both pipe ends: reading and writing via overlapped I/O.

    Reading and writing may be done from different threads (each has its own event),
    but close() must be called from the thread that finished I/O, or when
    no other threads are inside recv/send.
    """

    def __init__(self, handle, read_timeout_ms=None, write_timeout_ms=None):
        _load()
        self._h = handle
        self._read_timeout_ms = read_timeout_ms
        self._write_timeout_ms = write_timeout_ms
        self._write_broken = False  # write broken by a timeout: the frame may not have been sent completely
        self._read_event = None
        self._write_event = None
        self._close_lock = threading.Lock()
        # Operations whose cancellation was not confirmed within IO_WAIT_TIMEOUT_S -
        # (OVERLAPPED, buffer, event). The references keep memory that the system still
        # accesses. While the list is not empty, I/O on the connection is forbidden, and the pipe
        # and event handles are closed only after all these operations complete.
        self._io_leaked = []
        self._io_close_deferred = False  # close() was called before the leaked operations completed
        self._io_reaper = None           # thread that will close the connection on completion
        try:
            self._read_event = _create_event()
            self._write_event = _create_event()
        except BaseException:
            _close_handle(self._read_event)
            self._read_event = None
            raise

    def set_read_timeout(self, timeout_ms) -> None:
        """Timeout of the next reads, ms; None - no timeout. Call from the reading thread."""
        self._read_timeout_ms = timeout_ms

    def set_write_timeout(self, timeout_ms) -> None:
        """Timeout of the next sends, ms; None - no timeout. Call from the writing thread."""
        self._write_timeout_ms = timeout_ms

    def _io(self, fn, buf, size, event, timeout_ms=None):
        """One ReadFile/WriteFile operation. Returns (byte count, error code or 0).

        If timeout_ms is set, waiting is bounded; on expiry the operation is cancelled and
        _IO_TIMED_OUT is returned. Without a timeout, waiting for the operation to complete is
        unbounded (WaitForSingleObject(INFINITE): this is waiting for data from the other side,
        the caller's choice); it is interrupted by the other side closing the pipe.
        A client-end read without a timeout does not pass None here - recv_bytes
        substitutes CLIENT_DATA_WAIT_S; expiry gives the same _IO_TIMED_OUT.

        Waiting for a cancelled operation to complete is bounded by IO_WAIT_TIMEOUT_S
        (_await_cancelled_io). If not confirmed, the operation leaked (_leak_io): the connection
        is no longer used, the handle is not closed until it completes, the leak
        is counted (_report_leak). GetOverlappedResult is called only with bWait = FALSE and
        only after a confirmed completion.
        """
        handle = self._h
        if handle is None:
            return 0, ERROR_PIPE_NOT_CONNECTED
        if self._io_leaked:
            # Leaked operation: the connection is not used until closed.
            return 0, ERROR_PIPE_NOT_CONNECTED
        ov = OVERLAPPED()
        ov.hEvent = event
        done = DWORD(0)
        pending = False
        if not fn(handle, buf, size, None, byref(ov)):
            err = ctypes.get_last_error()
            if err != ERROR_IO_PENDING:
                return 0, err
            pending = True
        if pending:
            rc = _k32.WaitForSingleObject(event, INFINITE if timeout_ms is None else timeout_ms)
            if rc == WAIT_TIMEOUT:
                # Cancellation and a bounded wait for its completion: after confirmation the buffer
                # and OVERLAPPED are no longer used by the system.
                _k32.CancelIoEx(handle, byref(ov))
                if not _await_cancelled_io(handle, ov, event):
                    self._leak_io(handle, ov, buf, event, "timeout")
                return 0, _IO_TIMED_OUT
            if rc != WAIT_OBJECT_0:
                # Wait failure: the operation is still in progress. Cancel it and wait for
                # completion, otherwise the system would write into an already freed buffer and OVERLAPPED.
                wait_err = ctypes.get_last_error()
                _k32.CancelIoEx(handle, byref(ov))
                if not _await_cancelled_io(handle, ov, event):
                    self._leak_io(handle, ov, buf, event, f"wait failure {wait_err}")
                return 0, wait_err
        # The operation finished (synchronously or the event is set): result without waiting.
        if not _k32.GetOverlappedResult(handle, byref(ov), byref(done), False):
            return done.value, ctypes.get_last_error()
        return done.value, 0

    def _leak_io(self, handle, ov, buf, event, why) -> None:
        """Cancellation of the operation was not confirmed within IO_WAIT_TIMEOUT_S. Does not raise.

        The operation is remembered (the OVERLAPPED and buffer memory is not freed), the connection
        is no longer used, the leak is counted (_report_leak - the same counter as for
        the SID check thread). The pipe and event handles are NOT closed: the system still
        writes into OVERLAPPED and will set the event. They are closed by close() when all leaked
        operations complete; if close() was called earlier - by the _reap_leaked_io thread on completion.
        """
        try:
            with self._close_lock:
                self._io_leaked.append((ov, buf, event))
                start = self._io_reaper is None
                if start:
                    self._io_reaper = threading.Thread(target=self._reap_leaked_io, args=(handle,),
                                                       name="channel-io-reaper", daemon=True)
            log.error("pipe I/O (%s) did not finish even %s s after cancellation: "
                      "the connection leaked (the handle will be closed when the operation completes)",
                      why, IO_WAIT_TIMEOUT_S)
            if start:
                self._io_reaper.start()
        except Exception:  # noqa: BLE001
            log.exception("leaked I/O accounting failed")
        self._report_leak()

    def _leaked_io_finished(self, handle) -> bool:
        """All leaked operations have completed. Call under _close_lock while the handle is open."""
        return all(_io_finished(handle, ov) for ov, _buf, _event in self._io_leaked)

    def _reap_leaked_io(self, handle) -> None:
        """Thread of a leaked connection: waits for the leaked operations to complete.

        Waiting is on the operation events in IO_WAIT_TIMEOUT_S steps, the thread is not interrupted
        forcibly. If close() was already deferred, it closes the connection. If an operation
        never completes, the thread stays (daemon) - that is exactly the counted leak.
        """
        try:
            while True:
                with self._close_lock:
                    if self._h is None:
                        return
                    pending = [event for ov, _buf, event in self._io_leaked
                               if not _io_finished(handle, ov)]
                    deferred = self._io_close_deferred
                if not pending:
                    break
                _k32.WaitForSingleObject(pending[0], int(IO_WAIT_TIMEOUT_S * 1000))
            if deferred:
                self.close()
                log.warning("leaked I/O operation completed: connection closed "
                            "(the leak counter is not decreased)")
        except Exception:  # noqa: BLE001
            log.exception("closing the connection after leaked I/O failed")

    _on_leak = None

    def _report_leak(self) -> None:
        """Report a leak to the counter owner. Once per connection; does not raise."""
        callback, self._on_leak = self._on_leak, None
        if callback is None:
            return
        try:
            callback()
        except Exception:  # noqa: BLE001
            log.exception("leaked connection accounting failed")

    # Limit for waiting for data when read_timeout_ms = None, ms; None - no limit.
    # Set only for ClientConnection (CLIENT_DATA_WAIT_S).
    _data_wait_ms = None

    def recv_bytes(self) -> bytes:
        buf = ctypes.create_string_buffer(PIPE_BUFFER_BYTES)
        while True:
            timeout_ms = self._read_timeout_ms
            data_wait = timeout_ms is None and self._data_wait_ms is not None
            if data_wait:
                timeout_ms = self._data_wait_ms
            count, err = self._io(_k32.ReadFile, buf, PIPE_BUFFER_BYTES, self._read_event,
                                  timeout_ms)
            if err == _IO_TIMED_OUT:
                if data_wait:
                    # Regular timeout (cancellation confirmed, no leak counted;
                    # if not confirmed, _io has already taken the leak path). Only the code goes to the log.
                    log.warning("CLIENT_DATA_TIMEOUT: no data on the pipe for longer than %s s; "
                                "the connection is being closed", CLIENT_DATA_WAIT_S)
                    raise TimeoutError(f"CLIENT_DATA_TIMEOUT: pipe read timeout: {timeout_ms} ms")
                raise TimeoutError(f"pipe read timeout: {self._read_timeout_ms} ms")
            if err in _CLOSED_ERRORS:
                return b""
            if err:
                raise _win_error("ReadFile", err)
            if count:
                return buf.raw[:count]
            # A zero-length write from the other side: this is not a close, keep reading.

    def send_bytes(self, data: bytes) -> None:
        """Send the data completely.

        The write timeout (if set) covers the whole send, not a single WriteFile: a client
        that reads drop by drop does not extend the time. On timeout - TimeoutError, and
        the connection is no longer usable for writing: part of the frame may have gone, the frame stream
        is broken. Further sends give BrokenPipeError at once; the connection must be closed.
        """
        if self._write_broken:
            raise BrokenPipeError("pipe write broken by a timeout: the connection is not used")
        view = bytes(data)
        timeout_ms = self._write_timeout_ms
        deadline = None if timeout_ms is None else time.monotonic() + timeout_ms / 1000.0
        offset = 0
        while offset < len(view):
            chunk = view[offset:offset + PIPE_BUFFER_BYTES]
            remaining_ms = None
            if deadline is not None:
                remaining_ms = max(0, int((deadline - time.monotonic()) * 1000))
            count, err = self._io(_k32.WriteFile, chunk, len(chunk), self._write_event, remaining_ms)
            if err == _IO_TIMED_OUT:
                self._write_broken = True
                raise TimeoutError(f"write timeout on the pipe: {timeout_ms} ms")
            if err in _CLOSED_ERRORS:
                raise BrokenPipeError(f"pipe closed by the other side (error {err})")
            if err:
                raise _win_error("WriteFile", err)
            if count == 0:
                raise OSError("WriteFile wrote 0 bytes")
            offset += count
            self._sent_any = True

    _sent_any = False

    def peer_sid(self):
        return None

    def _before_close(self, handle) -> None:
        pass

    def _after_close(self) -> None:
        pass

    def close(self) -> None:
        with self._close_lock:
            handle = self._h
            if handle is None:
                return
            if self._io_leaked and not self._leaked_io_finished(handle):
                # A leaked operation is still in progress - the handle and events are not
                # closed; the _reap_leaked_io thread will close them when it completes.
                self._io_close_deferred = True
                return
            self._h = None
            try:
                self._before_close(handle)
            finally:
                _close_handle(handle)
                _close_handle(self._read_event)
                _close_handle(self._write_event)
                self._read_event = self._write_event = None
        self._after_close()


# How long to wait for the one-shot SID check thread, s.
PEER_SID_TIMEOUT_S = 10.0
# How much longer to wait for this thread after the I/O cancellation (the timeout has already expired), s.
PEER_SID_CANCEL_WAIT_S = 2.0
# Step of repeated cancellation during PEER_SID_CANCEL_WAIT_S, s: the cancellation is repeated
# if the worker thread entered I/O after the previous cancellation.
PEER_SID_CANCEL_RETRY_S = 0.05
# TEMPORARY SAFEGUARD: temporary safeguard, to be removed after the fix.
# The value is 5. A hung SID check thread is cancelled, and if it finishes
# later, it closes the pipe handle itself (see WindowsConnection); the limit remains only as
# insurance against a thread stuck in a system call forever.
# Limit of leaked connections. A leak is exactly the _sid_leaked case: the SID check
# thread did not finish even after cancellation. SID refusals, frame errors and a timeout
# after which the thread still finished are not counted. The counter is kept by the listener
# (see WindowsListener): when it reaches the limit, the listener stops accepting clients.
# There is no automatic reset. The limit is counted in total for the whole core run:
# the total between channel process runs is carried by the core manager via
# initial_leaks. The colony-ctl service pipe is not part of the limit.
PEER_SID_LEAK_LIMIT = 5


class _PeerSidResult:
    """Result of the one-shot SID check thread. Written by the worker thread, read by the caller."""

    __slots__ = ("sid", "failure", "reverted", "revert_errors", "thread_handle", "cancelled", "done")

    def __init__(self):
        self.sid = None        # SID string as returned by the system
        self.failure = None    # reason why the SID was not determined
        self.reverted = True   # False - the thread stayed in the client impersonation
        # Revert failed: (RevertToSelf error, SetThreadToken(NULL) error).
        # Error codes only: neither the SID nor client data.
        self.revert_errors = None
        # The check was cancelled by timeout: the worker thread does not start impersonation.
        self.cancelled = False
        # The worker thread no longer uses the pipe handle. Set by the worker thread
        # under the connection's _close_lock; this (not is_alive) decides whether closing is allowed.
        self.done = False
        # Handle of the worker thread (THREAD_TERMINATE right) for CancelSynchronousIo.
        # Written by the worker thread once at the very start; closed by the caller
        # and only after the worker thread has finished.
        self.thread_handle = None


def _duplicate_current_thread_handle():
    """A real handle of the current thread with the THREAD_TERMINATE right, or None.

    GetCurrentThread() gives a pseudo-handle valid only inside the thread itself;
    DuplicateHandle turns it into a handle another thread can use.
    Does not raise.
    """
    try:
        process = _k32.GetCurrentProcess()
        out = HANDLE()
        if not _k32.DuplicateHandle(process, _k32.GetCurrentThread(), process, byref(out),
                                    THREAD_TERMINATE, False, 0):
            return None
        return out.value
    except Exception:  # noqa: BLE001
        return None


def _cancel_sid_io_calls(handle, result) -> None:
    """CancelIoEx on the pipe handle and CancelSynchronousIo of the worker thread. Does not raise.

    Call under the connection's _close_lock and only while result.done is false: then the pipe
    handle and the thread handle are guaranteed to be open. ERROR_NOT_FOUND is normal.
    """
    try:
        if not _k32.CancelIoEx(handle, None):
            err = ctypes.get_last_error()
            if err != ERROR_NOT_FOUND:
                log.warning("CancelIoEx(SID check): error %d", err)
        thread_handle = result.thread_handle
        if thread_handle and not _k32.CancelSynchronousIo(thread_handle):
            err = ctypes.get_last_error()
            if err != ERROR_NOT_FOUND:
                log.warning("CancelSynchronousIo(SID check): error %d", err)
    except Exception:  # noqa: BLE001
        log.exception("SID check I/O cancellation failure")


class WindowsConnection(_PipeEnd):
    """Server end of one pipe instance.

    The owner of the pipe handle is the close() method, and only it calls CloseHandle.
    While the SID check worker thread uses the handle (result.done is false), close()
    does not close the handle (see close()).

    SID check timeout:
    1. the connection is marked cancelled (_sid_cancelled): I/O on it is forbidden,
       the client is refused (peer_sid() -> None); result.cancelled is set for the worker thread:
       if it has not started impersonation yet, it does not start it;
    2. I/O is cancelled: CancelIoEx on the pipe handle and CancelSynchronousIo
       for the worker thread;
    3. the worker thread is awaited for another PEER_SID_CANCEL_WAIT_S, repeating the cancellation every
       PEER_SID_CANCEL_RETRY_S (the thread may have entered I/O after the first cancellation);
    4. finished - the connection is closed by a normal close() from the calling thread;
       not finished - the connection is marked leaked (_sid_leaked), the listener's leak counter
       grows, the client is refused, the core keeps running. Ownership of the handle
       passes to the worker thread: when it finishes, it closes the connection itself
       (pipe handle, events, thread handle; the pipe instance is released,
       the listener's connection counter is decreased). Until then the handle stays open.
       It stays open forever only if the thread is stuck in a system call
       forever - that is what the temporary PEER_SID_LEAK_LIMIT is for.
    The "finished / leaked" transition is decided under _close_lock: the thread sets result.done,
    the caller sets _sid_leaked; exactly one side closes.
    """

    def __init__(self, handle, on_close=None, read_timeout_ms=DEFAULT_READ_TIMEOUT_MS,
                 on_leak=None, write_timeout_ms=DEFAULT_WRITE_TIMEOUT_MS, on_revert_failed=None):
        super().__init__(handle, read_timeout_ms=read_timeout_ms, write_timeout_ms=write_timeout_ms)
        self._on_close = on_close
        # Called once, when the connection is marked leaked (listener counter).
        self._on_leak = on_leak
        # Called at most once by the worker thread of a leaked connection if
        # reverting the impersonation failed; the argument is result.revert_errors. Called under
        # the client token: the receiver does not log, it only remembers the failure; the
        # LEAK_REVERT_FAILED event is logged by the listener thread (see WindowsListener._flush_revert_failures).
        self._on_revert_failed = on_revert_failed
        self._sid = None
        self._sid_known = False
        self._sid_worker = None       # one-shot SID check thread (if started)
        self._sid_result = None
        self._sid_cancelled = False   # SID check timeout: I/O forbidden
        self._sid_leaked = False      # the thread did not finish even after cancellation: handle not closed
        self._close_deferred = False  # close() was called while the worker thread was alive

    def _io(self, fn, buf, size, event, timeout_ms=None):
        if self._sid_cancelled:
            # Cancelled connection: the handle may still be open, but we do not use it.
            return 0, ERROR_PIPE_NOT_CONNECTED
        return super()._io(fn, buf, size, event, timeout_ms)

    def close(self) -> None:
        """Close the connection. The only place where the pipe handle is closed.

        While the SID check worker thread has not finished (result.done is false), the handle is not
        closed: the thread may be using it. Closing is deferred: it will be done by
        the thread that called peer_sid() once it has awaited the worker thread, and for a leaked
        connection by the worker thread itself when it finishes. The check uses result.done, not
        is_alive(): this way close() can also be called from the worker thread itself.
        """
        result = self._sid_result
        if result is not None:
            with self._close_lock:
                if not result.done:
                    self._close_deferred = True
                    return
            self._close_sid_thread_handle()
        super().close()

    def _close_sid_thread_handle(self) -> None:
        """Close the worker thread handle. Call only when the thread has already finished."""
        with self._close_lock:
            result = self._sid_result
            thread_handle = result.thread_handle if result is not None else None
            if thread_handle:
                result.thread_handle = None
        _close_handle(thread_handle)

    def peer_sid(self):
        """Client SID or None. Does not raise; the result is remembered.

        Client impersonation is performed only in a separate one-shot thread:
        the calling thread never calls ImpersonateNamedPipeClient.
        Repeated calls do not create new threads.
        """
        if self._sid_known:
            return self._sid
        sid = None
        try:
            sid = self._peer_sid_via_worker()
        except Exception:  # noqa: BLE001 - any error means "SID unknown"
            log.exception("could not determine the client SID")
            sid = None
        self._sid = sid
        self._sid_known = True
        return sid

    def _peer_sid_via_worker(self):
        """Starts the one-shot SID check thread, waits for it and parses the result."""
        handle = self._h
        if handle is None:
            return None
        result = _PeerSidResult()
        worker = threading.Thread(target=self._peer_sid_worker, args=(handle, result),
                                  name="channel-peer-sid", daemon=True)
        with self._close_lock:
            self._sid_result = result
            self._sid_worker = worker
        try:
            worker.start()
        except BaseException:
            # The thread did not start: nobody uses the handle. Without this
            # mark close() would be deferred forever.
            with self._close_lock:
                result.done = True
                deferred = self._close_deferred
            if deferred:
                self.close()
            raise
        if not self._worker_finished(worker, result, PEER_SID_TIMEOUT_S):
            # The thread hung. Nobody reads its result any more; it does not affect
            # the calling thread (impersonation is a property of the thread, not the process).
            # The pipe handle is NOT closed: the worker thread may be using it.
            self._sid_cancelled = True
            result.cancelled = True
            log.error("client SID check did not complete in %s s: client rejected, "
                      "I/O is being cancelled", PEER_SID_TIMEOUT_S)
            with self._close_lock:
                # Under the lock: while result.done is false, close() will not close the handle,
                # and cancellation goes through a live handle.
                if not result.done:
                    try:
                        self._cancel_peer_sid_io(handle, result)
                    except Exception:  # noqa: BLE001 - cancellation must not break leak accounting
                        log.exception("SID check I/O cancellation failure")
            if not self._wait_cancelled_worker(worker, result, handle):
                # Leaked connection (see the class description): ownership of the handle passes
                # to the worker thread - it will close the connection when it finishes.
                log.error("SID check thread did not finish even %s s after cancellation: "
                          "the connection is leaked (the thread itself closes the pipe handle when "
                          "it finishes), client rejected", PEER_SID_CANCEL_WAIT_S)
                self._report_leak()
                return None
            if not result.reverted:
                log.error("impersonation revert failure after timeout (%s)", result.failure)
            # The worker thread has finished: close from the calling thread. The late
            # result is not used - the client is already refused.
            self.close()
            return None
        self._close_sid_thread_handle()
        with self._close_lock:
            deferred = self._close_deferred
        if deferred:
            # While the check was running another thread called close(): perform it now.
            self.close()
            return None
        if not result.reverted:
            # The worker thread stayed in the client impersonation and has already finished - the impersonation
            # went away with it. Close the connection, the core keeps running.
            log.error("impersonation revert failure (%s): connection closed, client rejected", result.failure)
            self.close()
            return None
        if result.failure is not None:
            log.warning("client SID not determined: %s", result.failure)
            return None
        return clean_sid(result.sid)

    @staticmethod
    def _worker_finished(worker, result, timeout_s) -> bool:
        """Wait for the worker thread no longer than timeout_s. True - it no longer uses the handle.

        result.done is set at the very end of the worker thread; if it is already set,
        the rest of the thread is just the return, awaited with a short join.
        """
        worker.join(timeout_s)
        if not worker.is_alive():
            return True
        if result.done:
            worker.join(PEER_SID_CANCEL_RETRY_S)
            return True
        return False

    def _wait_cancelled_worker(self, worker, result, handle) -> bool:
        """After cancellation: wait for the thread PEER_SID_CANCEL_WAIT_S, repeating the I/O cancellation.

        True - the thread finished (the caller closes). False - the connection is marked
        leaked (_sid_leaked), the worker thread will close it. The decision is made under
        _close_lock together with the result.done check, so exactly one side closes.
        """
        deadline = time.monotonic() + PEER_SID_CANCEL_WAIT_S
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            if self._worker_finished(worker, result, min(remaining, PEER_SID_CANCEL_RETRY_S)):
                return True
            with self._close_lock:
                if result.done:
                    continue
                _cancel_sid_io_calls(handle, result)
        with self._close_lock:
            if not result.done:
                self._sid_leaked = True
                return False
        worker.join(PEER_SID_CANCEL_RETRY_S)
        return True

    # _report_leak is in _PipeEnd: the same accounting is used for leaked I/O too.

    def _peer_sid_worker(self, handle, result) -> None:
        """Body of the one-shot thread: any error goes into result, not outside.

        At the end (finally) sets result.done under _close_lock. If the calling thread
        has already marked the connection leaked, it closes the connection itself: otherwise
        the pipe handle, events and the pipe instance would remain until the process exits.
        """
        try:
            result.thread_handle = _duplicate_current_thread_handle()
            if result.cancelled:
                result.failure = "SID check cancelled before impersonation"
                return
            self._query_peer_sid(handle, result)
        except Exception as exc:  # noqa: BLE001
            if result.failure is None:
                result.failure = f"{type(exc).__name__}: {exc}"
        finally:
            with self._close_lock:
                result.done = True
                abandoned = self._sid_leaked
            if abandoned:
                self._close_abandoned(result)

    def _close_abandoned(self, result) -> None:
        """The worker thread of a leaked connection finished: close the connection. Does not raise.

        If reverting the impersonation failed, the thread still runs on behalf of the client: then
        only closing, without logging (we never log on behalf of the client).

        Closing stays here. There is nobody to hand it to: the caller of
        peer_sid() has already returned (the connection leaked), its deferred close() waits exactly for
        this thread, and we do not start a new closer thread. Closing under the client token
        is acceptable: CloseHandle and DisconnectNamedPipe check the handle rights granted
        at its creation, not the thread token; the listener's on_close is only a counter under a lock.
        Logging, however, is fully suppressed by the _NoLogUnderClientToken filter (including the
        DisconnectNamedPipe/CloseHandle warnings inside close()); the result.reverted checks below are
        the same boundary, written explicitly.

        A revert failure is only passed to the listener here (_signal_revert_failed,
        without logging); the LEAK_REVERT_FAILED event is logged by the listener thread. The leak has already
        been counted by the caller (_report_leak) - the counter does not grow a second time.
        """
        try:
            self.close()
        except Exception:  # noqa: BLE001
            if result.reverted:
                log.exception("closing the leaked connection after the SID check finished failed")
        else:
            if result.reverted:
                log.warning("the SID check thread of a leaked connection finished: connection closed "
                            "(the leak counter is not decreased)")
        if not result.reverted:
            self._signal_revert_failed(result)

    def _signal_revert_failed(self, result) -> None:
        """Pass the revert failure to the listener. Worker thread under the client token.

        Once per connection; does not log, does not raise. A failure of the receiver
        has nowhere to be logged (this thread's log is suppressed) - it is swallowed.
        """
        callback, self._on_revert_failed = self._on_revert_failed, None
        if callback is None:
            return
        try:
            callback(result.revert_errors)
        except Exception:  # noqa: BLE001 - no logging under the client token
            pass

    def _cancel_peer_sid_io(self, handle, result) -> None:
        """I/O cancellation of a hung SID check. Calling thread; does not raise.

        ImpersonateNamedPipeClient is an FSCTL request to the pipe driver, that is,
        I/O on the pipe handle; it usually completes at once and there is nothing to cancel
        (ERROR_NOT_FOUND is normal). CancelIoEx(handle, NULL) cancels all pending
        operations on the handle, CancelSynchronousIo the synchronous operation in which
        the worker thread is blocked. OpenThreadToken, GetTokenInformation and RevertToSelf
        are not I/O: if the thread is stuck in them, cancellation will not help and
        the connection will be marked leaked (and closed when the thread finishes).
        The caller holds _close_lock: the pipe handle is not closed meanwhile.
        """
        _cancel_sid_io_calls(handle, result)

    def _query_peer_sid(self, handle, result) -> None:
        """Impersonation and SID query. Called ONLY in the one-shot worker thread.

        Writes nothing to the log and does not touch the connection: the outcome goes only into result.
        """
        if result.cancelled:
            # The timeout has already expired: impersonation is not started.
            result.failure = "SID check cancelled before impersonation"
            return
        if not _adv.ImpersonateNamedPipeClient(handle):
            result.failure = f"ImpersonateNamedPipeClient: error {ctypes.get_last_error()}"
            return
        # From here on the thread runs on behalf of the client: only the token query.
        _impersonation.active = True  # logging of this thread is suppressed until the revert
        result.reverted = False
        token = HANDLE()
        failure = None
        try:
            if _adv.OpenThreadToken(_k32.GetCurrentThread(), TOKEN_QUERY, True, byref(token)):
                result.sid = _token_user_sid(token)
            else:
                failure = f"OpenThreadToken: error {ctypes.get_last_error()}"
        except Exception as exc:  # noqa: BLE001
            failure = f"{type(exc).__name__}: {exc}"
        finally:
            if _adv.RevertToSelf():
                reverted = True
            else:
                revert_err = ctypes.get_last_error()
                # Fallback: remove the impersonation token from the current thread.
                reverted = bool(_adv.SetThreadToken(None, None))
                failure = f"RevertToSelf: error {revert_err}; SetThreadToken(NULL): {'success' if reverted else 'error'}"
                if not reverted:
                    result.revert_errors = (revert_err, ctypes.get_last_error())
            if token.value:
                _k32.CloseHandle(token)
            result.failure = failure
            result.reverted = reverted
            # Revert failed - the mark stays until the end of the thread.
            _impersonation.active = not reverted

    def _before_close(self, handle) -> None:
        # DisconnectNamedPipe discards data the client has not read yet.
        # If we have sent something (a command answer) - only CloseHandle: the client
        # reads the answer to the end and then gets a break. If not (SID refusal,
        # frame error) - disconnect at once.
        if not self._sent_any:
            if not _k32.DisconnectNamedPipe(handle):
                err = ctypes.get_last_error()
                if err != ERROR_PIPE_NOT_CONNECTED:
                    log.warning("DisconnectNamedPipe: error %d", err)

    def _after_close(self) -> None:
        callback, self._on_close = self._on_close, None
        if callback is not None:
            callback()


class ClientConnection(_PipeEnd):
    """Client end of the pipe (window). peer_sid() is always None: the client does not check the server.

    A read without an explicit timeout is bounded by CLIENT_DATA_WAIT_S; on expiry
    recv_bytes raises TimeoutError, the caller closes the connection (as with CTL_IDLE_TIMEOUT).
    """

    _data_wait_ms = int(CLIENT_DATA_WAIT_S * 1000)


def connect_client(name: str = DEFAULT_PIPE_NAME, timeout_ms: int = 5000,
                   desired_access: int = CLIENT_DESIRED_ACCESS) -> ClientConnection:
    """Open the pipe as a client.

    Access is GENERIC_READ | FILE_WRITE_DATA: GENERIC_WRITE must not be requested, the pipe DACL
    does not grant it to the window (see the module description). The impersonation level is limited to
    SECURITY_IDENTIFICATION: the server can learn who the client is, but cannot act on its behalf.
    """
    _load()
    _check_pipe_name(name)
    flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION
    while True:
        handle = _k32.CreateFileW(name, desired_access, 0, None, OPEN_EXISTING, flags, None)
        if handle is not None and handle != INVALID_HANDLE_VALUE:
            try:
                # NULL security attributes: the handle is not inheritable. Checked explicitly.
                _require_not_inheritable(handle, f"CreateFileW({name})")
                return ClientConnection(handle)
            except BaseException:
                _close_handle(handle)
                raise
        err = ctypes.get_last_error()
        if err != ERROR_PIPE_BUSY:
            raise _win_error(f"CreateFileW({name})", err)
        if not _k32.WaitNamedPipeW(name, timeout_ms):
            raise _win_error(f"WaitNamedPipeW({name})")


def _check_pipe_name(name) -> None:
    if not isinstance(name, str) or not name.lower().startswith(PIPE_PREFIX) or len(name) <= len(PIPE_PREFIX):
        raise ValueError(f"pipe name must start with {PIPE_PREFIX}: {name!r}")
    if "\x00" in name or len(name) > 256:
        raise ValueError("invalid pipe name")


# --- Listener ------------------------------------------------------------------------

class _LeakLimitReached(Exception):
    """Internal: waiting for a client was interrupted because the leak limit was reached."""


class WindowsListener(Listener):
    """Accepting connections on a named pipe.

    A pipe instance is created right in the constructor (the name is taken from that moment)
    and again right after each accepted connection, so that the name is never released.
    accept() is called from one thread; close() may be called from any - a waiting
    accept() wakes up and raises ListenerClosed.

    Leak limit. The owner of the leaked connection counter is the listener
    (the _leaks field under _state_lock): it outlives all its connections, and a connection
    reports a leak via on_leak. The counter only grows: it is not decreased even
    if the hung thread finished later.

    The limit is counted in total for the whole core run. The listener
    lives no longer than its process, so the total is kept by the core manager, which passes
    the accumulated number to the listener: initial_leaks. The listener's count starts from it, and
    leak_count is the total per core run, not the number of leaks of one listener.
    on_leak(count) is called after each leak with the new counter value.
    leak_limit=None - no limit: leaks are counted, accepting does not stop (this is how
    the colony-ctl service pipe works, see CoreOnlyListener).

    When the counter reaches the limit, accepting stops forever (until the listener
    is closed): an ERROR is logged once, the waiting pipe instance
    is closed, no new ones are created, accept() returns no more connections. It does not
    raise an error (Server.serve would repeat the call without a pause) and does not raise ListenerClosed
    (Server.serve would leave its loop), but waits for close() of the listener and only then raises
    ListenerClosed. The process keeps running; the thread that called accept() sleeps.
    """

    def __init__(self, window_sid: str, chan_sid: str, name: str = DEFAULT_PIPE_NAME,
                 read_timeout_ms: int = DEFAULT_READ_TIMEOUT_MS,
                 write_timeout_ms: int = DEFAULT_WRITE_TIMEOUT_MS, *,
                 initial_leaks: int = 0, leak_limit=PEER_SID_LEAK_LIMIT, on_leak=None,
                 prepare_next: bool = True):
        """
        chan_sid: account of the window pipe server (H, the channel process). DACL - build_sddl.
        prepare_next: True - right after an accepted connection the next pipe
            instance is created (the name is not released). False - the next instance is created
            only in the next accept(): if there are no open connections, it is created as the
            first (FILE_FLAG_FIRST_PIPE_INSTANCE). This is how the window refusal in the core works
            (manager._Refuser): the core account has no right to create instances in the window pipe
            DACL, and the system creates the first instance without a DACL check.
        """
        _load()
        _check_pipe_name(name)
        if isinstance(initial_leaks, bool) or not isinstance(initial_leaks, int) or initial_leaks < 0:
            raise ValueError(f"initial leak count is malformed: {initial_leaks!r}")
        if leak_limit is not None:
            if isinstance(leak_limit, bool) or not isinstance(leak_limit, int) or leak_limit < 1:
                raise ValueError(f"leak limit is malformed: {leak_limit!r}")
            if initial_leaks >= leak_limit:
                raise ValueError("the leak limit per core run is already reached: the listener is not created")
        self._name = name
        self._read_timeout_ms = read_timeout_ms
        self._write_timeout_ms = write_timeout_ms
        self._leak_limit = leak_limit
        self._on_leak = on_leak
        self._prepare_next = bool(prepare_next)
        self._sddl = self._make_sddl(window_sid, chan_sid)
        self._accept_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._closed = False
        self._live = 0  # open accepted connections
        self._leaks = initial_leaks  # leaks per core run, including the passed ones (under _state_lock)
        self._closed_signal = threading.Event()  # set in close(); awaited by accept() after the limit
        self._sd = None
        self._sa = None
        self._connect_event = None
        self._close_event = None
        self._limit_event = None  # leak limit reached: wakes an accept() waiting for a client
        self._pending = None
        # Client waits whose cancellation was not confirmed within IO_WAIT_TIMEOUT_S
        # - (instance handle, OVERLAPPED, event). Not closed until the operation
        # completes (checked by _reap_leaked_connects). Under _accept_lock.
        self._leaked_connects = []
        # Impersonation revert failures in leaked connections - revert_errors per
        # failure (under _state_lock). Filled by the connection worker thread (without logging),
        # taken and logged as LEAK_REVERT_FAILED by the listener thread (_flush_revert_failures).
        # _notice_event wakes a waiting accept() so that the event does not wait for the next client.
        self._revert_failures = []
        self._notice_event = None
        try:
            sd = c_void_p()
            if not _adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    self._sddl, SDDL_REVISION_1, byref(sd), None):
                raise _win_error("ConvertStringSecurityDescriptorToSecurityDescriptorW")
            self._sd = sd
            self._sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), sd.value, INHERIT_HANDLE)
            self._connect_event = _create_event()
            self._close_event = _create_event()
            self._limit_event = _create_event()
            self._notice_event = _create_event()
            self._pending = self._create_instance(first=True)
        except BaseException:
            self._release()
            raise

    def _make_sddl(self, window_sid, chan_sid) -> str:
        """SDDL for the pipe DACL. Subclasses (CoreOnlyListener, CtlListener) set their own entries."""
        return build_sddl(window_sid, chan_sid)

    @property
    def name(self) -> str:
        return self._name

    @property
    def sddl(self) -> str:
        """SDDL from which the DACL is built (what was requested)."""
        return self._sddl

    def _create_instance(self, first: bool):
        open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
        if first:
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE
        pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS
        handle = _k32.CreateNamedPipeW(
            self._name, open_mode, pipe_mode, PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_BYTES, PIPE_BUFFER_BYTES, 0, byref(self._sa))
        if handle is None or handle == INVALID_HANDLE_VALUE:
            raise _win_error(f"CreateNamedPipeW({self._name})")
        try:
            _require_not_inheritable(handle, f"CreateNamedPipeW({self._name})")
        except BaseException:
            _close_handle(handle)
            raise
        return handle

    def dacl_sddl(self) -> str:
        """Actual DACL of the waiting pipe instance, read from the system (for verification)."""
        with self._accept_lock:
            if self._closed or self._pending is None:
                raise OSError("no waiting pipe instance")
            dacl = c_void_p()
            sd = c_void_p()
            rc = _adv.GetSecurityInfo(self._pending, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                                      None, None, byref(dacl), None, byref(sd))
            if rc != 0:
                raise _win_error("GetSecurityInfo", rc)
            try:
                text = c_void_p()
                if not _adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                        sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, byref(text), None):
                    raise _win_error("ConvertSecurityDescriptorToStringSecurityDescriptorW")
                try:
                    return ctypes.wstring_at(text.value)
                finally:
                    _k32.LocalFree(text)
            finally:
                _k32.LocalFree(sd)

    def _drop_pending(self) -> None:
        handle, self._pending = self._pending, None
        _close_handle(handle)

    def _connection_closed(self) -> None:
        with self._state_lock:
            self._live -= 1

    @property
    def leak_count(self) -> int:
        """Leaks per core run: initial_leaks plus this listener's leaks. Only grows."""
        with self._state_lock:
            return self._leaks

    @property
    def leak_limit_reached(self) -> bool:
        with self._state_lock:
            return self._limit_hit()

    def _limit_hit(self) -> bool:
        """The limit is reached. Call under _state_lock. Without a limit - always False."""
        return self._leak_limit is not None and self._leaks >= self._leak_limit

    def _connection_leaked(self) -> None:
        """The connection is marked leaked. Increment and limit check under one lock."""
        with self._state_lock:
            self._leaks += 1
            count = self._leaks
            reached = count == self._leak_limit  # exactly once: the counter only grows
            if reached and not self._closed and self._limit_event:
                # Wake accept() if it waits for a client in another thread. Under _state_lock and
                # only while the listener is not closed: the event is not released yet.
                _k32.SetEvent(self._limit_event)
        if reached:
            log.error("reached the leak limit (%d): the channel accepts no clients until the core restarts",
                      count)
        callback = self._on_leak
        if callback is not None:
            callback(count)  # a failure goes to the connection log (_report_leak); the count is already done

    def _leak_revert_failed(self, revert_errors) -> None:
        """The worker thread of a leaked connection did not revert the impersonation.

        Called from the worker thread itself, under the client token: there is NO logging and no
        leak accounting here (it has already been counted by _connection_leaked when the connection was marked leaked),
        only remembering the failure and waking the listener thread. The LEAK_REVERT_FAILED event
        is logged by _flush_revert_failures - from the accept() or close() thread of the listener.
        """
        with self._state_lock:
            self._revert_failures.append(revert_errors)
            if not self._closed and self._notice_event:
                _k32.SetEvent(self._notice_event)

    def _take_revert_failures(self, reset: bool):
        """Take the accumulated revert failures; reset - reset _notice_event. Both the reset and
        the take are under _state_lock: a failure added after the reset sets the event again."""
        with self._state_lock:
            if reset and self._notice_event:
                _k32.ResetEvent(self._notice_event)
            pending, self._revert_failures = self._revert_failures, []
            count = self._leaks
        return pending, count

    def _flush_revert_failures(self, reset: bool = False) -> None:
        """Log LEAK_REVERT_FAILED - one event per revert failure.

        Called only by the listener thread (accept(), close()), not by the SID check worker
        thread. A thread impersonating the client does not log (the log filter
        would drop the record), so no take is done from such a thread: the failures stay
        until a call from a normal thread - this way the event is neither lost nor duplicated.
        The event has no SID and no Contact_ID: only the revert error codes and the leak counter.
        """
        if getattr(_impersonation, "active", False):
            return
        pending, count = self._take_revert_failures(reset)
        for errors in pending:
            revert_err, set_err = errors if errors else (None, None)
            log.error("LEAK_REVERT_FAILED: the SID check thread of a leaked connection did not revert "
                      "impersonation (RevertToSelf: error %s; SetThreadToken(NULL): error %s); "
                      "the thread has ended, the impersonation went away with it; the leak is counted, "
                      "leak count: %d", revert_err, set_err, count,
                      extra={"code": "LEAK_REVERT_FAILED"})

    def _refuse_until_closed(self):
        """Leak limit reached: accepting stopped. Waits for close() and raises ListenerClosed.

        Called under _accept_lock. The waiting instance is closed, no new one is created:
        the client gets a refusal on connect instead of hanging on an instance nobody
        will serve. Waiting has no timeout and no polling; close() sets the event before
        taking _accept_lock, so there is no deadlock.

        While waiting for close(), LEAK_REVERT_FAILED is logged as failures arrive
        (_notice_event). The _close_event event is released only in _release under
        _accept_lock, which is held here. A wait failure falls back to the plain wait for close().
        """
        self._drop_pending()
        while not self._closed_signal.is_set():
            self._flush_revert_failures()
            if not (self._close_event and self._notice_event):
                break
            handles = (HANDLE * 2)(self._close_event, self._notice_event)
            rc = _k32.WaitForMultipleObjects(2, handles, False, INFINITE)
            if rc != WAIT_OBJECT_0 + 1:
                break
            self._flush_revert_failures(reset=True)
        self._closed_signal.wait()
        raise ListenerClosed()

    def accept(self) -> Connection:
        with self._accept_lock:
            if self._closed:
                raise ListenerClosed()
            if self.leak_limit_reached:
                self._refuse_until_closed()
            self._flush_revert_failures()
            if self._leaked_connects:
                self._reap_leaked_connects()
            if self._connect_event is None:
                # The event could not be recreated after a leaked wait.
                self._connect_event = _create_event()
            if self._pending is None:
                # We get here only if after the previous accept the next instance could not be
                # created. If none of our connections remain, the name may have been
                # released - again require being the first instance.
                with self._state_lock:
                    first = self._live == 0
                self._pending = self._create_instance(first=first)
            handle = self._pending
            ov = OVERLAPPED()
            ov.hEvent = self._connect_event
            if not _k32.ConnectNamedPipe(handle, byref(ov)):
                err = ctypes.get_last_error()
                if err == ERROR_IO_PENDING:
                    try:
                        self._wait_for_client(handle, ov)
                    except _LeakLimitReached:
                        self._refuse_until_closed()
                elif err in (ERROR_PIPE_CONNECTED, ERROR_NO_DATA):
                    # The client connected before ConnectNamedPipe (ERROR_PIPE_CONNECTED) or
                    # managed to connect and close (ERROR_NO_DATA): return the connection,
                    # in the second case a read returns b'' at once.
                    pass
                else:
                    self._drop_pending()
                    raise _win_error("ConnectNamedPipe", err)
            with self._state_lock:
                # The limit may have been reached by another thread while we waited for the client.
                refused = self._limit_hit()
                if not refused:
                    self._live += 1
            if refused:
                self._refuse_until_closed()  # also closes this already connected instance
            self._pending = None
            try:
                conn = WindowsConnection(handle, on_close=self._connection_closed,
                                         read_timeout_ms=self._read_timeout_ms,
                                         on_leak=self._connection_leaked,
                                         write_timeout_ms=self._write_timeout_ms,
                                         on_revert_failed=self._leak_revert_failed)
            except BaseException:
                _close_handle(handle)
                with self._state_lock:
                    self._live -= 1
                raise
            if self._prepare_next:
                try:
                    self._pending = self._create_instance(first=False)
                except OSError as exc:
                    log.warning("failed to create the next pipe instance in advance: %s", exc)
            return conn

    def _wait_for_client(self, handle, ov) -> None:
        handles = (HANDLE * 4)(self._connect_event, self._close_event, self._limit_event,
                               self._notice_event)
        while True:
            rc = _k32.WaitForMultipleObjects(4, handles, False, INFINITE)
            if rc != WAIT_OBJECT_0 + 3:
                break
            # Revert failure in a leaked connection - log the event from this thread
            # and keep waiting for the client (the ConnectNamedPipe operation is not touched).
            self._flush_revert_failures(reset=True)
        done = DWORD(0)
        if rc == WAIT_OBJECT_0:
            if not _k32.GetOverlappedResult(handle, byref(ov), byref(done), False):
                err = ctypes.get_last_error()
                self._drop_pending()
                raise _win_error("ConnectNamedPipe(completion)", err)
            return
        wait_err = ctypes.get_last_error()
        # Listener close, leak limit or wait failure: cancel the operation and wait for its
        # completion so that the system no longer accesses the OVERLAPPED structure.
        # Waiting is bounded by IO_WAIT_TIMEOUT_S; not confirmed - a leak (_leak_connect).
        _k32.CancelIoEx(handle, byref(ov))
        if _await_cancelled_io(handle, ov, self._connect_event):
            self._drop_pending()
        else:
            self._leak_connect(handle, ov)
        if rc == WAIT_OBJECT_0 + 1:
            raise ListenerClosed()
        if rc == WAIT_OBJECT_0 + 2:
            raise _LeakLimitReached()
        raise _win_error("WaitForMultipleObjects", wait_err)

    def _leak_connect(self, handle, ov) -> None:
        """Cancellation of a client wait was not confirmed. Call under _accept_lock.

        The pipe instance, OVERLAPPED and the wait event are NOT closed: the system may still
        write into OVERLAPPED and set the event. They go into _leaked_connects and
        are closed when the operation completes (_reap_leaked_connects). A new event is created
        for further waits: the completion of the leaked operation will not wake them falsely.
        The leak is counted by the same counter as leaked connections (_connection_leaked).
        """
        event = self._connect_event
        self._pending = None
        self._leaked_connects.append((handle, ov, event))
        log.error("waiting for a client did not finish even %s s after cancellation: the pipe instance "
                  "leaked (it will be closed when the operation completes)", IO_WAIT_TIMEOUT_S)
        self._connect_event = None
        try:
            self._connect_event = _create_event()
        except OSError as exc:
            log.error("could not create the client wait event: %s", exc)
        try:
            self._connection_leaked()
        except Exception:  # noqa: BLE001
            log.exception("accounting of a leaked client wait failed")

    def _reap_leaked_connects(self) -> None:
        """Close leaked client waits that have already completed. Under _accept_lock; does not raise."""
        still = []
        for handle, ov, event in self._leaked_connects:
            if _io_finished(handle, ov):
                _close_handle(handle)
                if event != self._connect_event:
                    _close_handle(event)
                log.warning("leaked client wait completed: pipe instance closed "
                            "(the leak counter is not decreased)")
            else:
                still.append((handle, ov, event))
        self._leaked_connects = still

    def close(self) -> None:
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
            if self._close_event:
                _k32.SetEvent(self._close_event)
            self._closed_signal.set()
        with self._accept_lock:
            self._release()

    def _release(self) -> None:
        # Accumulated revert failures are logged before the release (close() thread).
        self._flush_revert_failures()
        self._drop_pending()
        if self._leaked_connects:
            self._reap_leaked_connects()
            if self._leaked_connects:
                # These operations are still in progress - their handles and events are not
                # closed (they stay until the process exits; the leak is already counted).
                log.error("leaked client waits not completed when closing the listener: %d",
                          len(self._leaked_connects))
        _close_handle(self._connect_event)
        _close_handle(self._close_event)
        _close_handle(self._limit_event)
        with self._state_lock:
            # Under _state_lock: _leak_revert_failed sets the event under the same lock.
            notice, self._notice_event = self._notice_event, None
        _close_handle(notice)
        self._connect_event = self._close_event = self._limit_event = None
        sd, self._sd = self._sd, None
        self._sa = None
        if sd:
            _k32.LocalFree(sd)


class CoreOnlyListener(WindowsListener):
    """Listener of a pipe available only to the core account (colony-ctl on a single account).

    DACL - one entry for the core SID (build_core_sddl); the window cannot connect.
    The name is set explicitly: there is no default.

    No leak limit: stopping through the core must always work.
    Leaks are counted (leak_count) and logged, but accepting does not stop and they are not
    part of the total limit per core run. Only the core account can connect here.
    """

    def __init__(self, core_sid: str, name: str, read_timeout_ms: int = DEFAULT_READ_TIMEOUT_MS,
                 write_timeout_ms: int = DEFAULT_WRITE_TIMEOUT_MS, *, on_leak=None):
        super().__init__(None, core_sid, name, read_timeout_ms, write_timeout_ms,
                         leak_limit=None, on_leak=on_leak)

    def _make_sddl(self, window_sid, core_sid) -> str:
        return build_core_sddl(core_sid)


class CtlListener(WindowsListener):
    """Listener of the colony-ctl service pipe in variant B: the core is the server, the channel process a client.

    DACL - build_ctl_sddl(core, channel): the channel process has only the client right. The window
    cannot connect. No leak limit, like CoreOnlyListener.
    The name is set explicitly. If the channel SID equals the core SID (single account: tests and the former
    stage 0 mode), the DACL is one core entry (build_core_sddl), like CoreOnlyListener.
    """

    def __init__(self, core_sid: str, chan_sid: str, name: str,
                 read_timeout_ms: int = DEFAULT_READ_TIMEOUT_MS,
                 write_timeout_ms: int = DEFAULT_WRITE_TIMEOUT_MS, *, on_leak=None):
        super().__init__(core_sid, chan_sid, name, read_timeout_ms, write_timeout_ms,
                         leak_limit=None, on_leak=on_leak)

    def _make_sddl(self, core_sid, chan_sid) -> str:
        if clean_sid(core_sid) is not None and clean_sid(core_sid) == clean_sid(chan_sid):
            return build_core_sddl(core_sid)
        return build_ctl_sddl(core_sid, chan_sid)
