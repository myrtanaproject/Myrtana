"""One open node per computer session.

Two windows or processes must not open the same node at the same time. The lock keys on
the NODE ID (the value of the myrtana.id marker, node_marker), not on the file path: an
identical copy of a node folder has the same node id and is blocked too.

Windows: a named kernel mutex "Local\\Myrtana-node-<node_id>" (CreateMutexW) taken with
WaitForSingleObject(handle, 0). WAIT_OBJECT_0 or WAIT_ABANDONED -> we own it; WAIT_TIMEOUT
-> another process holds it. The OS releases the mutex when the owning process dies, so
there is never a stale lock. Nothing is written to the node folder (USB drives may be
read-only; lock files could stay behind after a crash).

A Windows mutex is recursive for its owning thread, so a second acquire in the same process
would succeed; an in-process registry of held node ids refuses it explicitly. The mutex is
owned by the thread that acquired it: call acquire() and release() from the same thread
(the Tk main thread in ui_node_select).

API:
    acquire(node_id) -> NodeLock or None   None: the node is open in another window/process
    acquire_folder(folder) -> NodeLock or None
                                           folder lock for a node being CREATED (no myrtana.id
                                           yet): mutex "Local\\Myrtana-folder-<hash>", hash =
                                           first 32 hex of sha256 of the lowercase, normpath'd
                                           absolute folder path
    release(lock)                          idempotent; None is accepted (both kinds)

Without a lock (the token is returned, nothing ever blocks):
    * node_id None (old nodes without a marker, e.g. a read-only drive): no identity to key
      on, so no lock is possible;
    * non-Windows platforms (the program targets Windows; the fallback only keeps the code
      importable and runnable elsewhere). The in-process registry still applies there.

No paths, passwords or node ids are logged.
"""

import hashlib
import os
import re
import sys
import threading

MUTEX_PREFIX = "Local\\Myrtana-node-"
FOLDER_MUTEX_PREFIX = "Local\\Myrtana-folder-"
_FOLDER_KEY_PREFIX = "folder:"    # registry key of folder locks (node ids never contain ':')

_WAIT_OBJECT_0 = 0x00000000
_WAIT_ABANDONED = 0x00000080
_WAIT_TIMEOUT = 0x00000102
_SAFE_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")

_held = set()                 # node ids locked by this process
_held_guard = threading.Lock()


class NodeLock:
    """Token of a held node lock. handle is the mutex handle (int) or None (no OS lock:
    node_id None or non-Windows). key is the in-process registry key (the node id, or
    "folder:<hash>" for acquire_folder; folder locks have node_id None)."""

    __slots__ = ("node_id", "handle", "released", "key")

    def __init__(self, node_id, handle, key=None):
        self.node_id = node_id
        self.handle = handle
        self.released = False
        self.key = node_id if key is None else key

    @property
    def is_real(self):
        """True if an OS mutex is held (not a fallback token)."""
        return self.handle is not None


def mutex_name(node_id):
    """Kernel object name for node_id. Ids that are not plain hex/word characters (marker
    values are hex) are hashed so the name is always valid."""
    text = str(node_id)
    if not _SAFE_ID.match(text):
        text = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return MUTEX_PREFIX + text


def _kernel32():
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    k.CreateMutexW.restype = wintypes.HANDLE
    k.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k.WaitForSingleObject.restype = wintypes.DWORD
    k.ReleaseMutex.argtypes = [wintypes.HANDLE]
    k.ReleaseMutex.restype = wintypes.BOOL
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.CloseHandle.restype = wintypes.BOOL
    return k


def acquire(node_id):
    """Lock the node for this process. Returns a NodeLock, or None if the node is already
    open in another window or process (or a system call failed, which is treated as
    "cannot lock" so the node is not opened twice by mistake).
    node_id None or non-Windows: a fallback NodeLock (handle None) that never blocks."""
    if node_id is None:
        return NodeLock(None, None)
    return _acquire_named(node_id, node_id, mutex_name(node_id))


def folder_hash(folder):
    """32 hex chars identifying a folder: sha256 of the absolute, normpath'd, lowercase path."""
    norm = os.path.normpath(os.path.abspath(folder.strip())).lower()
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:32]


def folder_mutex_name(folder):
    """Kernel object name of the folder lock for folder."""
    return FOLDER_MUTEX_PREFIX + folder_hash(folder)


def acquire_folder(folder):
    """Lock a FOLDER for this process (creating a new node, when there is no
    myrtana.id yet and so no node id to lock on). Same semantics as acquire(): None if the
    folder is locked by another window/process or already by this process (or a system call
    failed); otherwise a NodeLock (node_id None, key "folder:<hash>") for release().
    folder empty/not a string or non-Windows: a fallback NodeLock that never blocks across
    processes (non-Windows still refuses an in-process duplicate)."""
    if not isinstance(folder, str) or not folder.strip():
        return NodeLock(None, None)
    digest = folder_hash(folder)
    return _acquire_named(None, _FOLDER_KEY_PREFIX + digest, FOLDER_MUTEX_PREFIX + digest)


def _acquire_named(node_id, key, name):
    """Common part of acquire/acquire_folder: in-process registry key, kernel mutex name."""
    with _held_guard:
        if key in _held:
            return None
        if sys.platform != "win32":
            _held.add(key)
            return NodeLock(node_id, None, key)
        k = _kernel32()
        handle = k.CreateMutexW(None, False, name)
        if not handle:
            return None
        rc = k.WaitForSingleObject(handle, 0)
        if rc in (_WAIT_OBJECT_0, _WAIT_ABANDONED):
            _held.add(key)
            return NodeLock(node_id, handle, key)
        k.CloseHandle(handle)          # WAIT_TIMEOUT (held elsewhere) or WAIT_FAILED
        return None


def release(lock):
    """Release a lock from acquire() or acquire_folder(). Safe to call twice or with None.
    Must run on the thread that acquired it (Windows mutex ownership is per thread)."""
    if lock is None or lock.released:
        return
    lock.released = True
    with _held_guard:
        _held.discard(getattr(lock, "key", lock.node_id))
        if lock.handle is not None:
            k = _kernel32()
            try:
                k.ReleaseMutex(lock.handle)
            finally:
                k.CloseHandle(lock.handle)
            lock.handle = None
