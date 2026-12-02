"""Pinning of secret buffers in physical memory (VirtualLock).

lock(buf) / unlock(buf): kernel32.VirtualLock / VirtualUnlock for a non-empty bytearray:
pages holding the buffer are not paged out to the swap file while the process is alive and the buffer is pinned.
This is a best-effort protection:
  - on non-Windows systems nothing is done, and False is returned;
  - any failure (working-set limit, ctypes failure, wrong type) gives False; no exception is raised,
    so the node keeps working;
  - VirtualLock works page by page: unlock of one buffer removes the pinning from the whole page
    (and from a neighbouring buffer on the same page); a process dump and hibernation are not protected.
Buffer addresses and contents are neither printed nor logged.
"""

import ctypes
import sys

__all__ = ["lock", "unlock"]

_kernel32 = None


def _k32():
    """kernel32 with the VirtualLock/VirtualUnlock prototypes, or None (not Windows, or loading failed)."""
    global _kernel32
    if _kernel32 is None:
        if sys.platform != "win32":
            _kernel32 = False
        else:
            try:
                k = ctypes.WinDLL("kernel32", use_last_error=True)
                for fn in (k.VirtualLock, k.VirtualUnlock):
                    fn.argtypes = (ctypes.c_void_p, ctypes.c_size_t)
                    fn.restype = ctypes.c_int
                _kernel32 = k
            except Exception:
                _kernel32 = False
    return _kernel32 or None


def _call(name: str, buf) -> bool:
    if not isinstance(buf, bytearray) or not len(buf):
        return False
    try:
        k = _k32()
        if k is None:
            return False
        view = (ctypes.c_char * len(buf)).from_buffer(buf)
        try:
            return bool(getattr(k, name)(ctypes.addressof(view), len(buf)))
        finally:
            del view
    except Exception:
        return False


def lock(buf) -> bool:
    """Pin the pages of a bytearray in memory. True means pinned, False means not (no exceptions)."""
    return _call("VirtualLock", buf)


def unlock(buf) -> bool:
    """Remove the pinning (call before erasing and releasing the buffer). Errors are swallowed: False."""
    return _call("VirtualUnlock", buf)
