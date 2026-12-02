""" step 3: stop the core when Windows shuts down or the user logs off.

install(root, on_end_session) subclasses the Tk root's top-level window (the wrapper HWND
from "wm frame") with ctypes and watches WM_QUERYENDSESSION / WM_ENDSESSION. On the first of
them (WM_ENDSESSION only when the session really ends) on_end_session() is called once,
synchronously, in the window thread; then the session end is allowed (WM_QUERYENDSESSION
returns 1). With wipe_on_query=False (the app: WIPE_ON_QUERY_END_SESSION, pre-audit I3) only
WM_ENDSESSION with wParam=TRUE calls it, so a cancelled shutdown does not wipe the secrets. on_end_session must do the same stop as closing the window and must not block
longer than about STOP_WAIT_S.

Non-Windows or any failure (no window, ctypes error): install returns False, logs one warning
(fixed English text, no paths, no exception text) and changes nothing.

For tests: get_hwnd(root) -> int and subclass(hwnd, dispatch) -> keep-alive object are
injectable; EndSessionHook.dispatch holds the message logic without ctypes.
"""

import logging
import sys

WM_QUERYENDSESSION = 0x0011
WM_ENDSESSION = 0x0016
GWLP_WNDPROC = -4

LOG_NOT_INSTALLED = "end-session hook not installed"
LOG_STOP_FAILED = "end-session stop failed"

_log = logging.getLogger("myrtana.win_shutdown")

# Keep-alive references: the ctypes WNDPROC must live as long as the window (if it is
# garbage-collected, Windows calls freed memory).
_installed = []


# Pre-audit I3: WM_QUERYENDSESSION only asks whether the session may end; another application
# can still cancel the shutdown. False — the stop (wipe of the secrets, stop of the core) runs only
# on WM_ENDSESSION with wParam=TRUE, when the session really ends. The app uses this value; the
# EndSessionHook / install default (True) keeps the earlier behaviour for other callers.
WIPE_ON_QUERY_END_SESSION = False


class EndSessionHook:
    """Message logic of the subclassed window. dispatch(msg, wparam, lparam, call_old) ->
    LRESULT; call_old() runs the previous window procedure for this message.

    wipe_on_query=False (I3): WM_QUERYENDSESSION does not call on_end_session (the session end
    may still be cancelled); only WM_ENDSESSION with wParam=TRUE does."""

    def __init__(self, on_end_session, wipe_on_query=True):
        self._on_end_session = on_end_session
        self._wipe_on_query = bool(wipe_on_query)
        self.done = False

    def run_once(self):
        if self.done:
            return
        self.done = True
        try:
            self._on_end_session()
        except Exception:  # noqa: BLE001 — no exception text
            _log.warning(LOG_STOP_FAILED)

    def dispatch(self, msg, wparam, lparam, call_old):
        if msg == WM_QUERYENDSESSION:
            if self._wipe_on_query:
                self.run_once()
            try:
                call_old()                 # let Tk see the message too
            except Exception:  # noqa: BLE001
                pass
            return 1                       # allow the session to end
        if msg == WM_ENDSESSION and wparam:
            self.run_once()                # in case WM_QUERYENDSESSION was not seen
        return call_old()


def _root_hwnd(root):
    """HWND of the Tk root's top-level wrapper window (needs the window mapped once)."""
    try:
        root.update_idletasks()
    except Exception:  # noqa: BLE001
        pass
    return int(root.wm_frame(), 16)


def _subclass_hwnd(hwnd, dispatch):
    """Replace the window procedure of hwnd; returns the objects to keep alive."""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    lresult = ctypes.c_ssize_t
    wndproc_type = ctypes.WINFUNCTYPE(lresult, wintypes.HWND, wintypes.UINT,
                                      wintypes.WPARAM, wintypes.LPARAM)
    call_window_proc = user32.CallWindowProcW
    call_window_proc.restype = lresult
    call_window_proc.argtypes = [ctypes.c_void_p, wintypes.HWND, wintypes.UINT,
                                 wintypes.WPARAM, wintypes.LPARAM]
    def_window_proc = user32.DefWindowProcW
    def_window_proc.restype = lresult
    def_window_proc.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM,
                                wintypes.LPARAM]
    if ctypes.sizeof(ctypes.c_void_p) == 8:
        set_window_long = user32.SetWindowLongPtrW
    else:
        set_window_long = user32.SetWindowLongW
    set_window_long.restype = ctypes.c_void_p
    set_window_long.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]

    old = [None]

    def call_old(h, msg, wparam, lparam):
        if old[0]:
            return call_window_proc(old[0], h, msg, wparam, lparam)
        return def_window_proc(h, msg, wparam, lparam)

    def proc(h, msg, wparam, lparam):
        try:
            return dispatch(msg, wparam, lparam, lambda: call_old(h, msg, wparam, lparam))
        except BaseException:  # noqa: BLE001 — never let an exception out of a WNDPROC
            try:
                return call_old(h, msg, wparam, lparam)
            except BaseException:  # noqa: BLE001
                return 0

    callback = wndproc_type(proc)
    ctypes.set_last_error(0)
    prev = set_window_long(hwnd, GWLP_WNDPROC, ctypes.cast(callback, ctypes.c_void_p))
    if not prev:
        raise OSError("SetWindowLongPtrW failed")
    old[0] = prev
    return (callback, proc, old, user32)


def install(root, on_end_session, *, platform=None, get_hwnd=None, subclass=None,
            wipe_on_query=True):
    """Watch Windows session end for the Tk root. Returns True if the hook is installed;
    False (and nothing changed) on non-Windows or on any failure. wipe_on_query — see
    EndSessionHook (the app passes WIPE_ON_QUERY_END_SESSION)."""
    platform = sys.platform if platform is None else platform
    if platform != "win32":
        return False
    get_hwnd = _root_hwnd if get_hwnd is None else get_hwnd
    subclass = _subclass_hwnd if subclass is None else subclass
    try:
        hwnd = get_hwnd(root)
        if not hwnd:
            raise OSError("no window")
        hook = EndSessionHook(on_end_session, wipe_on_query=wipe_on_query)
        keep = subclass(hwnd, hook.dispatch)
    except Exception:  # noqa: BLE001 — no paths, no exception text
        _log.warning(LOG_NOT_INSTALLED)
        return False
    _installed.append((hook, keep))
    return True
