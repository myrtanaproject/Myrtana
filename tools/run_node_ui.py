# Deprecated: use tools\myrtana_app.py (one window with Node / Chat / Recovery tabs). Kept, not removed.
"""Launcher of the screens "Create node" / "Open node".

The screens and the logic — crypto\\v2\\ui_node.py (CreateNodeScreen, OpenNodeScreen, NodeMnemonicScreen,
do_create, do_open); the link with the core — core_client.CoreClient over the local channel, as the window
(tools\\core_cli.py, tools\\run_mnemonic_ui.py).

Start from crypto\\v2 with the venv interpreter (under the window account):
    .venv\\Scripts\\python.exe ..\\..\\tools\\run_node_ui.py --pipe <channel name> [--store <file>]

The window offers "Create node" or "Open node". The password is entered in the window (hidden input); in the
command line the password is not passed.

Two modes:
  * with --store PATH — the launcher starts the core itself (spawn_core): with the same interpreter
    crypto\\v2\\core_entry.py --pipe <channel name>, the working folder crypto\\v2, in the environment of the core
    MYRTANA_STORE_PATH = the absolute path PATH (a relative path is taken from the current folder
    of the launcher). Then it connects as a client, retrying up to CORE_START_TIMEOUT_S
    (connect_spawned). The core started by the launcher is stopped when the window is closed
    (CoreProcess.stop: close_node, then CTRL_BREAK — the handler of the core erases the secrets, closes
    the node and exits; if it did not exit in time — kill).
  * without --store — the window "Select node" (crypto\\v2\\ui_node_select.py): the list of nodes
    (%LOCALAPPDATA%\\Myrtana\\nodes.json), "Browse…" (the file keys.sqlite), "Create new node…"
    (a folder). The core is started by the launcher for the chosen path (spawn_core, MYRTANA_STORE_PATH)
    only when "Open"/"Create" is pressed in the password window (CoreSession.connect), and it is stopped on
    "Close node", when the password window is closed without success, and when the window is closed. One node at a time.
    Compatibility with if the window object (ui_factory) cannot run_select
    (replacements in the old tests) — the earlier mode: connection to an already running core by the channel name,
    the expected path — ui_node.expected_store_path; such a core is not stopped.

The window shows the path as the line "Storage: <path>" read only (there is no choice and no input of the path, there is no
Browse button) and checks it before it is sent to the core (ui_node.validate_store_path with expected). If the core
works with another path, it answers itself with a code (NO_STORE_FILE or STORE_EXISTS).

The password, the mnemonic, the path and the replies of the core are not printed and are not written anywhere. The errors are only texts by
codes (ui_node.node_error_text) or constant texts, without the texts of exceptions.
The exit code: 0 — the node is created (after "I have saved it") or opened, 1 — a failure of the communication with the core, the core
did not start, the window did not open or was closed without a result, 2 — wrong arguments.

For the tests the window and the core are not started: main() accepts client_factory, ui_factory, core_factory
and list_path (the path of nodes.json; by default — node_list.default_list_path(environ)).
"""

import argparse
import os
import re
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
V2_DIR = os.path.normpath(os.path.join(HERE, "..", "crypto", "v2"))

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_ARGS = 2
# with --store the node is already open in another window/process (same-identity
# lock crypto\v2\node_lock.py is held elsewhere).
EXIT_NODE_OPEN_ELSEWHERE = 4

PIPE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")   # as local_ipc_win.NAME_RE

# The texts for the user are in English ("all in English").
USAGE = (
    "Myrtana node window.\n"
    "  run_node_ui.py --pipe <pipe name>\n"
    "      opens the \"Choose node\" window: pick a saved node from the list, use \"Browse…\" "
    "to choose a keys.sqlite file, or create a new node in a chosen folder (USB drive or "
    "disk). The core is started for the chosen node (its store file is passed as "
    "MYRTANA_STORE_PATH) and stopped when the node or the window is closed.\n"
    "      The list of nodes is kept in %LOCALAPPDATA%\\Myrtana\\nodes.json.\n"
    "  run_node_ui.py --pipe <pipe name> --store <store file>\n"
    "      starts the core itself with this store file and stops it when the window is closed;\n"
    "      the window shows the store path read-only.\n"
    "The password is entered only in the window.")

ERR_NO_WINDOW = "Could not open the window (no graphical display or tkinter)."
ERR_EXCHANGE = "Exchange with the core failed."
ERR_NODE_OPEN_ELSEWHERE = "This node is already open in another window."   # as ui_node_select
ERR_CORE_START = ("The core did not start (the core process exited or its pipe did not open "
                  "in time). Check that the pipe name is not in use by another core.")

STORE_PATH_ENV = "MYRTANA_STORE_PATH"        # as core_entry.STORE_PATH_ENV
CORE_SCRIPT = os.path.join(V2_DIR, "core_entry.py")
CORE_START_TIMEOUT_S = 15.0                  # waiting for the channel of the started core
CORE_POLL_S = 0.2                            # a pause between the connection attempts
CORE_STOP_TIMEOUT_S = 5.0                    # waiting for the exit of the core after shutdown / CTRL_BREAK
                                             #
MSG_CREATED = "Window closed. Node created and opened in the core."
MSG_OPENED = "Window closed. Node opened."
MSG_CLOSED = "Window closed. Node closed."
MSG_NOTHING = "Window closed. Node was not created or opened."

RESULT_CREATED = "created"
RESULT_OPENED = "opened"
RESULT_CLOSED = "closed"        # opened and closed by the button before leaving the window (exit code 0)


def _ensure_v2_path():
    if V2_DIR not in sys.path:
        sys.path.insert(0, V2_DIR)


def _ui_node():
    _ensure_v2_path()
    import ui_node
    return ui_node


def _node_list():
    _ensure_v2_path()
    import node_list
    return node_list


def _node_marker():
    _ensure_v2_path()
    import node_marker
    return node_marker


def _node_lock():
    _ensure_v2_path()
    import node_lock
    return node_lock


def _default_client_factory(pipe):
    _ensure_v2_path()
    import core_client
    return core_client.CoreClient(pipe)


def _error_text(exc):
    """A text by the exception of the communication with the core (without the text of the exception)."""
    un = _ui_node()
    code = un.error_code(exc)
    if code == "INTERNAL" and not isinstance(getattr(exc, "code", None), str):
        return ERR_EXCHANGE
    return un.node_error_text(code, un.MODE_OPEN)


# ------------------------------------------------------------------ the core started by the launcher

class CoreStartError(Exception):
    """The core did not start. The text is not printed (for the user — ERR_CORE_START)."""


class CoreProcess:
    """The process of the core started by the launcher. alive() — the process is still running;
    stop(client) — stop it (only this core; the launcher does not touch another core)."""

    def __init__(self, proc, use_shutdown=False):
        self._proc = proc
        self._use_shutdown = use_shutdown   # no console here — stop via "shutdown"

    def alive(self):
        return self._proc.poll() is None

    def pid(self):
        """The process identifier of the started core (for the L8 check of the channel server)."""
        return self._proc.pid

    def stop(self, client=None):
        """A normal stop: close_node over a channel still open (errors, for example
        NODE_NOT_OPEN, do not matter), then CTRL_BREAK (Windows; otherwise SIGTERM) — the handler
        of the core (install_emergency_handlers) erases the secrets, closes the node and Tor and exits with
        code 0. If it did not exit within CORE_STOP_TIMEOUT_S or the signal was not delivered — kill. It raises
        no exceptions."""
        if client is not None:
            try:
                client.call("close_node")
            except Exception:  # noqa: BLE001 — the reply does not matter, the text is not printed
                pass
        proc = self._proc
        if proc.poll() is not None:
            return
        if self._use_shutdown and client is not None:
            # this process has no console (windowed Myrtana.exe), CTRL_BREAK cannot
            # reach the core. The core wipes its secrets and exits on "shutdown"; wait up to
            # CORE_STOP_TIMEOUT_S, then kill.
            sent = False
            try:
                client.call("shutdown")
                sent = True
            except Exception:  # noqa: BLE001 — e.g. an older core: fall back to CTRL_BREAK
                pass
            if sent:
                try:
                    proc.wait(timeout=CORE_STOP_TIMEOUT_S)
                    return
                except Exception:  # noqa: BLE001
                    pass
                try:
                    proc.kill()
                    proc.wait(timeout=CORE_STOP_TIMEOUT_S)
                except Exception:  # noqa: BLE001
                    pass
                return
        try:
            if sys.platform == "win32":
                import signal
                proc.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                proc.terminate()
            proc.wait(timeout=CORE_STOP_TIMEOUT_S)
            return
        except Exception:  # noqa: BLE001 — the signal was not delivered or did not finish in time
            pass
        try:
            proc.kill()
            proc.wait(timeout=CORE_STOP_TIMEOUT_S)
        except Exception:  # noqa: BLE001
            pass


def spawn_core(pipe, store_path):
    """Start the core: the same interpreter, crypto\\v2\\core_entry.py --pipe <pipe>, the working
    folder crypto\\v2 (as in the description of core_entry.py), MYRTANA_STORE_PATH = store_path in the environment
    of the core. The output of the core is not shown (DEVNULL). On Windows — its own process group
    (CREATE_NEW_PROCESS_GROUP), so that CTRL_BREAK at stop reaches only the core.
    Returns CoreProcess; on a start failure — CoreStartError.

    if this process has no console (the windowed Myrtana.exe, pythonw.exe), the returned
    CoreProcess stops the core with the "shutdown" command (wipe, then exit 0) instead of
    CTRL_BREAK, which needs a shared console. A core started by a GUI-subsystem executable has
    no console even with CREATE_NEW_CONSOLE, so a hidden console of its own does not help."""
    env = dict(os.environ)
    env[STORE_PATH_ENV] = store_path
    kwargs = {}
    use_shutdown = False
    if sys.platform == "win32":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        use_shutdown = not _has_console()
    try:
        proc = subprocess.Popen(
            [sys.executable, CORE_SCRIPT, "--pipe", pipe], cwd=V2_DIR, env=env,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            **kwargs)
    except Exception:  # noqa: BLE001 — the text of the exception (with paths) is not printed
        raise CoreStartError() from None
    return CoreProcess(proc, use_shutdown=use_shutdown)


def _has_console():
    """True if this process is attached to a console (Windows). On error — True (the
    previous behaviour: CTRL_BREAK through the shared console)."""
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)   # own instance: argtypes local
        fn = k32.GetConsoleProcessList
        fn.argtypes = (ctypes.POINTER(wintypes.DWORD), wintypes.DWORD)
        fn.restype = wintypes.DWORD
        buf = (wintypes.DWORD * 4)()
        return fn(buf, 4) != 0
    except Exception:  # noqa: BLE001
        return True


def connect_spawned(core, pipe, client_factory, *, timeout=None, sleep=time.sleep,
                    clock=time.monotonic):
    """Connect to the started core: attempts of client_factory(pipe).__enter__() until success or
    until timeout (by default CORE_START_TIMEOUT_S). The process of the core has exited — at once CoreStartError.
    If after the connection the process of the core has already finished — the channel belongs to another core (the name
    is taken, FILE_FLAG_FIRST_PIPE_INSTANCE), the connection is closed, CoreStartError.
    L8: if the channel server process is not the started core (server_pid_matches), the connection is
    closed before any command, CoreStartError.
    Returns the open client."""
    limit = CORE_START_TIMEOUT_S if timeout is None else timeout
    deadline = clock() + limit
    while True:
        if not core.alive():
            raise CoreStartError()
        try:
            client = client_factory(pipe)
            client.__enter__()
        except Exception:  # noqa: BLE001 — the channel is not yet open
            if clock() >= deadline:
                raise CoreStartError() from None
            sleep(CORE_POLL_S)
            continue
        if not core.alive() or not _spawned_server_ok(core, client):
            try:
                client.__exit__(None, None, None)
            except Exception:  # noqa: BLE001
                pass
            raise CoreStartError()
        return client


def _valid_pid(v):
    return not isinstance(v, bool) and isinstance(v, int) and v > 0


def server_pid_matches(actual, expected, parent_of=None):
    """L8: True only if the channel server process identifier `actual` is the started core `expected`
    itself, or its direct child (parent_of(actual) == expected): a venv python.exe on Windows is a
    redirector that runs the real interpreter as a child process. Identifiers must be positive
    integers; anything else, or a failing parent_of, — False (closed mode)."""
    if not _valid_pid(actual) or not _valid_pid(expected):
        return False
    if actual == expected:
        return True
    if parent_of is None:
        return False
    try:
        parent = parent_of(actual)
    except Exception:  # noqa: BLE001
        return False
    return _valid_pid(parent) and parent == expected


def _parent_pid(pid):
    """The parent process identifier of `pid` (Windows, Toolhelp32 snapshot) or None."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wintypes.DWORD), ("szExeFile", ctypes.c_wchar * 260)]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)   # own instance: argtypes local
    snap_fn = k32.CreateToolhelp32Snapshot
    snap_fn.argtypes = (wintypes.DWORD, wintypes.DWORD)
    snap_fn.restype = ctypes.c_void_p
    first = k32.Process32FirstW
    first.argtypes = (ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W))
    first.restype = wintypes.BOOL
    nxt = k32.Process32NextW
    nxt.argtypes = (ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W))
    nxt.restype = wintypes.BOOL
    close = k32.CloseHandle
    close.argtypes = (ctypes.c_void_p,)
    close.restype = wintypes.BOOL
    TH32CS_SNAPPROCESS = 0x00000002
    snap = snap_fn(TH32CS_SNAPPROCESS, 0)
    if snap in (None, ctypes.c_void_p(-1).value):
        return None
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = first(snap, ctypes.byref(entry))
        while ok:
            if entry.th32ProcessID == pid:
                return int(entry.th32ParentProcessID)
            ok = nxt(snap, ctypes.byref(entry))
        return None
    finally:
        close(snap)


def _spawned_server_ok(core, client, parent_of=None):
    """L8: the channel must be held by the core process this launcher started (or its direct child,
    see server_pid_matches), not by another process of the same user that took the name first. The
    check runs before any command is sent.

    A core object without pid() or a client without server_pid() (test doubles) is not checked; when
    both are present, a missing or unreadable identifier is a refusal."""
    core_pid = getattr(core, "pid", None)
    client_pid = getattr(client, "server_pid", None)
    if not callable(core_pid) or not callable(client_pid):
        return True
    try:
        return server_pid_matches(client_pid(), core_pid(),
                                  _parent_pid if parent_of is None else parent_of)
    except Exception:  # noqa: BLE001 — the text (Win32 codes) is not printed
        return False


class CoreSession:
    """The core for the node chosen in the window "Select node". One node at a time:
    connect(path) — the core for this path (already started for the same path and alive — the same connection;
    another path — the earlier core is stopped, a new one is started with MYRTANA_STORE_PATH = path); stop() — close_node,
    stop of the core, closing of the connection. connect is called in the thread of the request of the password window, stop — in the window's thread: a common lock.
    A start failure — CoreStartError (the text without paths)."""

    def __init__(self, pipe, client_factory, spawn=None):
        self._pipe = pipe
        self._client_factory = client_factory
        self._spawn = spawn_core if spawn is None else spawn
        self._lock = threading.Lock()
        self._core = None
        self._client = None
        self._path = None

    @property
    def path(self):
        return self._path

    def active(self):
        return self._core is not None

    def connect(self, path):
        path = os.path.abspath(path)
        with self._lock:
            if (self._core is not None and self._client is not None
                    and os.path.normcase(self._path) == os.path.normcase(path)
                    and self._core.alive()):
                return self._client
            self._stop_locked()
            core = None
            try:
                core = self._spawn(self._pipe, path)
                client = connect_spawned(core, self._pipe, self._client_factory)
            except Exception:  # noqa: BLE001 — the text of the exception (with paths) is not printed
                if core is not None:
                    core.stop(None)
                raise CoreStartError() from None
            self._core, self._client, self._path = core, client, path
            return client

    def stop(self):
        with self._lock:
            self._stop_locked()

    def _stop_locked(self):
        core, client = self._core, self._client
        self._core = self._client = self._path = None
        if core is not None:
            core.stop(client)
        if client is not None:
            try:
                client.__exit__(None, None, None)
            except Exception:  # noqa: BLE001
                pass


# ------------------------------------------------------------------ the window (tkinter)

class TkUi:
    """The window of choice "Create" / "Open" and the screens of ui_node. The root is created in the constructor
    (before the connection to the core), so that the absence of a screen is noticed at once."""

    def __init__(self):
        import tkinter as tk
        self._tk = tk
        self._root = tk.Tk()
        self._root.withdraw()

    def run(self, client, expected_path):
        """Show the window of choice and the screens until closing. Returns RESULT_CREATED,
        RESULT_OPENED or None."""
        un = _ui_node()
        tk = self._tk
        root = self._root
        result = []
        current = []

        def finish(kind):
            result.append(kind)
            root.quit()

        def back_to_chooser():
            current.clear()
            if not result:
                root.deiconify()

        def open_screen(cls, kind):
            if current:
                return
            screen = cls(root, client, on_success=lambda: finish(kind),
                         expected_path=expected_path)
            win = screen.show()
            current.append(screen)

            def on_close():
                screen.close()
                back_to_chooser()

            win.protocol("WM_DELETE_WINDOW", on_close)
            root.withdraw()

        root.title(un.CHOOSER_TITLE)
        root.resizable(False, False)
        tk.Label(root, text=un.CHOOSER_PROMPT).pack(padx=24, pady=(16, 8))
        tk.Button(root, text=un.CHOOSER_CREATE, width=24,
                  command=lambda: open_screen(un.CreateNodeScreen, RESULT_CREATED)
                  ).pack(padx=24, pady=4)
        tk.Button(root, text=un.CHOOSER_OPEN, width=24,
                  command=lambda: open_screen(un.OpenNodeScreen, RESULT_OPENED)
                  ).pack(padx=24, pady=(4, 16))
        root.protocol("WM_DELETE_WINDOW", root.quit)
        root.deiconify()
        try:
            root.lift()
            root.focus_force()
        except Exception:  # noqa: BLE001
            pass
        root.mainloop()
        for screen in current:
            try:
                screen.close()
            except Exception:  # noqa: BLE001
                pass
        current.clear()
        return result[0] if result else None

    def run_select(self, session, list_path):
        """the window "Select node" (ui_node_select.NodeSelectScreen) until closing.
        session — CoreSession (connect/stop). Returns RESULT_CREATED, RESULT_OPENED or None."""
        _ensure_v2_path()
        import ui_node_select
        screen = ui_node_select.NodeSelectScreen(self._root, list_path, session.connect,
                                                 session.stop)
        return screen.run()

    def close(self):
        root, self._root = self._root, None
        if root is not None:
            try:
                root.destroy()
            except Exception:  # noqa: BLE001
                pass


# ------------------------------------------------------------------ work

def run_ui(pipe, expected_path, *, client_factory, ui_factory, err, spawn=None):
    """The window (ui_factory) -> [the core: spawn(pipe, expected_path)] -> connection to the core -> choice
    and the screens until the window is closed. spawn=None — the core is already running, connection by the channel name, the core
    is not stopped. spawn is set — the core is started after the check of the window and is stopped
    (CoreProcess.stop) on any exit after the start. Returns the exit code; the outcome — a line in err."""
    try:
        ui = ui_factory()
    except Exception:  # noqa: BLE001 — the text of the exception is not printed
        print(ERR_NO_WINDOW, file=err)
        return EXIT_FAILED
    core = None
    client = None
    try:
        if spawn is not None:
            try:
                core = spawn(pipe, expected_path)
                client = connect_spawned(core, pipe, client_factory)
            except Exception:  # noqa: BLE001 — only the constant text, without paths
                if core is not None:
                    core.stop(None)        # the process is started, but the channel did not open — remove it
                print(ERR_CORE_START, file=err)
                return EXIT_FAILED
        else:
            try:
                client = client_factory(pipe)
                client.__enter__()
            except Exception as e:  # noqa: BLE001
                print(_error_text(e), file=err)
                return EXIT_FAILED
        try:
            outcome = ui.run(client, expected_path)
        finally:
            if core is not None:
                core.stop(client)          # close_node over a channel still open, then exit
                core = None
            try:
                client.__exit__(None, None, None)
            except Exception:  # noqa: BLE001
                pass
        if outcome == RESULT_CREATED:
            print(MSG_CREATED, file=err)
            return EXIT_OK
        if outcome == RESULT_OPENED:
            print(MSG_OPENED, file=err)
            return EXIT_OK
        print(MSG_NOTHING, file=err)
        return EXIT_FAILED
    finally:
        ui.close()


def _take_store_lock(store, err):
    """take the same-identity node lock for --store PATH, so the "Choose node"
    window and this launcher cannot open the same node at once.

    Returns (lock_or_None, exit_code_or_None):
      * exit code not None — the node is already open elsewhere; ERR_NODE_OPEN_ELSEWHERE was
        printed to err and the caller must return this code without starting the core;
      * otherwise — lock is the NodeLock to release (node_lock.release) after the window
        closes, or None when no lock is taken.
    The store is not a node yet (the store file does not exist, CHECK_NOT_FOUND — the node is
    being created; with no store file a marker is not read either) — the FOLDER of the store
    is locked instead (node_lock.acquire_folder), so two windows/launchers cannot create or
    open the same folder at once.
    An existing store with no marker file (check ok, node_id None: there is no node identity
    to lock on) — the FOLDER of the store is locked too, the same folder lock as above, so
    two windows/launchers cannot open such a store at once.
    No lock is taken when the store check fails otherwise (invalid stores, e.g. a file that is
    not a node, keep being reported as before, by the window/core). Must be called on the
    thread that later releases the lock."""
    path = os.path.abspath(store)
    nm = _node_marker()
    check = nm.check_node_file(path)
    if not check.ok and check.code == nm.CHECK_NOT_FOUND:
        lock = _node_lock().acquire_folder(os.path.dirname(path))
    elif not check.ok:
        return None, None
    elif check.node_id is None:
        # Existing store without myrtana.id: lock by folder (no node id to lock on).
        lock = _node_lock().acquire_folder(os.path.dirname(path))
    else:
        lock = _node_lock().acquire(check.node_id)
    if lock is None:
        print(ERR_NODE_OPEN_ELSEWHERE, file=err)
        return None, EXIT_NODE_OPEN_ELSEWHERE
    return lock, None


def _outcome_exit(outcome, err):
    if outcome == RESULT_CREATED:
        print(MSG_CREATED, file=err)
        return EXIT_OK
    if outcome == RESULT_OPENED:
        print(MSG_OPENED, file=err)
        return EXIT_OK
    if outcome == RESULT_CLOSED:
        print(MSG_CLOSED, file=err)
        return EXIT_OK
    print(MSG_NOTHING, file=err)
    return EXIT_FAILED


def run_select(pipe, list_path, *, client_factory, ui_factory, err, spawn=None,
               legacy_expected=None):
    """, the start without --store: the window (ui_factory) -> ui.run_select(CoreSession,
    list_path) until the window is closed; the core is started for the chosen node and is stopped on
    any exit (CoreSession.stop). A window object without run_select (replacements of the old tests) —
    the earlier mode run_ui(pipe, legacy_expected) without starting the core. Returns the exit code."""
    try:
        ui = ui_factory()
    except Exception:  # noqa: BLE001 — the text of the exception is not printed
        print(ERR_NO_WINDOW, file=err)
        return EXIT_FAILED
    if not callable(getattr(ui, "run_select", None)):
        return run_ui(pipe, legacy_expected, client_factory=client_factory,
                      ui_factory=lambda: ui, err=err, spawn=None)
    session = CoreSession(pipe, client_factory, spawn)
    try:
        try:
            outcome = ui.run_select(session, list_path)
        finally:
            session.stop()
        return _outcome_exit(outcome, err)
    finally:
        ui.close()


# ------------------------------------------------------------------ argument parsing

class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise SystemExit(EXIT_ARGS)


def parse_args(argv):
    """argv -> (the channel name, the path of the store of the core or None) or None for wrong arguments."""
    argv = list(argv)
    if not argv:
        return None
    p = _Parser(prog="run_node_ui.py", add_help=False)
    p.add_argument("--pipe", required=True)
    p.add_argument("--store", default=None)
    try:
        ns = p.parse_args(argv)
    except SystemExit:
        return None
    if not PIPE_NAME_RE.match(ns.pipe):
        return None
    if ns.store is not None and not ns.store.strip():
        return None
    return ns.pipe, (ns.store.strip() if ns.store is not None else None)


def main(argv=None, *, client_factory=None, ui_factory=None, err=None, environ=None,
         core_factory=None, list_path=None):
    """The entry point. client_factory(pipe) -> a client with __enter__/__exit__ and call(name, **kw)
    (CoreClient); ui_factory() -> an object with run(client, expected_path) -> "created"/"opened"/None,
    run_select(session, list_path) and close() (TkUi);
    core_factory(pipe, store_path) -> an object with alive() and stop(client) (spawn_core).
    environ — the environment for the path of nodes.json and the earlier expected path of the core; list_path —
    the path of nodes.json (by default node_list.default_list_path(environ)). They are replaced in the tests."""
    err = sys.stderr if err is None else err
    if argv is None:
        argv = sys.argv[1:]
    parsed = parse_args(argv)
    if parsed is None:
        print(USAGE, file=err)
        return EXIT_ARGS
    pipe, store = parsed
    factory = _default_client_factory if client_factory is None else client_factory
    make_ui = TkUi if ui_factory is None else ui_factory
    spawn = spawn_core if core_factory is None else core_factory
    if store is not None:
        # the core works from crypto\v2, therefore the path is absolute from the current folder of the launcher
        expected = os.path.abspath(store)
        # same-identity lock before the core is started (see _take_store_lock).
        lock, code = _take_store_lock(store, err)
        if code is not None:
            return code
        try:
            return run_ui(pipe, expected, client_factory=factory, ui_factory=make_ui, err=err,
                          spawn=spawn)
        finally:
            _node_lock().release(lock)
    # without --store — the window "Select node".
    if list_path is None:
        list_path = _node_list().default_list_path(environ)
    legacy_expected = _ui_node().expected_store_path(environ)
    return run_select(pipe, list_path, client_factory=factory, ui_factory=make_ui, err=err,
                      spawn=spawn, legacy_expected=legacy_expected)


if __name__ == "__main__":
    sys.exit(main())
