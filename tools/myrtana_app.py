"""Myrtana app: one window with the tabs Node / Chat / Recovery.

The tabs are built from the existing screens, their logic is not rewritten:
    Node     — crypto\\v2\\ui_node_select.NodeSelectScreen (choose / create / open / close a node),
               or, with --store PATH, the "Create node" / "Open node" screens of crypto\\v2\\ui_node
               for that store (as tools\\run_node_ui.py --store,);
    Chat     — crypto\\v2\\ui_chat.CoreContactsScreen embedded in the tab (chats open as windows);
    Recovery — crypto\\v2\\ui_mnemonic.RestoreScreen (restore a node from its 12 words). The
               recovery phrase itself is shown only once, when a node is created (Node tab).

One core connection per open node for the whole app. The core serves one client connection at
a time (core_ipc.serve), so a second window would get no answer (ERR_CORE_BUSY in
run_chat_ui.py). Here the core is started by this app (run_node_ui.spawn_core, the same path
as run_node_ui.py) and every tab uses the ONE client it opened:
    * AppCoreSession wraps run_node_ui.CoreSession and hands out one ui_chat.SharedClient per
      core connection (connect(path) for the same live core returns the same object);
    * the Chat tab gets that SharedClient only while the Node tab has a node open
      (NodeSelectScreen on_state_change -> App.sync); with no open node it shows
      MSG_OPEN_NODE_FIRST;
    * closing the node (Node tab "Close node", cancelled password window, window close) closes
      the Chat tab session first (AppCoreSession.before_stop -> App.close_chat), then the core.
Notifications (core events) are not part of.

new incoming messages are noticed by polling (there are no core events): every
NOTIFY_POLL_MS, only while a node is open, NotifyPoller calls contacts_list and then
messages_list(contact, limit=1) for each contact through the same SharedClient (nowait, Tk
thread; a busy connection skips the tick). No message text is read. The first complete poll
only records the msg_ids seen (baseline). A later IN message with a new msg_id shows
"New message from <name>" in the status line at the bottom of the main window; if no Myrtana
window has the keyboard focus, the taskbar button flashes (FlashWindowEx
via ctypes).

Node locks are unchanged: ui_node_select takes the node-id lock (folder lock only for a folder
without a marker); with --store, run_node_ui._take_store_lock is used as in run_node_ui.py. The
node list (nodes.json) is not updated by --store.

Run from crypto\\v2 with the venv interpreter:
    .venv\\Scripts\\python.exe ..\\..\\tools\\myrtana_app.py
    .venv\\Scripts\\python.exe ..\\..\\tools\\myrtana_app.py --pipe <pipe name> [--store <store file>]
Without --pipe a pipe name unique to this process is used (DEFAULT_PIPE_FMT).

Passwords, recovery phrases, message texts and full paths are not printed or logged. Errors are
fixed texts only. Exit code: 0 — window closed, 1 — no window or the core did not start,
2 — invalid arguments, 4 — with --store the node is open in another window.

For tests no window is opened by the pure parts: parse_args, AppCoreSession, ChatTab (screen
and placeholder factories can be replaced), chat_status_text, new_incoming_ids, notify_text,
should_flash, NotifyPoller (root, focus and flash can be replaced).
"""

import argparse
import logging
import os
import secrets
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import run_node_ui as rnu  # noqa: E402 — the tools folder is put on sys.path above

rnu._ensure_v2_path()

import node_list  # noqa: E402
import node_lock  # noqa: E402
import ui_about  # noqa: E402
import ui_card  # noqa: E402
import ui_chat  # noqa: E402
import ui_mnemonic  # noqa: E402
import ui_node  # noqa: E402
import ui_node_select  # noqa: E402
import win_shutdown  # noqa: E402

EXIT_OK = rnu.EXIT_OK
EXIT_FAILED = rnu.EXIT_FAILED
EXIT_ARGS = rnu.EXIT_ARGS
EXIT_NODE_OPEN_ELSEWHERE = rnu.EXIT_NODE_OPEN_ELSEWHERE

# %d — process id, %s — a random suffix (L8: the name is not predictable for another process of
# the same user); the result matches run_node_ui.PIPE_NAME_RE.
DEFAULT_PIPE_FMT = "myrtana-app-%d-%s"
PIPE_SUFFIX_BYTES = 16                    # random bytes of the pipe name suffix (32 hex characters)
# Chosen once per process, so that default_pipe() is stable within the process.
_PIPE_SUFFIX = secrets.token_hex(PIPE_SUFFIX_BYTES)
STOP_WAIT_S = 5.0                         # wait for a running chat request before stopping
NOTIFY_POLL_MS = 5000                     # new message poll period, 5 s
NOTIFY_MESSAGES_LIMIT = 1                 # messages_list limit per contact (core accepts 1..100)
# FlashWindowEx flags: flash the taskbar button until the window comes to the foreground.
FLASHW_TRAY = 0x00000002
FLASHW_TIMERNOFG = 0x0000000C

# ------------------------------------------------------------------ texts (English)

APP_TITLE = "Myrtana"
TAB_NODE = "Node"
TAB_CHAT = "Chat"
TAB_RECOVERY = "Recovery"
TAB_ABOUT = ui_about.TAB_ABOUT

MSG_OPEN_NODE_FIRST = "Open a node first."
MSG_CLOSE_NODE_FIRST = ui_node_select.MSG_CLOSE_FIRST

RECOVERY_BACKUP_HEADER = "Recovery phrase backup"
RECOVERY_BACKUP_TEXT = ("The recovery phrase (12 words) is shown only once, when a node is "
                        "created in the Node tab. The core does not keep it, so it cannot be "
                        "shown again. Write the words on paper.")
RECOVERY_RESTORE_HEADER = "Restore a node"
RECOVERY_RESTORE_TEXT = ("Restore a node from its 12 words into a new store file. The node "
                         "must be closed.")
BUTTON_RESTORE = "Restore node…"
RESTORE_FOLDER_TITLE = "Choose a folder for the restored node (USB drive or disk)"
MSG_RESTORE_WINDOW_OPEN = "Finish or close the restore window first."
MSG_RESTORED_SELECT = ("Node restored in the folder \"%s\". Open it in the Node tab: "
                       "\"Browse…\" and choose its keys.sqlite file.")
MSG_RESTORED_STORE = "Node restored and open."

# status line of the main window.
MSG_NEW_MESSAGE_FROM = "New message from %s"
MSG_NEW_MESSAGE = "New message"
MSG_NOTIFY_POLL_ERROR = "Could not check for new messages."

USAGE = (
    "Myrtana app (tabs Node, Chat, Recovery, About).\n"
    "  myrtana_app.py [--pipe <pipe name>]\n"
    "      opens the Node tab with the \"Choose node\" screen; the core is started for the\n"
    "      chosen node and stopped when the node or the window is closed.\n"
    "  myrtana_app.py [--pipe <pipe name>] --store <store file>\n"
    "      starts the core with this store file (as run_node_ui.py --store) and stops it when\n"
    "      the window is closed.\n"
    "The password is entered only in the window.")

ERR_NO_WINDOW = rnu.ERR_NO_WINDOW
ERR_CORE_START = rnu.ERR_CORE_START

_log = logging.getLogger("myrtana.app")


def _print(text, err):
    """print to err; err may be None (pythonw has no console)."""
    if err is None:
        return
    try:
        print(text, file=err)
    except Exception:  # noqa: BLE001
        pass


def chat_status_text(node_open):
    """Text of the Chat tab placeholder: MSG_OPEN_NODE_FIRST when no node is open, else ""."""
    return "" if node_open else MSG_OPEN_NODE_FIRST


# ------------------------------------------------------------------ arguments

class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise SystemExit(EXIT_ARGS)


def default_pipe():
    return DEFAULT_PIPE_FMT % (os.getpid(), _PIPE_SUFFIX)


def parse_args(argv):
    """argv -> (pipe name, store path or None) or None for invalid arguments.
    No arguments — (default_pipe(), None). --pipe is optional (default_pipe())."""
    argv = list(argv)
    p = _Parser(prog="myrtana_app.py", add_help=False)
    p.add_argument("--pipe", default=None)
    p.add_argument("--store", default=None)
    try:
        ns = p.parse_args(argv)
    except SystemExit:
        return None
    pipe = default_pipe() if ns.pipe is None else ns.pipe
    if not rnu.PIPE_NAME_RE.match(pipe):
        return None
    if ns.store is not None and not ns.store.strip():
        return None
    return pipe, (ns.store.strip() if ns.store is not None else None)


# ------------------------------------------------------------------ one core connection

def _stop_with_shared(shared, stop):
    """Run stop() while holding the SharedClient lock (waits up to STOP_WAIT_S for a running
    request, e.g. a chat send; then stops anyway). Exceptions of stop are not raised."""
    lock = getattr(shared, "_lock", None) if shared is not None else None
    got = False
    if lock is not None:
        try:
            got = lock.acquire(timeout=STOP_WAIT_S)
        except Exception:  # noqa: BLE001
            got = False
    try:
        stop()
    except Exception:  # noqa: BLE001 — no exception text
        _log.warning("core stop failed")
    finally:
        if got:
            lock.release()


class AppCoreSession:
    """One core and ONE client connection for the open node, shared by all tabs.
    connect(path) -> ui_chat.SharedClient (run_node_ui.CoreSession starts the core for the path;
    the same live core for the same path — the same SharedClient). stop() — before_stop()
    (closes the Chat tab, main thread only), then close_node and stop the core.
    connections — how many core connections were opened (one per started core)."""

    def __init__(self, pipe, client_factory, spawn=None, before_stop=None):
        self._session = rnu.CoreSession(pipe, client_factory, spawn)
        self._guard = threading.Lock()
        self._raw = None
        self._shared = None
        self.before_stop = before_stop
        self.connections = 0

    @property
    def client(self):
        """The SharedClient of the running core, or None."""
        with self._guard:
            return self._shared

    @property
    def path(self):
        return self._session.path

    def active(self):
        return self._session.active()

    def connect(self, path):
        raw = self._session.connect(path)
        with self._guard:
            if raw is not self._raw or self._shared is None:
                self._raw = raw
                self._shared = ui_chat.SharedClient(raw)
                self.connections += 1
            return self._shared

    def stop(self):
        cb = self.before_stop
        if cb is not None and threading.current_thread() is threading.main_thread():
            try:
                cb()
            except Exception:  # noqa: BLE001
                _log.warning("before_stop failed")
        with self._guard:
            shared = self._shared
            self._shared = self._raw = None
        _stop_with_shared(shared, self._session.stop)
        with self._guard:
            # a connect that finished while stopping must not leave a stale client
            if not self._session.active():
                self._shared = self._raw = None


class _CoreStartFailed(Exception):
    """The core for a restore did not start (code is not a core code: generic restore text)."""
    code = "CORE_START_FAILED"


class _LazyClient:
    """Client for RestoreScreen in the "Choose node" mode: the core for path is started on the
    first call (in the restore worker thread) through AppCoreSession.connect."""

    def __init__(self, connect, path):
        self._connect = connect
        self._path = path

    def call(self, name, **kwargs):
        try:
            client = self._connect(self._path)
        except Exception:  # noqa: BLE001 — no paths in texts
            raise _CoreStartFailed() from None
        return client.call(name, **kwargs)


# ------------------------------------------------------------------ Chat tab

class AppContactsScreen(ui_chat.CoreContactsScreen):
    """CoreContactsScreen with "Show my card" as the first button of the bar (before
    "Open chat"). on_show_card() opens the card window; None — no card button. The button
    is enabled only while node_open() is true (the screen itself exists only then)."""

    def __init__(self, master, client, entries, on_show_card=None, **kwargs):
        super().__init__(master, client, entries, **kwargs)
        self._on_show_card = on_show_card
        self.card_button = None

    def _add_buttons(self, bar):
        super()._add_buttons(bar)
        if self._on_show_card is None:
            return
        import tkinter as tk
        children = bar.winfo_children()
        first = children[0] if children else None          # "Open chat"
        self.card_button = tk.Button(bar, text=ui_card.CARD_BUTTON, command=self._on_show_card,
                                     state="normal" if self.add_contact_enabled() else "disabled")
        if first is not None:
            self.card_button.pack(side="left", padx=(0, 6), before=first)
        else:
            self.card_button.pack(side="left", padx=(0, 6))

    def _update_add_button(self):
        enabled = super()._update_add_button()
        if self.card_button is not None:
            try:
                self.card_button.config(state="normal" if enabled else "disabled")
            except Exception:  # noqa: BLE001
                pass
        return enabled

    def close(self):
        self.card_button = None
        super().close()


def _default_chat_screen(parent, client, node_open=None, on_show_card=None):
    # the screen (with "Add contact") exists only while a node is open; ChatTab
    # replaces it with the placeholder on close. node_open() — is this client still the open
    # node's client (ChatTab passes it); None — always enabled. on_show_card() — the
    # "Show my card" button (first in the bar); None — no such button.
    screen = AppContactsScreen(parent, client, [], on_show_card=on_show_card, embed=True,
                               node_open=node_open)
    screen.show()
    return screen


def _default_placeholder(parent, text, card_button=True):
    """No open node: the "Open a node first." text and the buttons of the contacts screen
    ("Show my card", "Open chat", "Add contact" —) shown disabled. card_button=False — without
    "Show my card". Returns one frame (destroy())."""
    import tkinter as tk
    frame = tk.Frame(parent)
    frame.pack(fill="both", expand=True)
    bar = tk.Frame(frame)
    bar.pack(padx=16, pady=(16, 4), anchor="w")
    labels = (ui_chat.OPEN_CHAT_BUTTON, ui_chat.ADD_CONTACT_BUTTON)
    if card_button:
        labels = (ui_card.CARD_BUTTON,) + labels
    for label in labels:
        tk.Button(bar, text=label, state="disabled").pack(side="left", padx=(0, 6))
    tk.Label(frame, text=text, wraplength=480, justify="left").pack(
        padx=16, pady=(4, 16), anchor="w")
    return frame


class ChatTab:
    """Chat tab: CoreContactsScreen with the app's one SharedClient while a node is open,
    otherwise the placeholder text MSG_OPEN_NODE_FIRST. set_client(None) closes the contacts
    screen and all its chat windows."""

    def __init__(self, parent, make_screen=None, make_placeholder=None, on_show_card=None):
        self._parent = parent
        # on_show_card() — "Show my card" in the default screen and placeholder; None — none.
        self._on_show_card = on_show_card
        self._make_screen = self._default_screen if make_screen is None else make_screen
        self._make_placeholder = (self._default_placeholder if make_placeholder is None
                                  else make_placeholder)
        self._client = None
        self.screen = None
        self.placeholder = None
        self._show_placeholder()

    @property
    def client(self):
        return self._client

    def node_open(self):
        """a node is open in the app (the tab has a client)."""
        return self._client is not None

    def _default_screen(self, parent, client):
        return _default_chat_screen(parent, client,
                                    node_open=lambda: self._client is client,
                                    on_show_card=self._on_show_card)

    def _default_placeholder(self, parent, text):
        return _default_placeholder(parent, text, card_button=self._on_show_card is not None)

    def _show_placeholder(self):
        if self.placeholder is None:
            self.placeholder = self._make_placeholder(self._parent, chat_status_text(False))

    def _hide_placeholder(self):
        label, self.placeholder = self.placeholder, None
        if label is not None:
            try:
                label.destroy()
            except Exception:  # noqa: BLE001
                pass

    def set_client(self, client):
        if client is self._client:
            return
        self._close_screen()
        self._client = client
        if client is None:
            self._show_placeholder()
            return
        self._hide_placeholder()
        try:
            self.screen = self._make_screen(self._parent, client)
        except Exception:  # noqa: BLE001 — no exception text
            _log.warning("chat screen failed")
            self.screen = None
            self._client = None
            self._show_placeholder()

    def _close_screen(self):
        screen, self.screen = self.screen, None
        if screen is not None:
            try:
                screen.close()
            except Exception:  # noqa: BLE001
                pass

    def refresh(self):
        if self.screen is not None:
            try:
                self.screen.refresh()
            except Exception:  # noqa: BLE001
                pass


# ------------------------------------------------------------------ new message notice

def new_incoming_ids(messages, seen_ids):
    """msg_ids (in the given order, no repeats) of incoming (IN) messages whose msg_id is not
    in seen_ids (set / dict / list). messages — items as ui_chat.parse_messages_reply returns.
    No core call, no message text."""
    seen = set(seen_ids or ())
    out = []
    for m in messages or ():
        if not isinstance(m, dict) or m.get("direction") != ui_chat.DIR_IN:
            continue
        mid = m.get("msg_id")
        if isinstance(mid, str) and mid not in seen:
            seen.add(mid)
            out.append(mid)
    return out


def notify_text(name, short_address):
    """Status line text: "New message from <name>"; an empty name — the short address; both
    empty — "New message". Never the full address or the message text."""
    for value in (name, short_address):
        if isinstance(value, str) and value.strip() and value.strip() != ui_chat.NO_VALUE:
            return MSG_NEW_MESSAGE_FROM % value.strip()
    return MSG_NEW_MESSAGE


def should_flash(has_focus):
    """Taskbar flash only when no Myrtana window has the focus (no sound)."""
    return not has_focus


def app_has_focus(root):
    """True if a window of this Tk app (main window or a chat window) has the keyboard focus
    ("focus -displayof"; empty when another program is active or the window is minimized)."""
    try:
        return bool(str(root.tk.call("focus", "-displayof", root._w)))
    except Exception:  # noqa: BLE001
        return False


_flash_warned = []


def _warn_flash_once():
    if not _flash_warned:
        _flash_warned.append(True)
        _log.warning("taskbar flash is not available")


def flash_taskbar(root):
    """Flash the main window's taskbar button (FlashWindowEx, user32, through ctypes) until
    the window comes to the foreground. Any failure: False, a log warning (once), no raise."""
    if sys.platform != "win32":
        _warn_flash_once()
        return False
    try:
        import ctypes
        from ctypes import wintypes

        class FLASHWINFO(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.UINT), ("hwnd", wintypes.HWND),
                        ("dwFlags", wintypes.DWORD), ("uCount", wintypes.UINT),
                        ("dwTimeout", wintypes.DWORD)]

        hwnd = int(root.wm_frame(), 16)    # top-level wrapper window, as win_shutdown
        info = FLASHWINFO(ctypes.sizeof(FLASHWINFO), hwnd, FLASHW_TRAY | FLASHW_TIMERNOFG,
                          0, 0)
        func = ctypes.WinDLL("user32").FlashWindowEx
        func.argtypes = [ctypes.POINTER(FLASHWINFO)]
        func.restype = wintypes.BOOL
        func(ctypes.byref(info))           # the result is the previous state, not an error
        return True
    except Exception:  # noqa: BLE001 — no exception text
        _warn_flash_once()
        return False


class NotifyPoller:
    """Polls the open node for new incoming messages on the Tk thread with root.after.
    set_client(SharedClient) starts polling (new baseline), set_client(None) / stop() stops it
    and clears the status text. set_status(text) — the main window status line. has_focus(),
    flash() defaults to app_has_focus / flash_taskbar. No sound is played."""

    def __init__(self, root, set_status, has_focus=None, flash=None):
        self._root = root
        self._set_status = set_status
        self._has_focus = (lambda: app_has_focus(root)) if has_focus is None else has_focus
        self._flash = (lambda: flash_taskbar(root)) if flash is None else flash
        self._client = None
        self._after_id = None
        self._seen = set()          # msg_ids already seen (baseline and later polls)
        self._baseline = False      # True after the first complete poll
        self._poll_error = None     # poll error shown (shown once until it changes)
        self._shown = ""            # text this poller put in the status line

    @property
    def active(self):
        return self._client is not None

    def set_client(self, client):
        if client is self._client:
            return
        self.stop()
        if client is None:
            return
        self._client = client
        self._schedule()

    def stop(self):
        after_id, self._after_id = self._after_id, None
        if after_id is not None:
            try:
                self._root.after_cancel(after_id)
            except Exception:  # noqa: BLE001
                pass
        self._client = None
        self._seen = set()
        self._baseline = False
        self._poll_error = None
        if self._shown:
            self._show("")

    def _show(self, text):
        self._shown = text
        try:
            self._set_status(text)
        except Exception:  # noqa: BLE001
            pass

    def _schedule(self):
        try:
            self._after_id = self._root.after(NOTIFY_POLL_MS, self._tick)
        except Exception:  # noqa: BLE001 — window already destroyed
            self._after_id = None

    def _tick(self):
        self._after_id = None
        client = self._client
        if client is None:
            return
        try:
            self.poll_once(client.nowait())
        except Exception:  # noqa: BLE001 — no exception text; keep polling
            _log.warning("new message poll failed")
        if self._client is client and self._after_id is None:
            self._schedule()

    def poll_once(self, client):
        """One poll: contacts_list, then messages_list(contact, limit=1) per contact. A busy
        connection skips the poll quietly; seen msg_ids are updated only after a complete poll.
        Returns the list of (msg_id, contact entry) notified (empty on baseline or error)."""
        busy = ui_chat.error_text("BUSY")
        ok, contacts = ui_chat.load_contacts_from_core(client)
        if not ok:
            if contacts != busy:
                self._poll_failed()
            return []
        found, ids = [], set()
        for entry in contacts:
            ok, msgs = ui_chat.load_messages(client, entry["ik"], limit=NOTIFY_MESSAGES_LIMIT)
            if not ok:
                if msgs != busy:
                    self._poll_failed()
                return []
            found.extend((mid, entry) for mid in new_incoming_ids(msgs, self._seen))
            ids.update(m["msg_id"] for m in msgs)
        self._poll_ok()
        self._seen |= ids
        if not self._baseline:
            self._baseline = True        # first poll after open: old messages, no notice
            return []
        if found:
            self._notify(found[-1][1])
        return found

    def _poll_failed(self):
        text, self._poll_error = ui_chat.poll_error_once(self._poll_error,
                                                         MSG_NOTIFY_POLL_ERROR)
        if text is not None:
            self._show(text)

    def _poll_ok(self):
        old, self._poll_error = self._poll_error, None
        if old is not None and self._shown == old:
            self._show("")

    def _notify(self, entry):
        self._show(notify_text(entry.get("name"), ui_chat.short_ik(entry.get("ik"))))
        try:
            focused = bool(self._has_focus())
        except Exception:  # noqa: BLE001
            focused = False
        if not should_flash(focused):
            return
        try:
            self._flash()
        except Exception:  # noqa: BLE001
            _log.warning("taskbar flash failed")


# ------------------------------------------------------------------ Node tab panels

class SelectNodePanel:
    """Node tab, no --store: ui_node_select.NodeSelectScreen built into the tab."""

    def __init__(self, root, parent, list_path, session, on_change, on_show_chat=None):
        # on_show_chat() — shows the Chat tab (double click on the open node's row).
        self.screen = ui_node_select.NodeSelectScreen(
            root, list_path, session.connect, session.stop,
            on_state_change=lambda _st: on_change(), on_show_chat=on_show_chat)
        self.screen.build(parent)

    def is_open(self):
        return self.screen.state.is_open

    def begin_external(self):
        return self.screen.begin_external()

    def end_external(self):
        self.screen.end_external()

    def request_window_close(self):
        self.screen.request_window_close()

    def finish(self):
        return self.screen.finish()


class StoreNodePanel:
    """Node tab with --store PATH: "Create node" / "Open node" (ui_node screens, as
    run_node_ui.TkUi.run) for this store with the app's one client, plus "Close node"."""

    def __init__(self, root, parent, store_path, client, on_change, before_close):
        import tkinter as tk
        self._root = root
        self._store = store_path
        self._client = client
        self._on_change = on_change
        self._before_close = before_close
        self.state = ui_node_select.SelectorState()
        self._screen = None
        tk.Label(parent, text=ui_node.CHOOSER_PROMPT).pack(padx=16, pady=(16, 4), anchor="w")
        row = tk.Frame(parent)
        row.pack(padx=16, pady=4, anchor="w")
        self._choose_buttons = []
        for text, cls, kind in ((ui_node.CHOOSER_CREATE, ui_node.CreateNodeScreen,
                                 ui_node_select.RESULT_CREATED),
                                (ui_node.CHOOSER_OPEN, ui_node.OpenNodeScreen,
                                 ui_node_select.RESULT_OPENED)):
            b = tk.Button(row, text=text, width=16,
                          command=lambda c=cls, k=kind: self._open_screen(c, k))
            b.pack(side="left", padx=(0, 6))
            self._choose_buttons.append(b)
        self._close_button = tk.Button(row, text=ui_node_select.BUTTON_CLOSE_NODE,
                                       command=self.close_node)
        self._close_button.pack(side="left", padx=(12, 0))
        self._status = tk.Label(parent, text="", wraplength=480, justify="left")
        self._status.pack(padx=16, pady=(4, 16), anchor="w")
        self._apply_state()

    def _set_status(self, text):
        self._status.config(text=text)

    def _apply_state(self):
        st = self.state
        locked = st.is_open or st.busy
        for b in self._choose_buttons:
            b.config(state="disabled" if locked else "normal")
        self._close_button.config(state="normal" if st.is_open else "disabled")
        if st.is_open:
            self._set_status(ui_node_select.MSG_NODE_OPEN
                             % node_list.folder_name(st.open_path))
        try:
            self._on_change()
        except Exception:  # noqa: BLE001
            _log.warning("state change callback failed")

    def is_open(self):
        return self.state.is_open

    def _open_screen(self, cls, kind):
        ok, err = self.state.begin()
        if not ok:
            self._set_status(err)
            return

        def on_success():
            self._close_screen()
            self.state.mark_open(self._store, kind)
            self._apply_state()

        screen = cls(self._root, self._client, on_success=on_success,
                     expected_path=self._store)
        self._screen = screen
        win = screen.show()
        win.protocol("WM_DELETE_WINDOW", self._cancel_screen)
        self._apply_state()

    def _close_screen(self):
        screen, self._screen = self._screen, None
        if screen is not None:
            try:
                screen.close()
            except Exception:  # noqa: BLE001
                pass

    def _cancel_screen(self):
        self._close_screen()
        self.state.end()
        self._apply_state()

    def close_node(self):
        if not self.state.is_open:
            return
        try:
            self._before_close()
        except Exception:  # noqa: BLE001
            pass
        try:
            self._client.call("close_node")
        except Exception:  # noqa: BLE001 — NODE_NOT_OPEN etc.: not shown
            pass
        self.state.mark_closed()
        self._apply_state()
        self._set_status(ui_node_select.MSG_NODE_CLOSED)

    def mark_restored(self):
        """Recovery tab restored the node into this store: restore_node opens it in the core."""
        self.state.mark_open(self._store, ui_node_select.RESULT_OPENED)
        self._apply_state()

    def begin_external(self):
        ok, err = self.state.begin()
        self._apply_state()
        return ok, err

    def end_external(self):
        self.state.end()
        self._apply_state()

    def request_window_close(self):
        action = self.state.close_request()
        if action == ui_node_select.ACTION_WARN_REMOVABLE:
            from tkinter import messagebox
            if not messagebox.askyesno(ui_node_select.WARN_DRIVE_TITLE,
                                       ui_node_select.WARN_REMOVE_DRIVE_ASK,
                                       icon="warning", parent=self._root):
                self._set_status(ui_node_select.WARN_REMOVE_DRIVE)
                return
        self._close_screen()
        self._root.quit()

    def finish(self):
        self._close_screen()
        return self.state.outcome


# ------------------------------------------------------------------ Recovery tab

class RecoveryTab:
    """Recovery tab: backup note (the phrase is shown only at creation) and "Restore node…"
    (ui_mnemonic.RestoreScreen). prepare() -> (client, on_done), (None, text) or None
    (cancelled); on_done(ok) -> text or None is called once when the restore window closes
    or the restore succeeds."""

    def __init__(self, root, parent, prepare):
        import tkinter as tk
        self._root = root
        self._prepare = prepare
        self._screen = None
        self._done = None
        bold = ("TkDefaultFont", 10, "bold")
        tk.Label(parent, text=RECOVERY_BACKUP_HEADER, font=bold).pack(
            padx=16, pady=(16, 2), anchor="w")
        tk.Label(parent, text=RECOVERY_BACKUP_TEXT, wraplength=480, justify="left").pack(
            padx=16, anchor="w")
        tk.Label(parent, text=RECOVERY_RESTORE_HEADER, font=bold).pack(
            padx=16, pady=(16, 2), anchor="w")
        tk.Label(parent, text=RECOVERY_RESTORE_TEXT, wraplength=480, justify="left").pack(
            padx=16, anchor="w")
        self._button = tk.Button(parent, text=BUTTON_RESTORE, command=self.start_restore)
        self._button.pack(padx=16, pady=8, anchor="w")
        self._status = tk.Label(parent, text="", wraplength=480, justify="left")
        self._status.pack(padx=16, pady=(0, 16), anchor="w")

    @property
    def busy(self):
        return self._screen is not None

    def update(self, node_open):
        if self._screen is not None:
            return
        self._button.config(state="disabled" if node_open else "normal")
        self._status.config(text=MSG_CLOSE_NODE_FIRST if node_open else "")

    def start_restore(self):
        if self._screen is not None:
            self._status.config(text=MSG_RESTORE_WINDOW_OPEN)
            return
        prepared = self._prepare()
        if prepared is None:
            return
        if prepared[0] is None:
            self._status.config(text=prepared[1])
            return
        client, on_done = prepared
        self._done = on_done
        screen = ui_mnemonic.RestoreScreen(self._root, client, on_success=self._restored)
        self._screen = screen
        win = screen.show()
        win.protocol("WM_DELETE_WINDOW", self.cancel)
        self._button.config(state="disabled")

    def _finish(self, ok):
        screen, self._screen = self._screen, None
        if screen is not None:
            try:
                screen.close()
            except Exception:  # noqa: BLE001
                pass
        # The button state is set before on_done: on_done changes the node state, and the
        # resulting App.sync -> update() sets the final button state and text.
        self._button.config(state="normal")
        cb, self._done = self._done, None
        text = None
        if cb is not None:
            try:
                text = cb(ok)
            except Exception:  # noqa: BLE001
                _log.warning("restore cleanup failed")
        return text

    def _restored(self):
        text = self._finish(True)
        self._status.config(text=text or ui_mnemonic.RESTORE_DONE)

    def cancel(self):
        """Close the restore window without success (also on app exit)."""
        if self._screen is None and self._done is None:
            return
        self._finish(False)
        self._status.config(text="")


# ------------------------------------------------------------------ the app window

class App:
    """One window: ttk.Notebook with Node / Chat / Recovery. Exactly one of session (no --store)
    or (store_path, client) (with --store) is given."""

    def __init__(self, root, *, list_path=None, session=None, store_path=None, client=None):
        import tkinter as tk
        from tkinter import ttk
        self._root = root
        self._session = session
        self._store = store_path
        self._store_client = client
        self.node_panel = self.chat = self.recovery = None
        # the core stop of the run mode (the same one that runs after the window
        # closes); called on Windows session end. Set by run_select_mode / run_store_mode.
        self.end_session_stop = None
        root.title(APP_TITLE)
        # status line at the bottom of the main window (new message notice). Packed
        # before the notebook so it stays visible when the window is made smaller.
        self._notify_status = tk.Label(root, text="", anchor="w", justify="left")
        self._notify_status.pack(side="bottom", fill="x", padx=16, pady=(0, 6))
        self.notifier = NotifyPoller(root, self._set_notify_status)
        nb = ttk.Notebook(root)
        nb.pack(fill="both", expand=True)
        self._nb = nb
        node_tab, chat_tab, rec_tab = tk.Frame(nb), tk.Frame(nb), tk.Frame(nb)
        nb.add(node_tab, text=TAB_NODE)
        nb.add(chat_tab, text=TAB_CHAT)
        nb.add(rec_tab, text=TAB_RECOVERY)
        # About tab (fourth); needs no open node, not touched by sync.
        about_tab = tk.Frame(nb)
        nb.add(about_tab, text=TAB_ABOUT)
        self.about = ui_about.AboutTab(about_tab)
        self._chat_frame = chat_tab
        # "Show my card" is the first button of the Chat tab (enabled only while a node is
        # open); its error text goes to this line at the bottom of the tab. Packed before
        # the contacts screen so it keeps its place below it.
        self._card_status = tk.Label(chat_tab, text="", wraplength=480, justify="left")
        self._card_status.pack(side="bottom", padx=16, pady=(0, 8), anchor="w")
        self.chat = ChatTab(chat_tab, on_show_card=self.show_card)
        self.recovery = RecoveryTab(root, rec_tab, self._prepare_restore)
        if session is not None:
            session.before_stop = self.close_chat
            self.node_panel = SelectNodePanel(root, node_tab, list_path, session, self.sync,
                                              on_show_chat=self.show_chat_tab)
        else:
            self.node_panel = StoreNodePanel(root, node_tab, store_path, client, self.sync,
                                             self.close_chat)
        nb.bind("<<NotebookTabChanged>>", self._tab_changed)
        root.protocol("WM_DELETE_WINDOW", self._on_window_close)
        self.sync()

    # --- the one client
    def client(self):
        if self._session is not None:
            return self._session.client
        return self._store_client

    def sync(self):
        """Node state changed: the Chat tab gets the one client only while a node is open."""
        if self.node_panel is None or self.chat is None or self.recovery is None:
            return                         # still building
        node_open = self.node_panel.is_open()
        self.chat.set_client(self.client() if node_open else None)
        notifier = getattr(self, "notifier", None)          # absent in Tk-less tests
        if notifier is not None:
            notifier.set_client(self.client() if node_open else None)
        self.recovery.update(node_open)
        # "Show my card" lives in the Chat tab: the contacts screen (node open) or the
        # disabled placeholder button (no node) — set_client above switches them.
        card_status = getattr(self, "_card_status", None)   # absent in Tk-less tests
        if card_status is not None and not node_open:
            card_status.config(text="")

    def show_card(self):
        """read the node's own card (own_card) and show it in a read-only window."""
        client = self.client() if self.node_panel.is_open() else None
        if client is None:
            self._card_status.config(text=ui_card.ERR_CARD_NOT_OPEN)
            return
        ok, value = ui_card.fetch_card(client)
        if not ok:
            self._card_status.config(text=value)
            return
        self._card_status.config(text="")
        ui_card.CardScreen(self._root, value).show()

    def show_chat_tab(self):
        """select the Chat tab (ttk.Notebook.select); no notebook — nothing."""
        nb = getattr(self, "_nb", None)
        frame = getattr(self, "_chat_frame", None)
        if nb is None or frame is None:
            return
        nb.select(frame)

    def _set_notify_status(self, text):
        label = getattr(self, "_notify_status", None)
        if label is not None:
            label.config(text=text)

    def close_chat(self):
        # the new message poll stops with the Chat tab (before the core stops).
        notifier = getattr(self, "notifier", None)
        if notifier is not None:
            notifier.stop()
        if self.chat is not None:
            self.chat.set_client(None)

    def _tab_changed(self, _event=None):
        try:
            if self._nb.nametowidget(self._nb.select()) is self._chat_frame:
                self.chat.refresh()
        except Exception:  # noqa: BLE001
            pass

    # --- restore
    def _prepare_restore(self):
        if self.node_panel.is_open():
            return None, MSG_CLOSE_NODE_FIRST
        if self._session is None:
            return self._prepare_restore_store()
        return self._prepare_restore_select()

    def _prepare_restore_store(self):
        ok, err = self.node_panel.begin_external()
        if not ok:
            return None, err
        panel = self.node_panel

        def on_done(ok):
            panel.end_external()
            if ok:
                panel.mark_restored()
                return MSG_RESTORED_STORE
            return None

        return self._store_client, on_done

    def _prepare_restore_select(self):
        from tkinter import filedialog
        folder = filedialog.askdirectory(parent=self._root, title=RESTORE_FOLDER_TITLE,
                                         mustexist=True)
        if not folder:
            return None
        ok, err, path = ui_node_select.create_choice(folder)
        if not ok:
            return None, err
        lock = node_lock.acquire_folder(os.path.dirname(path))
        if lock is None:
            return None, ui_node_select.ERR_NODE_OPEN_ELSEWHERE
        ok, err = self.node_panel.begin_external()
        if not ok:
            node_lock.release(lock)
            return None, err
        session, panel = self._session, self.node_panel

        def on_done(ok):
            # restore_node opens the node in the core: close it and stop the core, so the
            # node is opened again (with its password) from the Node tab.
            session.stop()
            node_lock.release(lock)
            panel.end_external()
            return (MSG_RESTORED_SELECT % node_list.folder_name(path)) if ok else None

        return _LazyClient(session.connect, path), on_done

    # --- window
    def _on_window_close(self):
        self.recovery.cancel()
        self.node_panel.request_window_close()

    def run(self):
        root = self._root
        root.deiconify()
        try:
            root.lift()
            root.focus_force()
        except Exception:  # noqa: BLE001
            pass
        # after deiconify, so the top-level wrapper window exists. Failure is
        # logged by win_shutdown and the app runs without the hook.
        win_shutdown.install(root, self._on_end_session,
                             wipe_on_query=win_shutdown.WIPE_ON_QUERY_END_SESSION)
        root.mainloop()
        return self.shutdown()

    def _on_end_session(self):
        """Windows shutdown / logoff (window thread, inside WM_QUERYENDSESSION).
        Same as closing the window, without dialogs: close the restore window and the Chat
        tab, run the mode's core stop (close_node, then "shutdown", up to STOP_WAIT_S), then
        leave the main loop (the normal cleanup after it runs if the session goes on)."""
        try:
            self.recovery.cancel()
        except Exception:  # noqa: BLE001
            pass
        self.close_chat()
        stop = self.end_session_stop
        if stop is not None:
            stop()
        try:
            self._root.quit()
        except Exception:  # noqa: BLE001
            pass

    def shutdown(self):
        """After the main loop: restore window, chat, node panel (locks)."""
        try:
            self.recovery.cancel()
        except Exception:  # noqa: BLE001
            pass
        self.close_chat()
        return self.node_panel.finish()


# ------------------------------------------------------------------ run

def _make_root():
    import tkinter as tk
    root = tk.Tk()
    root.withdraw()
    # window icon of the main window is the logo in 16, 32 and 256 px; missing
    # sizes are skipped, default icon if none can be read.
    ui_about.set_window_icon(root, paths=ui_about.window_icon_paths())
    return root


def _show_error(root, text):
    try:
        from tkinter import messagebox
        messagebox.showerror(APP_TITLE, text, parent=root)
    except Exception:  # noqa: BLE001
        pass


def run_select_mode(root, pipe, list_path, *, client_factory, spawn, app_factory=App):
    session = AppCoreSession(pipe, client_factory, spawn)

    def stop_core():
        session.before_stop = None          # the Chat tab is already closed by the caller
        session.stop()                      # no core running: nothing to do

    try:
        app = app_factory(root, list_path=list_path, session=session)
        app.end_session_stop = stop_core    # same stop on Windows session end
        app.run()
    finally:
        stop_core()
    return EXIT_OK


def run_store_mode(root, pipe, store, *, client_factory, spawn, err, app_factory=App):
    expected = os.path.abspath(store)
    lock, code = rnu._take_store_lock(store, err)
    if code is not None:
        _show_error(root, rnu.ERR_NODE_OPEN_ELSEWHERE)
        return code
    core = raw = shared = None
    stopped = []

    def stop_core():
        # Once only: after the window closes, or earlier on Windows session end.
        if core is None or stopped:
            return
        stopped.append(True)
        _stop_with_shared(shared, lambda: core.stop(raw))

    try:
        try:
            core = spawn(pipe, expected)
            raw = rnu.connect_spawned(core, pipe, client_factory)
        except Exception:  # noqa: BLE001 — fixed text only, no paths
            if core is not None:
                core.stop(None)
                core = None
            _print(ERR_CORE_START, err)
            _show_error(root, ERR_CORE_START)
            return EXIT_FAILED
        shared = ui_chat.SharedClient(raw)
        app = app_factory(root, store_path=expected, client=shared)
        app.end_session_stop = stop_core    # same stop on Windows session end
        app.run()
        return EXIT_OK
    finally:
        stop_core()
        if raw is not None:
            try:
                raw.__exit__(None, None, None)
            except Exception:  # noqa: BLE001
                pass
        node_lock.release(lock)


def main(argv=None, *, client_factory=None, core_factory=None, root_factory=None, err=None,
         environ=None, list_path=None, app_factory=None):
    """Entry point. client_factory(pipe) -> CoreClient-like; core_factory(pipe, store_path) ->
    CoreProcess-like (run_node_ui.spawn_core); root_factory() -> Tk root; app_factory — App.
    Replaced in tests."""
    err = sys.stderr if err is None else err
    if argv is None:
        argv = sys.argv[1:]
    parsed = parse_args(argv)
    if parsed is None:
        _print(USAGE, err)
        return EXIT_ARGS
    pipe, store = parsed
    factory = rnu._default_client_factory if client_factory is None else client_factory
    spawn = rnu.spawn_core if core_factory is None else core_factory
    make_app = App if app_factory is None else app_factory
    try:
        root = (_make_root if root_factory is None else root_factory)()
    except Exception:  # noqa: BLE001 — no exception text
        _print(ERR_NO_WINDOW, err)
        return EXIT_FAILED
    try:
        if store is not None:
            return run_store_mode(root, pipe, store, client_factory=factory, spawn=spawn,
                                  err=err, app_factory=make_app)
        if list_path is None:
            list_path = node_list.default_list_path(environ)
        return run_select_mode(root, pipe, list_path, client_factory=factory, spawn=spawn,
                               app_factory=make_app)
    finally:
        try:
            root.destroy()
        except Exception:  # noqa: BLE001
            pass


if __name__ == "__main__":
    sys.exit(main())
