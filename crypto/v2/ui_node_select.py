"""The window "Select node".

The user starts the program (tools\\run_node_ui.py without --store) and in one window:
    * chooses a node from the list (%LOCALAPPDATA%\\Myrtana\\nodes.json, node_list) with the status —
      "ready", "ready (drive letter changed)", "not found — insert the drive", …;
    * or "Browse…" — the standard Windows dialog of choosing the file keys.sqlite; the file is checked
      (node_marker.check_node_file: the marker myrtana.id next to it or the structure of the storage.py database);
      not a node — a clear error, the file is not opened and not remembered; a node — it is remembered
      in the list (if there is no marker, it is created);
    * or "Create new node…" — the standard dialog of choosing a folder (a flash drive or a disk), then the creation window
      (ui_node.CreateNodeScreen with the button of choosing a folder), the mnemonic once, the marker
      myrtana.id and the entry in the list.
The password is always requested (ui_node.OpenNodeScreen / CreateNodeScreen). The core for the chosen
path is started by the launcher (connect(path)) only when "Open"/"Create" is pressed in the password window;
there are no new commands of the core and no protocol changes: the path is still set to the core by MYRTANA_STORE_PATH.

One node at a time (SelectorState): while the node is open (or the password window is open), the choice buttons
are disabled, the window shows "Close the node first."; "Close node" closes the node (stops the core).
Closing the window while the node is open on a removable drive (GetDriveType == DRIVE_REMOVABLE) —
a warning "Close the node before removing the drive." with a question; the emergency erasing
is not changed (the core does it).

Pure functions (without tkinter, tested without a screen):
    check_text(code)                         -> the text by the code of node_marker.check_node_file
    browse_choice(path, ...)                 -> (ok, text, entry) — the check of the file from Browse
    open_choice(entry, roots=None, ...)      -> (ok, text, path, entry) — a node from the list
    create_choice(folder)                    -> (ok, text, the path of keys.sqlite) — the folder of the new node
    is_open_row(entry, resolved_path, open_path), row_text(entry, status, resolved_path,
        open_path)                           -> the row of the open node shows "open"
    remember(list_path, entries, entry, replace_path=None) -> (entries, a message or None)
    can_remove(entry, resolved_path, state), remove_prompt(entry),
    forget(list_path, entries, entry)        -> "Remove from list": only the entry in nodes.json
                                                is removed, the node files are never deleted
    SelectorState                            -> one node at a time, the action on closing the window
                                                (can_open(node_id): the same identity is refused)
The screen on tkinter — NodeSelectScreen (tkinter and filedialog are imported only in it).

one node in one window/process at a time, across processes (node_lock: a named
Windows mutex keyed on the node id from myrtana.id, so an identical copy of the folder is
blocked too). The lock is taken before the password window opens when the node id is known
(nothing is connected if it is held elsewhere: ERR_NODE_OPEN_ELSEWHERE), otherwise when the
node opens successfully (then the just-started core is stopped again). It is released when
the password window is cancelled, the node is closed or the window exits.
Creating a node (no myrtana.id yet, no node id): the FOLDER is locked (node_lock.acquire_folder)
right after it is chosen and before the create window opens (held elsewhere:
ERR_NODE_OPEN_ELSEWHERE, the window is not opened); "Choose folder…" in the create window moves
the folder lock to the new folder. On success the node-id lock is taken first and only then
the folder lock is released (no gap); if the new node has no node id (the marker is not written) the
folder lock is kept while the node is open. Cancelling the create window releases it.
Opening an existing node without myrtana.id (node_id None, from the list or Browse): the
FOLDER is locked the same way before the password window opens (held elsewhere:
ERR_NODE_OPEN_ELSEWHERE) and kept while the node is open.
a list entry without a node id whose folder HAS a valid myrtana.id gets the marker's
id written into it on open (node_list.backfill_node_id in open_choice; Browse takes the id
from the marker), the list is saved, and the open is locked by NODE ID. The folder lock is
left only for a folder with no readable marker (creation, or an old store without marker).

The password, the mnemonic and the full paths are not written to the log. The texts for the user are in English.
"""

import logging
import os

import node_list
import node_lock
import node_marker
import ui_node

# ------------------------------------------------------------------ texts

SELECT_TITLE = "Choose node"
SELECT_PROMPT = "Your Myrtana nodes:"
BUTTON_OPEN = "Open"
BUTTON_BROWSE = "Browse…"
BUTTON_CREATE = "Create new node…"
BUTTON_REFRESH = "Refresh"
BUTTON_CLOSE_NODE = "Close node"
BUTTON_REMOVE = "Remove from list"
ASK_REMOVE_TITLE = "Remove from list"
ASK_REMOVE = "Remove node \"%s\" from the list? Its files are not deleted."
MSG_REMOVED = "Node removed from the list. Its files were not deleted."
BROWSE_DIALOG_TITLE = "Choose the node file (keys.sqlite)"
FOLDER_DIALOG_TITLE = "Choose a folder for the new node (USB drive or disk)"
FILETYPE_NODE = "Myrtana node"
FILETYPE_ALL = "All files"

SELECT_HINT = ("The node file stays where it is (USB drive or disk). The password is asked "
               "every time. Close the node before removing the drive.")
MSG_EMPTY_LIST = ("No saved nodes yet. Use \"Browse…\" to choose a keys.sqlite file or "
                  "\"Create new node…\".")
MSG_SELECT_ROW = "Select a node in the list."
MSG_CLOSE_FIRST = "Close the node first."
MSG_FINISH_WINDOW = "Finish or close the password window first."
MSG_NODE_OPEN = "Node open: %s. " + MSG_CLOSE_FIRST
MSG_NODE_CLOSED = "Node closed. You can remove the drive now."
MSG_REMEMBERED = "Node added to the list."
WARN_DRIVE_TITLE = "Node is open"
WARN_REMOVE_DRIVE = "Close the node before removing the drive."
WARN_REMOVE_DRIVE_ASK = WARN_REMOVE_DRIVE + "\n\nClose the node and exit now?"

ERR_NOT_NODE = "This file is not a Myrtana node. It was not opened or saved in the list."
ERR_IS_DIR = "This is a folder; choose the keys.sqlite file."
ERR_FILE_NOT_FOUND = "File not found."
ERR_BAD_MARKER = ("The node marker file (myrtana.id) next to this file is damaged. "
                  "The file was not opened.")
ERR_MARKER_MISMATCH = ("A different node is at this place. Use \"Browse…\" to choose it.")
ERR_MARKER_MISSING = ("The node marker file (myrtana.id) is missing at this place. "
                      "Use \"Browse…\" to choose the node file.")
ERR_NODE_NOT_FOUND = "Node not found — insert the drive."
ERR_FOLDER_NOT_FOUND = "Folder not found."
WARN_SAME_IDENTITY = "Copy of an existing node: same identity."
ERR_SAME_NODE_OPEN = "This node is already open (same identity). Close it first."
ERR_NODE_OPEN_ELSEWHERE = "This node is already open in another window."

ACTION_QUIT = "quit"                     # the node is not open — simply close the window
ACTION_CLOSE_AND_QUIT = "close_and_quit"  # the node is open not on a removable drive
ACTION_WARN_REMOVABLE = "warn_removable"  # the node is open on a removable drive — warn

RESULT_CREATED = "created"               # as run_node_ui.RESULT_*
RESULT_OPENED = "opened"
RESULT_CLOSED = "closed"                 # the node was opened successfully, then closed (run_node_ui.RESULT_CLOSED)

_CHECK_TEXTS = {
    node_marker.CHECK_NOT_FOUND: ERR_FILE_NOT_FOUND,
    node_marker.CHECK_IS_DIR: ERR_IS_DIR,
    node_marker.CHECK_NOT_NODE: ERR_NOT_NODE,
    node_marker.CHECK_BAD_MARKER: ERR_BAD_MARKER,
    node_marker.CHECK_MARKER_MISSING: ERR_MARKER_MISSING,
    node_marker.CHECK_MARKER_MISMATCH: ERR_MARKER_MISMATCH,
}
_STATUS_ERRORS = {
    node_list.STATUS_MISSING: ERR_NODE_NOT_FOUND,
    node_list.STATUS_MISMATCH: ERR_MARKER_MISMATCH,
    node_list.STATUS_BAD: ERR_NOT_NODE,
}

_log = logging.getLogger("myrtana.ui_node_select")


# ------------------------------------------------------------------ pure functions

def check_text(code):
    """The text by the code of node_marker.check_node_file; an unknown code — ERR_NOT_NODE."""
    return _CHECK_TEXTS.get(code, ERR_NOT_NODE)


def browse_choice(path, *, serial_fn=None, type_fn=None):
    """A file chosen through "Browse…". The check without a number from the list (the user's choice):
    the marker next to it (valid) or the structure of the database. Not a node — (False, text, None): the file
    is not opened and not remembered. A node without a marker — the marker is created (a write failure, for example
    a flash drive protected from writing, does not interfere: the number is None). (True, "", the entry of the list)."""
    if not isinstance(path, str) or not path.strip():
        return False, ERR_FILE_NOT_FOUND, None
    path = os.path.abspath(path.strip())
    chk = node_marker.check_node_file(path)
    if not chk.ok:
        _log.info("Browse: file not accepted (%s)", chk.code)
        return False, check_text(chk.code), None
    node_id = chk.node_id
    if node_id is None:
        try:
            node_id = node_marker.write_marker(os.path.dirname(path))
        except node_marker.MarkerError:
            _log.info("Browse: marker not written")
            node_id = None
    entry = node_list.entry_for_path(path, node_id, serial_fn=serial_fn, type_fn=type_fn)
    return True, "", entry


def open_choice(entry, roots=None, *, serial_fn=None, type_fn=None):
    """A node from the list: where it is now (node_list.resolve_entry; a search by the marker on removable
    drives if the path is not found). (True, "", path, entry) — the entry with the new path, if the drive letter
    has changed; (False, text, None, entry) — not found / another node / not a node."""
    res = node_list.resolve_entry(entry, roots, serial_fn=serial_fn)
    if res.status == node_list.STATUS_READY:
        # an entry without a node id whose folder has a valid myrtana.id gets the
        # marker's id (a new entry object, so the caller saves it to the list), and the open
        # is then locked by NODE ID. Marker missing or damaged: the same entry is returned
        # (node_id None -> folder lock in _show_password, as before).
        return True, "", res.path, node_list.backfill_node_id(entry, res.path)
    # STATUS_MOVED is reached only for an entry WITH a node id (resolve_entry searches by
    # marker only then), so no backfill is needed below.
    if res.status == node_list.STATUS_MOVED:
        moved = node_list.entry_for_path(res.path, entry.get("node_id"),
                                         serial_fn=serial_fn, type_fn=type_fn)
        moved["name"] = entry.get("name") or moved["name"]
        return True, "", res.path, moved
    return False, _STATUS_ERRORS.get(res.status, ERR_NODE_NOT_FOUND), None, entry


def create_choice(folder):
    """The folder of the new node. (True, "", <folder>\\keys.sqlite) or (False, text, None):
    the folder does not exist or already contains keys.sqlite (an existing file is not overwritten)."""
    if not isinstance(folder, str) or not folder.strip():
        return False, ERR_FOLDER_NOT_FOUND, None
    folder = os.path.abspath(folder.strip())
    if not os.path.isdir(folder):
        return False, ERR_FOLDER_NOT_FOUND, None
    path = ui_node.store_path_in_folder(folder)
    if os.path.exists(path):
        return False, ui_node.ERR_FOLDER_HAS_NODE, None
    return True, "", path


STATUS_OPEN_TEXT = "open"               # the row of the node open in this window


def _same_path(a, b):
    if not isinstance(a, str) or not isinstance(b, str) or not a or not b:
        return False
    try:
        return (os.path.normcase(os.path.normpath(os.path.abspath(a)))
                == os.path.normcase(os.path.normpath(os.path.abspath(b))))
    except (TypeError, ValueError):
        return False


def is_open_row(entry, resolved_path, open_path):
    """True if this list row is the node open in this window (open_path, from
    SelectorState.open_path): the entry path or its resolved path equals open_path."""
    if open_path is None or not isinstance(entry, dict):
        return False
    return _same_path(entry.get("path"), open_path) or _same_path(resolved_path, open_path)


def row_text(entry, status, resolved_path=None, open_path=None):
    """list row text. The open node — «<name> (E:) — open»; any other row —
    node_list.display_row (ready / not found — insert the drive / …), unchanged."""
    if not is_open_row(entry, resolved_path, open_path):
        return node_list.display_row(entry, status)
    root = node_list.drive_root(entry.get("path") or "")
    where = " (%s)" % root.rstrip("\\") if root else ""
    return "%s%s — %s" % (entry.get("name") or "?", where, STATUS_OPEN_TEXT)


def remember(list_path, entries, entry, replace_path=None):
    """Write the node into the list and save the file atomically.
    Entries are matched by path only (node_list.upsert); replace_path — the old path of a
    moved node (the drive letter changed), its entry is replaced.
    Returns (the new entries, None) or (the new entries, LIST_SAVE_FAILED) — the entry is in memory,
    the file is not written."""
    new = node_list.upsert(entries, entry, replace_path=replace_path)
    try:
        node_list.save_nodes(list_path, new)
    except node_list.NodeListError:
        return new, node_list.LIST_SAVE_FAILED
    return new, None


def can_remove(entry, resolved_path, state):
    """(True, "") or (False, text): no row — MSG_SELECT_ROW; the row is the node open in
    this window (state.open_path) — MSG_CLOSE_FIRST; the password window is open —
    MSG_FINISH_WINDOW."""
    if not isinstance(entry, dict):
        return False, MSG_SELECT_ROW
    if state is not None and is_open_row(entry, resolved_path, state.open_path):
        return False, MSG_CLOSE_FIRST
    if state is not None and state.busy:
        return False, MSG_FINISH_WINDOW
    return True, ""


def remove_prompt(entry):
    """The confirmation question for removing this entry from the list."""
    name = entry.get("name") if isinstance(entry, dict) else None
    if not isinstance(name, str) or not name.strip():
        name = node_list.folder_name((entry or {}).get("path") or "")
    return ASK_REMOVE % name


def forget(list_path, entries, entry):
    """Remove the entry (by its path) from the list and save the file atomically.
    The node files (keys.sqlite, myrtana.id, the folder) are never deleted.
    Returns (the new entries, None) or (the old entries, LIST_SAVE_FAILED) — the file
    is not written and the list stays as it was."""
    new = node_list.remove_entry(entries, entry.get("path"))
    try:
        node_list.save_nodes(list_path, new)
    except node_list.NodeListError:
        return list(entries), node_list.LIST_SAVE_FAILED
    return new, None


class SelectorState:
    """One node at a time. open_path — the path of the open node or None; busy — the password window is open
    (the creation/opening is going on). While the node is open or the password window is open, the choice
    of another node is not available."""

    def __init__(self):
        self.open_path = None
        self.open_node_id = None          # node_id of the open node (marker), or None
        self.busy = False
        self.outcome = None

    @property
    def is_open(self):
        return self.open_path is not None

    def can_choose(self):
        """(True, "") or (False, text): the node is open — MSG_CLOSE_FIRST; the password window
        is open — MSG_FINISH_WINDOW."""
        if self.is_open:
            return False, MSG_CLOSE_FIRST
        if self.busy:
            return False, MSG_FINISH_WINDOW
        return True, ""

    def can_open(self, node_id=None):
        """Like can_choose, but opening a node whose node_id (not None) equals the node_id
        of the open node is refused with the explicit ERR_SAME_NODE_OPEN."""
        if self.is_open and node_id is not None and node_id == self.open_node_id:
            return False, ERR_SAME_NODE_OPEN
        return self.can_choose()

    def begin(self, node_id=None):
        """Start the choice (open the password window). (ok, text)."""
        ok, err = self.can_open(node_id)
        if ok:
            self.busy = True
        return ok, err

    def end(self):
        """The password window is closed."""
        self.busy = False

    def mark_open(self, path, result, open_node_id=None):
        self.open_path = path
        self.open_node_id = open_node_id
        self.busy = False
        if result in (RESULT_CREATED, RESULT_OPENED):
            self.outcome = result

    def mark_closed(self):
        """The node is closed by the button. The successful outcome is kept as RESULT_CLOSED (exit code 0),
        so that on exit "Node opened" is not printed for a node that is already closed."""
        self.open_path = None
        self.open_node_id = None
        if self.outcome in (RESULT_CREATED, RESULT_OPENED):
            self.outcome = RESULT_CLOSED

    def close_request(self, type_fn=None):
        """What to do on closing the window: ACTION_QUIT (the node is not open), ACTION_CLOSE_AND_QUIT
        (open not on a removable drive), ACTION_WARN_REMOVABLE (open on a removable drive —
        warn "Close the node before removing the drive")."""
        if not self.is_open:
            return ACTION_QUIT
        if node_list.is_removable_path(self.open_path, type_fn=type_fn):
            return ACTION_WARN_REMOVABLE
        return ACTION_CLOSE_AND_QUIT


# ------------------------------------------------------------------ screen (tkinter)

class NodeSelectScreen:
    """The window of choosing a node in the root root (tk.Tk). connect(path) -> client (the launcher starts
    the core for the path; it is called in the thread of the request of the password window); disconnect() — close the node and
    stop the core. list_path — the path of nodes.json. run() — until the window is closed; returns
    RESULT_CREATED / RESULT_OPENED (the last success) or None."""

    def __init__(self, root, list_path, connect, disconnect, on_state_change=None,
                 on_show_chat=None):
        self._root = root
        self._list_path = list_path
        self._connect = connect
        self._disconnect = disconnect
        # optional callback(state) after every state refresh (_apply_state), used by
        # tools\myrtana_app.py to open/close the Chat tab session. None — no callback.
        self._on_state_change = on_state_change
        # optional callback() that shows the Chat tab; called when the row of the
        # node already open in this window is opened (double click). None — nothing happens.
        self._on_show_chat = on_show_chat
        self.state = SelectorState()
        self._entries = []
        self._rows = []
        self._screen = None
        self._listbox = None
        self._status = self._info = None
        self._choose_buttons = []
        self._close_button = None
        self._lock = None                 # node_lock.NodeLock held for this window, or None
        self._folder_lock = None          # node_lock folder lock of a node being created
        self._folder_key = None           # node_lock.folder_hash of that folder

    # --- building
    def run(self):
        import tkinter  # noqa: F401 — tkinter is needed (and imported) only inside methods
        root = self._root
        root.title(SELECT_TITLE)
        self.build()
        root.protocol("WM_DELETE_WINDOW", self._on_window_close)
        root.deiconify()
        try:
            root.lift()
            root.focus_force()
        except Exception:  # noqa: BLE001
            pass
        root.mainloop()
        return self.finish()

    def build(self, parent=None):
        """build the widgets into parent (a frame, e.g. a notebook tab; None — the
        root window) and load the list. Window-level setup (title, close handler, mainloop)
        stays in run() or in the caller that embeds the screen."""
        import tkinter as tk
        root = self._root if parent is None else parent
        tk.Label(root, text=SELECT_PROMPT).pack(padx=16, pady=(16, 4), anchor="w")
        self._listbox = tk.Listbox(root, width=64, height=8, exportselection=False)
        self._listbox.pack(padx=16, pady=4, fill="x")
        self._listbox.bind("<Double-Button-1>", lambda e: self._open_selected())
        row = tk.Frame(root)
        row.pack(padx=16, pady=4, anchor="w")
        for text, cmd in ((BUTTON_OPEN, self._open_selected),
                          (BUTTON_BROWSE, self._choose_file),
                          (BUTTON_CREATE, self._create_new)):
            b = tk.Button(row, text=text, command=cmd)
            b.pack(side="left", padx=(0, 6))
            self._choose_buttons.append(b)
        # "Refresh" only re-reads the list (no node is opened or changed), so it stays
        # enabled while a node is open; the open node's row then shows "open".
        tk.Button(row, text=BUTTON_REFRESH, command=self._refresh).pack(side="left", padx=(0, 6))
        # "Remove from list" only edits nodes.json; the checks (open node, password
        # window) are made when it is pressed, so it stays enabled.
        tk.Button(row, text=BUTTON_REMOVE, command=self._remove_selected).pack(
            side="left", padx=(0, 6))
        self._close_button = tk.Button(row, text=BUTTON_CLOSE_NODE, command=self._close_node)
        self._close_button.pack(side="left", padx=(12, 0))
        self._info = tk.Label(root, text=SELECT_HINT, wraplength=480, justify="left")
        self._info.pack(padx=16, pady=(4, 2), anchor="w")
        self._status = tk.Label(root, text="", wraplength=480, justify="left")
        self._status.pack(padx=16, pady=(2, 16), anchor="w")
        self._entries, warn = node_list.load_nodes(self._list_path)
        self._refresh()
        if warn:
            self._set_status(warn)
        self._apply_state()

    def finish(self):
        """After the main loop: close the password window, release the locks. Returns the
        outcome (RESULT_CREATED / RESULT_OPENED / RESULT_CLOSED or None)."""
        self._close_screen()
        self._release_lock()
        self._release_folder_lock()
        return self.state.outcome

    # --- hooks for an embedding app (tools\myrtana_app.py)
    def request_window_close(self):
        """The same as closing the "Choose node" window (removable-drive warning, close node,
        quit the main loop)."""
        self._on_window_close()

    def begin_external(self):
        """Block choosing a node while another screen works with the core (Recovery tab).
        (ok, text) as SelectorState.begin."""
        ok, err = self.state.begin()
        self._apply_state()
        return ok, err

    def end_external(self):
        self.state.end()
        self._apply_state()

    # --- node lock
    def _take_lock(self, node_id):
        """Hold the cross-process lock for node_id (keeps an already held lock for the same
        id). True if held (or not possible: node_id None), False if open elsewhere."""
        if self._lock is not None and not self._lock.released and \
                self._lock.node_id == node_id:
            return True
        self._release_lock()
        self._lock = node_lock.acquire(node_id)
        return self._lock is not None

    def _release_lock(self):
        lock, self._lock = self._lock, None
        try:
            node_lock.release(lock)
        except Exception:  # noqa: BLE001
            _log.warning("node lock release failed")

    def _take_folder_lock(self, folder):
        """Hold the cross-process lock of the folder of a node being created (keeps an
        already held lock for the same folder; a lock of another folder is released only
        after the new one is taken). True if held, False if locked elsewhere."""
        key = node_lock.folder_hash(folder)
        lock = getattr(self, "_folder_lock", None)
        if lock is not None and not lock.released and self._folder_key == key:
            return True
        new = node_lock.acquire_folder(folder)
        if new is None:
            return False
        self._release_folder_lock()
        self._folder_lock, self._folder_key = new, key
        return True

    def _release_folder_lock(self):
        lock = getattr(self, "_folder_lock", None)
        self._folder_lock = self._folder_key = None
        try:
            node_lock.release(lock)
        except Exception:  # noqa: BLE001
            _log.warning("folder lock release failed")

    def _ask_folder_locked(self):
        """"Choose folder…" in the create window: the folder lock moves to the new folder.
        Locked elsewhere — ERR_NODE_OPEN_ELSEWHERE and "" (the window keeps its folder). A
        folder that create_choice refuses is returned as is: set_folder reports the error and
        the lock is not moved."""
        folder = self._ask_folder()
        if not folder:
            return folder
        ok, _err, path = create_choice(folder)
        if not ok:
            return folder
        if self._take_folder_lock(os.path.dirname(path)):
            return folder
        self._set_status(ERR_NODE_OPEN_ELSEWHERE)
        try:
            from tkinter import messagebox
            messagebox.showerror(SELECT_TITLE, ERR_NODE_OPEN_ELSEWHERE, parent=self._root)
        except Exception:  # noqa: BLE001
            pass
        return ""

    # --- state
    def _set_status(self, text):
        if self._status is not None:
            self._status.config(text=text)

    def _apply_state(self):
        st = self.state
        locked = st.is_open or st.busy
        for b in self._choose_buttons:
            b.config(state="disabled" if locked else "normal")
        self._close_button.config(state="normal" if st.is_open else "disabled")
        if st.is_open:
            self._info.config(text=MSG_NODE_OPEN % node_list.folder_name(st.open_path))
        elif st.busy:
            self._info.config(text=MSG_FINISH_WINDOW)
        else:
            self._info.config(text=SELECT_HINT)
        cb = getattr(self, "_on_state_change", None)
        if cb is not None:
            try:
                cb(st)
            except Exception:  # noqa: BLE001 — the embedding app must not break this screen
                _log.warning("state change callback failed")

    def _refresh(self):
        self._rows = []
        self._listbox.delete(0, "end")
        open_path = self.state.open_path
        for entry in self._entries:
            res = node_list.resolve_entry(entry)
            self._rows.append((entry, res))
            # the open node is shown as "open", not "ready" (Milten-2 report).
            self._listbox.insert("end", row_text(entry, res.status, res.path, open_path))
        if not self._entries:
            self._set_status(MSG_EMPTY_LIST)
        elif node_list.has_identity_duplicates(self._entries):
            self._set_status(WARN_SAME_IDENTITY)
        else:
            self._set_status("")

    def _remember(self, entry, replace_path=None):
        """Save-failure text and/or WARN_SAME_IDENTITY (a copy of a listed node), or None."""
        self._entries, warn = remember(self._list_path, self._entries, entry,
                                       replace_path=replace_path)
        texts = [t for t in (warn, WARN_SAME_IDENTITY
                             if node_list.has_same_identity(self._entries, entry) else None)
                 if t]
        return " ".join(texts) or None

    # --- actions
    def _open_selected(self):
        sel = self._listbox.curselection()
        selected = (self._rows[sel[0]][0]
                    if sel and sel[0] < len(self._rows) else None)
        if selected is not None:
            res = self._rows[sel[0]][1]
            if is_open_row(selected, getattr(res, "path", None), self.state.open_path):
                # the node is already open here — show the Chat tab instead.
                self._show_chat()
                return
        ok, err = self.state.can_open(selected.get("node_id") if selected else None)
        if not ok:
            self._set_status(err)
            return
        if selected is None:
            self._set_status(MSG_SELECT_ROW)
            return
        entry = selected
        ok, err, path, new_entry = open_choice(entry)
        if not ok:
            self._refresh()
            self._set_status(err)
            return
        if new_entry is not entry:
            # drive letter changed: the same node at a new path replaces its old entry;
            # or the node id was backfilled from the marker (same path) — the list
            # file is saved with the id BEFORE the lock is taken in _show_password, so this
            # open is locked by node id, not by folder.
            self._remember(new_entry, replace_path=entry.get("path"))
        self._show_password(ui_node.OpenNodeScreen, path, new_entry, RESULT_OPENED)

    def _remove_selected(self):
        """Remove the selected entry from the list after a confirmation. The node files
        stay on the disk; the open node cannot be removed (MSG_CLOSE_FIRST)."""
        sel = self._listbox.curselection()
        if not sel or sel[0] >= len(self._rows):
            self._set_status(MSG_SELECT_ROW)
            return
        entry, res = self._rows[sel[0]]
        ok, err = can_remove(entry, getattr(res, "path", None), self.state)
        if not ok:
            self._set_status(err)
            return
        try:
            from tkinter import messagebox
            if not messagebox.askyesno(ASK_REMOVE_TITLE, remove_prompt(entry),
                                       parent=self._root):
                return
        except Exception:  # noqa: BLE001 — no confirmation, nothing is removed
            _log.warning("remove confirmation failed")
            return
        self._entries, warn = forget(self._list_path, self._entries, entry)
        self._refresh()
        self._set_status(warn or MSG_REMOVED)

    def _show_chat(self):
        """call the on_show_chat callback (no callback — nothing happens)."""
        cb = getattr(self, "_on_show_chat", None)
        if cb is None:
            return
        try:
            cb()
        except Exception:  # noqa: BLE001 — the embedding app must not break this screen
            _log.warning("show chat callback failed")

    def _choose_file(self):
        ok, err = self.state.can_choose()
        if not ok:
            self._set_status(err)
            return
        from tkinter import filedialog
        path = filedialog.askopenfilename(
            parent=self._root, title=BROWSE_DIALOG_TITLE,
            filetypes=[(FILETYPE_NODE, node_marker.STORE_FILE_NAME), (FILETYPE_ALL, "*.*")])
        if not path:
            return
        ok, err, entry = browse_choice(path)
        if not ok:
            self._set_status(err)
            return
        # browse_choice already takes the node id from the marker (or writes a new
        # marker), so an existing list entry at this path without a node id is replaced by
        # this entry WITH the id (upsert by path) before the lock is taken. Keep the name of
        # the existing entry.
        old = node_list.find_by_path(self._entries, entry["path"])
        if old is not None and old.get("name"):
            entry["name"] = old["name"]
        warn = self._remember(entry)
        self._refresh()
        self._set_status(warn or MSG_REMEMBERED)
        self._show_password(ui_node.OpenNodeScreen, entry["path"], entry, RESULT_OPENED)

    def _ask_folder(self):
        from tkinter import filedialog
        return filedialog.askdirectory(parent=self._root, title=FOLDER_DIALOG_TITLE,
                                       mustexist=True)

    def _create_new(self):
        ok, err = self.state.can_choose()
        if not ok:
            self._set_status(err)
            return
        folder = self._ask_folder()
        if not folder:
            return
        ok, err, path = create_choice(folder)
        if not ok:
            self._set_status(err)
            return
        # no node id yet — lock the folder before the create window opens.
        if not self._take_folder_lock(os.path.dirname(path)):
            self._set_status(ERR_NODE_OPEN_ELSEWHERE)
            return
        self._show_password(ui_node.CreateNodeScreen, path, None, RESULT_CREATED)

    def _show_password(self, cls, path, entry, result):
        node_id = entry.get("node_id") if entry else None
        ok, err = self.state.begin(node_id)
        if not ok:
            self._release_folder_lock()
            self._set_status(err)
            return
        if node_id is not None and not self._take_lock(node_id):
            # open in another window/process: refuse before the core is started
            self.state.end()
            self._apply_state()
            self._set_status(ERR_NODE_OPEN_ELSEWHERE)
            return
        if (node_id is None and cls is not ui_node.CreateNodeScreen
                and not self._take_folder_lock(os.path.dirname(os.path.abspath(path)))):
            #, no-marker gap: an existing node without myrtana.id (list entry or
            # Browse result with node_id None) has no node id to lock on, so its FOLDER is
            # locked before the password window opens, as for creation. The folder lock is
            # kept while the node is open (on_success: open_id None keeps it) and released
            # on cancel (_cancel_screen), on a refused open (on_success), on close node, on
            # window close and at the end of run().
            # No deadlock: node_lock.acquire/acquire_folder never wait (WaitForSingleObject
            # with timeout 0, None if held), and for this open only ONE lock is taken — the
            # folder lock here (node_id None), never the node-id lock as well (_take_lock(None)
            # in on_success takes no mutex). A node with a node_id takes only the node-id
            # lock above, unchanged.
            # an entry whose folder has a valid myrtana.id reaches here with its
            # node id already backfilled (open_choice / browse_choice), so it takes the
            # node-id lock above and NOT this folder lock; this branch is left only for a
            # folder with no readable marker. The two branches are exclusive on node_id
            # (not None / None), and on_success releases the folder lock only after a
            # node-id lock is held, so one open never holds both locks for long or relies
            # on both: two windows opening the same marked node collide on the node id.
            self.state.end()
            self._apply_state()
            self._set_status(ERR_NODE_OPEN_ELSEWHERE)
            return
        kwargs = {"connect": self._connect, "hint": SELECT_HINT}
        if cls is ui_node.CreateNodeScreen:
            kwargs.update(choose_folder=self._ask_folder_locked, write_marker=True)
        holder = []

        def on_success():
            screen = holder[0]
            opened = screen.store_path
            if result == RESULT_CREATED:
                new_entry = node_list.entry_for_path(opened, screen.node_id)
            else:
                new_entry = entry
            open_id = new_entry.get("node_id") if new_entry is not None else None
            if not self._take_lock(open_id):
                # held elsewhere (node id known only now): stop the core, do not open
                self._close_screen()
                self.state.end()
                self._safe_disconnect()
                self._release_folder_lock()
                self._apply_state()
                self._set_status(ERR_NODE_OPEN_ELSEWHERE)
                return
            if open_id is not None:
                # created node: hand over from the folder lock to the node-id lock just taken
                self._release_folder_lock()
            warn =self._remember(new_entry) if new_entry is not None else None
            self.state.mark_open(opened, result, open_id)
            self._close_screen()
            self._refresh()
            self._apply_state()
            if warn:
                self._set_status(warn)

        screen = cls(self._root, None, on_success=on_success, expected_path=path, **kwargs)
        holder.append(screen)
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
        """The password window is closed without success: the core started for the attempt is stopped
        (the file of the node is not busy, the flash drive can be removed)."""
        self._close_screen()
        self.state.end()
        if not self.state.is_open:
            self._safe_disconnect()
            self._release_lock()
            self._release_folder_lock()
        self._apply_state()

    def _safe_disconnect(self):
        try:
            self._disconnect()
        except Exception:  # noqa: BLE001 — the text is not printed
            _log.warning("core stop: failure")

    def _close_node(self):
        if not self.state.is_open:
            return
        self._safe_disconnect()
        self._release_lock()
        self._release_folder_lock()
        self.state.mark_closed()
        self._refresh()
        self._apply_state()
        self._set_status(MSG_NODE_CLOSED)

    def _on_window_close(self):
        action = self.state.close_request()
        if action == ACTION_WARN_REMOVABLE:
            from tkinter import messagebox
            if not messagebox.askyesno(WARN_DRIVE_TITLE, WARN_REMOVE_DRIVE_ASK,
                                       icon="warning", parent=self._root):
                self._set_status(WARN_REMOVE_DRIVE)
                return
        self._close_screen()
        if action != ACTION_QUIT or self.state.busy:
            self._safe_disconnect()
            self.state.mark_closed()
        self._release_lock()
        self._release_folder_lock()
        self._root.quit()
