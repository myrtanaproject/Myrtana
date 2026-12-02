"""The screens "Create node" and "Open node": the password is set and entered in the window.

Pure functions (without tkinter, tested without a screen):
    expected_store_path(environ)            -> the path of the store of the core by the same rules as
                                               core_entry.store_path() (MYRTANA_STORE_PATH or
                                               <LOCALAPPDATA>\\Myrtana\\keys.sqlite)
    store_path_in_folder(folder)            -> <folder>\\keys.sqlite (the button of folder
                                               choice in the creation window)
    store_label(path)                       -> the line "Storage: <path>" for the window
    validate_new_password(pw, pw_again)     -> (ok, error text)
    validate_open_password(pw)              -> (ok, error text)
    validate_store_path(path, mode, expected=None) -> (ok, error text); mode — "create"/"open"
    node_error_text(code, mode)             -> a clear text by the code of the core error
    do_create(client, path, pw, pw_again, expected=None) -> (ok, the mnemonic words or the error text)
    do_open(client, path, pw, expected=None) -> (ok, text for the screen)

    write_node_marker(path)                 -> the number of the node from the new marker myrtana.id next to
                                               the store file, or None

The screens on tkinter — CreateNodeScreen, OpenNodeScreen, NodeMnemonicScreen; tkinter
is imported only inside them, so the module is imported without a display.

The path of the store is set by the core (core_entry.store_path(); the window does not pass the path; no new commands and
no protocol changes come with). the path is chosen when the core
starts (MYRTANA_STORE_PATH) and the launcher (tools\\run_node_ui.py --store); in the window the path
is only shown as the line "Storage: <path>" (STORE_LABEL), there is no input field for the path.

 (the window for choosing a node — ui_node_select.py): the screens accept the optional
    connect(path) -> client   — the core is started for the chosen path only when "Create"/"Open" is pressed
                                (in the thread of the request); the path of the window = the path of the core;
    hint                      — the text of the hint under the path line instead of STORE_HINT;
    choose_folder() -> folder — only for "Create node": the button "Choose folder…" (FOLDER_BUTTON)
                                is in the creation window;
                                the folder dialog is passed by the caller,
                                this module has no dialogs;
    write_marker=True         — only for "Create node": after create_node write the marker
                                myrtana.id (node_marker) next to keys.sqlite; the number — node_id.
Without these parameters the screens work as in (the --store mode).
The transfer of a node is by copying the store file with the core closed. The path is checked locally before
it is sent to the core: for creation the file must not exist, for opening it must exist; if the path of the core is known
(expected), the path must match it, otherwise a clear text is shown and the request is not sent.
The commands of the core: create_node(password) and open_node(password).

The client is an object with the method call(name, **kwargs) -> dict (like core_client.CoreClient); a core
error is an exception with the attribute code (core_ipc.CoreError).

Security: the password and the mnemonic are not logged, not printed, not written to disk and not
copied to the clipboard; neither they, nor the path, nor the texts of exceptions get into the error texts.
The mnemonic is shown once (NodeMnemonicScreen), the button "I have saved it" closes the window.
The texts for the user are in English; the comments are in Russian.
"""

import os
import unicodedata

import node_marker
import password_policy
import ui_mnemonic

MODE_CREATE = "create"
MODE_OPEN = "open"
STORE_FILE_NAME = "keys.sqlite"
STORE_PATH_ENV = "MYRTANA_STORE_PATH"          # as core_entry.STORE_PATH_ENV
MIN_PASSWORD_CHARS = password_policy.MIN_CHARS

# ------------------------------------------------------------------ texts of the screens

# The texts for the user are in English.
CHOOSER_TITLE = "Myrtana node"
CHOOSER_PROMPT = "Choose an action:"
CHOOSER_CREATE = "Create node"
CHOOSER_OPEN = "Open node"

CREATE_TITLE = "Create node"
OPEN_TITLE = "Open node"
# the path is read-only; the choice of the path — when the core and the launcher (--store) start.
STORE_LABEL = "Storage: %s"
STORE_UNKNOWN = "(not set)"
STORE_HINT = ("The storage path is chosen when the core is started (run_node_ui.py --store). "
              "To move the node, close the core and copy this file.")
# the choice of the folder in the creation window (the dialog is passed by the caller: choose_folder).
FOLDER_BUTTON = "Choose folder…"
ERR_FOLDER_HAS_NODE = ("This folder already contains a node store. Choose another folder or "
                       "open that node.")
ERR_CORE_START = ("The core did not start. Close other Myrtana windows and try again.")
MARKER_NOT_WRITTEN = ("Note: the node marker file (myrtana.id) could not be written next to "
                      "the store; the node may not be found automatically on another drive "
                      "letter.")
PASSWORD_LABEL = "Password:"
PASSWORD_AGAIN_LABEL = "Repeat password:"
CREATE_BUTTON = "Create"
OPEN_BUTTON = "Open"
CREATE_HINT = ("Password must be at least %d characters. The store is created as a new file; "
               "an existing file is never overwritten." % MIN_PASSWORD_CHARS)
CREATE_BUSY = "Creating node… Please wait."
OPEN_BUSY = "Opening node… Please wait."
CREATE_DONE = "Node created and opened."
OPEN_DONE = "Node opened."

MNEMONIC_TITLE = "Node recovery phrase"
MNEMONIC_WARNING = ("Write these 12 words down on paper. Anyone who has them can restore your "
                    "node. Do not photograph, copy or store them on a computer.")
MNEMONIC_SHOWN_ONCE = ("The recovery phrase is shown only once. Write the 12 words down in order. "
                       "It cannot be shown again.")
MNEMONIC_SAVED_BUTTON = "I have saved it"

ERR_PATH_EMPTY = "The storage path is not set. Start the core with a storage path."
ERR_PATH_EXISTS = ("The storage file already exists: a new node never overwrites a file. "
                   "Use \"Open node\" or start the core with another storage path.")
ERR_PATH_IS_DIR = "This is a folder; a store file is required."
ERR_PATH_NOT_FOUND = "Store file not found."
ERR_PATH_NO_FOLDER = "Folder for the store file not found."
ERR_PATH_MISMATCH = ("The core uses a different storage file (set by the core setting "
                     "MYRTANA_STORE_PATH). Restart the core and the launcher with the same "
                     "storage path.")
ERR_PASSWORD_EMPTY = "Enter the password."
ERR_PASSWORD_AGAIN_EMPTY = "Repeat the password."
ERR_PASSWORD_MISMATCH = "Passwords do not match."
ERR_PASSWORD_SHORT = "Password must be at least %d characters." % MIN_PASSWORD_CHARS
ERR_BAD_REPLY = "The core returned an invalid reply. No recovery phrase received."
ERR_CREATE_UNKNOWN = "Could not create the node."
ERR_OPEN_UNKNOWN = "Could not open the node."

# The common texts by the codes of the core (create_node, open_node and the codes of the channel).
_COMMON_ERROR_TEXTS = {
    "WRONG_PASSWORD": "Wrong password.",
    "BAD_PASSWORD": "Wrong password.",
    "NODE_ALREADY_OPEN": "The node is already open.",
    "NODE_BUSY": "The node is busy. Try again later.",
    "PASSWORD_POLICY": ERR_PASSWORD_SHORT,
    "STORAGE_ERROR": "Node store error.",
    "TOR_START_FAILED": "Could not start Tor. The node is not open.",
    "NODE_NEEDS_MNEMONIC": "Sign-in with the recovery phrase is required.",
    "FORBIDDEN_ROLE": "This command is available only to the Myrtana window.",
    "BAD_ARG": "Invalid request data.",
    "NOT_CONNECTED": "No connection to the core.",
    "INTERNAL": "Internal core error.",
}
_CREATE_ERROR_TEXTS = {
    "STORE_EXISTS": "The node store already exists. No new node was created.",
    "STORAGE_ERROR": "Could not create the node store.",
}
_OPEN_ERROR_TEXTS = {
    "NO_STORE_FILE": "Node store not found. Create a node first.",
    "STORE_EXISTS": "The node store already exists.",
}


# ------------------------------------------------------------------ pure functions

def expected_store_path(environ=None):
    """The path of the store by the rules of the core (core_entry.store_path): MYRTANA_STORE_PATH, if set
    and not empty, otherwise <LOCALAPPDATA or ~>\\Myrtana\\keys.sqlite. The environment is that of this process;
    if the core runs with another environment, the path may differ."""
    env = os.environ if environ is None else environ
    override = env.get(STORE_PATH_ENV)
    if override:
        return override
    base = env.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "Myrtana", STORE_FILE_NAME)


def store_path_in_folder(folder):
    """A new store file in the chosen folder: <folder>\\keys.sqlite. An empty folder — ""."""
    if not isinstance(folder, str) or not folder.strip():
        return ""
    return os.path.join(folder.strip(), STORE_FILE_NAME)


def store_label(path):
    """The line of the store path for the window (read only,): "Storage: <path>".
    An empty value or a non-string — "Storage: (not set)"."""
    if not isinstance(path, str) or not path.strip():
        return STORE_LABEL % STORE_UNKNOWN
    return STORE_LABEL % path.strip()


def _norm_path(path):
    return os.path.normcase(os.path.normpath(os.path.abspath(path)))


def same_store_path(a, b):
    """True if the paths point to one file (case-insensitively and in the Windows form of the record)."""
    try:
        return _norm_path(a) == _norm_path(b)
    except (TypeError, ValueError):
        return False


def validate_new_password(password, password_again):
    """A check of the password of the new node before it is sent to the core: not empty, the repeat not empty, equal,
    not shorter than MIN_PASSWORD_CHARS characters (as password_policy: NFC). (True, "") or
    (False, the error text); the password does not get into the text."""
    if not isinstance(password, str) or not password:
        return False, ERR_PASSWORD_EMPTY
    if not isinstance(password_again, str) or not password_again:
        return False, ERR_PASSWORD_AGAIN_EMPTY
    if password != password_again:
        return False, ERR_PASSWORD_MISMATCH
    if len(unicodedata.normalize("NFC", password)) < MIN_PASSWORD_CHARS:
        return False, ERR_PASSWORD_SHORT
    return True, ""


def validate_open_password(password):
    """The password for opening: only a non-empty string (the correctness is checked by the core)."""
    if not isinstance(password, str) or not password:
        return False, ERR_PASSWORD_EMPTY
    return True, ""


def validate_store_path(path, mode, expected=None):
    """A check of the store path without the core. mode="create": the path does not exist, the folder exists;
    mode="open": the file exists. If expected (the path of the core) is set — the paths must match.
    (True, "") or (False, the error text); the path does not get into the text."""
    if mode not in (MODE_CREATE, MODE_OPEN):
        raise ValueError("mode: create or open")
    if not isinstance(path, str) or not path.strip():
        return False, ERR_PATH_EMPTY
    path = path.strip()
    if mode == MODE_CREATE:
        if os.path.isdir(path):
            return False, ERR_PATH_IS_DIR
        if os.path.exists(path):
            return False, ERR_PATH_EXISTS
        folder = os.path.dirname(os.path.abspath(path))
        if not os.path.isdir(folder):
            return False, ERR_PATH_NO_FOLDER
    else:
        if os.path.isdir(path):
            return False, ERR_PATH_IS_DIR
        if not os.path.isfile(path):
            return False, ERR_PATH_NOT_FOUND
    if expected is not None and not same_store_path(path, expected):
        return False, ERR_PATH_MISMATCH
    return True, ""


def node_error_text(code, mode=MODE_OPEN):
    """A clear text by the code of the core error for create_node (mode="create") or open_node
    (mode="open"). An unknown code — a common text; the code itself is not printed."""
    if not isinstance(code, str):
        code = ""
    special = _CREATE_ERROR_TEXTS if mode == MODE_CREATE else _OPEN_ERROR_TEXTS
    if code in special:
        return special[code]
    if code in _COMMON_ERROR_TEXTS:
        return _COMMON_ERROR_TEXTS[code]
    return ERR_CREATE_UNKNOWN if mode == MODE_CREATE else ERR_OPEN_UNKNOWN


def error_code(exc):
    """The error code from the exception: the attribute code (CoreError), a channel failure — NOT_CONNECTED,
    other — INTERNAL. The text of the exception is not used."""
    code = getattr(exc, "code", None)
    if isinstance(code, str):
        return code
    if type(exc).__name__ == "LocalIPCError":
        return "NOT_CONNECTED"
    return "INTERNAL"


def do_create(client, path, password, password_again, expected=None):
    """Check the input and call client.call("create_node", password=…).
    Returns (True, the list of 12 words) or (False, the error text). The words are not stored and not printed;
    the caller shows them once and forgets them."""
    ok, err = validate_store_path(path, MODE_CREATE, expected)
    if not ok:
        return False, err
    ok, err = validate_new_password(password, password_again)
    if not ok:
        return False, err
    box = [password]
    del password, password_again
    try:
        reply = client.call("create_node", password=box.pop())
    except Exception as e:  # noqa: BLE001 — only the code, the text of the exception is not printed
        return False, node_error_text(error_code(e), MODE_CREATE)
    finally:
        box.clear()
    try:
        words = ui_mnemonic.backup_result_from_core(reply)
    except ui_mnemonic.MnemonicReplyError:
        return False, ERR_BAD_REPLY
    finally:
        del reply
    return True, words


def do_open(client, path, password, expected=None):
    """Check the input and call client.call("open_node", password=…).
    Returns (True, OPEN_DONE) or (False, the error text)."""
    ok, err = validate_store_path(path, MODE_OPEN, expected)
    if not ok:
        return False, err
    ok, err = validate_open_password(password)
    if not ok:
        return False, err
    box = [password]
    del password
    try:
        client.call("open_node", password=box.pop())
    except Exception as e:  # noqa: BLE001
        return False, node_error_text(error_code(e), MODE_OPEN)
    finally:
        box.clear()
    return True, OPEN_DONE


def write_node_marker(path):
    """after the creation of the node write the marker myrtana.id (a new random number)
    into the folder of the store file. The store file has just been created by the core, so the old marker in
    this folder (from an interrupted attempt) is replaced. Returns the number or None on a failure."""
    try:
        folder = os.path.dirname(os.path.abspath(path))
        return node_marker.write_marker(folder, overwrite=True)
    except (node_marker.MarkerError, OSError, TypeError, ValueError):
        return None


def _connect_client(connect, client, path):
    """The client for the request: connect(path) (the core is started for this path) or a ready client.
    (client, None) or (None, the error text)."""
    if connect is None:
        return client, None
    try:
        return connect(path), None
    except Exception:  # noqa: BLE001 — the text of the exception (with paths) is not printed
        return None, ERR_CORE_START


# ------------------------------------------------------------------ screens (tkinter)

def _front(win):
    try:
        win.lift()
        win.focus_force()
    except Exception:  # noqa: BLE001
        pass


class NodeMnemonicScreen:
    """The mnemonic of the new node once: a warning, the 12 words in a Label (they are not selected and not
    copied), the button "I have saved it" closes the window. There is no write to disk and no clipboard. After the display
    the references to the words are removed; a repeated display by the same object is impossible."""

    def __init__(self, master, words, on_close=None):
        self._lines = ui_mnemonic.format_mnemonic_lines(words)
        self._master = master
        self._on_close = on_close
        self._shown = False
        self._win = None

    def show(self):
        if self._shown or self._lines is None:
            raise RuntimeError("recovery phrase already shown")
        self._shown = True
        import tkinter as tk
        win = tk.Toplevel(self._master) if self._master is not None else tk.Tk()
        self._win = win
        win.title(MNEMONIC_TITLE)
        win.resizable(False, False)
        win.protocol("WM_DELETE_WINDOW", self.close)
        tk.Label(win, text=MNEMONIC_WARNING, wraplength=420, justify="left",
                 font=("TkDefaultFont", 10, "bold")).pack(padx=16, pady=(16, 4), anchor="w")
        tk.Label(win, text=MNEMONIC_SHOWN_ONCE, wraplength=420,
                 justify="left").pack(padx=16, pady=(0, 8), anchor="w")
        grid = tk.Frame(win)
        grid.pack(padx=16, pady=8)
        for i, line in enumerate(self._lines):
            tk.Label(grid, text=line, font=("Courier", 12), anchor="w",
                     width=18).grid(row=i % 6, column=i // 6, sticky="w", padx=8, pady=2)
        self._lines = None              # the words remain only in the widgets of the window
        tk.Button(win, text=MNEMONIC_SAVED_BUTTON, command=self.close).pack(pady=(8, 16))
        _front(win)
        return win

    def close(self):
        win, self._win = self._win, None
        self._lines = None
        if win is not None:
            try:
                win.destroy()
            except Exception:  # noqa: BLE001
                pass
        cb, self._on_close = self._on_close, None
        if cb is not None:
            cb()


class _NodeScreenBase:
    """The common part of the screens for creation and opening: the store path line, read only
    ("Storage: <path>", — without "Browse…" and without an input field for the path), the password fields
    (show='*'), the button, the status line; the request to the core runs in a separate thread (Argon2/PBKDF2 and
    the start of Tor are long), the result is picked up through after().

    The path is taken from expected_path (it is passed by the launcher: --store or the path of the core by
    default); if expected_path is not set — expected_store_path() from the environment of the process.

    connect(path) -> client — the core for the path is started by the caller in the thread of the request
    (the window for choosing a node); hint — a hint instead of STORE_HINT."""

    POLL_MS = 100
    TITLE = ""
    BUTTON = ""
    BUSY = ""
    MODE = MODE_OPEN

    def __init__(self, master, client, on_success=None, expected_path=None, *,
                 connect=None, hint=None):
        self._master = master
        self._client = client
        self._on_success = on_success
        self._expected = expected_path
        self._connect = connect
        self._hint = STORE_HINT if hint is None else hint
        # The path is read only (in the creation window it is changed only by the folder choice button).
        self._store_path = expected_path if expected_path else expected_store_path()
        self._win = None
        self._password = self._password_again = None
        self._status = self._button = None
        self._store_text = None
        self._result = None

    @property
    def store_path(self):
        """The store path shown in the window (read only)."""
        return self._store_path

    # --- building the window
    def show(self):
        import tkinter as tk
        win = tk.Toplevel(self._master) if self._master is not None else tk.Tk()
        self._win = win
        win.title(self.TITLE)
        win.protocol("WM_DELETE_WINDOW", self.close)
        self._store_text = tk.Label(win, text=store_label(self._store_path), wraplength=440,
                                    justify="left")
        self._store_text.pack(padx=16, pady=(16, 2), anchor="w")
        self._build_path_extra(tk, win)
        tk.Label(win, text=self._hint, wraplength=440,
                 justify="left").pack(padx=16, pady=(0, 4), anchor="w")
        tk.Label(win, text=PASSWORD_LABEL).pack(padx=16, pady=(8, 4), anchor="w")
        self._password = tk.Entry(win, show="*", width=40)
        self._password.pack(padx=16, anchor="w")
        self._build_extra(tk, win)
        self._button = tk.Button(win, text=self.BUTTON, command=self._submit)
        self._button.pack(pady=12)
        self._status = tk.Label(win, text="", wraplength=440, justify="left")
        self._status.pack(padx=16, pady=(0, 16), anchor="w")
        self._password.focus_set()
        _front(win)
        return win

    def _build_extra(self, tk, win):
        pass

    def _build_path_extra(self, tk, win):
        pass

    def _set_status(self, text):
        if self._status is not None:
            self._status.config(text=text)

    # --- the request
    def _precheck(self, path):
        """Checks before the thread. (ok, text)."""
        raise NotImplementedError

    def _work(self, path):
        """A function for the thread: -> (ok, result)."""
        raise NotImplementedError

    def _submit(self):
        import threading
        if self._result is not None:
            return
        path = self._store_path
        ok, err = self._precheck(path)
        if not ok:
            self._set_status(err)
            return
        work = self._work(path)
        self._button.config(state="disabled")
        self._set_status(self.BUSY)
        box = []
        self._result = box

        def run():
            box.append(work())

        threading.Thread(target=run, daemon=True).start()
        self._win.after(self.POLL_MS, self._poll)

    def _poll(self):
        box = self._result
        if box is None or self._win is None:
            return
        if not box:
            self._win.after(self.POLL_MS, self._poll)
            return
        ok, value = box[0]
        box.clear()
        self._result = None
        self._clear_passwords()
        try:
            self._button.config(state="normal")
        except Exception:  # noqa: BLE001
            pass
        self._finish(ok, value)

    def _finish(self, ok, value):
        self._set_status(value)
        if ok and self._on_success is not None:
            self._on_success()

    def _clear_passwords(self):
        for entry in (self._password, self._password_again):
            if entry is not None:
                try:
                    entry.delete(0, "end")
                except Exception:  # noqa: BLE001
                    pass

    def close(self):
        win, self._win = self._win, None
        if win is not None:
            self._clear_passwords()
            try:
                win.destroy()
            except Exception:  # noqa: BLE001
                pass


class CreateNodeScreen(_NodeScreenBase):
    """The screen "Create node": the store path read only, the password and its repeat (show='*'),
    "Create". The checks of the path and of the passwords — before they are sent to the core. On success
    create_node — NodeMnemonicScreen once; on_success is called after "I have saved it"."""

    TITLE = CREATE_TITLE
    BUTTON = CREATE_BUTTON
    BUSY = CREATE_BUSY
    MODE = MODE_CREATE

    def __init__(self, master, client, on_success=None, expected_path=None, *,
                 connect=None, hint=None, choose_folder=None, write_marker=False):
        super().__init__(master, client, on_success, expected_path, connect=connect, hint=hint)
        # choose_folder() -> folder or "" (the dialog is given by the caller); it makes sense
        # only together with connect — the core is started for the chosen path on "Create".
        self._choose_folder = choose_folder if connect is not None else None
        self._write_marker = bool(write_marker)
        self._folder_button = None
        self._marker = []           # the number of the marker from the request thread
        self.node_id = None         # the number of the marker of the new node (write_marker) or None
        self.marker_written = False

    def _build_path_extra(self, tk, win):
        if self._choose_folder is None:
            return
        self._folder_button = tk.Button(win, text=FOLDER_BUTTON, command=self._pick_folder)
        self._folder_button.pack(padx=16, pady=(0, 4), anchor="w")

    def set_folder(self, folder):
        """The new folder of the node (the folder choice button): the path <folder>\\keys.sqlite becomes
        the path of the window and the path of the core. (ok, error text); a folder with keys.sqlite is not accepted."""
        if self._result is not None:
            return False, CREATE_BUSY
        path = store_path_in_folder(folder)
        if not path:
            return False, ERR_PATH_EMPTY
        if not os.path.isdir(folder.strip()):
            return False, ERR_PATH_NO_FOLDER
        if os.path.exists(path):
            return False, ERR_FOLDER_HAS_NODE
        self._store_path = path
        self._expected = path
        if self._store_text is not None:
            self._store_text.config(text=store_label(path))
        return True, ""

    def _pick_folder(self):
        try:
            folder = self._choose_folder()
        except Exception:  # noqa: BLE001
            folder = ""
        if not folder:
            return
        ok, err = self.set_folder(folder)
        self._set_status("" if ok else err)

    def _build_extra(self, tk, win):
        tk.Label(win, text=PASSWORD_AGAIN_LABEL).pack(padx=16, pady=(8, 4), anchor="w")
        self._password_again = tk.Entry(win, show="*", width=40)
        self._password_again.pack(padx=16, anchor="w")
        tk.Label(win, text=CREATE_HINT, wraplength=440,
                 justify="left").pack(padx=16, pady=(8, 0), anchor="w")

    def _precheck(self, path):
        ok, err = validate_store_path(path, MODE_CREATE, self._expected)
        if not ok:
            return ok, err
        ok, err = validate_new_password(self._password.get(), self._password_again.get())
        if not ok:
            self._clear_passwords()
        return ok, err

    def _work(self, path):
        box = [self._password.get(), self._password_again.get()]
        self._clear_passwords()
        client, expected, connect = self._client, self._expected, self._connect
        write_marker, marker = self._write_marker, self._marker
        if self._folder_button is not None:
            self._folder_button.config(state="disabled")

        def work():
            try:
                pw, pw2 = box
                box.clear()
                cl, err = _connect_client(connect, client, path)
                if cl is None:
                    return False, err
                ok, value = do_create(cl, path, pw, pw2, expected)
                if ok and write_marker:
                    marker.append(write_node_marker(path))
                return ok, value
            finally:
                box.clear()
        return work

    def _finish(self, ok, value):
        if not ok:
            if self._folder_button is not None:
                try:
                    self._folder_button.config(state="normal")
                except Exception:  # noqa: BLE001
                    pass
            self._set_status(value)
            return
        if self._write_marker:
            self.node_id = self._marker.pop() if self._marker else None
            self.marker_written = self.node_id is not None
        self._marker.clear()
        if self._write_marker and not self.marker_written:
            self._set_status(CREATE_DONE + " " + MARKER_NOT_WRITTEN)
        else:
            self._set_status(CREATE_DONE)
        screen = NodeMnemonicScreen(self._win, value, on_close=self._mnemonic_closed)
        del value
        try:
            self._button.config(state="disabled")      # the node is created, we do not create it again
        except Exception:  # noqa: BLE001
            pass
        self._mnemonic = screen
        screen.show()

    def _mnemonic_closed(self):
        self._mnemonic = None
        cb, self._on_success = self._on_success, None
        if cb is not None:
            cb()

    def close(self):
        # The mnemonic window is a child: close it first, so that on_success is called
        # (the node is already created), and only then the creation window.
        screen = getattr(self, "_mnemonic", None)
        if screen is not None:
            screen.close()
        super().close()


class OpenNodeScreen(_NodeScreenBase):
    """The screen "Open node": the store path read only and the password (show='*'),
    "Open" -> open_node."""

    TITLE = OPEN_TITLE
    BUTTON = OPEN_BUTTON
    BUSY = OPEN_BUSY
    MODE = MODE_OPEN

    def _precheck(self, path):
        ok, err = validate_store_path(path, MODE_OPEN, self._expected)
        if not ok:
            return ok, err
        ok, err = validate_open_password(self._password.get())
        return ok, err

    def _work(self, path):
        box = [self._password.get()]
        self._clear_passwords()
        client, expected, connect = self._client, self._expected, self._connect

        def work():
            try:
                cl, err = _connect_client(connect, client, path)
                if cl is None:
                    return False, err
                return do_open(cl, path, box.pop(), expected)
            finally:
                box.clear()
        return work

    def _finish(self, ok, value):
        self._set_status(value)
        if ok:
            try:
                self._button.config(state="disabled")
            except Exception:  # noqa: BLE001
                pass
            if self._on_success is not None:
                self._on_success()
