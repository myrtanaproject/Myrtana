"""The mnemonic interface: the backup and the restoration.

Pure functions (without tkinter, tested without a screen):
    format_mnemonic_lines(words)    -> ["1. word", …] (exactly 12 lines)
    validate_restore_input(text)    -> (ok, error text)
    normalize_restore_input(text)   -> "word word …" for the command restore_node
    backup_result_from_core(reply)  -> the list of 12 words from the reply of create_node
    restore_error_text(code)        -> a clear text by the code of the core error
    do_restore(client, text, pw)    -> (ok, text for the screen)

The screens on tkinter — BackupScreen and RestoreScreen; tkinter is imported only inside them,
so the module is imported without a display.

The client is an object with the method call(name, **kwargs) -> dict (like core_client.CoreClient); a core
error is an exception with the attribute code (core_ipc.CoreError).

Security: the mnemonic is not logged, not printed, not written to disk and not copied to the
clipboard. There is no "Copy" button on the backup screen. The text of exceptions is not printed — only
the texts by the error codes.
"""

import unicodedata

import ui_texts

MNEMONIC_WORDS = 12

# ------------------------------------------------------------------ texts of the screens

BACKUP_TITLE = "Node recovery phrase"
BACKUP_WARNING = ui_texts.MNEMONIC_WARNING
BACKUP_SHOWN_ONCE = ("The recovery phrase is shown only once. Write the 12 words on paper "
                     "in order. It cannot be shown again.")
BACKUP_OK_BUTTON = "I saved it"

RESTORE_TITLE = "Restore node"
RESTORE_WORDS_LABEL = "Recovery phrase (12 words separated by spaces):"
RESTORE_PASSWORD_LABEL = "New password:"
RESTORE_BUTTON = "Restore"
RESTORE_BUSY = "Restoring… Please wait."
RESTORE_DONE = "Node restored."

ERR_EMPTY = "Enter the 12 words of the recovery phrase."
ERR_WORD_COUNT = "The recovery phrase must have exactly 12 words."
ERR_WORD_CHARS = "Recovery phrase words may contain only Latin letters."
ERR_PASSWORD_EMPTY = "Enter a password."
ERR_BAD_REPLY = "The core returned an invalid reply. No recovery phrase received."

# The texts by the codes of the core errors (restore_node and the common codes of the channel).
_RESTORE_ERROR_TEXTS = {
    "BAD_MNEMONIC": "Invalid recovery phrase: check the words and their order.",
    "PASSWORD_POLICY": ui_texts.PASSWORD_TOO_SHORT_TEXT,
    "NODE_ALREADY_OPEN": "The node is already open. Close it before restoring.",
    "STORE_EXISTS": ("The node store already exists. Restore creates a new store "
                     "and does not overwrite an existing one."),
    "STORAGE_ERROR": "Could not create the node store.",
    "TOR_START_FAILED": "Could not start Tor. The node is not open.",
    "NODE_NEEDS_MNEMONIC": ui_texts.NEEDS_MNEMONIC_TEXT,
    "FORBIDDEN_ROLE": "This command is available only to the Myrtana window.",
    "BAD_ARG": "Invalid request data.",
    "NOT_CONNECTED": "No connection to the core.",
    "INTERNAL": "Internal core error.",
}
ERR_UNKNOWN = "Could not restore the node."
# The text of STORE_EXISTS for the backup (create_node): the restore text speaks about restoration.
BACKUP_STORE_EXISTS_TEXT = "The node store already exists. No new node was created."


class MnemonicReplyError(ValueError):
    """The reply of create_node does not contain 12 words. The text is fixed, without the content of the reply."""

    def __init__(self):
        super().__init__(ERR_BAD_REPLY)


# ------------------------------------------------------------------ pure functions

def format_mnemonic_lines(words):
    """12 words -> ["1. word", …, "12. word"]. The words do not change. Another number of words or non-strings —
    ValueError (without words in the text)."""
    if isinstance(words, str):
        raise ValueError("a list of words is expected")
    try:
        words = list(words)
    except TypeError:
        raise ValueError("a list of words is expected") from None
    if len(words) != MNEMONIC_WORDS or not all(isinstance(w, str) and w for w in words):
        raise ValueError("12 non-empty words are expected")
    return ["%d. %s" % (i, w) for i, w in enumerate(words, 1)]


def _split_words(text):
    return unicodedata.normalize("NFKD", text).lower().split()


def validate_restore_input(text):
    """A check of the input of the mnemonic without the core: 12 words, no empty ones, only Latin letters.
    Returns (True, "") or (False, error text). The words and the checksum of bip39 are checked
    in the core (BAD_MNEMONIC)."""
    if not isinstance(text, str) or not text.strip():
        return False, ERR_EMPTY
    words = _split_words(text)
    if len(words) != MNEMONIC_WORDS:
        return False, ERR_WORD_COUNT
    for w in words:
        if not w or not all("a" <= ch <= "z" for ch in w):
            return False, ERR_WORD_CHARS
    return True, ""


def normalize_restore_input(text):
    """The input -> "word word …" (NFKD, lower case, single spaces). Without a check."""
    return " ".join(_split_words(text))


def backup_result_from_core(reply):
    """The reply of create_node -> a list of 12 words (the key "mnemonic": a string with spaces or a list).
    Otherwise — MnemonicReplyError (the text without the content of the reply)."""
    if not isinstance(reply, dict):
        raise MnemonicReplyError()
    value = reply.get("mnemonic")
    if isinstance(value, str):
        words = value.split()
    elif isinstance(value, (list, tuple)):
        words = list(value)
    else:
        raise MnemonicReplyError()
    if len(words) != MNEMONIC_WORDS or not all(isinstance(w, str) and w for w in words):
        raise MnemonicReplyError()
    return words


def restore_error_text(code):
    """A clear text by the code of the core error; an unknown code — a common text (the code is not printed)."""
    if isinstance(code, str) and code in _RESTORE_ERROR_TEXTS:
        return _RESTORE_ERROR_TEXTS[code]
    return ERR_UNKNOWN


def backup_error_text(code):
    """The text by the code of the core error for the backup (create_node): STORE_EXISTS — its own text,
    the other codes — as restore_error_text."""
    if code == "STORE_EXISTS":
        return BACKUP_STORE_EXISTS_TEXT
    return restore_error_text(code)


def _error_code(exc):
    code = getattr(exc, "code", None)
    return code if isinstance(code, str) else "INTERNAL"


def do_restore(client, text, password):
    """Check the input and call client.call("restore_node", password=…, mnemonic=…).
    Returns (True, RESTORE_DONE) or (False, error text). The text of the exceptions is not printed."""
    ok, err = validate_restore_input(text)
    if not ok:
        return False, err
    if not isinstance(password, str) or not password:
        return False, ERR_PASSWORD_EMPTY
    try:
        client.call("restore_node", password=password, mnemonic=normalize_restore_input(text))
    except Exception as e:  # noqa: BLE001 — only the code, the text of the exception is not printed
        return False, restore_error_text(_error_code(e))
    return True, RESTORE_DONE


# ------------------------------------------------------------------ screens (tkinter)

class BackupScreen:
    """The backup screen: 12 words once with a warning and the button "Understood" (close).
    There is no "Copy" button, no write to disk and no copying to the clipboard. The words are in a Label
    (they are not selected and not copied). After the closing the references to the words are removed; a repeated display
    by the same object is impossible."""

    def __init__(self, master, words, on_close=None):
        lines = format_mnemonic_lines(words)
        self._master = master
        self._lines = lines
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
        win.title(BACKUP_TITLE)
        win.resizable(False, False)
        win.protocol("WM_DELETE_WINDOW", self.close)
        tk.Label(win, text=BACKUP_WARNING, wraplength=420, justify="left",
                 font=("TkDefaultFont", 10, "bold")).pack(padx=16, pady=(16, 4), anchor="w")
        tk.Label(win, text=BACKUP_SHOWN_ONCE, wraplength=420,
                 justify="left").pack(padx=16, pady=(0, 8), anchor="w")
        grid = tk.Frame(win)
        grid.pack(padx=16, pady=8)
        for i, line in enumerate(self._lines):
            tk.Label(grid, text=line, font=("Courier", 12), anchor="w",
                     width=18).grid(row=i % 6, column=i // 6, sticky="w", padx=8, pady=2)
        self._lines = None              # the words remain only in the widgets of the window
        tk.Button(win, text=BACKUP_OK_BUTTON, command=self.close).pack(pady=(8, 16))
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


class RestoreScreen:
    """The restore screen: a field for 12 words, a password field, the button "Restore".
    The call restore_node — in a separate thread (PBKDF2 and the start of Tor are long), the result is picked up
    through after(). On an error — the text by the code; on success — "Node restored", the fields are cleared."""

    POLL_MS = 100

    def __init__(self, master, client, on_success=None):
        self._master = master
        self._client = client
        self._on_success = on_success
        self._win = None
        self._words = self._password = self._status = self._button = None
        self._result = None

    def show(self):
        import tkinter as tk
        win = tk.Toplevel(self._master) if self._master is not None else tk.Tk()
        self._win = win
        win.title(RESTORE_TITLE)
        win.protocol("WM_DELETE_WINDOW", self.close)
        tk.Label(win, text=RESTORE_WORDS_LABEL).pack(padx=16, pady=(16, 4), anchor="w")
        self._words = tk.Text(win, width=48, height=4, wrap="word", undo=False)
        self._words.pack(padx=16, anchor="w")
        tk.Label(win, text=RESTORE_PASSWORD_LABEL).pack(padx=16, pady=(8, 4), anchor="w")
        self._password = tk.Entry(win, show="*", width=40)
        self._password.pack(padx=16, anchor="w")
        self._button = tk.Button(win, text=RESTORE_BUTTON, command=self._submit)
        self._button.pack(pady=12)
        self._status = tk.Label(win, text="", wraplength=420, justify="left")
        self._status.pack(padx=16, pady=(0, 16), anchor="w")
        return win

    def _submit(self):
        import threading
        if self._result is not None:
            return
        text = self._words.get("1.0", "end")
        password = self._password.get()
        ok, err = validate_restore_input(text)
        if not ok:
            self._status.config(text=err)
            return
        if not password:
            self._status.config(text=ERR_PASSWORD_EMPTY)
            return
        self._button.config(state="disabled")
        self._status.config(text=RESTORE_BUSY)
        box = []
        self._result = box
        client = self._client

        def work(text=text, password=password):
            box.append(do_restore(client, text, password))

        del text, password
        threading.Thread(target=work, daemon=True).start()
        self._win.after(self.POLL_MS, self._poll)

    def _poll(self):
        box = self._result
        if box is None or self._win is None:
            return
        if not box:
            self._win.after(self.POLL_MS, self._poll)
            return
        ok, message = box[0]
        box.clear()
        self._result = None
        self._button.config(state="normal")
        self._status.config(text=message)
        if ok:
            self._clear_fields()
            if self._on_success is not None:
                self._on_success()
        else:
            self._password.delete(0, "end")

    def _clear_fields(self):
        try:
            self._words.delete("1.0", "end")
            self._password.delete(0, "end")
        except Exception:  # noqa: BLE001
            pass

    def close(self):
        win, self._win = self._win, None
        if win is not None:
            self._clear_fields()
            try:
                win.destroy()
            except Exception:  # noqa: BLE001
                pass
