""""Show my card" in the Node tab of the app (tools\\myrtana_app.py).

Pure parts (no tkinter, tested without a display):
    card_from_reply(reply)     -> (ok, card text | error text) for the own_card reply {"card": text}
    card_error_text(code)      -> English text by core error code (the exception text is never used)
    fetch_card(client)         -> (ok, card text | error text): client.call("own_card")

    card_key_action(keysym, keycode, state) -> "copy" | "select_all" | "allow" | "block" for a key
                                  press in the card field (read-only filter, no tkinter)

Window (tkinter): CardScreen(master, text).show() — the card in a read-only text field. Ctrl+C
and the "Copy" button copy the whole card to the clipboard (one function), Ctrl+A selects all,
navigation keys move the cursor; every key that would change the text (typing, Delete,
BackSpace, Ctrl+V, Ctrl+X and the like) is blocked. Nothing is written to disk or to the
journal, and the card text never goes into a status or error text. The card is the node's
public address and public key (card.encode_card), so it is shown as is.

Core command: own_card (role of the window only), reply {"card": text}; the node must be open.
Commands and the protocol are not changed by this task.

Texts for the user are English; comments are Russian.
"""

import sys

CARD_BUTTON = "Show my card"
CARD_TITLE = "My contact card"
CARD_HINT = ("Give this card to your contact. It holds your node address and public key. "
             "Your contact checks the safety number when importing it. "
             "Press Ctrl+C or the Copy button to copy the whole card. "
             "The field is read-only: Ctrl+V and typing do nothing here.")
CARD_CLOSE_BUTTON = "Close"
CARD_COPY_BUTTON = "Copy"
CARD_COPIED = "Copied"
ERR_CARD_COPY = "Could not copy the card."

ERR_CARD_NOT_OPEN = "Open a node first."
ERR_CARD_NEEDS_MNEMONIC = ("This node has no keys to build a card. "
                           "Restore it from its recovery phrase.")
ERR_CARD_BAD_REPLY = "The core returned no card."
ERR_CARD_UNKNOWN = "Could not get the card."

_CODE_TEXTS = {
    "NODE_NOT_OPEN": ERR_CARD_NOT_OPEN,
    "NODE_NEEDS_MNEMONIC": ERR_CARD_NEEDS_MNEMONIC,
    "FORBIDDEN_ROLE": "This command is available only to the Myrtana window.",
    "NOT_CONNECTED": "No connection to the core.",
}


def card_error_text(code):
    """English text for an own_card failure by core error code; unknown code — generic text."""
    if not isinstance(code, str):
        return ERR_CARD_UNKNOWN
    return _CODE_TEXTS.get(code, ERR_CARD_UNKNOWN)


def card_from_reply(reply):
    """own_card reply {"card": text} -> (True, text) or (False, error text)."""
    if not isinstance(reply, dict):
        return False, ERR_CARD_BAD_REPLY
    text = reply.get("card")
    if not isinstance(text, str) or not text.strip():
        return False, ERR_CARD_BAD_REPLY
    return True, text.strip()


def _error_code(exc):
    """Code from a core error (attribute code); a channel failure — NOT_CONNECTED; else None."""
    code = getattr(exc, "code", None)
    if isinstance(code, str):
        return code
    if type(exc).__name__ == "LocalIPCError":
        return "NOT_CONNECTED"
    return None


def fetch_card(client):
    """client.call("own_card") -> (True, card text) or (False, error text). The exception text
    is not used, so no card text or path can reach an error message."""
    try:
        reply = client.call("own_card")
    except Exception as e:  # noqa: BLE001 — only the code is used
        return False, card_error_text(_error_code(e))
    return card_from_reply(reply)


# Key filter for the read-only card field.
_CONTROL_MASK = 0x0004
# Windows virtual key codes, so Ctrl+C / Ctrl+A also work with a non-Latin keyboard layout
# (other platforms use different key codes, so there only the key symbol is used).
_USE_VK = sys.platform == "win32"
_VK_A = 65
_VK_C = 67
_VK_INSERT = 45
# Keys that only move the cursor or the selection, or are bare modifiers.
_NAV_KEYS = frozenset((
    "Left", "Right", "Up", "Down", "Home", "End", "Prior", "Next",
    "Shift_L", "Shift_R", "Control_L", "Control_R", "Alt_L", "Alt_R",
    "Caps_Lock", "Num_Lock", "Escape",
))


def card_key_action(keysym, keycode, state):
    """Decide what a key press does in the read-only card field.

    Returns "copy" (Ctrl+C, Ctrl+Insert), "select_all" (Ctrl+A), "allow" (cursor and selection
    movement, bare modifiers) or "block" (everything else, including typing, Delete, BackSpace,
    Ctrl+V and Ctrl+X)."""
    keysym = keysym if isinstance(keysym, str) else ""
    try:
        ctrl = bool(int(state) & _CONTROL_MASK)
    except (TypeError, ValueError):
        ctrl = False
    if ctrl:
        low = keysym.lower()
        vk = keycode if _USE_VK else None
        if low == "c" or keysym == "Insert" or vk in (_VK_C, _VK_INSERT):
            return "copy"
        if low == "a" or vk == _VK_A:
            return "select_all"
    if keysym in _NAV_KEYS:
        return "allow"
    return "block"


class CardScreen:
    """Read-only window with the card: Ctrl+C or "Copy" copies the whole card, edits are blocked."""

    def __init__(self, master, text):
        self._master = master
        self._text = text
        self._win = None
        self._field = None
        self._status = None

    def show(self):
        import tkinter as tk
        win = tk.Toplevel(self._master) if self._master is not None else tk.Tk()
        self._win = win
        win.title(CARD_TITLE)
        win.resizable(False, False)
        win.protocol("WM_DELETE_WINDOW", self.close)
        tk.Label(win, text=CARD_HINT, wraplength=460, justify="left").pack(
            padx=16, pady=(16, 8), anchor="w")
        row = tk.Frame(win)
        row.pack(padx=16, pady=(0, 4), fill="x")
        # The field stays in the normal state so it keeps focus and key events; edits are
        # blocked by the key filter and the edit virtual events below.
        field = tk.Text(row, width=60, height=6, wrap="char")
        field.insert("1.0", self._text)
        field.mark_set("insert", "1.0")
        field.pack(side="left", fill="x", expand=True)
        self._field = field
        tk.Button(row, text=CARD_COPY_BUTTON, command=self.copy_card).pack(
            side="left", padx=(8, 0), anchor="n")
        field.bind("<Key>", self._on_key)
        # <<Copy>> from any source copies the whole card, like Ctrl+C; edit events are ignored.
        field.bind("<<Copy>>", self._on_copy_event)
        for seq in ("<<Paste>>", "<<Cut>>", "<<Clear>>", "<<PasteSelection>>", "<<Undo>>",
                    "<<Redo>>"):
            field.bind(seq, lambda _e: "break")
        field.bind("<Button-2>", lambda _e: "break")    # middle-click paste
        status = tk.Label(win, text="", anchor="w")
        status.pack(padx=16, pady=(0, 4), fill="x")
        self._status = status
        tk.Button(win, text=CARD_CLOSE_BUTTON, command=self.close).pack(pady=(4, 16))
        try:
            win.lift()
            win.focus_force()
            field.focus_set()
        except Exception:  # noqa: BLE001
            pass
        return win

    def _on_key(self, event):
        action = card_key_action(getattr(event, "keysym", ""), getattr(event, "keycode", None),
                                 getattr(event, "state", 0))
        if action == "allow":
            return None
        if action == "copy":
            self.copy_card()
        elif action == "select_all":
            self._select_all()
        return "break"

    def _on_copy_event(self, _event):
        self.copy_card()
        return "break"

    def _select_all(self):
        field = self._field
        if field is None:
            return
        try:
            field.tag_add("sel", "1.0", "end-1c")
            field.mark_set("insert", "1.0")
            field.see("insert")
        except Exception:  # noqa: BLE001
            pass

    def _set_status(self, text):
        if self._status is not None:
            try:
                self._status.config(text=text)
            except Exception:  # noqa: BLE001
                pass

    def copy_card(self):
        """Copy the whole card to the clipboard (the Copy button and Ctrl+C both call this).
        The status shows only fixed texts; the card text and exception texts are never shown
        or logged."""
        win = self._win
        if win is None or not self._text:
            self._set_status(ERR_CARD_COPY)
            return False
        try:
            win.clipboard_clear()
            win.clipboard_append(self._text)
        except Exception:  # noqa: BLE001 — the exception text is not used
            self._set_status(ERR_CARD_COPY)
            return False
        self._set_status(CARD_COPIED)
        return True

    def close(self):
        win, self._win = self._win, None
        self._text = ""
        self._field = None
        self._status = None
        if win is not None:
            try:
                win.destroy()
            except Exception:  # noqa: BLE001
                pass
