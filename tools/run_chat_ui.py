# Deprecated: use tools\myrtana_app.py (one window with Node / Chat / Recovery tabs). Kept, not removed.
"""The launcher of the chat screen for the owner's check.

The screens and the logic — crypto\\v2\\ui_chat.py (ContactsScreen, ChatScreen, RequestsScreen); the link with the
core — core_client.CoreClient over the local channel, as the window. The core must be started
beforehand: crypto\\v2\\core_entry.py --pipe <channel name>.

Start from crypto\\v2 with the venv interpreter (under the window account):
    .venv\\Scripts\\python.exe -B ..\\..\\tools\\run_chat_ui.py --pipe <channel name>
        [--contact <IK, 64 hex>]... [--open]

Without --contact the list of contacts is taken from the core (the command contacts_list: the IK and the name from the
address book, without onion addresses); an error of contacts_list (the node is closed, a store failure, no window role) —
the text by the code and the exit code 1, the window is not shown.
--contact — the IK of a contact (can be given several times): a fallback, contacts_list is not called;
            the names are not passed (they are visible in the list of processes), the screen shows the shortened IK.
--open    — first open the node (open_node); the password is entered in the console without echo (getpass).
            The node is already open — the continuation without an error.

The texts of the messages, the password, the IKs and the replies of the core are not printed and are not written anywhere. The errors are only
texts by codes (ui_chat.error_text), without the texts of exceptions.
The exit code: 0 — the window is closed, 1 — an error in the work with the core or the window did not open,
2 — wrong arguments or input.

For the tests the windows are not opened: main() accepts client_factory, prompt and ui_factory.
"""

import argparse
import getpass
import os
import re
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
V2_DIR = os.path.normpath(os.path.join(HERE, "..", "crypto", "v2"))

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_ARGS = 2

PIPE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")   # as local_ipc_win.NAME_RE
IK_RE = re.compile(r"^[0-9a-fA-F]{64}$")
MAX_CONTACTS = 1000

USAGE = (
    "Myrtana chat screen launcher.\n"
    "Start the core first: core_entry.py --pipe <pipe name>, then:\n"
    "  run_chat_ui.py --pipe <pipe name> [--contact <IK, 64 hex>]... [--open]\n"
    "  --contact  contact IK (may be repeated); without it, the core address book is used\n"
    "  --open     open the node first (password is entered in the console, not echoed)\n"
    "The password and message texts are not passed on the command line.")

PROMPT_PASSWORD = "Node password: "
ERR_PASSWORD_EMPTY = "Enter a password."
ERR_NO_WINDOW = "Could not open the window (no display or no tkinter)."
MSG_CLOSED = "Chat window closed."
# The core serves one client connection at a time: while the node window holds its connection,
# a request from this launcher gets no answer. Requests are bounded by this timeout.
CALL_TIMEOUT_S = 15
ERR_CORE_BUSY = ("The core did not answer. Another window may be connected to it (close the "
                 "node window and try again), or the core is not running.")


def _ensure_v2_path():
    if V2_DIR not in sys.path:
        sys.path.insert(0, V2_DIR)


def _ui_chat():
    _ensure_v2_path()
    import ui_chat
    return ui_chat


def _default_client_factory(pipe):
    _ensure_v2_path()
    import core_client
    return core_client.CoreClient(pipe)


def _error_text(exc):
    """A clear text by the exception (ui_chat.exc_error_text); the text of the exception is not printed."""
    return _ui_chat().exc_error_text(exc)


def _bounded_call(fn, timeout=None):
    """fn() in a daemon thread, waiting no longer than timeout seconds. Returns (True, result),
    or (False, None) on a timeout (the thread may stay hanging — the process exits anyway).
    An exception of fn is passed to the calling thread."""
    timeout = CALL_TIMEOUT_S if timeout is None else timeout
    box = {}

    def body():
        try:
            box["value"] = fn()
        except BaseException as e:  # noqa: BLE001 — we pass it to the calling thread
            box["error"] = e

    t = threading.Thread(target=body, name="core-request", daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        return False, None
    if "error" in box:
        raise box["error"]
    return True, box.get("value")


# ------------------------------------------------------------------ window (tkinter)

class TkUi:
    """A window on tkinter. The root is created in the constructor (before the access to the core): the absence of a screen
    is detected earlier than open_node."""

    def __init__(self):
        import tkinter as tk
        self._root = tk.Tk()
        self._root.withdraw()

    def show_chat(self, client, contacts):
        """The contacts screen until the window is closed. contacts — a list of IKs (64 hex, from --contact):
        ContactsScreen with an explicit list; or a list {"ik", "name"} from contacts_list (including
        an empty one): CoreContactsScreen, "Refresh" rereads the address book."""
        uc = _ui_chat()
        root = self._root
        if any(isinstance(c, str) for c in contacts):
            entries = [{"ik": ik, "name": None} for ik in contacts]
            screen = uc.ContactsScreen(root, client, entries, on_close=root.quit)
        else:
            screen = uc.CoreContactsScreen(root, client, list(contacts), on_close=root.quit)
        win = screen.show()
        try:
            win.lift()
            win.focus_force()
        except Exception:  # noqa: BLE001
            pass
        root.mainloop()

    def close(self):
        root, self._root = self._root, None
        if root is not None:
            try:
                root.destroy()
            except Exception:  # noqa: BLE001
                pass


# ------------------------------------------------------------------ work

def _open_node(client, prompt, err):
    """open_node with the password from prompt. Returns None (the node is open / already open) or the exit code."""
    password = prompt(PROMPT_PASSWORD)
    if not password:
        print(ERR_PASSWORD_EMPTY, file=err)
        return EXIT_ARGS
    box = [password]
    del password
    try:
        done, _ = _bounded_call(lambda: client.call("open_node", password=box.pop()))
    except Exception as e:  # noqa: BLE001 — only a clear text by the code
        if getattr(e, "code", None) == "NODE_ALREADY_OPEN":
            return None
        print(_error_text(e), file=err)
        return EXIT_FAILED
    finally:
        box.clear()
    if not done:
        print(ERR_CORE_BUSY, file=err)
        return EXIT_FAILED
    return None


def run_chat(pipe, contacts, open_node, *, client_factory, prompt, ui_factory, err):
    """The window (ui_factory) -> the connection to the core -> [open_node] -> the contacts screen until the window is closed.
    Returns the exit code."""
    try:
        ui = ui_factory()
    except Exception:  # noqa: BLE001
        print(ERR_NO_WINDOW, file=err)
        return EXIT_FAILED
    try:
        try:
            client = client_factory(pipe)
            client.__enter__()
        except Exception as e:  # noqa: BLE001
            print(_error_text(e), file=err)
            return EXIT_FAILED
        try:
            if open_node:
                code = _open_node(client, prompt, err)
                if code is not None:
                    return code
            if contacts:
                entries = list(contacts)          # the fallback: the IK from --contact
            else:
                done, res = _bounded_call(
                    lambda: _ui_chat().load_contacts_from_core(client))
                if not done:
                    print(ERR_CORE_BUSY, file=err)
                    return EXIT_FAILED
                ok, data = res
                if not ok:
                    print(data, file=err)         # the text by the code, without the data of the reply
                    return EXIT_FAILED
                entries = data                    # [{"ik", "name"}] from contacts_list
            ui.show_chat(client, entries)
        finally:
            # The closing is limited too: on a busy channel it may not return.
            try:
                _bounded_call(lambda: client.__exit__(None, None, None), timeout=2)
            except Exception:  # noqa: BLE001
                pass
        print(MSG_CLOSED, file=err)
        return EXIT_OK
    finally:
        ui.close()


# ------------------------------------------------------------------ argument parsing

class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise SystemExit(EXIT_ARGS)


def parse_args(argv):
    """argv -> (the channel name, [IKs in lower case, without repeats], open) or None."""
    argv = list(argv)
    if not argv:
        return None
    p = _Parser(prog="run_chat_ui.py", add_help=False)
    p.add_argument("--pipe", required=True)
    p.add_argument("--contact", action="append", default=[])
    p.add_argument("--open", action="store_true")
    try:
        ns = p.parse_args(argv)
    except SystemExit:
        return None
    if not PIPE_NAME_RE.match(ns.pipe):
        return None
    contacts = []
    for ik in ns.contact:
        if not IK_RE.match(ik):
            return None
        ik = ik.lower()
        if ik not in contacts:
            contacts.append(ik)
    if len(contacts) > MAX_CONTACTS:
        return None
    return ns.pipe, contacts, bool(ns.open)


def main(argv=None, *, client_factory=None, prompt=None, ui_factory=None, err=None):
    """The entry point. client_factory(pipe) -> a client with __enter__/__exit__ and call(name, **kw)
    (CoreClient); prompt(text) -> a string (getpass.getpass, only with --open); ui_factory() ->
    an object with show_chat(client, contacts) and close() (TkUi). They are replaced in the tests."""
    err = sys.stderr if err is None else err
    if argv is None:
        argv = sys.argv[1:]
    parsed = parse_args(argv)
    if parsed is None:
        print(USAGE, file=err)
        return EXIT_ARGS
    pipe, contacts, open_node = parsed
    return run_chat(pipe, contacts, open_node,
                    client_factory=_default_client_factory if client_factory is None
                    else client_factory,
                    prompt=getpass.getpass if prompt is None else prompt,
                    ui_factory=TkUi if ui_factory is None else ui_factory,
                    err=err)


if __name__ == "__main__":
    sys.exit(main())
