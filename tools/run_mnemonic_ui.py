# Deprecated: use tools\myrtana_app.py (one window with Node / Chat / Recovery tabs). Kept, not removed.
"""Launcher of the mnemonic screens for the owner's check.

The screens and logic are in crypto\\v2\\ui_mnemonic.py (BackupScreen, RestoreScreen, do_restore); the connection to the core is core_client.CoreClient over the local channel, as the window does (tools\\core_cli.py). The core must be started beforehand: crypto\\v2\\core_entry.py --pipe <channel name>.

Run from crypto\\v2 with the venv interpreter (under the window account):
    .venv\\Scripts\\python.exe ..\\..\\tools\\run_mnemonic_ui.py backup  --pipe <channel name>
    .venv\\Scripts\\python.exe ..\\..\\tools\\run_mnemonic_ui.py restore --pipe <channel name>

backup  — create a new node (create_node) and show its mnemonic once. The core does not
          keep the mnemonic and returns it only in the create_node response, so the mnemonic of an
          existing node cannot be shown. The password is entered in the console without echo (getpass), twice.
restore — the restore screen: 12 words and a new password are entered in the window; restore_node goes through
          ui_mnemonic.do_restore over the window's channel.

The mnemonic, password and core responses are not printed and not written anywhere. Errors — only texts by
codes (ui_mnemonic.restore_error_text), without exception texts.
Exit code: 0 — window closed (for restore — node restored), 1 — error working with the core,
the window did not open, or restore was closed without restoring, 2 — invalid arguments or input.

For tests the windows are not opened: main() accepts client_factory, prompt and ui_factory.
"""

import argparse
import getpass
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
V2_DIR = os.path.normpath(os.path.join(HERE, "..", "crypto", "v2"))

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_ARGS = 2

COMMANDS = ("backup", "restore")
PIPE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")   # as local_ipc_win.NAME_RE

USAGE = (
    "Myrtana recovery phrase screens launcher.\n"
    "Start the core first: core_entry.py --pipe <pipe name>, then:\n"
    "  run_mnemonic_ui.py backup  --pipe <pipe name>   create a node and show its recovery"
    " phrase (once)\n"
    "  run_mnemonic_ui.py restore --pipe <pipe name>   restore a node from 12 words\n"
    "The password and recovery phrase are not passed on the command line: the backup password"
    " is entered in the console, restore data in the window.")

PROMPT_PASSWORD = "New node password: "
PROMPT_PASSWORD_AGAIN = "Repeat the password: "
ERR_PASSWORD_MISMATCH = "Passwords do not match. The node was not created."
ERR_EXCHANGE = "Communication with the core failed."
ERR_NO_WINDOW = "Could not open the window (no display or no tkinter)."
MSG_BACKUP_CLOSED = "Recovery phrase window closed. The node is created and open in the core."
MSG_RESTORED = "Window closed. The node is restored."
MSG_NOT_RESTORED = "Window closed. The node was not restored."


def _ensure_v2_path():
    if V2_DIR not in sys.path:
        sys.path.insert(0, V2_DIR)


def _ui_mnemonic():
    _ensure_v2_path()
    import ui_mnemonic
    return ui_mnemonic


def _default_client_factory(pipe):
    _ensure_v2_path()
    import core_client
    return core_client.CoreClient(pipe)


def _error_text(exc):
    """A clear text from the exception: the core code — restore_error_text, the channel — "no connection",
    other — a general text. The exception text is not used."""
    um = _ui_mnemonic()
    code = getattr(exc, "code", None)
    if isinstance(code, str):
        return um.restore_error_text(code)
    if type(exc).__name__ == "LocalIPCError":
        return um.restore_error_text("NOT_CONNECTED")
    return ERR_EXCHANGE


# ------------------------------------------------------------------ window (tkinter)

class TkUi:
    """Windows on tkinter. The root is created in the constructor (before the core is accessed), so that the absence
    of a display is detected before create_node — otherwise the mnemonic would be lost."""

    def __init__(self):
        import tkinter as tk
        self._root = tk.Tk()
        self._root.withdraw()

    def _front(self, win):
        try:
            win.lift()
            win.focus_force()
        except Exception:  # noqa: BLE001
            pass

    def show_backup(self, words):
        """Show the words through BackupScreen; return after the window is closed."""
        um = _ui_mnemonic()
        root = self._root
        screen = um.BackupScreen(root, words, on_close=root.quit)
        del words
        self._front(screen.show())
        root.mainloop()

    def show_restore(self, client):
        """RestoreScreen until the window is closed. Returns True if the node was restored."""
        um = _ui_mnemonic()
        root = self._root
        done = []
        screen = um.RestoreScreen(root, client, on_success=lambda: done.append(True))
        win = screen.show()

        def on_close():
            screen.close()
            root.quit()

        win.protocol("WM_DELETE_WINDOW", on_close)
        self._front(win)
        root.mainloop()
        return bool(done)

    def close(self):
        root, self._root = self._root, None
        if root is not None:
            try:
                root.destroy()
            except Exception:  # noqa: BLE001
                pass


# ------------------------------------------------------------------ commands

def run_backup(pipe, *, client_factory, prompt, ui_factory, err):
    """Password (twice, prompt) -> window (ui_factory) -> create_node -> BackupScreen.
    Returns the exit code. The mnemonic and the password are not printed."""
    um = _ui_mnemonic()
    password = prompt(PROMPT_PASSWORD)
    if not password:
        print(um.ERR_PASSWORD_EMPTY, file=err)
        return EXIT_ARGS
    if prompt(PROMPT_PASSWORD_AGAIN) != password:
        del password
        print(ERR_PASSWORD_MISMATCH, file=err)
        return EXIT_ARGS
    try:
        ui = ui_factory()
    except Exception:  # noqa: BLE001 — the exception text is not printed
        del password
        print(ERR_NO_WINDOW, file=err)
        return EXIT_FAILED
    try:
        box = [password]
        del password
        try:
            with client_factory(pipe) as client:
                reply = client.call("create_node", password=box.pop())
        except Exception as e:  # noqa: BLE001 — only the clear text by code
            if getattr(e, "code", None) == "STORE_EXISTS":
                print(um.backup_error_text("STORE_EXISTS"), file=err)
            else:
                print(_error_text(e), file=err)
            return EXIT_FAILED
        finally:
            box.clear()
        try:
            words = um.backup_result_from_core(reply)
        except um.MnemonicReplyError:
            print(um.ERR_BAD_REPLY, file=err)
            return EXIT_FAILED
        finally:
            del reply
        ui.show_backup(words)
        del words
        print(MSG_BACKUP_CLOSED, file=err)
        return EXIT_OK
    finally:
        ui.close()


def run_restore(pipe, *, client_factory, ui_factory, err):
    """Window (ui_factory) -> connection to the core -> RestoreScreen until the window is closed.
    Returns the exit code (0 — node restored, 1 — window closed without restoring, or
    error; the outcome is a line in err)."""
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
            restored = ui.show_restore(client)
        finally:
            try:
                client.__exit__(None, None, None)
            except Exception:  # noqa: BLE001
                pass
        if not restored:
            print(MSG_NOT_RESTORED, file=err)
            return EXIT_FAILED
        print(MSG_RESTORED, file=err)
        return EXIT_OK
    finally:
        ui.close()


# ------------------------------------------------------------------ argument parsing

class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise SystemExit(EXIT_ARGS)


def parse_args(argv):
    """argv -> (command, channel name) or None for invalid arguments."""
    argv = list(argv)
    if not argv or argv[0] not in COMMANDS:
        return None
    p = _Parser(prog="run_mnemonic_ui.py", add_help=False)
    p.add_argument("--pipe", required=True)
    try:
        ns = p.parse_args(argv[1:])
    except SystemExit:
        return None
    if not PIPE_NAME_RE.match(ns.pipe):
        return None
    return argv[0], ns.pipe


def main(argv=None, *, client_factory=None, prompt=None, ui_factory=None, err=None):
    """Entry point. client_factory(pipe) -> a client with __enter__/__exit__ and call(name, **kw)
    (CoreClient); prompt(text) -> string (getpass.getpass); ui_factory() -> an object with
    show_backup(words), show_restore(client) -> bool, close() (TkUi). Substituted in tests."""
    err = sys.stderr if err is None else err
    if argv is None:
        argv = sys.argv[1:]
    parsed = parse_args(argv)
    if parsed is None:
        print(USAGE, file=err)
        return EXIT_ARGS
    command, pipe = parsed
    factory = _default_client_factory if client_factory is None else client_factory
    make_ui = TkUi if ui_factory is None else ui_factory
    if command == "backup":
        ask = getpass.getpass if prompt is None else prompt
        return run_backup(pipe, client_factory=factory, prompt=ask, ui_factory=make_ui, err=err)
    return run_restore(pipe, client_factory=factory, ui_factory=make_ui, err=err)


if __name__ == "__main__":
    sys.exit(main())
