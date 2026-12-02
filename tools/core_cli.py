"""Test client of the core channel for the end-to-end run N3.

It sends one command to the core over the local channel, the same way as the window does: core_client.CoreClient
(local_ipc + core_ipc). It has no protocol logic of its own: the command name and the arguments go to the core
as they are, and the core reply is printed as it is (JSON). The channel and the protocol are not changed.

Run from crypto\\v2 with the venv interpreter (under the window account):
    .venv\\Scripts\\python.exe ..\\..\\tools\\core_cli.py [--pipe colony] <command> [arguments]

Command arguments:
    name=value        string;
    name:=json        a JSON value (true, 5, "text", ...), for example accept:=true;
    --secret name     the value is entered without echo (getpass): a password, a message text.

Examples:
    core_cli.py open_node --secret password
    core_cli.py own_card
    core_cli.py send contact=<IK hex> --secret text
    core_cli.py delivery contact=<IK hex>

Request arguments (password, message text) are not printed and not written anywhere. Only the core reply
is printed; the reply of send carries the code and the interface text, not the message text.
Sensitive reply fields (SENSITIVE_REPLY_FIELDS: the recovery phrase of create_node, the message text of
message_get) are printed as MASK unless --show-secrets is given (off by default).
Exit code: 0 — the core accepted the command, 1 — a core or channel error, 2 — wrong arguments.
"""

import argparse
import getpass
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
V2_DIR = os.path.normpath(os.path.join(HERE, "..", "crypto", "v2"))
if V2_DIR not in sys.path:
    sys.path.insert(0, V2_DIR)

import core_client  # noqa: E402
import local_ipc  # noqa: E402
from core_ipc import CoreError  # noqa: E402

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_ARGS = 2

# Pre-audit I4: reply fields that carry secrets or message content; at any depth of the reply their
# values are replaced by MASK unless --show-secrets is given.
SENSITIVE_REPLY_FIELDS = frozenset({"mnemonic", "text"})
MASK = "<hidden>"


def mask_reply(value):
    """A copy of the reply with the values of SENSITIVE_REPLY_FIELDS replaced by MASK (dicts and lists
    are walked recursively; other values are returned as they are)."""
    if isinstance(value, dict):
        return {k: (MASK if k in SENSITIVE_REPLY_FIELDS else mask_reply(v))
                for k, v in value.items()}
    if isinstance(value, list):
        return [mask_reply(v) for v in value]
    return value


class ArgsError(ValueError):
    """Wrong command argument. The text carries no argument value."""


def parse_command_args(items):
    """Command arguments from the list "name=value" / "name:=json". Values do not get into error texts."""
    args = {}
    for item in items:
        eq = item.find("=")
        if eq < 0:
            raise ArgsError("argument without '=': expected name=value or name:=json")
        if eq > 0 and item[eq - 1] == ":":          # the first "=" is part of ":="
            name, raw = item[:eq - 1], item[eq + 1:]
            try:
                value = json.loads(raw)
            except ValueError:
                raise ArgsError("argument %s: not JSON" % name) from None
        else:
            name, value = item[:eq], item[eq + 1:]
        if not name or name == "cmd":
            raise ArgsError("invalid argument name")
        args[name] = value
    return args


def _parser():
    p = argparse.ArgumentParser(
        prog="core_cli.py",
        description="Test client of the Myrtana core channel (like the window). Arguments are not printed.")
    p.add_argument("--pipe", default=core_client.DEFAULT_PIPE, help="name of the local core channel")
    p.add_argument("--secret", action="append", default=[], metavar="NAME",
                   help="argument entered without echo (can be given several times)")
    p.add_argument("--show-secrets", action="store_true", default=False,
                   help="print sensitive reply fields (recovery phrase, message text) instead of a mask")
    p.add_argument("command", help="name of the core command (ping, open_node, own_card, send, delivery, ...)")
    p.add_argument("args", nargs="*", help="name=value or name:=json")
    return p


def main(argv=None, *, client_factory=None, prompt=None, out=None, err=None):
    """client_factory(pipe) -> an object with __enter__/__exit__ and call(cmd, **args) (CoreClient);
    prompt(text) -> a string (getpass.getpass). Replaced in the tests."""
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    factory = core_client.CoreClient if client_factory is None else client_factory
    ask = getpass.getpass if prompt is None else prompt
    try:
        ns = _parser().parse_args(argv)
    except SystemExit as e:                    # --help — 0, a parse error — 2
        return EXIT_OK if e.code == 0 else EXIT_ARGS
    try:
        args = parse_command_args(ns.args)
        for name in ns.secret:
            if not name or name == "cmd":
                raise ArgsError("invalid argument name")
            args[name] = ask("%s: " % name)
    except ArgsError as e:
        print("argument error: %s" % e, file=err)
        return EXIT_ARGS
    try:
        with factory(ns.pipe) as client:
            reply = client.call(ns.command, **args)
    except CoreError as e:
        print("%s: core refusal: %s" % (ns.command, e.code), file=err)
        return EXIT_FAILED
    except local_ipc.LocalIPCError as e:      # text without secrets (the local_ipc contract)
        print("%s: channel unavailable: %s" % (ns.command, e), file=err)
        return EXIT_FAILED
    except (OSError, ValueError) as e:         # a channel disconnect, an unreadable reply: only the type
        print("%s: exchange with the core failed (%s)" % (ns.command, type(e).__name__), file=err)
        return EXIT_FAILED
    finally:
        args.clear()                           # the arguments (password, text) are not needed any further
    shown = reply if ns.show_secrets else mask_reply(reply)
    print(json.dumps(shown, ensure_ascii=False, sort_keys=True), file=out)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
