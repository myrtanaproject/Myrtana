"""Public IK of the counterparty from a contact card.

Decodes the card «myrtana:...» with the function card.decode_card and prints only the public IK
(ik_pub, 32 bytes) — 64 lowercase hex characters. The onion key, the address and the card text are not
printed. No network, Tor, key storage or database.

Run from crypto\\v2 with the venv interpreter:
    .venv\\Scripts\\python.exe ..\\..\\tools\\card_ik.py <card>
    .venv\\Scripts\\python.exe ..\\..\\tools\\card_ik.py --file <path to the file with the card>

Exit code: 0 — IK printed, 2 — the card is not recognized or the arguments are invalid. The text of the
error is constant: the card contents and the arguments do not get into it.
"""

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
V2_DIR = os.path.normpath(os.path.join(HERE, "..", "crypto", "v2"))
if V2_DIR not in sys.path:
    sys.path.insert(0, V2_DIR)

import card  # noqa: E402

EXIT_OK = 0
EXIT_ARGS = 2

_ERR_CARD = "card not recognized"
_ERR_ARGS = "invalid arguments — a card or a file with it is needed"


class _ArgsError(Exception):
    """Argument parsing error. The argparse text (with possible values) is not printed."""


class _Parser(argparse.ArgumentParser):
    def error(self, message):                  # argparse would print the arguments — we stay silent
        raise _ArgsError()


def _parser():
    p = _Parser(
        prog="card_ik.py",
        description="Prints the public IK (64 hex) from a Myrtana contact card. "
                    "Nothing else is printed.")
    p.add_argument("--file", metavar="PATH", help="file with the card (UTF-8)")
    p.add_argument("card", nargs="?", help="card «myrtana:...»")
    return p


def main(argv=None, *, out=None, err=None):
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    try:
        ns = _parser().parse_args(argv)
    except SystemExit as e:                    # --help — 0
        return EXIT_OK if e.code == 0 else EXIT_ARGS
    except _ArgsError:
        print(_ERR_ARGS, file=err)
        return EXIT_ARGS
    if (ns.card is None) == (ns.file is None):
        print(_ERR_ARGS, file=err)
        return EXIT_ARGS
    try:
        if ns.file is not None:
            with open(ns.file, "r", encoding="utf-8") as f:
                text = f.read().strip()
        else:
            text = ns.card
        if text.startswith("﻿"):          # UTF-8 BOM (Windows Notepad) — not part of the card
            text = text[1:]
        _onion_pubkey, ik_pub = card.decode_card(text)
    except (OSError, UnicodeError, ValueError):  # only constant text, without values
        print(_ERR_CARD, file=err)
        return EXIT_ARGS
    print(ik_pub.hex(), file=out)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
