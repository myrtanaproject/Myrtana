"""Manual check: the 8.3 short-name path for a non-ASCII profile folder (Windows only).

This is not part of the automatic test sets. It needs a real Windows volume
with 8.3 short names enabled, and it creates a temporary folder with a
non-ASCII name under the system temp directory.

How to run (from the crypto\v2 folder, Windows):

    <python> manual_check_8dot3.py

Exit codes:
    0  the torrc path is ASCII and refers to the same folder as the original path
    1  the check failed (short-name path is wrong or not ASCII)
    2  8.3 short names are disabled on this volume (nothing to check; the
       default torrc path is used instead). This is not an error on volumes
       where 8.3 names are off.
"""

import os
import shutil
import sys
import tempfile

import tor_bridges as tb

NON_ASCII_NAME = "\u043f\u0440\u043e\u0444\u0438\u043b\u044c"  # a non-ASCII folder name


def main() -> int:
    if sys.platform != "win32":
        print("This check runs on Windows only.")
        return 1
    tmp = tempfile.mkdtemp(prefix="myrt_8dot3_")
    try:
        d = os.path.join(tmp, NON_ASCII_NAME)
        os.mkdir(d)
        short_name = tb._win_short_path(d)
        if short_name in (None, d):
            print("8.3 short names are disabled on this volume: nothing to check.")
            return 2
        short = tb.torrc_dir(d)
        try:
            short.encode("ascii")
        except UnicodeEncodeError:
            print("FAIL: torrc path is not ASCII: the short-name path was not used.")
            return 1
        if not os.path.samefile(short, d):
            print("FAIL: torrc path does not refer to the folder.")
            return 1
        print("OK: torrc path is ASCII and refers to the same folder.")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())