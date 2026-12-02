"""Manual check (not a unit test): the bridge fingerprint on this machine equals the reference.

What it checks
    measure_restart.bridges_fingerprint() (the first 16 hex characters of the
    SHA-256 of the MYRTANA_BRIDGES environment variable) is compared with the
    reference fingerprint recorded by the owner. Only the 16-character
    fingerprint is printed; the value of the variable is never read into
    output.

How to run
    1. Set the variable in the SAME console (the bridge lines of the owner):
         PowerShell:  $env:MYRTANA_BRIDGES = "<your bridge lines>"
         cmd.exe:     set MYRTANA_BRIDGES=<your bridge lines>
    2. From the repository root:
         python tools\\manual_check_bridges_fingerprint.py
       (use the project's virtual environment interpreter if needed)

Exit code: 0 - fingerprint equals the reference, 1 - differs,
2 - the variable is not set.

The file name does not start with "test", so unittest discovery skips it.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "crypto", "v2"))

import measure_restart as mr  # noqa: E402
import tor_bridges  # noqa: E402

# Only the 16-character fingerprint; the value of the variable is not stored here.
REFERENCE_FP = "33d0a7e16388662c"


def main():
    if tor_bridges.ENV_BRIDGES not in os.environ:
        print("%s is not set in the environment; nothing to check." % tor_bridges.ENV_BRIDGES)
        return 2
    actual = mr.bridges_fingerprint()
    print("fingerprint: %s" % actual)
    print("reference:   %s" % REFERENCE_FP)
    if actual == REFERENCE_FP:
        print("RESULT: OK, equals the reference")
        return 0
    print("RESULT: DIFFERS from the reference (variable value not shown)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
