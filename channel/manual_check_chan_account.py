"""Manual check (not a unit test): the installed scheduled task of the channel account.

What it checks
    The task \\Myrtana\\MyrtanaChannel created by the account setup script
    runs as the myrtana-chan account, with a logon without a password (S4U),
    the Limited run level, the IgnoreNew multiple-instances policy, and the
    launch arguments "-m channel", "--chan-sid", "--launch-token $(Arg0)" and
    "--leaks-before $(Arg1)".

Prerequisites (Windows only)
    The account setup script setup_chan_account.ps1 is NOT part of the
    publication. The owner of the machine creates the account and the task
    by hand (or with their own copy of the script), in an elevated
    PowerShell:
      1. Create a local user without admin rights:
           net user myrtana-chan <password> /add
         (the account must exist under exactly this name).
      2. Register the scheduled task \\Myrtana\\MyrtanaChannel: principal
         myrtana-chan, logon type S4U, run level Limited, multiple instances
         IgnoreNew, action = python with the arguments
         "-m channel --chan-sid <SID> --launch-token $(Arg0)
         --leaks-before $(Arg1)".

How to run
    From the repository root, in a console of any account that can read
    the task:
        python channel\\manual_check_chan_account.py

Exit code: 0 - all checks passed, 1 - a check failed, 3 - the account or
the task does not exist (nothing to check).

The file name does not start with "test", so unittest discovery skips it.
"""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from channel import manager  # noqa: E402

TASK = r"\Myrtana\MyrtanaChannel"


def main():
    if sys.platform != "win32":
        print("Windows is required.")
        return 3
    try:
        have_chan = subprocess.run(["net", "user", "myrtana-chan"], capture_output=True,
                                   timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        have_chan = False
    if not have_chan:
        print("The myrtana-chan account does not exist on this machine; see the docstring.")
        return 3
    folder, name = TASK.rsplit("\\", 1)
    script = (f"$t = Get-ScheduledTask -TaskPath '{folder}\\' -TaskName '{name}' -ErrorAction Stop; "
              "[pscustomobject]@{User=[string]$t.Principal.UserId; Logon=[string]$t.Principal.LogonType; "
              "Run=[string]$t.Principal.RunLevel; Args=[string]$t.Actions[0].Arguments; "
              "Multi=[string]$t.Settings.MultipleInstances} | ConvertTo-Json -Compress")
    done = subprocess.run([manager._powershell_exe(), "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, timeout=120)
    if done.returncode != 0:
        print(f"Task {TASK} does not exist; see the docstring.")
        return 3
    info = json.loads(done.stdout.decode("utf-8", errors="replace"))
    checks = [
        ("user is myrtana-chan", info["User"].lower().endswith("myrtana-chan")),
        ("logon without a password (S4U)", info["Logon"] == "S4U"),
        ("run level Limited", info["Run"] == "Limited"),
        ("multiple instances IgnoreNew", info["Multi"] == "IgnoreNew"),
        ("-m channel", "-m channel" in info["Args"]),
        ("--chan-sid", "--chan-sid" in info["Args"]),
        ("--launch-token $(Arg0)", "--launch-token $(Arg0)" in info["Args"]),
        ("--leaks-before $(Arg1)", "--leaks-before $(Arg1)" in info["Args"]),
    ]
    failed = 0
    for label, ok in checks:
        print(("OK    " if ok else "FAIL  ") + label)
        failed += 0 if ok else 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
