"""Manual check (not a unit test): the channel pipe between two real Windows accounts.

What it checks
    1. role "chan"   - under the channel account (myrtana-chan) a real pipe
       server is started; its DACL has exactly two entries (window account
       and channel account); the server must receive STATUS and SHUTDOWN
       from the window.
    2. role "window" - under the window account (myrtana-win) a client may
       not get GENERIC_WRITE on the pipe, but can send STATUS and SHUTDOWN
       and receives the answers.
    3. role "foreign" - under any third account the connection must be
       refused by the DACL (PermissionError).

Prerequisites (Windows only)
    Two local accounts without admin rights: the channel account
    (myrtana-chan) and the window account (myrtana-win). The account setup
    script is not part of the publication; the owner creates them by hand:
        net user myrtana-chan <password> /add
        net user myrtana-win  <password> /add
    A third account (any other user) is needed for the "foreign" check.
    Get a SID with:  (New-Object System.Security.Principal.NTAccount(
        'myrtana-win')).Translate([System.Security.Principal.SecurityIdentifier]).Value

Environment variables (set in every console)
    MYRTANA_WINDOW_SID         SID of the window account (required)
    MYRTANA_CHAN_SID           SID of the channel account (required)
    MYRTANA_INTEGRATION_PIPE   optional, default \\\\.\\pipe\\colony-itest
                               (not the production name)
    MYRTANA_INTEGRATION_WAIT   optional, seconds the server waits for the
                               window (default 180)

Order (from the repository root; each console runs under its own account)
    1. As myrtana-chan:   python channel\\manual_check_two_accounts.py chan
       (it waits for the window up to MYRTANA_INTEGRATION_WAIT seconds)
    2. While it waits, as a third account:
                          python channel\\manual_check_two_accounts.py foreign
    3. As myrtana-win:    python channel\\manual_check_two_accounts.py window
       (it stops the server with the SHUTDOWN command)

Exit code: 0 - the role check passed, 1 - failed, 2 - usage or environment
error, 3 - this console runs under the wrong account for the chosen role.

The file name does not start with "test", so unittest discovery skips it.
"""
import os
import re
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from channel import frames, windows_pipe  # noqa: E402
from channel.server import CMD_SHUTDOWN, CMD_STATUS, Server  # noqa: E402
from channel.windows_pipe import clean_sid  # noqa: E402

ACE_IN_TEXT = re.compile(r"\(([^()]*)\)")


def request(cmd, args=None) -> bytes:
    return frames.encode(frames.T_REQUEST, {"cmd": cmd, "args": args or {}})


def read_frames(conn, want: int) -> list:
    dec = frames.Decoder()
    out = []
    while len(out) < want:
        data = conn.recv_bytes()
        if not data:
            break
        out.extend(dec.feed(data))
    return out


def default_handler(cmd, args):
    if cmd == CMD_STATUS:
        return {"state": "ok"}, False
    return {"stopping": True}, True


def aces(sddl: str) -> list:
    return [ace.split(";") for ace in ACE_IN_TEXT.findall(sddl)]


def check(cond, label):
    print(("OK    " if cond else "FAIL  ") + label)
    return bool(cond)


def run_chan(window_sid, chan_sid, pipe, wait):
    lst = windows_pipe.WindowsListener(window_sid, chan_sid, pipe)
    seen = []

    def handler(cmd, args):
        seen.append(cmd)
        return default_handler(cmd, args)

    ok = True
    try:
        actual = lst.dacl_sddl()
        ok &= check({e[5] for e in aces(actual)} == {window_sid, chan_sid} and len(aces(actual)) == 2,
                    "DACL has exactly the window and channel entries")
        srv = Server(lst, [window_sid], handler)
        timer = threading.Timer(wait, lst.close)
        timer.daemon = True
        timer.start()
        try:
            srv.serve()
        finally:
            timer.cancel()
    finally:
        lst.close()
    ok &= check(seen == [CMD_STATUS, CMD_SHUTDOWN], "the window sent STATUS and SHUTDOWN")
    return ok


def run_window(pipe):
    ok = True
    try:
        windows_pipe.connect_client(pipe, desired_access=windows_pipe.GENERIC_READ | windows_pipe.GENERIC_WRITE)
        ok &= check(False, "GENERIC_WRITE was refused")
    except PermissionError:
        ok &= check(True, "GENERIC_WRITE was refused")
    conn = windows_pipe.connect_client(pipe, timeout_ms=10000)
    try:
        conn.send_bytes(request(CMD_STATUS))
        ok &= check(read_frames(conn, 1) == [(frames.T_RESPONSE, {"cmd": CMD_STATUS, "result": {"state": "ok"}})],
                    "STATUS answered")
        conn.send_bytes(request(CMD_SHUTDOWN))
        ok &= check(read_frames(conn, 1)[0][0] == frames.T_RESPONSE, "SHUTDOWN answered")
    finally:
        conn.close()
    return ok


def run_foreign(pipe):
    try:
        windows_pipe.connect_client(pipe, timeout_ms=1000).close()
    except PermissionError:
        return check(True, "the DACL refused a foreign account")
    return check(False, "the DACL refused a foreign account")


def main(argv):
    if len(argv) != 2 or argv[1] not in ("chan", "window", "foreign") or sys.platform != "win32":
        print("usage (Windows): python channel\\manual_check_two_accounts.py chan|window|foreign")
        return 2
    role = argv[1]
    window_sid = clean_sid(os.environ.get("MYRTANA_WINDOW_SID"))
    chan_sid = clean_sid(os.environ.get("MYRTANA_CHAN_SID"))
    if window_sid is None or chan_sid is None:
        print("MYRTANA_WINDOW_SID and MYRTANA_CHAN_SID are required")
        return 2
    pipe = os.environ.get("MYRTANA_INTEGRATION_PIPE", r"\\.\pipe\colony-itest")
    wait = float(os.environ.get("MYRTANA_INTEGRATION_WAIT", "180"))
    me = windows_pipe.current_user_sid()
    if role == "chan" and me != chan_sid:
        print("run under the channel account (myrtana-chan)")
        return 3
    if role == "window" and me != window_sid:
        print("run under the window account (myrtana-win)")
        return 3
    if role == "foreign" and me in (window_sid, chan_sid):
        print("run under a third account (neither window nor channel)")
        return 3
    if role == "chan":
        ok = run_chan(window_sid, chan_sid, pipe, wait)
    elif role == "window":
        ok = run_window(pipe)
    else:
        ok = run_foreign(pipe)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
