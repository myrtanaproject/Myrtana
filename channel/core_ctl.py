"""Commands to the core over the colony-ctl service pipe.

Run under the core account (myrtana-core), from the project root:
    python -m channel.core_ctl stop          stop the channel process and the core
    python -m channel.core_ctl reset-limit   reset the channel restart limit

The pipe is closed by its DACL to everyone except the core account; the core also checks the
caller's SID. From another account the connection will not open (access denied).
The service pipe has no leak limit: stop is accepted even
when the window pipe has been stopped by the leak limit or by the restart limit.
Exit code: 0 - the core accepted the command, 1 - it did not.
"""

import argparse
import os
import sys

if __package__ in (None, ""):  # run as a file: python channel\core_ctl.py
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from channel import frames, windows_pipe
    from channel.protocol import CMD_RESET_LIMIT, CMD_STOP, CTL_OPERATOR_COMMANDS
else:
    from . import frames, windows_pipe
    from .protocol import CMD_RESET_LIMIT, CMD_STOP, CTL_OPERATOR_COMMANDS

DEFAULT_TIMEOUT_S = 5.0

_COMMANDS = {"stop": CMD_STOP, "reset-limit": CMD_RESET_LIMIT}


class CtlError(Exception):
    """The core did not accept the command or did not answer."""


def send_command(cmd: str, pipe_name: str = windows_pipe.CTL_PIPE_NAME,
                 timeout: float = DEFAULT_TIMEOUT_S) -> dict:
    """Send a command to the core and return its result. Failure raises CtlError."""
    if cmd not in CTL_OPERATOR_COMMANDS:
        raise CtlError(f"command not supported: {cmd}")
    timeout_ms = max(1, int(timeout * 1000))
    try:
        conn = windows_pipe.connect_client(pipe_name, timeout_ms=timeout_ms)
    except PermissionError as exc:
        raise CtlError(f"access denied to {pipe_name}: run under the core account ({exc})") from None
    except (OSError, ValueError) as exc:
        raise CtlError(f"service pipe {pipe_name} is unavailable: is the core not running? ({exc})") from None
    try:
        conn.set_read_timeout(timeout_ms)
        conn.set_write_timeout(timeout_ms)
        conn.send_bytes(frames.encode(frames.T_REQUEST, {"cmd": cmd, "args": {}}))
        decoder = frames.Decoder()
        got = []
        while not got:
            data = conn.recv_bytes()
            if not data:
                raise CtlError("the core closed the connection without an answer (refusal)")
            got = decoder.feed(data)
    except TimeoutError:
        raise CtlError(f"the core did not answer within {timeout} s") from None
    except (OSError, frames.FrameError) as exc:
        raise CtlError(f"exchange with the core failed: {exc}") from None
    finally:
        conn.close()
    frame_type, payload = got[0]
    if frame_type != frames.T_RESPONSE or payload.get("cmd") != cmd:
        raise CtlError(f"the core rejected command {cmd}: {payload.get('error')}")
    result = payload.get("result")
    return result if isinstance(result, dict) else {}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m channel.core_ctl",
                                     description="Commands to the Myrtana core. Run under the core account.")
    parser.add_argument("command", choices=sorted(_COMMANDS))
    parser.add_argument("--pipe", default=windows_pipe.CTL_PIPE_NAME, help="core service pipe")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S, help="answer wait, s")
    args = parser.parse_args(argv)
    cmd = _COMMANDS[args.command]
    try:
        result = send_command(cmd, args.pipe, args.timeout)
    except CtlError as exc:
        print(f"{cmd}: error: {exc}", file=sys.stderr)
        return 1
    print(f"{cmd}: accepted by the core: {result}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
