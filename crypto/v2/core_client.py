"""Core client for the window (step 3 of the package) on top of local_ipc. The old channel\\ folder is not used.

    with CoreClient("colony") as c:
        c.call("ping")

A core error is CoreError with a code (BAD_ARG, NODE_NOT_OPEN, ...). The error text contains no secrets.
"""

import local_ipc
import core_ipc
from core_ipc import CoreError

DEFAULT_PIPE = "colony"


class CoreClient:
    def __init__(self, pipe: str = DEFAULT_PIPE):
        self._pipe = pipe
        self._conn = None

    def connect(self) -> None:
        if self._conn is None:
            self._conn = core_ipc.CoreClientConnection(
                local_ipc.connect_client(self._pipe, local_ipc.ROLE_CORE))

    def call(self, cmd: str, **args) -> dict:
        if self._conn is None:
            raise CoreError("NOT_CONNECTED")
        return self._conn.call(cmd, **args)

    def server_pid(self):
        """The process identifier of the core holding the channel (L8), or None if unknown or not
        connected."""
        if self._conn is None:
            return None
        return self._conn.server_pid()

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            finally:
                self._conn = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False
