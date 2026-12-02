"""Pre-audit L8: the client end of a real local Windows named pipe reports the server process id
(GetNamedPipeServerProcessId), and core_ipc / core_client pass it through. Local only, no network.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -B -m unittest test_pipe_server_pid -v
"""

import os
import sys
import threading
import unittest

import core_client
import core_ipc

if sys.platform == "win32":
    import local_ipc_win as lw
else:  # noqa: SIM108
    lw = None


class PassThrough(unittest.TestCase):
    def test_core_ipc_without_transport_support(self):
        class Conn:
            def close(self):
                pass
        self.assertIsNone(core_ipc.CoreClientConnection(Conn()).server_pid())

    def test_core_ipc_with_transport_support(self):
        class Conn:
            def server_pid(self):
                return 4242
        self.assertEqual(core_ipc.CoreClientConnection(Conn()).server_pid(), 4242)

    def test_core_client_not_connected(self):
        self.assertIsNone(core_client.CoreClient("p").server_pid())


@unittest.skipUnless(sys.platform == "win32", "not Windows: named pipe is tested only on Windows")
class RealPipeServerPid(unittest.TestCase):
    def test_client_sees_server_pid(self):
        name = "myrt-test-" + os.urandom(8).hex()
        lst = lw.WindowsPipeListener(name)
        got = {}

        def run():
            try:
                got["conn"] = lst.accept()
            except Exception as e:  # noqa: BLE001
                got["err"] = e
        t = threading.Thread(target=run, daemon=True)
        t.start()
        try:
            cl = lw.connect(name, timeout_ms=10000)
            try:
                self.assertEqual(cl.server_pid(), os.getpid())
            finally:
                cl.close()
            t.join(10)
            self.assertNotIn("err", got)
            self.assertIsNone(got["conn"].server_pid(), "server end has no server pid")
            got["conn"].close()
        finally:
            lst.close()
            t.join(10)


if __name__ == "__main__":
    unittest.main()
