"""Pre-audit L9: the core serves connections one at a time, but an idle connection does not block a
waiting client forever. In-memory connections plus one real local Windows named pipe (no network).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -B -m unittest test_core_ipc_idle -v
"""

import os
import queue
import sys
import threading
import time
import unittest

import core_ipc
import local_ipc as li

if sys.platform == "win32":
    import local_ipc_win as lw
else:  # noqa: SIM108
    lw = None

WAIT = 5
_CLOSED = object()


class _MemConn(li.LocalConnection):
    """One end of an in-memory connection; abort() unblocks a waiting recv_bytes."""

    def __init__(self, inbox, outbox):
        self._in = inbox
        self._out = outbox
        self.aborted = False
        self.closed = False

    def recv_bytes(self):
        item = self._in.get(timeout=30)
        if item is _CLOSED:
            raise li.LocalIPCError("connection closed")
        return item

    def send_bytes(self, data):
        if self.closed:
            raise li.LocalIPCError("connection closed")
        self._out.put(bytes(data))

    def peer_sid(self):
        return None

    def abort(self):
        self.aborted = True
        self._in.put(_CLOSED)

    def close(self):
        if not self.closed:
            self.closed = True
            self._out.put(_CLOSED)


def _pair():
    a, b = queue.Queue(), queue.Queue()
    return _MemConn(a, b), _MemConn(b, a)


class _QueueListener(li.LocalListener):
    def __init__(self):
        self._q = queue.Queue()

    def offer(self, conn):
        self._q.put(conn)

    def accept(self):
        c = self._q.get()
        if c is None:
            raise li.LocalIPCError("channel closed")
        return c

    def close(self):
        self._q.put(None)


class _Client:
    def __init__(self, end):
        self.end = end

    def ping(self, timeout=WAIT):
        self.end.send_bytes(core_ipc.encode({"cmd": "ping"}))
        item = self.end._in.get(timeout=timeout)
        if item is _CLOSED:
            raise li.LocalIPCError("connection closed")
        return core_ipc.decode(item)

    def close(self):
        self.end.close()


class IdleServeTests(unittest.TestCase):
    def start(self, idle_timeout, max_waiting=core_ipc.CORE_IPC_MAX_WAITING):
        self.listener = _QueueListener()
        d = core_ipc.Dispatcher({"ping": lambda: {"pong": True}})
        self.t = threading.Thread(target=core_ipc.serve, args=(self.listener, d),
                                  kwargs={"idle_timeout": idle_timeout,
                                          "max_waiting": max_waiting}, daemon=True)
        self.t.start()
        self.addCleanup(self.stop)

    def stop(self):
        for c in getattr(self, "clients", []):
            c.close()
        self.listener.close()
        self.t.join(WAIT)
        self.assertFalse(self.t.is_alive())

    def connect(self):
        srv, cli = _pair()
        self.listener.offer(srv)
        client = _Client(cli)
        self.clients = getattr(self, "clients", []) + [client]
        return client, srv

    def test_constants(self):
        self.assertEqual(core_ipc.CORE_IPC_IDLE_TIMEOUT_S, 30)
        self.assertEqual(core_ipc.CORE_IPC_MAX_WAITING, 4)

    def test_second_served_after_first_closes(self):
        self.start(idle_timeout=60)
        c1, _ = self.connect()
        self.assertEqual(c1.ping(), {"ok": True, "pong": True})
        c2, _ = self.connect()
        c2.end.send_bytes(core_ipc.encode({"cmd": "ping"}))
        with self.assertRaises(queue.Empty):
            c2.end._in.get(timeout=0.5)       # one connection at a time
        c1.close()
        item = c2.end._in.get(timeout=WAIT)
        self.assertEqual(core_ipc.decode(item), {"ok": True, "pong": True})

    def test_second_served_after_idle_timeout(self):
        self.start(idle_timeout=0.3)
        c1, s1 = self.connect()
        self.assertEqual(c1.ping(), {"ok": True, "pong": True})
        c2, _ = self.connect()
        t0 = time.monotonic()
        self.assertEqual(c2.ping(timeout=WAIT), {"ok": True, "pong": True})
        self.assertLess(time.monotonic() - t0, 3.0)
        self.assertTrue(s1.aborted)
        self.assertTrue(s1.closed)

    def test_lone_idle_connection_kept(self):
        self.start(idle_timeout=0.2)
        c1, s1 = self.connect()
        self.assertEqual(c1.ping(), {"ok": True, "pong": True})
        time.sleep(1.0)
        self.assertEqual(c1.ping(), {"ok": True, "pong": True})
        self.assertFalse(s1.aborted)

    def test_extra_waiting_clients_closed(self):
        self.start(idle_timeout=60, max_waiting=1)
        c1, _ = self.connect()
        self.assertEqual(c1.ping(), {"ok": True, "pong": True})
        _c2, s2 = self.connect()
        _c3, s3 = self.connect()
        deadline = time.monotonic() + WAIT
        while not s3.closed and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(s3.closed, "client beyond max_waiting must be closed")
        self.assertFalse(s2.closed)

    def test_running_command_not_interrupted(self):
        gate = threading.Event()
        self.listener = _QueueListener()
        d = core_ipc.Dispatcher({"slow": lambda: (gate.wait(2), {"done": True})[1],
                                 "ping": lambda: {"pong": True}})
        self.t = threading.Thread(target=core_ipc.serve, args=(self.listener, d),
                                  kwargs={"idle_timeout": 0.2}, daemon=True)
        self.t.start()
        self.addCleanup(self.stop)
        c1, s1 = self.connect()
        c1.end.send_bytes(core_ipc.encode({"cmd": "slow"}))
        time.sleep(0.1)
        c2, _ = self.connect()
        time.sleep(0.8)                      # longer than idle_timeout while "slow" runs
        self.assertFalse(s1.aborted)
        gate.set()
        self.assertEqual(core_ipc.decode(c1.end._in.get(timeout=WAIT)),
                         {"ok": True, "done": True})
        self.assertEqual(c2.ping(), {"ok": True, "pong": True})

    def test_listener_error_propagates(self):
        class Boom(li.LocalListener):
            def accept(self):
                raise RuntimeError("accept failure")

            def close(self):
                pass
        with self.assertRaises(RuntimeError):
            core_ipc.serve(Boom(), core_ipc.Dispatcher({}))
        self.listener = _QueueListener()
        self.t = threading.Thread(target=lambda: None)
        self.t.start()


@unittest.skipUnless(sys.platform == "win32", "not Windows: named pipe is tested only on Windows")
class RealPipeIdleTests(unittest.TestCase):
    def test_idle_pipe_client_does_not_block_second(self):
        name = "myrt-test-" + os.urandom(8).hex()
        lst = lw.WindowsPipeListener(name)
        d = core_ipc.Dispatcher({"ping": lambda: {"pong": True}})
        t = threading.Thread(target=core_ipc.serve, args=(lst, d),
                             kwargs={"idle_timeout": 0.5}, daemon=True)
        t.start()
        c1 = c2 = None
        try:
            c1 = core_ipc.CoreClientConnection(lw.connect(name, timeout_ms=10000))
            self.assertEqual(c1.call("ping"), {"ok": True, "pong": True})
            c2 = core_ipc.CoreClientConnection(lw.connect(name, timeout_ms=10000))
            t0 = time.monotonic()
            result = {}

            def call2():
                try:
                    result["r"] = c2.call("ping")
                except Exception as e:  # noqa: BLE001
                    result["e"] = e
            t2 = threading.Thread(target=call2, daemon=True)
            t2.start()
            t2.join(10)
            self.assertFalse(t2.is_alive(), "second client still blocked")
            self.assertEqual(result.get("r"), {"ok": True, "pong": True})
            self.assertLess(time.monotonic() - t0, 5.0)
            with self.assertRaises(li.LocalIPCError):
                c1.call("ping")           # the idle first connection was dropped
        finally:
            for c in (c1, c2):
                if c is not None:
                    c.close()
            lst.close()
            t.join(10)
        self.assertFalse(t.is_alive())


if __name__ == "__main__":
    unittest.main()
