"""Tests: SID check in a separate connection thread (channel.server).

Run from the project root (PowerShell):
    python -m unittest channel.test_b2_75 -v

Checked: the accept thread does not wait for a hung SID check, the check does not run in the serve thread,
SID refusal (one log record, one close), serving an allowed connection,
exactly one conn.close() per connection, SHUTDOWN from a connection (stopping and closing
the listener), bounded waiting for threads on serve exit (CONNECTION_JOIN_S),
no secrets in the refusal record. Fake listener and connections, no network.
"""

import logging
import threading
import time
import unittest
from unittest import mock

from channel import frames, server
from channel.server import CMD_SHUTDOWN, CMD_STATUS, Connection, Listener, ListenerClosed, Server

ALLOWED = "S-1-5-21-111-222-333-1005"
OTHER = "S-1-5-21-111-222-333-1002"
WAIT = 5.0  # wait limit in tests, s (protection against a hung suite)


def request(cmd, args=None) -> bytes:
    return frames.encode(frames.T_REQUEST, {"cmd": cmd, "args": args or {}})


class FakeConn(Connection):
    def __init__(self, data=b"", sid=ALLOWED, sid_gate=None):
        self._in = bytearray(data)
        self._sid = sid
        self._gate = sid_gate  # threading.Event: peer_sid waits until it is set
        self.sent = bytearray()
        self.close_calls = 0
        self.sid_thread = None
        self.sid_called = threading.Event()
        self.closed_event = threading.Event()
        self.replied = threading.Event()

    def recv_bytes(self) -> bytes:
        out = bytes(self._in)
        self._in.clear()
        return out

    def send_bytes(self, data: bytes) -> None:
        self.sent.extend(data)
        self.replied.set()

    def peer_sid(self):
        self.sid_thread = threading.current_thread()
        self.sid_called.set()
        if self._gate is not None:
            self._gate.wait(WAIT)
        return self._sid

    def close(self) -> None:
        self.close_calls += 1
        self.closed_event.set()


class ScriptListener(Listener):
    """Returns the given connections, then blocks until close() and raises ListenerClosed."""

    def __init__(self, conns):
        self._conns = list(conns)
        self._closed = threading.Event()
        self.close_calls = 0

    def accept(self) -> Connection:
        if self._conns:
            return self._conns.pop(0)
        self._closed.wait(WAIT)
        raise ListenerClosed()

    def close(self) -> None:
        self.close_calls += 1
        self._closed.set()


class ListCapture(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)

    def texts(self):
        return [r.getMessage() for r in self.records]


def default_handler(cmd, args):
    return ({"state": "ok"}, cmd == CMD_SHUTDOWN)


class Task75Tests(unittest.TestCase):

    def setUp(self):
        self.gates = []
        self._servers = []
        self.serve_thread_ident = []
        self.addCleanup(self._release_all)
        self.capture = ListCapture()
        logger = logging.getLogger("channel.server")
        logger.addHandler(self.capture)
        self.addCleanup(logger.removeHandler, self.capture)
        old_level = logger.level
        logger.setLevel(logging.DEBUG)
        self.addCleanup(logger.setLevel, old_level)
        self.addCleanup(self._stop_all)

    def _release_all(self):
        for gate in self.gates:
            gate.set()

    def _stop_all(self):
        for srv, lst, thread in self._servers:
            srv.stop()
            lst.close()
            thread.join(WAIT)

    def gate(self):
        ev = threading.Event()
        self.gates.append(ev)
        return ev

    def start(self, conns, handler=default_handler):
        lst = ScriptListener(conns)
        srv = Server(lst, [ALLOWED], handler)
        done = threading.Event()

        def run():
            self.serve_thread_ident.append(threading.get_ident())
            srv.serve()
            done.set()

        thread = threading.Thread(target=run, daemon=True)
        self._servers.append((srv, lst, thread))
        thread.start()
        return srv, lst, thread, done

    # 1
    def test_accept_not_blocked_by_hanging_sid(self):
        hanging = FakeConn(request(CMD_STATUS), sid_gate=self.gate())
        second = FakeConn(request(CMD_STATUS))
        self.start([hanging, second])
        t0 = time.monotonic()
        self.assertTrue(hanging.sid_called.wait(WAIT))
        self.assertTrue(second.replied.wait(1.0), "the second connection was not served within 1 s")
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertEqual(hanging.close_calls, 0, "the first one is still hanging")
        self.assertEqual(hanging.sent, b"")

    # 2
    def test_sid_check_runs_in_own_thread(self):
        conn = FakeConn(request(CMD_STATUS))
        self.start([conn])
        self.assertTrue(conn.sid_called.wait(WAIT))
        self.assertNotEqual(conn.sid_thread.ident, self.serve_thread_ident[0])
        self.assertEqual(conn.sid_thread.name, "channel-conn")
        self.assertTrue(conn.sid_thread.daemon)

    # 3
    def test_refused_sid_closes_connection_and_logs_once(self):
        conn = FakeConn(request(CMD_STATUS), sid=OTHER)
        calls = []
        self.start([conn], handler=lambda c, a: calls.append(c) or ({}, False))
        self.assertTrue(conn.closed_event.wait(WAIT))
        time.sleep(0.1)
        refusals = [t for t in self.capture.texts() if "client refusal" in t]
        self.assertEqual(len(refusals), 1, self.capture.texts())
        self.assertEqual(conn.close_calls, 1)
        self.assertEqual(calls, [], "the handler is not called for a refused client")
        self.assertEqual(conn.sent, b"")

    # 4
    def test_allowed_sid_is_served(self):
        conn = FakeConn(request(CMD_STATUS), sid=ALLOWED)
        self.start([conn])
        self.assertTrue(conn.replied.wait(WAIT))
        out = frames.Decoder().feed(bytes(conn.sent))
        self.assertEqual(out[0][0], frames.T_RESPONSE)
        self.assertEqual(out[0][1]["cmd"], CMD_STATUS)
        self.assertTrue(conn.closed_event.wait(WAIT))
        time.sleep(0.1)
        self.assertEqual(conn.close_calls, 1)

    # 5
    def test_close_called_once_per_connection(self):
        gate = self.gate()
        slow = FakeConn(request(CMD_STATUS), sid_gate=gate)
        refused = FakeConn(request(CMD_STATUS), sid=OTHER)
        ok = FakeConn(request(CMD_STATUS))
        none_sid = FakeConn(request(CMD_STATUS), sid=None)
        self.start([slow, refused, ok, none_sid])
        for c in (refused, ok, none_sid):
            self.assertTrue(c.closed_event.wait(WAIT))
        self.assertEqual(slow.close_calls, 0)
        gate.set()  # the hung check returned a value
        self.assertTrue(slow.closed_event.wait(WAIT))
        self.assertTrue(slow.replied.wait(WAIT))
        time.sleep(0.2)
        for c in (slow, refused, ok, none_sid):
            self.assertEqual(c.close_calls, 1)

    # 6
    def test_shutdown_from_connection_stops_listener(self):
        secret = "TOKEN-SECRET-123"
        conn = FakeConn(request(CMD_SHUTDOWN, {"token": secret, "Contact_ID": "CID-777"}))
        srv, lst, thread, done = self.start([conn])
        self.assertTrue(done.wait(WAIT), "serve did not return after SHUTDOWN")
        self.assertGreaterEqual(lst.close_calls, 1, "the listener was not closed")
        self.assertTrue(srv._stop.is_set())
        self.assertEqual(conn.close_calls, 1)
        out = frames.Decoder().feed(bytes(conn.sent))
        self.assertEqual(out[0][1]["cmd"], CMD_SHUTDOWN)
        joined = "\n".join(self.capture.texts())
        for secret_text in (secret, "CID-777", "Contact_ID", "token"):
            self.assertNotIn(secret_text, joined)

    # 7
    def test_serve_join_bounded(self):
        hanging = FakeConn(request(CMD_STATUS), sid_gate=self.gate())
        with mock.patch.object(server, "CONNECTION_JOIN_S", 0.2):
            srv, lst, thread, done = self.start([hanging])
            self.assertTrue(hanging.sid_called.wait(WAIT))
            t0 = time.monotonic()
            srv.stop()
            lst.close()
            self.assertTrue(done.wait(0.2 + 1.0), "serve did not return within CONNECTION_JOIN_S + 1 s")
            self.assertLess(time.monotonic() - t0, 0.2 + 1.0)
        self.assertEqual(hanging.close_calls, 0, "the connection thread is still hanging (daemon)")
        self.assertTrue(srv._stop.is_set())

    # 8
    def test_no_secrets_in_refusal_log(self):
        payload = {"token": "TOKEN-SECRET-123", "Contact_ID": "CID-777"}
        conn = FakeConn(request(CMD_STATUS, payload), sid=OTHER)
        self.start([conn])
        self.assertTrue(conn.closed_event.wait(WAIT))
        time.sleep(0.1)
        refusals = [t for t in self.capture.texts() if "client refusal" in t]
        self.assertEqual(len(refusals), 1)
        text = refusals[0]
        for forbidden in ("TOKEN-SECRET-123", "CID-777", "Contact_ID", "token", "args", "cmd"):
            self.assertNotIn(forbidden, text)
        # Earlier behaviour: the record contained the refused client's SID; it is not extended.
        self.assertEqual(text, "client refusal: SID is not in the allowed list")
        self.assertNotIn(OTHER, text)
        self.assertNotIn(ALLOWED, text)


if __name__ == "__main__":
    unittest.main()
