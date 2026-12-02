"""Tests of channel step A (stage 0). Fake transport, no network and no Windows API.

Run from the project root:  python -m unittest channel.test_channel -v
"""

import unittest

from channel import frames
from channel.server import CMD_SHUTDOWN, CMD_STATUS, Connection, Listener, ListenerClosed, Server

ALLOWED = "S-1-5-21-111-222-333-1005"  # window account (test value)
OTHER = "S-1-5-21-111-222-333-1002"  # foreign account


class FakeConnection(Connection):
    def __init__(self, data: bytes, sid):
        self._in = bytearray(data)
        self._chunk = 0
        self._sid = sid
        self.sent = bytearray()
        self.closed = False

    def recv_bytes(self) -> bytes:
        if not self._in:
            return b""
        n = self._chunk or len(self._in)
        out = bytes(self._in[:n])
        del self._in[:n]
        return out

    def send_bytes(self, data: bytes) -> None:
        self.sent.extend(data)

    def peer_sid(self):
        return self._sid

    def close(self) -> None:
        self.closed = True


class FakeListener(Listener):
    def __init__(self, conns):
        self._conns = list(conns)

    def accept(self) -> Connection:
        if not self._conns:
            raise ListenerClosed()
        return self._conns.pop(0)

    def close(self) -> None:
        pass


def decode_all(raw: bytes):
    dec = frames.Decoder()
    return dec.feed(raw)


def request(cmd, args=None) -> bytes:
    return frames.encode(frames.T_REQUEST, {"cmd": cmd, "args": args or {}})


def run_server(conns, handler=None):
    def default_handler(cmd, args):
        if cmd == CMD_STATUS:
            return {"state": "ok"}, False
        return {"stopping": True}, True

    srv = Server(FakeListener(conns), [ALLOWED], handler or default_handler)
    srv.serve()
    return srv


class FrameTests(unittest.TestCase):
    def test_round_trip(self):
        raw = frames.encode(frames.T_REQUEST, {"cmd": "STATUS", "args": {"x": 1}})
        self.assertEqual(decode_all(raw), [(frames.T_REQUEST, {"cmd": "STATUS", "args": {"x": 1}})])

    def test_byte_by_byte(self):
        raw = frames.encode(frames.T_RESPONSE, {"ok": True})
        dec = frames.Decoder()
        out = []
        for i in range(len(raw)):
            out.extend(dec.feed(raw[i:i + 1]))
        self.assertEqual(out, [(frames.T_RESPONSE, {"ok": True})])

    def test_two_frames_in_one_read(self):
        raw = frames.encode(frames.T_REQUEST, {"cmd": "A"}) + frames.encode(frames.T_REQUEST, {"cmd": "B"})
        got = decode_all(raw)
        self.assertEqual([p["cmd"] for _, p in got], ["A", "B"])

    def test_partial_frame_waits(self):
        raw = frames.encode(frames.T_REQUEST, {"cmd": "A"})
        dec = frames.Decoder()
        self.assertEqual(dec.feed(raw[:-1]), [])
        self.assertEqual(dec.feed(raw[-1:]), [(frames.T_REQUEST, {"cmd": "A"})])

    def test_zero_length_rejected(self):
        with self.assertRaises(frames.FrameError):
            frames.Decoder().feed(b"\x00\x00\x00\x00")

    def test_oversized_length_rejected(self):
        bad = (frames.MAX_FRAME_BYTES + 1).to_bytes(4, "big")
        with self.assertRaises(frames.FrameError):
            frames.Decoder().feed(bad)

    def test_unknown_type_rejected(self):
        with self.assertRaises(frames.FrameError):
            frames.Decoder().feed(b"\x00\x00\x00\x02\x7f{")

    def test_non_json_rejected(self):
        bad = b"\x00\x00\x00\x03" + bytes([frames.T_REQUEST]) + b"{x:"
        with self.assertRaises(frames.FrameError):
            frames.Decoder().feed(bad)

    def test_non_object_payload_rejected(self):
        bad = b"\x00\x00\x00\x04" + bytes([frames.T_REQUEST]) + b"[1]"
        with self.assertRaises(frames.FrameError):
            frames.Decoder().feed(bad)


class ServerTests(unittest.TestCase):
    def test_status_then_shutdown(self):
        conn = FakeConnection(request(CMD_STATUS) + request(CMD_SHUTDOWN), ALLOWED)
        run_server([conn])
        out = decode_all(bytes(conn.sent))
        self.assertEqual([t for t, _ in out], [frames.T_RESPONSE, frames.T_RESPONSE])
        self.assertEqual(out[0][1]["result"], {"state": "ok"})
        self.assertTrue(conn.closed)

    def test_foreign_sid_refused_and_server_continues(self):
        bad = FakeConnection(request(CMD_SHUTDOWN), OTHER)
        good = FakeConnection(request(CMD_SHUTDOWN), ALLOWED)
        run_server([bad, good])
        self.assertEqual(bytes(bad.sent), b"", "a foreign client must not get an answer")
        self.assertTrue(bad.closed)
        self.assertEqual(decode_all(bytes(good.sent))[0][0], frames.T_RESPONSE, "the server kept running")

    def test_missing_sid_refused(self):
        conn = FakeConnection(request(CMD_STATUS), None)
        run_server([conn])
        self.assertEqual(bytes(conn.sent), b"")

    def test_refusal_does_not_stop_server(self):
        refused = FakeConnection(request(CMD_STATUS), OTHER)
        ok = FakeConnection(request(CMD_STATUS) + request(CMD_SHUTDOWN), ALLOWED)
        run_server([refused, ok])
        self.assertTrue(ok.closed)
        self.assertEqual(len(decode_all(bytes(ok.sent))), 2)

    def test_one_request_per_connection_closes_after_first_answer(self):
        """Window pipe mode: after the first answer the connection is closed, other frames are not parsed."""
        calls = []

        def handler(cmd, args):
            calls.append(cmd)
            if cmd == "BOOM":
                raise RuntimeError("failure")
            return {"state": "ok"}, False

        commands = [CMD_STATUS, "BOOM"]
        answered = FakeConnection(request(CMD_STATUS) + request(CMD_STATUS), ALLOWED)
        unknown = FakeConnection(request("NOPE") + request(CMD_STATUS), ALLOWED)
        failed = FakeConnection(request("BOOM") + request(CMD_STATUS), ALLOWED)
        last = FakeConnection(request(CMD_STATUS), ALLOWED)
        srv = Server(FakeListener([answered, unknown, failed, last]), [ALLOWED], handler, commands,
                     one_request_per_connection=True)
        with self.assertLogs("channel.server", level="ERROR"):
            srv.serve()
        self.assertEqual(decode_all(bytes(answered.sent)), [(frames.T_RESPONSE, {"cmd": CMD_STATUS, "result": {"state": "ok"}})])
        self.assertEqual(decode_all(bytes(unknown.sent)), [(frames.T_ERROR, {"cmd": "NOPE", "error": "unknown_command"})])
        self.assertEqual(decode_all(bytes(failed.sent)), [(frames.T_ERROR, {
            "cmd": "BOOM", "error": "handler_failed", "detail": "RuntimeError"})])
        self.assertEqual(len(decode_all(bytes(last.sent))), 1, "the server keeps working after closing connections")
        self.assertEqual(calls, [CMD_STATUS, "BOOM", CMD_STATUS], "the second frame of a connection does not reach the handler")
        for conn in (answered, unknown, failed, last):
            self.assertTrue(conn.closed)

    def test_one_request_per_connection_is_off_by_default_and_keeps_shutdown(self):
        """By default the connection keeps being served; SHUTDOWN in window mode still stops the server."""
        both = FakeConnection(request(CMD_STATUS) + request(CMD_STATUS) + request(CMD_SHUTDOWN), ALLOWED)
        run_server([both])
        self.assertEqual(len(decode_all(bytes(both.sent))), 3)
        stop = FakeConnection(request(CMD_SHUTDOWN), ALLOWED)
        never = FakeConnection(request(CMD_STATUS), ALLOWED)
        srv = Server(FakeListener([stop, never]), [ALLOWED], lambda cmd, args: ({"stopping": True}, True),
                     one_request_per_connection=True)
        srv.serve()
        self.assertEqual(len(decode_all(bytes(stop.sent))), 1)
        self.assertEqual(bytes(never.sent), b"", "after SHUTDOWN the server accepts no connections")

    def test_unknown_command_gets_error_frame(self):
        conn = FakeConnection(request("LIST_KEYS") + request(CMD_SHUTDOWN), ALLOWED)
        run_server([conn])
        out = decode_all(bytes(conn.sent))
        self.assertEqual(out[0][0], frames.T_ERROR)
        self.assertEqual(out[0][1]["error"], "unknown_command")

    def test_handler_exception_becomes_error_and_server_continues(self):
        def handler(cmd, args):
            if cmd == CMD_STATUS:
                raise RuntimeError("boom")
            return {"stopping": True}, True

        conn = FakeConnection(request(CMD_STATUS) + request(CMD_SHUTDOWN), ALLOWED)
        run_server([conn], handler=handler)
        out = decode_all(bytes(conn.sent))
        self.assertEqual(out[0][0], frames.T_ERROR)
        self.assertEqual(out[0][1]["error"], "handler_failed")
        self.assertEqual(out[1][0], frames.T_RESPONSE, "SHUTDOWN after the error was handled")

    def test_frame_error_closes_only_that_connection(self):
        broken = FakeConnection(b"\x00\x00\x00\x00", ALLOWED)
        ok = FakeConnection(request(CMD_SHUTDOWN), ALLOWED)
        run_server([broken, ok])
        self.assertTrue(broken.closed)
        self.assertEqual(decode_all(bytes(ok.sent))[0][0], frames.T_RESPONSE)

    def test_shutdown_stops_server_before_next_connection(self):
        first = FakeConnection(request(CMD_SHUTDOWN), ALLOWED)
        never = FakeConnection(request(CMD_STATUS), ALLOWED)
        run_server([first, never])
        self.assertEqual(bytes(never.sent), b"", "after SHUTDOWN the next connection is not processed")

    def test_unexpected_frame_type_closes_connection(self):
        conn = FakeConnection(frames.encode(frames.T_RESPONSE, {"x": 1}), ALLOWED)
        run_server([conn])
        self.assertTrue(conn.closed)
        self.assertEqual(bytes(conn.sent), b"")


if __name__ == "__main__":
    unittest.main()
