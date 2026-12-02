"""Tests: the channel process service thread does not wait for PING forever.

Run from the project root (PowerShell):
    python -m unittest channel.test_b2_74 -v

Checked: the finite default value of CTL_IDLE_TIMEOUT_S, the ctl_idle_timeout > 0 check,
the regular exit of _ctl_loop on a read timeout (CTL_IDLE_TIMEOUT record, EXIT_CORE_LOST, closing
link), no false triggers on STOP and frequent PINGs, bounded waiting for threads in
run() (SERVE_JOIN_TIMEOUT, CTL_JOIN_TIMEOUT) and no secrets in log records.
Connections are faked: no Windows pipe is needed, all timeouts are small.
"""

import pathlib
import queue
import threading
import time
import unittest
from unittest import mock

from channel import frames, process, protocol

WINDOW = "S-1-5-21-1-2-3-1001"
CHAN = "S-1-5-21-1-2-3-1002"
TOKEN = "launch-token-secret"
CONTACT_ID = "ab" * 32                 # Contact_ID: 32 bytes in hex
CHANNEL_NAME = "channel-secret-name"
FRAME_SECRET = "frame-contents-secret"
WAIT_S = 2.0
LOGGER = "channel.process"


class FakeLink:
    """Fake service connection: recv_bytes with a timeout, like the real link."""

    def __init__(self, read_timeout=60.0):
        self.read_timeout = read_timeout
        self.incoming = queue.Queue()
        self.sent = []
        self.closed = threading.Event()
        self.close_gate = None     # Event: close() waits for it, if set

    def feed(self, frame_type, payload):
        self.incoming.put(frames.encode(frame_type, payload))

    def recv_bytes(self):
        item = self.incoming.get(timeout=self.read_timeout)  # queue.Empty, not TimeoutError
        if isinstance(item, BaseException):
            raise item
        return item

    def send_bytes(self, data):
        self.sent.append(data)

    def close(self):
        if self.close_gate is not None:
            self.close_gate.wait(10)
        self.closed.set()


class _TimeoutLink(FakeLink):
    def recv_bytes(self):
        try:
            return super().recv_bytes()
        except queue.Empty:
            raise TimeoutError("read timeout") from None


def make_process(**kwargs):
    kwargs.setdefault("pipe_name", CHANNEL_NAME)
    kwargs.setdefault("ctl_pipe_name", CHANNEL_NAME + "-ctl")
    return process.ChannelProcess(WINDOW, CHAN, TOKEN, **kwargs)


def run_ctl(proc, link):
    thread = threading.Thread(target=proc._ctl_loop, args=(link,), daemon=True)
    thread.start()
    return thread


def idle_records(logs):
    return [r for r in logs.records if "CTL_IDLE_TIMEOUT" in r.getMessage()]


class Task74Tests(unittest.TestCase):

    def assertNoSecrets(self, text):
        for secret in (CONTACT_ID, TOKEN, CHANNEL_NAME, FRAME_SECRET, WINDOW, CHAN):
            self.assertNotIn(secret, text)

    def start_ctl(self, ctl_idle_timeout, link=None):
        proc = make_process(ctl_idle_timeout=ctl_idle_timeout)
        link = link or _TimeoutLink(ctl_idle_timeout)
        proc._listener = mock.Mock(leak_count=0)
        return proc, link

    # 1
    def test_default_ctl_idle_timeout_is_finite(self):
        value = process.CTL_IDLE_TIMEOUT_S
        self.assertGreater(value, 0)
        self.assertLess(value, float("inf"))
        self.assertEqual(make_process()._ctl_idle_timeout, value)
        text = pathlib.Path(process.__file__).read_text(encoding="utf-8")
        self.assertNotIn("set_read_timeout(None)", text)

    # 2
    def test_ctl_idle_timeout_must_be_positive(self):
        for bad in (0, -1, -0.5):
            with self.assertRaises(ValueError, msg=repr(bad)):
                make_process(ctl_idle_timeout=bad)

    # 3
    def test_idle_timeout_stops_control_thread(self):
        proc, link = self.start_ctl(0.2)
        with self.assertLogs(LOGGER, level="WARNING") as logs:
            started = time.monotonic()
            thread = run_ctl(proc, link)
            thread.join(WAIT_S)
            elapsed = time.monotonic() - started
        self.assertFalse(thread.is_alive(), "the thread did not finish on timeout")
        self.assertLess(elapsed, WAIT_S)
        self.assertEqual(len(idle_records(logs)), 1, logs.output)
        self.assertTrue(link.closed.is_set())
        self.assertTrue(proc._done.is_set())
        self.assertEqual(proc._exit_code, protocol.EXIT_CORE_LOST)

    # 4
    def test_idle_timeout_does_not_log_secrets(self):
        proc = make_process(ctl_idle_timeout=0.2, pipe_name=CHANNEL_NAME)
        proc._listener = mock.Mock(leak_count=0)
        link = _TimeoutLink(0.2)
        link.feed(frames.T_REQUEST, {"cmd": protocol.CMD_PING,
                                     "args": {"seq": 1, "contact": CONTACT_ID, "x": FRAME_SECRET}})
        with self.assertLogs(LOGGER, level="DEBUG") as logs:
            run_ctl(proc, link).join(WAIT_S)
        records = idle_records(logs)
        self.assertEqual(len(records), 1, logs.output)
        message = records[0].getMessage()
        self.assertIn("CTL_IDLE_TIMEOUT", message)
        self.assertIn("0.2", message)
        self.assertNoSecrets("\n".join(logs.output))
        self.assertNoSecrets(message)

    # 5
    def test_regular_stop_no_idle_warning(self):
        proc, link = self.start_ctl(0.5)
        link.feed(frames.T_REQUEST, {"cmd": protocol.CMD_STOP, "args": {}})
        with self.assertLogs(LOGGER, level="INFO") as logs:
            thread = run_ctl(proc, link)
            thread.join(WAIT_S)
        self.assertFalse(thread.is_alive())
        self.assertEqual(idle_records(logs), [])
        self.assertEqual(proc._exit_code, protocol.EXIT_STOPPED)
        self.assertTrue(link.closed.is_set())

    # 6
    def test_frequent_pings_do_not_trigger_timeout(self):
        proc, link = self.start_ctl(0.5)
        with self.assertLogs(LOGGER, level="INFO") as logs:
            thread = run_ctl(proc, link)
            for seq in range(10):
                link.feed(frames.T_REQUEST, {"cmd": protocol.CMD_PING, "args": {"seq": seq}})
                time.sleep(0.1)
            self.assertTrue(thread.is_alive(), "the thread must not exit with frequent PINGs")
            self.assertFalse(proc._done.is_set())
            self.assertEqual(idle_records(logs), [])
            self.assertEqual(len(link.sent), 10)
            link.feed(frames.T_REQUEST, {"cmd": protocol.CMD_STOP, "args": {}})
            thread.join(WAIT_S)
        self.assertEqual(idle_records(logs), [])

    # --- run() with fake threads ---

    def _run_with_fakes(self, link, serve_block):
        """run() with the account, window pipe, Server and service connection faked."""
        proc = make_process(ctl_idle_timeout=5.0, pipe_name=CHANNEL_NAME)
        listener = mock.Mock(leak_count=0)
        listener_closed = threading.Event()
        listener.close.side_effect = listener_closed.set

        class FakeServer:
            def __init__(self, *args, **kwargs):
                pass

            def serve(self):
                if serve_block is not None:
                    serve_block.wait(10)
                else:
                    listener_closed.wait(10)

        patches = [
            mock.patch.object(process.windows_pipe, "current_user_sid", return_value=CHAN),
            mock.patch.object(process.windows_pipe, "WindowsListener", return_value=listener),
            mock.patch.object(process, "Server", FakeServer),
            mock.patch.object(process, "SERVE_JOIN_S", 0.3),
            mock.patch.object(proc, "_connect_ctl", return_value=link),
        ]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        started = time.monotonic()
        with self.assertLogs(LOGGER, level="DEBUG") as logs:
            code = proc.run()
        return code, time.monotonic() - started, logs

    # 7
    def test_run_join_timeout_logs_warning(self):
        release = threading.Event()
        self.addCleanup(release.set)
        link = FakeLink()
        link.feed(frames.T_REQUEST, {"cmd": protocol.CMD_STOP, "args": {}})
        code, elapsed, logs = self._run_with_fakes(link, serve_block=release)
        self.assertEqual(code, protocol.EXIT_STOPPED)
        self.assertLess(elapsed, 2.0, "run() hung")
        self.assertGreaterEqual(elapsed, 0.25)
        serve = [r for r in logs.records if "SERVE_JOIN_TIMEOUT" in r.getMessage()]
        self.assertEqual(len(serve), 1, logs.output)
        self.assertFalse([r for r in logs.records if "CTL_JOIN_TIMEOUT" in r.getMessage()])

    # 8
    def test_no_secrets_in_join_timeout_warning(self):
        # SERVE_JOIN_TIMEOUT
        release = threading.Event()
        self.addCleanup(release.set)
        link = FakeLink()
        link.feed(frames.T_REQUEST, {"cmd": protocol.CMD_PING,
                                     "args": {"seq": 1, "contact": CONTACT_ID, "x": FRAME_SECRET}})
        link.feed(frames.T_REQUEST, {"cmd": protocol.CMD_STOP, "args": {}})
        _, _, logs = self._run_with_fakes(link, serve_block=release)
        serve = [r.getMessage() for r in logs.records if "SERVE_JOIN_TIMEOUT" in r.getMessage()]
        self.assertEqual(len(serve), 1, logs.output)
        self.assertNoSecrets("\n".join(serve))

        # CTL_JOIN_TIMEOUT: link.close() does not return for longer than SERVE_JOIN_S
        gate = threading.Event()
        self.addCleanup(gate.set)
        link2 = FakeLink()
        link2.close_gate = gate
        link2.feed(frames.T_REQUEST, {"cmd": protocol.CMD_STOP, "args": {}})
        _, elapsed, logs2 = self._run_with_fakes(link2, serve_block=None)
        ctl = [r.getMessage() for r in logs2.records if "CTL_JOIN_TIMEOUT" in r.getMessage()]
        self.assertEqual(len(ctl), 1, logs2.output)
        self.assertLess(elapsed, 2.0)
        self.assertNoSecrets("\n".join(ctl))


if __name__ == "__main__":
    unittest.main()
