"""Tests of channel step B (stage 0): Windows transport on a named pipe.

Run from the project root (PowerShell):
    python -m unittest channel.test_channel channel.test_manager channel.test_windows_pipe -v

Single-account (loopback) tests always run (on Windows). The integration test with two
accounts is run by a person - see TwoAccountIntegrationTests.
"""

import ctypes
import importlib.util
import os
import re
import sys
import threading
import time
import unittest
import uuid
from unittest import mock

from channel import frames, windows_pipe
from channel.server import CMD_SHUTDOWN, CMD_STATUS, ListenerClosed, Server
from channel.windows_pipe import build_sddl, clean_sid

WINDOW = "S-1-5-21-111-222-333-1005"  # window account (test value)
CORE = "S-1-5-21-111-222-333-1006"  # core account (test value)
CHAN = "S-1-5-21-111-222-333-1007"  # myrtana-chan channel process account (test value)
STRANGER = "S-1-5-21-111-222-333-1999"  # a SID nobody has

IS_WINDOWS = sys.platform == "win32"
JOIN_SECONDS = 15

SID_IN_TEXT = re.compile(r"S-1-[0-9-]+")
ACE_IN_TEXT = re.compile(r"\(([^()]*)\)")


def unique_pipe_name() -> str:
    return rf"\\.\pipe\myrtana-test-{os.getpid()}-{uuid.uuid4().hex}"


def request(cmd, args=None) -> bytes:
    return frames.encode(frames.T_REQUEST, {"cmd": cmd, "args": args or {}})


def read_frames(conn, want: int) -> list:
    """Reads until want frames are collected or the connection closes."""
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
    """DACL entries as lists of fields: [type, flags, rights, guid, guid, trustee]."""
    return [ace.split(";") for ace in ACE_IN_TEXT.findall(sddl)]


class SddlTests(unittest.TestCase):
    """Pure function: no Windows API needed."""

    def test_exact_string(self):
        self.assertEqual(build_sddl(WINDOW, CORE), f"D:P(A;;0x12008b;;;{WINDOW})(A;;0x12019f;;;{CORE})")

    def test_only_two_sids(self):
        sddl = build_sddl(WINDOW, CORE)
        self.assertEqual(SID_IN_TEXT.findall(sddl), [WINDOW, CORE])
        entries = aces(sddl)
        self.assertEqual(len(entries), 2)
        self.assertEqual([e[5] for e in entries], [WINDOW, CORE])

    def test_no_everyone_no_administrators_no_aliases(self):
        sddl = build_sddl(WINDOW, CORE)
        for entry in aces(sddl):
            self.assertEqual(entry[0], "A", "allow entries only")
            self.assertEqual(entry[1], "", "no inheritance flags")
            self.assertTrue(entry[5].startswith("S-1-5-21-"), "trustee: only a numeric account SID")
        for forbidden in ("S-1-1-0", "S-1-5-32-544", "S-1-5-11", ";WD)", ";BA)", ";AU)", ";SY)", ";BU)", ";AN)"):
            self.assertNotIn(forbidden, sddl)

    def test_dacl_is_protected_and_has_no_owner_or_sacl(self):
        sddl = build_sddl(WINDOW, CORE)
        self.assertTrue(sddl.startswith("D:P("))
        self.assertNotIn("O:", sddl)
        self.assertNotIn("G:", sddl)
        self.assertNotIn("S:", sddl.replace("S-1-", ""))

    def test_window_rights_are_read_write_data_only(self):
        mask = int(aces(build_sddl(WINDOW, CORE))[0][2], 16)
        self.assertEqual(mask, windows_pipe.WINDOW_ACCESS)
        self.assertTrue(mask & windows_pipe.FILE_READ_DATA)
        self.assertTrue(mask & windows_pipe.FILE_WRITE_DATA)
        self.assertFalse(mask & windows_pipe.FILE_CREATE_PIPE_INSTANCE, "the window does not create pipe instances")
        self.assertFalse(mask & 0x00010000, "DELETE")
        self.assertFalse(mask & 0x00040000, "WRITE_DAC")
        self.assertFalse(mask & 0x00080000, "WRITE_OWNER")
        self.assertFalse(mask & 0xF0000000, "no GENERIC_*: neither GENERIC_ALL nor GENERIC_WRITE")
        self.assertNotEqual(mask & 0x001F01FF, 0x001F01FF, "not FILE_ALL_ACCESS")

    def test_core_rights_have_no_dac_or_owner_change(self):
        mask = int(aces(build_sddl(WINDOW, CORE))[1][2], 16)
        self.assertEqual(mask, windows_pipe.CORE_ACCESS)
        self.assertTrue(mask & windows_pipe.FILE_CREATE_PIPE_INSTANCE, "the core creates instances")
        self.assertFalse(mask & 0x00040000, "WRITE_DAC")
        self.assertFalse(mask & 0x00080000, "WRITE_OWNER")
        self.assertFalse(mask & 0xF0000000, "no GENERIC_*")

    def test_empty_or_missing_sid_rejected(self):
        for bad in ("", "   ", None):
            with self.assertRaises(ValueError):
                build_sddl(bad, CORE)
            with self.assertRaises(ValueError):
                build_sddl(WINDOW, bad)

    def test_aliases_and_broad_groups_rejected(self):
        for bad in ("WD", "BA", "AU", "SY", "S-1-1-0", "S-1-5-32-544", "S-1-5-11", "S-1-5-32-545", "s-1-1-0"):
            with self.assertRaises(ValueError, msg=bad):
                build_sddl(bad, CORE)
            with self.assertRaises(ValueError, msg=bad):
                build_sddl(WINDOW, bad)

    def test_sddl_injection_rejected(self):
        for bad in (f"{WINDOW})(A;;GA;;;WD", f"{WINDOW};", f"{WINDOW}\n(A;;GA;;;WD)", f"{WINDOW} {CORE}", "S-1-5-21-1)(A;;GA;;;S-1-1-0", "S-1-", "S-2-5-21-1"):
            with self.assertRaises(ValueError, msg=bad):
                build_sddl(bad, CORE)

    def test_same_sid_for_both_rejected(self):
        with self.assertRaises(ValueError):
            build_sddl(WINDOW, WINDOW)

    def test_clean_sid_empty_is_none(self):
        self.assertIsNone(clean_sid(""))
        self.assertIsNone(clean_sid("   "))
        self.assertIsNone(clean_sid(None))
        self.assertIsNone(clean_sid(b"S-1-5-21-1-2-3-4"))
        self.assertIsNone(clean_sid("user"))
        self.assertEqual(clean_sid(WINDOW), WINDOW)
        self.assertEqual(clean_sid(" s-1-5-21-111-222-333-1005 "), WINDOW)


class VariantBSddlTests(unittest.TestCase):
    """Variant B: colony - window + channel, colony-ctl - core + channel."""

    def test_window_pipe_is_window_plus_chan_with_same_masks(self):
        """build_sddl is unchanged: window 0x12008b, pipe server (now H) 0x12019f."""
        self.assertEqual(build_sddl(WINDOW, CHAN), f"D:P(A;;0x12008b;;;{WINDOW})(A;;0x12019f;;;{CHAN})")
        with self.assertRaises(ValueError) as caught:
            build_sddl(WINDOW, WINDOW)
        self.assertIn("channel", str(caught.exception))

    def test_ctl_exact_string(self):
        self.assertEqual(windows_pipe.build_ctl_sddl(CORE, CHAN),
                         f"D:P(A;;0x12019f;;;{CORE})(A;;0x12008b;;;{CHAN})")

    def test_ctl_chan_is_client_only(self):
        entries = aces(windows_pipe.build_ctl_sddl(CORE, CHAN))
        self.assertEqual([e[5] for e in entries], [CORE, CHAN], "exactly two entries: core and channel")
        self.assertEqual([e[0] for e in entries], ["A", "A"])
        self.assertEqual([e[1] for e in entries], ["", ""])
        core_mask, chan_mask = (int(e[2], 16) for e in entries)
        self.assertEqual(core_mask, windows_pipe.CORE_ACCESS, "core - as before")
        self.assertEqual(chan_mask, windows_pipe.WINDOW_ACCESS, "channel - client right")
        self.assertFalse(chan_mask & windows_pipe.FILE_CREATE_PIPE_INSTANCE,
                         "the channel process does not create colony-ctl instances")
        self.assertTrue(core_mask & windows_pipe.FILE_CREATE_PIPE_INSTANCE)
        for mask in (core_mask, chan_mask):
            self.assertFalse(mask & 0x00040000, "WRITE_DAC")
            self.assertFalse(mask & 0x00080000, "WRITE_OWNER")
            self.assertFalse(mask & 0xF0000000, "no GENERIC_*")

    def test_ctl_rejects_bad_and_same_sids(self):
        with self.assertRaises(ValueError):
            windows_pipe.build_ctl_sddl(CORE, CORE)
        for bad in ("", None, "WD", "S-1-1-0", "S-1-5-11", "S-1-5-32-545", f"{CHAN})(A;;GA;;;WD"):
            with self.assertRaises(ValueError, msg=bad):
                windows_pipe.build_ctl_sddl(CORE, bad)
            with self.assertRaises(ValueError, msg=bad):
                windows_pipe.build_ctl_sddl(bad, CHAN)
        self.assertNotIn(WINDOW, windows_pipe.build_ctl_sddl(CORE, CHAN))

    def test_three_sids_must_differ(self):
        self.assertEqual(windows_pipe.check_three_sids(WINDOW, CORE.lower(), CHAN), (WINDOW, CORE, CHAN))
        for window, core, chan, roles in ((WINDOW, WINDOW, CHAN, ("window", "core")),
                                          (WINDOW, CORE, WINDOW, ("window", "channel")),
                                          (WINDOW, CORE, CORE, ("core", "channel"))):
            with self.assertRaises(ValueError) as caught:
                windows_pipe.check_three_sids(window, core, chan)
            for role in roles:
                self.assertIn(role, str(caught.exception))
        with self.assertRaises(ValueError):
            windows_pipe.check_three_sids(WINDOW, CORE, "S-1-5-11")


class ImportTests(unittest.TestCase):
    """The module imports on any OS; an error only when creating objects."""

    def _load_copy_as_non_windows(self):
        spec = importlib.util.spec_from_file_location("channel._windows_pipe_copy", windows_pipe.__file__)
        module = importlib.util.module_from_spec(spec)
        forbidden = mock.Mock(side_effect=AssertionError("WinDLL called on import"))
        with mock.patch.object(sys, "platform", "linux"), mock.patch.object(ctypes, "WinDLL", forbidden, create=True):
            spec.loader.exec_module(module)
        return module, forbidden

    def test_import_does_not_touch_windows_api(self):
        module, forbidden = self._load_copy_as_non_windows()
        forbidden.assert_not_called()
        self.assertEqual(module.build_sddl(WINDOW, CORE), build_sddl(WINDOW, CORE))

    def test_objects_fail_only_when_created_on_non_windows(self):
        module, _ = self._load_copy_as_non_windows()
        with mock.patch.object(sys, "platform", "linux"):
            with self.assertRaises(OSError):
                module.WindowsListener(WINDOW, CORE, unique_pipe_name())
            with self.assertRaises(OSError):
                module.WindowsConnection(None)
            with self.assertRaises(OSError):
                module.connect_client(unique_pipe_name())
            with self.assertRaises(OSError):
                module.current_user_sid()

    def test_no_wintypes_or_pywin32(self):
        with open(windows_pipe.__file__, encoding="utf-8") as fh:
            source = fh.read()
        for banned in ("wintypes", "win32api", "win32pipe", "win32security", "pywintypes", "ctypes.windll"):
            self.assertNotIn(banned, source)


@unittest.skipUnless(IS_WINDOWS, "Windows required")
class LoopbackTests(unittest.TestCase):
    """Single account: server and client are the current user."""

    @classmethod
    def setUpClass(cls):
        cls.me = windows_pipe.current_user_sid()

    def setUp(self):
        self.name = unique_pipe_name()
        self._cleanup = []

    def tearDown(self):
        for item in reversed(self._cleanup):
            try:
                item.close()
            except Exception:  # noqa: BLE001
                pass

    def listener(self, window_sid, core_sid):
        lst = windows_pipe.WindowsListener(window_sid, core_sid, self.name)
        self._cleanup.append(lst)
        return lst

    def client(self, **kwargs):
        conn = windows_pipe.connect_client(self.name, **kwargs)
        self._cleanup.append(conn)
        return conn

    def start(self, target):
        errors = []

        def run():
            try:
                target()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        thread = threading.Thread(target=run, daemon=True)
        thread.errors = errors
        thread.start()
        return thread

    def join(self, thread):
        thread.join(JOIN_SECONDS)
        self.assertFalse(thread.is_alive(), "the thread did not finish in time")
        if thread.errors:
            raise thread.errors[0]

    # --- account and DACL ---

    def test_current_user_sid_is_account_sid(self):
        self.assertEqual(clean_sid(self.me), self.me)
        self.assertTrue(self.me.startswith("S-1-5-"))

    def test_real_dacl_has_exactly_two_sids(self):
        lst = self.listener(WINDOW, self.me)
        actual = lst.dacl_sddl()
        self.assertTrue(actual.startswith("D:P"), actual)
        entries = aces(actual)
        self.assertEqual(len(entries), 2, actual)
        self.assertEqual({e[5] for e in entries}, {WINDOW, self.me}, actual)
        self.assertEqual([e[0] for e in entries], ["A", "A"], actual)
        self.assertEqual(SID_IN_TEXT.findall(actual).count(WINDOW), 1)
        for forbidden in ("WD", "BA", "AU", "SY", "BU", "S-1-1-0", "S-1-5-32-544"):
            self.assertNotIn(f";{forbidden})", actual)

    def test_second_listener_on_same_name_fails(self):
        self.listener(WINDOW, self.me)
        with self.assertRaises(OSError):
            windows_pipe.WindowsListener(WINDOW, self.me, self.name)

    def test_bad_pipe_name_rejected(self):
        for bad in ("colony", r"C:\temp\colony", "\\\\.\\pipe\\", None):
            with self.assertRaises(ValueError):
                windows_pipe.WindowsListener(WINDOW, self.me, bad)

    # --- frames through the pipe ---

    def test_frame_round_trip_through_server(self):
        lst = self.listener(WINDOW, self.me)
        srv = Server(lst, [self.me], default_handler)
        server = self.start(srv.serve)
        conn = self.client()
        conn.send_bytes(request(CMD_STATUS))
        first = read_frames(conn, 1)
        self.assertEqual(first, [(frames.T_RESPONSE, {"cmd": CMD_STATUS, "result": {"state": "ok"}})])
        conn.send_bytes(request(CMD_SHUTDOWN))
        # First wait until the server closes its end, then read: the answer must not be lost.
        self.join(server)
        last = read_frames(conn, 1)
        self.assertEqual(last, [(frames.T_RESPONSE, {"cmd": CMD_SHUTDOWN, "result": {"stopping": True}})])
        self.assertEqual(conn.recv_bytes(), b"", "after the answer - a break")

    def test_large_frame_round_trip(self):
        lst = self.listener(WINDOW, self.me)
        blob = "\u044f" * 90000  # larger than the pipe buffer: several reads and writes

        def handler(cmd, args):
            return {"echo": args["blob"]}, cmd == CMD_SHUTDOWN

        srv = Server(lst, [self.me], handler)
        server = self.start(srv.serve)
        conn = self.client()
        sender = self.start(lambda: conn.send_bytes(request(CMD_SHUTDOWN, {"blob": blob})))
        got = read_frames(conn, 1)
        self.join(sender)
        self.join(server)
        self.assertEqual(got[0][1]["result"]["echo"], blob)

    def test_peer_sid_is_current_user(self):
        lst = self.listener(WINDOW, self.me)
        client = self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        self.assertEqual(conn.peer_sid(), self.me)
        self.assertEqual(conn.peer_sid(), self.me, "a repeated call gives the same")
        client.send_bytes(b"ping")
        self.assertEqual(conn.recv_bytes(), b"ping")
        conn.send_bytes(b"pong")
        self.assertEqual(client.recv_bytes(), b"pong")

    def test_recv_returns_empty_when_client_closes(self):
        lst = self.listener(WINDOW, self.me)
        client = self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        client.send_bytes(b"x")
        client.close()
        self.assertEqual(conn.recv_bytes(), b"x")
        self.assertEqual(conn.recv_bytes(), b"")
        with self.assertRaises(OSError):
            conn.send_bytes(b"y")

    def test_client_connected_before_accept(self):
        # The client connects to a pre-created instance: the ERROR_PIPE_CONNECTED branch.
        lst = self.listener(WINDOW, self.me)
        client = self.client()
        client.send_bytes(b"early")
        conn = lst.accept()
        self._cleanup.append(conn)
        self.assertEqual(conn.recv_bytes(), b"early")

    def test_client_connects_while_accept_waits(self):
        lst = self.listener(WINDOW, self.me)
        accepted = []
        waiter = self.start(lambda: accepted.append(lst.accept()))
        waiter.join(0.3)
        self.assertTrue(waiter.is_alive(), "accept must wait for a client")
        client = self.client()
        self.join(waiter)
        self._cleanup.append(accepted[0])
        client.send_bytes(b"late")
        self.assertEqual(accepted[0].recv_bytes(), b"late")

    # --- refusals ---

    def test_client_not_in_allowed_sids_is_refused_and_server_continues(self):
        # The current account is in the DACL (otherwise it could not connect), but not in allowed_sids.
        lst = self.listener(WINDOW, self.me)
        srv = Server(lst, [WINDOW], default_handler)
        with self.assertLogs("channel.server", level="WARNING") as logs:
            server = self.start(srv.serve)
            for _ in range(2):  # second round: the server keeps working after a refusal
                conn = self.client()
                try:
                    conn.send_bytes(request(CMD_STATUS))
                except OSError:
                    pass  # the server has already broken the connection
                self.assertEqual(read_frames(conn, 1), [], "a foreign client gets no answer")
                conn.close()
            self.assertTrue(server.is_alive(), "a refusal does not stop the server")
            lst.close()
            self.join(server)
        refusals = [line for line in logs.output if "client refusal" in line]
        self.assertEqual(len(refusals), 2)
        self.assertIn("client refusal", refusals[0])
        self.assertNotIn(self.me, refusals[0])

    def test_peer_sid_failure_returns_none_without_raising(self):
        lst = self.listener(WINDOW, self.me)
        self.client()
        conn = lst.accept()
        conn.close()
        self.assertIsNone(conn.peer_sid(), "closed connection: SID unknown")

        self.name = unique_pipe_name()
        lst2 = self.listener(WINDOW, self.me)
        self.client()
        conn2 = lst2.accept()
        self._cleanup.append(conn2)
        with mock.patch.object(windows_pipe, "_token_user_sid", side_effect=OSError("failure")):
            with self.assertLogs("channel.windows_pipe", level="WARNING"):
                self.assertIsNone(conn2.peer_sid())
        # Impersonation is reverted: the thread runs under its own account again.
        self.assertEqual(windows_pipe.current_user_sid(), self.me)
        token = ctypes.c_void_p()
        opened = windows_pipe._adv.OpenThreadToken(windows_pipe._k32.GetCurrentThread(), windows_pipe.TOKEN_QUERY,
                                                  True, ctypes.byref(token))
        self.assertFalse(opened, "the thread must not keep an impersonation token")
        self.assertEqual(ctypes.get_last_error(), 1008)  # ERROR_NO_TOKEN

    def test_no_thread_token_left_after_peer_sid(self):
        lst = self.listener(WINDOW, self.me)
        self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        self.assertEqual(conn.peer_sid(), self.me)
        token = ctypes.c_void_p()
        opened = windows_pipe._adv.OpenThreadToken(windows_pipe._k32.GetCurrentThread(), windows_pipe.TOKEN_QUERY,
                                                  True, ctypes.byref(token))
        self.assertFalse(opened)
        self.assertEqual(ctypes.get_last_error(), 1008)  # ERROR_NO_TOKEN

    def test_revert_failure_closes_connection_and_logs_error(self):
        """Impersonation revert failure: the connection is closed at once, the error is logged, the process lives."""
        lst = self.listener(WINDOW, self.me)
        self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        real_revert = windows_pipe._adv.RevertToSelf
        try:
            with mock.patch.object(windows_pipe._adv, "RevertToSelf", return_value=0), \
                    mock.patch.object(windows_pipe._adv, "SetThreadToken", return_value=0):
                with self.assertLogs("channel.windows_pipe", level="ERROR"):
                    self.assertIsNone(conn.peer_sid())
        finally:
            # Revert the impersonation with a real call so as not to affect other tests.
            real_revert()
        self.assertIsNone(conn._h, "the connection must be closed right after the revert failure")

    # --- SID check in a one-shot thread ---

    def _spy_on_query(self, seen):
        """Patched _query_peer_sid: remembers the thread and calls the real function."""
        real = windows_pipe.WindowsConnection._query_peer_sid

        def spy(conn, handle, result):
            seen.append(threading.current_thread())
            return real(conn, handle, result)

        return mock.patch.object(windows_pipe.WindowsConnection, "_query_peer_sid", spy)

    def test_peer_sid_is_queried_in_another_thread(self):
        lst = self.listener(WINDOW, self.me)
        self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        seen = []
        with self._spy_on_query(seen):
            self.assertEqual(conn.peer_sid(), self.me)
        self.assertEqual(len(seen), 1)
        self.assertNotEqual(seen[0].ident, threading.get_ident(), "impersonation is not in the calling thread")
        self.assertIsNot(seen[0], threading.current_thread())

    def test_calling_thread_never_impersonates(self):
        """ImpersonateNamedPipeClient is called only from the worker thread."""
        lst = self.listener(WINDOW, self.me)
        self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        real = windows_pipe._adv.ImpersonateNamedPipeClient
        callers = []

        def spy(handle):
            callers.append(threading.get_ident())
            return real(handle)

        with mock.patch.object(windows_pipe._adv, "ImpersonateNamedPipeClient", spy):
            self.assertEqual(conn.peer_sid(), self.me)
        self.assertEqual(len(callers), 1)
        self.assertNotIn(threading.get_ident(), callers)

    def test_peer_sid_worker_thread_is_finished_after_return(self):
        lst = self.listener(WINDOW, self.me)
        self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        seen = []
        with self._spy_on_query(seen):
            self.assertEqual(conn.peer_sid(), self.me)
        self.assertEqual(len(seen), 1)
        self.assertFalse(seen[0].is_alive(), "the one-shot thread must finish")
        self.assertNotIn(seen[0], threading.enumerate())
        self.assertTrue(seen[0].daemon)

    def test_repeated_peer_sid_does_not_start_new_thread(self):
        lst = self.listener(WINDOW, self.me)
        self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        seen = []
        with self._spy_on_query(seen), \
                mock.patch.object(windows_pipe.threading, "Thread", wraps=threading.Thread) as thread_cls:
            self.assertEqual(conn.peer_sid(), self.me)
            self.assertEqual(conn.peer_sid(), self.me)
            self.assertEqual(conn.peer_sid(), self.me)
            self.assertEqual(thread_cls.call_count, 1, "a thread is created once per connection")
        self.assertEqual(len(seen), 1)

    def test_repeated_peer_sid_after_failure_does_not_start_new_thread(self):
        lst = self.listener(WINDOW, self.me)
        self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        with mock.patch.object(windows_pipe.threading, "Thread", wraps=threading.Thread) as thread_cls:
            with mock.patch.object(windows_pipe, "_token_user_sid", side_effect=OSError("failure")):
                with self.assertLogs("channel.windows_pipe", level="WARNING"):
                    self.assertIsNone(conn.peer_sid())
            self.assertIsNone(conn.peer_sid(), "the refusal is remembered")
            self.assertEqual(thread_cls.call_count, 1)

    def test_revert_failure_happens_in_worker_and_calling_thread_stays_clean(self):
        """Revert failure: only the worker thread stays in impersonation, and it has finished."""
        lst = self.listener(WINDOW, self.me)
        self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        seen = []
        with self._spy_on_query(seen), \
                mock.patch.object(windows_pipe._adv, "RevertToSelf", return_value=0), \
                mock.patch.object(windows_pipe._adv, "SetThreadToken", return_value=0):
            with self.assertLogs("channel.windows_pipe", level="ERROR") as logs:
                self.assertIsNone(conn.peer_sid())
        self.assertTrue(any("impersonation revert failure" in line for line in logs.output))
        self.assertIsNone(conn._h, "connection closed")
        self.assertEqual(len(seen), 1)
        self.assertNotEqual(seen[0].ident, threading.get_ident())
        self.assertFalse(seen[0].is_alive(), "the thread with unreverted impersonation has finished")
        # The calling thread did not get the impersonation token - without any RevertToSelf.
        token = ctypes.c_void_p()
        opened = windows_pipe._adv.OpenThreadToken(windows_pipe._k32.GetCurrentThread(), windows_pipe.TOKEN_QUERY,
                                                  True, ctypes.byref(token))
        self.assertFalse(opened)
        self.assertEqual(ctypes.get_last_error(), 1008)  # ERROR_NO_TOKEN
        self.assertEqual(windows_pipe.current_user_sid(), self.me)
        self.assertIsNone(conn.peer_sid(), "the refusal is remembered")

    def test_peer_sid_worker_timeout_closes_connection_and_logs_error(self):
        """Hung worker thread: on the time limit - connection closed, ERROR, None.

        The handle is closed only after the worker thread finishes,
        so here the thread is released during the extra wait after cancellation.
        """
        lst = self.listener(WINDOW, self.me)
        self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        release = threading.Event()
        self.addCleanup(release.set)
        seen = []

        def hang(conn_, handle, result):
            seen.append(threading.current_thread())
            release.wait(JOIN_SECONDS)

        real_cancel = windows_pipe.WindowsConnection._cancel_peer_sid_io

        def cancel_then_release(conn_, handle, result):
            # The timeout has already expired, the thread still hangs: the handle must be open.
            self.assertIsNotNone(conn_._h)
            self.assertTrue(seen[0].is_alive())
            real_cancel(conn_, handle, result)
            release.set()

        started = time.monotonic()
        with mock.patch.object(windows_pipe.WindowsConnection, "_query_peer_sid", hang), \
                mock.patch.object(windows_pipe.WindowsConnection, "_cancel_peer_sid_io", cancel_then_release), \
                mock.patch.object(windows_pipe, "PEER_SID_TIMEOUT_S", 0.3):
            with self.assertLogs("channel.windows_pipe", level="ERROR"):
                self.assertIsNone(conn.peer_sid())
            self.assertLess(time.monotonic() - started, 5)
            self.assertIsNone(conn._h, "the connection must be closed on the SID check timeout")
            self.assertIsNone(conn.peer_sid(), "the refusal is remembered, no new thread is created")
        self.assertEqual(len(seen), 1)
        release.set()
        seen[0].join(JOIN_SECONDS)
        self.assertFalse(seen[0].is_alive())
        self.assertFalse(conn._sid_leaked)

    # --- hung SID check thread ---

    def _hanging_query(self, release, seen):
        """Patched _query_peer_sid: the thread hangs until the release event is set."""

        def hang(conn_, handle, result):
            seen.append(threading.current_thread())
            release.wait(JOIN_SECONDS)

        return mock.patch.object(windows_pipe.WindowsConnection, "_query_peer_sid", hang)

    def _handle_is_open(self, conn) -> bool:
        """The pipe handle is alive at the system level (not just the _h field is non-empty)."""
        flags = ctypes.c_uint32(0)
        fn = windows_pipe._k32.GetHandleInformation
        fn.restype = ctypes.c_int
        fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        return bool(fn(conn._h, ctypes.byref(flags)))

    def test_handle_stays_open_while_hung_worker_is_alive_then_closes(self):
        """(a) after the timeout the handle is not closed while the thread lives; (b) the thread finished - closed."""
        lst = self.listener(WINDOW, self.me)
        self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        release = threading.Event()
        self.addCleanup(release.set)
        seen = []
        cancelled = threading.Event()
        real_cancel = windows_pipe.WindowsConnection._cancel_peer_sid_io
        cancel_args = []

        def cancel_spy(conn_, handle, result):
            cancel_args.append((handle, result.thread_handle))
            real_cancel(conn_, handle, result)
            cancelled.set()

        answers = []
        with self._hanging_query(release, seen), \
                mock.patch.object(windows_pipe.WindowsConnection, "_cancel_peer_sid_io", cancel_spy), \
                mock.patch.object(windows_pipe, "PEER_SID_TIMEOUT_S", 0.3), \
                mock.patch.object(windows_pipe, "PEER_SID_CANCEL_WAIT_S", JOIN_SECONDS):
            with self.assertLogs("channel.windows_pipe", level="ERROR"):
                caller = self.start(lambda: answers.append(conn.peer_sid()))
                try:
                    self.assertTrue(cancelled.wait(JOIN_SECONDS), "the timeout must lead to cancellation")
                    # (a) the timeout expired, cancellation done, the thread still hangs.
                    self.assertTrue(seen[0].is_alive())
                    self.assertIsNotNone(conn._h, "the handle must not be closed under a live thread")
                    self.assertTrue(self._handle_is_open(conn))
                    self.assertEqual(cancel_args[0][0], conn._h, "cancellation by the pipe handle")
                    self.assertTrue(cancel_args[0][1], "the worker thread has a handle for cancellation")
                    # A foreign close() under a live thread does not close the handle either.
                    conn.close()
                    self.assertIsNotNone(conn._h)
                    self.assertTrue(self._handle_is_open(conn))
                    self.assertEqual(lst._live, 1)
                    # A cancelled connection must not be used.
                    self.assertEqual(conn.recv_bytes(), b"")
                    with self.assertRaises(OSError):
                        conn.send_bytes(b"x")
                    self.assertTrue(caller.is_alive(), "peer_sid still waits for the worker thread")
                finally:
                    release.set()
                # (b) the thread finished - the calling thread closes the handle.
                self.join(caller)
        seen[0].join(JOIN_SECONDS)
        self.assertFalse(seen[0].is_alive())
        self.assertEqual(answers, [None])
        self.assertIsNone(conn._h, "after the worker thread finished the handle is closed")
        self.assertFalse(conn._sid_leaked)
        self.assertIsNone(conn._sid_result.thread_handle, "thread handle closed")
        self.assertEqual(lst._live, 0)
        self.assertEqual(len(seen), 1)

    def test_worker_still_hung_after_cancel_leaks_connection(self):
        """(c) the thread did not finish even after cancellation: leaked connection, ERROR, None."""
        lst = self.listener(WINDOW, self.me)
        self.client()
        conn = lst.accept()
        release = threading.Event()
        seen = []
        try:
            started = time.monotonic()
            with self._hanging_query(release, seen), \
                    mock.patch.object(windows_pipe, "PEER_SID_TIMEOUT_S", 0.3), \
                    mock.patch.object(windows_pipe, "PEER_SID_CANCEL_WAIT_S", 0.2):
                with self.assertLogs("channel.windows_pipe", level="ERROR") as logs:
                    self.assertIsNone(conn.peer_sid())
                self.assertLess(time.monotonic() - started, 5)
                self.assertTrue(any("connection is leaked" in line for line in logs.output), logs.output)
                self.assertTrue(all(line.startswith("ERROR:") for line in logs.output), logs.output)
                self.assertTrue(conn._sid_leaked)
                self.assertTrue(seen[0].is_alive())
                self.assertIsNotNone(conn._h, "a leaked handle is not closed")
                self.assertTrue(self._handle_is_open(conn))
                # The server calls close() after the refusal: under a live thread this is not a close.
                conn.close()
                self.assertIsNotNone(conn._h)
                self.assertTrue(self._handle_is_open(conn))
                self.assertEqual(lst._live, 1, "the pipe instance still exists")
                self.assertIsNone(conn.peer_sid(), "the refusal is remembered")
                self.assertEqual(conn.recv_bytes(), b"")
            self.assertEqual(len(seen), 1)
        finally:
            release.set()
            if seen:
                seen[0].join(JOIN_SECONDS)
        self.assertFalse(seen[0].is_alive())
        # The thread did finish after all: an explicit close() now closes the handle.
        conn.close()
        self.assertIsNone(conn._h)
        self.assertIsNone(conn._sid_result.thread_handle)
        self.assertEqual(lst._live, 0)

    def test_leaked_connection_does_not_stop_server(self):
        """Leaked connection: the client is refused, the server accepts the next one."""
        lst = self.listener(WINDOW, self.me)
        srv = Server(lst, [self.me], default_handler)
        release = threading.Event()
        seen = []
        real = windows_pipe.WindowsConnection._query_peer_sid

        def hang_first(conn_, handle, result):
            seen.append((threading.current_thread(), conn_))
            if len(seen) == 1:
                release.wait(JOIN_SECONDS)
                return None
            return real(conn_, handle, result)

        try:
            with mock.patch.object(windows_pipe.WindowsConnection, "_query_peer_sid", hang_first), \
                    mock.patch.object(windows_pipe, "PEER_SID_TIMEOUT_S", 0.3), \
                    mock.patch.object(windows_pipe, "PEER_SID_CANCEL_WAIT_S", 0.2):
                with self.assertLogs("channel.windows_pipe", level="ERROR") as logs, \
                        self.assertLogs("channel.server", level="WARNING"):
                    server = self.start(srv.serve)
                    self.client()  # first client: the SID check hangs
                    second = self.client()
                    second.send_bytes(request(CMD_SHUTDOWN))
                    got = read_frames(second, 1)
                    self.join(server)
            self.assertEqual(got, [(frames.T_RESPONSE, {"cmd": CMD_SHUTDOWN, "result": {"stopping": True}})])
            self.assertTrue(any("connection is leaked" in line for line in logs.output), logs.output)
            leaked = seen[0][1]
            self.assertTrue(leaked._sid_leaked)
            self.assertIsNotNone(leaked._h)
        finally:
            release.set()
            if seen:
                seen[0][0].join(JOIN_SECONDS)
        self.assertFalse(seen[0][0].is_alive())
        leaked.close()
        self.assertIsNone(leaked._h)

    def test_repeated_peer_sid_after_timeout_does_not_start_new_thread(self):
        """(d) after the timeout repeated calls do not create new threads."""
        lst = self.listener(WINDOW, self.me)
        self.client()
        conn = lst.accept()
        release = threading.Event()
        seen = []
        try:
            with self._hanging_query(release, seen), \
                    mock.patch.object(windows_pipe, "PEER_SID_TIMEOUT_S", 0.3), \
                    mock.patch.object(windows_pipe, "PEER_SID_CANCEL_WAIT_S", 0.2), \
                    mock.patch.object(windows_pipe.threading, "Thread", wraps=threading.Thread) as thread_cls:
                with self.assertLogs("channel.windows_pipe", level="ERROR"):
                    self.assertIsNone(conn.peer_sid())
                started = time.monotonic()
                self.assertIsNone(conn.peer_sid())
                self.assertIsNone(conn.peer_sid())
                self.assertLess(time.monotonic() - started, 0.2, "a repeated call does not wait again")
                self.assertEqual(thread_cls.call_count, 1, "a thread is created once per connection")
            self.assertEqual(len(seen), 1)
        finally:
            release.set()
            if seen:
                seen[0].join(JOIN_SECONDS)
        self.assertFalse(seen[0].is_alive())
        conn.close()
        self.assertIsNone(conn._h)

    def test_close_from_other_thread_during_sid_check_is_deferred(self):
        """close() during a normal (not hung) check: closing after the thread finishes."""
        lst = self.listener(WINDOW, self.me)
        self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        release = threading.Event()
        self.addCleanup(release.set)
        seen = []
        answers = []
        with self._hanging_query(release, seen):
            caller = self.start(lambda: answers.append(conn.peer_sid()))
            try:
                deadline = time.monotonic() + JOIN_SECONDS
                while not seen and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(len(seen), 1)
                conn.close()
                self.assertIsNotNone(conn._h, "the handle is not closed under a live worker thread")
            finally:
                release.set()
            self.join(caller)
        self.assertEqual(answers, [None])
        self.assertIsNone(conn._h, "the deferred close was performed after the thread finished")
        self.assertEqual(lst._live, 0)

    # --- leak limit ---

    LEAK_LIMIT_TEXT = "reached the leak limit (5): the channel accepts no clients until the core restarts"

    def _short_sid_limits(self):
        """Small SID check time limits so that a leak happens quickly."""
        timeout = mock.patch.object(windows_pipe, "PEER_SID_TIMEOUT_S", 0.1)
        cancel_wait = mock.patch.object(windows_pipe, "PEER_SID_CANCEL_WAIT_S", 0.1)
        timeout.start()
        self.addCleanup(timeout.stop)
        cancel_wait.start()
        self.addCleanup(cancel_wait.stop)

    def _wait_until(self, condition, what):
        deadline = time.monotonic() + JOIN_SECONDS
        while not condition():
            self.assertLess(time.monotonic(), deadline, what)
            time.sleep(0.01)

    def _release_hung(self, release, threads, conns):
        """Release hung threads, wait for them and close leaked connections."""
        release.set()
        for thread in threads:
            thread.join(JOIN_SECONDS)
        alive = [thread for thread in threads if thread.is_alive()]
        for conn in conns:
            conn.close()
        self.assertEqual(alive, [], "hung threads must finish before the end of the test")
        for conn in conns:
            self.assertIsNone(conn._h, "after the thread finishes the leaked handle is closed")

    def _assert_new_client_refused(self):
        """A new client cannot connect: there is no free pipe instance."""
        with self.assertRaises(OSError):
            windows_pipe.connect_client(self.name, timeout_ms=200).close()

    def test_leak_limit_is_five(self):
        self.assertEqual(windows_pipe.PEER_SID_LEAK_LIMIT, 5)

    def test_leak_limit_stops_accepting_until_listener_closed(self):
        """(a) 5 leaks - counter 5; (b) accept returns no connections; (c) close() wakes it; (d) log."""
        lst = self.listener(WINDOW, self.me)
        self._short_sid_limits()
        release = threading.Event()
        seen = []
        conns = []
        outcome = []
        try:
            with self._hanging_query(release, seen):
                with self.assertLogs("channel.windows_pipe", level="ERROR") as logs:
                    for number in range(1, 6):
                        self.client()
                        conn = lst.accept()
                        conns.append(conn)
                        self.assertFalse(lst.leak_limit_reached, "accepting goes on until the fifth leak")
                        self.assertIsNone(conn.peer_sid())
                        self.assertTrue(conn._sid_leaked)
                        self.assertEqual(lst.leak_count, number)
                    self.assertTrue(lst.leak_limit_reached)
                # (d) the reason is in the log: ERROR, once, with the number.
                limit_lines = [line for line in logs.output if "reached the leak limit" in line]
                self.assertEqual(len(limit_lines), 1, logs.output)
                self.assertTrue(limit_lines[0].startswith("ERROR:channel.windows_pipe:"), limit_lines)
                self.assertIn(self.LEAK_LIMIT_TEXT, limit_lines[0])
                # Repeated calls on the same connections do not change the counter.
                for conn in conns:
                    self.assertIsNone(conn.peer_sid())
                self.assertEqual(lst.leak_count, 5)

                def wait():
                    try:
                        outcome.append(lst.accept())
                    except ListenerClosed:
                        outcome.append("closed")

                with self.assertNoLogs("channel.windows_pipe", level="ERROR"):
                    # (b) accept after the limit does not return and creates no new instances.
                    waiter = self.start(wait)
                    self._wait_until(lambda: lst._pending is None, "the waiting instance must be closed")
                    self._assert_new_client_refused()
                    waiter.join(0.5)
                    self.assertTrue(waiter.is_alive(), "accept after the limit waits for the listener to close")
                    self.assertEqual(outcome, [])
                    self.assertIsNone(lst._pending, "no new pipe instance is created")
                    # (c) the process is alive: another listener works, and its counter is its own.
                    self.name = unique_pipe_name()
                    other = self.listener(WINDOW, self.me)
                    client = self.client()
                    other_conn = other.accept()
                    self._cleanup.append(other_conn)
                    client.send_bytes(b"ping")
                    self.assertEqual(other_conn.recv_bytes(), b"ping")
                    self.assertEqual(other.leak_count, 0)
                    self.assertTrue(waiter.is_alive())
                    # (c) the listener's close() unblocks accept.
                    lst.close()
                    self.join(waiter)
                self.assertEqual(outcome, ["closed"])
                self.assertEqual(lst.leak_count, 5, "the counter is not reset")
        finally:
            lst.close()
            self._release_hung(release, seen, conns)
        self.assertEqual(len(seen), 5)
        self.assertEqual(lst.leak_count, 5, "threads finishing do not decrease the counter")

    def test_leak_limit_keeps_server_alive_without_busy_loop(self):
        """Server.serve after the limit: does not crash, does not spin idle, exits on close()."""
        lst = self.listener(WINDOW, self.me)
        srv = Server(lst, [self.me], default_handler)
        self._short_sid_limits()
        release = threading.Event()
        seen = []
        conns = []
        accepts = []
        real_accept = lst.accept

        def counting_accept():
            accepts.append(time.monotonic())
            return real_accept()

        def hang(conn_, handle, result):
            conns.append(conn_)
            seen.append(threading.current_thread())
            release.wait(JOIN_SECONDS)

        try:
            with mock.patch.object(windows_pipe.WindowsConnection, "_query_peer_sid", hang), \
                    mock.patch.object(lst, "accept", counting_accept):
                with self.assertLogs("channel.windows_pipe", level="ERROR") as logs, \
                        self.assertLogs("channel.server", level="WARNING") as server_logs:
                    server = self.start(srv.serve)
                    for _ in range(5):
                        self.client()
                    self._wait_until(lambda: lst.leak_count == 5, "five leaks")
                    self._wait_until(lambda: lst._pending is None and len(accepts) == 6,
                                     "the server must enter accept again")
                    self._assert_new_client_refused()
                    server.join(0.5)
                    self.assertTrue(server.is_alive(), "the core (server loop) keeps working")
                    self.assertEqual(server.errors, [])
                    self.assertEqual(len(accepts), 6, "accept called once after the limit: no idle loop")
                    lst.close()
                    self.join(server)
            limit_lines = [line for line in logs.output if "reached the leak limit" in line]
            self.assertEqual(len(limit_lines), 1, logs.output)
            self.assertIn(self.LEAK_LIMIT_TEXT, limit_lines[0])
            self.assertFalse(any("connection accept error" in line for line in server_logs.output),
                             server_logs.output)
            self.assertEqual(len([line for line in server_logs.output if "client refusal" in line]), 5)
        finally:
            lst.close()
            self._release_hung(release, seen, conns)
        self.assertEqual(len(seen), 5)

    def test_leak_limit_wakes_accept_waiting_in_another_thread(self):
        """The limit is reached while accept waits for a client: accepting stops, no connection is returned."""
        lst = self.listener(WINDOW, self.me)
        self._short_sid_limits()
        release = threading.Event()
        seen = []
        conns = []
        outcome = []

        def wait():
            try:
                outcome.append(lst.accept())
            except ListenerClosed:
                outcome.append("closed")

        try:
            for _ in range(5):
                self.client()
                conns.append(lst.accept())
            waiter = self.start(wait)
            waiter.join(0.3)
            self.assertTrue(waiter.is_alive(), "accept waits for the sixth client")
            self.assertIsNotNone(lst._pending)
            with self._hanging_query(release, seen):
                with self.assertLogs("channel.windows_pipe", level="ERROR") as logs:
                    for conn in conns:
                        self.assertIsNone(conn.peer_sid())
            self.assertEqual(lst.leak_count, 5)
            self.assertEqual(len([line for line in logs.output if self.LEAK_LIMIT_TEXT in line]), 1, logs.output)
            self._wait_until(lambda: lst._pending is None, "the waiting instance must be closed")
            self._assert_new_client_refused()
            waiter.join(0.3)
            self.assertTrue(waiter.is_alive(), "accept does not return until the listener is closed")
            self.assertEqual(outcome, [])
            lst.close()
            self.join(waiter)
            self.assertEqual(outcome, ["closed"])
        finally:
            lst.close()
            self._release_hung(release, seen, conns)

    def test_sid_refusals_and_frame_errors_do_not_count_as_leaks(self):
        """(e) SID refusals and frame errors do not increase the counter, accepting continues."""
        refusing = self.listener(WINDOW, self.me)
        srv = Server(refusing, [WINDOW], default_handler)
        with self.assertLogs("channel.server", level="WARNING") as logs:
            server = self.start(srv.serve)
            for _ in range(7):
                conn = self.client()
                self.assertEqual(read_frames(conn, 1), [])
                conn.close()
            self.assertEqual(refusing.leak_count, 0)
            self.assertFalse(refusing.leak_limit_reached)
            refusing.close()
            self.join(server)
        self.assertEqual(len([line for line in logs.output if "client refusal" in line]), 7)

        self.name = unique_pipe_name()
        lst = self.listener(WINDOW, self.me)
        srv = Server(lst, [self.me], default_handler)
        with self.assertLogs("channel.server", level="WARNING") as logs:
            server = self.start(srv.serve)
            for _ in range(7):
                conn = self.client()
                conn.send_bytes(b"\x00\x00\x00\x00")  # frame length is zero
                self.assertEqual(read_frames(conn, 1), [])
                conn.close()
            self.assertEqual(lst.leak_count, 0)
            self.assertFalse(lst.leak_limit_reached)
            # Accepting has not stopped: a normal client is served.
            conn = self.client()
            conn.send_bytes(request(CMD_SHUTDOWN))
            self.join(server)
            self.assertEqual(read_frames(conn, 1)[0][0], frames.T_RESPONSE)
        self.assertEqual(len([line for line in logs.output if "frame error" in line]), 7)
        self.assertEqual(lst.leak_count, 0)

    def test_timeout_without_leak_does_not_count(self):
        """(f) a timeout after which the thread finished by cancellation does not count."""
        lst = self.listener(WINDOW, self.me)
        self._short_sid_limits()
        events = []
        seen = []

        def hang(conn_, handle, result):
            event = threading.Event()
            events.append(event)
            seen.append(threading.current_thread())
            event.wait(JOIN_SECONDS)

        real_cancel = windows_pipe.WindowsConnection._cancel_peer_sid_io

        def cancel_then_release(conn_, handle, result):
            real_cancel(conn_, handle, result)
            events[-1].set()

        try:
            with mock.patch.object(windows_pipe.WindowsConnection, "_query_peer_sid", hang), \
                    mock.patch.object(windows_pipe.WindowsConnection, "_cancel_peer_sid_io", cancel_then_release), \
                    mock.patch.object(windows_pipe, "PEER_SID_CANCEL_WAIT_S", JOIN_SECONDS):
                with self.assertLogs("channel.windows_pipe", level="ERROR") as logs:
                    for _ in range(7):
                        self.client()
                        conn = lst.accept()
                        self._cleanup.append(conn)
                        self.assertIsNone(conn.peer_sid())
                        self.assertFalse(conn._sid_leaked)
                        self.assertIsNone(conn._h, "connection closed on timeout")
                        self.assertEqual(lst.leak_count, 0)
            self.assertFalse(any("reached the leak limit" in line for line in logs.output), logs.output)
            self.assertEqual(len([line for line in logs.output if "did not complete in" in line]), 7)
        finally:
            for event in events:
                event.set()
            for thread in seen:
                thread.join(JOIN_SECONDS)
        self.assertFalse(any(thread.is_alive() for thread in seen))
        self.assertFalse(lst.leak_limit_reached)
        # Accepting has not stopped: the next client is accepted and identified.
        self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        self.assertEqual(conn.peer_sid(), self.me)

    def test_read_timeout_raises_and_closes(self):
        """A silent client does not block reading forever: on timeout - TimeoutError."""
        lst = windows_pipe.WindowsListener(WINDOW, self.me, self.name, read_timeout_ms=300)
        self._cleanup.append(lst)
        self.client()  # connected, but sends nothing
        conn = lst.accept()
        self._cleanup.append(conn)
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            conn.recv_bytes()
        self.assertLess(time.monotonic() - started, 10, "the timeout must trigger quickly")
        conn.close()

    # --- leak limit per core run and the service pipe without a limit ---

    def test_initial_leaks_continue_the_count_of_core_run(self):
        """The listener continues counting from the passed number: 3 before it + 2 of its own = limit 5."""
        reported = []
        lst = windows_pipe.WindowsListener(WINDOW, self.me, self.name, initial_leaks=3,
                                           on_leak=reported.append)
        self._cleanup.append(lst)
        self._short_sid_limits()
        self.assertEqual(lst.leak_count, 3)
        self.assertFalse(lst.leak_limit_reached)
        release = threading.Event()
        seen = []
        conns = []
        try:
            with self._hanging_query(release, seen):
                with self.assertLogs("channel.windows_pipe", level="ERROR") as logs:
                    for number in (4, 5):
                        self.client()
                        conn = lst.accept()
                        conns.append(conn)
                        self.assertIsNone(conn.peer_sid())
                        self.assertEqual(lst.leak_count, number)
            self.assertEqual(reported, [4, 5], "on_leak gets the total per core run")
            self.assertTrue(lst.leak_limit_reached)
            limit_lines = [line for line in logs.output if "reached the leak limit" in line]
            self.assertEqual(len(limit_lines), 1, logs.output)
            self.assertIn(self.LEAK_LIMIT_TEXT, limit_lines[0])
        finally:
            lst.close()
            self._release_hung(release, seen, conns)
        self.assertEqual(len(seen), 2)

    def test_initial_leaks_at_or_over_limit_and_bad_values_rejected(self):
        for bad in (5, 6, -1, True, "1", 1.0, None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                windows_pipe.WindowsListener(WINDOW, self.me, self.name, initial_leaks=bad)
        for bad in (0, -1, True, "5"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                windows_pipe.WindowsListener(WINDOW, self.me, self.name, leak_limit=bad)
        # Refusal before the pipe is created: the name is free.
        self.listener(WINDOW, self.me)

    def test_core_only_listener_has_no_leak_limit(self):
        """The service pipe counts leaks but does not stop accepting."""
        reported = []
        lst = windows_pipe.CoreOnlyListener(self.me, self.name, on_leak=reported.append)
        self._cleanup.append(lst)
        self._short_sid_limits()
        release = threading.Event()
        seen = []
        conns = []
        try:
            with self._hanging_query(release, seen):
                with self.assertLogs("channel.windows_pipe", level="ERROR") as logs:
                    for number in range(1, 8):  # more than the window pipe limit
                        self.client()
                        conn = lst.accept()
                        conns.append(conn)
                        self.assertIsNone(conn.peer_sid())
                        self.assertEqual(lst.leak_count, number)
                        self.assertFalse(lst.leak_limit_reached)
            self.assertFalse(any("reached the leak limit" in line for line in logs.output), logs.output)
            self.assertEqual(len([line for line in logs.output if "connection is leaked" in line]), 7)
            self.assertEqual(reported, list(range(1, 8)))
            # Accepting goes on: the next client is accepted and identified.
            self.assertIsNotNone(lst._pending)
            client = self.client()
            conn = lst.accept()
            self._cleanup.append(conn)
            self.assertEqual(conn.peer_sid(), self.me)
            client.send_bytes(b"stop")
            self.assertEqual(conn.recv_bytes(), b"stop")
        finally:
            lst.close()
            self._release_hung(release, seen, conns)

    # --- write timeout ---

    def test_write_timeout_defaults(self):
        self.assertEqual(windows_pipe.DEFAULT_WRITE_TIMEOUT_MS, 5000)
        lst = self.listener(WINDOW, self.me)
        client = self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        self.assertEqual(conn._write_timeout_ms, windows_pipe.DEFAULT_WRITE_TIMEOUT_MS)
        self.assertEqual(conn._read_timeout_ms, windows_pipe.DEFAULT_READ_TIMEOUT_MS)
        self.assertIsNone(client._write_timeout_ms, "the client end has no timeout by default")

    def test_write_timeout_raises_when_client_does_not_read(self):
        """The client is connected and does not read: the write does not hang, on timeout - TimeoutError."""
        lst = windows_pipe.WindowsListener(WINDOW, self.me, self.name, write_timeout_ms=300)
        self._cleanup.append(lst)
        self.client()  # reads nothing
        conn = lst.accept()
        self._cleanup.append(conn)
        started = time.monotonic()
        with self.assertRaises(TimeoutError) as caught:
            conn.send_bytes(b"x" * (1024 * 1024))  # larger than the pipe buffers
        elapsed = time.monotonic() - started
        self.assertIn("write timeout", str(caught.exception))
        self.assertGreaterEqual(elapsed, 0.25, "the write is not broken before the timeout")
        self.assertLess(elapsed, 5, "the timeout must trigger quickly")
        # Part of the frame may have gone: the connection is no longer used for writing.
        started = time.monotonic()
        with self.assertRaises(BrokenPipeError):
            conn.send_bytes(b"y")
        self.assertLess(time.monotonic() - started, 0.2, "a repeated write is refused at once")
        conn.close()
        self.assertIsNone(conn._h)
        self.assertEqual(lst._live, 0)

    def test_write_timeout_bounds_whole_send_for_slow_reader(self):
        """The timeout covers the whole send: a client reading drop by drop does not extend the time."""
        lst = windows_pipe.WindowsListener(WINDOW, self.me, self.name, write_timeout_ms=500)
        self._cleanup.append(lst)
        client = self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        stop = threading.Event()
        got = []

        def drip():
            while not stop.is_set():
                data = client.recv_bytes()  # up to 64 KiB at a time
                if not data:
                    return
                got.append(len(data))
                stop.wait(0.2)

        reader = self.start(drip)
        try:
            started = time.monotonic()
            with self.assertRaises(TimeoutError):
                conn.send_bytes(b"x" * (2 * 1024 * 1024))  # drop by drop it would take several seconds
            elapsed = time.monotonic() - started
        finally:
            stop.set()
            conn.close()
            self.join(reader)
        self.assertLess(elapsed, 3)
        self.assertTrue(got, "the client got part of the data: the write went on, but the deadline is shared")

    def test_write_within_timeout_succeeds_and_timeout_can_be_changed(self):
        lst = windows_pipe.WindowsListener(WINDOW, self.me, self.name, write_timeout_ms=5000)
        self._cleanup.append(lst)
        client = self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        blob = b"z" * 300000
        got = []

        def read_all():
            while sum(map(len, got)) < len(blob):
                data = client.recv_bytes()
                if not data:
                    return
                got.append(data)

        reader = self.start(read_all)
        conn.send_bytes(blob)
        self.join(reader)
        self.assertEqual(b"".join(got), blob)
        # Client end: the write timeout is set explicitly and works the same.
        client.set_write_timeout(300)
        with self.assertRaises(TimeoutError):
            client.send_bytes(b"x" * (1024 * 1024))  # the server does not read
        with self.assertRaises(BrokenPipeError):
            client.send_bytes(b"y")
        # A removed timeout on the server end: a short write goes through.
        conn.set_write_timeout(None)
        self.assertIsNone(conn._write_timeout_ms)

    def test_server_survives_client_that_does_not_read_answer(self):
        """The client sends a request and does not read a large answer: the connection is closed, the server works."""
        lst = windows_pipe.WindowsListener(WINDOW, self.me, self.name, write_timeout_ms=300)
        self._cleanup.append(lst)

        def handler(cmd, args):
            return {"echo": args.get("blob", "")}, cmd == CMD_SHUTDOWN

        srv = Server(lst, [self.me], handler)
        with self.assertLogs("channel.server", level="ERROR") as logs:
            server = self.start(srv.serve)
            mute = self.client()
            mute.send_bytes(request(CMD_STATUS, {"blob": "\u044f" * 100000}))  # answer of about 200 KiB
            # The answer is not read. The next client must be served after the write timeout.
            started = time.monotonic()
            second = self.client()
            second.send_bytes(request(CMD_SHUTDOWN))
            got = read_frames(second, 1)
            self.join(server)
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(got, [(frames.T_RESPONSE, {"cmd": CMD_SHUTDOWN, "result": {"echo": ""}})])
        self.assertTrue(any("unhandled connection error" in line and "TimeoutError" in line
                            for line in logs.output), logs.output)
        self.assertEqual(lst._live, 0, "the mute client's connection is closed")

    # --- handle inheritance ---

    def test_pipe_and_event_handles_are_not_inheritable(self):
        """bInheritHandle = False: no pipe handle will reach a child process."""
        self.assertEqual(windows_pipe.INHERIT_HANDLE, 0)
        lst = self.listener(WINDOW, self.me)
        self.assertEqual(lst._sa.bInheritHandle, 0, "pipe security attributes: bInheritHandle = False")
        first_pending = lst._pending
        self.assertFalse(windows_pipe.handle_is_inheritable(first_pending), "first pipe instance")
        for event in (lst._connect_event, lst._close_event, lst._limit_event):
            self.assertFalse(windows_pipe.handle_is_inheritable(event), "listener events")
        client = self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        self.assertEqual(conn._h, first_pending)
        self.assertNotEqual(lst._pending, first_pending)
        self.assertFalse(windows_pipe.handle_is_inheritable(lst._pending), "next pipe instance")
        for end in (conn, client):
            for handle in (end._h, end._read_event, end._write_event):
                self.assertFalse(windows_pipe.handle_is_inheritable(handle), type(end).__name__)
        ctl = windows_pipe.CoreOnlyListener(self.me, unique_pipe_name())
        self._cleanup.append(ctl)
        self.assertEqual(ctl._sa.bInheritHandle, 0)
        self.assertFalse(windows_pipe.handle_is_inheritable(ctl._pending), "service pipe")

    def test_inheritable_check_detects_inheritable_handle(self):
        """Control of the check itself: it sees an inheritable handle."""
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.SetHandleInformation.restype = ctypes.c_int
        k32.SetHandleInformation.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32]
        windows_pipe._load()
        event = windows_pipe._create_event()
        try:
            self.assertFalse(windows_pipe.handle_is_inheritable(event))
            self.assertTrue(k32.SetHandleInformation(event, windows_pipe.HANDLE_FLAG_INHERIT,
                                                     windows_pipe.HANDLE_FLAG_INHERIT))
            self.assertTrue(windows_pipe.handle_is_inheritable(event))
            with self.assertRaises(OSError):
                windows_pipe._require_not_inheritable(event, "test")
        finally:
            windows_pipe._close_handle(event)

    def test_inheritable_pipe_handle_is_refused_and_closed(self):
        """If the system returned an inheritable pipe handle - refusal, the handle is closed."""
        with mock.patch.object(windows_pipe, "handle_is_inheritable", return_value=True):
            with self.assertRaises(OSError) as caught:
                windows_pipe.WindowsListener(WINDOW, self.me, self.name)
            self.assertIn("inheritable", str(caught.exception))
        # The name is free: the pipe instance is closed after the refusal (otherwise FIRST_PIPE_INSTANCE would not allow creating it).
        lst = self.listener(WINDOW, self.me)
        with mock.patch.object(windows_pipe, "handle_is_inheritable", return_value=True):
            with self.assertRaises(OSError):
                windows_pipe.connect_client(self.name)
        # The client handle is closed after the refusal: the server sees a break, not a hanging client.
        gone = lst.accept()
        self._cleanup.append(gone)
        self.assertEqual(gone.recv_bytes(), b"")
        gone.close()
        client = self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        client.send_bytes(b"ok")
        self.assertEqual(conn.recv_bytes(), b"ok")

    # --- pipe creation flags (a check of what already exists) ---

    def test_create_flags_first_instance_and_reject_remote(self):
        real = windows_pipe._k32.CreateNamedPipeW
        calls = []

        def spy(name, open_mode, pipe_mode, *rest):
            calls.append((open_mode, pipe_mode))
            return real(name, open_mode, pipe_mode, *rest)

        with mock.patch.object(windows_pipe._k32, "CreateNamedPipeW", spy):
            lst = self.listener(WINDOW, self.me)
            self.client()
            conn = lst.accept()
            self._cleanup.append(conn)
        self.assertEqual(len(calls), 2, "the first instance and the next one after accept")
        self.assertTrue(calls[0][0] & windows_pipe.FILE_FLAG_FIRST_PIPE_INSTANCE, "first instance")
        self.assertFalse(calls[1][0] & windows_pipe.FILE_FLAG_FIRST_PIPE_INSTANCE, "the next ones - without the flag")
        for open_mode, pipe_mode in calls:
            self.assertTrue(pipe_mode & windows_pipe.PIPE_REJECT_REMOTE_CLIENTS, "the network is always rejected")
            self.assertTrue(open_mode & windows_pipe.FILE_FLAG_OVERLAPPED)
            self.assertEqual(open_mode & 0x3, windows_pipe.PIPE_ACCESS_DUPLEX)

    def test_revert_to_self_is_in_finally(self):
        """RevertToSelf is called even on a failure between impersonation and revert."""
        lst = self.listener(WINDOW, self.me)
        self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        real = windows_pipe._adv.RevertToSelf
        reverts = []

        def spy():
            reverts.append(threading.get_ident())
            return real()

        with mock.patch.object(windows_pipe._adv, "RevertToSelf", spy), \
                mock.patch.object(windows_pipe, "_token_user_sid", side_effect=RuntimeError("failure")):
            with self.assertLogs("channel.windows_pipe", level="WARNING"):
                self.assertIsNone(conn.peer_sid())
        self.assertEqual(len(reverts), 1, "the revert was performed exactly once despite the exception")
        self.assertNotEqual(reverts[0], threading.get_ident(), "and in the worker thread")

    # --- window rights (the current account in the window role) ---

    def test_window_rights_allow_data_but_not_generic_write_or_new_instances(self):
        with self.assertLogs("channel.windows_pipe", level="WARNING") as logs:
            lst = self.listener(self.me, CORE)
            # GENERIC_WRITE includes FILE_CREATE_PIPE_INSTANCE - the DACL does not give it to the window.
            with self.assertRaises(PermissionError):
                windows_pipe.connect_client(
                    self.name, desired_access=windows_pipe.GENERIC_READ | windows_pipe.GENERIC_WRITE)
            # Another pipe instance cannot be created with the window rights.
            with self.assertRaises(PermissionError):
                lst._create_instance(first=False)
            # But reading and writing data is allowed.
            client = self.client()
            conn = lst.accept()
            self._cleanup.append(conn)
            self.assertEqual(conn.peer_sid(), self.me)
            client.send_bytes(request(CMD_STATUS))
            self.assertEqual(frames.Decoder().feed(conn.recv_bytes())[0][1]["cmd"], CMD_STATUS)
            conn.send_bytes(frames.encode(frames.T_RESPONSE, {"ok": True}))
            self.assertEqual(read_frames(client, 1), [(frames.T_RESPONSE, {"ok": True})])
        self.assertTrue(any("next pipe instance" in line for line in logs.output))

    # --- closing the listener ---

    def test_close_unblocks_waiting_accept(self):
        lst = self.listener(WINDOW, self.me)
        result = []

        def wait():
            try:
                lst.accept()
            except ListenerClosed:
                result.append("closed")

        waiter = self.start(wait)
        waiter.join(0.3)
        self.assertTrue(waiter.is_alive())
        lst.close()
        self.join(waiter)
        self.assertEqual(result, ["closed"])

    def test_accept_after_close_raises_listener_closed(self):
        lst = self.listener(WINDOW, self.me)
        lst.close()
        lst.close()  # a repeated close is harmless
        with self.assertRaises(ListenerClosed):
            lst.accept()
        with self.assertRaises(OSError):
            windows_pipe.connect_client(self.name, timeout_ms=100)

    def test_connection_close_is_idempotent(self):
        lst = self.listener(WINDOW, self.me)
        client = self.client()
        conn = lst.accept()
        conn.close()
        conn.close()
        client.close()
        client.close()
        self.assertEqual(conn.recv_bytes(), b"")
        self.assertEqual(lst._live, 0)

    def test_name_stays_claimed_between_connections(self):
        lst = self.listener(WINDOW, self.me)
        for _ in range(3):
            client = self.client()
            conn = lst.accept()
            client.send_bytes(b"a")
            self.assertEqual(conn.recv_bytes(), b"a")
            conn.close()
            client.close()
            with self.assertRaises(OSError):
                windows_pipe.WindowsListener(WINDOW, self.me, self.name)

    # --- variant B: service pipe core + channel, window refusal without the core account in the DACL ---

    def test_ctl_listener_real_dacl_is_core_plus_chan_client(self):
        lst = windows_pipe.CtlListener(self.me, STRANGER, self.name)
        self._cleanup.append(lst)
        self.assertEqual(lst.sddl, windows_pipe.build_ctl_sddl(self.me, STRANGER))
        actual = lst.dacl_sddl()
        self.assertTrue(actual.startswith("D:P"), actual)
        entries = {e[5]: int(e[2], 16) for e in aces(actual)}
        self.assertEqual(set(entries), {self.me, STRANGER}, actual)
        self.assertFalse(entries[STRANGER] & windows_pipe.FILE_CREATE_PIPE_INSTANCE, actual)
        self.assertNotIn(WINDOW, actual)
        self.assertIsNone(lst._leak_limit, "the service pipe has no leak limit")
        # The core (the current account) connects as a client: core_ctl.
        self.client()
        conn = lst.accept()
        self._cleanup.append(conn)
        self.assertEqual(conn.peer_sid(), self.me)

    def test_ctl_listener_single_account_is_core_only(self):
        lst = windows_pipe.CtlListener(self.me, self.me, self.name)
        self._cleanup.append(lst)
        self.assertEqual(lst.sddl, windows_pipe.build_core_sddl(self.me))

    def test_chan_cannot_create_ctl_instances(self):
        """The channel account in colony-ctl is a client only: it will not create its own instance (core spoofing).

        The current account plays the channel account: the system allows creating the FIRST instance without
        the DACL, and the next one only with FILE_CREATE_PIPE_INSTANCE, which the channel does not have.
        """
        lst = windows_pipe.CtlListener(STRANGER, self.me, self.name)
        self._cleanup.append(lst)
        with self.assertRaises(PermissionError):
            lst._create_instance(first=False)
        with self.assertRaises(PermissionError):
            windows_pipe.connect_client(
                self.name, desired_access=windows_pipe.GENERIC_READ | windows_pipe.GENERIC_WRITE)

    def test_listener_without_prepare_next_recreates_first_instance(self):
        """Window refusal in the core (manager._Refuser): DACL window + channel, the core has no right to create
        instances. A listener without a pre-created instance serves connections one at a time.

        The current account plays the window (client) and the core (pipe creator); the pipe server is a foreign SID.
        """
        real = windows_pipe._k32.CreateNamedPipeW
        calls = []

        def spy(name, open_mode, *rest):
            calls.append(open_mode)
            return real(name, open_mode, *rest)

        with mock.patch.object(windows_pipe._k32, "CreateNamedPipeW", spy):
            lst = windows_pipe.WindowsListener(self.me, STRANGER, self.name, prepare_next=False)
            self._cleanup.append(lst)
            with self.assertRaises(PermissionError, msg="the creator has no right to a second instance"):
                lst._create_instance(first=False)
            calls.clear()
            for number in range(3):
                deadline = time.monotonic() + JOIN_SECONDS
                got = []
                waiter = self.start(lambda: got.append(lst.accept()))
                while lst._pending is None:
                    self.assertLess(time.monotonic(), deadline, "the pipe instance was not created")
                    time.sleep(0.01)
                client = windows_pipe.connect_client(self.name, timeout_ms=5000)
                self.join(waiter)
                conn = got[0]
                self.assertIsNone(lst._pending, "the next instance is not created in advance")
                with self.assertRaises(OSError, msg="while a connection is open, a second one is not accepted"):
                    windows_pipe.connect_client(self.name, timeout_ms=200).close()
                client.send_bytes(b"x")
                self.assertEqual(conn.recv_bytes(), b"x", f"connection {number + 1}")
                conn.close()
                client.close()
        self.assertEqual(len(calls), 2, "the instance is recreated before the second and third connections")
        for open_mode in calls:
            self.assertTrue(open_mode & windows_pipe.FILE_FLAG_FIRST_PIPE_INSTANCE, "only as the first")


if __name__ == "__main__":
    unittest.main()
