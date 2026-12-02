import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)

"""Emergency wipe on a signal (emergency_wipe, on_emergency_signal, console_ctrl_handler, the emergency_wipe command,
run without installing the handlers).

Without network and without tor.exe: a fake Tor/SOCKS from test_b2_n2. Real signals are not sent, os._exit is not called
(exit_fn is its own), install_emergency_handlers with real registration is not called. Passwords, paths, names and
addresses are not printed. Temporary files are outside the repository.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -B -m unittest test_emergency_wipe -v
"""

import contextlib
import io
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from unittest import mock

import core_entry
import core_ipc
import local_ipc
import test_b2_n2 as n2

WINDOW = core_ipc.Peer(role=local_ipc.ROLE_WINDOW)
PEER_ROLE = core_ipc.Peer(role=local_ipc.ROLE_CHANNEL)
CORE_ROLE = core_ipc.Peer(role=local_ipc.ROLE_CORE)
PASSWORD = "password-for-test-135"


class _Spy:
    def __init__(self, hang=None):
        self.calls = 0
        self.hang = hang

    def _hit(self):
        self.calls += 1
        if self.hang is not None:
            self.hang.wait(30)


class _SpyStop(_Spy):
    def stop(self):
        self._hit()


class _SpyClose(_Spy):
    def close(self):
        self._hit()


class EmergencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="myrt-t135-")
        self.assertFalse(os.path.normcase(self.tmp).startswith(
            os.path.normcase(core_entry._REPO_ROOT)))
        self.path = os.path.join(self.tmp, "n.db")
        self.release = threading.Event()
        self.state = core_entry.CoreState()
        self.state.tor_factory = lambda seed: n2.FakeTor(seed)
        self.state.socks_factory = lambda: n2.FakeSocks()
        self.h = core_entry.handlers(self.state)
        self.orig = []

    def tearDown(self):
        self.release.set()
        for o in self.orig:
            try:
                o.stop()
            except Exception:  # noqa: BLE001
                pass
        try:
            self.state.close_all()
        except Exception:  # noqa: BLE001
            pass
        shutil.rmtree(self.tmp, True)

    def call(self, name, peer=WINDOW):
        with mock.patch.dict(os.environ, {"MYRTANA_STORE_PATH": self.path}):
            fn = self.h[name]
            return fn(peer) if getattr(fn, "core_wants_peer", False) else fn()

    def create(self):
        self.n_created = getattr(self, "n_created", 0) + 1
        self.path = os.path.join(self.tmp, "n%d.db" % self.n_created)
        with mock.patch.dict(os.environ, {"MYRTANA_STORE_PATH": self.path}):
            self.h["create_node"](password=PASSWORD)
        self.assertTrue(self.state.node_open())

    def with_spies(self, tor_hang=None):
        """Substitute tor/listener/outgoing with spies; stop the real (fake) ones in tearDown."""
        st = self.state
        for old in (st.tor, st.listener):
            if old is not None and hasattr(old, "stop"):
                self.orig.append(old)
        if st.outgoing is not None:
            orig_out = st.outgoing
            self.orig.append(type("O", (), {"stop": staticmethod(orig_out.close)})())
        spies = {
            "tor": _SpyStop(hang=tor_hang),
            "listener": _SpyStop(),
            "outgoing": _SpyClose(),
            "node_close": 0,
        }
        st.tor = spies["tor"]
        st.listener = spies["listener"]
        st.outgoing = spies["outgoing"]
        real_close = st.node.close
        counter = spies

        def node_close():
            counter["node_close"] += 1
            return real_close()
        st.node.close = node_close
        return spies

    @staticmethod
    def quiet(fn, *a, **kw):
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            r = fn(*a, **kw)
        return r, buf.getvalue()

    # 1
    def test_01_wipe_closes_everything(self):
        self.create()
        sp = self.with_spies()
        r, _ = self.quiet(core_entry.emergency_wipe, self.state)
        self.assertIs(r, True)
        self.assertFalse(self.state.node_open())
        self.assertGreaterEqual(sp["node_close"], 1)
        self.assertEqual(sp["outgoing"].calls, 1)
        self.assertEqual(sp["tor"].calls, 1)
        self.assertEqual(sp["listener"].calls, 1)

    # 2
    def test_02_repeat_safe(self):
        self.create()
        self.with_spies()
        self.quiet(core_entry.emergency_wipe, self.state)
        r, _ = self.quiet(core_entry.emergency_wipe, self.state)
        self.assertIsInstance(r, bool)
        self.assertFalse(self.state.node_open())

    # 3
    def test_03_console_ctrl_handler(self):
        for code in core_entry.EMERGENCY_CTRL_EVENTS:
            r = []
            res, _ = self.quiet(core_entry.console_ctrl_handler, self.state, code,
                                exit_fn=r.append)
            self.assertIs(res, True)
            self.assertEqual(r, [0])
        self.assertEqual(sorted(core_entry.EMERGENCY_CTRL_EVENTS), [0, 1, 2, 5, 6])
        r = []
        res, _ = self.quiet(core_entry.console_ctrl_handler, self.state, 99,
                            exit_fn=r.append)
        self.assertIs(res, False)
        self.assertEqual(r, [])

    # 4
    def test_04_on_emergency_signal(self):
        self.create()
        r = []
        res, _ = self.quiet(core_entry.on_emergency_signal, self.state,
                            exit_fn=r.append)
        self.assertIs(res, True)
        self.assertEqual(r, [0])
        self.assertFalse(self.state.node_open())

    # 5
    def test_05_command_roles(self):
        self.create()
        for peer in (PEER_ROLE, CORE_ROLE):
            with self.assertRaises(core_ipc.CoreError) as cm:
                self.call("emergency_wipe", peer=peer)
            self.assertEqual(cm.exception.code, "FORBIDDEN_ROLE")
        self.assertTrue(self.state.node_open())
        rep, _ = self.quiet(self.call, "emergency_wipe")
        self.assertEqual(rep, {})
        self.assertFalse(self.state.node_open())
        with self.assertRaises(core_ipc.CoreError) as cm:
            self.call("emergency_wipe")
        self.assertEqual(cm.exception.code, "NODE_NOT_OPEN")

    # 6
    def test_06_storage_files_kept(self):
        self.create()
        self.assertTrue(os.path.exists(self.path))
        before = os.path.getsize(self.path)
        names_before = sorted(os.listdir(self.tmp))
        self.quiet(core_entry.emergency_wipe, self.state)
        self.assertTrue(os.path.exists(self.path))
        after = os.path.getsize(self.path)
        self.assertGreater(after, 0)
        # the size may change on close — we record the fact, we do not require equality
        self.size_changed = after != before
        self.assertEqual(sorted(os.listdir(self.tmp)), names_before)

    # 7
    def test_07_log_only_fact(self):
        self.create()
        self.with_spies()
        r, err = self.quiet(core_entry.emergency_wipe, self.state)
        self.assertIs(r, True)
        self.assertEqual(err.splitlines(), [core_entry.EMERGENCY_WIPE_LOG])
        self.assertNotIn(PASSWORD, err)
        self.assertNotIn(self.tmp, err)
        self.assertNotIn(".onion", err)
        # the command's response on the new node: empty, no data
        self.state.close_all()
        self.create()
        rep, err3 = self.quiet(self.call, "emergency_wipe")
        self.assertEqual(rep, {})
        self.assertEqual(err3.splitlines(), [core_entry.EMERGENCY_WIPE_LOG])
        blob = json.dumps(rep) + err3
        for secret in (PASSWORD, self.tmp, "onion"):
            self.assertNotIn(secret, blob)

    # 8
    def test_08_error_texts(self):
        self.create()
        errs = []
        try:
            self.call("emergency_wipe", peer=PEER_ROLE)
        except core_ipc.CoreError as e:
            errs.append(e)
        self.quiet(self.call, "emergency_wipe")
        try:
            self.call("emergency_wipe")
        except core_ipc.CoreError as e:
            errs.append(e)
        self.assertEqual(len(errs), 2)
        for e in errs:
            text = str(e) + "|" + e.code + "|" + repr(e)
            for secret in (PASSWORD, self.tmp, self.path, "onion"):
                self.assertNotIn(secret, text)

    # 9
    def test_09_hanging_tor_bounded(self):
        self.create()
        self.with_spies(tor_hang=self.release)
        t0 = time.monotonic()
        r, err = self.quiet(core_entry.emergency_wipe, self.state)
        dt = time.monotonic() - t0
        self.assertLessEqual(dt, 6.0)
        self.assertIsInstance(r, bool)
        self.assertIs(r, False)          # phase 2 did not fit
        self.assertFalse(self.state.node_open())   # secrets wiped in phase 1
        self.assertEqual(err.splitlines(), [core_entry.EMERGENCY_WIPE_LOG])
        # short timeouts through parameters
        self.release.set()
        self.state.close_all()
        self.create()
        self.release.clear()
        self.with_spies(tor_hang=self.release)
        t0 = time.monotonic()
        r, _ = self.quiet(core_entry.emergency_wipe, self.state,
                          secrets_timeout=0.5, network_timeout=0.3)
        self.assertLessEqual(time.monotonic() - t0, 2.0)
        self.assertIsInstance(r, bool)

    # 10
    def test_10_run_no_handlers_with_stub_listener(self):
        class L:
            closed = 0

            def accept(self):
                raise local_ipc.LocalIPCError("x")

            def close(self):
                L.closed += 1

        spy = mock.Mock(return_value=((), lambda: None))
        with mock.patch.object(core_entry, "install_emergency_handlers", spy):
            rc = core_entry.run("t135", listener_factory=lambda n, r: L())
        self.assertEqual(rc, core_entry.EXIT_OK)
        spy.assert_not_called()
        self.assertEqual(L.closed, 1)
        # explicit install_signals=True — the call is there (substituted, no real registration)
        unin = mock.Mock()
        spy2 = mock.Mock(return_value=((), unin))
        with mock.patch.object(core_entry, "install_emergency_handlers", spy2):
            core_entry.run("t135", listener_factory=lambda n, r: L(), install_signals=True,
                           exit_fn=[].append)
        spy2.assert_called_once()
        unin.assert_called_once()


if __name__ == "__main__":
    unittest.main()
