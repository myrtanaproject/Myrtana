"""Tests of tools\\run_node_ui.py without --store (the window "Select node"): main/run_select with
substitutions of ui_factory, core_factory, client_factory, list_path, roots, serial_fn, type_fn. There are no windows,
tkinter or a real core; nodes.json is not created in the user's profile. Test values only.

Run from tools:  C:\\Python314\\python.exe -B -m unittest test_run_node_select_window -v
"""

import io
import os
import sqlite3
import sys
import tempfile
import unittest

import run_node_ui as R

if R.V2_DIR not in sys.path:
    sys.path.insert(0, R.V2_DIR)

import node_list as NL          # noqa: E402
import node_marker as NM        # noqa: E402
import ui_node_select as S      # noqa: E402

ID_A = "0123456789abcdef0123456789abcdef"


class FakeClient:
    def __init__(self):
        self.entered = 0
        self.exited = 0

    def __enter__(self):
        self.entered += 1
        return self

    def __exit__(self, *a):
        self.exited += 1
        return False


class FakeCore:
    def __init__(self):
        self._alive = True
        self.stops = []

    def alive(self):
        return self._alive

    def stop(self, client=None):
        self.stops.append(client)
        self._alive = False


class Env:
    """Substitutions for main: core, clients, window."""

    def __init__(self, ui):
        self.ui = ui
        self.cores = []
        self.clients = []
        self.spawn_args = []
        self.err = io.StringIO()

    def core_factory(self, pipe, store):
        self.spawn_args.append((pipe, store))
        c = FakeCore()
        self.cores.append(c)
        return c

    def client_factory(self, pipe):
        c = FakeClient()
        self.clients.append(c)
        return c

    def main(self, argv, **kw):
        return R.main(argv, client_factory=self.client_factory, ui_factory=lambda: self.ui,
                      err=self.err, core_factory=self.core_factory, **kw)


class SelectUi:
    """Window with run_select: the scenario is set by the function scenario(session, list_path)."""

    def __init__(self, scenario=None, outcome=R.RESULT_OPENED):
        self.scenario = scenario
        self.outcome = outcome
        self.list_paths = []
        self.sessions = []
        self.closed = 0
        self.run_calls = 0

    def run_select(self, session, list_path):
        self.sessions.append(session)
        self.list_paths.append(list_path)
        if self.scenario:
            self.scenario(session, list_path)
        return self.outcome

    def run(self, client, expected_path):
        self.run_calls += 1
        return R.RESULT_OPENED

    def close(self):
        self.closed += 1


class OldUi:
    """Window as in 140/142: only run and close (no run_select)."""

    def __init__(self):
        self.calls = []
        self.closed = 0

    def run(self, client, expected_path):
        self.calls.append(expected_path)
        return R.RESULT_OPENED

    def close(self):
        self.closed += 1


class TmpCase(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.tmp = os.path.realpath(self._td.name)
        self.addCleanup(self._td.cleanup)
        self.list_path = os.path.join(self.tmp, "cfg", "nodes.json")

    def fake_store(self, *parts, marker=None):
        folder = os.path.join(self.tmp, *parts)
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, "keys.sqlite")
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE meta (name TEXT PRIMARY KEY, value BLOB)")
        conn.execute("CREATE TABLE prekeys (id INTEGER PRIMARY KEY)")
        for n in NM.STORE_META_ROWS:
            conn.execute("INSERT INTO meta VALUES (?, ?)", (n, b"x"))
        conn.commit()
        conn.close()
        if marker:
            NM.write_marker(folder, marker)
        return path


class MainSelectTests(TmpCase):
    def test_without_store_runs_select_with_list_path(self):
        env = Env(SelectUi())
        code = env.main(["--pipe", "p1"], list_path=self.list_path)
        self.assertEqual(code, R.EXIT_OK)
        self.assertEqual(env.ui.list_paths, [self.list_path])
        self.assertIsInstance(env.ui.sessions[0], R.CoreSession)
        self.assertEqual(env.ui.run_calls, 0)
        self.assertEqual(env.ui.closed, 1)
        self.assertIn(R.MSG_OPENED, env.err.getvalue())
        self.assertEqual(env.spawn_args, [])                 # the core is not started until a node is selected
        self.assertEqual(env.clients, [])
        self.assertFalse(os.path.exists(self.list_path))     # a list without actions is not written

    def test_default_list_path_from_environ(self):
        env = Env(SelectUi())
        code = env.main(["--pipe", "p1"], environ={"LOCALAPPDATA": self.tmp})
        self.assertEqual(code, R.EXIT_OK)
        self.assertEqual(env.ui.list_paths,
                         [os.path.join(self.tmp, "Myrtana", "nodes.json")])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "Myrtana")))

    def test_outcomes_and_exit_codes(self):
        for outcome, code, msg in ((R.RESULT_CREATED, R.EXIT_OK, R.MSG_CREATED),
                                   (R.RESULT_OPENED, R.EXIT_OK, R.MSG_OPENED),
                                   (None, R.EXIT_FAILED, R.MSG_NOTHING)):
            env = Env(SelectUi(outcome=outcome))
            self.assertEqual(env.main(["--pipe", "p1"], list_path=self.list_path), code)
            self.assertIn(msg, env.err.getvalue())

    def test_ui_factory_failure_exit_1_no_window_text(self):
        err = io.StringIO()

        def boom():
            raise RuntimeError("no display " + self.tmp)

        code = R.main(["--pipe", "p1"], ui_factory=boom, err=err, list_path=self.list_path,
                      core_factory=lambda p, s: self.fail("core must not start"),
                      client_factory=lambda p: self.fail("no client"))
        self.assertEqual(code, R.EXIT_FAILED)
        self.assertIn(R.ERR_NO_WINDOW, err.getvalue())
        self.assertNotIn(self.tmp, err.getvalue())

    def test_old_ui_without_run_select_uses_legacy_mode(self):
        ui = OldUi()
        env = Env(ui)
        code = env.main(["--pipe", "p1"], environ={"MYRTANA_STORE_PATH": "legacy-path"},
                        list_path=self.list_path)
        self.assertEqual(code, R.EXIT_OK)
        self.assertEqual(ui.calls, ["legacy-path"])
        self.assertEqual(env.spawn_args, [])                 # the core is not started
        self.assertEqual(ui.closed, 1)
        self.assertEqual(env.clients[0].exited, 1)

    def test_store_mode_unchanged_and_ignores_list(self):
        ui = SelectUi()
        env = Env(ui)
        p = os.path.join(self.tmp, "M", "keys.sqlite")
        code = env.main(["--pipe", "p1", "--store", p], list_path=self.list_path)
        self.assertEqual(code, R.EXIT_OK)
        self.assertEqual(ui.run_calls, 1)                    # run, not run_select
        self.assertEqual(ui.list_paths, [])
        self.assertEqual(env.spawn_args, [("p1", os.path.abspath(p))])
        self.assertEqual(len(env.cores[0].stops), 1)

    def test_bad_args_exit_2(self):
        env = Env(SelectUi())
        self.assertEqual(env.main(["--store", "x"]), R.EXIT_ARGS)
        self.assertEqual(env.ui.sessions, [])


class RunSelectFlowTests(TmpCase):
    def test_session_stopped_after_window_closed(self):
        path = self.fake_store("N", marker=ID_A)
        holder = []

        def scenario(session, list_path):
            holder.append(session.connect(path))
            self.assertTrue(session.active())

        env = Env(SelectUi(scenario))
        self.assertEqual(env.main(["--pipe", "p1"], list_path=self.list_path), R.EXIT_OK)
        self.assertEqual(env.spawn_args, [("p1", path)])
        self.assertEqual(len(env.cores[0].stops), 1)         # the core is stopped on exit
        self.assertEqual(env.clients[0].exited, 1)
        self.assertEqual(env.ui.closed, 1)

    def test_session_stopped_when_window_raises(self):
        path = self.fake_store("N", marker=ID_A)

        def scenario(session, list_path):
            session.connect(path)
            raise RuntimeError("window crashed")

        env = Env(SelectUi(scenario))
        with self.assertRaises(RuntimeError):
            env.main(["--pipe", "p1"], list_path=self.list_path)
        self.assertEqual(len(env.cores[0].stops), 1)
        self.assertEqual(env.ui.closed, 1)

    def test_one_node_at_a_time_second_connect_stops_first(self):
        a = self.fake_store("A", marker=ID_A)
        b = self.fake_store("B")

        def scenario(session, list_path):
            session.connect(a)
            session.connect(b)

        env = Env(SelectUi(scenario))
        env.main(["--pipe", "p1"], list_path=self.list_path)
        self.assertEqual([s for _, s in env.spawn_args], [a, b])
        self.assertEqual(len(env.cores[0].stops), 1)
        self.assertEqual(len(env.cores[1].stops), 1)

    def test_core_start_failure_is_error_without_path(self):
        def scenario(session, list_path):
            with self.assertRaises(R.CoreStartError) as cm:
                session.connect(os.path.join(self.tmp, "SecretDir", "keys.sqlite"))
            self.assertNotIn("SecretDir", str(cm.exception))

        def bad_core(pipe, store):
            raise OSError("cannot start " + store)

        ui = SelectUi(scenario)
        err = io.StringIO()
        code = R.main(["--pipe", "p1"], client_factory=lambda p: FakeClient(),
                      ui_factory=lambda: ui, err=err, core_factory=bad_core,
                      list_path=self.list_path)
        self.assertEqual(code, R.EXIT_OK)
        self.assertNotIn("SecretDir", err.getvalue())

    def test_browse_open_flow_with_serial_type_and_roots_fakes(self):
        """Window scenario on pure functions: Browse -> list -> Open (the path to the core) -> close."""
        path = self.fake_store("Node")
        serial_fn = lambda root: "AAAA-BBBB"                 # noqa: E731
        type_fn = lambda root: NL.DRIVE_REMOVABLE            # noqa: E731
        seen = {}

        def scenario(session, list_path):
            ok, err, entry = S.browse_choice(path, serial_fn=serial_fn, type_fn=type_fn)
            self.assertTrue(ok, err)
            entries, warn = S.remember(list_path, [], entry)
            self.assertIsNone(warn)
            ok, err, opened, same = S.open_choice(entries[0], roots=[], serial_fn=serial_fn,
                                                  type_fn=type_fn)
            self.assertTrue(ok, err)
            session.connect(opened)
            seen["entry"] = entries[0]
            seen["state"] = S.SelectorState()
            seen["state"].mark_open(opened, S.RESULT_OPENED)
            seen["can"] = seen["state"].can_choose()
            seen["close"] = seen["state"].close_request(type_fn=type_fn)

        env = Env(SelectUi(scenario))
        self.assertEqual(env.main(["--pipe", "p1"], list_path=self.list_path), R.EXIT_OK)
        entries, warn = NL.load_nodes(self.list_path)
        self.assertIsNone(warn)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["volume_serial"], "AAAA-BBBB")
        self.assertTrue(entries[0]["removable"])
        self.assertEqual(entries[0]["node_id"], NM.read_marker(os.path.dirname(path))[1])
        self.assertEqual(env.spawn_args, [("p1", path)])
        self.assertEqual(seen["can"], (False, S.MSG_CLOSE_FIRST))
        self.assertEqual(seen["close"], S.ACTION_WARN_REMOVABLE)
        self.assertEqual(len(env.cores[0].stops), 1)

    def test_missing_drive_in_list_keeps_entry_across_run(self):
        gone = NL.make_entry(os.path.join(self.tmp, "gone", "N", "keys.sqlite"), ID_A,
                             "AAAA-BBBB", True)
        NL.save_nodes(self.list_path, [gone])
        result = {}

        def scenario(session, list_path):
            entries, warn = NL.load_nodes(list_path)
            result["res"] = NL.resolve_entry(entries[0], roots=[], serial_fn=lambda r: None)
            result["open"] = S.open_choice(entries[0], [], serial_fn=lambda r: None)

        env = Env(SelectUi(scenario))
        env.main(["--pipe", "p1"], list_path=self.list_path)
        self.assertEqual(result["res"].status, NL.STATUS_MISSING)
        self.assertFalse(result["open"][0])
        self.assertEqual(result["open"][1], S.ERR_NODE_NOT_FOUND)
        self.assertEqual(NL.load_nodes(self.list_path)[0], [gone])
        self.assertEqual(env.spawn_args, [])

    def test_moved_drive_updates_list_via_remember(self):
        new_path = self.fake_store("newroot", "M", marker=ID_A)
        old = NL.make_entry(os.path.join(self.tmp, "oldroot", "M", "keys.sqlite"), ID_A,
                            "AAAA-BBBB", True)
        NL.save_nodes(self.list_path, [old])

        def scenario(session, list_path):
            entries, _ = NL.load_nodes(list_path)
            ok, err, path, moved = S.open_choice(
                entries[0], roots=[os.path.join(self.tmp, "newroot")],
                serial_fn=lambda r: "AAAA-BBBB", type_fn=lambda r: NL.DRIVE_REMOVABLE)
            self.assertTrue(ok, err)
            # Same call the screen makes after a drive letter change (ui_node_select._open_selected).
            S.remember(list_path, entries, moved, replace_path=entries[0]["path"])
            session.connect(path)

        env = Env(SelectUi(scenario))
        env.main(["--pipe", "p1"], list_path=self.list_path)
        entries, _ = NL.load_nodes(self.list_path)
        self.assertEqual(len(entries), 1)
        self.assertEqual(os.path.normcase(entries[0]["path"]), os.path.normcase(new_path))
        self.assertEqual(env.spawn_args[0][1], new_path)

    def test_real_profile_list_not_used(self):
        real = NL.default_list_path()
        existed = os.path.exists(real)
        mtime = os.path.getmtime(real) if existed else None
        env = Env(SelectUi())
        env.main(["--pipe", "p1"], list_path=self.list_path)
        self.assertEqual(os.path.exists(real), existed)
        if existed:
            self.assertEqual(os.path.getmtime(real), mtime)


class ConnectSpawnedTests(unittest.TestCase):
    def test_dead_core_is_start_error(self):
        core = FakeCore()
        core._alive = False
        with self.assertRaises(R.CoreStartError):
            R.connect_spawned(core, "p", lambda p: FakeClient())

    def test_core_dies_after_connect_closes_client(self):
        core = FakeCore()
        calls = []

        class C(FakeClient):
            def __enter__(self):
                core._alive = False
                return super().__enter__()

            def __exit__(self, *a):
                calls.append("exit")
                return False

        with self.assertRaises(R.CoreStartError):
            R.connect_spawned(core, "p", lambda p: C())
        self.assertEqual(calls, ["exit"])


if __name__ == "__main__":
    unittest.main()
