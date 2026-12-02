"""Tests of the measurement script measure_restart.py (without network, without tor.exe, without real sleeps).

Run from the tools folder:
  ..\\crypto\\v2\\.venv\\Scripts\\python.exe -m unittest test_measure_restart -v

All addresses, seeds and "bridges" below are fictitious. Time and threads in the tests of the scheduler
are replaced: the module measure_restart receives fake time and threading.
"""
import ast
import contextlib
import hashlib
import inspect
import io
import os
import re
import shutil
import tempfile
import threading
import types
import unittest
from unittest import mock

import measure_restart as mr
import tor_bridges

FAKE_ADDR = "a" * 56                       # 56 base32 characters (fictitious)
FAKE_ADDR2 = "b" * 56
FAKE_SEED = bytes(range(32))               # a fictitious seed
FAKE_SEED_HEX = FAKE_SEED.hex()
ONION_SUFFIX = "." + "onion"               # a suffix, not an address
FAKE_BRIDGE_LINE ="Bridge obfs4 192.0.2.1:4433 0123456789ABCDEF0123456789ABCDEF01234567 cert=FAKE iat-mode=0"


def _capture(fn, *a, **kw):
    """Execute fn, return (the result, the text of stdout)."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fn(*a, **kw)
    return rc, buf.getvalue()


class TmpDirCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="test_measure_")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def path(self, name):
        return os.path.join(self.tmp, name)


# --- fictitious time and threads ---------------------------------------------------

class FakeClock:
    def __init__(self, t0=1000.0):
        self.t = t0

    def monotonic(self):
        return self.t

    def sleep(self, s):
        self.t += s


class FakeThreadingModule:
    """The thread runs the target synchronously at start(); Event.wait moves the fictitious clock."""

    def __init__(self, clock):
        class Event:
            def __init__(s):
                s._f = False

            def set(s):
                s._f = True

            def is_set(s):
                return s._f

            def wait(s, timeout=None):
                if not s._f and timeout and timeout > 0:
                    clock.t += timeout
                return s._f

        class Thread:
            def __init__(s, target=None, daemon=None, args=(), **kw):
                s._target = target
                s._args = args

            def start(s):
                s._target(*s._args)

        self.Event = Event
        self.Thread = Thread
        self.Lock = threading.Lock


class SchedulerCase(unittest.TestCase):
    """Items 1 and 6: ParallelProber and control_probe on fictitious time."""

    def setUp(self):
        self.clock = FakeClock()
        p1 = mock.patch.object(mr, "time", types.SimpleNamespace(
            monotonic=self.clock.monotonic, sleep=self.clock.sleep))
        p2 = mock.patch.object(mr, "threading", FakeThreadingModule(self.clock))
        p1.start()
        p2.start()
        self.addCleanup(p1.stop)
        self.addCleanup(p2.stop)
        self.starts = []   # (the moment of the start relative to t_restart, the deadline relative to it)

    def fake_probe(self, ok_on, t_restart, duration=0.0):
        calls = [0]

        def probe(sender, host, deadline):
            calls[0] += 1
            self.starts.append((self.clock.t - t_restart, deadline - t_restart))
            self.clock.t += duration
            return calls[0] >= ok_on if ok_on else False
        return probe

    @staticmethod
    def as_outcome(probe):
        """A wrapper for probe_outcome: (success, label) from the bool of the fictitious probe."""
        def outcome(sender, host, deadline):
            ok = probe(sender, host, deadline)
            return ok, (mr.OK if ok else mr.PROBE_LABEL_TIMEOUT)
        return outcome

    def test_t_up_and_n_fail_success_on_4th_attempt(self):
        t0 = self.clock.t
        with mock.patch.object(mr, "probe_outcome", self.as_outcome(self.fake_probe(4, t0))):
            pr = mr.ParallelProber(None, "h", t0)
            t_ok, n_fail = pr.run()
        self.assertEqual(n_fail, 3)
        self.assertAlmostEqual(t_ok - t0, 15.0)     # T_up = t_first_ok - t_restart

    def test_success_from_first_probe(self):
        t0 = self.clock.t
        with mock.patch.object(mr, "probe_outcome", self.as_outcome(self.fake_probe(1, t0))):
            t_ok, n_fail = mr.ParallelProber(None, "h", t0).run()
        self.assertEqual(n_fail, 0)
        self.assertAlmostEqual(t_ok - t0, 0.0)

    def test_schedule_starts_every_5s_timeout_60s(self):
        t0 = self.clock.t
        with mock.patch.object(mr, "probe_outcome", self.as_outcome(self.fake_probe(6, t0))):
            mr.ParallelProber(None, "h", t0).run()
        self.assertEqual([s for s, _ in self.starts], [0, 5, 10, 15, 20, 25])
        for start, dl in self.starts:
            self.assertAlmostEqual(dl - start, 60.0)

    def test_window_900s_without_success_timeout(self):
        t0 = self.clock.t
        with mock.patch.object(mr, "probe_outcome", self.as_outcome(self.fake_probe(None, t0))):
            pr = mr.ParallelProber(None, "h", t0)
            t_ok, n_fail = pr.run()
        self.assertIsNone(t_ok)
        self.assertEqual(pr.n_started, 180)          # 0, 5, ..., 895
        self.assertEqual(n_fail, 180)
        self.assertEqual(self.starts[-1][0], 895)
        # the deadline of the last probe is no later than the end of the window
        self.assertAlmostEqual(self.starts[-1][1], 900.0)
        self.assertGreaterEqual(self.clock.t - t0, 900.0 - 1e-6)

    def test_success_after_window_end_not_counted(self):
        t0 = self.clock.t
        pr = mr.ParallelProber(None, "h", t0)
        self.clock.t = t0 + 901
        with mock.patch.object(mr, "probe_outcome", return_value=(True, mr.OK)):
            pr._one()
        self.assertIsNone(pr.t_first_ok)
        self.assertEqual(pr.n_fail, 1)

    def test_control_before_restart_step_10s_window_300s(self):
        t0 = self.clock.t
        with mock.patch.object(mr, "probe_outcome", self.as_outcome(self.fake_probe(None, t0))):
            ok, attempts = mr.control_probe(None, "h")
        self.assertFalse(ok)
        self.assertEqual(attempts, 30)               # 0, 10, ..., 290
        self.assertEqual([s for s, _ in self.starts][:3], [0, 10, 20])

    def test_control_success_on_3rd_attempt(self):
        t0 = self.clock.t
        with mock.patch.object(mr, "probe_outcome", self.as_outcome(self.fake_probe(3, t0))):
            ok, attempts = mr.control_probe(None, "h")
        self.assertTrue(ok)
        self.assertEqual(attempts, 3)


class DeferredThreadingModule:
    """Threads with a deferred completion: start() only puts the probe into the queue with its
    duration; Event.wait moves the fictitious clock and completes the probes whose time has come
    (in the order of the completion time). There are no real waits."""

    def __init__(self, clock, durations=None, default=0.0):
        self.clock = clock
        self.durations = durations or {}
        self.default = default
        self.pending = []          # (the completion time, the probe number, the target of the thread)
        self.started = 0
        self.current = None        # the probe number whose outcome is being counted now
        mod = self

        class Event:
            def __init__(s):
                s._f = False

            def set(s):
                s._f = True

            def is_set(s):
                return s._f

            def wait(s, timeout=None):
                if s._f:
                    return True
                if not timeout or timeout <= 0:
                    return False
                limit = clock.t + timeout
                while not s._f:
                    due = [p for p in mod.pending if p[0] <= limit]
                    if not due:
                        break
                    mod._finish(min(due))
                if s._f:
                    return True
                clock.t = limit
                return False

        class Thread:
            def __init__(s, target=None, daemon=None, args=(), **kw):
                s._target = target
                s._args = args

            def start(s):
                idx = mod.started
                mod.started += 1
                mod.pending.append((clock.t + mod.durations.get(idx, mod.default), idx,
                                    lambda: s._target(*s._args)))

        self.Event = Event
        self.Thread = Thread
        self.Lock = threading.Lock

    def _finish(self, p):
        self.pending.remove(p)
        self.clock.t = max(self.clock.t, p[0])
        self.current = p[1]
        p[2]()

    def flush(self):
        """Complete all the remaining probes (late outcomes after the closing of the count)."""
        while self.pending:
            self._finish(min(self.pending))


class InFlightCase(unittest.TestCase):
    """N_fail and in_flight: ParallelProber on fictitious clocks and deferred threads."""

    def prober(self, durations, results, default=0.0, tl=None):
        self.clock = FakeClock()
        self.mod = DeferredThreadingModule(self.clock, durations, default)
        for p in (mock.patch.object(mr, "time", types.SimpleNamespace(
                monotonic=self.clock.monotonic, sleep=self.clock.sleep)),
                mock.patch.object(mr, "threading", self.mod),
                mock.patch.object(mr, "probe_outcome", SchedulerCase.as_outcome(self.probe))):
            p.start()
            self.addCleanup(p.stop)
        self.results = results
        self.t0 = self.clock.t
        return mr.ParallelProber(None, "h", self.t0, tl=tl)

    def probe(self, sender, host, deadline):
        return self.results.get(self.mod.current, False)

    # the success of probe No. 6 (started at 30 s): by this moment the probes 0-3 completed with a failure,
    # probes 4 and 5 are still running (60 s each)
    DUR_A = {0: 5, 1: 5, 2: 5, 3: 5, 4: 60, 5: 60, 6: 0}

    def test_a_success_4_failures_2_in_flight(self):
        pr = self.prober(self.DUR_A, {6: True})
        t_ok, n_fail = pr.run()
        self.assertEqual(n_fail, 4)
        self.assertEqual(pr.in_flight, 2)
        self.assertEqual(pr.n_started, 7)
        self.assertEqual(pr.n_finished, 5)           # 4 failures + a success
        self.assertAlmostEqual(t_ok - self.t0, 30.0)
        self.assertEqual(len(self.mod.pending), 2)   # those same 2 probes are still running

    def test_b_no_success_window_closed(self):
        # each probe runs 62 s: by the end of the window (900 s) the starts 0..835 (168) have completed,
        # the starts 840..895 (12) are still running
        pr = self.prober({}, {}, default=62.0)
        t_ok, n_fail = pr.run()
        self.assertIsNone(t_ok)
        self.assertEqual(pr.n_started, 180)
        self.assertEqual(n_fail, 168)
        self.assertEqual(pr.in_flight, 12)
        self.assertEqual(n_fail + pr.in_flight, pr.n_started)
        self.assertTrue(pr.closed)

    def test_c_late_outcome_after_success_does_not_change_count(self):
        pr = self.prober(self.DUR_A, {4: True, 5: False, 6: True})
        t_ok, n_fail = pr.run()
        before = (pr.n_fail, pr.in_flight, pr.t_first_ok, pr.n_finished)
        self.assertEqual(before[:2], (4, 2))
        self.mod.flush()                              # probes 4 (success) and 5 (failure) complete
        self.assertEqual(self.mod.pending, [])
        self.assertEqual((pr.n_fail, pr.in_flight, pr.t_first_ok, pr.n_finished), before)
        self.assertAlmostEqual(pr.t_first_ok - self.t0, 30.0)

    def test_c_late_outcome_after_window_end_does_not_change_count(self):
        pr = self.prober({}, {}, default=62.0)
        pr.run()
        before = (pr.n_fail, pr.in_flight, pr.n_finished)
        self.mod.flush()
        self.assertEqual((pr.n_fail, pr.in_flight, pr.n_finished), before)
        self.assertIsNone(pr.t_first_ok)

    def test_d_fast_probe_in_flight_not_negative(self):
        """The thread manages to complete inside start(): n_started must already be counted
        (otherwise in_flight = 0 - 1 = -1). Here the threads run synchronously in start()."""
        clock = FakeClock()
        t0 = clock.t
        for p in (mock.patch.object(mr, "time", types.SimpleNamespace(
                monotonic=clock.monotonic, sleep=clock.sleep)),
                mock.patch.object(mr, "threading", FakeThreadingModule(clock)),
                mock.patch.object(mr, "probe_outcome", return_value=(True, mr.OK))):
            p.start()
            self.addCleanup(p.stop)
        pr = mr.ParallelProber(None, "h", t0)
        t_ok, n_fail = pr.run()
        self.assertEqual((n_fail, pr.in_flight), (0, 0))
        self.assertGreaterEqual(pr.in_flight, 0)

    def test_d_fast_failures_and_success_in_flight_0(self):
        clock = FakeClock()
        t0 = clock.t
        calls = [0]

        def probe(sender, host, deadline):
            calls[0] += 1
            return calls[0] >= 4
        for p in (mock.patch.object(mr, "time", types.SimpleNamespace(
                monotonic=clock.monotonic, sleep=clock.sleep)),
                mock.patch.object(mr, "threading", FakeThreadingModule(clock)),
                mock.patch.object(mr, "probe_outcome", SchedulerCase.as_outcome(probe))):
            p.start()
            self.addCleanup(p.stop)
        pr = mr.ParallelProber(None, "h", t0)
        t_ok, n_fail = pr.run()
        self.assertEqual((n_fail, pr.in_flight), (3, 0))

    def test_in_flight_before_account_close_not_set(self):
        pr = mr.ParallelProber(None, "h", 0.0)
        self.assertIsNone(pr.in_flight)

    # --- the lines of the probes on the scale ---------------------------------------------

    def test_scale_probe_rows_number_start_duration_outcome(self):
        tl = mr.Timeline(1000.0)
        pr = self.prober(self.DUR_A, {6: True}, tl=tl)
        pr.run()
        text = "\n".join(tl.lines)
        for n in (1, 2, 3, 4):
            self.assertRegex(text, r"probe after restart %d: duration \d+\.\d s, outcome: timeout" % n)
        self.assertIn("    30.0 s  probe after restart 7: duration 0.0 s, outcome: OK", tl.lines)
        # probes 5 and 6 are still running: there are no lines
        self.assertNotIn("after restart 5:", text)
        self.assertNotIn("after restart 6:", text)
        self.assertEqual(pr.close_log(), 2)

    def test_scale_first_ok_row(self):
        tl = mr.Timeline(1000.0)
        pr = self.prober(self.DUR_A, {6: True}, tl=tl)
        pr.run()
        self.assertEqual([l for l in tl.lines if "first OK" in l],
                         ["    30.0 s  first OK after restart (T_up 30.0 s, in flight 2)"])

    def test_late_probe_marked_and_does_not_affect_n_fail(self):
        tl = mr.Timeline(1000.0)
        pr = self.prober(self.DUR_A, {4: True, 5: False, 6: True}, tl=tl)
        pr.run()
        before = (pr.n_fail, pr.in_flight, pr.t_first_ok, pr.n_finished)
        self.assertEqual(before[:2], (4, 2))
        self.mod.flush()
        self.assertEqual((pr.n_fail, pr.in_flight, pr.t_first_ok, pr.n_finished), before)
        late = [l for l in tl.lines if "after counting closed, not in N_fail" in l]
        self.assertEqual(len(late), 2)
        self.assertRegex(late[0], r"after restart 5: .* outcome: OK \(after counting closed, not in N_fail\)")
        self.assertRegex(late[1], r"after restart 6: .* outcome: timeout \(after counting closed, not in N_fail\)")
        self.assertEqual(pr.n_logged_late, 2)
        self.assertEqual(pr.close_log(), 0)
        # a late "success" does not create a second line "first OK"
        self.assertEqual(len([l for l in tl.lines if "first OK" in l]), 1)

    def test_after_close_log_probe_rows_not_written(self):
        tl = mr.Timeline(1000.0)
        pr = self.prober(self.DUR_A, {6: True}, tl=tl)
        pr.run()
        self.assertEqual(pr.close_log(), 2)
        n = len(tl.lines)
        self.mod.flush()
        self.assertEqual(len(tl.lines), n)
        self.assertEqual(pr.n_logged_late, 0)
        self.assertEqual(pr.n_fail, 4)

    def test_without_scale_tl_none_nothing_written_count_unchanged(self):
        pr = self.prober(self.DUR_A, {6: True})
        self.assertIsNone(pr.tl)
        t_ok, n_fail = pr.run()
        self.assertEqual((n_fail, pr.in_flight), (4, 2))
        self.assertEqual(pr.close_log(), 2)
        self.mod.flush()
        self.assertEqual(pr.n_logged_late, 0)
        self.assertEqual(pr.n_fail, 4)


# --- the table, the median, the maximum, the leaks -------------------------------------------

def _row(label, outcome, t_up=None, n_fail=0, hs="", after=None, reason="", in_flight=None):
    return {"label": label, "outcome": outcome, "t_up": t_up, "n_fail": n_fail,
            "in_flight": in_flight, "hsfetch": hs, "t_up_after_hsfetch": after,
            "reason": reason}


def _cells(line):
    """The cells of a markdown table row without the outer separators."""
    return [c.strip() for c in line.strip().strip("|").split("|")]


class TableCase(unittest.TestCase):
    def test_header_plain_in_flight_column(self):
        lines = mr.table("plain", [_row("1", mr.OK, 10.0, 2, in_flight=3)])
        head, sep, row = lines[2], lines[3], lines[4]
        self.assertEqual(_cells(head),
                         ["run", "T_up, s", "N_fail", "in flight", "outcome", "reason"])
        self.assertEqual(len(_cells(sep)), 6)
        self.assertEqual(_cells(row), ["1", "10.0", "2", "3", mr.OK, ""])

    def test_header_hsfetch_one_more_column_than_before(self):
        lines = mr.table("hsfetch", [_row("1", mr.OK, 100.0, 5, "250 OK", 40.0, in_flight=0)])
        head, sep, row = lines[2], lines[3], lines[4]
        self.assertEqual(_cells(head),
                         ["run", "T_up, s", "N_fail", "in flight", "outcome", "controller reply",
                          "T_up_after_hsfetch, s", "reason"])
        self.assertEqual(len(_cells(sep)), 8)
        self.assertEqual(_cells(row), ["1", "100.0", "5", "0", mr.OK, "250 OK", "40.0", ""])

    def test_in_flight_no_data_dash_and_zero_not_dash(self):
        rows = [_row("1", mr.STAND, None, None, in_flight=None),
                _row("2", mr.OK, 5.0, 0, in_flight=0)]
        lines = mr.table("plain", rows)
        self.assertEqual(_cells(lines[4])[2:4], ["—", "—"])
        self.assertEqual(_cells(lines[5])[2:4], ["0", "0"])

    def test_cell_count_of_rows_equals_header_columns(self):
        for variant in ("plain", "hsfetch"):
            lines = mr.table(variant, [_row("1", mr.OK, 1.0, 1, "250 OK", 1.0, "x", 2),
                                       _row("2", mr.TIMEOUT, None, 180, "", None, "", 4)])
            n = len(_cells(lines[2]))
            for ln in lines[3:6]:
                self.assertEqual(len(_cells(ln)), n)

    def test_median_and_maximum_only_for_OK(self):
        rows = [_row("1", mr.OK, 10.0, 2), _row("2", mr.TIMEOUT, None, 180),
                _row("3", mr.OK, 40.0, 7), _row("4", mr.INVALID, 999.0, 1),
                _row("5", mr.STAND), _row("6", mr.OK, 20.0, 3)]
        text = "\n".join(mr.table("plain", rows))
        self.assertIn("T_up for OK outcomes (3): median 20.0 s, maximum 40.0 s", text)

    def test_no_OK(self):
        text = "\n".join(mr.table("plain", [_row("1", mr.TIMEOUT, None, 180)]))
        self.assertIn("no runs with the OK outcome", text)

    def test_hsfetch_result_after(self):
        rows = [_row("1", mr.OK, 100.0, 5, "250 OK", 40.0),
                _row("2", mr.OK, 30.0, 1, "not sent", None),
                _row("3", mr.OK, 160.0, 9, "250 OK", 100.0)]
        text = "\n".join(mr.table("hsfetch", rows))
        self.assertIn("T_up_after_hsfetch: median 70.0 s, maximum 100.0 s", text)
        self.assertIn("T_up for OK outcomes (3): median 100.0 s, maximum 160.0 s", text)

    def test_table_without_leaks(self):
        rows = [_row("1", mr.OK, 12.5, 2, "250 OK", 3.0),
                _row("2", mr.INVALID, reason="the address of B after restart did not match")]
        text = "\n".join(mr.table("hsfetch", rows) + mr.table("plain", rows))
        self.assert_no_leaks(text)

    def assert_no_leaks(self, text):
        # the constant text of the report does not contain a literal of the suffix: there are no exceptions
        low = text.lower()
        for bad in (FAKE_ADDR, FAKE_ADDR2, FAKE_SEED_HEX, ONION_SUFFIX, "obfs4", "192.0.2.1",
                    "cert=", "bridge "):
            self.assertNotIn(bad, low)
        self.assertIsNone(re.search(r"[a-z2-7]{56}", low))
        self.assertIsNone(re.search(r"[0-9a-f]{64}", low))
        self.assertIsNone(re.search(r"\d+\.\d+\.\d+\.\d+:\d+", low))


class DriverLeakCase(TmpDirCase):
    """Item 4: the whole output of driver_main and the result file — without the address, the seed, the bridges."""

    def test_driver_main_output_and_file_without_leaks(self):
        seed_file = self.path("seed.bin")
        with open(seed_file, "wb") as f:
            f.write(FAKE_SEED)
        out_file = self.path("result.txt")
        cfg = types.SimpleNamespace(count=1, bridges=[FAKE_BRIDGE_LINE],
                                    text=FAKE_BRIDGE_LINE, cwd=None)
        rows = [_row("1", mr.OK, 12.5, 2, "250 OK", None)]
        args = types.SimpleNamespace(seed_file=seed_file, init_seed=False, variant="plain",
                                     runs=1, out=out_file)
        with mock.patch.object(tor_bridges, "bridge_config", return_value=cfg), \
                mock.patch.object(mr.tor_control, "tor_version", return_value=(0, 4, 8, 10)), \
                mock.patch.object(mr, "run_variant", return_value=rows):
            rc, text = _capture(mr.driver_main, args)
        self.assertEqual(rc, 0)
        with open(out_file, encoding="utf-8") as f:
            text += f.read()
        TableCase.assert_no_leaks(self, text)
        self.assertIn("bridge: yes (number of bridges 1)", text)

    def test_fixed_report_text_has_no_onion_suffix(self):
        """Statically: neither in the source of the script nor in any string constant is there a literal of the suffix
        (it could get into the report)."""
        with open(mr.__file__, encoding="utf-8") as f:
            src = f.read()
        self.assertNotIn(ONION_SUFFIX, src)
        for n in ast.walk(ast.parse(src)):
            if isinstance(n, ast.Constant) and isinstance(n.value, str):
                self.assertNotIn(ONION_SUFFIX, n.value.lower())

    def test_fixed_report_strings_driver_main_without_suffix(self):
        seed_file = self.path("seed.bin")
        with open(seed_file, "wb") as f:
            f.write(FAKE_SEED)
        out_file = self.path("result.txt")
        cfg = types.SimpleNamespace(count=1)
        args = types.SimpleNamespace(seed_file=seed_file, init_seed=False, variant="both",
                                     runs=1, out=out_file)
        with mock.patch.object(tor_bridges, "bridge_config", return_value=cfg), \
                mock.patch.object(mr.tor_control, "tor_version", return_value=(0, 4, 8, 10)), \
                mock.patch.object(mr, "run_variant", return_value=[]):
            _, text = _capture(mr.driver_main, args)
        with open(out_file, encoding="utf-8") as f:
            text += f.read()
        self.assertIn("deviation:", text)          # the constant phrase is in place
        self.assertNotIn(ONION_SUFFIX, text.lower())

    def test_source_print_out_say_do_not_get_secrets(self):
        """A limitation: a static check of the names in the arguments of print/out/say and write
        (except the service writing of the address in node_main). A dynamic leak is not caught."""
        with open(mr.__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        forbidden = {"addr", "addr1", "seed", "host"}
        bad = []
        for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
            for call in [n for n in ast.walk(fn) if isinstance(n, ast.Call)]:
                f = call.func
                name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else "")
                if name not in ("print", "out", "say", "write"):
                    continue
                if name == "write" and fn.name == "node_main":
                    continue    # the service file of the address of B -> the driver, deleted after reading
                for arg in call.args:
                    for n in ast.walk(arg):
                        if isinstance(n, ast.Name) and n.id in forbidden:
                            bad.append((fn.name, call.lineno, n.id))
                        if isinstance(n, ast.Attribute) and n.attr in ("bridges", "text"):
                            bad.append((fn.name, call.lineno, n.attr))
        self.assertEqual(bad, [])


# --- seed ------------------------------------------------------------------------

class SeedCase(TmpDirCase):
    def test_missing_file(self):
        with self.assertRaises(mr.SeedError):
            mr.read_seed(self.path("no.bin"))

    def test_wrong_length(self):
        for n in (0, 31, 33, 64):
            p = self.path("s%d.bin" % n)
            with open(p, "wb") as f:
                f.write(b"\x01" * n)
            with self.assertRaises(mr.SeedError, msg=str(n)):
                mr.read_seed(p)

    def test_valid_seed_is_read(self):
        p = self.path("ok.bin")
        with open(p, "wb") as f:
            f.write(FAKE_SEED)
        self.assertEqual(mr.read_seed(p), FAKE_SEED)

    def test_init_seed_creates_once(self):
        p = self.path("new.bin")
        rc, text = _capture(mr.init_seed, p)
        self.assertEqual(rc, 0)
        with open(p, "rb") as f:
            first = f.read()
        self.assertEqual(len(first), 32)
        self.assertNotIn(first.hex(), text)
        rc2, _ = _capture(mr.init_seed, p)
        self.assertEqual(rc2, 2)
        with open(p, "rb") as f:
            self.assertEqual(f.read(), first)       # not overwritten

    def test_init_seed_does_not_touch_existing_foreign_file(self):
        p = self.path("exist.bin")
        with open(p, "wb") as f:
            f.write(b"abc")
        rc, _ = _capture(mr.init_seed, p)
        self.assertEqual(rc, 2)
        with open(p, "rb") as f:
            self.assertEqual(f.read(), b"abc")

    def test_init_seed_no_directory(self):
        rc, _ = _capture(mr.init_seed, os.path.join(self.tmp, "no", "s.bin"))
        self.assertEqual(rc, 2)

    def _args(self, seed_file, init=False):
        return types.SimpleNamespace(seed_file=seed_file, init_seed=init, variant="plain",
                                     runs=1, out="")

    def test_driver_main_no_file_refusal(self):
        with mock.patch.object(tor_bridges, "bridge_config") as bc:
            rc, _ = _capture(mr.driver_main, self._args(self.path("no.bin")))
        self.assertEqual(rc, 2)
        bc.assert_not_called()

    def test_driver_main_file_not_32_bytes_refusal(self):
        p = self.path("short.bin")
        with open(p, "wb") as f:
            f.write(b"\x00" * 16)
        rc, _ = _capture(mr.driver_main, self._args(p))
        self.assertEqual(rc, 2)

    def test_driver_main_init_seed_repeat_refusal(self):
        p = self.path("i.bin")
        self.assertEqual(_capture(mr.driver_main, self._args(p, True))[0], 0)
        with open(p, "rb") as f:
            first = f.read()
        self.assertEqual(_capture(mr.driver_main, self._args(p, True))[0], 2)
        with open(p, "rb") as f:
            self.assertEqual(f.read(), first)


# --- bridge -------------------------------------------------------------------------

class BridgeCase(TmpDirCase):
    def test_without_bridge_code_2_before_tor_start(self):
        p = self.path("seed.bin")
        with open(p, "wb") as f:
            f.write(FAKE_SEED)
        args = types.SimpleNamespace(seed_file=p, init_seed=False, variant="both",
                                     runs=1, out="")
        with mock.patch.object(tor_bridges, "bridge_config", return_value=None), \
                mock.patch.object(mr.tor_control, "tor_version") as ver, \
                mock.patch.object(mr, "run_variant") as rv, \
                mock.patch.object(mr, "one_run") as orun, \
                mock.patch.object(mr, "NodeProc") as nproc, \
                mock.patch.object(mr.subprocess, "Popen") as popen, \
                mock.patch.object(mr.ot, "SocksTor") as socks, \
                mock.patch.object(mr.tor_control, "TorNode") as tnode:
            rc, text = _capture(mr.driver_main, args)
        self.assertEqual(rc, 2)
        for m in (ver, rv, orun, nproc, popen, socks, tnode):
            m.assert_not_called()
        self.assertIn("no bridge set", text)

    def test_bridge_read_error_code_2(self):
        p = self.path("seed.bin")
        with open(p, "wb") as f:
            f.write(FAKE_SEED)
        args = types.SimpleNamespace(seed_file=p, init_seed=False, variant="plain",
                                     runs=1, out="")
        with mock.patch.object(tor_bridges, "bridge_config", side_effect=ValueError(FAKE_BRIDGE_LINE)), \
                mock.patch.object(mr, "run_variant") as rv:
            rc, text = _capture(mr.driver_main, args)
        self.assertEqual(rc, 2)
        rv.assert_not_called()
        self.assertNotIn("192.0.2.1", text)         # only the type of the exception


# --- send_hsfetch and one_run -------------------------------------------------------

class FakeNodeProc:
    addrs = []
    created = 0
    fail_idx = ()      # the numbers of the processes whose wait_ready fails (the stand did not answer)

    exc = {}           # the number of the process -> the exception of wait_ready (instead of the default StandError)
    attrs = {}         # the number of the process -> the fields, as those of a real NodeProc (error_type, eof, hsdesc...)

    def __init__(self, seed_file, workdir, tag):
        self.idx = FakeNodeProc.created
        FakeNodeProc.created += 1
        # the fields of the real NodeProc
        self.hsdesc = []
        self.hsdesc_na = False
        self.error_type = None
        self.eof = False
        self.proc = types.SimpleNamespace(poll=lambda: None)
        for k, v in FakeNodeProc.attrs.get(self.idx, {}).items():
            setattr(self, k, v)

    def wait_ready(self, timeout):
        if self.idx in FakeNodeProc.exc:
            raise FakeNodeProc.exc[self.idx]
        if self.idx in FakeNodeProc.fail_idx:
            raise mr.StandError("fictitious bench failure")
        return FakeNodeProc.addrs[self.idx % len(FakeNodeProc.addrs)]

    def stop(self, timeout=0):
        return True


class FakeSocks:
    def __init__(self, **kw):
        pass

    def start(self):
        pass

    def sender(self, timeout=None):
        return object()

    def stop(self):
        pass


class SendHsfetchCase(unittest.TestCase):
    def test_250_ok_only_on_ok(self):
        ctl = mock.Mock()
        ctl.msg.return_value.is_ok.return_value = True
        self.assertEqual(mr.send_hsfetch(types.SimpleNamespace(_ctl=ctl), FAKE_ADDR), "250 OK")
        ctl.msg.assert_called_once_with("HSFETCH " + FAKE_ADDR)
        ctl.msg.return_value.is_ok.return_value = False
        self.assertEqual(mr.send_hsfetch(types.SimpleNamespace(_ctl=ctl), FAKE_ADDR),
                         "controller refusal")

    def test_no_control_and_exception(self):
        self.assertEqual(mr.send_hsfetch(types.SimpleNamespace(), FAKE_ADDR),
                         "no control port")
        ctl = mock.Mock()
        ctl.msg.side_effect = RuntimeError(FAKE_ADDR)
        r = mr.send_hsfetch(types.SimpleNamespace(_ctl=ctl), FAKE_ADDR)
        self.assertEqual(r, "exception RuntimeError")
        self.assertNotIn(FAKE_ADDR, r)


class OneRunCase(TmpDirCase):
    """Items 5 and 7: one_run with all the external parts replaced by stubs."""

    UP = 100.0

    def setUp(self):
        super().setUp()
        self.seed = self.path("seed.bin")
        with open(self.seed, "wb") as f:
            f.write(FAKE_SEED)
        FakeNodeProc.addrs = [FAKE_ADDR, FAKE_ADDR]
        FakeNodeProc.created = 0
        FakeNodeProc.fail_idx = ()
        self.addCleanup(setattr, FakeNodeProc, "fail_idx", ())
        self.fired = threading.Event()
        self.hs_calls = []

    def run_one(self, variant, up, n_fail, hs_result="250 OK", control=(True, 1),
                wait_fire=False, pre_done=False, hs_delay=None, in_flight=0):
        fired = self.fired
        hs_calls = self.hs_calls
        up_, nf, wf, pd, inf = up, n_fail, wait_fire, pre_done, in_flight

        class FakeProber:
            def __init__(s, sender, host, t_restart, tl=None):
                s.t_restart = t_restart
                s.done = threading.Event()
                s.in_flight = None
                if pd:
                    s.done.set()

            def run(s):
                if wf:
                    fired.wait(5)
                elif pd:
                    threading.Event().wait(0.3)   # let the HSFETCH timer fire
                s.in_flight = inf
                return (None if up_ is None else s.t_restart + up_), nf

        def fake_hs(client, addr):
            hs_calls.append(addr)
            fired.set()
            return hs_result

        patches = [
            mock.patch.object(mr, "NodeProc", FakeNodeProc),
            mock.patch.object(mr.ot, "SocksTor", FakeSocks),
            mock.patch.object(mr.ot, "_onion_host", lambda a: a.encode() + b".onion"),
            mock.patch.object(mr, "control_probe", return_value=control),
            mock.patch.object(mr, "ParallelProber", FakeProber),
            mock.patch.object(mr, "send_hsfetch", fake_hs),
        ]
        if hs_delay is not None:
            patches.append(mock.patch.object(mr, "HSFETCH_DELAY_S", hs_delay))
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        return mr.one_run(variant, self.seed, self.tmp, "t")

    def test_t_up_n_fail_and_outcome_OK(self):
        r = self.run_one("plain", 37.5, 7)
        self.assertEqual(r["outcome"], mr.OK)
        self.assertAlmostEqual(r["t_up"], 37.5, places=3)
        self.assertEqual(r["n_fail"], 7)
        self.assertEqual(self.hs_calls, [])
        self.assertIsNone(r["t_up_after_hsfetch"])

    def test_timeout_without_success(self):
        r = self.run_one("plain", None, 180)
        self.assertEqual(r["outcome"], mr.TIMEOUT)
        self.assertIsNone(r["t_up"])
        self.assertEqual(r["n_fail"], 180)

    def test_address_mismatch_INVALID(self):
        FakeNodeProc.addrs = [FAKE_ADDR, FAKE_ADDR2]
        r = self.run_one("plain", 10.0, 1)
        self.assertEqual(r["outcome"], mr.INVALID)
        self.assertIsNone(r["t_up"])
        self.assertNotIn(FAKE_ADDR, r["reason"])
        self.assertNotIn(FAKE_ADDR2, r["reason"])

    def test_control_failed_INVALID(self):
        r = self.run_one("plain", 10.0, 1, control=(False, 30))
        self.assertEqual(r["outcome"], mr.INVALID)
        self.assertIn("control", r["reason"])

    def test_hsfetch_early_success_not_sent(self):
        r = self.run_one("hsfetch", 20.0, 3)          # the real delay of 60 s, the timer is cancelled
        self.assertEqual(self.hs_calls, [])
        self.assertEqual(r["hsfetch"], "not sent")
        self.assertEqual(r["outcome"], mr.OK)
        self.assertIsNone(r["t_up_after_hsfetch"])

    def test_hsfetch_success_already_present_at_send(self):
        r = self.run_one("hsfetch", 20.0, 3, pre_done=True, hs_delay=0.05)
        self.assertEqual(self.hs_calls, [])
        self.assertEqual(r["hsfetch"], "not sent: the measurement finished before 60 s")
        self.assertNotIn("success earlier", r["hsfetch"])
        self.assertIsNone(r["t_up_after_hsfetch"])

    def test_in_flight_passed_to_result(self):
        r = self.run_one("plain", 37.5, 7, in_flight=3)
        self.assertEqual((r["n_fail"], r["in_flight"]), (7, 3))
        r = self.run_one("plain", None, 168, in_flight=12)
        self.assertEqual((r["outcome"], r["n_fail"], r["in_flight"]), (mr.TIMEOUT, 168, 12))

    def _stand_run(self):
        """run_variant with the real one_run; the HSFETCH timer is replaced by a write, the text of the outcome
        is taken from the dictionary of the result of the run (it is closed in do_hsfetch)."""
        FakeNodeProc.addrs = [FAKE_ADDR]
        FakeNodeProc.fail_idx = (1, 3)       # the second process B of each attempt does not answer
        timers = []

        class FakeTimer:
            def __init__(s, delay, fn):
                s.fn = fn
                timers.append(s)

            daemon = True

            def start(s):
                pass

            def cancel(s):
                pass

        class FakeProber:
            def __init__(s, sender, host, t_restart, tl=None):
                s.done = threading.Event()
                s.in_flight = None

            def run(s):
                self.assertTrue(s.done.wait(5))      # ready_waiter reported an error
                timers[-1].fn()                       # the HSFETCH timer fired
                return None, 0

        patches = [
            mock.patch.object(mr, "NodeProc", FakeNodeProc),
            mock.patch.object(mr.ot, "SocksTor", FakeSocks),
            mock.patch.object(mr.ot, "_onion_host", lambda a: a.encode() + b".onion"),
            mock.patch.object(mr, "control_probe", return_value=(True, 1)),
            mock.patch.object(mr, "ParallelProber", FakeProber),
            mock.patch.object(mr, "send_hsfetch",
                              lambda c, a: self.hs_calls.append(a) or "250 OK"),
            mock.patch.object(mr.threading, "Timer", FakeTimer),
            mock.patch.object(mr, "time", types.SimpleNamespace(
                monotonic=mr.time.monotonic, sleep=lambda s: None)),   # the pauses between runs
            mock.patch.object(mr, "rows_total", [0]),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        args = types.SimpleNamespace(seed_file=self.seed, runs=1)
        rows = mr.run_variant("hsfetch", args, self.tmp, lambda *a, **k: None)
        texts = [inspect.getclosurevars(t.fn).nonlocals["res"]["hsfetch"] for t in timers]
        return rows, texts

    def test_hsfetch_bench_no_reply_text_and_outcome_STAND(self):
        rows, texts = self._stand_run()
        self.assertEqual([r["outcome"] for r in rows], [mr.STAND, mr.STAND])   # the attempt and the repeat
        self.assertEqual(texts, ["not sent: the bench did not respond"] * 2)
        self.assertEqual([r["hsfetch"] for r in rows], ["not sent: the bench did not respond"] * 2)
        self.assertEqual(self.hs_calls, [])                  # HSFETCH was not sent to the stand

    def test_hsfetch_250_ok_counts_t_up_after(self):
        r = self.run_one("hsfetch", self.UP, 5, wait_fire=True, hs_delay=0.05)
        self.assertEqual(self.hs_calls, [FAKE_ADDR])
        self.assertEqual(r["hsfetch"], "250 OK")
        self.assertAlmostEqual(r["t_up_after_hsfetch"], self.UP - 0.05, places=2)

    def test_hsfetch_controller_refusal_t_up_after_not_counted(self):
        r = self.run_one("hsfetch", self.UP, 5, hs_result="controller refusal",
                         wait_fire=True, hs_delay=0.05)
        self.assertEqual(r["hsfetch"], "controller refusal")
        self.assertEqual(r["outcome"], mr.OK)
        self.assertIsNone(r["t_up_after_hsfetch"])

    def test_plain_does_not_send_hsfetch(self):
        r = self.run_one("plain", self.UP, 5, hs_delay=0.05)
        self.assertEqual(self.hs_calls, [])
        self.assertEqual(r["hsfetch"], "")

    def test_scenario_constants(self):
        self.assertEqual((mr.PROBE_STEP_S, mr.PROBE_TIMEOUT_S, mr.PROBE_WINDOW_S), (5, 60, 900))
        self.assertEqual((mr.CONTROL_STEP_S, mr.CONTROL_WINDOW_S), (10, 300))
        self.assertEqual(mr.HSFETCH_DELAY_S, 60)
        self.assertGreaterEqual(mr.PAUSE_BETWEEN_RUNS_S, 120)


# --- the text of HSFETCH for the outcome STAND ---------------------------------------------------

class StandHsfetchCase(TmpDirCase):
    """run_variant: the field hsfetch of the line STAND. Tor is not started: the external parts are replaced."""

    TEXT_NO_ANSWER = "not sent: the bench did not respond"
    TEXT_BEFORE = "not sent: failure before HSFETCH"

    def setUp(self):
        super().setUp()
        self.seed = self.path("seed.bin")
        with open(self.seed, "wb") as f:
            f.write(FAKE_SEED)
        FakeNodeProc.addrs = [FAKE_ADDR]
        FakeNodeProc.created = 0
        FakeNodeProc.fail_idx = ()
        self.addCleanup(setattr, FakeNodeProc, "fail_idx", ())
        for p in (mock.patch.object(mr, "time", types.SimpleNamespace(
                monotonic=mr.time.monotonic, sleep=lambda s: None)),   # the pauses between runs
                mock.patch.object(mr, "rows_total", [0])):
            p.start()
            self.addCleanup(p.stop)

    def run_variant(self, variant):
        args = types.SimpleNamespace(seed_file=self.seed, runs=1)
        return mr.run_variant(variant, args, self.tmp, lambda *a, **k: None)

    def test_StandError_with_partial_hsfetch_text_taken_from_exception(self):
        def boom(*a, **k):
            e = mr.StandError("fictitious failure")
            e.partial_hsfetch = self.TEXT_NO_ANSWER
            raise e
        with mock.patch.object(mr, "one_run", side_effect=boom):
            rows = self.run_variant("hsfetch")
        self.assertEqual([r["outcome"] for r in rows], [mr.STAND, mr.STAND])
        self.assertEqual([r["hsfetch"] for r in rows], [self.TEXT_NO_ANSWER] * 2)

    def test_StandError_without_partial_hsfetch_failure_before_HSFETCH(self):
        with mock.patch.object(mr, "one_run", side_effect=mr.StandError("x")):
            rows = self.run_variant("hsfetch")
        self.assertEqual([r["hsfetch"] for r in rows], [self.TEXT_BEFORE] * 2)

    def test_StandError_with_empty_partial_hsfetch_failure_before_HSFETCH(self):
        def boom(*a, **k):
            e = mr.StandError("x")
            e.partial_hsfetch = ""
            raise e
        with mock.patch.object(mr, "one_run", side_effect=boom):
            rows = self.run_variant("hsfetch")
        self.assertEqual([r["hsfetch"] for r in rows], [self.TEXT_BEFORE] * 2)

    def test_plain_hsfetch_empty(self):
        with mock.patch.object(mr, "one_run", side_effect=mr.StandError("x")):
            rows = self.run_variant("plain")
        self.assertEqual([r["outcome"] for r in rows], [mr.STAND, mr.STAND])
        self.assertEqual([r["hsfetch"] for r in rows], ["", ""])

    def test_unexpected_exception_hsfetch_text_before_and_after(self):
        with mock.patch.object(mr, "one_run", side_effect=RuntimeError(FAKE_ADDR)):
            rows = self.run_variant("hsfetch")
        self.assertEqual(rows[0]["outcome"], mr.STAND)
        self.assertEqual(rows[0]["hsfetch"], self.TEXT_BEFORE)
        self.assertNotIn(FAKE_ADDR, rows[0]["reason"])

        def boom(*a, **k):
            e = RuntimeError("x")
            e.partial_hsfetch = self.TEXT_NO_ANSWER
            raise e
        mr.rows_total[0] = 0
        with mock.patch.object(mr, "one_run", side_effect=boom):
            rows = self.run_variant("hsfetch")
        self.assertEqual(rows[0]["hsfetch"], self.TEXT_NO_ANSWER)

    def test_unexpected_exception_plain_hsfetch_empty(self):
        with mock.patch.object(mr, "one_run", side_effect=RuntimeError("x")):
            rows = self.run_variant("plain")
        self.assertEqual(rows[0]["hsfetch"], "")

    def test_stand_hsfetch_directly(self):
        e = mr.StandError("x")
        self.assertEqual(mr.stand_hsfetch("plain", e), "")
        self.assertEqual(mr.stand_hsfetch("hsfetch", e), self.TEXT_BEFORE)
        e.partial_hsfetch = self.TEXT_NO_ANSWER
        self.assertEqual(mr.stand_hsfetch("hsfetch", e), self.TEXT_NO_ANSWER)

    def _patch_one_run_parts(self, control=(True, 1)):
        for p in (mock.patch.object(mr, "NodeProc", FakeNodeProc),
                  mock.patch.object(mr.ot, "SocksTor", FakeSocks),
                  mock.patch.object(mr.ot, "_onion_host", lambda a: a.encode() + b".onion"),
                  mock.patch.object(mr, "control_probe", return_value=control)):
            p.start()
            self.addCleanup(p.stop)

    def test_real_one_run_bench_failure_before_HSFETCH(self):
        """The first process B does not answer: step 5 was not reached, partial_hsfetch is empty."""
        self._patch_one_run_parts()
        FakeNodeProc.fail_idx = (0, 1)
        rows = self.run_variant("hsfetch")
        self.assertEqual([r["outcome"] for r in rows], [mr.STAND, mr.STAND])
        self.assertEqual([r["hsfetch"] for r in rows], [self.TEXT_BEFORE] * 2)
        mr.rows_total[0] = 0
        FakeNodeProc.created = 0                 # again the first two processes do not answer
        rows = self.run_variant("plain")
        self.assertEqual([r["outcome"] for r in rows], [mr.STAND, mr.STAND])
        self.assertEqual([r["hsfetch"] for r in rows], ["", ""])

    def test_real_one_run_unexpected_exception_before_HSFETCH(self):
        self._patch_one_run_parts()
        with mock.patch.object(mr, "control_probe", side_effect=RuntimeError("x")):
            rows = self.run_variant("hsfetch")
        self.assertEqual(rows[0]["outcome"], mr.STAND)
        self.assertEqual(rows[0]["hsfetch"], self.TEXT_BEFORE)

    def test_real_one_run_failure_after_write_bench_no_reply(self):
        """The second process B does not answer; the HSFETCH timer managed to write the text before the failure."""
        self._patch_one_run_parts()
        FakeNodeProc.fail_idx = (1, 3)
        calls = []

        class FakeTimer:
            daemon = True

            def __init__(s, delay, fn):
                s.fn = fn

            def start(s):
                pass

            def cancel(s):
                pass

        class FakeProber:
            def __init__(s, sender, host, t_restart, tl=None):
                s.done = threading.Event()
                s.in_flight = None

            def run(s):
                s.done.wait(5)                  # ready_waiter reported an error
                timers[-1].fn()                 # the HSFETCH timer fired
                return None, 0

        timers = []
        orig_init = FakeTimer.__init__

        def init(s, delay, fn):
            orig_init(s, delay, fn)
            timers.append(s)
        FakeTimer.__init__ = init
        for p in (mock.patch.object(mr, "ParallelProber", FakeProber),
                  mock.patch.object(mr.threading, "Timer", FakeTimer),
                  mock.patch.object(mr, "send_hsfetch",
                                    lambda c, a: calls.append(a) or "250 OK")):
            p.start()
            self.addCleanup(p.stop)
        rows = self.run_variant("hsfetch")
        self.assertEqual([r["outcome"] for r in rows], [mr.STAND, mr.STAND])
        self.assertEqual([r["hsfetch"] for r in rows], [self.TEXT_NO_ANSWER] * 2)
        self.assertEqual(calls, [])


# --- the fingerprint of the bridge ------------------------------------------------------------------

FAKE_BRIDGES_VALUE = "fake-bridge-line"
EMPTY_SHA16 = hashlib.sha256(b"").hexdigest()[:16]


class FingerprintCase(TmpDirCase):
    def fp(self, value):
        with mock.patch.dict(os.environ, {tor_bridges.ENV_BRIDGES: value}):
            return mr.bridges_fingerprint()

    def test_first_16_chars_sha256_of_variable_value(self):
        expected = hashlib.sha256(FAKE_BRIDGES_VALUE.encode("utf-8")).hexdigest()[:16]
        self.assertEqual(self.fp(FAKE_BRIDGES_VALUE), expected)

    def test_without_strip_hash_of_raw_string_with_newline(self):
        raw = FAKE_BRIDGES_VALUE + "\n"
        with_nl = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        without_nl = hashlib.sha256(FAKE_BRIDGES_VALUE.encode("utf-8")).hexdigest()[:16]
        self.assertNotEqual(with_nl, without_nl)
        self.assertEqual(self.fp(raw), with_nl)
        self.assertNotEqual(self.fp(raw), without_nl)

    def test_fingerprint_does_not_depend_on_machine_variable(self):
        """The result depends only on the substituted value, not on what is set on the machine."""
        expected = hashlib.sha256(FAKE_BRIDGES_VALUE.encode("utf-8")).hexdigest()[:16]
        for machine_value in ("machine-value-1", "machine-value-2"):
            with mock.patch.dict(os.environ, {tor_bridges.ENV_BRIDGES: machine_value}):
                self.assertEqual(self.fp(FAKE_BRIDGES_VALUE), expected)

    def test_lowercase_length_16_only_hex(self):
        for value in (FAKE_BRIDGES_VALUE, "x", FAKE_BRIDGE_LINE, "another-value"):
            result = self.fp(value)
            self.assertEqual(result, result.lower(), value)
            self.assertEqual(len(result), 16, value)
            self.assertIsNotNone(re.fullmatch(r"[0-9a-f]{16}", result), value)

    def test_lowercase_on_value_with_letters_in_hash(self):
        """The hash of the fictitious value contains the letters a-f, otherwise the check of the case would be empty."""
        full = hashlib.sha256(FAKE_BRIDGES_VALUE.encode("utf-8")).hexdigest()[:16]
        self.assertIsNotNone(re.search(r"[a-f]", full))
        self.assertNotEqual(self.fp(FAKE_BRIDGES_VALUE), full.upper())

    def _args(self, seed_file, out=""):
        return types.SimpleNamespace(seed_file=seed_file, init_seed=False, variant="plain",
                                     runs=1, out=out)

    def _seed(self):
        p = self.path("seed.bin")
        with open(p, "wb") as f:
            f.write(FAKE_SEED)
        return p

    def test_without_variable_code_2_before_tor_and_no_empty_hash_string(self):
        env = {k: v for k, v in os.environ.items() if k != tor_bridges.ENV_BRIDGES}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(mr.tor_control, "tor_version") as ver, \
                mock.patch.object(mr, "run_variant") as rv, \
                mock.patch.object(mr, "one_run") as orun, \
                mock.patch.object(mr, "NodeProc") as nproc, \
                mock.patch.object(mr.subprocess, "Popen") as popen, \
                mock.patch.object(mr.ot, "SocksTor") as socks, \
                mock.patch.object(mr.tor_control, "TorNode") as tnode:
            self.assertNotIn(tor_bridges.ENV_BRIDGES, os.environ)
            rc, text = _capture(mr.driver_main, self._args(self._seed()))   # the real bridge_config
        self.assertEqual(rc, 2)
        for m in (ver, rv, orun, nproc, popen, socks, tnode):
            m.assert_not_called()
        self.assertNotIn("fingerprint of the bridge", text)
        self.assertNotIn(EMPTY_SHA16, text.lower())
        self.assertIn("no bridge set", text)

    def test_empty_and_whitespace_variable_code_2_no_fingerprint(self):
        for value in ("", "   "):
            with mock.patch.dict(os.environ, {tor_bridges.ENV_BRIDGES: value}), \
                    mock.patch.object(mr.tor_control, "tor_version") as ver, \
                    mock.patch.object(mr, "run_variant") as rv:
                rc, text = _capture(mr.driver_main, self._args(self._seed()))
            self.assertEqual(rc, 2, repr(value))
            ver.assert_not_called()
            rv.assert_not_called()
            self.assertNotIn("fingerprint of the bridge", text)
            self.assertNotIn(EMPTY_SHA16, text.lower())

    def test_fingerprint_line_right_after_bridge_yes_without_variable_value(self):
        out_file = self.path("result.txt")
        cfg = types.SimpleNamespace(count=1)
        expected = hashlib.sha256(FAKE_BRIDGES_VALUE.encode("utf-8")).hexdigest()[:16]
        with mock.patch.dict(os.environ, {tor_bridges.ENV_BRIDGES: FAKE_BRIDGES_VALUE}), \
                mock.patch.object(tor_bridges, "bridge_config", return_value=cfg), \
                mock.patch.object(mr.tor_control, "tor_version", return_value=(0, 4, 8, 10)), \
                mock.patch.object(mr, "run_variant", return_value=[]):
            rc, text = _capture(mr.driver_main, self._args(self._seed(), out_file))
            fp = mr.bridges_fingerprint()
        self.assertEqual(rc, 0)
        with open(out_file, encoding="utf-8") as f:
            file_text = f.read()
        self.assertEqual(fp, expected)
        for t in (text, file_text):
            lines = t.splitlines()
            idx = [i for i, ln in enumerate(lines) if ln.startswith("bridge: yes")]
            self.assertEqual(len(idx), 1)
            self.assertEqual(lines[idx[0] + 1], "fingerprint of the bridge: " + expected)
            self.assertEqual(len([ln for ln in lines if ln.startswith("fingerprint of the bridge")]), 1)
            self.assertNotIn(FAKE_BRIDGES_VALUE, t)


class TimelineCase(unittest.TestCase):
    """the timeline of the control (--timeline). Without Tor."""

    def test_scale_lines_and_appending_with_header(self):
        tl = mr.Timeline(100.0)
        tl.ev("event", t_abs=102.5)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "t.txt")
        mr.write_timeline(path, "plain-1-1", tl)
        mr.write_timeline(path, "plain-1-2", tl)
        with open(path, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("== plain-1-1 ==", text)
        self.assertIn("== plain-1-2 ==", text)
        self.assertIn("    2.5 s  event", text)

    def test_scale_path_outside_repo_and_not_existing(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        new = os.path.join(d, "new.txt")
        self.assertTrue(mr.timeline_path_ok(new))
        self.assertFalse(mr.timeline_path_ok(os.path.join(mr.REPO_ROOT, "tools", "x.txt")))
        open(new, "w").close()
        self.assertFalse(mr.timeline_path_ok(new))

    def test_probe_outcome_labels(self):
        class OkSock:
            def close(self):
                pass

        class Sender:
            def __init__(self, exc=None):
                self.exc = exc

            def _socks_connect(self, host, port, deadline):
                if self.exc is not None:
                    raise self.exc
                return OkSock()

        self.assertEqual(mr.probe_outcome(Sender(), "h", mr.time.monotonic() + 60), (True, mr.OK))
        ok, label = mr.probe_outcome(Sender(ValueError("secret")), "h", mr.time.monotonic() + 60)
        self.assertEqual((ok, label), (False, "error type ValueError"))
        self.assertNotIn("secret", label)
        ok, label = mr.probe_outcome(Sender(OSError("x")), "h", mr.time.monotonic() - 1)
        self.assertEqual((ok, label), (False, mr.PROBE_LABEL_TIMEOUT))

    def test_run_without_option_file_not_created_with_option_written(self):
        seed_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, seed_dir, True)
        seed = os.path.join(seed_dir, "seed.bin")
        with open(seed, "wb") as f:
            f.write(b"\x01" * 32)

        class FailNode:
            def __init__(self, *a, **k):
                self.hsdesc = []
                self.hsdesc_na = True

            def wait_ready(self, timeout):
                raise mr.StandError("READY did not arrive within 1 s")

            def stop(self, timeout=0):
                return True

        out_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out_dir, True)
        tl_path = os.path.join(out_dir, "tl.txt")
        with mock.patch.object(mr, "NodeProc", FailNode):
            with self.assertRaises(mr.StandError):
                mr.one_run("plain", seed, out_dir, "plain-1-1")
            self.assertFalse(os.path.exists(tl_path))
            with self.assertRaises(mr.StandError):
                mr.one_run("plain", seed, out_dir, "plain-1-1", tl_path)
        with open(tl_path, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("== plain-1-1 ==", text)
        self.assertIn("B: process started", text)
        self.assertIn("B: READY not received (StandError)", text)
        self.assertIn("result: exception", text)
        self.assertNotIn(seed.replace("\\", "/"), text)
        self.assertNotIn(os.path.basename(seed), text)


class OneRunTimelineCase(TmpDirCase):
    """the timeline of the probes after the restart in one_run. Without Tor, on fictitious clocks;
    the threads run synchronously, a probe moves the clock by its duration."""

    SECRET = "secret-" + FAKE_ADDR + "-" + FAKE_SEED_HEX + "-" + FAKE_BRIDGES_VALUE

    def setUp(self):
        super().setUp()
        self.seed = self.path("seed.bin")
        with open(self.seed, "wb") as f:
            f.write(FAKE_SEED)
        FakeNodeProc.addrs = [FAKE_ADDR]
        FakeNodeProc.created = 0
        FakeNodeProc.fail_idx = ()
        self.addCleanup(setattr, FakeNodeProc, "fail_idx", ())
        self.clock = FakeClock()
        self.tl_path = self.path("tl.txt")

    def run_one(self, plan, timeline=True, socks=FakeSocks, prober=None, real_probe=False):
        """plan(n) -> (duration, ok) for the probe with number n (from 1). real_probe: the real
        probe_outcome over the sender from socks; otherwise probe_outcome is replaced by a stub."""
        clock = self.clock
        calls = [0]
        thr = FakeThreadingModule(clock)
        thr.Thread.join = lambda s, timeout=None: None

        def outcome(sender, host, deadline):
            calls[0] += 1
            dur, ok = plan(calls[0])
            clock.t += dur
            return (True, mr.OK) if ok else (False, mr.PROBE_LABEL_TIMEOUT)

        patches = [
            mock.patch.object(mr, "NodeProc", FakeNodeProc),
            mock.patch.object(mr.ot, "SocksTor", socks),
            mock.patch.object(mr.ot, "_onion_host", lambda a: a.encode() + b".onion"),
            mock.patch.object(mr, "control_probe", return_value=(True, 1)),
            mock.patch.object(mr, "time", types.SimpleNamespace(
                monotonic=clock.monotonic, sleep=clock.sleep)),
            mock.patch.object(mr, "threading", thr),
            mock.patch.dict(os.environ, {tor_bridges.ENV_BRIDGES: FAKE_BRIDGES_VALUE}),
        ]
        if not real_probe:
            patches.append(mock.patch.object(mr, "probe_outcome", outcome))
        if prober is not None:
            patches.append(mock.patch.object(mr, "ParallelProber", prober))
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        r = mr.one_run("plain", self.seed, self.tmp, "plain-1-1",
                       self.tl_path if timeline else None)
        text = ""
        if os.path.exists(self.tl_path):
            with open(self.tl_path, encoding="utf-8") as f:
                text = f.read()
        return r, text

    @staticmethod
    def ok_on_2(n):
        return (3.0, False) if n == 1 else (2.0, True)

    def test_probe_rows_after_restart_in_scale(self):
        r, text = self.run_one(self.ok_on_2)
        self.assertIn("probe after restart 1: duration 3.0 s, outcome: timeout", text)
        self.assertIn("probe after restart 2: duration 2.0 s, outcome: OK", text)
        # the start: probe 1 — 0.0 s, probe 2 — 5.0 s from the start of the run
        self.assertRegex(text, r"\s0\.0 s  probe after restart 1:")
        self.assertRegex(text, r"\s5\.0 s  probe after restart 2:")

    def test_first_ok_and_result_with_T_up_match_outcome(self):
        r, text = self.run_one(self.ok_on_2)
        self.assertEqual(r["outcome"], mr.OK)
        self.assertAlmostEqual(r["t_up"], 7.0, places=3)      # t_first_ok - t_restart
        tup = "%.1f" % r["t_up"]
        self.assertIn("first OK after restart (T_up %s s, in flight 0)" % tup, text)
        self.assertIn("result: OK, T_up %s s" % tup, text)

    def test_failure_result_without_T_up(self):
        r, text = self.run_one(lambda n: (0.0, False))
        self.assertEqual(r["outcome"], mr.TIMEOUT)
        self.assertIsNone(r["t_up"])
        self.assertIn("result: %s" % mr.TIMEOUT, text)
        self.assertNotIn("result: OK", text)
        self.assertNotIn("first OK", text)
        self.assertNotIn("T_up", text)
        self.assertIn("probe after restart 180: duration 0.0 s, outcome: timeout", text)

    def test_address_seed_bridges_and_exception_text_not_in_scale(self):
        secret = self.SECRET
        calls = [0]

        class Conn:
            def close(s):
                pass

        class Sender:
            def _socks_connect(s, host, port, deadline):
                calls[0] += 1
                if calls[0] == 1:
                    raise RuntimeError(secret)       # the text of the exception with fictitious secrets
                return Conn()

        class SecretSocks(FakeSocks):
            def sender(s, timeout=None):
                return Sender()

        r, text = self.run_one(None, socks=SecretSocks, real_probe=True)
        self.assertEqual(r["outcome"], mr.OK)
        self.assertIn("probe after restart 1: duration 0.0 s, outcome: error type RuntimeError", text)
        for bad in (secret, "secret-", FAKE_ADDR, FAKE_SEED_HEX, FAKE_BRIDGES_VALUE, "onion"):
            self.assertNotIn(bad, text)

    def test_without_timeline_file_not_created_result_unchanged(self):
        r1, text = self.run_one(self.ok_on_2, timeline=False)
        self.assertEqual(text, "")
        self.assertFalse(os.path.exists(self.tl_path))
        self.assertEqual(os.listdir(self.tmp), ["seed.bin"])
        self.assertEqual((r1["outcome"], r1["n_fail"], r1["in_flight"]), (mr.OK, 1, 0))
        self.assertAlmostEqual(r1["t_up"], 7.0, places=3)

    def test_probe_without_line_at_stop_A_marked_and_scale_closed_before_stop(self):
        order = []

        class LateProber(mr.ParallelProber):
            def _one(s, num=None):
                if num == 1:
                    return                      # a probe "still running" when A is stopped
                super()._one(num)

            def close_log(s):
                order.append("close_log")
                return super().close_log()

        class StopSocks(FakeSocks):
            def stop(s):
                order.append("client.stop")

        r, text = self.run_one(lambda n: (2.0, True), socks=StopSocks, prober=LateProber)
        self.assertEqual(r["outcome"], mr.OK)
        self.assertIn("probes after restart without a line on the scale (still running at the stop of A): 1", text)
        self.assertEqual(order, ["close_log", "client.stop"])

    # --- the HS_DESC events of the client on the scale ---------------------------------

    def client_socks(self, events=(), ctl_mode="ok", late=(), listen_exc=None):
        """A stub of the client with a control channel. events — the events that arrive after the subscription
        (when the sender is issued, the clock moves 1.5 s before each); late — after close() of the
        scale (in client.stop()). ctl_mode: ok | none | absent."""
        clock = self.clock
        st = {"listeners": [], "removed": [], "ctl": None}

        class Ctl:
            def add_event_listener(c, fn, *types):
                if listen_exc is not None:
                    raise listen_exc
                st["listeners"].append(fn)

            def remove_event_listener(c, fn):
                st["removed"].append(fn)
                if fn in st["listeners"]:
                    st["listeners"].remove(fn)

        def fire(evs):
            for ev in evs:
                clock.t += 1.5
                for fn in list(st["listeners"]):
                    fn(ev)

        class CSocks(FakeSocks):
            def __init__(s, **kw):
                if ctl_mode == "ok":
                    s._ctl = st["ctl"] = Ctl()
                elif ctl_mode == "none":
                    s._ctl = None

            def sender(s, timeout=None):
                fire(events)
                return object()

            def stop(s):
                fire(late)

        CSocks.state = st
        return CSocks

    @staticmethod
    def ev(action, reason=None, **extra):
        return types.SimpleNamespace(action=action, reason=reason, **extra)

    def test_120_client_rows_order_and_arrival_time(self):
        socks = self.client_socks([self.ev("REQUESTED"), self.ev("RECEIVED"),
                                   self.ev("FAILED", "NOT_FOUND")])
        r, text = self.run_one(lambda n: (2.0, True), socks=socks)
        self.assertEqual(r["outcome"], mr.OK)
        lines = text.splitlines()
        want = ["client HS_DESC REQUESTED", "client HS_DESC RECEIVED",
                "client HS_DESC FAILED, reason NOT_FOUND"]
        pos = []
        for w in want:
            hit = [i for i, ln in enumerate(lines) if ln.endswith("  " + w)]
            self.assertEqual(len(hit), 1, w)
            pos.append(hit[0])
        self.assertEqual(pos, sorted(pos))
        # the time of arrival: the events 1.5 s apart (the clock of the stub)
        self.assertRegex(lines[pos[0]], r"1\.5 s  client HS_DESC REQUESTED$")
        self.assertRegex(lines[pos[1]], r"3\.0 s  client HS_DESC RECEIVED$")
        self.assertRegex(lines[pos[2]], r"4\.5 s  client HS_DESC FAILED")
        self.assertNotIn("not visible", text)

    def test_120_without_reason_no_word_reason(self):
        socks = self.client_socks([self.ev("CREATED"), self.ev("REQUESTED", ""),
                                   types.SimpleNamespace(action="RECEIVED")])
        r, text = self.run_one(lambda n: (2.0, True), socks=socks)
        for a in ("CREATED", "REQUESTED", "RECEIVED"):
            self.assertRegex(text, r"client HS_DESC %s\n" % a)
        self.assertNotIn("reason", text)

    def test_120_hsdir_address_and_description_not_in_scale(self):
        secret = self.SECRET
        evs = [self.ev("REQUESTED", None, address=FAKE_ADDR, hsdir="HSDIR-" + secret,
                       descriptor="DESC-" + secret, directory_fingerprint="FP" + secret),
               self.ev("FAILED", "NOT_FOUND", address=FAKE_ADDR, hsdir="HSDIR-" + secret,
                       descriptor="DESC-" + secret)]
        r, text = self.run_one(lambda n: (2.0, True), socks=self.client_socks(evs))
        self.assertIn("client HS_DESC REQUESTED", text)
        self.assertIn("client HS_DESC FAILED, reason NOT_FOUND", text)
        self.assert_clean(text)
        for bad in ("HSDIR", "DESC-", "FP", "secret"):
            self.assertNotIn(bad, text)

    def test_120_invalid_characters_action_and_reason(self):
        evs = [self.ev("RE/QU:EST ED!" + FAKE_ADDR[:3], "NOT FOUND;" + "x" * 100),
               self.ev("###", "$$$")]
        r, text = self.run_one(lambda n: (2.0, True), socks=self.client_socks(evs))
        lines = [ln for ln in text.splitlines() if "client HS_DESC" in ln]
        self.assertEqual(len(lines), 2)
        for ln in lines:
            for ch in "/:!;$#":
                self.assertNotIn(ch, ln)
        self.assertTrue(lines[0].endswith("client HS_DESC REQUESTED%s, reason NOTFOUND%s"
                                          % (FAKE_ADDR[:3], "x" * 30)))   # the truncation to 40 characters goes before the selection
        self.assertTrue(lines[1].endswith("client HS_DESC ?, reason ?"))
        # a direct check of _safe_token
        self.assertEqual(mr._safe_token("a/b:c d!"), "abcd")
        self.assertEqual(mr._safe_token("A" * 100), "A" * 40)
        self.assertEqual(mr._safe_token("!!!"), "?")
        self.assertEqual(mr._safe_token("OK_1"), "OK_1")
        self.assertLessEqual(len(mr._safe_token("x" * 1000)), 40)

    def test_120_no_control_channel_one_line_not_visible(self):
        for mode in ("none", "absent"):
            with self.subTest(mode=mode):
                if os.path.exists(self.tl_path):
                    os.remove(self.tl_path)
                FakeNodeProc.created = 0
                r, text = self.run_one(lambda n: (2.0, True), socks=self.client_socks(ctl_mode=mode))
                self.assertEqual(r["outcome"], mr.OK)
                self.assertEqual(text.count("HS_DESC of the client not visible"), 1)
                self.assertNotIn("client HS_DESC", text)

    def test_120_subscription_fails_one_line_not_visible(self):
        socks = self.client_socks(listen_exc=RuntimeError(self.SECRET))
        r, text = self.run_one(lambda n: (2.0, True), socks=socks)
        self.assertEqual(r["outcome"], mr.OK)
        self.assertEqual(text.count("HS_DESC of the client not visible"), 1)
        self.assert_clean(text)

    def test_120_events_after_close_not_in_scale(self):
        socks = self.client_socks([self.ev("REQUESTED")], late=[self.ev("RECEIVED"),
                                                                self.ev("FAILED", "X")])
        r, text = self.run_one(lambda n: (2.0, True), socks=socks)
        self.assertEqual(r["outcome"], mr.OK)
        self.assertIn("client HS_DESC REQUESTED", text)
        self.assertNotIn("RECEIVED", text)
        self.assertNotIn("FAILED", text)
        # the unsubscription was done before client.stop(), so late events do not arrive at all
        self.assertEqual(len(socks.state["removed"]), 2)   # HS_DESC and (since) CIRC

    def test_120_ClientHsWatch_closed_event_ignored_and_unsubscribe_error_suppressed(self):
        tl = mr.Timeline(0.0)
        w = mr.ClientHsWatch(tl)

        class BadCtl:
            def add_event_listener(c, fn, *t):
                pass

            def remove_event_listener(c, fn):
                raise RuntimeError("boom")

        self.assertTrue(w.attach(types.SimpleNamespace(_ctl=BadCtl())))
        w.close()                                   # there is no exception
        w._on_event(self.ev("REQUESTED"))
        self.assertEqual(tl.lines, [])
        self.assertEqual(w.n_events, 0)

    def test_120_without_timeline_file_not_created_result_unchanged(self):
        socks = self.client_socks([self.ev("REQUESTED"), self.ev("FAILED", "NOT_FOUND")])
        r1, text = self.run_one(self.ok_on_2, timeline=False, socks=socks)
        self.assertEqual(text, "")
        self.assertFalse(os.path.exists(self.tl_path))
        self.assertEqual(os.listdir(self.tmp), ["seed.bin"])
        self.assertEqual((r1["outcome"], r1["n_fail"], r1["in_flight"]), (mr.OK, 1, 0))

    def test_121_one_run_order_attach_CIRC_after_HS_and_close_CIRC_before_stop(self):
        order = []

        class Ctl:
            def add_event_listener(c, fn, *types):
                order.append("add:" + str(types[0]))

            def remove_event_listener(c, fn):
                order.append("remove:" + fn.__self__.__class__.__name__)

        class OSocks(FakeSocks):
            def __init__(s, **kw):
                s._ctl = Ctl()

            def stop(s):
                order.append("client.stop")

        r, text = self.run_one(lambda n: (2.0, True), socks=OSocks)
        self.assertEqual(r["outcome"], mr.OK)
        adds = [o for o in order if o.startswith("add:")]
        self.assertEqual(len(adds), 2)
        self.assertIn("HS_DESC", adds[0])
        self.assertIn("CIRC", adds[1])
        self.assertEqual(order[:2], adds)
        i_circ = order.index("remove:ClientCircWatch")
        i_hs = order.index("remove:ClientHsWatch")
        i_stop = order.index("client.stop")
        self.assertLess(i_circ, i_stop)
        self.assertLess(i_hs, i_stop)

    # --- the lines of the new process B after the restart ----------------------

    def new_b(self, exc=None, attrs=None, timeline=True, expect=None):
        """A run with the setting of the second process B (number 1). Returns (the exception|None, the text)."""
        self.addCleanup(setattr, FakeNodeProc, "exc", {})
        self.addCleanup(setattr, FakeNodeProc, "attrs", {})
        FakeNodeProc.exc = {1: exc} if exc is not None else {}
        FakeNodeProc.attrs = {1: attrs} if attrs else {}
        raised = None
        try:
            self.run_one(lambda n: (2.0, True), timeline=timeline)
        except Exception as e:  # noqa: BLE001
            raised = e
        text = ""
        if os.path.exists(self.tl_path):
            with open(self.tl_path, encoding="utf-8") as f:
                text = f.read()
        return raised, text

    def assert_clean(self, text):
        for bad in (self.SECRET, "secret-", FAKE_ADDR, FAKE_SEED_HEX, FAKE_BRIDGES_VALUE, "onion"):
            self.assertNotIn(bad, text)

    def test_119_start_READY_and_HS_DESC_count_row_order(self):
        t0 = 1000.0
        raised, text = self.new_b(attrs={"hsdesc": [t0 + 12.0, t0 + 30.0]})
        self.assertIsNone(raised)
        lines = text.splitlines()
        want = ["B after restart: process started",
                "B after restart: READY (address published)",
                "HS_DESC UPLOADED of the new B: count 2, first at 12.0 s"]
        pos = []
        for w in want:
            hit = [i for i, ln in enumerate(lines) if ln.endswith("  " + w)]
            self.assertEqual(len(hit), 1, w)
            pos.append(hit[0])
        itog = [i for i, ln in enumerate(lines) if "result:" in ln]
        self.assertEqual(len(itog), 1)
        self.assertEqual(pos, sorted(pos))
        self.assertLess(pos[-1], itog[0])
        self.assertNotIn("finished before READY", text)
        self.assert_clean(text)

    def test_119_HS_DESC_count_0_and_not_visible(self):
        raised, text = self.new_b()
        self.assertIsNone(raised)
        self.assertIn("HS_DESC UPLOADED of the new B: count 0", text)
        self.assertNotIn("of the new B: not visible", text)
        os.remove(self.tl_path)
        FakeNodeProc.created = 0
        raised, text = self.new_b(attrs={"hsdesc_na": True})
        self.assertIn("HS_DESC UPLOADED of the new B: not visible", text)
        self.assertNotIn("of the new B: count", text)

    def test_119_READY_timeout(self):
        exc = mr.StandError("READY did not arrive within %d s" % mr.READY_TIMEOUT_S)
        raised, text = self.new_b(exc=exc)
        self.assertIsInstance(raised, mr.StandError)
        self.assertIn("B after restart: READY did not arrive within %d s" % mr.READY_TIMEOUT_S, text)
        self.assertNotIn("finished before READY", text)
        self.assertNotIn("after restart: READY (address published)", text)
        self.assertIn("HS_DESC UPLOADED of the new B: count 0", text)

    def test_119_other_READY_error_type_only(self):
        raised, text = self.new_b(exc=ValueError(self.SECRET))
        self.assertIsInstance(raised, mr.StandError)
        self.assertIn("B after restart: READY not received (ValueError)", text)
        self.assertNotIn("finished before READY", text)
        self.assert_clean(text)

    def test_119_StandError_with_other_text_does_not_output_text(self):
        raised, text = self.new_b(exc=mr.StandError(self.SECRET))
        self.assertIn("B after restart: READY not received (StandError)", text)
        self.assert_clean(text)

    def test_119_finished_before_READY_node_type_and_exit_code(self):
        attrs = {"error_type": "OSError", "eof": True,
                 "proc": types.SimpleNamespace(poll=lambda: 3)}
        raised, text = self.new_b(exc=mr.StandError(self.SECRET), attrs=attrs)
        self.assertIn("B after restart: finished before READY, error type OSError, "
                      "exit code 3", text)
        self.assertNotIn("READY not received", text)
        self.assertEqual(text.count("finished before READY"), 1)
        self.assert_clean(text)

    def test_119_finished_before_READY_code_unknown_stream_end_without_ERROR(self):
        raised, text = self.new_b(exc=mr.StandError(self.SECRET), attrs={"eof": True})
        self.assertIn("B after restart: finished before READY, error type StandError, "
                      "exit code unknown", text)
        self.assert_clean(text)

    def test_119_ERROR_seed_gives_SeedError_type(self):
        raised, text = self.new_b(exc=mr.SeedError(self.SECRET),
                                  attrs={"error_type": "seed", "eof": True,
                                         "proc": types.SimpleNamespace(poll=lambda: 2)})
        self.assertIsInstance(raised, mr.SeedError)
        self.assertIn("B after restart: finished before READY, error type SeedError, "
                      "exit code 2", text)
        self.assertNotIn("error type seed", text)
        self.assert_clean(text)

    def test_119_exit_code_zero_not_unknown(self):
        attrs = {"error_type": "X", "proc": types.SimpleNamespace(poll=lambda: 0)}
        raised, text = self.new_b(exc=mr.StandError("x"), attrs=attrs)
        self.assertIn("error type X, exit code 0", text)

    def test_119_log_new_node_READY_not_received_before_stop(self):
        tl = mr.Timeline(0.0)
        node2 = FakeNodeProc("s", "w", "t")
        with mock.patch.object(mr, "time", types.SimpleNamespace(monotonic=lambda: 5.0)):
            mr.log_new_node(tl, node2, {})
        self.assertEqual(len(tl.lines), 2)
        self.assertTrue(tl.lines[0].endswith("  B after restart: READY not received before the stop"))
        self.assertTrue(tl.lines[1].endswith("  HS_DESC UPLOADED of the new B: count 0"))

    def test_119_without_timeline_with_B_error_file_not_created(self):
        exc = mr.StandError("READY did not arrive within %d s" % mr.READY_TIMEOUT_S)
        raised, text = self.new_b(exc=exc, timeline=False)
        self.assertIsInstance(raised, mr.StandError)
        self.assertEqual(text, "")
        self.assertFalse(os.path.exists(self.tl_path))
        self.assertEqual(os.listdir(self.tmp), ["seed.bin"])

    def test_119_without_timeline_with_hsdesc_result_unchanged(self):
        t0 = 1000.0
        r, text = self.new_b(attrs={"hsdesc": [t0 + 1.0]}, timeline=False)
        self.assertIsNone(r)
        self.assertEqual(text, "")
        self.assertEqual(os.listdir(self.tmp), ["seed.bin"])

    def test_119_reader_NodeProc_error_type_and_eof(self):
        def make(lines):
            p = mr.NodeProc.__new__(mr.NodeProc)
            p.proc = types.SimpleNamespace(stdout=iter(lines))
            p.hsdesc = []
            p.hsdesc_na = False
            p.error_type = None
            p.eof = False
            p._lines = mr.queue.Queue()
            return p

        p = make(["ERROR seed\n", "ERROR Other\n"])
        self.assertFalse(p.eof)
        p._reader()
        self.assertTrue(p.eof)
        self.assertEqual(p.error_type, "seed")        # the first line ERROR
        p = make(["ERROR Bad/Type: " + FAKE_ADDR + "\n"])
        p._reader()
        self.assertTrue(p.error_type.isalnum() or "_" in p.error_type)
        self.assertLessEqual(len(p.error_type), 40)
        self.assertNotIn(":", p.error_type)
        self.assertNotIn("/", p.error_type)
        p = make(["ERROR " + "A" * 100 + "\n"])
        p._reader()
        self.assertEqual(len(p.error_type), 40)
        p = make(["ERROR !!!\n"])         # not a single valid character
        p._reader()
        self.assertEqual(p.error_type, "?")
        p = make(["READY x\n"])
        p._reader()
        self.assertIsNone(p.error_type)
        self.assertTrue(p.eof)


class ClientCircWatchCase(unittest.TestCase):
    """ClientCircWatch on fictitious objects, without Tor and without the stem channel."""

    ONION = "abcdefghijklmnop" * 3 + "abcdefgh.onion"   # a fictitious address
    FP = "A1B2C3D4E5" * 4                                 # 40 hex characters
    COOKIE = "deadbeefcookie"

    class Ctl:
        def __init__(c, add_exc=None, remove_exc=None):
            c.added = []
            c.removed = []
            c.add_exc = add_exc
            c.remove_exc = remove_exc

        def add_event_listener(c, fn, *types):
            c.added.append((fn, types))
            if c.add_exc is not None:
                raise c.add_exc

        def remove_event_listener(c, fn):
            c.removed.append(fn)
            if c.remove_exc is not None:
                raise c.remove_exc

    def setUp(self):
        self.tl = mr.Timeline(0.0)
        self.w = mr.ClientCircWatch(self.tl)

    def ev(self, purpose, status="BUILT", reason=None, **extra):
        d = dict(purpose=purpose, status=status, reason=reason,
                 id="777", path=[(self.FP, "relay1")], rend_query=self.ONION[:-6],
                 remote_reason="REMOTE-" + self.COOKIE,
                 hs_state="HSSI_" + self.COOKIE, rend_cookie=self.COOKIE)
        d.update(extra)
        return types.SimpleNamespace(**d)

    def attached(self):
        ctl = self.Ctl()
        self.assertTrue(self.w.attach(types.SimpleNamespace(_ctl=ctl)))
        return ctl

    def test_121_row_order_as_received(self):
        self.attached()
        seq = [("HS_CLIENT_HSDIR", "LAUNCHED"), ("HS_CLIENT_INTRO", "BUILT"),
               ("HS_CLIENT_REND", "FAILED"), ("HS_CLIENT_REND", "CLOSED")]
        for p, s in seq:
            self.w._on_event(self.ev(p, s))
        self.assertEqual(self.w.n_events, 4)
        self.assertEqual(len(self.tl.lines), 4)
        for ln, (p, s) in zip(self.tl.lines, seq):
            self.assertTrue(ln.endswith("  client CIRC %s %s" % (s, p)), ln)

    def test_121_filter_non_HS_only_BUILT_and_FAILED(self):
        self.attached()
        for p in ("GENERAL", "CONFLUX_LINKED"):
            for s in ("LAUNCHED", "CLOSED", "EXTENDED"):
                self.w._on_event(self.ev(p, s))
        self.assertEqual(self.tl.lines, [])
        self.assertEqual(self.w.n_events, 0)
        for p in ("GENERAL", "CONFLUX_LINKED"):
            for s in ("BUILT", "FAILED"):
                self.w._on_event(self.ev(p, s))
        self.assertEqual(self.w.n_events, 4)
        self.assertEqual(len(self.tl.lines), 4)

    def test_122_general_BUILT_in_scale(self):
        self.w._on_event(self.ev("GENERAL", "BUILT"))
        self.assertEqual(len(self.tl.lines), 1)
        self.assertTrue(self.tl.lines[0].endswith("  client CIRC BUILT GENERAL"))

    def test_122_general_FAILED_in_scale(self):
        self.w._on_event(self.ev("GENERAL", "FAILED", reason="TIMEOUT"))
        self.assertEqual(len(self.tl.lines), 1)
        self.assertTrue(self.tl.lines[0].endswith(
            "  client CIRC FAILED GENERAL, reason TIMEOUT"))

    def test_122_general_LAUNCHED_and_CLOSED_not_in_scale(self):
        self.w._on_event(self.ev("GENERAL", "LAUNCHED"))
        self.w._on_event(self.ev("GENERAL", "CLOSED", reason="FINISHED"))
        self.assertEqual(self.tl.lines, [])
        self.assertEqual(self.w.n_events, 0)

    def test_122_EXTENDED_not_in_scale_neither_for_HS_nor_general(self):
        for p in ("HS_CLIENT_REND", "HS_CLIENT_INTRO", "HS_CLIENT_HSDIR",
                  "GENERAL", "CONFLUX_LINKED"):
            self.w._on_event(self.ev(p, "EXTENDED"))
        self.assertEqual(self.tl.lines, [])
        self.assertEqual(self.w.n_events, 0)

    def test_122_HS_four_statuses_in_arrival_order(self):
        seq = ["LAUNCHED", "BUILT", "FAILED", "CLOSED"]
        for s in seq:
            self.w._on_event(self.ev("HS_CLIENT_REND", s))
        self.assertEqual(self.w.n_events, 4)
        self.assertEqual(len(self.tl.lines), 4)
        for ln, s in zip(self.tl.lines, seq):
            self.assertTrue(ln.endswith("  client CIRC %s HS_CLIENT_REND" % s), ln)

    def test_122_remote_reason_not_in_scale(self):
        for p, s in (("HS_CLIENT_REND", "FAILED"), ("GENERAL", "FAILED"),
                     ("HS_CLIENT_INTRO", "CLOSED"), ("GENERAL", "BUILT")):
            self.w._on_event(self.ev(p, s, remote_reason="MYREMOTE" + self.COOKIE))
        self.assertEqual(len(self.tl.lines), 4)
        text = "\n".join(self.tl.lines)
        for bad in ("MYREMOTE", "REMOTE", self.COOKIE, "remote"):
            self.assertNotIn(bad, text)

    def test_122_general_chain_without_address_fingerprint_cookie_id_path(self):
        for s in ("BUILT", "FAILED"):
            self.w._on_event(self.ev("GENERAL", s, reason="DESTROYED"))
        self.assertEqual(len(self.tl.lines), 2)
        text = "\n".join(self.tl.lines)
        self.assertNotIn("onion", text)
        self.assertIsNone(re.search(r"[0-9A-Fa-f]{40}", text))
        for bad in ("777", "relay1", self.FP, self.ONION[:-6], self.COOKIE, "REMOTE", "HSSI"):
            self.assertNotIn(bad, text)

    def test_122_purpose_empty_or_None_no_row(self):
        self.attached()
        for p in ("", None):
            for s in ("LAUNCHED", "BUILT", "FAILED", "CLOSED", "EXTENDED"):
                self.w._on_event(self.ev(p, s))
        self.w._on_event(types.SimpleNamespace(status="BUILT"))   # without a purpose at all
        self.assertEqual(self.tl.lines, [])
        self.assertEqual(self.w.n_events, 0)

    def test_121_row_format_without_and_with_reason(self):
        self.w._on_event(self.ev("HS_CLIENT_INTRO", "BUILT"))
        self.w._on_event(self.ev("HS_CLIENT_INTRO", "FAILED", reason="TIMEOUT"))
        self.assertTrue(self.tl.lines[0].endswith("  client CIRC BUILT HS_CLIENT_INTRO"))
        self.assertNotIn("reason", self.tl.lines[0])
        self.assertTrue(self.tl.lines[1].endswith(
            "  client CIRC FAILED HS_CLIENT_INTRO, reason TIMEOUT"))

    def test_121_address_fingerprints_cookie_id_not_in_scale(self):
        evs = [self.ev("HS_CLIENT_INTRO", "BUILT"),
               self.ev("HS_CLIENT_REND", "FAILED", reason="DESTROYED"),
               self.ev("HS_CLIENT_HSDIR", "CLOSED", reason="FINISHED")]
        for e in evs:
            self.w._on_event(e)
        self.assertEqual(len(self.tl.lines), 3)
        text = "\n".join(self.tl.lines)
        self.assertNotIn(".onion", text)
        self.assertNotIn("onion", text)
        self.assertIsNone(re.search(r"[0-9A-Fa-f]{40}", text))
        for bad in ("777", "relay1", self.FP, self.ONION[:-6], self.COOKIE, "REMOTE", "HSSI"):
            self.assertNotIn(bad, text)

    def test_121_reason_code_is_cleaned(self):
        self.w._on_event(self.ev("HS_CLIENT_REND", "FAILED",
                                 reason="NO RESOURCE;/x:" + self.ONION[:5] + "!"))
        line = self.tl.lines[0]
        self.assertTrue(line.endswith("reason NORESOURCExabcde"), line)
        for ch in " ;/:!":
            self.assertNotIn(ch, line.split("reason")[1].strip())
        self.w._on_event(self.ev("HS_CLIENT_REND", "FAILED", reason="$$$"))
        self.assertTrue(self.tl.lines[1].endswith("reason ?"))
        self.w._on_event(self.ev("HS_CLIENT_REND", "FAILED", reason="R" * 100))
        self.assertTrue(self.tl.lines[2].endswith("reason " + "R" * 40))

    def test_121_without_channel_one_row_attach_False(self):
        for client in (types.SimpleNamespace(), types.SimpleNamespace(_ctl=None)):
            tl = mr.Timeline(0.0)
            w = mr.ClientCircWatch(tl)
            self.assertFalse(w.attach(client))
            self.assertEqual(len(tl.lines), 1)
            self.assertTrue(tl.lines[0].endswith("  client circuits not visible"))
            w.close()                       # without a channel it does not fail

    def test_121_subscription_failure_one_row_attach_False(self):
        ctl = self.Ctl(add_exc=RuntimeError(self.ONION))
        self.assertFalse(self.w.attach(types.SimpleNamespace(_ctl=ctl)))
        self.assertEqual(len(self.tl.lines), 1)
        self.assertTrue(self.tl.lines[0].endswith("  client circuits not visible"))
        self.assertNotIn("onion", self.tl.lines[0])
        self.w.close()
        self.assertEqual(ctl.removed, [])   # there was no subscription — there is nothing to unsubscribe from

    def test_121_subscription_to_CIRC_and_unsubscribe_by_same_listener(self):
        from stem.control import EventType
        ctl = self.attached()
        self.assertEqual(len(ctl.added), 1)
        self.assertEqual(ctl.added[0][1], (EventType.CIRC,))
        self.w.close()
        self.assertEqual(ctl.removed, [ctl.added[0][0]])

    def test_121_after_close_events_not_written_and_repeated_close_safe(self):
        ctl = self.attached()
        self.w._on_event(self.ev("HS_CLIENT_INTRO"))
        self.w.close()
        self.w._on_event(self.ev("HS_CLIENT_INTRO"))
        self.assertEqual(len(self.tl.lines), 1)
        self.assertEqual(self.w.n_events, 1)
        self.w.close()                      # a repeated one
        self.assertEqual(len(ctl.removed), 1)

    def test_121_close_with_failing_unsubscribe_does_not_fail(self):
        ctl = self.Ctl(remove_exc=RuntimeError("boom"))
        self.assertTrue(self.w.attach(types.SimpleNamespace(_ctl=ctl)))
        self.w.close()
        self.w._on_event(self.ev("HS_CLIENT_INTRO"))
        self.assertEqual(self.tl.lines, [])
        self.assertEqual(self.w.n_events, 0)

    def test_121_event_with_field_read_error_ignored(self):
        class Bad:
            @property
            def purpose(s):
                raise RuntimeError("x")

        self.w._on_event(Bad())
        self.assertEqual(self.tl.lines, [])


if __name__ == "__main__":
    unittest.main()
