"""Pre-audit I6: emergency_wipe returns False when a wipe step fails and logs only the step code.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -B -m unittest test_emergency_wipe_steps -v
"""

import contextlib
import io
import unittest

import core_entry

SECRET = "SECRET-EXCEPTION-TEXT-I6"


def _quiet(fn, *a, **kw):
    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        r = fn(*a, **kw)
    return r, buf.getvalue()


class WipeStepFailures(unittest.TestCase):
    def setUp(self):
        self.state = core_entry.CoreState()
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        try:
            self.state.close_all()
        except Exception:  # noqa: BLE001
            pass

    def test_clean_state_true(self):
        r, err = _quiet(core_entry.emergency_wipe, self.state)
        self.assertIs(r, True)
        self.assertEqual(err.splitlines(), [core_entry.EMERGENCY_WIPE_LOG])

    def test_node_close_failure_false_and_code_logged(self):
        def boom():
            raise RuntimeError(SECRET)
        self.state.node.close = boom
        r, err = _quiet(core_entry.emergency_wipe, self.state)
        self.assertIs(r, False)
        self.assertIn(core_entry.EMERGENCY_STEP_FAILED_LOG % core_entry.WIPE_STEP_NODE, err)
        self.assertNotIn(SECRET, err)
        self.assertNotIn("RuntimeError", err)

    def test_other_steps_still_run_after_failure(self):
        calls = []

        def boom():
            raise RuntimeError(SECRET)
        self.state.tofu.cancel_all = boom
        real_clear = self.state.delivery.clear
        self.state.delivery.clear = lambda: (calls.append("delivery"), real_clear())
        r, err = _quiet(core_entry.emergency_wipe, self.state)
        self.assertIs(r, False)
        self.assertIn("delivery", calls)
        self.assertIn(core_entry.EMERGENCY_STEP_FAILED_LOG % core_entry.WIPE_STEP_TOFU, err)
        self.assertNotIn(SECRET, err)

    def test_wipe_secrets_reports_codes(self):
        def boom():
            raise ValueError(SECRET)
        self.state.card_imports.clear = boom
        self.assertEqual(core_entry._wipe_secrets(self.state), [core_entry.WIPE_STEP_CARD_IMPORTS])

    def test_state_close_failure_false(self):
        def boom():
            raise OSError(SECRET)
        self.state.close = boom
        r, err = _quiet(core_entry.emergency_wipe, self.state)
        self.assertIs(r, False)
        self.assertIn(core_entry.EMERGENCY_STEP_FAILED_LOG % core_entry.WIPE_STEP_STATE_CLOSE, err)
        self.assertNotIn(SECRET, err)


if __name__ == "__main__":
    unittest.main()
