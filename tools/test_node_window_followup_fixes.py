"""Tests for the follow-up fixes to (checker's bug list, 2026-11-27), no display needed.

* Node window: after "Close node" the exit message is "Node closed", not "Node opened"; exit code 0.
* Chat launcher: when the core does not answer (another client holds the core), the launcher
  prints ERR_CORE_BUSY and exits with EXIT_FAILED instead of hanging; closing is bounded too.
"""

import io
import os
import sys
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import run_chat_ui as C          # noqa: E402
import run_node_ui as R          # noqa: E402

if R.V2_DIR not in sys.path:
    sys.path.insert(0, R.V2_DIR)
import ui_node_select as S       # noqa: E402


class ClosedOutcomeTests(unittest.TestCase):
    def test_result_constants_match(self):
        self.assertEqual(S.RESULT_CLOSED, R.RESULT_CLOSED)

    def test_closed_after_successful_open_is_closed(self):
        st = S.SelectorState()
        st.mark_open("C:\\N\\keys.sqlite", S.RESULT_OPENED)
        st.mark_closed()
        self.assertFalse(st.is_open)
        self.assertEqual(st.outcome, S.RESULT_CLOSED)

    def test_closed_after_create_is_closed(self):
        st = S.SelectorState()
        st.mark_open("C:\\N\\keys.sqlite", S.RESULT_CREATED)
        st.mark_closed()
        self.assertEqual(st.outcome, S.RESULT_CLOSED)

    def test_close_without_any_open_keeps_none(self):
        st = S.SelectorState()
        st.mark_closed()
        self.assertIsNone(st.outcome)

    def test_reopen_after_close_is_opened_again(self):
        st = S.SelectorState()
        st.mark_open("C:\\N\\keys.sqlite", S.RESULT_CREATED)
        st.mark_closed()
        st.mark_open("C:\\N\\keys.sqlite", S.RESULT_OPENED)
        self.assertEqual(st.outcome, S.RESULT_OPENED)

    def test_exit_message_for_closed_node(self):
        err = io.StringIO()
        code = R._outcome_exit(R.RESULT_CLOSED, err)
        self.assertEqual(code, R.EXIT_OK)
        self.assertIn(R.MSG_CLOSED, err.getvalue())
        self.assertNotIn("Node opened", err.getvalue())

    def test_exit_message_for_opened_node_unchanged(self):
        err = io.StringIO()
        self.assertEqual(R._outcome_exit(R.RESULT_OPENED, err), R.EXIT_OK)
        self.assertIn(R.MSG_OPENED, err.getvalue())


class BlockingClient:
    """Client whose requests (and close) never get an answer, like a core busy with another
    connection. release.set() frees the threads at the end of a test."""

    def __init__(self):
        self.release = threading.Event()
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.release.wait(30)
        return False

    def call(self, cmd, **kwargs):
        self.calls.append(cmd)
        self.release.wait(30)
        return {}


class FakeUi:
    def __init__(self):
        self.shown = False

    def show_chat(self, client, contacts):
        self.shown = True

    def close(self):
        pass


class CoreBusyTests(unittest.TestCase):
    def setUp(self):
        self._old_timeout = C.CALL_TIMEOUT_S
        C.CALL_TIMEOUT_S = 0.3

    def tearDown(self):
        C.CALL_TIMEOUT_S = self._old_timeout

    def _run(self, client, **kwargs):
        ui = FakeUi()
        err = io.StringIO()
        code = C.run_chat("testpipe", kwargs.pop("contacts", []), kwargs.pop("open_node", False),
                          client_factory=lambda pipe: client,
                          prompt=lambda text: "pw", ui_factory=lambda: ui, err=err)
        return code, ui, err.getvalue()

    def test_contacts_request_without_answer_exits_with_text(self):
        client = BlockingClient()
        try:
            code, ui, text = self._run(client)
        finally:
            client.release.set()
        self.assertEqual(code, C.EXIT_FAILED)
        self.assertIn(C.ERR_CORE_BUSY, text)
        self.assertFalse(ui.shown)
        self.assertEqual(client.calls, ["contacts_list"])

    def test_open_node_without_answer_exits_with_text(self):
        client = BlockingClient()
        try:
            code, ui, text = self._run(client, open_node=True, contacts=["ab" * 32])
        finally:
            client.release.set()
        self.assertEqual(code, C.EXIT_FAILED)
        self.assertIn(C.ERR_CORE_BUSY, text)
        self.assertFalse(ui.shown)
        self.assertEqual(client.calls, ["open_node"])

    def test_given_contacts_do_not_call_core(self):
        class QuietClient(BlockingClient):
            def __exit__(self, *a):
                return False

        client = QuietClient()
        code, ui, text = self._run(client, contacts=["ab" * 32])
        client.release.set()
        self.assertEqual(code, C.EXIT_OK)
        self.assertTrue(ui.shown)
        self.assertEqual(client.calls, [])
        self.assertNotIn(C.ERR_CORE_BUSY, text)

    def test_bounded_call_passes_value_and_errors(self):
        self.assertEqual(C._bounded_call(lambda: 7, timeout=5), (True, 7))

        def boom():
            raise ValueError("x")

        with self.assertRaises(ValueError):
            C._bounded_call(boom, timeout=5)


if __name__ == "__main__":
    unittest.main()
