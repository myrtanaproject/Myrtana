"""Tests: no SIDs in the channel log.

Run from the project root (PowerShell):
    python -m unittest channel.test_b2_77 -v

Checked: no log call in the channel modules (except tests) passes a sid or contains
"sid="; an arbitrary cmd string from the client does not get into the log (a placeholder is used);
a SID refusal still closes the connection once, does not call the handler and is logged as one
record without the SID.
"""

import ast
import logging
import pathlib
import re
import time
import unittest

from channel import frames
from channel.test_b2_75 import ALLOWED, OTHER, WAIT, FakeConn, ListCapture, Task75Tests, request
from channel.server import CMD_STATUS

CHANNEL_DIR = pathlib.Path(__file__).resolve().parent
SID_NAME = r"(?i)^(\w*_)?sids?$"  # sid, peer_sid; constants like PEER_SID_TIMEOUT_S do not count
LOG_METHODS = {"warning", "info", "error", "exception", "debug", "critical"}


def _sources():
    for path in sorted(CHANNEL_DIR.glob("*.py")):
        if not path.name.startswith("test_"):
            yield path


def _log_calls(tree):
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in LOG_METHODS
                and isinstance(node.func.value, ast.Name) and node.func.value.id in ("log", "logger", "logging")):
            yield node


class Task77Tests(unittest.TestCase):

    def test_no_sid_in_any_channel_log_call(self):
        checked = 0
        for path in _sources():
            text = path.read_text(encoding="utf-8")
            for node in _log_calls(ast.parse(text)):
                checked += 1
                segment = ast.get_source_segment(text, node) or ""
                where = "%s:%d" % (path.name, node.lineno)
                self.assertNotIn("sid=", segment.lower(), where)
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Name):
                        self.assertNotRegex(sub.id, SID_NAME, where)
                    if isinstance(sub, ast.Attribute):
                        self.assertNotRegex(sub.attr, SID_NAME, where)
                    if isinstance(sub, ast.keyword) and sub.arg:
                        self.assertNotRegex(sub.arg, SID_NAME, where)
        self.assertGreater(checked, 20, "the check found no log calls")

    def test_checker_detects_sid_in_log_call(self):
        bad = 'log.warning("refusal (sid=%s)", sid)\n'
        node = next(_log_calls(ast.parse(bad)))
        segment = ast.get_source_segment(bad, node)
        self.assertIn("sid=", segment.lower())
        multi = 'log.warning(\n    "refusal: %s",\n    peer_sid,\n)\n'
        node = next(_log_calls(ast.parse(multi)))
        names = [n.id for n in ast.walk(node) if isinstance(n, ast.Name)]
        self.assertTrue(any(re.search(SID_NAME, n) for n in names))

    def test_unknown_command_logged_as_placeholder(self):
        text = (CHANNEL_DIR / "manager.py").read_text(encoding="utf-8")
        m = re.search(r"is not accepted from this account\",(.*?)\)\n", text, re.S)
        self.assertIsNotNone(m, "the command refusal record was not found")
        self.assertIn("<unknown>", m.group(1))
        self.assertIn("CMD_HELLO", m.group(1))
        self.assertIn("CMD_STOP", m.group(1))
        self.assertIn("CMD_RESET_LIMIT", m.group(1))


class Task77RefusalTests(Task75Tests):
    """The test bench of Task75Tests; only its own tests are below (inherited ones are not duplicated)."""

    def test_refusal_still_closes_and_counts(self):
        conn = FakeConn(request(CMD_STATUS), sid=OTHER)
        calls = []
        self.start([conn], handler=lambda c, a: calls.append(c) or ({}, False))
        self.assertTrue(conn.closed_event.wait(WAIT))
        time.sleep(0.1)
        refusals = [t for t in self.capture.texts() if "client refusal" in t]
        self.assertEqual(len(refusals), 1, self.capture.texts())
        self.assertNotIn(OTHER, refusals[0])
        self.assertNotIn(ALLOWED, refusals[0])
        self.assertNotIn("sid=", refusals[0].lower())
        for text in self.capture.texts():
            self.assertNotIn(OTHER, text)
        self.assertEqual(conn.close_calls, 1)
        self.assertEqual(calls, [])
        self.assertEqual(conn.sent, b"")


for _name in [n for n in dir(Task75Tests) if n.startswith("test_")]:
    setattr(Task77RefusalTests, _name, None)
Task77RefusalTests.test_refusal_still_closes_and_counts = Task77RefusalTests.__dict__["test_refusal_still_closes_and_counts"]


if __name__ == "__main__":
    unittest.main()