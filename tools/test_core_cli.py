"""Tests of the test client of the core channel core_cli.py. Without network, without tor.exe, without a real
channel and node: the client, the secret input and the output streams are fake.

Run from the tools directory:
  ..\\crypto\\v2\\.venv\\Scripts\\python.exe -m unittest test_core_cli -v
"""
import io
import json
import unittest

import core_cli
import core_ipc
import local_ipc

SECRET = "S3cr3t-Value-Zq9"           # fictitious argument values
TEXT = "MARKER-MESSAGE-TEXT-124"
PLAIN = "PLAINVAL-77"


class _FakeClient:
    """Client factory: records the calls; the reply or the exception is set by the test."""

    def __init__(self, reply=None, exc=None):
        self.reply = {"ok": True} if reply is None else reply
        self.exc = exc
        self.pipes = []
        self.calls = []

    def __call__(self, pipe):
        self.pipes.append(pipe)
        return self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def call(self, cmd, **args):
        self.calls.append((cmd, dict(args)))
        if self.exc is not None:
            raise self.exc
        return self.reply


def run(argv, factory=None, answers=None):
    factory = factory or _FakeClient()
    out, err = io.StringIO(), io.StringIO()
    asked = []
    answers = list(answers or [])

    def prompt(text):
        asked.append(text)
        return answers.pop(0)

    code = core_cli.main(argv, client_factory=factory, prompt=prompt, out=out, err=err)
    return code, out.getvalue(), err.getvalue(), factory, asked


class ParseArgsTests(unittest.TestCase):
    def test_string_and_json(self):
        got = core_cli.parse_command_args(
            ["contact=abc", "accept:=true", "n:=5", "s:=\"x y\"", "l:=[1,2]", "o:={\"a\":null}"])
        self.assertEqual(got, {"contact": "abc", "accept": True, "n": 5, "s": "x y",
                               "l": [1, 2], "o": {"a": None}})

    def test_value_may_contain_equals_and_colon(self):
        got = core_cli.parse_command_args(["a=b=c", "t=x:=y", "e="])
        self.assertEqual(got, {"a": "b=c", "t": "x:=y", "e": ""})

    def test_string_stays_string_even_if_looks_like_json(self):
        self.assertEqual(core_cli.parse_command_args(["n=5"]), {"n": "5"})

    def test_errors_do_not_contain_value(self):
        for item in ("noequals" + SECRET, "x:=" + SECRET, "=" + SECRET, ":=" + SECRET,
                     "cmd=" + SECRET):
            with self.assertRaises(core_cli.ArgsError) as cm:
                core_cli.parse_command_args([item])
            self.assertNotIn(SECRET, str(cm.exception))

    def test_cmd_name_forbidden(self):
        with self.assertRaises(core_cli.ArgsError):
            core_cli.parse_command_args(["cmd:=1"])


class MainTests(unittest.TestCase):
    def test_ok_prints_reply_exit_0(self):
        f = _FakeClient(reply={"ok": True, "card": "CARD", "b": 1})
        code, out, err, f, _ = run(["own_card"], f)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), {"ok": True, "card": "CARD", "b": 1})
        self.assertEqual(err, "")
        self.assertEqual(f.calls, [("own_card", {})])

    def test_pipe_default_and_option(self):
        _c, _o, _e, f, _ = run(["ping"])
        self.assertEqual(f.pipes, [core_cli.core_client.DEFAULT_PIPE])
        _c, _o, _e, f, _ = run(["--pipe", "other", "ping"])
        self.assertEqual(f.pipes, ["other"])

    def test_args_passed_to_client(self):
        code, _o, _e, f, _ = run(["delivery", "contact=" + PLAIN, "accept:=true"])
        self.assertEqual(code, 0)
        self.assertEqual(f.calls, [("delivery", {"contact": PLAIN, "accept": True})])

    def test_secret_via_prompt(self):
        code, out, err, f, asked = run(
            ["--secret", "password", "--secret", "text", "send", "contact=" + PLAIN],
            answers=[SECRET, TEXT])
        self.assertEqual(code, 0)
        self.assertEqual(f.calls, [("send", {"contact": PLAIN, "password": SECRET, "text": TEXT})])
        self.assertEqual(len(asked), 2)
        for shown in (out, err):
            for v in (SECRET, TEXT, PLAIN):
                self.assertNotIn(v, shown)
        for p in asked:                      # the prompt names the name, not the value
            self.assertNotIn(SECRET, p)

    def test_request_values_not_in_output_on_success(self):
        _c, out, err, _f, _a = run(["send", "contact=" + PLAIN, "--secret", "text"],
                                   answers=[TEXT])
        self.assertNotIn(TEXT, out + err)
        self.assertNotIn(PLAIN, out + err)

    def test_core_error_exit_1_code_only(self):
        f = _FakeClient(exc=core_ipc.CoreError("BAD_ARG"))
        code, out, err, _f, _a = run(["delivery", "contact=" + SECRET], f)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("BAD_ARG", err)
        self.assertNotIn(SECRET, err)

    def test_ipc_error_exit_1(self):
        f = _FakeClient(exc=local_ipc.LocalIPCError("channel unavailable"))
        code, out, err, _f, _a = run(["ping"], f)
        self.assertEqual((code, out), (1, ""))
        self.assertIn("channel unavailable", err)

    def test_os_and_value_error_exit_1_only_type(self):
        for exc in (OSError("broken " + SECRET), ValueError("bad " + TEXT),
                    ConnectionResetError(SECRET)):
            f = _FakeClient(exc=exc)
            code, out, err, _f, _a = run(
                ["send", "text=" + SECRET, "--secret", "password"], f, answers=[TEXT])
            self.assertEqual((code, out), (1, ""))
            self.assertIn(type(exc).__name__, err)
            for v in (SECRET, TEXT):
                self.assertNotIn(v, err)

    def test_bad_args_exit_2(self):
        for argv in (["ping", "noequals"], ["ping", "x:=notjson{"], ["ping", "=v"],
                     ["ping", "cmd=1"], [], ["--pipe"]):
            f = _FakeClient()
            code, out, err, f, _a = run(argv, f)
            self.assertEqual(code, 2, argv)
            self.assertEqual(f.calls, [])
            self.assertEqual(out, "")

    def test_bad_args_message_has_no_value(self):
        code, out, err, f, _a = run(["ping", "x:=" + SECRET])
        self.assertEqual(code, 2)
        self.assertNotIn(SECRET, out + err)
        self.assertEqual(f.pipes, [])

    def test_bad_secret_name_exit_2(self):
        code, _o, _e, f, asked = run(["--secret", "cmd", "ping"], answers=["x"])
        self.assertEqual(code, 2)
        self.assertEqual((f.calls, asked), ([], []))

    def test_help_exit_0(self):
        code, *_ = run(["--help"])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
