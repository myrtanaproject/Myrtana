"""Tests of tools\\run_chat_ui.py and of the pure functions of crypto\\v2\\ui_chat.py.
Without tkinter windows, network and core."""

import datetime
import io
import os
import subprocess
import sys
import unittest

import run_chat_ui as r

uc = r._ui_chat()

SECRET_TEXT = "SECRET-137-CHAT"
PASSWORD = "pw-Zq7!secretXY-PWMARK"
IK_A = "ab" * 32
IK_B = "CD" * 32
IK_MARK = "1f" * 32           # the IK marker: must not get into err or exceptions
MSG_ID = "0123456789abcdef" * 2
MSG_ID2 = "fedcba9876543210" * 2


class FakeCoreError(Exception):
    """Like core_ipc.CoreError: the code is in .code."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class LocalIPCError(Exception):
    """The name matches local_ipc.LocalIPCError."""


class FakeClient:
    def __init__(self, reply=None, exc=None):
        self.reply, self.exc = reply, exc
        self.calls = []
        self.entered = 0
        self.exited = 0

    def __enter__(self):
        self.entered += 1
        return self

    def __exit__(self, *a):
        self.exited += 1
        return False

    def call(self, name, **kw):
        self.calls.append((name, kw))
        if self.exc is not None:
            raise self.exc
        if callable(self.reply):
            return self.reply(name, **kw)
        return self.reply


class FakeUi:
    def __init__(self):
        self.shown = []
        self.closed = 0

    def show_chat(self, client, contacts):
        self.shown.append((client, list(contacts)))

    def close(self):
        self.closed += 1


def msg(msg_id=MSG_ID, direction="IN", status="RECEIVED", ts_ms=1700000000000):
    return {"msg_id": msg_id, "direction": direction, "status": status, "ts_ms": ts_ms}


def run_main(argv, client=None, ui=None, prompt=None, client_factory=None, ui_factory=None):
    ui = ui if ui is not None else FakeUi()
    client = client if client is not None else FakeClient({})
    err = io.StringIO()
    code = r.main(argv,
                  client_factory=client_factory or (lambda pipe: client),
                  prompt=prompt or (lambda t: PASSWORD),
                  ui_factory=ui_factory or (lambda: ui),
                  err=err)
    return code, err.getvalue(), client, ui


class _NoSecret:
    def assertClean(self, text):
        for m in (SECRET_TEXT, PASSWORD, IK_MARK, IK_A, IK_B):
            self.assertNotIn(m, text)


class ImportTest(unittest.TestCase):
    def test_01_import_no_tkinter(self):
        here = os.path.dirname(os.path.abspath(__file__))
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        out = subprocess.run(
            [sys.executable, "-B", "-c",
             "import run_chat_ui, sys; run_chat_ui._ui_chat(); "
             "import ui_chat; print('tkinter' in sys.modules)"],
            cwd=here, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0)
        self.assertEqual(out.stdout.strip(), "False")


class IkLabelTest(unittest.TestCase):
    def test_02_normalize_short_label(self):
        self.assertEqual(uc.normalize_contact_ik(IK_B), IK_B.lower())
        self.assertEqual(uc.normalize_contact_ik("  " + IK_A + " "), IK_A)
        for bad in ("", "ab" * 31, "ab" * 33, "zz" * 32, None, 5, b"ab" * 32):
            self.assertIsNone(uc.normalize_contact_ik(bad))
        self.assertEqual(uc.short_ik(IK_A), IK_A[:8] + "…" + IK_A[-8:])
        self.assertEqual(uc.short_ik("bad"), uc.NO_VALUE)
        self.assertEqual(uc.contact_label({"ik": IK_A, "name": "Bob"}), "Bob")
        self.assertEqual(uc.contact_label({"ik": IK_A, "name": "  "}), uc.short_ik(IK_A))
        self.assertEqual(uc.contact_label({"ik": IK_A, "name": None}), uc.short_ik(IK_A))
        self.assertEqual(uc.contact_label(IK_A), uc.short_ik(IK_A))
        self.assertEqual(uc.contact_label(5), uc.NO_VALUE)


class FormatTest(unittest.TestCase):
    def test_03_format_ts_message_line(self):
        ts = 1700000123000
        exp = datetime.datetime.fromtimestamp(ts / 1000).strftime("%d.%m.%Y %H:%M")
        self.assertEqual(uc.format_ts(ts), exp)
        for bad in (None, -1, "x", 1.5, True, 10 ** 30):
            self.assertEqual(uc.format_ts(bad), uc.NO_VALUE)
        line = uc.message_line(dict(msg(ts_ms=ts), text=SECRET_TEXT))
        self.assertNotIn(SECRET_TEXT, line)
        self.assertIn(exp, line)
        self.assertIn("Received", line)
        self.assertEqual(uc.message_line({}), "—  ? —")

    def test_04_unread(self):
        self.assertEqual(uc.unread_text(), "—")
        self.assertIn("has no read status", uc.UNREAD_NOTE)


class SendTextTest(unittest.TestCase):
    def test_05_validate(self):
        for bad in ("", "   \n", None, 5, b"abc"):
            ok, err = uc.validate_send_text(bad)
            self.assertFalse(ok)
            self.assertTrue(err)
        self.assertEqual(uc.validate_send_text("a" * 4096), (True, ""))
        ok, err = uc.validate_send_text("a" * 4097)
        self.assertFalse(ok)
        self.assertIn("4096", err)
        self.assertEqual(uc.validate_send_text("\u044f" * 2048), (True, ""))
        ok, err = uc.validate_send_text("\u044f" * 2049)
        self.assertFalse(ok)
        ok, err = uc.validate_send_text("\ud800abc")
        self.assertFalse(ok)
        self.assertEqual(err, uc.ERR_TEXT_ENCODING)

    def test_06_utf8_len(self):
        for t in ("", "abc", "\u044f" * 7, "a€\u044f\U0001F600"):
            self.assertEqual(uc.utf8_len(t), len(t.encode("utf-8")))
        self.assertIsNone(uc.utf8_len(5))
        self.assertIsNone(uc.utf8_len("\ud800"))
        self.assertEqual((uc.SCREEN_MAX_TEXT_BYTES, uc.CORE_SEND_MAX_TEXT_BYTES,
                          uc.MESSAGES_PAGE), (4096, 3556, 100))


class DoSendTest(_NoSecret, unittest.TestCase):
    def test_07_success(self):
        for st in uc.SEND_STATUSES:
            c = FakeClient({"status": st, "msg_id": MSG_ID.upper()})
            ok, text, status, mid = uc.do_send(c, IK_B, SECRET_TEXT)
            self.assertTrue(ok)
            self.assertEqual(text, uc.send_status_text(st))
            self.assertEqual((status, mid), (st, MSG_ID))
            self.assertEqual(c.calls[0][0], "send")
            self.assertEqual(c.calls[0][1]["contact"], IK_B.lower())
            self.assertNotIn(SECRET_TEXT, text)

    def test_07_core_errors(self):
        for code in ("NOT_IN_CONTACTS", "NODE_NOT_OPEN"):
            ok, text, st, mid = uc.do_send(FakeClient(exc=FakeCoreError(code)), IK_A, SECRET_TEXT)
            self.assertFalse(ok)
            self.assertEqual(text, uc._ERROR_TEXTS[code])
            self.assertEqual((st, mid), (None, None))
            self.assertNotIn(SECRET_TEXT, text)

    def test_07_bad_arg_too_long(self):
        long_text = "a" * 3557
        ok, text, _, _ = uc.do_send(FakeClient(exc=FakeCoreError("BAD_ARG")), IK_A, long_text)
        self.assertFalse(ok)
        self.assertIn("up to 3556 UTF-8 bytes", text)
        self.assertIn("3557", text)
        # a short text + BAD_ARG -> the ordinary text of the code
        ok, text, _, _ = uc.do_send(FakeClient(exc=FakeCoreError("BAD_ARG")), IK_A, "abc")
        self.assertEqual(text, uc._ERROR_TEXTS["BAD_ARG"])

    def test_07_unknown_and_bad_reply(self):
        ok, text, _, _ = uc.do_send(FakeClient(exc=FakeCoreError("WEIRD_CODE")), IK_A, "x")
        self.assertEqual((ok, text), (False, uc.ERR_UNKNOWN))
        for reply in (None, [], "x", 5):
            ok, text, st, mid = uc.do_send(FakeClient(reply), IK_A, SECRET_TEXT)
            self.assertEqual((ok, text, st, mid), (False, uc.ERR_SEND_BAD_REPLY, None, None))
        for reply in ({"status": "ZZZ", "msg_id": MSG_ID}, {"status": "SENT"},
                      {"status": "SENT", "msg_id": "xyz"}):
            ok, text, _, _ = uc.do_send(FakeClient(reply), IK_A, SECRET_TEXT)
            self.assertEqual((ok, text), (False, uc.ERR_SEND_BAD_REPLY))
        # invalid input: IK, text — the client is not called
        c = FakeClient({"status": "SENT", "msg_id": MSG_ID})
        self.assertEqual(uc.do_send(c, "bad", "x")[:2], (False, uc.ERR_NO_CONTACT))
        self.assertFalse(uc.do_send(c, IK_A, "")[0])
        self.assertEqual(c.calls, [])

    def test_07_text_not_in_errors(self):
        for exc in (FakeCoreError("INTERNAL"), LocalIPCError(SECRET_TEXT),
                    RuntimeError(SECRET_TEXT)):
            ok, text, _, _ = uc.do_send(FakeClient(exc=exc), IK_MARK, SECRET_TEXT)
            self.assertFalse(ok)
            self.assertClean(text)
        self.assertEqual(uc.do_send(FakeClient(exc=LocalIPCError(SECRET_TEXT)), IK_A, "x")[1],
                         uc._ERROR_TEXTS["NOT_CONNECTED"])
        self.assertEqual(uc.do_send(FakeClient(exc=RuntimeError(SECRET_TEXT)), IK_A, "x")[1],
                         uc.ERR_EXCHANGE)


class LoadTest(_NoSecret, unittest.TestCase):
    def test_08_load_messages(self):
        reply = {"messages": [msg(MSG_ID, ts_ms=2000), msg(MSG_ID2, ts_ms=1000)]}
        c = FakeClient(reply)
        ok, data = uc.load_messages(c, IK_B)
        self.assertTrue(ok)
        self.assertEqual([m["msg_id"] for m in data], [MSG_ID, MSG_ID2])
        self.assertEqual(c.calls[0], ("messages_list", {"contact": IK_B.lower(), "limit": 100}))
        c = FakeClient(reply)
        uc.load_messages(c, IK_A, before_ts=1500, limit=10)
        self.assertEqual(c.calls[0][1], {"contact": IK_A, "limit": 10, "before_ts": 1500})
        for bad in (None, [], {"messages": "x"}, {"messages": [5]},
                    {"messages": [msg(direction="IN", status="SENT")]},
                    {"messages": [msg(msg_id="xx")]}):
            self.assertEqual(uc.load_messages(FakeClient(bad), IK_A), (False, uc.ERR_BAD_REPLY))
        ok, text = uc.load_messages(FakeClient(exc=FakeCoreError("STORAGE_ERROR")), IK_A)
        self.assertEqual((ok, text), (False, uc._ERROR_TEXTS["STORAGE_ERROR"]))
        self.assertEqual(uc.load_messages(FakeClient(reply), "bad"), (False, uc.ERR_NO_CONTACT))

    def test_09_get_message_text(self):
        c = FakeClient({"text": SECRET_TEXT})
        self.assertEqual(uc.get_message_text(c, IK_A, MSG_ID), (True, SECRET_TEXT))
        self.assertEqual(c.calls[0], ("message_get", {"contact": IK_A, "msg_id": MSG_ID}))
        ok, text = uc.get_message_text(FakeClient(exc=FakeCoreError("NOT_FOUND")), IK_A, MSG_ID)
        self.assertEqual((ok, text), (False, uc._ERROR_TEXTS["NOT_FOUND"]))
        for reply in ({}, {"text": 5}, {"other": SECRET_TEXT}, None, []):
            ok, text = uc.get_message_text(FakeClient(reply), IK_A, MSG_ID)
            self.assertEqual((ok, text), (False, uc.ERR_BAD_REPLY))
        self.assertFalse(uc.get_message_text(FakeClient({"text": "x"}), IK_A, "zz")[0])
        self.assertFalse(uc.get_message_text(FakeClient({"text": "x"}), "bad", MSG_ID)[0])

    def test_10_parse_messages_reply(self):
        got = uc.parse_messages_reply({"messages": [msg(MSG_ID.upper(), "OUT", "DELIVERED", 5)]})
        self.assertEqual(got, [msg(MSG_ID, "OUT", "DELIVERED", 5)])
        self.assertEqual(uc.parse_messages_reply({"messages": []}), [])
        for bad in (None, {}, {"messages": None}, {"messages": [{}]},
                    {"messages": [msg(ts_ms=-1)]}, {"messages": [msg(ts_ms="1")]},
                    {"messages": [msg(direction="X")]}):
            with self.assertRaises(uc.ChatReplyError) as cm:
                uc.parse_messages_reply(bad)
            self.assertEqual(str(cm.exception), uc.ERR_BAD_REPLY)

    def test_11_merge_next_before(self):
        old = [msg(MSG_ID, "OUT", "SENT", 2000), msg(MSG_ID2, ts_ms=1000)]
        new = [msg(MSG_ID, "OUT", "DELIVERED", 2000), msg("11" * 16, ts_ms=3000)]
        merged = uc.merge_messages(old, new)
        self.assertEqual([m["msg_id"] for m in merged], ["11" * 16, MSG_ID, MSG_ID2])
        self.assertEqual(len({m["msg_id"] for m in merged}), 3)
        self.assertEqual(merged[1]["status"], "DELIVERED")
        self.assertEqual(uc.merge_messages([], []), [])
        self.assertEqual(uc.next_before_ts(merged), 1000)
        self.assertIsNone(uc.next_before_ts([]))

    def test_12_summary(self):
        c = FakeClient({"messages": []})
        s = uc.load_contact_summary(c, {"ik": IK_A, "name": None})
        self.assertEqual(c.calls[0], ("messages_list", {"contact": IK_A, "limit": 1}))
        self.assertIsNone(s["last_ts"])
        self.assertEqual((s["last_text"], s["unread"], s["error"]), ("—", "—", None))
        self.assertEqual(s["label"], uc.short_ik(IK_A))
        c = FakeClient({"messages": [msg(ts_ms=1700000000000)]})
        s = uc.load_contact_summary(c, IK_A)
        self.assertEqual(s["last_ts"], 1700000000000)
        self.assertEqual(s["last_text"], uc.format_ts(1700000000000))
        s = uc.load_contact_summary(FakeClient({"x": 1}), IK_A)
        self.assertEqual(s["error"], uc.ERR_BAD_REPLY)
        s = uc.load_contact_summary(FakeClient(exc=FakeCoreError("NODE_NOT_OPEN")), IK_A)
        self.assertEqual(s["error"], uc._ERROR_TEXTS["NODE_NOT_OPEN"])
        s = uc.load_contact_summary(FakeClient({"messages": []}), "bad")
        self.assertEqual((s["ik"], s["error"]), (None, uc._ERROR_TEXTS["BAD_ARG"]))
        res = uc.load_contacts(FakeClient({"messages": []}), [IK_A, {"ik": IK_B}, "bad"])
        self.assertEqual([x["ik"] for x in res], [IK_A, IK_B.lower(), None])

    def test_13_requests(self):
        self.assertEqual(uc.requests_list(), [])


class SharedClientTest(unittest.TestCase):
    def test_14_shared(self):
        inner = FakeClient(lambda name, **kw: {"echo": name, **kw})
        sc = uc.SharedClient(inner)
        self.assertEqual(sc.call("ping", a=1), {"echo": "ping", "a": 1})
        self.assertEqual(sc.nowait().call("ping", b=2), {"echo": "ping", "b": 2})
        sc._lock.acquire()
        try:
            with self.assertRaises(uc.CoreBusy) as cm:
                sc.nowait().call("ping")
            self.assertEqual(cm.exception.code, "BUSY")
            ok, text = uc.load_messages(sc.nowait(), IK_A)
            self.assertEqual((ok, text), (False, uc._ERROR_TEXTS["BUSY"]))
        finally:
            sc._lock.release()
        self.assertEqual(sc.nowait().call("ping"), {"echo": "ping"})  # the lock is released


class ErrorTextsTest(unittest.TestCase):
    def test_15_texts(self):
        for code in uc._ERROR_TEXTS:
            self.assertTrue(uc.error_text(code))
            self.assertEqual(uc.exc_error_text(FakeCoreError(code)), uc.error_text(code))
            self.assertNotEqual(uc.error_text(code), uc.ERR_UNKNOWN)
        for bad in ("NOPE", None, 5, ""):
            self.assertEqual(uc.error_text(bad), uc.ERR_UNKNOWN)
        self.assertEqual(uc.exc_error_text(FakeCoreError("NOPE")), uc.ERR_UNKNOWN)
        self.assertEqual(uc.exc_error_text(LocalIPCError()), uc.error_text("NOT_CONNECTED"))
        self.assertEqual(uc.exc_error_text(ValueError("x")), uc.ERR_EXCHANGE)
        for st in uc.SEND_STATUSES:
            self.assertTrue(uc.send_status_text(st))
        self.assertIsNone(uc.send_status_text("NOPE"))
        self.assertIsNone(uc.send_status_text(None))


class ParseArgsTest(unittest.TestCase):
    def test_16_parse_args(self):
        self.assertIsNone(r.parse_args([]))
        self.assertIsNone(r.parse_args(["--contact", IK_A]))
        self.assertIsNone(r.parse_args(["--pipe", "a b"]))
        self.assertIsNone(r.parse_args(["--pipe", "a" * 129]))
        self.assertIsNone(r.parse_args(["--pipe", "p/q"]))
        self.assertIsNone(r.parse_args(["--pipe", "p", "--contact", "xyz"]))
        self.assertIsNone(r.parse_args(["--pipe", "p", "--contact", "ab" * 31]))
        self.assertIsNone(r.parse_args(["--pipe", "p", "--bogus"]))
        self.assertEqual(r.parse_args(["--pipe", "my.pipe-1"]), ("my.pipe-1", [], False))
        self.assertEqual(
            r.parse_args(["--pipe", "p_2", "--contact", IK_B, "--contact", IK_A,
                          "--contact", IK_B.lower(), "--open"]),
            ("p_2", [IK_B.lower(), IK_A], True))
        self.assertEqual((r.EXIT_OK, r.EXIT_FAILED, r.EXIT_ARGS), (0, 1, 2))
        self.assertTrue(r.PIPE_NAME_RE.match("a.b-c_1"))
        self.assertTrue(r.IK_RE.match(IK_A))
        self.assertFalse(r.IK_RE.match(IK_A + "0"))


class MainTest(_NoSecret, unittest.TestCase):
    def test_17_usage(self):
        for argv in ([], ["--contact", IK_A], ["--pipe", "p", "--contact", IK_MARK[:-1] + "g"]):
            err = io.StringIO()
            code = r.main(argv, client_factory=lambda p: self.fail("client"),
                          prompt=lambda t: self.fail("prompt"),
                          ui_factory=lambda: self.fail("ui"), err=err)
            self.assertEqual(code, 2)
            self.assertEqual(err.getvalue().strip(), r.USAGE.strip())
            self.assertClean(err.getvalue())

    def test_17_ok(self):
        code, err, client, ui = run_main(["--pipe", "p1", "--contact", IK_MARK,
                                          "--contact", IK_B])
        self.assertEqual(code, 0)
        self.assertEqual(len(ui.shown), 1)
        self.assertIs(ui.shown[0][0], client)
        self.assertEqual(ui.shown[0][1], [IK_MARK, IK_B.lower()])
        self.assertEqual((client.entered, client.exited, ui.closed), (1, 1, 1))
        self.assertEqual(client.calls, [])
        self.assertEqual(err.strip(), r.MSG_CLOSED)
        self.assertClean(err)

    def test_17_no_connection(self):
        def boom(pipe):
            raise LocalIPCError(PASSWORD + IK_MARK)
        code, err, _, ui = run_main(["--pipe", "p1", "--contact", IK_MARK],
                                    client_factory=boom)
        self.assertEqual(code, 1)
        self.assertEqual(ui.shown, [])
        self.assertEqual(ui.closed, 1)
        self.assertEqual(err.strip(), uc.error_text("NOT_CONNECTED"))
        self.assertClean(err)

    def test_17_no_window(self):
        def nowin():
            raise RuntimeError(PASSWORD)
        code, err, client, _ = run_main(["--pipe", "p1"], ui_factory=nowin)
        self.assertEqual(code, 1)
        self.assertEqual(err.strip(), r.ERR_NO_WINDOW)
        self.assertEqual(client.entered, 0)
        self.assertClean(err)

    def test_17_open(self):
        # NODE_ALREADY_OPEN -> continuation
        c = FakeClient(exc=FakeCoreError("NODE_ALREADY_OPEN"))
        code, err, c, ui = run_main(["--pipe", "p1", "--contact", IK_A, "--open"], client=c)
        self.assertEqual(code, 0)
        self.assertEqual(c.calls[0][0], "open_node")
        self.assertEqual(len(ui.shown), 1)
        self.assertClean(err)
        # success
        c = FakeClient(lambda name, **kw: {"contacts": []} if name == "contacts_list" else {})
        code, err, c, ui = run_main(["--pipe", "p1", "--open"], client=c)
        self.assertEqual((code, len(ui.shown)), (0, 1))
        # WRONG_PASSWORD -> 1, the window is not shown
        c = FakeClient(exc=FakeCoreError("WRONG_PASSWORD"))
        code, err, c, ui = run_main(["--pipe", "p1", "--contact", IK_A, "--open"], client=c)
        self.assertEqual(code, 1)
        self.assertEqual(ui.shown, [])
        self.assertEqual((c.exited, ui.closed), (1, 1))
        self.assertEqual(err.strip(), uc.error_text("WRONG_PASSWORD"))
        self.assertClean(err)
        # an exception with the password in the text
        c = FakeClient(exc=RuntimeError(PASSWORD))
        code, err, c, ui = run_main(["--pipe", "p1", "--open"], client=c)
        self.assertEqual(code, 1)
        self.assertEqual(err.strip(), uc.ERR_EXCHANGE)
        self.assertClean(err)
        # empty password -> 2
        c = FakeClient({})
        code, err, c, ui = run_main(["--pipe", "p1", "--open"], client=c, prompt=lambda t: "")
        self.assertEqual(code, 2)
        self.assertEqual(c.calls, [])
        self.assertEqual(err.strip(), r.ERR_PASSWORD_EMPTY)

    def test_17_password_passed_only_to_core(self):
        c = FakeClient({})
        run_main(["--pipe", "p1", "--open"], client=c)
        self.assertEqual(c.calls[0], ("open_node", {"password": PASSWORD}))

    def test_18_journal_clean(self):
        # err does not contain the password, text or IK; the ui_chat exceptions — neither
        for exc in (FakeCoreError("WRONG_PASSWORD"), RuntimeError(PASSWORD),
                    LocalIPCError(IK_MARK), FakeCoreError("NODE_NOT_OPEN")):
            code, err, _, _ = run_main(["--pipe", "p1", "--contact", IK_MARK, "--open"],
                                       client=FakeClient(exc=exc))
            self.assertClean(err)
        with self.assertRaises(uc.ChatReplyError) as cm:
            uc.parse_messages_reply({"messages": [{"msg_id": IK_MARK, "text": SECRET_TEXT}]})
        self.assertClean(str(cm.exception))
        self.assertClean(repr(cm.exception))
        with self.assertRaises(uc.CoreBusy) as cm:
            sc = uc.SharedClient(FakeClient({}))
            sc._lock.acquire()
            sc.nowait().call("send", contact=IK_MARK, text=SECRET_TEXT)
        self.assertClean(str(cm.exception))
        for fn in (lambda: uc.do_send(FakeClient(exc=RuntimeError(SECRET_TEXT)), IK_MARK, SECRET_TEXT),
                   lambda: uc.get_message_text(FakeClient(exc=RuntimeError(SECRET_TEXT)),
                                               IK_MARK, MSG_ID),
                   lambda: uc.load_messages(FakeClient(exc=RuntimeError(IK_MARK)), IK_MARK)):
            res = fn()
            self.assertClean(" ".join(str(x) for x in res[:2]))


if __name__ == "__main__":
    unittest.main()
