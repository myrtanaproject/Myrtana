"""Package D, step 3: Safety Number, interface texts, the core and client protocol (core_ipc, core_entry,
core_client). The old channel\\ is not imported.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_core -v

Tests without the OS channel — in memory (a pair of queues). The end-to-end test through a named pipe — only on
Windows; there a failure is a fail, not a skip (verifier's decision, 2026-11-22).
"""

import os
import queue
import sys
import threading
import unittest

import core_client
import core_entry
import core_ipc
import local_ipc as li
import safety_number as sn
import storage
import ui_texts

IK_A = bytes(range(32))
IK_B = bytes(range(1, 33))


class SafetyNumberTests(unittest.TestCase):
    def test_length_and_digits(self):
        d = sn.safety_number_digits(IK_A, IK_B)
        self.assertEqual(len(d), 60)
        self.assertTrue(d.isdigit() and d.isascii())

    def test_symmetric(self):
        self.assertEqual(sn.safety_number_digits(IK_A, IK_B), sn.safety_number_digits(IK_B, IK_A))

    def test_deterministic(self):
        self.assertEqual(sn.safety_number_digits(IK_A, IK_B), sn.safety_number_digits(IK_A, IK_B))

    def test_different_keys_differ(self):
        other = bytes(range(2, 34))
        self.assertNotEqual(sn.safety_number_digits(IK_A, IK_B), sn.safety_number_digits(IK_A, other))

    def test_bad_length_refused(self):
        for bad in (b"", bytes(31), bytes(33), "x" * 32):
            with self.subTest(len=len(bad) if isinstance(bad, bytes) else "str"):
                with self.assertRaises(ValueError):
                    sn.safety_number_digits(bad, IK_B)

    def test_display_groups_of_five(self):
        d = sn.safety_number_digits(IK_A, IK_B)
        shown = sn.format_for_display(d)
        self.assertEqual(shown.replace(" ", ""), d)
        self.assertEqual(len(shown.split(" ")), 12)
        self.assertTrue(all(len(g) == 5 for g in shown.split(" ")))

    def test_confirm_exact_and_spaced(self):
        d = sn.safety_number_digits(IK_A, IK_B)
        self.assertTrue(sn.confirm_manually(d, d))
        self.assertTrue(sn.confirm_manually(d, sn.format_for_display(d)))

    def test_confirm_rejects_wrong_and_malformed(self):
        d = sn.safety_number_digits(IK_A, IK_B)
        wrong = ("0" if d[0] != "0" else "1") + d[1:]
        self.assertFalse(sn.confirm_manually(d, wrong))
        self.assertFalse(sn.confirm_manually(d, d[:59]))
        self.assertFalse(sn.confirm_manually(d, d + "0"))
        self.assertFalse(sn.confirm_manually(d, d[:59] + "x"))
        self.assertFalse(sn.confirm_manually(d, d[:59] + "٠"))  # Arabic digit, not ASCII
        self.assertFalse(sn.confirm_manually(d, ""))


class SafetyNumberVectorTests(unittest.TestCase):
    r"""Reference vectors of section 10 (step C of package D). The strings were obtained in two independent
    ways, PBKDF2 (openssl kdf and hashlib), and matched; see docs\vectors-safety-number.md.
    Mandatory cases: only byte[0], only byte[31], IK_A == IK_B, reversed order of the pair."""

    VECTORS = [
        ('pair-1',
         '627e5c8a08e49f3bddd86ad0f34944dbf5cc7b812d6ccb79e0d4a04ac50f0083',
         '2a2632c76c824762a511a51d09a97aa7d2a614ff6ca79f3792cd4cd2914ff9e1',
         '493365529703247606146653638644002006171909839910533988462397'),
        ('pair-2',
         '983b57429a42b7436036e72e1f79235f4b7d5b414212c5565eece27e3270d39f',
         'a57e9300913ac2462dd1f7f9303deb42f6eee11ebfc463b31cea3fd5f14c55f8',
         '819559318044641697503157294440008374256693652264820760774594'),
        ('pair-3',
         'dc7f9a48cd337bb57029dd41a038382127b12593d8fee2d45d1d7644bab4c209',
         'b8970c070c553d7434aa008222c05ecdfd464c6430fd7f02269809a26f70962b',
         '635364906569072588564292878291060076573181561514124769589362'),
        ('pair-4',
         '76837a26e687a7beb5befeac601da7a6bbb9d83760758d6753930af1de138119',
         'eb3a6bbe3585f3780d64f89a9f2a42f2dca62a66bf158e16e2d6986771510b23',
         '433493239450872369433398890650971673962293141097175658507476'),
        ('pair-5',
         '9900d050748a8cf53bb9df18c4122488613e779e9e10bdca1179f4567394ec7f',
         '907400eff6321198168a6347bb00e44677622a7cb81939baa9dbddcbc5fea448',
         '775425040812553546174516909462749392013022464704277947571200'),
        ('only-byte0',
         '01e528b47ee91f520af321fdc389c4895455876b1583920d499a4efbe3912ae2',
         '00e528b47ee91f520af321fdc389c4895455876b1583920d499a4efbe3912ae2',
         '894709806729133649234361121587598148365726545094725209454800'),
        ('only-byte31',
         '01e528b47ee91f520af321fdc389c4895455876b1583920d499a4efbe3912ae2',
         '01e528b47ee91f520af321fdc389c4895455876b1583920d499a4efbe3912a62',
         '667109502724426559063962076783931196320618421054865003360450'),
        ('equal-keys',
         '01e528b47ee91f520af321fdc389c4895455876b1583920d499a4efbe3912ae2',
         '01e528b47ee91f520af321fdc389c4895455876b1583920d499a4efbe3912ae2',
         '460927751396399704671229383930548085287138167455157742478141'),
        ('pair-1-reversed',
         '2a2632c76c824762a511a51d09a97aa7d2a614ff6ca79f3792cd4cd2914ff9e1',
         '627e5c8a08e49f3bddd86ad0f34944dbf5cc7b812d6ccb79e0d4a04ac50f0083',
         '493365529703247606146653638644002006171909839910533988462397'),
    ]

    def test_vectors_match(self):
        for name, ik_a, ik_b, digits in self.VECTORS:
            with self.subTest(name=name):
                got = sn.safety_number_digits(bytes.fromhex(ik_a), bytes.fromhex(ik_b))
                self.assertEqual(got, digits)

    def test_reversed_order_same_string(self):
        by_name = {v[0]: v for v in self.VECTORS}
        self.assertEqual(sn.safety_number_digits(bytes.fromhex(by_name["pair-1"][2]),
                                                 bytes.fromhex(by_name["pair-1"][1])),
                         by_name["pair-1"][3])



class UiTextTests(unittest.TestCase):
    def test_error_texts_exact(self):
        self.assertEqual(ui_texts.ERR_UNREACHABLE,
                         "[ERR_UNREACHABLE] Contact is not responding (retry limit reached). "
                         "The queue is frozen until the node responds or the session is reset manually.")
        self.assertEqual(ui_texts.WAIT_BUNDLE,
                         "[WAIT_BUNDLE] Waiting for the contact's key bundle. The queue is paused.")
        self.assertEqual(ui_texts.DELIVERY_EXPIRED, "Delivery period expired")

    def test_hard_reset_warning_exact(self):
        self.assertIn("Type \"DELETE DATABASE\" to create ",
                      ui_texts.HARD_RESET_WARNING)
        self.assertTrue(ui_texts.HARD_RESET_WARNING.startswith(
            "Warning: The database is encrypted and unavailable."))

    def test_queue_states_match_storage(self):
        self.assertEqual(ui_texts.queue_state_text(storage.SQ_WAITING_KEYS), ui_texts.WAIT_BUNDLE)
        self.assertEqual(ui_texts.queue_state_text(storage.SQ_EXPIRED), ui_texts.DELIVERY_EXPIRED)

    def test_unknown_queue_state_refused(self):
        with self.assertRaises(ValueError):
            ui_texts.queue_state_text("SENT")

    def test_mnemonic_warning_exact(self):
        self.assertEqual(ui_texts.MNEMONIC_WARNING,
                         "Save your recovery phrase: without it, the node cannot be recovered "
                         "if you forget the password.")

    def test_hard_reset_word_exact_only(self):
        self.assertTrue(ui_texts.hard_reset_word_ok("DELETE DATABASE"))
        for bad in ("delete database", "DELETE DATABASE ", " DELETE DATABASE", "DELETE", "", None):
            with self.subTest(bad=bad):
                self.assertFalse(ui_texts.hard_reset_word_ok(bad))


class _MemConn(li.LocalConnection):
    """One side of the connection in memory: input and output are queues; None in the queue means closed."""

    def __init__(self, inbox, outbox):
        self._in, self._out = inbox, outbox
        self._closed = False

    def recv_bytes(self):
        data = self._in.get(timeout=5)
        if data is None:
            raise li.LocalIPCError("connection closed")
        return data

    def send_bytes(self, data):
        self._out.put(bytes(data))

    def peer_sid(self):
        return None

    def close(self):
        if not self._closed:
            self._closed = True
            self._out.put(None)


def _pair():
    a, b = queue.Queue(), queue.Queue()
    return _MemConn(a, b), _MemConn(b, a)


class _OnceListener(li.LocalListener):
    def __init__(self, conn):
        self._conn = conn

    def accept(self):
        if self._conn is None:
            raise li.LocalIPCError("channel closed")
        c, self._conn = self._conn, None
        return c

    def close(self):
        self._conn = None


class ConnectionDropTests(unittest.TestCase):
    """The client closed the channel before the response, or the response is over the limit: the core must not crash."""

    class _DroppingConn(li.LocalConnection):
        def __init__(self, request):
            self._req = [request]

        def recv_bytes(self):
            if not self._req:
                raise li.LocalIPCError("connection closed")
            return self._req.pop()

        def send_bytes(self, data):
            raise li.LocalIPCError("connection closed by the client")

        def peer_sid(self):
            return None

        def close(self):
            pass

    def test_client_closed_before_reply_does_not_raise(self):
        conn = self._DroppingConn(core_ipc.encode({"cmd": "ping"}))
        core_ipc.serve_connection(conn, core_ipc.Dispatcher(core_entry.handlers()))  # must not raise

    def test_oversized_reply_becomes_internal_code(self):
        big = {"big": "x" * (core_ipc.MAX_REQUEST + 10)}
        reply = core_ipc.Dispatcher({"big": lambda: big}).handle(core_ipc.encode({"cmd": "big"}))
        self.assertEqual(core_ipc.decode(reply), {"ok": False, "code": "INTERNAL"})


class DispatcherTests(unittest.TestCase):
    def setUp(self):
        self.d = core_ipc.Dispatcher({
            "echo": lambda text: {"text": text},
            "boom": lambda: (_ for _ in ()).throw(RuntimeError("IK secret " + "ab" * 32)),
            "refuse": lambda: (_ for _ in ()).throw(core_ipc.CoreError("NODE_NOT_OPEN")),
        })

    def _reply(self, raw):
        return core_ipc.decode(self.d.handle(raw))

    def test_ok(self):
        self.assertEqual(self._reply('{"cmd":"echo","text":"hello"}'.encode("utf-8")),
                         {"ok": True, "text": "hello"})

    def test_unknown_cmd(self):
        self.assertEqual(self._reply(b'{"cmd":"nope"}'), {"ok": False, "code": "UNKNOWN_CMD"})
        self.assertEqual(self._reply(b'{"x":1}'), {"ok": False, "code": "UNKNOWN_CMD"})

    def test_bad_json_and_non_object(self):
        self.assertEqual(self._reply(b"not json"), {"ok": False, "code": "BAD_REQUEST"})
        self.assertEqual(self._reply(b"[1,2]"), {"ok": False, "code": "BAD_REQUEST"})

    def test_bad_arg(self):
        self.assertEqual(self._reply(b'{"cmd":"echo"}'), {"ok": False, "code": "BAD_ARG"})

    def test_core_error_code_passed(self):
        self.assertEqual(self._reply(b'{"cmd":"refuse"}'), {"ok": False, "code": "NODE_NOT_OPEN"})

    def test_internal_error_hides_text(self):
        raw = self.d.handle(b'{"cmd":"boom"}')
        self.assertEqual(core_ipc.decode(raw), {"ok": False, "code": "INTERNAL"})
        self.assertNotIn(b"ab" * 8, raw)

    def test_oversized_request_refused(self):
        big = b'{"cmd":"echo","text":"' + b"x" * (core_ipc.MAX_REQUEST + 10) + b'"}'
        self.assertEqual(self._reply(big), {"ok": False, "code": "BAD_REQUEST"})


class ClientServerMemTests(unittest.TestCase):
    def _run(self, client_fn):
        srv_side, cli_side = _pair()
        t = threading.Thread(target=core_ipc.serve,
                             args=(_OnceListener(srv_side), core_ipc.Dispatcher(core_entry.handlers())),
                             daemon=True)
        t.start()
        cc = core_ipc.CoreClientConnection(cli_side)
        try:
            return client_fn(cc)
        finally:
            cc.close()
            t.join(5)
            self.assertFalse(t.is_alive())

    def test_ping(self):
        self.assertEqual(self._run(lambda c: c.call("ping")), {"ok": True, "pong": True})

    def test_error_raises_core_error(self):
        with self.assertRaises(core_ipc.CoreError) as cm:
            self._run(lambda c: c.call("queue", contact="00" * 32))
        self.assertEqual(cm.exception.code, "NODE_NOT_OPEN")

    def test_safety_number_over_protocol(self):
        r = self._run(lambda c: c.call("safety_number", ik_a=IK_A.hex(), ik_b=IK_B.hex()))
        self.assertEqual(r["digits"], sn.safety_number_digits(IK_A, IK_B))
        self.assertEqual(r["display"], sn.format_for_display(r["digits"]))


class EntryHandlerTests(unittest.TestCase):
    def setUp(self):
        self.h = core_entry.handlers()

    def test_texts_present(self):
        t = self.h["texts"]()["texts"]
        self.assertEqual(t["WAIT_BUNDLE"], ui_texts.WAIT_BUNDLE)
        self.assertEqual(t["HARD_RESET_WORD"], "DELETE DATABASE")
        self.assertEqual(t["MNEMONIC_WARNING"], ui_texts.MNEMONIC_WARNING)

    def test_queue_state(self):
        self.assertEqual(self.h["queue_state"](status="EXPIRED")["text"], ui_texts.DELIVERY_EXPIRED)
        with self.assertRaises(core_ipc.CoreError) as cm:
            self.h["queue_state"](status="SENT")
        self.assertEqual(cm.exception.code, "BAD_ARG")

    def test_safety_number_bad_hex(self):
        for bad in ("zz", "00" * 31, 5, None):
            with self.subTest(bad=bad):
                with self.assertRaises(core_ipc.CoreError) as cm:
                    self.h["safety_number"](ik_a=bad, ik_b=IK_B.hex())
                self.assertEqual(cm.exception.code, "BAD_ARG")

    def test_hard_reset_check(self):
        self.assertEqual(self.h["hard_reset_check"](word="DELETE DATABASE"), {"confirmed": True})
        self.assertEqual(self.h["hard_reset_check"](word="delete database"), {"confirmed": False})

    def test_node_commands_not_open(self):
        calls = {"pending_hard_reset": {}, "queue": {"contact": "00" * 32}, "send": {}}
        for cmd, args in calls.items():
            with self.subTest(cmd=cmd):
                with self.assertRaises(core_ipc.CoreError) as cm:
                    self.h[cmd](**args)
                self.assertEqual(cm.exception.code, "NODE_NOT_OPEN")


class PipeEndToEndTests(unittest.TestCase):
    """End-to-end test: the core and the client on a real named pipe. Windows only; otherwise the whole test is skipped."""

    @unittest.skipUnless(sys.platform == "win32", "end-to-end channel test — Windows only")
    def test_ping_and_hard_reset_over_pipe(self):
        name = "myrt-core-" + os.urandom(6).hex()
        holder = []

        def factory(n, role):
            self.assertEqual(role, li.ROLE_WINDOW)
            try:
                holder.append(li.open_listener(n, role))
            except li.LocalIPCError as e:
                raise AssertionError("named pipe not created on Windows: %s" % e) from None
            return holder[-1]

        t = threading.Thread(target=core_entry.run, args=(name,),
                             kwargs={"listener_factory": factory}, daemon=True)
        t.start()
        for _ in range(200):
            if holder:
                break
            threading.Event().wait(0.02)
        self.assertTrue(holder, "receiver not created")
        try:
            with core_client.CoreClient(name) as c:
                self.assertEqual(c.call("ping"), {"ok": True, "pong": True})
                self.assertEqual(c.call("hard_reset_check", word="DELETE DATABASE"),
                                 {"ok": True, "confirmed": True})
        finally:
            holder[0].close()
            t.join(10)
        self.assertFalse(t.is_alive(), "core did not stop after close()")


class NoChannelImportTests(unittest.TestCase):
    """The new modules do not import the old channel package."""

    def test_no_channel_import(self):
        here = os.path.dirname(os.path.abspath(core_entry.__file__))
        for mod in ("core_entry.py", "core_client.py", "core_ipc.py", "ui_texts.py",
                    "safety_number.py", "local_ipc.py", "local_ipc_win.py"):
            with self.subTest(module=mod):
                with open(os.path.join(here, mod), encoding="utf-8") as f:
                    text = f.read()
                self.assertNotIn("import channel", text)
                self.assertNotIn("from channel", text)


if __name__ == "__main__":
    unittest.main()
