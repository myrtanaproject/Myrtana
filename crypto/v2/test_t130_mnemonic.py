import test_fastsync  # noqa: F401  synchronous test hook (see test_fastsync.py)

"""The core restore_node command and the ui_mnemonic module.

No network and no tor.exe: fake Tor and SOCKS from test_b2_n2, a temporary store, the
core_ipc.Dispatcher with the window role (as in test_t124_core / test_t125_delivery). tkinter
screens are not tested (no display). The mnemonic, passwords and cards never reach the output.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_t130_mnemonic -v
"""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import bip39
import core_entry
import core_ipc
import local_ipc
import test_b2_n2 as n2
import ui_mnemonic as um
import ui_texts

WINDOW = core_ipc.Peer(role=local_ipc.ROLE_WINDOW)
PASSWORD = "password-for-test-130"          # >= 12 characters
FIXED = bip39.entropy_to_mnemonic(bytes(16))   # valid 12-word mnemonic (fixed entropy)


def _words(m):
    return m.split()


class _Node:
    """One node: its own CoreState (fake Tor/SOCKS) and its own store file."""

    def __init__(self, test, name):
        self.dir = tempfile.mkdtemp(prefix="myrt-t130-")
        test.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, name + ".db")
        self.state = core_entry.CoreState()
        self.state.tor_factory = lambda seed: n2.FakeTor(seed)
        self.state.socks_factory = lambda: n2.FakeSocks()
        test.addCleanup(self.state.close_all)
        self.h = core_entry.handlers(self.state)

    def env(self):
        return mock.patch.dict(os.environ, {"MYRTANA_STORE_PATH": self.path})

    def call(self, name, peer=WINDOW, **kw):
        """Through the real dispatcher: a reply dict with ok/code."""
        disp = core_ipc.Dispatcher(self.h)
        req = {"cmd": name}
        req.update(kw)
        with self.env():
            return core_ipc.decode(disp.handle(json.dumps(req).encode("utf-8"), peer=peer))

    def direct(self, name, *args, **kw):
        with self.env():
            return self.h[name](*args, **kw)

    def restore(self, mnemonic, password=PASSWORD):
        return self.direct("restore_node", WINDOW, password=password, mnemonic=mnemonic)

    def code_of(self, mnemonic, password=PASSWORD, peer=WINDOW):
        with self.assertRaisesCtx() as box:
            self.direct("restore_node", peer, password=password, mnemonic=mnemonic)
        return box[0]

    @contextlib.contextmanager
    def assertRaisesCtx(self):
        box = []
        try:
            yield box
        except core_ipc.CoreError as e:
            box.append(e.code)
            self.last_exc = e
        else:
            box.append(None)

    def card(self):
        return self.direct("own_card", WINDOW)["card"]


class CoreRestoreTests(unittest.TestCase):
    def node(self, name="n"):
        return _Node(self, name)

    def raises(self, node, mnemonic, password=PASSWORD, peer=WINDOW):
        with self.assertRaises(core_ipc.CoreError) as cm:
            node.direct("restore_node", peer, password=password, mnemonic=mnemonic)
        return cm.exception

    # A1
    def test_kat_create_then_restore_same_card(self):
        a = self.node("a")
        rep = a.direct("create_node", password=PASSWORD)
        mnemonic = rep["mnemonic"]
        self.assertEqual(len(_words(mnemonic)), 12)
        card_a = a.card()
        b = self.node("b")
        self.assertNotEqual(a.path, b.path)
        self.assertEqual(b.restore(mnemonic), {})
        card_b = b.card()
        self.assertEqual(card_a, card_b)
        import card as card_mod
        self.assertEqual(card_mod.decode_card(card_a), card_mod.decode_card(card_b))
        # a different password on path B does not change the identity
        c = self.node("c")
        c.restore(mnemonic, password=PASSWORD + "-other")
        self.assertEqual(c.card(), card_a)

    # A2
    def test_bad_checksum(self):
        wl = bip39.load_wordlist()
        words = _words(FIXED)
        bad = None
        for w in wl:
            if w == words[-1]:
                continue
            cand = " ".join(words[:-1] + [w])
            try:
                bip39.mnemonic_to_entropy(cand)
            except Exception:  # noqa: BLE001
                bad = cand
                break
        self.assertIsNotNone(bad)
        n = self.node()
        e = self.raises(n, bad)
        self.assertEqual(e.code, "BAD_MNEMONIC")
        self.assertFalse(os.path.exists(n.path))
        self.assertFalse(n.state.node_open())

    # A3
    def test_wrong_shape_and_unknown_word(self):
        words = _words(FIXED)
        cases = {
            "11 words": " ".join(words[:11]),
            "13 words": " ".join(words + words[:1]),
            "empty": "",
            "whitespace": "   \t ",
            "not in wordlist": " ".join(words[:-1] + ["zzzzzz"]),
            "not latin": " ".join(words[:-1] + ["\u0441\u043b\u043e\u0432\u043e"]),  # non-ASCII input (Cyrillic word): must be rejected
        }
        for name, m in cases.items():
            with self.subTest(case=name):
                n = self.node()
                self.assertEqual(self.raises(n, m).code, "BAD_MNEMONIC")
                self.assertFalse(os.path.exists(n.path))

    def test_bad_arg_types(self):
        n = self.node()
        self.assertEqual(self.raises(n, 123).code, "BAD_ARG")
        self.assertEqual(self.raises(n, FIXED, password=None).code, "BAD_ARG")

    # A4
    def test_password_policy(self):
        n = self.node()
        # whatever create_node returns for a short password, restore_node returns the same
        with self.assertRaises(core_ipc.CoreError) as cm0:
            n.direct("create_node", password="short-pw")
        self.assertEqual(cm0.exception.code, "PASSWORD_POLICY")
        e = self.raises(n, FIXED, password="short-pw")
        self.assertEqual(e.code, "PASSWORD_POLICY")
        self.assertFalse(os.path.exists(n.path))
        self.assertFalse(n.state.node_open())

    # A5
    def test_node_already_open(self):
        n = self.node()
        n.restore(FIXED)
        self.assertTrue(n.state.node_open())
        n2_ = self.node("second")
        n2_.state = n.state
        n2_.h = n.h
        self.assertEqual(self.raises(n2_, FIXED).code, "NODE_ALREADY_OPEN")
        self.assertFalse(os.path.exists(n2_.path))

    # A6
    def test_store_exists_not_overwritten(self):
        n = self.node()
        with open(n.path, "wb") as f:
            f.write(b"existing")
        self.assertEqual(self.raises(n, FIXED).code, "STORE_EXISTS")
        with open(n.path, "rb") as f:
            self.assertEqual(f.read(), b"existing")
        self.assertFalse(n.state.node_open())

    # A7
    def test_normalization_same_identity(self):
        a = self.node("a")
        a.restore(FIXED)
        base = a.card()
        words = _words(FIXED)
        messy = "  " + "   ".join(w.upper() if i % 2 else w.capitalize()
                                 for i, w in enumerate(words)) + " \n\t"
        b = self.node("b")
        b.restore(messy)
        self.assertEqual(b.card(), base)
        self.assertEqual(core_entry._canonical_mnemonic(messy), FIXED)
        self.assertEqual(core_entry._canonical_mnemonic(FIXED), FIXED)

    # A8
    def test_forbidden_role(self):
        peers = {"core": core_ipc.Peer(role="core"), "other": core_ipc.Peer(role="x"),
                 "empty": core_ipc.Peer(role=""), "bare": core_ipc.Peer(), "None": None}
        for name, peer in peers.items():
            with self.subTest(peer=name):
                n = self.node()
                self.assertEqual(self.raises(n, FIXED, peer=peer).code, "FORBIDDEN_ROLE")
                rep = n.call("restore_node", peer=peer, password=PASSWORD, mnemonic=FIXED)
                self.assertEqual(rep, {"ok": False, "code": "FORBIDDEN_ROLE"})
                self.assertFalse(os.path.exists(n.path))
                self.assertFalse(n.state.node_open())
        # no peer at all
        n = self.node()
        with n.env(), self.assertRaises(core_ipc.CoreError) as cm:
            n.h["restore_node"](password=PASSWORD, mnemonic=FIXED)
        self.assertEqual(cm.exception.code, "FORBIDDEN_ROLE")

    # A9
    def test_reply_and_errors_have_no_mnemonic(self):
        n = self.node()
        rep = n.call("restore_node", password=PASSWORD, mnemonic=FIXED)
        self.assertEqual(rep, {"ok": True})
        self.assertNotIn("mnemonic", rep)
        n2_ = self.node("b")
        self.assertEqual(n2_.direct("restore_node", WINDOW, password=PASSWORD, mnemonic=FIXED), {})
        words = _words(FIXED)
        bad_inputs = [
            (" ".join(words[:-1] + ["zzzzzz"]), PASSWORD),
            (" ".join(words[:11]), PASSWORD),
            (FIXED, "short-pw"),
        ]
        for m, pw in bad_inputs:
            e = self.raises(self.node(), m, password=pw)
            self.assertIsInstance(e.code, str)
            for w in set(words):
                if len(w) > 3:
                    self.assertNotIn(w, str(e))
                    self.assertNotIn(w, e.code)
            self.assertNotIn(FIXED, str(e))
            self.assertNotIn(pw, str(e))
        # open node and existing store
        e = self.raises(n, FIXED)
        self.assertEqual(e.code, "NODE_ALREADY_OPEN")
        self.assertNotIn(FIXED, str(e))
        # dispatcher error reply
        err = n.call("restore_node", password=PASSWORD, mnemonic=FIXED)
        self.assertEqual(err, {"ok": False, "code": "NODE_ALREADY_OPEN"})

    # A10
    def test_no_mnemonic_in_stdout_stderr(self):
        words = _words(FIXED)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            n = self.node()
            r1 = n.call("restore_node", password=PASSWORD, mnemonic=FIXED)
            r2 = n.call("restore_node", password=PASSWORD, mnemonic=FIXED)       # already open
            r3 = self.node("b").call("restore_node", password=PASSWORD,
                                     mnemonic=" ".join(words[:-1] + ["zzzzzz"]))
            r4 = self.node("c").call("restore_node", password="short-pw", mnemonic=FIXED)
        self.assertEqual(r1, {"ok": True})
        self.assertEqual(r2["code"], "NODE_ALREADY_OPEN")
        self.assertEqual(r3["code"], "BAD_MNEMONIC")
        self.assertEqual(r4["code"], "PASSWORD_POLICY")
        captured = out.getvalue() + err.getvalue()
        for text in (json.dumps(r1), json.dumps(r2), json.dumps(r3), json.dumps(r4), captured):
            self.assertNotIn(FIXED, text)
            for w in set(words):
                if len(w) > 3:
                    self.assertNotIn(w, text)
        self.assertNotIn(PASSWORD, captured)

    # A11
    def test_no_mnemonic_in_logging(self):
        import logging

        class Collect(logging.Handler):
            def __init__(self):
                super().__init__(logging.NOTSET)
                self.records = []

            def emit(self, record):
                self.records.append(record)

        # a second, random mnemonic: different words (create_node on path A)
        a = self.node("a")
        rnd = a.direct("create_node", password=PASSWORD)["mnemonic"]
        if not isinstance(rnd, str):
            rnd = " ".join(rnd)
        words = _words(FIXED)
        bad = " ".join(words[:-1] + ["zzzzzz"])

        root = logging.getLogger()
        handler = Collect()
        old_level, old_disable = root.level, logging.root.manager.disable
        touched = []
        root.addHandler(handler)
        root.setLevel(logging.NOTSET)
        logging.disable(logging.NOTSET)
        for lg in list(logging.root.manager.loggerDict.values()):
            if isinstance(lg, logging.Logger) and not lg.propagate:
                lg.addHandler(handler)
                touched.append(lg)
        try:
            # capture works: a probe record reaches the handler
            logging.getLogger("t130.probe").warning("probe-%s", "marker")
            self.assertEqual(len(handler.records), 1)
            del handler.records[:]

            ok_node = self.node("ok")
            self.assertEqual(ok_node.restore(FIXED), {})                    # success
            self.assertEqual(self.node("b").restore(rnd), {})               # success, another mnemonic
            self.assertEqual(self.raises(self.node("e1"), bad).code, "BAD_MNEMONIC")
            self.assertEqual(self.raises(self.node("e2"), FIXED, password="short").code,
                             "PASSWORD_POLICY")
            self.assertEqual(self.raises(ok_node, FIXED).code, "NODE_ALREADY_OPEN")
            self.assertEqual(ok_node.call("restore_node", password=PASSWORD,
                                          mnemonic=FIXED)["code"], "NODE_ALREADY_OPEN")
        finally:
            root.removeHandler(handler)
            for lg in touched:
                lg.removeHandler(handler)
            root.setLevel(old_level)
            logging.disable(old_disable)

        needles = {FIXED, rnd, PASSWORD, "short", bad}
        needles |= {w for w in set(words) | set(_words(rnd)) if len(w) > 3}
        for rec in handler.records:
            parts = [rec.getMessage(), repr(rec.args), repr(rec.msg), rec.exc_text or ""]
            if rec.exc_info:
                parts.append("".join(logging.Formatter().formatException(rec.exc_info)))
            if rec.stack_info:
                parts.append(rec.stack_info)
            text = "\n".join(parts)
            for s in needles:
                # do not print the secret value in the failure message
                self.assertFalse(s in text, "secret leaked into a log record")


# ====================================================================== ui_mnemonic

class FakeClient:
    def __init__(self, error_code=None, reply=None):
        self.calls = []
        self.error_code = error_code
        self.reply = {} if reply is None else reply

    def call(self, name, **kwargs):
        self.calls.append((name, kwargs))
        if self.error_code is not None:
            raise core_ipc.CoreError(self.error_code)
        return self.reply


W12 = ["abandon"] * 11 + ["about"]
TEXT12 = " ".join(W12)


class UiMnemonicTests(unittest.TestCase):
    # B1
    def test_format_lines(self):
        words = [f"w{i}" for i in range(1, 13)]
        words = ["alpha", "beta", "gamma", "delta", "eps", "zeta", "eta", "theta", "iota",
                 "kappa", "lambda", "mu"]
        lines = um.format_mnemonic_lines(words)
        self.assertEqual(len(lines), 12)
        for i, (line, w) in enumerate(zip(lines, words), 1):
            self.assertEqual(line, "%d. %s" % (i, w))
        with self.assertRaises(ValueError):
            um.format_mnemonic_lines(words[:11])
        with self.assertRaises(ValueError):
            um.format_mnemonic_lines(" ".join(words))
        with self.assertRaises(ValueError):
            um.format_mnemonic_lines(None)
        with self.assertRaises(ValueError):
            um.format_mnemonic_lines(words[:11] + [""])

    # B2
    def test_validate(self):
        self.assertEqual(um.validate_restore_input(""), (False, um.ERR_EMPTY))
        self.assertEqual(um.validate_restore_input("   \n"), (False, um.ERR_EMPTY))
        self.assertEqual(um.validate_restore_input(" ".join(W12[:11])),
                         (False, um.ERR_WORD_COUNT))
        self.assertEqual(um.validate_restore_input(TEXT12 + " abandon"),
                         (False, um.ERR_WORD_COUNT))
        self.assertEqual(um.validate_restore_input(" ".join(W12[:11] + ["abou7"])),
                         (False, um.ERR_WORD_CHARS))
        self.assertEqual(um.validate_restore_input(" ".join(W12[:11] + ["123"])),
                         (False, um.ERR_WORD_CHARS))
        # non-ASCII input (Cyrillic word): must be rejected
        self.assertEqual(um.validate_restore_input(" ".join(W12[:11] + ["\u0441\u043b\u043e\u0432\u043e"])),
                         (False, um.ERR_WORD_CHARS))
        self.assertEqual(um.validate_restore_input(TEXT12), (True, ""))
        self.assertEqual(um.validate_restore_input("  " + TEXT12.upper() + "\n"), (True, ""))

    # B3
    def test_normalize(self):
        messy = "  ABANDON \t Abandon\n" + " ".join(W12[2:]).upper() + "  "
        self.assertEqual(um.normalize_restore_input(messy), TEXT12)
        self.assertEqual(um.normalize_restore_input(TEXT12), TEXT12)

    # B4
    def test_backup_result(self):
        self.assertEqual(um.backup_result_from_core({"mnemonic": TEXT12, "warning": "w"}), W12)
        self.assertEqual(um.backup_result_from_core({"mnemonic": list(W12)}), W12)
        for bad in (None, "string", [], {}, {"mnemonic": None}, {"mnemonic": " ".join(W12[:11])},
                    {"mnemonic": W12[:11]}, {"mnemonic": 5}, {"warning": "w"}):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(um.MnemonicReplyError) as cm:
                    um.backup_result_from_core(bad)
                self.assertIsInstance(cm.exception, ValueError)
                self.assertEqual(str(cm.exception), um.ERR_BAD_REPLY)

    # B5
    def test_restore_error_text(self):
        codes = ["BAD_MNEMONIC", "PASSWORD_POLICY", "NODE_ALREADY_OPEN", "STORE_EXISTS",
                 "STORAGE_ERROR", "TOR_START_FAILED", "NODE_NEEDS_MNEMONIC", "FORBIDDEN_ROLE",
                 "BAD_ARG", "NOT_CONNECTED", "INTERNAL"]
        for code in codes:
            with self.subTest(code=code):
                t = um.restore_error_text(code)
                self.assertTrue(t)
                self.assertNotEqual(t, um.ERR_UNKNOWN)
                self.assertNotIn(code, t)
        self.assertEqual(um.restore_error_text("PASSWORD_POLICY"), ui_texts.PASSWORD_TOO_SHORT_TEXT)
        for code in ("NO_SUCH_CODE", "", None, 5):
            self.assertEqual(um.restore_error_text(code), um.ERR_UNKNOWN)

    # B6
    def test_do_restore_success_normalizes(self):
        c = FakeClient()
        res = um.do_restore(c, "  " + TEXT12.upper() + "  \n", "password-12345678")
        self.assertEqual(res, (True, um.RESTORE_DONE))
        self.assertEqual(c.calls, [("restore_node",
                                    {"password": "password-12345678", "mnemonic": TEXT12})])

    def test_do_restore_core_errors(self):
        for code in ("BAD_MNEMONIC", "PASSWORD_POLICY", "STORE_EXISTS", "WEIRD"):
            with self.subTest(code=code):
                c = FakeClient(error_code=code)
                ok, text = um.do_restore(c, TEXT12, "password-12345678")
                self.assertFalse(ok)
                self.assertEqual(text, um.restore_error_text(code))
                self.assertEqual(len(c.calls), 1)

    def test_do_restore_non_core_exception(self):
        class Boom:
            def call(self, name, **kw):
                raise RuntimeError(TEXT12)
        ok, text = um.do_restore(Boom(), TEXT12, "password-12345678")
        self.assertFalse(ok)
        self.assertNotIn("abandon", text)

    def test_do_restore_empty_password_no_call(self):
        c = FakeClient()
        self.assertEqual(um.do_restore(c, TEXT12, ""), (False, um.ERR_PASSWORD_EMPTY))
        self.assertEqual(um.do_restore(c, TEXT12, None), (False, um.ERR_PASSWORD_EMPTY))
        self.assertEqual(c.calls, [])

    def test_do_restore_bad_input_no_call(self):
        c = FakeClient()
        self.assertEqual(um.do_restore(c, "", "password-12345678"), (False, um.ERR_EMPTY))
        self.assertEqual(um.do_restore(c, "one two", "password-12345678")[1], um.ERR_WORD_COUNT)
        self.assertEqual(c.calls, [])

    def test_import_without_tkinter(self):
        code = ("import sys, ui_mnemonic; "
                "sys.exit(0 if 'tkinter' not in sys.modules else 1)")
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        here = os.path.dirname(os.path.abspath(__file__))
        r = subprocess.run([sys.executable, "-B", "-c", code], cwd=here, env=env,
                           capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
