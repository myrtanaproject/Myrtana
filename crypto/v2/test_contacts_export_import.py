import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)

"""Export and import of contacts (contacts_file and the core commands export_contacts, import_contacts).

Without network and without tor.exe: a fake Tor and SOCKS from test_b2_n2, a temporary storage, the core_ipc.Dispatcher
with the window role. Passwords, IKs, onions, names and file contents are not printed. Temporary files are in
tempfile.mkdtemp outside the repository.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -B -m unittest test_contacts_export_import -v
"""

import base64
import contextlib
import hashlib
import json
import logging
import os
import shutil
import tempfile
import unittest
from unittest import mock

import contacts_file
import core_entry
import core_ipc
import local_ipc
import test_b2_n2 as n2

WINDOW = core_ipc.Peer(role=local_ipc.ROLE_WINDOW)
OTHER = core_ipc.Peer(role=local_ipc.ROLE_CHANNEL)
PASSWORD = "password-for-test-133"            # >= 12 characters
PASSWORD2 = "other-password-133-xyz"
NAMES = ["Alice-133", "Bob Test", "Carol 133"]


class _Node:
    """One node: own CoreState (fake Tor/SOCKS), own storage file."""

    def __init__(self, base, name):
        self.path = os.path.join(base, name + ".db")
        self.state = core_entry.CoreState()
        self.state.tor_factory = lambda seed: n2.FakeTor(seed)
        self.state.socks_factory = lambda: n2.FakeSocks()
        self.h = core_entry.handlers(self.state)

    def close(self):
        self.state.close_all()

    def env(self):
        return mock.patch.dict(os.environ, {"MYRTANA_STORE_PATH": self.path})

    def direct(self, name, *args, peer=WINDOW, **kw):
        with self.env():
            fn = self.h[name]
            if getattr(fn, "core_wants_peer", False):
                return fn(peer, *args, **kw)
            return fn(*args, **kw)

    def call(self, name, peer=WINDOW, **kw):
        disp = core_ipc.Dispatcher(self.h)
        req = {"cmd": name}
        req.update(kw)
        with self.env():
            return core_ipc.decode(disp.handle(json.dumps(req).encode("utf-8"), peer=peer))

    def code(self, name, peer=WINDOW, **kw):
        """Command error code (direct call); None means no error. Exception texts are checked
        for the absence of passwords in test methods via self.last_exc."""
        try:
            self.direct(name, peer=peer, **kw)
        except core_ipc.CoreError as e:
            self.last_exc = e
            return e.code
        return None

    def create(self):
        self.direct("create_node", password=PASSWORD)

    def add_contact(self, card_text, name):
        rep = self.direct("card_import_prepare", card=card_text)
        self.direct("card_import_confirm", token=rep["token"], display_name=name)

    def contacts(self):
        rows = self.state.node.run(contacts_file.list_for_export)
        return [(bytes(ik), onion, name) for ik, onion, name in rows]


class ContactsFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = tempfile.mkdtemp(prefix="myrt-t133-base-")
        cls.nodes = []
        donors = []
        for i in range(3):
            d = cls._mk("d%d" % i)
            d.create()
            donors.append(d.direct("own_card")["card"])
        cls.a = cls._mk("a")
        cls.a.create()
        for card_text, name in zip(donors, NAMES):
            cls.a.add_contact(card_text, name)
        cls.contacts_a = cls.a.contacts()
        cls.good = os.path.join(cls.base, "good.bin")
        cls.a.direct("export_contacts", password=PASSWORD, path=cls.good)
        with open(cls.good, "rb") as f:
            cls.good_data = f.read()

    @classmethod
    def _mk(cls, name):
        n = _Node(cls.base, name)
        cls.nodes.append(n)
        return n

    @classmethod
    def tearDownClass(cls):
        for n in cls.nodes:
            n.close()
        shutil.rmtree(cls.base, True)

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="myrt-t133-")
        self.assertFalse(os.path.normcase(self.tmp).startswith(
            os.path.normcase(core_entry._REPO_ROOT)))

    def tearDown(self):
        shutil.rmtree(self.tmp, True)

    def p(self, name):
        return os.path.join(self.tmp, name)

    def write(self, name, data):
        path = self.p(name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def fresh(self, name, contacts=0):
        n = self._mk(name)
        n.create()
        return n

    def import_code(self, node, data, password=PASSWORD):
        path = self.write("in-%d.bin" % len(os.listdir(self.tmp)), data)
        return node.code("import_contacts", password=password, path=path)

    # 1
    def test_01_round_trip(self):
        self.assertEqual(len(self.contacts_a), 3)
        b = self.fresh("b1")
        self.assertEqual(b.contacts(), [])
        rep = b.direct("import_contacts", password=PASSWORD, path=self.good)
        self.assertEqual(rep, {"added": 3})
        self.assertEqual(b.contacts(), self.contacts_a)
        self.assertEqual(sorted(c[2] for c in b.contacts()), sorted(NAMES))
        # format: header and size
        self.assertEqual(self.good_data[:16], contacts_file.MAGIC)
        self.assertEqual(self.good_data[:60], contacts_file._header(
            self.good_data[32:48], self.good_data[48:60]))
        self.assertGreaterEqual(len(self.good_data), contacts_file.MIN_FILE_SIZE)

    # 2
    def test_02_wrong_password(self):
        b = self.fresh("b2")
        self.assertEqual(self.import_code(b, self.good_data, PASSWORD2), "BAD_PASSWORD")
        self.assertNotIn(PASSWORD2, str(b.last_exc))
        self.assertNotIn(PASSWORD2, repr(b.last_exc))
        self.assertEqual(b.contacts(), [])
        path = self.write("w.bin", self.good_data)
        resp = b.call("import_contacts", password=PASSWORD2, path=path)
        self.assertEqual(resp["code"], "BAD_PASSWORD")
        self.assertNotIn(PASSWORD2, json.dumps(resp, ensure_ascii=False))

    # 3
    def test_03_flipped_byte_bad_file(self):
        b = self.fresh("b3")
        n = len(self.good_data)
        for off in (0, 20, 40, 70, 100, n // 2, n - 40, n - 1):
            bad = bytearray(self.good_data)
            bad[off] ^= 0x01
            self.assertEqual(self.import_code(b, bytes(bad)), "BAD_FILE", "offset %d" % off)
        self.assertEqual(b.contacts(), [])

    def test_03b_flipped_byte_digest_fixed(self):
        # check order: DIGEST first; with a recomputed DIGEST — fields, CHECK, AEAD
        n = len(self.good_data)

        def fixed(off):
            body = bytearray(self.good_data[:-32])
            body[off] ^= 0x01
            return bytes(body) + hashlib.sha256(bytes(body)).digest()

        for off in (0, 17, 20, 92):                   # MAGIC, version, Argon2 parameters, CT_LEN
            with self.assertRaises(core_ipc.CoreError) as cm:
                contacts_file.decode_contacts_file(PASSWORD, fixed(off))
            self.assertEqual(cm.exception.code, "BAD_FILE", "offset %d" % off)
        for off in (40, 70):                          # salt (another KEK) and CHECK: BAD_PASSWORD
            with self.assertRaises(core_ipc.CoreError) as cm:
                contacts_file.decode_contacts_file(PASSWORD, fixed(off))
            self.assertEqual(cm.exception.code, "BAD_PASSWORD", "offset %d" % off)
        with self.assertRaises(core_ipc.CoreError) as cm:    # AEAD tag with the correct password
            contacts_file.decode_contacts_file(PASSWORD, fixed(100))
        self.assertEqual(cm.exception.code, "BAD_FILE")
        self.assertGreater(n, 100)

    # 4
    def test_04_truncated(self):
        b = self.fresh("b4")
        n = len(self.good_data)
        for ln in (0, 1, 16, 59, 60, 95, contacts_file.MIN_FILE_SIZE - 1, n // 2, n - 32, n - 1):
            self.assertEqual(self.import_code(b, self.good_data[:ln]), "BAD_FILE", "len %d" % ln)
        self.assertEqual(b.contacts(), [])

    # 5
    def test_05_too_big(self):
        b = self.fresh("b5")
        big = self.good_data + bytes(contacts_file.MAX_FILE_SIZE + 1 - len(self.good_data))
        self.assertEqual(len(big), contacts_file.MAX_FILE_SIZE + 1)
        self.assertEqual(self.import_code(b, big), "BAD_FILE")
        with self.assertRaises(core_ipc.CoreError) as cm:
            contacts_file.decode_contacts_file(PASSWORD, big)
        self.assertEqual(cm.exception.code, "BAD_FILE")
        self.assertEqual(b.contacts(), [])

    # 6
    def test_06_nonempty_book(self):
        c = self.fresh("b6")
        donor = self.nodes[0].direct("own_card")["card"]
        c.add_contact(donor, "Only-133")
        before = c.contacts()
        self.assertEqual(len(before), 1)
        self.assertEqual(c.code("import_contacts", password=PASSWORD, path=self.good),
                         "CONTACT_EXISTS")
        self.assertEqual(c.contacts(), before)

    # 7
    def test_07_repeat_import(self):
        b = self.fresh("b7")
        self.assertEqual(b.direct("import_contacts", password=PASSWORD, path=self.good),
                         {"added": 3})
        before = b.contacts()
        self.assertEqual(b.code("import_contacts", password=PASSWORD, path=self.good),
                         "CONTACT_EXISTS")
        self.assertEqual(b.contacts(), before)
        self.assertEqual(len(before), 3)

    # 8
    def test_08_bad_paths(self):
        a = self.a
        inside = os.path.join(core_entry._REPO_ROOT, "tools", "x133.bin")
        self.assertFalse(os.path.exists(inside))
        self.assertEqual(a.code("export_contacts", password=PASSWORD, path=inside), "BAD_ARG")
        self.assertFalse(os.path.exists(inside))
        inside2 = os.path.join(core_entry._REPO_ROOT, "x133.bin")
        self.assertEqual(a.code("export_contacts", password=PASSWORD, path=inside2), "BAD_ARG")
        self.assertFalse(os.path.exists(inside2))
        # traversal via ..
        dotdot = os.path.join(self.tmp, "..", "..")  # we do not check the location, only that it is inside
        dotted = os.path.join(core_entry._REPO_ROOT, "tools", "..", "y133.bin")
        self.assertEqual(a.code("export_contacts", password=PASSWORD, path=dotted), "BAD_ARG")
        self.assertFalse(os.path.exists(os.path.join(core_entry._REPO_ROOT, "y133.bin")))
        del dotdot
        for bad in ("", "a\x00b", os.path.join(self.tmp, "x\x00.bin")):
            self.assertEqual(a.code("export_contacts", password=PASSWORD, path=bad), "BAD_ARG")
            self.assertEqual(a.code("import_contacts", password=PASSWORD, path=bad), "BAD_ARG")
        self.assertEqual(a.code("export_contacts", password=PASSWORD, path=123), "BAD_ARG")
        self.assertEqual(a.code("export_contacts", password=PASSWORD, path=self.tmp), "BAD_ARG")
        self.assertEqual(a.code("import_contacts", password=PASSWORD, path=inside), "BAD_ARG")
        self.assertEqual(os.listdir(self.tmp), [])

    # 9
    def test_09_export_existing_file(self):
        path = self.write("exists.bin", b"previous-content")
        self.assertEqual(self.a.code("export_contacts", password=PASSWORD, path=path),
                         "FILE_EXISTS")
        with open(path, "rb") as f:
            self.assertEqual(f.read(), b"previous-content")
        self.assertEqual(os.listdir(self.tmp), ["exists.bin"])

    # 10
    def test_10_password_policy_and_empty(self):
        path = self.p("short.bin")
        short = "short-11"
        self.assertLess(len(short), 12)
        self.assertEqual(self.a.code("export_contacts", password=short, path=path),
                         "PASSWORD_POLICY")
        self.assertNotIn(short, str(self.last_exc_of(self.a)))
        self.assertFalse(os.path.exists(path))
        self.assertEqual(os.listdir(self.tmp), [])
        b = self.fresh("b10")
        self.assertEqual(b.code("import_contacts", password="", path=self.good), "BAD_PASSWORD")
        self.assertEqual(b.contacts(), [])
        self.assertEqual(b.code("import_contacts", password=5, path=self.good), "BAD_ARG")

    @staticmethod
    def last_exc_of(node):
        return node.last_exc

    # 11
    def test_11_roles_and_closed(self):
        for cmd in ("export_contacts", "import_contacts"):
            self.assertEqual(self.a.code(cmd, peer=OTHER, password=PASSWORD,
                                         path=self.p("r.bin")), "FORBIDDEN_ROLE")
            self.assertEqual(self.a.code(cmd, peer=None, password=PASSWORD,
                                         path=self.p("r.bin")), "FORBIDDEN_ROLE")
            resp = self.a.call(cmd, peer=OTHER, password=PASSWORD, path=self.p("r.bin"))
            self.assertEqual(resp["code"], "FORBIDDEN_ROLE")
        self.assertEqual(os.listdir(self.tmp), [])
        closed = self._mk("closed")
        self.assertFalse(closed.state.node_open())
        self.assertEqual(closed.code("export_contacts", password=PASSWORD,
                                     path=self.p("c.bin")), "NODE_NOT_OPEN")
        self.assertEqual(closed.code("import_contacts", password=PASSWORD, path=self.good),
                         "NODE_NOT_OPEN")
        self.assertEqual(closed.call("export_contacts", password=PASSWORD,
                                     path=self.p("c.bin"))["code"], "NODE_NOT_OPEN")
        self.assertEqual(os.listdir(self.tmp), [])

    # 12
    def test_12_no_secrets_in_logs_and_replies(self):
        class Collect(logging.Handler):
            def __init__(self):
                super().__init__(logging.NOTSET)
                self.records = []

            def emit(self, record):
                self.records.append(record)

        b = self.fresh("b12")
        handler = Collect()
        root = logging.getLogger()
        old_level, old_disable = root.level, logging.root.manager.disable
        touched = []
        root.addHandler(handler)
        root.setLevel(logging.NOTSET)
        logging.disable(logging.NOTSET)
        for lg in list(logging.root.manager.loggerDict.values()):
            if isinstance(lg, logging.Logger) and not lg.propagate:
                lg.addHandler(handler)
                touched.append(lg)
        outputs = []                                  # replies and exception texts
        out_path = self.p("log-export.bin")
        bad_path = self.write("log-bad.bin", self.good_data[:200])
        try:
            logging.getLogger("t133.probe").warning("probe-%s", "marker")
            self.assertEqual(len(handler.records), 1)
            del handler.records[:]

            outputs.append(self.a.call("export_contacts", password=PASSWORD, path=out_path))
            outputs.append(self.a.call("export_contacts", password=PASSWORD, path=out_path))
            outputs.append(self.a.call("export_contacts", password="short", path=self.p("s.bin")))
            outputs.append(self.a.call("import_contacts", password=PASSWORD2, path=out_path))
            outputs.append(self.a.call("import_contacts", password=PASSWORD, path=out_path))
            outputs.append(b.call("import_contacts", password=PASSWORD2, path=out_path))
            outputs.append(b.call("import_contacts", password=PASSWORD, path=bad_path))
            outputs.append(b.call("import_contacts", password=PASSWORD, path=out_path))
            outputs.append(b.call("import_contacts", password=PASSWORD, path=out_path))
            outputs.append(b.call("export_contacts", password=PASSWORD, path=self.p("b.bin")))
            for pw, path in ((PASSWORD2, out_path), ("", out_path)):
                try:
                    b.direct("import_contacts", password=pw, path=path)
                except core_ipc.CoreError as e:
                    outputs.append({"exc": str(e), "repr": repr(e)})
        finally:
            root.removeHandler(handler)
            for lg in touched:
                lg.removeHandler(handler)
            root.setLevel(old_level)
            logging.disable(old_disable)

        with open(out_path, "rb") as f:
            file_data = f.read()
        needles = {PASSWORD, PASSWORD2, "short", out_path, bad_path,
                   base64.b64encode(file_data[96:160]).decode(), file_data[96:160].hex()}
        for ik, onion, name in self.contacts_a:
            needles |= {onion, name, ik.hex(), base64.b64encode(ik).decode()}
        needles.discard("")
        for rep in outputs:
            text = json.dumps(rep, ensure_ascii=False, default=repr)
            for s in needles:
                self.assertFalse(s in text, "secret in the command response")
        for rec in handler.records:
            parts = [rec.getMessage(), repr(rec.args), repr(rec.msg), rec.exc_text or ""]
            if rec.exc_info:
                parts.append("".join(logging.Formatter().formatException(rec.exc_info)))
            if rec.stack_info:
                parts.append(rec.stack_info)
            text = "\n".join(parts)
            for s in needles:
                self.assertFalse(s in text, "secret got into a log record")

    # 13
    def test_13_atomic_write_failure(self):
        path = self.p("never.bin")
        with mock.patch("os.replace", side_effect=OSError("boom")):
            self.assertEqual(self.a.code("export_contacts", password=PASSWORD, path=path),
                             "FILE_ERROR")
        self.assertNotIn(PASSWORD, str(self.a.last_exc))
        self.assertFalse(os.path.exists(path))
        self.assertEqual(os.listdir(self.tmp), [])      # temporary file deleted
        # after a failure, a repeated export succeeds
        self.assertEqual(self.a.direct("export_contacts", password=PASSWORD, path=path), {})
        self.assertEqual(os.listdir(self.tmp), ["never.bin"])

    # 14
    def test_14_foreign_bytes(self):
        b = self.fresh("b14")
        for data in (os.urandom(contacts_file.MIN_FILE_SIZE),
                     bytes(contacts_file.MIN_FILE_SIZE),
                     b"%PDF-1.7" + os.urandom(contacts_file.MIN_FILE_SIZE - 8),
                     os.urandom(5000)):
            self.assertEqual(self.import_code(b, data), "BAD_FILE")
        # correct DIGEST, but foreign MAGIC
        body = os.urandom(contacts_file.MIN_FILE_SIZE - 32)
        self.assertEqual(self.import_code(b, body + hashlib.sha256(body).digest()), "BAD_FILE")
        self.assertEqual(b.contacts(), [])
        # no file
        self.assertEqual(b.code("import_contacts", password=PASSWORD, path=self.p("none.bin")),
                         "FILE_ERROR")


if __name__ == "__main__":
    unittest.main()
