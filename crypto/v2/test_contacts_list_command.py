import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)

"""Addition: the core command contacts_list.

Without network and Tor: FakeTor/FakeSocks/a temporary storage from test_b2_n2, core_ipc.Dispatcher with the window role.
The password and the marker SECRET-138-LIST, and the contact onion addresses, do not appear in responses or in the log
(their ABSENCE is checked); contact names are allowed in the response, but not in the log. Temporary files are
tempfile.mkdtemp outside the repository (Base.setUp), removed in addCleanup.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -B -m unittest test_contacts_list_command -v
"""

import contextlib
import json
import logging
import re
import unittest

import card
import core_entry
import core_ipc
import ed25519_lib
import local_ipc
import storage
import test_b2_n2 as n2

WINDOW = core_ipc.Peer(role=local_ipc.ROLE_WINDOW)
CHANNEL = core_ipc.Peer(role=local_ipc.ROLE_CHANNEL)
CORE = core_ipc.Peer(role=local_ipc.ROLE_CORE)
MARK = "SECRET-138-LIST"
PW = "pw-" + MARK + "-pass"
T0 = 1_800_000_000_000
HEX64 = re.compile(r"^[0-9a-f]{64}$")
CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


def _ik(n):
    return ed25519_lib.public_from_seed(bytes([n]) * 32)


def _onion(n):
    return card.onion_address_from_pubkey(ed25519_lib.public_from_seed(bytes([n + 50]) * 32))


# (ik, onion, name, added_at_ms): the insertion order matches neither the time order nor the IK order
CONTACTS = [
    (_ik(11), _onion(11), "Name-third-138", T0 + 30),
    (_ik(12), _onion(12), "Name-first-138", T0 + 10),
    (_ik(13), _onion(13), "Name-second-138", T0 + 20),
]
EXPECTED_ORDER = sorted(CONTACTS, key=lambda c: (c[3], c[0]))


class _Collect(logging.Handler):
    def __init__(self):
        super().__init__(logging.NOTSET)
        self.records = []

    def emit(self, record):
        self.records.append(record)

    def texts(self):
        return [r.getMessage() for r in self.records]


@contextlib.contextmanager
def capture_log():
    """Interception of all logging records (the root and non-propagating loggers); a trial record."""
    handler = _Collect()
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
    try:
        logging.getLogger("t138.probe").warning("probe-%s", "marker")
        assert len(handler.records) == 1, "log interception does not work"
        del handler.records[:]
        yield handler
    finally:
        root.removeHandler(handler)
        for lg in touched:
            lg.removeHandler(handler)
        root.setLevel(old_level)
        logging.disable(old_disable)


class ContactsListTests(n2.Base):
    BOB_PREKEYS = False

    def prepare(self, contacts=CONTACTS, **_kw):
        store = storage.KeyStore.create(self.path, n2.PASSWORD, salt=n2.SALT, node_seeds=n2.SEEDS)
        try:
            for ik, onion, name, added in contacts:
                store.address_book_add(ik, onion, name, added)
        finally:
            store.close()

    def start(self, contacts=CONTACTS):
        self.open_ok_with(contacts)

    def open_ok_with(self, contacts):
        self.prepare(contacts)
        with self.env():
            self.assertEqual(self.h["open_node"](password=n2.PASSWORD), {})

    def node_do(self, fn):
        return self.state.node.run(fn)

    def call(self, cmd="contacts_list", peer=WINDOW, **kw):
        disp = core_ipc.Dispatcher(self.h)
        req = {"cmd": cmd}
        req.update(kw)
        with self.env():
            return core_ipc.decode(disp.handle(json.dumps(req).encode("utf-8"), peer=peer))

    def assertNoSecrets(self, obj, onions=True):
        blobs = [str(obj), json.dumps(obj, ensure_ascii=False), json.dumps(obj)]
        for b in blobs:
            self.assertNotIn(MARK, b)
            self.assertNotIn(PW, b)
            if onions:
                for _ik_, onion, _n, _t in CONTACTS:
                    self.assertNotIn(onion, b)
                    self.assertNotIn(onion.split(".")[0], b)
                self.assertNotIn(".onion", b)

    def assertLogClean(self, lg):
        for t in lg.texts():
            self.assertRegex(t, CODE_RE)
            self.assertNotIn(MARK, t)
            for ik, onion, name, _t in CONTACTS:
                self.assertNotIn(name, t)
                self.assertNotIn(ik.hex(), t)
                self.assertNotIn(onion, t)

    # 1
    def test_01_empty_book(self):
        self.start(contacts=[])
        r = self.call()
        self.assertEqual(r.get("contacts"), [])
        self.assertEqual(self.h["contacts_list"](WINDOW), {"contacts": []})

    # 2
    def test_02_three_contacts_fields(self):
        self.start()
        rep = self.h["contacts_list"](WINDOW)
        self.assertEqual(set(rep), {"contacts"})
        self.assertEqual(len(rep["contacts"]), 3)
        by_ik = {c[0].hex(): c for c in CONTACTS}
        for item in rep["contacts"]:
            self.assertEqual(set(item), {"ik", "name", "added_at_ms"})
            self.assertNotIn("onion", item)
            self.assertRegex(item["ik"], HEX64)
            self.assertIn(item["ik"], by_ik)
            src = by_ik[item["ik"]]
            self.assertEqual(item["name"], src[2])
            self.assertIs(type(item["added_at_ms"]), int)
            self.assertEqual(item["added_at_ms"], src[3])
        r = self.call()
        self.assertTrue(r.get("ok", True))
        self.assertEqual(len(r["contacts"]), 3)

    # 3
    def test_03_order_by_added_at(self):
        self.start()
        rep = self.h["contacts_list"](WINDOW)
        self.assertEqual([c["ik"] for c in rep["contacts"]],
                         [c[0].hex() for c in EXPECTED_ORDER])
        times = [c["added_at_ms"] for c in rep["contacts"]]
        self.assertEqual(times, sorted(times))
        self.assertEqual(times, [T0 + 10, T0 + 20, T0 + 30])

    def test_03b_order_tie_by_ik(self):
        tie = [(_ik(n), _onion(n), "Name-%d-138" % n, T0 + 5) for n in (23, 21, 22)]
        self.start(contacts=tie + [(_ik(24), _onion(24), "Name-24-138", T0 + 1)])
        rep = self.h["contacts_list"](WINDOW)
        got = [c["ik"] for c in rep["contacts"]]
        want = [_ik(24).hex()] + [ik.hex() for ik in sorted(c[0] for c in tie)]
        self.assertEqual(got, want)

    # 4
    def test_04_no_onion(self):
        self.start()
        rep = self.h["contacts_list"](WINDOW)
        self.assertNoSecrets(rep)
        r = self.call()
        self.assertNoSecrets(r)
        self.assertNoSecrets(core_ipc.encode(r).decode("utf-8", "replace")
                             if hasattr(core_ipc, "encode") else str(r))

    # 5
    def test_05_roles(self):
        self.start()
        for peer in (CHANNEL, CORE, None):
            r = self.call(peer=peer)
            self.assertFalse(r.get("ok"))
            self.assertEqual(r["code"], "FORBIDDEN_ROLE")
            self.assertNotIn("contacts", r)
            self.assertNoSecrets(r)
            with self.assertRaises(core_ipc.CoreError) as cm:
                self.h["contacts_list"](peer)
            self.assertEqual(cm.exception.code, "FORBIDDEN_ROLE")
        with self.assertRaises(core_ipc.CoreError) as cm:
            self.h["contacts_list"]()
        self.assertEqual(cm.exception.code, "FORBIDDEN_ROLE")

    # 6
    def test_06_extra_arg(self):
        self.start()
        disp = core_ipc.Dispatcher(self.h)
        reqs = [{"x": 1}, {"contact": CONTACTS[0][0].hex()}, {"peer": "window"}]
        for kw in reqs:
            with self.env():
                r = core_ipc.decode(disp.handle(
                    json.dumps(dict(kw, cmd="contacts_list")).encode("utf-8"), peer=WINDOW))
            self.assertFalse(r.get("ok"))
            self.assertEqual(r["code"], "BAD_ARG")
            self.assertNotIn("contacts", r)
            self.assertNoSecrets(r)

    # 7
    def test_07_node_not_open(self):
        r = self.call()                      # a fresh CoreState
        self.assertFalse(r.get("ok"))
        self.assertEqual(r["code"], "NODE_NOT_OPEN")
        with self.assertRaises(core_ipc.CoreError) as cm:
            self.h["contacts_list"](WINDOW)
        self.assertEqual(cm.exception.code, "NODE_NOT_OPEN")
        self.start()
        self.assertEqual(len(self.h["contacts_list"](WINDOW)["contacts"]), 3)
        self.state.close_all()
        r = self.call()
        self.assertEqual((r.get("ok"), r["code"]), (False, "NODE_NOT_OPEN"))
        with self.assertRaises(core_ipc.CoreError) as cm:
            self.h["contacts_list"](WINDOW)
        self.assertEqual(cm.exception.code, "NODE_NOT_OPEN")
        self.assertNoSecrets(r)

    # 8
    def test_08a_bad_row_mac(self):
        """A substitution of the row_mac of one row: the table state MAC does not match — STORAGE_ERROR,
        the list and the data are not in the response, the log has only the code."""
        self.start()

        def flip(s):
            db = s._db()
            mac = bytearray(db.execute("SELECT row_mac FROM contacts WHERE ik = ?",
                                       (CONTACTS[0][0],)).fetchone()[0])
            mac[0] ^= 0x01
            db.execute("UPDATE contacts SET row_mac = ? WHERE ik = ?",
                       (bytes(mac), CONTACTS[0][0]))
        self.node_do(flip)
        with capture_log() as lg:
            r = self.call()
        self.assertFalse(r.get("ok"))
        self.assertEqual(r["code"], "STORAGE_ERROR")
        self.assertNotIn("contacts", r)
        self.assertNoSecrets(r)
        for _ik_, _o, name, _t in CONTACTS:
            self.assertNotIn(name, json.dumps(r, ensure_ascii=False))
        self.assertLogClean(lg)
        with capture_log() as lg2, self.assertRaises(core_ipc.CoreError) as cm:
            self.h["contacts_list"](WINDOW)
        self.assertEqual(cm.exception.code, "STORAGE_ERROR")
        self.assertNoSecrets(str(cm.exception) + repr(cm.exception))
        self.assertLogClean(lg2)

    def test_08b_bad_name_column(self):
        """A substitution of the display_name column: the row is dropped (or STORAGE_ERROR); the damaged
        row does not get into the response, there is no data or text in the response or the log."""
        self.start()

        def flip(s):
            db = s._db()
            ct = bytearray(db.execute("SELECT display_name FROM contacts WHERE ik = ?",
                                      (CONTACTS[0][0],)).fetchone()[0])
            ct[-1] ^= 0x01
            db.execute("UPDATE contacts SET display_name = ? WHERE ik = ?",
                       (bytes(ct), CONTACTS[0][0]))
        self.node_do(flip)
        with capture_log() as lg:
            r = self.call()
        self.assertNoSecrets(r)
        if r.get("ok", True) and "contacts" in r:
            iks = [c["ik"] for c in r["contacts"]]
            self.assertNotIn(CONTACTS[0][0].hex(), iks)
            self.assertNotIn(CONTACTS[0][2], json.dumps(r, ensure_ascii=False))
        else:
            self.assertEqual(r["code"], "STORAGE_ERROR")
            self.assertNotIn("contacts", r)
        self.assertLogClean(lg)
        self.assertTrue(set(lg.texts()) <= {storage.STORE_INTEGRITY_FAILED})

    # 9
    def test_09_log_only_codes(self):
        self.start()
        with capture_log() as lg:
            ok = self.call()
            bad = self.call(x=1)
            forb = self.call(peer=CHANNEL)
        self.assertTrue(ok.get("ok", True))
        self.assertEqual(bad["code"], "BAD_ARG")
        self.assertEqual(forb["code"], "FORBIDDEN_ROLE")
        self.assertLogClean(lg)
        self.state.close_all()
        with capture_log() as lg2:
            r = self.call()
        self.assertEqual(r["code"], "NODE_NOT_OPEN")
        self.assertLogClean(lg2)

    # 10
    def test_10_no_message_keys(self):
        self.start()
        rep = self.h["contacts_list"](WINDOW)
        self.assertNotIn("text", rep)
        self.assertNotIn("messages", rep)
        for item in rep["contacts"]:
            for k in ("text", "messages", "onion", "msg_id"):
                self.assertNotIn(k, item)
        r = self.call()
        self.assertNotIn("text", r)
        self.assertNotIn("messages", r)

    # 11
    def test_11_stable(self):
        self.start()
        first = self.h["contacts_list"](WINDOW)
        for _ in range(3):
            self.assertEqual(self.h["contacts_list"](WINDOW), first)
        self.assertEqual(self.call()["contacts"], first["contacts"])


if __name__ == "__main__":
    unittest.main()
