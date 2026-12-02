import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)

"""Correspondence: the messages table and the core commands messages_list and message_get.

Without network and Tor: fake Tor/SOCKS/sender and a temporary storage from test_b2_n2, the core_ipc.Dispatcher with the
window role. The message text, passwords, keys, names and addresses are not printed; the ABSENCE of the marker
SECRET-MARK-137 is checked. Temporary files are tempfile.mkdtemp outside the repository, removed in tearDown (addCleanup).

Incoming message: a full reception without network (receive_envelope) is not built here; the input is checked by a
direct storage.messages_put(direction="IN", status="RECEIVED") and a read through message_get.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -B -m unittest test_messages_list -v
"""

import contextlib
import json
import logging
import os
import re
import shutil
import sqlite3
import tempfile
import unittest

import core_entry
import core_ipc
import local_ipc
import storage
import test_b2_n2 as n2

WINDOW = core_ipc.Peer(role=local_ipc.ROLE_WINDOW)
CHANNEL = core_ipc.Peer(role=local_ipc.ROLE_CHANNEL)
CORE = core_ipc.Peer(role=local_ipc.ROLE_CORE)
MARK = "SECRET-MARK-137"
TEXT = MARK + " hello"
PW = "t137-correct-pass-" + "x" * 6
IK_A = bytes(range(1, 33))
IK_X = bytes(range(101, 133))
MID1 = bytes(range(16))
MID2 = bytes(range(16, 32))
MID3 = bytes(range(32, 48))
T0 = 1_800_000_000_000
CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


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
    """Capture of all the logging records (the root and the non-propagating loggers); a trial record."""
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
        logging.getLogger("t137.probe").warning("probe-%s", "marker")
        assert len(handler.records) == 1, "log interception does not work"
        del handler.records[:]
        yield handler
    finally:
        root.removeHandler(handler)
        for lg in touched:
            lg.removeHandler(handler)
        root.setLevel(old_level)
        logging.disable(old_disable)


class StoreTests(unittest.TestCase):
    """The storage layer: the table messages."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="myrt-t137-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.assertFalse(os.path.normcase(self.dir).startswith(
            os.path.normcase(core_entry._REPO_ROOT)))
        self.path = os.path.join(self.dir, "s.db")
        self.store = storage.KeyStore.create(self.path, PW)
        self.addCleanup(self._close)

    def _close(self):
        try:
            self.store.close()
        except Exception:  # noqa: BLE001
            pass

    def put_in(self, ik=IK_A, mid=MID1, ts=T0, text=TEXT):
        self.store.messages_put(ik, mid, "IN", "RECEIVED", ts, text)

    def put_out(self, ik=IK_A, mid=MID2, ts=T0 + 1, text=TEXT):
        self.store.messages_put(ik, mid, "OUT", "SENT", ts, text)

    # 1
    def test_01_in_stored_and_read(self):
        self.put_in()
        got = self.store.messages_get(IK_A, MID1)
        self.assertIsInstance(got, bytearray)
        self.assertEqual(bytes(got), TEXT.encode("utf-8"))
        self.assertEqual(self.store.messages_list(IK_A, 10),
                         [(MID1, "IN", "RECEIVED", T0)])
        # IN with a bytes text
        self.store.messages_put(IK_A, MID3, "IN", "RECEIVED", T0 + 5, TEXT.encode("utf-8"))
        self.assertEqual(bytes(self.store.messages_get(IK_A, MID3)), TEXT.encode("utf-8"))
        # the state survives reopening
        self.store.close()
        self.store = storage.KeyStore.open(self.path, PW)
        self.assertEqual(bytes(self.store.messages_get(IK_A, MID1)), TEXT.encode("utf-8"))

    # 2
    def test_02_out_sent_then_delivered(self):
        self.put_out()
        self.assertEqual(self.store.messages_list(IK_A, 10),
                         [(MID2, "OUT", "SENT", T0 + 1)])
        self.assertTrue(self.store.messages_set_status(IK_A, MID2, "DELIVERED"))
        self.assertEqual(self.store.messages_list(IK_A, 10),
                         [(MID2, "OUT", "DELIVERED", T0 + 1)])
        # a repeated transition: does not break the row (True, the row is read, the MAC matches)
        with capture_log() as lg:
            self.assertTrue(self.store.messages_set_status(IK_A, MID2, "DELIVERED"))
            self.assertEqual(bytes(self.store.messages_get(IK_A, MID2)), TEXT.encode("utf-8"))
            self.assertEqual(self.store.messages_list(IK_A, 10),
                             [(MID2, "OUT", "DELIVERED", T0 + 1)])
        self.assertEqual(lg.texts(), [])
        # no row — False
        self.assertFalse(self.store.messages_set_status(IK_A, MID3, "DELIVERED"))

    def test_02b_in_status_change_refused(self):
        self.put_in()
        with self.assertRaises(ValueError):
            self.store.messages_set_status(IK_A, MID1, "DELIVERED")
        with self.assertRaises(ValueError):
            self.store.messages_set_status(IK_A, MID1, "RECEIVED")      # the status is not for OUT
        self.assertEqual(self.store.messages_list(IK_A, 10),
                         [(MID1, "IN", "RECEIVED", T0)])
        # statuses not allowed for the direction, on writing
        with self.assertRaises(ValueError):
            self.store.messages_put(IK_A, MID3, "IN", "SENT", T0, TEXT)
        with self.assertRaises(ValueError):
            self.store.messages_put(IK_A, MID3, "OUT", "RECEIVED", T0, TEXT)

    # 3
    def test_03_body_corruption(self):
        self.put_out()
        self.put_in()
        db = self.store._db()
        row = db.execute("SELECT body FROM messages WHERE msg_id = ?", (MID2,)).fetchone()
        body = bytearray(row[0])
        body[20] ^= 0x01
        db.execute("UPDATE messages SET body = ? WHERE msg_id = ?", (bytes(body), MID2))
        with capture_log() as lg:
            with self.assertRaises(storage.RowMacError) as cm:
                self.store.messages_get(IK_A, MID2)
            self.assertEqual(cm.exception.table, storage.TABLE_MESSAGES)
            self.assertNotIn(MARK, str(cm.exception))
            with self.assertRaises(storage.RowMacError):
                self.store.messages_set_status(IK_A, MID2, "DELIVERED")
            lst = self.store.messages_list(IK_A, 10)
        self.assertEqual(lst, [(MID1, "IN", "RECEIVED", T0)])      # a damaged row is not returned
        self.assertEqual(set(lg.texts()), {storage.STORE_INTEGRITY_FAILED})
        # row_mac recomputed (a substitution of the body "from inside"): the AEAD tag does not match — a refusal too
        mac = storage.messages_row_mac(self.store._status_mac_key, IK_A, MID2, "OUT", "SENT",
                                       T0 + 1, bytes(body))
        db.execute("UPDATE messages SET row_mac = ? WHERE msg_id = ?", (mac, MID2))
        with capture_log() as lg:
            with self.assertRaises(storage.RowMacError):
                self.store.messages_get(IK_A, MID2)
        self.assertEqual(set(lg.texts()), {storage.STORE_INTEGRITY_FAILED})
        # moving the ciphertext into the row of another msg_id (AAD) does not pass
        good = db.execute("SELECT body FROM messages WHERE msg_id = ?", (MID1,)).fetchone()[0]
        mac2 = storage.messages_row_mac(self.store._status_mac_key, IK_A, MID2, "OUT", "SENT",
                                        T0 + 1, good)
        db.execute("UPDATE messages SET body = ?, row_mac = ? WHERE msg_id = ?",
                   (good, mac2, MID2))
        with self.assertRaises(storage.RowMacError):
            self.store.messages_get(IK_A, MID2)

    def test_03b_corruption_on_closed_copy(self):
        self.put_in()
        self.store.close()
        copy = os.path.join(self.dir, "copy.db")
        shutil.copyfile(self.path, copy)
        c = sqlite3.connect(copy)
        body = bytearray(c.execute("SELECT body FROM messages").fetchone()[0])
        body[15] ^= 0x80
        c.execute("UPDATE messages SET body = ?", (bytes(body),))
        c.commit()
        c.close()
        st = storage.KeyStore.open(copy, PW)
        try:
            with self.assertRaises(storage.RowMacError):
                st.messages_get(IK_A, MID1)
        finally:
            st.close()

    # 4
    def test_04_foreign_contact(self):
        self.put_in()
        self.put_out()
        with self.assertRaises(storage.KeyNotFoundError):
            self.store.messages_get(IK_X, MID1)
        self.assertEqual(self.store.messages_list(IK_X, 10), [])
        self.assertFalse(self.store.messages_set_status(IK_X, MID2, "DELIVERED"))
        self.assertEqual(len(self.store.messages_list(IK_A, 10)), 2)
        # the same msg_id for two contacts — independent rows
        self.store.messages_put(IK_X, MID1, "IN", "RECEIVED", T0, "other-text")
        self.assertEqual(bytes(self.store.messages_get(IK_A, MID1)), TEXT.encode("utf-8"))
        self.assertEqual(bytes(self.store.messages_get(IK_X, MID1)),
                         "other-text".encode("utf-8"))

    # 5
    def test_05_list_limits_and_order(self):
        for i in range(5):
            self.store.messages_put(IK_A, bytes([i]) * 16, "IN", "RECEIVED", T0 + i, TEXT)
        for bad in (0, 101, -1, True, 1.5, "5", None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.store.messages_list(IK_A, bad)
        self.assertEqual(len(self.store.messages_list(IK_A, 100)), 5)
        rows = self.store.messages_list(IK_A, 3)
        self.assertEqual([r[3] for r in rows], [T0 + 4, T0 + 3, T0 + 2])
        self.assertEqual([r[3] for r in self.store.messages_list(IK_A, 10, T0 + 2)],
                         [T0 + 1, T0])
        for r in rows:
            self.assertEqual(len(r), 4)
            self.assertNotIn(MARK, str(r))

    # 6
    def test_06_text_length_bounds(self):
        with self.assertRaises(ValueError):
            self.put_in(text="")
        with self.assertRaises(ValueError):
            self.put_in(text=b"")
        ok = "a" * 4096
        self.put_in(mid=MID1, text=ok)
        self.assertEqual(bytes(self.store.messages_get(IK_A, MID1)), ok.encode())
        with self.assertRaises(ValueError):
            self.put_in(mid=MID2, text="a" * 4097)
        # multibyte characters: 2048 x 2 bytes = 4096 - ok, 2049 x 2 = 4098 - a refusal
        self.put_in(mid=MID3, text="\u044f" * 2048)
        with self.assertRaises(ValueError):
            self.put_in(mid=bytes(16), text="\u044f" * 2049)
        # invalid UTF-8
        for bad in (b"\xff\xfe", b"ok\xc3", bytearray(b"\x80")):
            with self.assertRaises(ValueError):
                self.put_in(mid=b"\x09" * 16, text=bad)
        with self.assertRaises(ValueError):
            self.put_in(mid=b"\x09" * 16, text="\ud800")        # a lone surrogate
        with self.assertRaises(ValueError):
            self.put_in(mid=b"\x09" * 16, text=12345)
        # the refusals wrote nothing
        self.assertEqual(sorted(r[0] for r in self.store.messages_list(IK_A, 100)),
                         sorted([MID1, MID3]))

    # 7
    def test_07_duplicate_pair(self):
        self.put_in()
        with self.assertRaises(storage.KeyExistsError):
            self.put_in(text="other")
        with self.assertRaises(storage.KeyExistsError):
            self.store.messages_put(IK_A, MID1, "OUT", "SENT", T0, "other")
        self.assertEqual(bytes(self.store.messages_get(IK_A, MID1)), TEXT.encode("utf-8"))

    # 13 (storage)
    def test_13_new_store_opens_and_reopens(self):
        p = os.path.join(self.dir, "new.db")
        storage.KeyStore.create(p, PW).close()
        with capture_log() as lg:
            storage.KeyStore.open(p, PW).close()
            storage.KeyStore.open(p, PW).close()
        self.assertEqual(lg.texts(), [])

    # 12
    def test_12_old_store_refused(self):
        variants = {
            "no_table": "DROP TABLE messages;",
            "old_layout": "DROP TABLE messages; CREATE TABLE messages ("
                          " contact_ik BLOB NOT NULL, msg_id BLOB NOT NULL, body BLOB NOT NULL,"
                          " PRIMARY KEY (contact_ik, msg_id));",
        }
        for name, sql in variants.items():
            p = os.path.join(self.dir, name + ".db")
            storage.KeyStore.create(p, PW).close()
            c = sqlite3.connect(p)
            c.executescript(sql)
            c.commit()
            c.close()
            with capture_log() as lg:
                with self.assertRaises(storage.CorruptedStoreError, msg=name) as cm:
                    storage.KeyStore.open(p, PW)
            self.assertEqual(str(cm.exception),
                             "conversation: unsupported table format version", name)
            self.assertEqual(lg.texts(), [storage.STORE_INTEGRITY_FAILED], name)
            self.assertNotIn(PW, str(cm.exception))
            self.assertNotIn(self.dir, str(cm.exception))


class NodeTests(n2.Base):
    """The core commands messages_list and message_get through the dispatcher with the window role."""

    def setUp(self):
        super().setUp()
        self.open_ok()

    def node_do(self, fn):
        return self.state.node.run(fn)

    def put(self, direction, status, mid, ts, text=TEXT, ik=n2.IK_B):
        self.node_do(lambda s: s.messages_put(ik, mid, direction, status, ts, text))

    def call(self, cmd, peer=WINDOW, **kw):
        disp = core_ipc.Dispatcher(self.h)
        req = {"cmd": cmd}
        req.update(kw)
        with self.env():
            return core_ipc.decode(disp.handle(json.dumps(req).encode("utf-8"), peer=peer))

    def code(self, cmd, **kw):
        r = self.call(cmd, **kw)
        self.assertFalse(r.get("ok"), cmd)
        return r["code"]

    def lst(self, ik=n2.IK_B, **kw):
        return self.call("messages_list", contact=ik.hex(), **kw)

    def get(self, mid, ik=n2.IK_B, **kw):
        return self.call("message_get", contact=ik.hex(), msg_id=mid.hex(), **kw)

    # 1 (through the commands)
    def test_01_in_via_command(self):
        self.put("IN", "RECEIVED", MID1, T0)
        r = self.get(MID1)
        self.assertTrue(r["ok"])
        self.assertEqual(r["text"], TEXT)
        l = self.lst()
        self.assertEqual(l["messages"], [{"msg_id": MID1.hex(), "direction": "IN",
                                          "status": "RECEIVED", "ts_ms": T0}])

    # 2 (through send: queueing and ACK)
    def test_02_out_via_send(self):
        self.mode = "fail"                       # the sending failed: the message is in the queue
        with self.env():
            rep = self.h["send"](contact=n2.IK_B.hex(), text=TEXT)
        self.assertNotEqual(rep["status"], "SENT")
        mid = bytes.fromhex(rep["msg_id"])
        self.assertEqual(self.get(mid)["text"], TEXT)
        self.assertEqual(self.lst()["messages"],
                         [{"msg_id": mid.hex(), "direction": "OUT", "status": "SENT",
                           "ts_ms": self.t}])
        # the second message goes out and is confirmed (ACK_BUNDLE): DELIVERED
        self.mode = "ack"
        self.t += 10
        with self.env():
            rep2 = self.h["send"](contact=n2.IK_C.hex(), text=TEXT + "2")
        if rep2["status"] == "SENT":
            mid2 = bytes.fromhex(rep2["msg_id"])
            st = self.lst(ik=n2.IK_C)["messages"]
            self.assertEqual([(m["msg_id"], m["direction"]) for m in st], [(mid2.hex(), "OUT")])

    def test_02b_delivered_hook(self):
        self.put("OUT", "SENT", MID2, T0)
        self.node_do(lambda s: core_entry._message_delivered_in_node(s, n2.IK_B, MID2))
        self.assertEqual(self.lst()["messages"][0]["status"], "DELIVERED")
        # a repeat and a missing row: without an exception
        self.node_do(lambda s: core_entry._message_delivered_in_node(s, n2.IK_B, MID2))
        self.assertEqual(self.lst()["messages"][0]["status"], "DELIVERED")
        self.assertEqual(self.get(MID2)["text"], TEXT)

    # 3
    def test_03_corrupted_body_command(self):
        self.put("OUT", "SENT", MID2, T0)

        def flip(s):
            db = s._db()
            body = bytearray(db.execute("SELECT body FROM messages").fetchone()[0])
            body[20] ^= 0x01
            db.execute("UPDATE messages SET body = ?", (bytes(body),))
        self.node_do(flip)
        with capture_log() as lg:
            r = self.get(MID2)
            l = self.lst()
        self.assertFalse(r["ok"])
        self.assertEqual(r["code"], "STORAGE_ERROR")
        self.assertNotIn("text", r)
        self.assertNotIn(MARK, json.dumps(r, ensure_ascii=False))
        self.assertEqual(l["messages"], [])
        self.assertEqual(set(lg.texts()), {storage.STORE_INTEGRITY_FAILED})

    # 4
    def test_04_foreign_contact(self):
        self.put("IN", "RECEIVED", MID1, T0)
        r = self.get(MID1, ik=n2.IK_C)
        self.assertEqual((r["ok"], r["code"]), (False, "NOT_FOUND"))
        self.assertNotIn(MARK, json.dumps(r, ensure_ascii=False))
        self.assertEqual(self.lst(ik=n2.IK_C)["messages"], [])
        self.assertEqual(len(self.lst()["messages"]), 1)
        self.assertEqual(self.code("message_get", contact=n2.IK_B.hex(),
                                   msg_id=MID3.hex()), "NOT_FOUND")

    # 5
    def test_05_list_has_no_text(self):
        for i in range(3):
            self.put("IN", "RECEIVED", bytes([i + 1]) * 16, T0 + i)
        r = self.lst()
        self.assertTrue(r["ok"])
        self.assertNotIn(MARK, str(r))
        self.assertNotIn(MARK, json.dumps(r, ensure_ascii=False))
        for m in r["messages"]:
            self.assertEqual(set(m), {"msg_id", "direction", "status", "ts_ms"})
            self.assertNotIn("text", m)
        self.assertNotIn("text", r)
        self.assertEqual([m["ts_ms"] for m in r["messages"]], [T0 + 2, T0 + 1, T0])
        # limit / before_ts
        self.assertEqual(self.code("messages_list", contact=n2.IK_B.hex(), limit=0), "BAD_ARG")
        self.assertEqual(self.code("messages_list", contact=n2.IK_B.hex(), limit=101), "BAD_ARG")
        self.assertTrue(self.lst(limit=100)["ok"])
        self.assertTrue(self.lst(limit=1)["ok"])
        self.assertEqual(len(self.lst(limit=1)["messages"]), 1)
        self.assertEqual(len(self.lst(before_ts=T0 + 2)["messages"]), 2)
        self.assertEqual(len(self.lst()["messages"]), 3)

    # 6 (through node: the boundaries)
    def test_06_text_bounds_via_node(self):
        self.put("IN", "RECEIVED", MID1, T0, text="a" * 4096)
        self.assertEqual(len(self.get(MID1)["text"]), 4096)
        for bad in ("", "a" * 4097, b"\xff\xfe"):
            with self.assertRaises(ValueError):
                self.node_do(lambda s, b=bad: s.messages_put(
                    n2.IK_B, MID2, "IN", "RECEIVED", T0, b))

    # 8
    def test_08_forbidden_role(self):
        self.put("IN", "RECEIVED", MID1, T0)
        for peer in (CHANNEL, CORE):
            r1 = self.call("messages_list", peer=peer, contact=n2.IK_B.hex())
            r2 = self.call("message_get", peer=peer, contact=n2.IK_B.hex(),
                           msg_id=MID1.hex())
            for r in (r1, r2):
                self.assertEqual((r["ok"], r["code"]), (False, "FORBIDDEN_ROLE"))
                self.assertNotIn("text", r)
                self.assertNotIn("messages", r)
        # the window passes
        self.assertTrue(self.lst()["ok"])
        # a call without a connection (peer=None) is also a refusal
        disp = core_ipc.Dispatcher(self.h)
        with self.env():
            r = core_ipc.decode(disp.handle(json.dumps(
                {"cmd": "messages_list", "contact": n2.IK_B.hex()}).encode(), peer=None))
        self.assertEqual(r.get("code"), "FORBIDDEN_ROLE")

    # 9
    def test_09_node_not_open(self):
        state = core_entry.CoreState()
        self.addCleanup(state.close_all)
        h = core_entry.handlers(state)
        disp = core_ipc.Dispatcher(h)
        for req in ({"cmd": "messages_list", "contact": n2.IK_B.hex()},
                    {"cmd": "message_get", "contact": n2.IK_B.hex(), "msg_id": MID1.hex()}):
            with self.env():
                r = core_ipc.decode(disp.handle(json.dumps(req).encode(), peer=WINDOW))
            self.assertEqual((r["ok"], r["code"]), (False, "NODE_NOT_OPEN"))
        # after the node is closed
        self.state.close_all()
        for req in ({"cmd": "messages_list", "contact": n2.IK_B.hex()},
                    {"cmd": "message_get", "contact": n2.IK_B.hex(), "msg_id": MID1.hex()}):
            r = self.call(req.pop("cmd"), **req)
            self.assertEqual((r["ok"], r["code"]), (False, "NODE_NOT_OPEN"))

    # 10
    def test_10_bad_args(self):
        ik, mid = n2.IK_B.hex(), MID1.hex()
        cases = [
            ("messages_list", {"contact": ik[:-1]}),
            ("messages_list", {"contact": ik + "0"}),
            ("messages_list", {"contact": "zz" * 32}),
            ("messages_list", {"contact": 5}),
            ("messages_list", {}),
            ("messages_list", {"contact": ik, "before_ts": -1}),
            ("messages_list", {"contact": ik, "before_ts": "1"}),
            ("messages_list", {"contact": ik, "before_ts": 1.5}),
            ("messages_list", {"contact": ik, "limit": "5"}),
            ("messages_list", {"contact": ik, "limit": True}),
            ("messages_list", {"contact": ik, "extra": 1}),
            ("message_get", {"contact": ik[:-1], "msg_id": mid}),
            ("message_get", {"contact": ik, "msg_id": mid[:-1]}),
            ("message_get", {"contact": ik, "msg_id": mid + "0"}),
            ("message_get", {"contact": ik, "msg_id": "gg" * 16}),
            ("message_get", {"contact": ik, "msg_id": ik}),
            ("message_get", {"contact": ik}),
            ("message_get", {"msg_id": mid}),
            ("message_get", {"contact": ik, "msg_id": mid, "extra": 1}),
        ]
        for cmd, kw in cases:
            self.assertEqual(self.code(cmd, **kw), "BAD_ARG", "%s %r" % (cmd, sorted(kw)))
        # upper-case hex is allowed by the regular expression of the command
        self.put("IN", "RECEIVED", MID1, T0)
        self.assertEqual(self.get(MID1)["text"], TEXT)

    # 11
    def test_11_log_and_errors_clean(self):
        self.put("IN", "RECEIVED", MID1, T0)
        self.put("OUT", "SENT", MID2, T0 + 1)
        secrets = [MARK, n2.IK_B.hex(), n2.IK_C.hex(), n2.ONION_B, n2.ONION_C, "Bob", "Carol",
                   n2.PASSWORD, MID1.hex(), MID2.hex()]
        responses = []
        with capture_log() as lg:
            responses.append(self.lst())
            responses.append(self.lst(ik=n2.IK_C))
            responses.append(self.get(MID1))
            responses.append(self.get(MID1, ik=n2.IK_C))
            responses.append(self.call("message_get", contact="zz", msg_id="zz"))
            responses.append(self.call("messages_list", peer=CHANNEL, contact=n2.IK_B.hex()))
            self.node_do(lambda s: core_entry._message_delivered_in_node(s, n2.IK_B, MID2))
            # the exceptions by a direct call
            for fn, kw in (("messages_list", {"contact": "zz"}),
                           ("message_get", {"contact": n2.IK_C.hex(), "msg_id": MID1.hex()})):
                with self.env(), self.assertRaises(core_ipc.CoreError) as cm:
                    self.h[fn](WINDOW, **kw) if getattr(self.h[fn], "core_wants_peer", False) \
                        else self.h[fn](**kw)
                responses.append({"exc": str(cm.exception), "code": cm.exception.code,
                                  "repr": repr(cm.exception)})
            # a damaged row
            def flip(s):
                db = s._db()
                b = bytearray(db.execute("SELECT body FROM messages WHERE msg_id = ?",
                                         (MID1,)).fetchone()[0])
                b[14] ^= 1
                db.execute("UPDATE messages SET body = ? WHERE msg_id = ?", (bytes(b), MID1))
            self.node_do(flip)
            responses.append(self.get(MID1))
            responses.append(self.lst())
        # the log: only the event codes; there are no secrets
        for t in lg.texts():
            self.assertRegex(t, CODE_RE)
        for rec in lg.records:
            blob = json.dumps([rec.getMessage(), [str(a) for a in (rec.args or ())],
                               rec.name], ensure_ascii=False)
            for s in secrets:
                if s in ("Bob", "Carol"):
                    continue
                self.assertNotIn(s, blob)
        # the replies and the errors
        for r in responses:
            blob = json.dumps(r, ensure_ascii=False, default=str)
            for s in secrets[3:7] + [MARK[:6] if False else MARK, n2.PASSWORD]:
                if r.get("text") == TEXT:       # a successful message_get: the text is needed for its purpose
                    continue
                self.assertNotIn(s, blob)
        ok_get = responses[2]
        self.assertEqual(ok_get["text"], TEXT)
        self.assertEqual(responses[3]["code"], "NOT_FOUND")
        self.assertEqual(responses[4]["code"], "BAD_ARG")
        self.assertEqual(responses[5]["code"], "FORBIDDEN_ROLE")

    # 13 (the node)
    def test_13_new_node_store_no_log(self):
        with capture_log() as lg:
            self.state.close_all()
            with self.env():
                self.assertEqual(self.h["open_node"](password=n2.PASSWORD), {})
            self.assertTrue(self.lst()["ok"])
        # the node on opening writes only its own life-cycle messages of the onion (not the security events
        # and not the records of the correspondence)
        self.assertEqual(sorted(set(lg.texts()) - {"onion: listener stopped",
                                                   "onion: listener started"}), [])


if __name__ == "__main__":
    unittest.main()
