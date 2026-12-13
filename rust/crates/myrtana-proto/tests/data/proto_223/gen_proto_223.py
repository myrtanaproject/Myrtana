"""Task 223 (step 5.3, border branches): the Python reference for tests/border_223.rs.

Usage:  python -B -I gen_proto_223.py <dir-with-crypto-v2> <output.json>

Format 2 Python tree (protocol_a.py, storage.py, ...). Synthetic data only. Every scenario runs on
its OWN temporary KeyStore (a fixed salt, a deterministic os.urandom) with the real
ProtocolA.receive_envelope / check_envelope, real Ed25519, HPKE and AEAD, as in gen_proto_222.py
(this file is its own copy: the 222 files are not touched).

A step records the input (hex), the Python Decision, the security events, the log records of the
protocol logger (the LIBRARY_UNAVAILABLE record), the exception that leaves receive_envelope
("raised": the class name, or null), the exception that the store-failure handlers saw
("handled": [class, text] or null) and the state of the database for the sender.

Step "ops": store operations done BEFORE the step: put_prekey, deprecate, sql (raw statement,
{A} is the sender IK as an X'..' literal).
Step "mocks": library_unavailable (wire_verify.verify_envelope raises LibraryError);
meta_active, meta_dep:<value>, mark_gone (store.get_prekey_meta / mark_prekey_used replaced:
python-only scenarios).
Scenarios with "python_only": true are NOT replayed by Rust (they need a replaced store method).
"""
import contextlib
import hashlib
import json
import logging
import os
import sys
import tempfile
from unittest import mock

V2, OUT = sys.argv[1], sys.argv[2]
sys.path.insert(0, V2)
import test_fastsync  # noqa: F401,E402
import ed25519_strict as ed  # noqa: E402
import epoch  # noqa: E402
import hpke  # noqa: E402
import protocol_a as pa  # noqa: E402
import storage  # noqa: E402
import wire  # noqa: E402
import wire_verify as wv  # noqa: E402

H = lambda b: bytes(b).hex()
sha = lambda s: hashlib.sha256(s if isinstance(s, bytes) else s.encode()).digest()

PASSWORD = "proto223-synthetic-password-xyz"
SALT = bytes(range(16))
ST0 = 1_794_700_000_000
W, D = pa.W_MS, pa.D_MS
TTL = pa.MSG_ID_TTL_MS

_ctr = [0]


def fake_urandom(n):
    _ctr[0] += 1
    return (sha("proto223-rng-%d" % _ctr[0]) * ((n + 31) // 32))[:n]


def s_or_none(v):
    return "-" if v is None else str(v)


class ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.messages = []

    def emit(self, record):
        self.messages.append("%s:%s" % (record.levelname, record.getMessage()))


class Scn:
    def __init__(self, name, python_only=False):
        self.name = name
        self.tag = name
        self.python_only = python_only
        self.seed_a = sha("proto223-A-" + self.tag)
        self.ik_a = ed.public_from_seed(self.seed_a)
        self.seed_b = sha("proto223-B-" + self.tag)
        self.ik_b = ed.public_from_seed(self.seed_b)
        self.sk = sha("proto223-prekey-" + self.tag)
        self.pk = hpke.public_from_private(self.sk)
        self.key_id = bytes([0, 0, 0, 1])
        self.epoch_id = sha("proto223-epoch-" + self.tag)[:16]
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "k.sqlite")
        with mock.patch.object(os, "urandom", fake_urandom):
            self.store = storage.KeyStore.create(self.path, PASSWORD, salt=SALT)
        self.node = pa.ProtocolA(self.store, self.ik_b, lambda m: ed.sign(self.seed_b, m))
        self.steps = []
        self.n = 0

    def eph(self, epoch_id, key_id=None, variant=""):
        key_id = self.key_id if key_id is None else key_id
        sk_e = sha("proto223-eph-%s-%s-%s" % (self.tag, H(epoch_id), variant))
        info = b"myrtana-v2-epoch-init" + self.ik_a + self.ik_b + epoch_id + key_id
        enc, ctx = hpke.setup_base_s(self.pk, info, sk_e)
        ck0 = epoch.chain_init(epoch_id, ctx.export(epoch.LABEL_EPOCH_ROOT, 32))
        return enc, ck0

    def msg_id(self, n):
        return sha("proto223-msg-%s-%d" % (self.tag, n))[:16]

    def env(self, idx, st, *, init=False, epoch_id=None, mid=None, created_at=None, text=b"hello"):
        epoch_id = self.epoch_id if epoch_id is None else epoch_id
        created_at = st if created_at is None else created_at
        self.n += 1
        mid = self.msg_id(self.n) if mid is None else mid
        header = wire.build_envelope_header(self.ik_a, epoch_id, idx, mid, created_at,
                                            wire.FLAG_EPOCH_INIT if init else 0)
        enc, ck = self.eph(epoch_id)
        for j in range(1, max(idx - 1, 0) + 1):
            ck = epoch.chain_next(ck, j)
        try:
            body = epoch.seal(ck, idx, header, text)
        except epoch.EpochError:
            body = bytes(32)
        payload = body if not init else self.key_id + enc + body
        sig = ed.sign(self.seed_a, wire.signed_envelope(header, payload))
        return header + payload + sig

    def apply(self, op):
        s, k = self.store, op["op"]
        h = bytes.fromhex
        if k == "put_prekey":
            with s.transaction():
                s.put_prekey(h(op["contact"]), h(op["key_id"]), h(op["sk"]))
        elif k == "deprecate":
            with s.transaction():
                s.set_status(h(op["contact"]), h(op["key_id"]), storage.STATUS_DEPRECATED, now_ms=op["now_ms"])
        elif k == "sql":
            s.protocol_a_db().execute(op["sql"])
        else:
            raise ValueError(k)

    def op_prekey(self):
        return {"op": "put_prekey", "contact": H(self.ik_a), "key_id": H(self.key_id), "sk": H(self.sk)}

    def op_deprecate(self, now_ms):
        return {"op": "deprecate", "contact": H(self.ik_a), "key_id": H(self.key_id), "now_ms": now_ms}

    def op_sql(self, sql):
        return {"op": "sql", "sql": sql.replace("{A}", "X'%s'" % H(self.ik_a))}

    def op_force_mark(self, sql_val):
        """A mark that the CHECK of the column refuses: the CHECK is switched off around the UPDATE."""
        return [self.op_sql("PRAGMA ignore_check_constraints = 1"),
                self.op_sql("UPDATE prekeys SET deprecated_at_ms = %s WHERE contact_id = {A}" % sql_val),
                self.op_sql("PRAGMA ignore_check_constraints = 0")]

    def snapshot(self):
        db = self.store.protocol_a_db()
        a = self.ik_a
        one = lambda q, *args: (lambda r: None if r is None else r[0])(db.execute(q, args).fetchone())
        return {
            "epoch_keys": ["%s:%d:%d" % (H(r[0]), r[1], r[2]) for r in db.execute(
                "SELECT epoch_id, last_msg_index, ver FROM epoch_keys WHERE contact_id = ? ORDER BY epoch_id", (a,))],
            "prekeys": ["%s:%s:%s:%s:%d" % (H(r[0]), r[1], s_or_none(r[2]), s_or_none(r[3]), r[4]) for r in db.execute(
                "SELECT key_id, status, used_at_ms, deprecated_at_ms, ver FROM prekeys WHERE contact_id = ? ORDER BY key_id", (a,))],
            "msg_id_cache": one("SELECT COUNT(*) FROM msg_id_cache WHERE ik_s = ?", a),
            "time_floor": one("SELECT max_observed_ms FROM time_floor WHERE contact_id = ?", a),
            "time_floor_own": one("SELECT max_observed_ms FROM time_floor WHERE contact_id = ?", self.ik_b),
            "err_throttle": one("SELECT last_sent_ms FROM err_throttle WHERE ik = ?", a),
            "messages": one("SELECT COUNT(*) FROM messages WHERE contact_ik = ?", a),
        }

    def step(self, label, data, st, ops=(), fn="receive", mocks=()):
        ops, mocks = list(ops), list(mocks)
        handled = []
        handler = ListHandler()
        real_integrity, real_failed = pa._drop_store_integrity, pa._drop_store_failed

        def wrap(real):
            def inner(exc):
                handled.append([type(exc).__name__, str(exc)])
                return real(exc)
            return inner

        def raise_lib(_data):
            raise wv.LibraryError("synthetic: the signature library does not load")

        d, raised = None, None
        pa._log.addHandler(handler)
        try:
            with mock.patch.object(os, "urandom", fake_urandom):
                for op in ops:
                    self.apply(op)
                events = []
                with contextlib.ExitStack() as es:
                    es.enter_context(mock.patch.object(pa, "security_event", events.append))
                    es.enter_context(mock.patch.object(pa, "_drop_store_integrity", wrap(real_integrity)))
                    es.enter_context(mock.patch.object(pa, "_drop_store_failed", wrap(real_failed)))
                    for m in mocks:
                        if m == "library_unavailable":
                            es.enter_context(mock.patch.object(wv, "verify_envelope", raise_lib))
                        elif m == "meta_active":
                            es.enter_context(mock.patch.object(self.store, "get_prekey_meta",
                                                               lambda c, k: (storage.STATUS_ACTIVE, None)))
                        elif m == "mark_gone":
                            def gone(c, k, now_ms=None):
                                raise storage.KeyNotFoundError("pair (contact, Key_ID) not found")
                            es.enter_context(mock.patch.object(self.store, "mark_prekey_used", gone))
                        elif m.startswith("meta_dep:"):
                            val = json.loads(m[len("meta_dep:"):])
                            es.enter_context(mock.patch.object(self.store, "get_prekey_meta",
                                                               lambda c, k, val=val: (storage.STATUS_DEPRECATED, val)))
                        else:
                            raise ValueError(m)
                    try:
                        if fn == "receive":
                            d = self.node.receive_envelope(data, st, self.store)
                        else:
                            d = self.node.check_envelope(data, st)
                    except Exception as e:  # noqa: BLE001 - recorded
                        raised = type(e).__name__
                state = self.snapshot()
        finally:
            pa._log.removeHandler(handler)
        self.steps.append({
            "label": label, "fn": fn, "data": H(data), "system_time": st, "ops": ops, "mocks": mocks,
            "raised": raised,
            "action": None if d is None else d.action.value,
            "reason": None if d is None else d.reason.value,
            "plaintext": None if d is None or d.plaintext is None else H(d.plaintext),
            "ack": None if d is None or d.ack is None else H(d.ack),
            "packet": d is not None and d.packet is not None,
            "events": events, "log": handler.messages,
            "handled": handled[0] if handled else None, "state": state})
        return d

    def done(self):
        self.store.close()
        self.tmp.cleanup()
        return {"name": self.name, "python_only": self.python_only, "own_seed": H(self.seed_b),
                "own_ik": H(self.ik_b), "contact_ik": H(self.ik_a), "steps": self.steps}


scenarios = []


def fin(s):
    scenarios.append(s.done())


# ------------------------------------------------------------------ 1. DEPRECATED with a bad mark
# Raw SQL puts a mark that is not a non-negative integer: row_mac no longer matches, so
# get_prekey_meta raises RowMacError(prekeys) before the A4 check (the Rust store does the same).
ST1 = ST0 + 10
for name, sql_val in (("mark_float", "1.5"), ("mark_negative", "-1"), ("mark_text", "'abc'"),
                      ("mark_over_int64", "9223372036854775807"), ("mark_other_integer", "1"),
                      ("mark_null", "NULL")):
    s = Scn("deprecated_" + name)
    s.step("init, the DEPRECATED mark replaced: STORE_FAILED", s.env(1, ST1, init=True), ST1,
           [s.op_prekey(), s.op_deprecate(ST0)] + s.op_force_mark(sql_val))
    s.step("the same envelope again: the same refusal", s.env(1, ST1, init=True, mid=s.msg_id(1)), ST1 + 1)
    fin(s)
s = Scn("active_with_mark")
s.step("init, an ACTIVE row with a mark set by raw SQL: STORE_FAILED", s.env(1, ST1, init=True), ST1,
       [s.op_prekey(), s.op_sql("UPDATE prekeys SET deprecated_at_ms = 5 WHERE contact_id = {A}")])
fin(s)
s = Scn("deprecated_sane_control")
s.step("init, DEPRECATED with the normal mark: ACCEPT", s.env(1, ST1, init=True), ST1,
       [s.op_prekey(), s.op_deprecate(ST0)])
fin(s)

# the A4 branch itself (the mark passes the row MAC check) needs a replaced store method: python only
for name, val in (("float", "1.5"), ("negative", "-1"), ("text", '"abc"'), ("bool", "true"),
                  ("over_int63", str(2 ** 63))):
    s = Scn("pyonly_a4_branch_" + name, python_only=True)
    s.step("init, get_prekey_meta returns a bad mark: STORE_FAILED", s.env(1, ST1, init=True), ST1,
           [s.op_prekey(), s.op_deprecate(ST0)], mocks=["meta_dep:" + val])
    fin(s)

# ------------------------------------------------------------------ 2. _PrekeyRowGoneError
# (a) mark_prekey_used: a trigger on the msg_id insert deletes the pre-key row inside the same
#     transaction (after get_prekey_meta and get_prekey): reachable in one thread.
s = Scn("row_gone_at_mark_used")
s.step("init, the row deleted by a trigger before USED: STORE_FAILED", s.env(1, ST1, init=True, mid=s.msg_id(1)), ST1,
       [s.op_prekey(),
        s.op_sql("CREATE TRIGGER gone AFTER INSERT ON msg_id_cache BEGIN "
                 "DELETE FROM prekeys WHERE contact_id = NEW.ik_s; END")])
s.step("trigger dropped, the same envelope: ACCEPT (the row came back with the rollback)",
       s.env(1, ST1, init=True, mid=s.msg_id(1)), ST1 + 1, [s.op_sql("DROP TRIGGER gone")])
fin(s)
# (b) get_prekey_meta finds the row, get_prekey does not (one transaction): needs two reads of
#     the same row to disagree; no SQL in one thread does that: python only (get_prekey_meta replaced)
s = Scn("pyonly_row_gone_after_meta", python_only=True)
s.step("meta says ACTIVE, the row is not there: STORE_FAILED, not KEY_LOST", s.env(1, ST1, init=True), ST1,
       [s.op_prekey(), s.op_sql("DELETE FROM prekeys WHERE contact_id = {A}")], mocks=["meta_active"])
fin(s)
s = Scn("pyonly_row_gone_at_mark_used", python_only=True)
s.step("mark_prekey_used says the row is gone: STORE_FAILED, the rollback", s.env(1, ST1, init=True), ST1,
       [s.op_prekey()], mocks=["mark_gone"])
fin(s)
s = Scn("row_missing_plain")
s.step("no row at all: KEY_LOST (not an integrity failure)", s.env(1, ST1, init=True), ST1)
fin(s)

# ------------------------------------------------------------------ 3. LIBRARY_UNAVAILABLE
s = Scn("library_unavailable")
good = s.env(1, ST1, init=True, mid=s.msg_id(1))
s.step("receive: DROP LIBRARY_UNAVAILABLE", good, ST1, [s.op_prekey()], mocks=["library_unavailable"])
s.step("check_envelope alone: DROP LIBRARY_UNAVAILABLE", good, ST1 + 1, fn="check", mocks=["library_unavailable"])
s.step("malformed first: MALFORMED, no library call", good[:156], ST1 + 2, mocks=["library_unavailable"])
s.step("future first: FUTURE, no library call", s.env(2, ST1 + 3 + D + 1), ST1 + 3, mocks=["library_unavailable"])
s.step("expired: the library is asked before the window answer", s.env(2, ST1 - W - 1), ST1 + 4,
       mocks=["library_unavailable"])
s.step("index 0 with the library down: LIBRARY_UNAVAILABLE", s.env(0, ST1), ST1 + 5, mocks=["library_unavailable"])
s.step("the library is back, the same envelope: ACCEPT", good, ST1 + 6)
fin(s)

# ------------------------------------------------------------------ 4. SQLite errors without RowMacError
ST2 = ST0 + 20
s = Scn("sqlite_trigger_msg_id")
s.step("init, a trigger aborts the msg_id insert: STORE_FAILED without an event", s.env(1, ST2, init=True), ST2,
       [s.op_prekey(),
        s.op_sql("CREATE TRIGGER boom BEFORE INSERT ON msg_id_cache BEGIN SELECT RAISE(ABORT, 'synthetic'); END")])
s.step("trigger dropped, the same envelope: ACCEPT", s.env(1, ST2, init=True, mid=s.msg_id(1)), ST2 + 1,
       [s.op_sql("DROP TRIGGER boom")])
fin(s)
s = Scn("sqlite_trigger_epoch_put")
s.step("init, a trigger aborts the epoch_keys insert: STORE_FAILED without an event", s.env(1, ST2, init=True), ST2,
       [s.op_prekey(),
        s.op_sql("CREATE TRIGGER boom BEFORE INSERT ON epoch_keys BEGIN SELECT RAISE(ABORT, 'synthetic'); END")])
fin(s)
s = Scn("sqlite_trigger_prekey_update")
s.step("init, a trigger aborts the USED update: STORE_FAILED without an event", s.env(1, ST2, init=True), ST2,
       [s.op_prekey(),
        s.op_sql("CREATE TRIGGER boom BEFORE UPDATE ON prekeys BEGIN SELECT RAISE(ABORT, 'synthetic'); END")])
fin(s)
s = Scn("sqlite_trigger_messages")
s.step("init, a trigger aborts the messages insert: the receipt stands, MESSAGE_STORE_FAILED", s.env(1, ST2, init=True), ST2,
       [s.op_prekey(),
        s.op_sql("CREATE TRIGGER boom BEFORE INSERT ON messages BEGIN SELECT RAISE(ABORT, 'synthetic'); END")])
fin(s)
s = Scn("sqlite_trigger_messages_rollback")
s.step("init, a trigger rolls the whole transaction back from messages: STORE_FAILED", s.env(1, ST2, init=True), ST2,
       [s.op_prekey(),
        s.op_sql("CREATE TRIGGER boom BEFORE INSERT ON messages BEGIN SELECT RAISE(ROLLBACK, 'synthetic'); END")])
fin(s)
s = Scn("sqlite_trigger_known_epoch")
s.step("init", s.env(1, ST2, init=True), ST2, [s.op_prekey()])
s.step("msg 2, a trigger aborts the epoch_keys update: STORE_FAILED without an event", s.env(2, ST2), ST2 + 1,
       [s.op_sql("CREATE TRIGGER boom BEFORE UPDATE ON epoch_keys BEGIN SELECT RAISE(ABORT, 'synthetic'); END")])
fin(s)
s = Scn("sqlite_layout_column_renamed")
s.step("init, prekeys has no column row_mac: layout failure", s.env(1, ST2, init=True), ST2,
       [s.op_prekey(), s.op_sql("ALTER TABLE prekeys RENAME COLUMN row_mac TO gone_col")])
fin(s)
s = Scn("sqlite_layout_table_dropped")
s.step("init, the table pending_hard_reset is gone: layout failure", s.env(1, ST2, init=True), ST2,
       [s.op_prekey(), s.op_sql("DROP TABLE pending_hard_reset")])
fin(s)
s = Scn("sqlite_query_only")
s.step("init with a read-only connection: the exception leaves (the floor write)", s.env(1, ST2, init=True), ST2,
       [s.op_prekey(), s.op_sql("PRAGMA query_only = 1")])
s.step("query_only off, the same envelope: ACCEPT", s.env(1, ST2, init=True, mid=s.msg_id(1)), ST2 + 1,
       [s.op_sql("PRAGMA query_only = 0")])
fin(s)
s = Scn("sqlite_open_transaction")
s.step("init while the connection already has an open transaction: the exception leaves", s.env(1, ST2, init=True), ST2,
       [s.op_prekey(), s.op_sql("BEGIN")])
s.step("rolled back by hand, the same envelope: ACCEPT", s.env(1, ST2, init=True, mid=s.msg_id(1)), ST2 + 1,
       [s.op_sql("ROLLBACK")])
fin(s)

doc = {"about": "task 223 Python reference, synthetic data (gen_proto_223.py)",
       "constants": {"W": W, "D": D, "MSG_ID_TTL": TTL, "ST0": ST0},
       "reasons": {r.name: r.value for r in pa.Reason}, "actions": {a.name: a.value for a in pa.Action},
       "scenarios": scenarios}
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print("scenarios", len(scenarios), "steps", sum(len(x["steps"]) for x in scenarios))
