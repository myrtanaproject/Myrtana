"""Task 230 (step 5.7, the tail): the Python reference for the waiting of a contact, TOFU, the
confirmation and the refusal of RES_CONTACT (myrtana_proto::pending).

Usage:  python -B -I gen_proto_230.py <dir-with-crypto-v2> <output.json>

<dir-with-crypto-v2> is the format 2 Python tree (protocol_a.py, link.py, core_entry.py, ...).
Synthetic data only. The output is deterministic: os.urandom (the store) and secrets.token_hex
(the ids of the TOFU queue) are replaced by counters over SHA-256; no paths and no clock values.

Sections of the output:
  pc        - PendingContacts (protocol_a.py:563-671): cases of admit/contains/remove/clear/len.
  scenarios - every scenario has its OWN real KeyStore (Alice, the node that asked), the real
              ProtocolA, Link and core_entry.TofuQueue; the clock is a list cell (the TTL is
              TOFU_PENDING_TTL_MS). "ops" are executed in order, "res" is the result string of every
              operation followed by the state: slots (pending_requests of the watched nonces),
              queue length, contacts, rejected_contacts (tombstones), nonce_cache, pending_hard_reset.
              "ids" are the draws of secrets.token_hex(16): the Rust test replays them.
              close=true: the expired packets close their slot as CoreState._tofu_expired does
              (Link.reject_res_contact); close=false: on_expire is append (the names are in "res").
  window    - link._confirm_with_timeout and Link._tofu_confirm with a real clock and big margins.
  constants - the numbers of the Python modules.
RES_CONTACT packets are real (a valid Ed25519 signature of IK_B over the signed data).
"""
import hashlib
import json
import os
import secrets
import sys
import tempfile
import threading
import types
from unittest import mock

V2, OUT = sys.argv[1], sys.argv[2]
sys.path.insert(0, V2)
import test_fastsync  # noqa: F401,E402
import core_entry  # noqa: E402
import core_ipc  # noqa: E402
import ed25519_lib as ed  # noqa: E402
import link as lk  # noqa: E402
import protocol_a as pa  # noqa: E402
import safety_number  # noqa: E402
import storage  # noqa: E402
import derive  # noqa: E402
import card  # noqa: E402
import wire  # noqa: E402

H = lambda b: bytes(b).hex()
sha = lambda s: hashlib.sha256(s if isinstance(s, bytes) else s.encode()).digest()

PASSWORD = "proto230-synthetic-password-xyz"
SALT = bytes(range(16))
T0 = 1_794_700_000_000
W = pa.W_MS
TTL = core_entry.TOFU_PENDING_TTL_MS
assert W == TTL == 604_800_000

SEED_A = sha("proto230-alice")
IK_A = ed.public_from_seed(SEED_A)
BOB_SEEDS = {i: sha("proto230-bob-%d" % i) for i in (1, 2, 3)}
BOB_IK = {i: ed.public_from_seed(s) for i, s in BOB_SEEDS.items()}

_ctr = [0]


def fake_urandom(n):
    _ctr[0] += 1
    return (sha("proto230-urandom-%d" % _ctr[0]) * ((n + 31) // 32))[:n]


def nonce(n):
    return sha("proto230-nonce-%d" % n)


def keys_of(b, n):
    out = b""
    c = 0
    while len(out) < wire.KEYS_LEN:
        out += sha("proto230-keys-%d-%d-%d" % (b, n, c))
        c += 1
    return out[:wire.KEYS_LEN]


PACKETS = {}


def make(b, n, bad=False):
    ik_b = BOB_IK[b]
    keys = keys_of(b, n)
    sig = ed.sign(BOB_SEEDS[b], wire.signed_res_contact(IK_A, ik_b, nonce(n), keys))
    if bad:
        sig = sig[:-1] + bytes([sig[-1] ^ 1])
    return (bytes([wire.VER, wire.T_RES_CONTACT]) + ik_b + nonce(n)
            + bytes([wire.KEY_COUNT]) + keys + sig)


def pkt(name):
    """b<bob>n<nonce> (valid), with the suffix x (the last byte of the signature flipped)."""
    if name in PACKETS:
        return PACKETS[name]
    if name == "garbage":
        v = b"garbage"
    elif name == "short":
        v = make(1, 90)[:-1]
    elif name == "badcount":
        v = bytearray(make(1, 91))
        v[66] = wire.KEY_COUNT - 1
        v = bytes(v)
    elif name == "req":                      # another type, 138 bytes
        v = bytes([wire.VER, wire.T_REQ_CONTACT]) + bytes(136)
    else:
        bad = name.endswith("x")
        body = name[:-1] if bad else name
        b, n = body[1:].split("n")
        v = make(int(b), int(n), bad)
    PACKETS[name] = v
    return v


NAME_OF = {}


def reg(name):
    p = pkt(name)
    NAME_OF[p] = name
    return p


# ------------------------------------------------------------------ events
EVENTS = []
pa.security_event = EVENTS.append
lk._event = EVENTS.append


def take_events():
    r = list(EVENTS)
    EVENTS.clear()
    return r


def dec_str(d):
    if d is None:
        return "none"
    s = "%s/%s" % (d.action.value, d.reason.value)
    ev = take_events()
    s += " ev=%s" % ",".join(ev)
    if d.packet is not None:
        p = d.packet
        s += " pkt=%s:%s:%s" % (H(p.ik_b), H(p.nonce_a), H(p.sig))
    return s


# ------------------------------------------------------------------ PendingContacts
def ikn(i):
    return bytes([i]) * 32


def ncn(n):
    return bytes([0x80 + n]) * 32


def pc_run(case):
    res = []
    try:
        pc = pa.PendingContacts(case["cap"])
    except ValueError as e:
        case["res"] = ["err:%s" % e]
        return
    for op in case["ops"]:
        k = op["op"]
        try:
            if k == "admit":
                r = pc.admit(ikn(op["ik"]), ncn(op["n"]), op["c"], op["r"]).value
            elif k == "contains":
                r = str(ncn(op["n"]) in pc).lower()
            elif k == "remove":
                r = str(pc.remove(ncn(op["n"]))).lower()
            elif k == "clear":
                r = str(pc.clear())
            elif k == "len":
                r = str(len(pc))
            else:
                raise AssertionError(k)
        except ValueError as e:
            r = "err:%s" % e
        res.append(r)
    case["res"] = res


def A(ik, n, c, r):
    return {"op": "admit", "ik": ik, "n": n, "c": c, "r": r}


MAXT = 1 << 62
PC = [
    {"name": "basic", "cap": 20, "ops": [
        A(1, 1, 1000, 1000), A(2, 1, 1000, 1001), A(1, 2, 1000, 1002), A(1, 3, 999, 1003),
        A(1, 4, 2000, 1004), {"op": "contains", "n": 1}, {"op": "contains", "n": 4},
        {"op": "len"}]},
    {"name": "evict_by_received", "cap": 3, "ops": [
        A(1, 1, 100, 10), A(2, 2, 200, 20), A(3, 3, 50, 30),
        A(4, 4, 5, 10), A(4, 4, 5, 15), {"op": "contains", "n": 1}, {"op": "contains", "n": 3},
        {"op": "contains", "n": 4}, {"op": "len"}]},
    {"name": "evict_tie_first", "cap": 2, "ops": [
        A(1, 1, 100, 10), A(2, 2, 100, 10), A(3, 3, 100, 11),
        {"op": "contains", "n": 1}, {"op": "contains", "n": 2}, {"op": "contains", "n": 3}]},
    {"name": "ttl_strict", "cap": 20, "ops": [
        A(1, 1, 1000, 1000), A(2, 2, 1000 + W, 1000 + W), {"op": "len"},
        A(3, 3, 1000 + W, 1001 + W), {"op": "contains", "n": 1}, {"op": "contains", "n": 2},
        {"op": "len"}, A(4, 4, 1000 + W, 5), {"op": "len"}]},
    {"name": "logical_clock", "cap": 1, "ops": [
        A(1, 1, 5, None), A(2, 2, 5, None), {"op": "contains", "n": 1},
        {"op": "contains", "n": 2}, A(3, 3, 5, None), {"op": "len"}]},
    {"name": "remove_clear", "cap": 20, "ops": [
        A(1, 1, 5, 5), A(2, 2, 5, 6), A(3, 3, 5, 7), {"op": "remove", "n": 1},
        {"op": "remove", "n": 1}, {"op": "contains", "n": 1}, {"op": "clear"}, {"op": "clear"},
        {"op": "len"}]},
    {"name": "time_errors", "cap": 20, "ops": [
        A(1, 1, MAXT + 1, 5), A(1, 1, 5, MAXT + 1), A(1, 1, MAXT, MAXT), {"op": "len"},
        A(2, 2, 5, MAXT), {"op": "len"}]},
    {"name": "logical_clock_top", "cap": 20, "ops": [
        A(1, 1, 5, MAXT), A(2, 2, 5, None), {"op": "len"}]},
    {"name": "cap_20_full", "cap": 20, "ops": (
        [A(i, i, 10, 100 + i) for i in range(1, 21)]
        + [A(21, 21, 10, 100), A(21, 21, 10, 101), A(22, 22, 10, 102), {"op": "contains", "n": 1},
           {"op": "contains", "n": 2}, {"op": "len"}])},
    {"name": "cap_zero", "cap": 0, "ops": []},
    {"name": "cap_negative", "cap": -5, "ops": []},
    {"name": "cap_one", "cap": 1, "ops": [A(1, 1, 5, 5), A(2, 2, 5, 5), A(2, 2, 5, 6)]},
]
for c in PC:
    pc_run(c)


# ------------------------------------------------------------------ scenarios
class Scn:
    def __init__(self, name, watch, close=False):
        self.name, self.watch, self.close = name, watch, close
        self.T, self.qnow = T0, T0
        self.tmp = tempfile.TemporaryDirectory()
        with mock.patch.object(os, "urandom", fake_urandom):
            self.store = storage.KeyStore.create(os.path.join(self.tmp.name, "k.sqlite"),
                                                 PASSWORD, salt=SALT)
        self.node = pa.ProtocolA(self.store, IK_A)
        self.exp = []
        self.ids = []
        self.queue = core_entry.TofuQueue(clock=lambda: self.qnow, on_expire=self._on_expire)
        self.link = lk.Link(node=self.node, store=self.store, bob=None, own_ik=IK_A,
                            tofu_enqueue=self.queue.request)
        node = types.SimpleNamespace(run=lambda fn: fn(None))
        self.state = types.SimpleNamespace(tofu=self.queue, link=self.link,
                                           node_open=lambda: True, node=node,
                                           clock=lambda: self.T)
        self.cur = None
        self.ops, self.res = [], []

    def _on_expire(self, packet):
        self.exp.append(NAME_OF.get(bytes(packet), "?"))
        if self.close:
            self.link.reject_res_contact(packet)

    def draw(self, nbytes):
        assert nbytes == 16
        v = sha("proto230-id-%s-%d" % (self.name, len(self.ids)))[:16]
        self.ids.append(H(v))
        return v.hex()

    def sql(self, q):
        return self.store.protocol_a_db().execute(q).fetchone()[0]

    def state_str(self):
        slots = "".join("1" if self.store.pending_get(nonce(n)) else "0" for n in self.watch)
        return "slots=%s q=%d contacts=%d rej=%d nc=%d phr=%d" % (
            slots, len(self.queue._items), self.sql("SELECT COUNT(*) FROM contacts"),
            self.sql("SELECT COUNT(*) FROM rejected_contacts"),
            self.sql("SELECT COUNT(*) FROM nonce_cache"),
            self.sql("SELECT COUNT(*) FROM pending_hard_reset"))

    def exp_str(self):
        if self.close:
            self.exp.clear()
            return ""
        s = " exp=%s" % ",".join(self.exp)
        self.exp.clear()
        return s

    def run(self, op):
        self.ops.append(op)
        k = op["op"]
        take_events()
        self.exp.clear()
        out = self._do(k, op)
        self.res.append("%s | %s" % (out, self.state_str()))

    def _do(self, k, op):
        if k == "clock":
            self.T = self.qnow = op["t"]
            return "ok"
        if k == "qclock":
            self.qnow = op["t"]
            return "ok"
        if k == "open":
            peer = None if op.get("peer") is None else BOB_IK[op["peer"]]
            rec = self.node.open_request(pa.KIND_REQ_CONTACT, nonce(op["n"]), peer, self.T)
            op["opened"], op["expires"] = rec.opened_at, rec.expires_at
            return "ok"
        if k == "prekey":
            with self.store.transaction():
                self.store.put_prekey(BOB_IK[op["bob"]], bytes([0, 0, 0, 1]),
                                      sha("proto230-prekey-%d" % op["bob"]))
            return "ok"
        if k == "book":
            b = op["bob"]
            op["onion"] = derive.onion_address(sha("proto230-onion-%d" % b))
            with self.store.transaction():
                self.store.address_book_add(BOB_IK[b], op["onion"], "Bob%d" % b, op["t"])
            return "ok"
        if k == "phr_put":
            raw = reg(op["pkt"])
            with self.store.transaction():
                self.store.pending_hard_reset_put(BOB_IK[op["bob"]], nonce(op["n"]), op["created"],
                                                  op["received"], op["expires"], raw)
            return "ok"
        if k == "check":
            calls = []
            cb = op["cb"]
            if cb == "none":
                fn = None
            else:
                def fn(ik, cb=cb):
                    calls.append(bytes(ik))
                    if cb == "raise":
                        raise RuntimeError("boom")
                    return cb == "true"
            d = self.node.check_res_contact(reg(op["pkt"]), self.T, tofu_confirm=fn)
            return "%s cb=%d" % (dec_str(d), len(calls))
        if k == "route":
            with mock.patch.object(secrets, "token_hex", self.draw):
                d = self.link.route(reg(op["pkt"]), self.T)
            return dec_str(d) + self.exp_str()
        if k == "confirm":
            d = self.link.confirm_res_contact(reg(op["pkt"]), BOB_IK[op["bob"]], self.T)
            return dec_str(d)
        if k == "reject":
            return str(self.link.reject_res_contact(reg(op["pkt"]))).lower()
        if k == "confirm_known":
            return dec_str(self.node.confirm_res_contact(BOB_IK[op["bob"]], self.T))
        if k == "qreq":
            p = None if op["pkt"] is None else reg(op["pkt"])
            ik = BOB_IK[op["bob"]] if op["ik"] == "bob" else BOB_IK[op["bob"]][:31]
            with mock.patch.object(secrets, "token_hex", self.draw):
                r = self.queue.request(ik, op["sn"], p)
            return str(r).lower() + self.exp_str()
        if k == "qpend":
            with mock.patch.object(secrets, "token_hex", self.draw):
                r = self.queue.pending()["request"]
            if r is None:
                return "none" + self.exp_str()
            self.cur = r["id"]
            return "id=%s sn=%s fp=%s%s" % (r["id"], r["safety_number"], r["fingerprint"],
                                            self.exp_str())
        if k in ("qans_plain", "qtake", "qanswer"):
            i = self.cur if op["id"] == "cur" else op["id"]
            try:
                if k == "qans_plain":
                    self.queue.answer(i, op["accept"])
                    r = "ok"
                elif k == "qtake":
                    ik, p = self.queue.take(i)
                    r = "ik=%s pkt=%s" % (H(ik), NAME_OF[bytes(p)])
                else:
                    r = "accepted=%s" % str(core_entry._tofu_answer(self.state, i, op["accept"])
                                            ["accepted"]).lower()
            except core_ipc.CoreError as e:
                r = "err:%s" % e.code
            return r + self.exp_str()
        if k == "qcancel":
            self.queue.cancel_all()
            return "ok"
        if k == "qrepr":
            return "%s|%s" % (repr(self.queue), str(self.queue))
        raise AssertionError(k)


SCENARIOS = []


def scenario(name, watch, ops, close=False):
    s = Scn(name, watch, close)
    for op in ops:
        s.run(op)
    SCENARIOS.append({"name": name, "watch": watch, "close": close, "ops": s.ops,
                      "res": s.res, "ids": s.ids})
    s.store.close()
    s.tmp.cleanup()


def clock(t):
    return {"op": "clock", "t": t}


def qclock(t):
    return {"op": "qclock", "t": t}


def opn(n, peer=None):
    return {"op": "open", "n": n, "peer": peer}


def chk(p, cb="none"):
    return {"op": "check", "pkt": p, "cb": cb}


def route(p):
    return {"op": "route", "pkt": p}


def qreq(p, bob=1, sn="12345 67890 11111 22222", ik="bob"):
    return {"op": "qreq", "pkt": p, "bob": bob, "sn": sn, "ik": ik}


QP = {"op": "qpend"}


def qans(i, acc):
    return {"op": "qans_plain", "id": i, "accept": acc}


def qtake(i):
    return {"op": "qtake", "id": i}


def qanswer(i, acc):
    return {"op": "qanswer", "id": i, "accept": acc}


# --- the TofuQueue alone (test_b2_tofu_queue 01-15 with real packets)
scenario("tq01_request_pending", [], [qreq("b1n1"), QP, QP, {"op": "qrepr"}])
scenario("tq02_reject", [], [qreq("b1n1"), QP, qans("cur", False), QP])
scenario("tq03_timeout", [], [qreq("b1n1"), clock(T0 + TTL - 1), QP, clock(T0 + TTL), QP, QP])
scenario("tq04_late_answer", [], [qreq("b1n1"), QP, clock(T0 + TTL), qans("cur", True), QP])
scenario("tq05_unknown_id", [], [qans("deadbeef" * 4, True), qreq("b1n1"), qans("zz-random", True), QP])
scenario("tq06_double_answer", [], [qreq("b1n1"), QP, qans("cur", True), qans("cur", False)])
scenario("tq07_take", [], [qreq("b1n1"), QP, qtake("cur"), qtake("cur")])
scenario("tq08_capacity_8", [], (
    [qreq("b1n%d" % i) for i in range(1, 9)] + [qreq("b1n100"), QP, qans("cur", False),
                                                  qreq("b1n100"), {"op": "qrepr"}]))
scenario("tq09_fifo", [], [qreq("b1n1", 1, "first"), qreq("b2n2", 2, "second"), QP, qans("cur", True),
                           QP, qans("cur", False), QP])
scenario("tq10_cancel_all", [], [qreq("b1n1"), qreq("b1n2"), qreq("b1n3"), {"op": "qcancel"}, QP,
                                 clock(T0 + TTL), QP])
scenario("tq11_dup", [], [qreq("b1n1"), QP, qreq("b1n1"), QP, qreq("b1n1", 2, "other"), QP,
                          qreq("b1n2"), {"op": "qrepr"}])
scenario("tq11b_dup_when_full", [], (
    [qreq("b1n%d" % i) for i in range(1, 9)] + [qreq("b1n3"), {"op": "qrepr"}, qreq("b1n9")]))
scenario("tq12_bad_args", [], [
    qreq("b1n1", ik="short"), qreq(None), qreq("garbage"), qreq("short"), qreq("badcount"),
    qreq("req"), {"op": "qrepr"}, QP])
scenario("tq13_expire_order", [], [qreq("b1n1"), clock(T0 + 10), qreq("b1n2"), clock(T0 + TTL),
                                   QP, qtake("cur")])
scenario("tq14_expire_on_request_and_take", [], [
    qreq("b1n1"), clock(T0 + TTL), qreq("b1n2"), clock(T0 + 2 * TTL), qtake("x" * 32)])
scenario("tq15_stale_nonce_not_requeued", [], [qreq("b1n1"), clock(T0 + TTL), qreq("b1n1"), QP])
scenario("tq16_clock_unavailable", [], [
    qreq("b1n1"), qclock(None), qreq("b1n2"), QP, qclock(T0 + 5 * TTL), QP, qclock(None),
    {"op": "qrepr"}])
scenario("tq17_answer_not_bool_pending", [], [qreq("b1n1"), QP, qans("cur", True), qans("cur", True)])

# --- TOFU with a real store
scenario("st01_accept", [1], [
    opn(1), route("b1n1"), QP, qanswer("cur", True), route("b1n1"), qanswer("cur", True),
    chk("b1n1")], close=True)
scenario("st02_reject", [1], [
    opn(1), route("b1n1"), QP, qanswer("cur", False), route("b1n1"), qanswer("cur", False), QP],
    close=True)
scenario("st03_timeout_closes_slot", [1], [
    opn(1), route("b1n1"), clock(T0 + TTL - 1), QP, clock(T0 + TTL), QP, route("b1n1")],
    close=True)
scenario("st04_bad_signature", [1], [
    opn(1), chk("b1n1x", "true"), route("b1n1x"), chk("b1n1", "true")], close=True)
scenario("st05_pinned_ik", [1], [
    {"op": "book", "bob": 1, "t": T0}, opn(1), chk("b1n1", "false")], close=True)
scenario("st05b_not_pinned_refused", [1, 2], [
    {"op": "book", "bob": 1, "t": T0}, opn(1), opn(2), chk("b2n2", "false"), chk("b2n2", "none"),
    chk("b2n2", "raise"), chk("b2n2", "true")], close=True)
scenario("st06_scenario_b", [1], [
    {"op": "prekey", "bob": 1}, opn(1), chk("b1n1", "true"), {"op": "confirm_known", "bob": 1},
    {"op": "confirm_known", "bob": 1}, chk("b1n1", "true")], close=True)
scenario("st06b_known_bad_signature", [1], [
    {"op": "prekey", "bob": 1}, opn(1), chk("b1n1x", "true"), route("b1n1x")], close=True)
scenario("st07_known_confirm_refusals", [], [
    {"op": "confirm_known", "bob": 1},
    {"op": "phr_put", "bob": 1, "pkt": "b1n1x", "n": 1, "created": T0, "received": T0,
     "expires": T0 + W},
    {"op": "confirm_known", "bob": 1},
    {"op": "phr_put", "bob": 1, "pkt": "b1n1", "n": 1, "created": T0, "received": T0,
     "expires": T0 - 1},
    {"op": "confirm_known", "bob": 1},
    {"op": "phr_put", "bob": 1, "pkt": "b1n1", "n": 2, "created": T0, "received": T0,
     "expires": T0 + W},
    {"op": "confirm_known", "bob": 1},
    {"op": "phr_put", "bob": 2, "pkt": "b1n3", "n": 3, "created": T0, "received": T0,
     "expires": T0 + W},
    {"op": "confirm_known", "bob": 2},
    {"op": "phr_put", "bob": 1, "pkt": "b1n4", "n": 4, "created": T0, "received": T0,
     "expires": T0 + W},
    {"op": "confirm_known", "bob": 1}, {"op": "confirm_known", "bob": 1}], close=True)
scenario("st08_confirm_checks", [1], [
    opn(1), {"op": "confirm", "pkt": "req", "bob": 1}, {"op": "confirm", "pkt": "b1n1", "bob": 2},
    {"op": "confirm", "pkt": "b1n1", "bob": 1}, {"op": "confirm", "pkt": "b1n1", "bob": 1}],
    close=True)
scenario("st09_queue_full_refused", [1, 2, 3, 4, 5, 6, 7, 8, 9], (
    [opn(i) for i in range(1, 10)] + [route("b1n%d" % i) for i in range(1, 10)]
    + [{"op": "qcancel"}, clock(T0 + TTL), QP]), close=True)
scenario("st10_reject_direct", [1], [
    opn(1), {"op": "reject", "pkt": "b1n1"}, {"op": "reject", "pkt": "b1n1"},
    {"op": "reject", "pkt": "garbage"}], close=True)
scenario("st11_recorded_peer", [1, 2], [
    opn(1, 1), opn(2, 1), chk("b1n2"), chk("b1n1"), route("b1n1")], close=True)
scenario("st12_pending_expired", [1], [opn(1), clock(T0 + W + 1), chk("b1n1", "true")], close=True)
scenario("st13_dup_route", [1], [opn(1), route("b1n1"), route("b1n1"), QP, qanswer("cur", True)],
         close=True)
scenario("st14_queue_clock_none", [1], [opn(1), qclock(None), route("b1n1"), QP], close=True)
scenario("st15_expiry_visible_names", [1, 2], [
    opn(1), opn(2), route("b1n1"), clock(T0 + 10), route("b2n2"), clock(T0 + TTL), QP, QP],
    close=False)
scenario("st16_no_pending", [], [chk("b1n1", "true"), route("b1n1"), chk("garbage")], close=True)


# ------------------------------------------------------------------ the window (N1)
class Fn:
    def __init__(self, kind, delay=0.0):
        self.kind, self.delay = kind, delay
        self.release = threading.Event()
        self.seen = []

    def __call__(self, ik, sn):
        self.seen.append(sn)
        if self.kind == "hang":
            self.release.wait(3)
            return True
        if self.delay:
            self.release.wait(self.delay)
        if self.kind == "raise":
            raise RuntimeError("x")
        return {"true": True, "false": False, "int1": 1, "str": "yes", "none": None,
                "list": [1]}[self.kind]


WINDOW = []
for kind, delay, timeout in [("true", 0.0, 1.0), ("true", 0.05, 1.0), ("false", 0.0, 1.0),
                             ("raise", 0.0, 1.0), ("int1", 0.0, 1.0), ("str", 0.0, 1.0),
                             ("none", 0.0, 1.0), ("list", 0.0, 1.0), ("hang", 0.0, 0.2),
                             ("true", 0.8, 0.2)]:
    f = Fn(kind, delay)
    r = lk._confirm_with_timeout(f, BOB_IK[1], "sn", timeout)
    f.release.set()
    WINDOW.append({"kind": kind, "delay_ms": int(delay * 1000), "timeout_ms": int(timeout * 1000),
                   "res": str(r).lower()})

SYNC = []
for kind, delay, has_fn, own in [("true", 0.0, True, True), ("false", 0.0, True, True),
                                 ("raise", 0.0, True, True), ("hang", 0.0, True, True),
                                 ("true", 0.0, False, True), ("true", 0.0, True, False)]:
    f = Fn(kind, delay)
    node = types.SimpleNamespace()
    L = lk.Link(node=node, store=None, bob=None, confirm_tofu=f if has_fn else None,
                own_ik=IK_A if own else None)
    with mock.patch.object(lk, "TOFU_TIMEOUT_S", 0.2):
        r = L._tofu_confirm(BOB_IK[1])
    f.release.set()
    SYNC.append({"kind": kind, "has_fn": has_fn, "own": own, "timeout_ms": 200,
                 "res": "%s sn=%s" % (str(r).lower(), ",".join(f.seen))})

expected_sn = safety_number.format_for_display(safety_number.safety_number_digits(IK_A, BOB_IK[1]))

doc = {
    "about": "task 230 Python reference, synthetic data (gen_proto_230.py)",
    "constants": {"W": W, "TTL": TTL, "T0": T0, "QUEUE_MAX": core_entry.TOFU_QUEUE_MAX,
                  "PC_CAP": pa.PENDING_CONTACTS_CAPACITY, "TOFU_TIMEOUT_MS": int(lk.TOFU_TIMEOUT_S * 1000),
                  "KIND_REQ_CONTACT": pa.KIND_REQ_CONTACT, "MAX_TIME": MAXT,
                  "own_ik": H(IK_A), "safety_number_b1": expected_sn},
    "bobs": {str(i): H(BOB_IK[i]) for i in BOB_IK},
    "packets": {k: H(v) for k, v in sorted(PACKETS.items())},
    "pc": PC,
    "scenarios": SCENARIOS,
    "window": WINDOW,
    "sync": SYNC,
}
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print("pc", len(PC), "scenarios", len(SCENARIOS), "ops", sum(len(s["ops"]) for s in SCENARIOS))
