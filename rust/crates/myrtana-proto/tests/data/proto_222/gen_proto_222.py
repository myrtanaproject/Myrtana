"""Task 222 (step 5.3): the Python reference for the Rust tests of myrtana_proto::receive.

Usage:  python -B gen_proto_222.py <dir-with-crypto-v2> <output.json>

<dir-with-crypto-v2> is the format 2 Python tree (protocol_a.py, storage.py, epoch.py, ...).
Synthetic data only. Every scenario runs on its OWN temporary KeyStore (a fixed salt, os.urandom
replaced by a deterministic generator, so the ACK bytes and the output are reproducible) with the
real ProtocolA.receive_envelope / check_envelope, real Ed25519 (ed25519_strict), real HPKE and the
real epoch AEAD. For every step the script records: the input (hex), the Python Decision (action,
reason, plaintext, ACK bytes, whether the packet is present), the security events written
(protocol_a.security_event), and the state of the database for the sender (epoch_keys, prekeys,
msg_id_cache, time_floor of the sender and of the own IK, err_throttle, messages).
Steps may carry "ops": a list of operations done on the store BEFORE the step (the Rust test
repeats them): put_prekey, deprecate, used, epoch_put, floor, throttle, sql (a raw statement).
"""
import hashlib
import json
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

H = lambda b: bytes(b).hex()
sha = lambda s: hashlib.sha256(s if isinstance(s, bytes) else s.encode()).digest()

PASSWORD = "proto222-synthetic-password-xyz"
SALT = bytes(range(16))
ST0 = 1_794_700_000_000
W, D = pa.W_MS, pa.D_MS
TTL = pa.MSG_ID_TTL_MS
THR = pa.ERR_THROTTLE_MS
assert (W, D, TTL, THR) == (604_800_000, 300_000, 605_100_000, 600_000)

_ctr = [0]


def fake_urandom(n):
    _ctr[0] += 1
    return (sha("proto222-rng-%d" % _ctr[0]) * ((n + 31) // 32))[:n]


def s_or_none(v):
    return "-" if v is None else str(v)


class Scn:
    def __init__(self, name, tag=None, signer=True, prekey=True):
        self.name = name
        self.tag = tag or name
        self.seed_a = sha("proto222-A-" + self.tag)
        self.ik_a = ed.public_from_seed(self.seed_a)
        self.seed_b = sha("proto222-B-" + self.tag)
        self.ik_b = ed.public_from_seed(self.seed_b)
        self.sk = sha("proto222-prekey-" + self.tag)
        self.pk = hpke.public_from_private(self.sk)
        self.key_id = bytes([0, 0, 0, 1])
        self.epoch_id = sha("proto222-epoch-" + self.tag)[:16]
        self.signer = signer
        self.tmp = tempfile.TemporaryDirectory()
        with mock.patch.object(os, "urandom", fake_urandom):
            self.store = storage.KeyStore.create(os.path.join(self.tmp.name, "k.sqlite"), PASSWORD, salt=SALT)
        sign = (lambda m: ed.sign(self.seed_b, m)) if signer else None
        self.node = pa.ProtocolA(self.store, self.ik_b, sign)
        self.steps = []
        self.n = 0

    # ----------------------------------------------------------- the sender side
    def eph(self, epoch_id, key_id=None, variant=""):
        key_id = self.key_id if key_id is None else key_id
        sk_e = sha("proto222-eph-%s-%s-%s" % (self.tag, H(epoch_id), variant))
        info = b"myrtana-v2-epoch-init" + self.ik_a + self.ik_b + epoch_id + key_id
        enc, ctx = hpke.setup_base_s(self.pk, info, sk_e)
        ck0 = epoch.chain_init(epoch_id, ctx.export(epoch.LABEL_EPOCH_ROOT, 32))
        return enc, ck0

    def ck_at(self, epoch_id, i, key_id=None, variant=""):
        _enc, ck = self.eph(epoch_id, key_id, variant)
        for j in range(1, i + 1):
            ck = epoch.chain_next(ck, j)
        return ck

    def msg_id(self, n):
        return sha("proto222-msg-%s-%d" % (self.tag, n))[:16]

    def env(self, idx, st, *, init=False, epoch_id=None, mid=None, created_at=None, text=b"hello",
            key_id=None, enc=None, tamper=False, variant="", seed=None):
        epoch_id = self.epoch_id if epoch_id is None else epoch_id
        key_id = self.key_id if key_id is None else key_id
        created_at = st if created_at is None else created_at
        self.n += 1
        mid = self.msg_id(self.n) if mid is None else mid
        header = wire.build_envelope_header(self.ik_a, epoch_id, idx, mid, created_at,
                                            wire.FLAG_EPOCH_INIT if init else 0)
        true_enc, _ = self.eph(epoch_id, key_id, variant)
        try:
            body = epoch.seal(self.ck_at(epoch_id, max(idx - 1, 0), key_id, variant), idx, header, text)
        except Exception:
            body = bytes(32)
        if tamper:
            body = bytes([body[0] ^ 1]) + body[1:]
        payload = body if not init else key_id + (true_enc if enc is None else enc) + body
        sig = ed.sign(self.seed_a if seed is None else seed, wire.signed_envelope(header, payload))
        return header + payload + sig

    # ----------------------------------------------------------- store operations
    def apply(self, op):
        s, k = self.store, op["op"]
        h = bytes.fromhex
        if k == "put_prekey":
            with s.transaction():
                s.put_prekey(h(op["contact"]), h(op["key_id"]), h(op["sk"]))
        elif k == "deprecate":
            with s.transaction():
                s.set_status(h(op["contact"]), h(op["key_id"]), storage.STATUS_DEPRECATED, now_ms=op["now_ms"])
        elif k == "used":
            with s.transaction():
                s.mark_prekey_used(h(op["contact"]), h(op["key_id"]), now_ms=op["now_ms"])
        elif k == "epoch_put":
            with s.transaction():
                s.epoch_put(h(op["contact"]), h(op["epoch_id"]), h(op["ck"]), op["last"], op["now_ms"])
        elif k == "floor":
            with s.transaction():
                s.floor_advance(h(op["ik"]), op["ms"])
        elif k == "throttle":
            with s.transaction():
                s.err_throttle_put(h(op["ik"]), op["ms"])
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

    # ----------------------------------------------------------- the state snapshot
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

    # ----------------------------------------------------------- one step
    def step(self, label, data, st, ops=(), fn="receive"):
        ops = list(ops)
        with mock.patch.object(os, "urandom", fake_urandom):
            for op in ops:
                self.apply(op)
            events = []
            with mock.patch.object(pa, "security_event", events.append):
                call = self.node.receive_envelope if fn == "receive" else self.node.check_envelope
                d = call(data, st, self.store) if fn == "receive" else call(data, st)
            state = self.snapshot()
        self.steps.append({
            "label": label, "fn": fn, "data": H(data), "system_time": st, "ops": ops,
            "action": d.action.value, "reason": d.reason.value,
            "plaintext": None if d.plaintext is None else H(d.plaintext),
            "ack": None if d.ack is None else H(d.ack),
            "packet": d.packet is not None, "events": events, "state": state})
        return d

    def done(self):
        self.store.close()
        self.tmp.cleanup()
        return {"name": self.name, "own_seed": H(self.seed_b), "own_ik": H(self.ik_b),
                "contact_ik": H(self.ik_a), "signer": self.signer, "steps": self.steps}


scenarios = []


def new(name, **kw):
    return Scn(name, **kw)


def fin(s):
    scenarios.append(s.done())


# 1. a new epoch, the repeat, the chain inside the epoch
s = new("accept_new_epoch_and_chain")
e = s.epoch_id
d = s.step("init msg 1", s.env(1, ST0, init=True, mid=s.msg_id(1), text=b"hello"), ST0, [s.op_prekey()])
s.step("repeat of the same envelope", s.env(1, ST0, init=True, mid=s.msg_id(1), text=b"hello"), ST0)
s.step("msg 2", s.env(2, ST0, mid=s.msg_id(2), text=b"second"), ST0 + 10)
s.step("msg 2 repeated", s.env(2, ST0, mid=s.msg_id(2), text=b"second"), ST0 + 20)
s.step("msg 2 with another msg_id: STALE_INDEX", s.env(2, ST0, text=b"again"), ST0 + 30)
s.step("msg 5 skip forward", s.env(5, ST0, text=b"fifth"), ST0 + 40)
s.step("msg 3 after 5: STALE_INDEX", s.env(3, ST0, text=b"third"), ST0 + 50)
s.step("msg 5 again, new msg_id: STALE_INDEX", s.env(5, ST0, text=b"fifth2"), ST0 + 60)
s.step("msg 50", s.env(50, ST0, text=b"last"), ST0 + 70)
s.step("msg 51: EPOCH_EXCEEDED", s.env(51, ST0, text=b"over"), ST0 + 80)
s.step("init again, same epoch_id, new msg_id: DUPLICATE_INIT", s.env(1, ST0, init=True, text=b"again"), ST0 + 90)
fin(s)

# 2. skip forward right after the init (message 5 after 1)
s = new("skip_forward_5_after_1")
s.step("init msg 1", s.env(1, ST0, init=True, text=b"one"), ST0, [s.op_prekey()])
s.step("msg 5", s.env(5, ST0, text=b"five"), ST0 + 1)
s.step("msg 5 stale", s.env(5, ST0, text=b"five again"), ST0 + 2)
s.step("msg 6", s.env(6, ST0, text=b"six"), ST0 + 3)
fin(s)

# 3. BAD_MAC for a new epoch: only the floor of the own IK changes
s = new("bad_mac_new_epoch")
s.step("init with a damaged AEAD body", s.env(1, ST0, init=True, tamper=True), ST0, [s.op_prekey()])
s.step("the good init after it", s.env(1, ST0, init=True, text=b"ok"), ST0 + 1)
fin(s)

# 4. BAD_MAC for a known epoch: nothing changes
s = new("bad_mac_known_epoch")
s.step("init", s.env(1, ST0, init=True), ST0, [s.op_prekey()])
s.step("msg 2 with a damaged body: BAD_MAC", s.env(2, ST0, tamper=True), ST0 + 1)
s.step("the good msg 2", s.env(2, ST0, text=b"two"), ST0 + 2)
fin(s)

# 5. HPKE: a foreign enc, an invalid enc
s = new("hpke_foreign_enc")
foreign = s.eph(s.epoch_id, variant="other")[0]
s.step("init with a foreign enc: BAD_MAC", s.env(1, ST0, init=True, enc=foreign), ST0, [s.op_prekey()])
s.step("init with enc of 32 zero bytes: BAD_MAC", s.env(1, ST0, init=True, enc=bytes(32)), ST0 + 1)
s.step("the good init", s.env(1, ST0, init=True, text=b"good"), ST0 + 2)
fin(s)

# 6. INIT_INDEX and the index checks of check_envelope
s = new("init_index")
s.step("init with index 2: INIT_INDEX", s.env(2, ST0, init=True), ST0, [s.op_prekey()])
s.step("init with index 0: EPOCH_INDEX_ZERO", s.env(0, ST0, init=True), ST0 + 1)
s.step("init with index 51: EPOCH_EXCEEDED", s.env(51, ST0, init=True), ST0 + 2)
s.step("init with index 1 after all: ACCEPT", s.env(1, ST0, init=True), ST0 + 3)
fin(s)

# 7. KEY_LOST without a pre-key and the throttle of 10 minutes
s = new("key_lost_no_prekey")
s.step("init without a pre-key: KEY_LOST", s.env(1, ST0, init=True, epoch_id=sha("e1")[:16]), ST0)
s.step("repeat within 10 minutes: ERR_THROTTLED", s.env(1, ST0, init=True, epoch_id=sha("e2")[:16]), ST0 + THR - 1)
s.step("at exactly 10 minutes: KEY_LOST", s.env(1, ST0, init=True, epoch_id=sha("e3")[:16]), ST0 + THR)
s.step("the pre-key appears, init: ACCEPT", s.env(1, ST0, init=True, epoch_id=sha("e4")[:16]), ST0 + THR + 1, [s.op_prekey()])
fin(s)

# 8. KEY_LOST: the pre-key is USED
s = new("key_lost_used")
s.step("init: ACCEPT, the pre-key goes USED", s.env(1, ST0, init=True), ST0, [s.op_prekey()])
s.step("a new epoch with the same pre-key: KEY_LOST", s.env(1, ST0, init=True, epoch_id=sha("e5")[:16], variant="n"), ST0 + 5)
s.step("again: ERR_THROTTLED", s.env(1, ST0, init=True, epoch_id=sha("e6")[:16], variant="n"), ST0 + 6)
fin(s)

# 9. DEPRECATED inside the period W + D (inclusive)
s = new("deprecated_in_period")
st = ST0 + TTL
s.step("init at the last ms of the period: ACCEPT", s.env(1, st, init=True), st, [s.op_prekey(), s.op_deprecate(ST0)])
fin(s)

# 10. DEPRECATED outside the period
s = new("deprecated_out_of_period")
st = ST0 + TTL + 1
s.step("init 1 ms after the period: KEY_LOST", s.env(1, st, init=True), st, [s.op_prekey(), s.op_deprecate(ST0)])
fin(s)

# 11. a known epoch without a row: no err_throttle
s = new("known_epoch_without_row")
s.step("msg 2 of an unknown epoch: REPLY_KEY_LOST", s.env(2, ST0), ST0)
s.step("again: still REPLY_KEY_LOST", s.env(2, ST0), ST0 + 1)
s.step("init without a pre-key: KEY_LOST writes err_throttle", s.env(1, ST0, init=True, epoch_id=sha("e7")[:16]), ST0 + 2)
s.step("msg 2 of the unknown epoch after it: REPLY_KEY_LOST", s.env(2, ST0), ST0 + 3)
fin(s)

# 12. the window, the signature, the indexes
s = new("window_and_checks")
s.step("expired by 1 ms: REPLY_EXPIRED", s.env(2, ST0 - W - 1), ST0)
s.step("expired again: ERR_THROTTLED", s.env(2, ST0 - W - 2), ST0 + 1)
s.step("future by 1 ms: FUTURE", s.env(2, ST0 + D + 1), ST0)
s.step("future bound inclusive: KEY_LOST (no epoch)", s.env(2, ST0 + D), ST0)
s.step("lower bound inclusive: KEY_LOST (no epoch)", s.env(2, ST0 + 2 - W), ST0 + 2)
s.step("index 0: EPOCH_INDEX_ZERO", s.env(0, ST0), ST0 + 3)
s.step("index 0 and expired: zero first", s.env(0, ST0 - W - 5), ST0 + 4)
s.step("index 51: EPOCH_EXCEEDED", s.env(51, ST0), ST0 + 5)
good = s.env(2, ST0)
s.step("bad signature: BAD_SIGNATURE", good[:-1] + bytes([good[-1] ^ 1]), ST0 + 6)
s.step("malformed (156 bytes)", good[:156], ST0 + 7)
s.step("signed by another key: BAD_SIGNATURE", s.env(2, ST0, seed=sha("someone else")), ST0 + 8)
fin(s)

# 13. the floor moves the window; a preset err_throttle
s = new("floor_and_preset_throttle")
s.step("expired by the floor: REPLY_EXPIRED", s.env(2, ST0), ST0, [{"op": "floor", "ik": H(s.ik_a), "ms": ST0 + W + 1000}])
s.step("expired by the floor again: ERR_THROTTLED", s.env(2, ST0), ST0 + 1)
fin(s)
s = new("preset_throttle")
s.step("init without a pre-key, throttle preset: ERR_THROTTLED", s.env(1, ST0, init=True), ST0 + 1000,
       [{"op": "throttle", "ik": H(s.ik_a), "ms": ST0}])
s.step("after 10 minutes: KEY_LOST", s.env(1, ST0, init=True, epoch_id=sha("e8")[:16]), ST0 + THR)
fin(s)

# 14. the TTL of msg_id: W + D from max(receipt, created_at)
s = new("msg_id_ttl")
s.step("init msg X", s.env(1, ST0, init=True, mid=s.msg_id(1)), ST0, [s.op_prekey()])
t = ST0 + TTL
s.step("msg X again at the last ms of the TTL: DUPLICATE", s.env(2, t, mid=s.msg_id(1)), t)
s.step("msg X again 1 ms later: not a duplicate, ACCEPT", s.env(2, t + 1, mid=s.msg_id(1), text=b"after ttl"), t + 1)
fin(s)

# 15. texts that the chat store refuses: the receipt stands
s = new("message_store_refusals")
s.step("not UTF-8: ACCEPT + MESSAGE_STORE_FAILED", s.env(1, ST0, init=True, text=b"\xff\xfe\xfd"), ST0, [s.op_prekey()])
s.step("empty text", s.env(2, ST0, text=b""), ST0 + 1)
s.step("4096 bytes: stored", s.env(3, ST0, text=b"a" * 4096), ST0 + 2)
s.step("4097 bytes: refused", s.env(4, ST0, text=b"a" * 4097), ST0 + 3)
s.step("multi-byte UTF-8: stored", s.env(5, ST0, text="Привет, мир".encode()), ST0 + 4)
fin(s)

# 16. a tampered row: STORE_FAILED with the code of the table
s = new("tamper_prekey_status")
s.step("status ACTIVE -> USED by raw SQL: STORE_FAILED", s.env(1, ST0, init=True), ST0,
       [s.op_prekey(), s.op_sql("UPDATE prekeys SET status = 'USED' WHERE contact_id = {A}")])
fin(s)
s = new("tamper_prekey_mark")
s.step("deprecated_at_ms moved by raw SQL: STORE_FAILED", s.env(1, ST0 + TTL + 5, init=True), ST0 + TTL + 5,
       [s.op_prekey(), s.op_deprecate(ST0),
        s.op_sql("UPDATE prekeys SET deprecated_at_ms = %d WHERE contact_id = {A}" % (ST0 + TTL))])
fin(s)
s = new("tamper_prekey_blob")
s.step("the blob damaged by raw SQL: STORE_FAILED", s.env(1, ST0, init=True), ST0,
       [s.op_prekey(), s.op_sql("UPDATE prekeys SET ciphertext = zeroblob(48) WHERE contact_id = {A}")])
fin(s)
s = new("tamper_epoch_row")
s.step("init", s.env(1, ST0, init=True), ST0, [s.op_prekey()])
s.step("last_msg_index changed by raw SQL, msg 2: STORE_FAILED", s.env(2, ST0, text=b"two"), ST0 + 1,
       [s.op_sql("UPDATE epoch_keys SET last_msg_index = 0 WHERE contact_id = {A}")])
s.step("init of the same epoch_id with the damaged row: STORE_FAILED", s.env(1, ST0, init=True), ST0 + 2)
fin(s)
s = new("tamper_epoch_deleted")
s.step("init", s.env(1, ST0, init=True), ST0, [s.op_prekey()])
s.step("the epoch row deleted by raw SQL, msg 2", s.env(2, ST0, text=b"two"), ST0 + 1,
       [s.op_sql("DELETE FROM epoch_keys WHERE contact_id = {A}")])
s.step("init of a new epoch after the deletion", s.env(1, ST0, init=True, epoch_id=sha("e10")[:16], variant="n"), ST0 + 2)
fin(s)

# 17. without an ACK signer
s = new("no_ack_signer", signer=False)
s.step("init: ACCEPT, no ACK", s.env(1, ST0, init=True, mid=s.msg_id(1)), ST0, [s.op_prekey()])
s.step("repeat: REPLY_ACK, no ACK", s.env(1, ST0, init=True, mid=s.msg_id(1)), ST0 + 1)
fin(s)

# 18. check_envelope alone
s = new("check_envelope")
s.step("ok: ACCEPT with the packet, floor written", s.env(1, ST0, init=True), ST0, fn="check")
s.step("index 51: EPOCH_EXCEEDED", s.env(51, ST0), ST0 + 1, fn="check")
s.step("index 0: EPOCH_INDEX_ZERO", s.env(0, ST0), ST0 + 2, fn="check")
s.step("expired: REPLY_EXPIRED", s.env(2, ST0 - W - 1), ST0 + 3, fn="check")
s.step("expired again: ERR_THROTTLED", s.env(2, ST0 - W - 1), ST0 + 4, fn="check")
s.step("future: FUTURE", s.env(2, ST0 + 5 + D + 1), ST0 + 5, fn="check")
g = s.env(2, ST0)
s.step("bad signature", g[:-1] + bytes([g[-1] ^ 1]), ST0 + 6, fn="check")
s.step("malformed", g[:10], ST0 + 7, fn="check")
s.step("check does not touch the pre-key or the epoch: init ok", s.env(1, ST0, init=True), ST0 + 8, [s.op_prekey()], fn="check")
fin(s)

doc = {"about": "task 222 Python reference, synthetic data (gen_proto_222.py)",
       "constants": {"W": W, "D": D, "MSG_ID_TTL": TTL, "ERR_THROTTLE": THR, "ST0": ST0},
       "reasons": {r.name: r.value for r in pa.Reason}, "actions": {a.name: a.value for a in pa.Action},
       "scenarios": scenarios}
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print("scenarios", len(scenarios), "steps", sum(len(x["steps"]) for x in scenarios))
