"""Task 225b (step 5.4): the Python reference for the Rust tests of the issue of RES_BUNDLE and
RES_CONTACT and of the Hard Reset confirmation (myrtana_proto::contact).

Usage:  python -B -I gen_proto_225b.py <dir-with-crypto-v2> <output.json>

<dir-with-crypto-v2> is the format 2 Python tree (protocol_a.py, protocol_b1b.py,
protocol_bob_contact.py, storage.py, ...). Synthetic data only. Every scenario runs on its OWN
temporary KeyStore (a fixed salt, os.urandom replaced by a deterministic generator) with the real
ProtocolA, BobIssuer, issue_res_contact, real Ed25519 and real X25519.

The random source of the issue. Python draws, in this order, for every key of a bundle:
secrets.token_bytes(4) (Key_ID), then X25519PrivateKey.generate() (32 random bytes). Both are
replaced by ONE deterministic generator (a counter and SHA-256), so that the draws are a single
ordered stream. The X25519 class is a thin shim over the real `cryptography` class: generate()
takes its 32 bytes from the same stream and builds the real key with from_private_bytes (the real
generate() cannot be patched: it is a native method). The stream of every step is written to the
reference ("draws", hex); the Rust test replays exactly these draws through its EpochRandom and
checks the length of every request (4, 32, 4, 32, ...) and that all draws are consumed. A step may
carry "over": {index: hex or "=<index>"}: the draw with that index (counted in the step) is replaced
(a Key_ID that is already taken, or a repeat inside the bundle).

For every step the script records: the input (hex), the result (action, reason, the packet in
the text form, the security events, or the exception type and message) and the state of the
database for the contact: the pre-keys (counts by status, the distinct deprecated_at_ms, an HMAC-SHA256 with the empty key
(HKDF-Extract of an empty salt: the Rust test has no plain SHA-256) over key_id:status:deprecated_at:ver:
private key of every row), nonce_cache, bob_cooldown,
pending_hard_reset, Alice's pool, the floors, err_throttle.

Steps carry "ops": operations on the store BEFORE the step (the Rust test repeats them):
put_prekey, deprecate, alice_pool, nonce, phr_put, floor, throttle, sql, close_issuer.
"""
import hashlib
import hmac
import json
import os
import secrets
import sys
import tempfile
from unittest import mock

V2, OUT = sys.argv[1], sys.argv[2]
sys.path.insert(0, V2)
import test_fastsync  # noqa: F401,E402
import ed25519_lib as ed  # noqa: E402
import protocol_a as pa  # noqa: E402
import protocol_b1b as b1b  # noqa: E402
import protocol_bob_contact as bc  # noqa: E402
import storage  # noqa: E402
import wire  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402

H = lambda b: bytes(b).hex()
sha = lambda s: hashlib.sha256(s if isinstance(s, bytes) else s.encode()).digest()

PASSWORD = "proto225b-synthetic-password-xyz"
SALT = bytes(range(16))
ST0 = 1_794_700_000_000
W, D = pa.W_MS, pa.D_MS
COOLDOWN = pa.COOLDOWN_REQ_BUNDLE_MS
THR = pa.ERR_THROTTLE_MS
assert (W, D, COOLDOWN, THR) == (604_800_000, 300_000, 600_000, 600_000)
assert pa.HARD_RESET_TTL_MS == W and pa.NONCE_RETENTION_MS == W + D

_ctr = [0]


def fake_urandom(n):
    _ctr[0] += 1
    return (sha("proto225b-urandom-%d" % _ctr[0]) * ((n + 31) // 32))[:n]


def s_or_none(v):
    return "-" if v is None else str(v)


class Rng:
    """The single ordered stream of secrets.token_bytes and X25519PrivateKey.generate."""

    def __init__(self, tag):
        self.tag, self.total = tag, 0
        self.log, self.over = [], {}

    def begin(self, over):
        self.log, self.over = [], over or {}

    def __call__(self, n):
        i = len(self.log)
        if i in self.over:
            o = self.over[i]
            v = self.log[int(o[1:])] if isinstance(o, str) and o.startswith("=") else bytes.fromhex(o)
            assert len(v) == n, "override length"
        else:
            self.total += 1
            v = (sha("proto225b-rng-%s-%d" % (self.tag, self.total)) * ((n + 31) // 32))[:n]
        self.log.append(v)
        return v


class Scn:
    def __init__(self, name, tag=None):
        self.name = name
        self.tag = tag or name
        self.seed_a = sha("proto225b-A-" + self.tag)
        self.ik_a = ed.public_from_seed(self.seed_a)
        self.seed_b = sha("proto225b-B-" + self.tag)
        self.ik_b = ed.public_from_seed(self.seed_b)
        self.tmp = tempfile.TemporaryDirectory()
        with mock.patch.object(os, "urandom", fake_urandom):
            self.store = storage.KeyStore.create(os.path.join(self.tmp.name, "k.sqlite"), PASSWORD, salt=SALT)
        self.node = pa.ProtocolA(self.store, self.ik_b, lambda m: ed.sign(self.seed_b, m))
        self.issuer = b1b.BobIssuer(self.node, self.store, self.seed_b)
        self.rng = Rng(self.tag)
        self.steps = []

    # ----------------------------------------------------------- Alice's packets
    def nonce(self, i):
        return sha("proto225b-nonce-%s-%d" % (self.tag, i))

    def req_bundle(self, created_at, ni, flags=0, *, bad_sig=False, ik_b=None, seed=None, nonce=None):
        ik_b = self.ik_b if ik_b is None else ik_b
        nonce = self.nonce(ni) if nonce is None else nonce
        signed = wire.signed_req_bundle(self.ik_a, ik_b, created_at, nonce, flags)
        sig = ed.sign(self.seed_a if seed is None else seed, signed)
        if bad_sig:
            sig = sig[:-1] + bytes([sig[-1] ^ 1])
        return wire.build_req_bundle(self.ik_a, ik_b, created_at, nonce, flags, sig)

    def req_contact(self, created_at, ni, *, bad_sig=False):
        nonce = self.nonce(ni)
        sig = ed.sign(self.seed_a, wire.signed_req_contact(self.ik_a, created_at, nonce))
        if bad_sig:
            sig = sig[:-1] + bytes([sig[-1] ^ 1])
        return (bytes([wire.VER, wire.T_REQ_CONTACT]) + self.ik_a + created_at.to_bytes(8, "big")
                + nonce + sig)

    def sk(self, i):
        return sha("proto225b-prekey-%s-%d" % (self.tag, i))

    def kid(self, i):
        return bytes([0, 0, 0, i])

    # ----------------------------------------------------------- the operations
    def op_prekey(self, i):
        return {"op": "put_prekey", "contact": H(self.ik_a), "key_id": H(self.kid(i)), "sk": H(self.sk(i))}

    def op_deprecate(self, i, now_ms):
        return {"op": "deprecate", "contact": H(self.ik_a), "key_id": H(self.kid(i)), "now_ms": now_ms}

    def op_alice_pool(self, count, received):
        entries = []
        for j in range(count):
            pub = X25519PrivateKey.from_private_bytes(sha("proto225b-alice-%s-%d" % (self.tag, j))) \
                .public_key().public_bytes_raw()
            entries.append([H(bytes([0, 1, 0, j + 1])), H(pub)])
        return {"op": "alice_pool", "contact": H(self.ik_a), "nonce_a": H(sha("proto225b-pool-" + self.tag)),
                "entries": entries, "received": received}

    def op_nonce(self, ni, created, expires):
        return {"op": "nonce", "ik": H(self.ik_a), "nonce": H(self.nonce(ni)), "created": created,
                "expires": expires}

    def op_phr_put(self, request, nonce, created, received, expires):
        return {"op": "phr_put", "ik": H(self.ik_a), "nonce": H(nonce), "created": created,
                "received": received, "expires": expires, "request": H(request)}

    def op_sql(self, sql):
        return {"op": "sql", "sql": sql.replace("{A}", "X'%s'" % H(self.ik_a))}

    def apply(self, op):
        s, k, h = self.store, op["op"], bytes.fromhex
        if k == "put_prekey":
            with s.transaction():
                s.put_prekey(h(op["contact"]), h(op["key_id"]), h(op["sk"]))
        elif k == "deprecate":
            with s.transaction():
                s.set_status(h(op["contact"]), h(op["key_id"]), storage.STATUS_DEPRECATED, now_ms=op["now_ms"])
        elif k == "alice_pool":
            with s.transaction():
                s.alice_store_pool(h(op["contact"]), h(op["nonce_a"]),
                                   [(h(a), h(b)) for a, b in op["entries"]], op["received"])
        elif k == "nonce":
            assert s.nonce_cache_insert(h(op["ik"]), h(op["nonce"]), op["created"], op["expires"])
        elif k == "phr_put":
            with s.transaction():
                s.pending_hard_reset_put(h(op["ik"]), h(op["nonce"]), op["created"], op["received"],
                                         op["expires"], h(op["request"]))
        elif k == "floor":
            with s.transaction():
                s.floor_advance(h(op["ik"]), op["ms"])
        elif k == "throttle":
            with s.transaction():
                s.err_throttle_put(h(op["ik"]), op["ms"])
        elif k == "sql":
            s.protocol_a_db().execute(op["sql"])
        elif k == "close_issuer":
            self.issuer.close()
        else:
            raise ValueError(k)

    # ----------------------------------------------------------- the snapshot
    def snapshot(self):
        db = self.store.protocol_a_db()
        a = self.ik_a
        one = lambda q, *args: (lambda r: None if r is None else r[0])(db.execute(q, args).fetchone())
        rows = db.execute("SELECT key_id, status, deprecated_at_ms, ver FROM prekeys WHERE contact_id = ?"
                          " ORDER BY key_id", (a,)).fetchall()
        h = hmac.new(b"", digestmod=hashlib.sha256)  # = HKDF-Extract with an empty salt
        for k, st, dep, ver in rows:
            h.update(("%s:%s:%s:%d:" % (H(k), st, s_or_none(dep), ver)).encode() + self.store.get_prekey(a, k))
        phr = db.execute("SELECT nonce_a, created_at_ms, received_at_ms, expires_at_ms, length(request), ver"
                         " FROM pending_hard_reset WHERE ik_a = ?", (a,)).fetchone()
        return {
            "prekeys": {
                "total": len(rows),
                "active": sum(1 for r in rows if r[1] == "ACTIVE"),
                "deprecated": sum(1 for r in rows if r[1] == "DEPRECATED"),
                "used": sum(1 for r in rows if r[1] == "USED"),
                "dep_ms": sorted({r[2] for r in rows if r[2] is not None}),
                "fingerprint": h.hexdigest(),
            },
            "nonce_cache": ["%s:%d:%d" % (H(r[0]), r[1], r[2]) for r in db.execute(
                "SELECT nonce_a, created_at_ms, expires_at_ms FROM nonce_cache WHERE ik_a = ?"
                " ORDER BY nonce_a", (a,))],
            "bob_cooldown": one("SELECT started_at_ms FROM bob_cooldown WHERE ik_a = ?", a),
            "pending_hard_reset": None if phr is None else "%s:%d:%d:%d:%d:%d" % (
                H(phr[0]), phr[1], phr[2], phr[3], phr[4], phr[5]),
            "alice_pool": ["%s:%d:%s" % (r[0], r[1], s_or_none(r[2])) for r in db.execute(
                "SELECT status, COUNT(*), deprecated_at_ms FROM alice_pool WHERE contact_id = ?"
                " GROUP BY status, deprecated_at_ms ORDER BY status, deprecated_at_ms", (a,))],
            "time_floor": one("SELECT max_observed_ms FROM time_floor WHERE contact_id = ?", a),
            "time_floor_own": one("SELECT max_observed_ms FROM time_floor WHERE contact_id = ?", self.ik_b),
            "err_throttle": one("SELECT last_sent_ms FROM err_throttle WHERE ik = ?", a),
        }

    # ----------------------------------------------------------- the packet in the text form
    @staticmethod
    def packet_text(pk):
        if pk is None:
            return None
        if isinstance(pk, b1b.Issued):
            return "Issued:%s:%s" % (H(pk.response), ",".join(H(k) for k in pk.key_ids))
        if isinstance(pk, bc.IssuedContact):
            return "IssuedContact:%s:%s" % (H(pk.response), ",".join(H(k) for k in pk.key_ids))
        if isinstance(pk, pa.RateLimited):
            return "RateLimited:%s:%d:%s" % (H(pk.nonce_a), pk.retry_after_s, H(pk.ik_a))
        if isinstance(pk, wire.ReqBundle):
            return "ReqBundle:%s:%s:%d:%d" % (H(pk.ik_a), H(pk.nonce_a), pk.created_at, pk.flags)
        raise TypeError(type(pk))

    # ----------------------------------------------------------- one step
    def step(self, label, fn, st, *, data=None, nonce=None, ops=(), known=True, over=None,
             p_data=None, wrong_seed=False, rows=None):
        ops = list(ops)
        self.rng.begin(over)
        events, raised, out = [], None, {}
        rec = {"label": label, "fn": fn, "system_time": st, "known": known, "ops": ops,
               "data": None if data is None else H(data), "nonce_a": None if nonce is None else H(nonce),
               "p_data": None if p_data is None else H(p_data), "wrong_seed": wrong_seed,
               "over": over or {}, "seed": None, "rows": rows}
        shim = type("X25519Shim", (), {"generate": staticmethod(lambda: X25519PrivateKey.from_private_bytes(self.rng(32)))})
        with mock.patch.object(os, "urandom", fake_urandom), \
                mock.patch.object(secrets, "token_bytes", self.rng), \
                mock.patch.object(b1b, "_x25519", lambda: shim), \
                mock.patch.object(bc, "_x25519", lambda: shim), \
                mock.patch.object(pa, "security_event", events.append):
            for op in ops:
                self.apply(op)
            try:
                if fn == "handle":
                    d = self.issuer.handle_req_bundle(data, st, lambda ik: known)
                elif fn == "confirm":
                    d = self.issuer.confirm_hard_reset(self.ik_a, nonce, st, lambda ik: known)
                elif fn == "prepare":
                    d = self.node.hard_reset_prepare(self.ik_a, nonce, st, lambda ik: known)
                elif fn == "hold":
                    p = wire.parse_req_bundle(data if p_data is None else p_data)
                    d = self.node.hold_hard_reset(p, data, st)
                elif fn == "contact":
                    seed = sha("proto225b-wrong-seed") if wrong_seed else self.seed_b
                    rec["seed"] = H(seed)
                    d = bc.issue_res_contact(self.node, self.store, self.ik_b, seed, data, st)
                elif fn == "phr_seq":
                    d = None
                    out["seq"] = self.phr_seq(rows)
                else:
                    raise ValueError(fn)
            except Exception as e:  # noqa: BLE001 - the exception is the result
                d, raised = None, {"type": type(e).__name__, "msg": str(e)}
            state = self.snapshot()
        draws = [H(x) for x in self.rng.log]
        if d is not None:
            reason = d.reason.value if hasattr(d.reason, "value") else d.reason
            out.update({"action": d.action.value, "reason": reason, "packet": self.packet_text(d.packet)})
        else:
            out.update({"action": None, "reason": None, "packet": None})
        rec.update({"raised": raised, "events": events, "draws": draws, "state": state})
        rec.update(out)
        self.steps.append(rec)
        return d

    def phr_seq(self, rows):
        """put -> get -> put (another nonce) -> get -> delete -> get inside ONE transaction, then a get
        after the commit: inside the transaction after the first write the state MAC is not checked
        (it is stale until COMMIT); the reads are the rows written."""
        s, a = self.store, self.ik_a
        summ = lambda r: "-" if r is None else "%s:%d:%d:%d:%d" % (H(r[1]), r[2], r[3], r[4], len(r[5]))
        seq = []
        r1, r2 = (bytes.fromhex(x) for x in rows)
        p1, p2 = wire.parse_req_bundle(r1), wire.parse_req_bundle(r2)
        with s.transaction():
            s.pending_hard_reset_put(a, p1.nonce_a, p1.created_at, ST0, p1.created_at + W, r1)
            seq.append(summ(s.pending_hard_reset_get(a)))
            s.pending_hard_reset_put(a, p2.nonce_a, p2.created_at, ST0 + 1, p2.created_at + W, r2)
            seq.append(summ(s.pending_hard_reset_get(a)))
            seq.append("deleted:%d" % s.pending_hard_reset_delete(a, p2.nonce_a))
            seq.append(summ(s.pending_hard_reset_get(a)))
            s.pending_hard_reset_put(a, p1.nonce_a, p1.created_at, ST0, p1.created_at + W, r1)
        seq.append("after commit:" + summ(s.pending_hard_reset_get(a)))
        return seq

    def done(self):
        self.store.close()
        self.tmp.cleanup()
        return {"name": self.name, "own_seed": H(self.seed_b), "own_ik": H(self.ik_b),
                "contact_ik": H(self.ik_a), "contact_seed": H(self.seed_a), "steps": self.steps}


scenarios = []


def fin(s):
    scenarios.append(s.done())


def three_keys(s):
    return [s.op_prekey(1), s.op_prekey(2), s.op_prekey(3)]


# 1. the issue of RES_BUNDLE: the keys, the nonce, the cooldown, the repeat, the rate limit
s = Scn("res_bundle_issue")
s.step("issue RES_BUNDLE (3 ACTIVE before)", "handle", ST0 + 1000, data=s.req_bundle(ST0, 1), ops=three_keys(s))
s.step("the same packet again: NONCE_REPLAY", "handle", ST0 + 2000, data=s.req_bundle(ST0, 1))
s.step("a new nonce in the cooldown: RATE_LIMITED 598 s", "handle", ST0 + 3000, data=s.req_bundle(ST0, 2))
s.step("a new nonce after the cooldown: issued again", "handle", ST0 + 1000 + COOLDOWN, data=s.req_bundle(ST0, 2))
fin(s)

# 2. Hard Reset: hold, repeat, older, confirm in the cooldown, confirm, repeat of the confirm
s = Scn("hard_reset_hold_confirm")
s.step("issue RES_BUNDLE (3 ACTIVE before, Alice's pool of 100)", "handle", ST0 + 1000,
       data=s.req_bundle(ST0, 1), ops=three_keys(s) + [s.op_alice_pool(100, ST0 - 5)])
hold = s.req_bundle(ST0 + 10, 11, flags=1)
s.step("hold in the cooldown: HARD_RESET_UNCONFIRMED", "handle", ST0 + 2000, data=hold)
s.step("hold again: HARD_RESET_UNCONFIRMED", "handle", ST0 + 2500, data=hold)
s.step("an older created_at, another nonce: HARD_RESET_SUPERSEDED", "handle", ST0 + 2600,
       data=s.req_bundle(ST0 + 5, 12, flags=1))
s.step("confirm in the cooldown: RATE_LIMITED, the waiting state stays", "confirm", ST0 + 3000,
       nonce=s.nonce(11))
s.step("confirm after the cooldown: ACCEPT", "confirm", ST0 + 1000 + COOLDOWN, nonce=s.nonce(11))
s.step("confirm again: HardResetNotPending", "confirm", ST0 + 1000 + COOLDOWN + 10, nonce=s.nonce(11))
fin(s)

# 3. a newer hold replaces the older one; an ordinary request deletes the waiting state
s = Scn("hard_reset_replace_and_ordinary")
s.step("hold h1", "handle", ST0 + 100, data=s.req_bundle(ST0 + 10, 21, flags=1))
s.step("hold h2 with a newer created_at replaces h1", "handle", ST0 + 200, data=s.req_bundle(ST0 + 20, 22, flags=1))
s.step("confirm of h1: HardResetNotPending", "confirm", ST0 + 300, nonce=s.nonce(21))
s.step("hold h1 again: its nonce is burned, NONCE_REPLAY", "handle", ST0 + 400, data=s.req_bundle(ST0 + 10, 21, flags=1))
s.step("an ordinary request deletes the waiting state h2", "handle", ST0 + 500, data=s.req_bundle(ST0 + 30, 23),
       ops=three_keys(s))
s.step("confirm of h2: HardResetNotPending", "confirm", ST0 + 600 + COOLDOWN, nonce=s.nonce(22))
s.step("hold h2 again: its nonce is burned, NONCE_REPLAY", "handle", ST0 + 700 + COOLDOWN,
       data=s.req_bundle(ST0 + 20, 22, flags=1))
fin(s)

# 4. NONCE_REPLAY at the confirmation: the waiting state is deleted
s = Scn("confirm_nonce_replay")
s.step("hold h1", "handle", ST0 + 100, data=s.req_bundle(ST0 + 10, 31, flags=1), ops=three_keys(s))
s.step("confirm with nonce_A already in the cache: NONCE_REPLAY, the row deleted", "confirm", ST0 + 200,
       nonce=s.nonce(31), ops=[s.op_nonce(31, ST0 + 10, ST0 + 10 + W + D)])
s.step("confirm again: HardResetNotPending", "confirm", ST0 + 300, nonce=s.nonce(31))
fin(s)

# 5. RES_CONTACT
s = Scn("res_contact")
s.step("issue RES_CONTACT", "contact", ST0 + 100, data=s.req_contact(ST0, 41))
s.step("the same REQ_CONTACT again: KNOWN_CONTACT", "contact", ST0 + 200, data=s.req_contact(ST0, 41))
fin(s)
s = Scn("res_contact_refusals")
s.step("expired REQ_CONTACT: Silent Drop", "contact", ST0 + W + 100, data=s.req_contact(ST0, 42))
s.step("future REQ_CONTACT: Silent Drop", "contact", ST0, data=s.req_contact(ST0 + D + 1, 43))
s.step("bad signature: Silent Drop", "contact", ST0, data=s.req_contact(ST0, 44, bad_sig=True))
s.step("malformed: Silent Drop", "contact", ST0, data=s.req_contact(ST0, 45)[:-1])
s.step("the seed is not the node's: ValueError", "contact", ST0, data=s.req_contact(ST0, 46), wrong_seed=True)
s.step("issue after the refusals", "contact", ST0 + 1, data=s.req_contact(ST0, 47))
fin(s)
s = Scn("res_contact_conflict")
s.step("the contact has a pre-key (DEPRECATED): has_contact, KNOWN_CONTACT",
       "contact", ST0, data=s.req_contact(ST0, 48), ops=[s.op_prekey(1), s.op_deprecate(1, ST0 - 1)])
fin(s)

# 6. a damaged pending_hard_reset row
s = Scn("tamper_pending_hard_reset")
s.step("hold h1", "handle", ST0 + 100, data=s.req_bundle(ST0 + 10, 51, flags=1), ops=three_keys(s))
s.step("the row changed by raw SQL, confirm: STORE_FAILED", "confirm", ST0 + 200, nonce=s.nonce(51),
       ops=[s.op_sql("UPDATE pending_hard_reset SET received_at_ms = received_at_ms + 1 WHERE ik_a = {A}")])
s.step("hold h2 over the damaged row: STORE_FAILED", "handle", ST0 + 300, data=s.req_bundle(ST0 + 20, 52, flags=1))
s.step("an ordinary request over the damaged row: RowMacError, rolled back", "handle", ST0 + 400,
       data=s.req_bundle(ST0 + 30, 53))
fin(s)

# 7. Key_ID conflicts: the draws are replaced by taken Key_IDs and by a repeat inside the bundle
s = Scn("key_id_conflict")
s.step("issue with taken Key_IDs among the draws", "handle", ST0 + 100, data=s.req_bundle(ST0, 61),
       ops=[s.op_prekey(1), s.op_prekey(2), s.op_prekey(3), s.op_deprecate(2, ST0 - 5)],
       over={0: H(s.kid(1)), 1: H(s.kid(2)), 4: "=2", 5: H(s.kid(3))})
fin(s)

# 8. a damaged prekeys row at the issue: the full rollback
s = Scn("tamper_prekeys_issue")
s.step("an ACTIVE pre-key row changed by raw SQL: RowMacError, nothing written", "handle", ST0 + 100,
       data=s.req_bundle(ST0, 71), ops=three_keys(s) + [
           s.op_sql("UPDATE prekeys SET ver = ver + 1 WHERE contact_id = {A} AND key_id = X'00000002'")])
s.step("the same request again: still RowMacError (nothing was burned)", "handle", ST0 + 200,
       data=s.req_bundle(ST0, 71))
fin(s)
s = Scn("tamper_prekeys_nonactive")
s.step("a DEPRECATED-by-SQL row that is not read by the issue", "handle", ST0 + 100,
       data=s.req_bundle(ST0, 72), ops=three_keys(s) + [
           s.op_sql("UPDATE prekeys SET status = 'DEPRECATED', deprecated_at_ms = 5 WHERE contact_id = {A}"
                    " AND key_id = X'00000001'")])
fin(s)

# 9. a closed BobIssuer: the rollback
s = Scn("closed_issuer")
s.step("hold h1", "handle", ST0 + 100, data=s.req_bundle(ST0 + 10, 81, flags=1), ops=three_keys(s))
s.step("close, issue: ValueError, rolled back", "handle", ST0 + 200, data=s.req_bundle(ST0 + 20, 82),
       ops=[{"op": "close_issuer"}])
s.step("confirm: ValueError, the waiting state stays", "confirm", ST0 + 300, nonce=s.nonce(81))
fin(s)

# 10. hard_reset_prepare: the refusals and ACCEPT
s = Scn("hard_reset_prepare")
good = s.req_bundle(ST0, 91, flags=1)
put = lambda raw, ni, created, **kw: s.op_phr_put(raw, s.nonce(ni), created, ST0, created + W)
s.step("ACCEPT of a good row", "prepare", ST0 + 10, nonce=s.nonce(91), ops=[put(good, 91, ST0)])
s.step("another nonce: HardResetNotPending", "prepare", ST0 + 10, nonce=s.nonce(92))
s.step("the contact removed: UNKNOWN_SENDER, the row deleted", "prepare", ST0 + 20, nonce=s.nonce(91), known=False)
s.step("after the deletion: HardResetNotPending", "prepare", ST0 + 30, nonce=s.nonce(91))
s.step("EXPIRED: REPLY_STALE, the row deleted, err_throttle written", "prepare", ST0 + W + 10, nonce=s.nonce(93),
       ops=[put(s.req_bundle(ST0, 93, flags=1), 93, ST0)])
s.step("EXPIRED again: ERR_THROTTLED", "prepare", ST0 + W + 20, nonce=s.nonce(94),
       ops=[put(s.req_bundle(ST0, 94, flags=1), 94, ST0)])
s.step("FUTURE: the row stays", "prepare", ST0 + W + 30, nonce=s.nonce(95),
       ops=[put(s.req_bundle(ST0 + W + 30 + D + 1, 95, flags=1), 95, ST0 + W + 30 + D + 1)])
s.step("BAD_SIGNATURE (a damaged signature): the row deleted", "prepare", ST0 + W + 40, nonce=s.nonce(96),
       ops=[put(s.req_bundle(ST0 + W, 96, flags=1, bad_sig=True), 96, ST0 + W)])
s.step("BAD_SIGNATURE (an ordinary request without the flag): the row deleted", "prepare", ST0 + W + 50,
       nonce=s.nonce(97), ops=[put(s.req_bundle(ST0 + W, 97, flags=0), 97, ST0 + W)])
s.step("BAD_SIGNATURE (created_at of the row differs from the packet): the row deleted", "prepare", ST0 + W + 60,
       nonce=s.nonce(98), ops=[put(s.req_bundle(ST0 + W, 98, flags=1), 98, ST0 + W - 1)])
s.step("BAD_SIGNATURE (a request for another node): the row deleted", "prepare", ST0 + W + 70, nonce=s.nonce(99),
       ops=[put(s.req_bundle(ST0 + W, 99, flags=1, ik_b=sha("someone else's ik")), 99, ST0 + W)])
fin(s)

# 11. hold_hard_reset called directly: the arguments
s = Scn("hold_arguments")
r = s.req_bundle(ST0, 101, flags=1)
s.step("a good request: HARD_RESET_UNCONFIRMED", "hold", ST0 + 10, data=r)
s.step("the packet of another request: ValueError", "hold", ST0 + 20, data=r, p_data=s.req_bundle(ST0, 102, flags=1))
s.step("170 bytes: ValueError", "hold", ST0 + 30, data=r[:-1], p_data=r)
s.step("an ordinary request (no flag): the decision of the check, nothing written", "hold", ST0 + 40,
       data=s.req_bundle(ST0, 103))
fin(s)

# 12. the waiting state inside a transaction: the state MAC is not checked after the first write
s = Scn("phr_in_transaction")
s.step("put, get, put, get, delete, get in ONE transaction", "phr_seq", ST0,
       rows=[H(s.req_bundle(ST0, 111, flags=1)), H(s.req_bundle(ST0 + 1, 112, flags=1))])
fin(s)

doc = {"about": "task 225b Python reference, synthetic data (gen_proto_225b.py)",
       "constants": {"W": W, "D": D, "COOLDOWN": COOLDOWN, "ERR_THROTTLE": THR, "ST0": ST0},
       "reasons": {r.name: r.value for r in pa.Reason}, "actions": {a.name: a.value for a in pa.Action},
       "scenarios": scenarios}
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print("scenarios", len(scenarios), "steps", sum(len(x["steps"]) for x in scenarios))
