"""Task 221 (steps 5.1-5.2): the Python reference for the Rust tests of myrtana-proto.

Usage:  python -B gen_proto_221.py <dir-with-crypto-v2> <output.json>

<dir-with-crypto-v2> is the format 2 Python tree (epoch.py, epoch_send.py, protocol_a.py, ...).
Synthetic data only. The script drives the real Python modules (epoch.seal / open_at, the real
EpochSender over a real KeyStore in a temporary directory, the real ProtocolA checks) and records
inputs and outputs in hex (or the refusal text).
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
import epoch_send  # noqa: E402
import hpke  # noqa: E402
import protocol_a as pa  # noqa: E402
import storage  # noqa: E402
import wire  # noqa: E402

H = lambda b: bytes(b).hex()
sha = lambda s: hashlib.sha256(s if isinstance(s, bytes) else s.encode()).digest()


def outcome(fn):
    try:
        return {"ok": fn()}
    except (epoch.EpochError, epoch.AeadError, epoch_send.PoolEmpty, ValueError) as e:
        return {"err_class": type(e).__name__, "err": str(e)}


# =============================================================== 5.1 epoch
CK_BASE = sha("proto221-ck-base")
EPOCH_ID = bytes(range(16))
ROOT = sha("proto221-root")
CK0 = epoch.chain_init(EPOCH_ID, ROOT)


def ck_at(k):
    ck = CK0
    for i in range(1, k + 1):
        ck = epoch.chain_next(ck, i)
    return ck


AAD = bytes(range(0x20, 0x20 + 77))
seal_cases = []
for i, pt in [(1, b""), (1, b"a"), (2, bytes(range(100))), (25, b"hello"), (49, b"x" * 300),
              (50, b"last message"), (0, b"zero"), (51, b"over"), (65535, b"max16")]:
    r = outcome(lambda: H(epoch.seal(ck_at(max(i - 1, 0) if i <= 50 else 50), i, AAD, pt)))
    seal_cases.append({"ck_prev": H(ck_at(max(i - 1, 0) if i <= 50 else 50)), "i": i,
                       "aad": H(AAD), "pt": H(pt), **r})

open_cases = []


def add_open(name, last, j, aad, body, ck=None):
    ck = ck_at(last) if ck is None else ck

    def run():
        pt, ckj = epoch.open_at(ck, last, j, aad, body)
        return {"pt": H(pt), "ck_j": H(ckj)}
    r = outcome(run)
    open_cases.append({"name": name, "ck_last": H(ck), "last": last, "j": j, "aad": H(aad),
                       "body": H(body), **r})


def good(j, pt):
    return epoch.seal(ck_at(j - 1), j, AAD, pt)


for last, j in [(0, 1), (0, 2), (3, 4), (0, 25), (10, 25), (1, 50), (49, 50), (0, 50)]:
    add_open(f"ok last={last} j={j}", last, j, AAD, good(j, b"msg-%d" % j))
add_open("ok empty plaintext", 0, 1, AAD, good(1, b""))
b = good(7, b"tamper")
add_open("aad flipped", 6, 7, AAD[:5] + bytes([AAD[5] ^ 1]) + AAD[6:], b)
add_open("aad shorter", 6, 7, AAD[:-1], b)
add_open("body bit flipped", 6, 7, AAD, b[:3] + bytes([b[3] ^ 0x80]) + b[4:])
add_open("tag flipped", 6, 7, AAD, b[:-1] + bytes([b[-1] ^ 1]))
add_open("wrong ck", 6, 7, AAD, b, ck=sha("other"))
add_open("wrong chain position (ck_4 given as ck_5)", 5, 7, AAD, b, ck=ck_at(4))
add_open("body 15 bytes", 6, 7, AAD, b[:15])
add_open("body empty", 6, 7, AAD, b"")
add_open("body 16 bytes, not a tag", 6, 7, AAD, bytes(16))
add_open("j=0", 0, 0, AAD, b)
add_open("j=51", 0, 51, AAD, b)
add_open("j=51 last=50", 50, 51, AAD, b)
add_open("j=65535", 0, 65535, AAD, b)
add_open("last==j", 7, 7, AAD, b)
add_open("last>j", 9, 7, AAD, b)
add_open("last==j short body (last first)", 7, 7, AAD, b"")
add_open("j=0 short body (index first)", 0, 0, AAD, b"")
add_open("last>j, j=51 (index first)", 60, 51, AAD, b, ck=ck_at(50))

# =============================================================== 5.1 EpochSender (real Python)
tmp = tempfile.TemporaryDirectory()
store = storage.KeyStore.create(os.path.join(tmp.name, "keys.sqlite"), "proto221-synthetic-password-xyz")
SEED_A = sha("proto221-sender-A")
IK_A = ed.public_from_seed(SEED_A)
PEERS = [sha("proto221-peer-%d" % k)[:32] for k in range(3)]   # 0: pool, 1: no pool, 2: pool + failing signer
pools = {}
for p in (0, 2):
    ent = []
    for i in range(100):
        sk = sha("proto221-pool-%d-%d" % (p, i))
        ent.append((bytes([0xB0 + p, 0, 0, i]), hpke.public_from_private(sk)))
    pools[p] = ent
    with store.transaction():
        store.alice_store_pool(PEERS[p], bytes([0x41 + p]) * 32, ent, 4000)

fills = []          # every urandom call of the sender, in order (hex)
counter = [0]
real_urandom = os.urandom


def fake_urandom(n):
    counter[0] += 1
    out = (sha("proto221-rng-%d" % counter[0]) * 2)[:n]
    fills.append(H(out))
    return out


def sig_of(signed):
    """The deterministic test signer (the Rust test has the same formula)."""
    return bytes((sum(signed[k::64]) + k) & 0xFF for k in range(64))


fail = [False]


def signer(signed):
    return b"short" if fail[0] else sig_of(signed)


sender = epoch_send.EpochSender(store, IK_A, signer)
steps = []


def step(op, peer, n, created_at, pt, sign_fail=False):
    msg_id = sha("proto221-msg-%d" % n)[:16]
    fail[0] = sign_fail
    f0 = len(fills)
    with mock.patch.object(os, "urandom", fake_urandom):
        if op == "reset":
            sender.reset_peer(PEERS[peer])
            r = {"ok": ""}
        else:
            fn = sender.send if op == "send" else sender.reencrypt
            r = outcome(lambda: H(fn(PEERS[peer], msg_id, created_at, pt)))
    steps.append({"op": op, "peer": peer, "msg_id": H(msg_id), "created_at": created_at,
                  "pt": H(pt), "sign_fail": sign_fail, "fills": [len(x) // 2 for x in fills[f0:]], **r})


n = 0
for k in range(1, 53):                       # 1 init, 2..50, 51 new epoch, 52
    n += 1
    step("send", 0, n, 1_794_700_000_000 + k, b"message %d" % k)
n += 1
step("reencrypt", 0, n, 1_794_700_000_100, b"reencrypted")
step("send", 0, n + 1, 1_794_700_000_200, b"after reencrypt")
step("reset", 0, 0, 0, b"")
step("send", 0, n + 2, 1_794_700_000_300, b"after reset")
step("send", 1, n + 3, 1_794_700_000_400, b"no pool")
step("send", 2, n + 4, 1_794_700_000_500, b"sign fails on new epoch", sign_fail=True)
step("send", 2, n + 4, 1_794_700_000_500, b"retry same key", sign_fail=False)
step("send", 2, n + 5, 1_794_700_000_600, b"sign fails in epoch", sign_fail=True)
step("send", 2, n + 6, 1_794_700_000_700, b"index burned", sign_fail=False)
store.close()
tmp.cleanup()
sender_doc = {"own_ik": H(IK_A), "peers": [H(p) for p in PEERS],
              "pools": {str(p): [[H(k), H(v)] for k, v in ent] for p, ent in pools.items()},
              "fills": fills, "steps": steps}

# =============================================================== 5.2 incoming
tmp = tempfile.TemporaryDirectory()
store = storage.KeyStore.create(os.path.join(tmp.name, "keys2.sqlite"), "proto221-synthetic-password-xyz")
SEED_B = sha("proto221-own-B")
IK_B = ed.public_from_seed(SEED_B)
node = pa.ProtocolA(store, IK_B)
ST = 1_794_700_000_000
W, D = 604_800_000, 300_000
cases = []
seeds = {}


def seed_for(tag):
    return sha("proto221-sender-seed-" + tag)


def dec(d):
    return {"action": d.action.value, "reason": d.reason.value}


def env(seed, created_at, idx, flags=0, payload_len=40, ver=2, ptype=0, epoch_id=EPOCH_ID):
    ik = ed.public_from_seed(seed)
    header = (bytes([ver, ptype]) + ik + epoch_id + idx.to_bytes(2, "big")
              + sha("proto221-env-%d-%d" % (created_at, idx))[:16] + created_at.to_bytes(8, "big")
              + bytes([flags]))
    payload = bytes((x * 7 + 3) & 0xFF for x in range(payload_len))
    sig = ed.sign(seed, b"MYRTANA-v2" + bytes([0]) + header + payload)
    return header + payload + sig


def add(kind, name, steps_in):
    """steps_in: list of dict(data, system_time, pre_advance?, ik?). Fresh sender IK per case."""
    out = []
    for s in steps_in:
        ik = s["ik"]
        if s.get("pre_advance") is not None:
            node.advance(ik, s["pre_advance"])
        floor = node._floor_of(ik)
        if kind == "envelope":
            d = node.check_envelope(s["data"], s["system_time"])
        elif kind == "req_bundle":
            d = node.check_req_bundle(s["data"], s["system_time"], lambda x: s.get("known", True))
        else:
            d = node.check_req_contact(s["data"], s["system_time"])
        out.append({"data": H(s["data"]), "system_time": s["system_time"], "floor": floor,
                    "known": s.get("known", True), **dec(d)})
    cases.append({"kind": kind, "name": name, "steps": out})


def one(tag, created_at, idx, **kw):
    seed = seed_for(tag)
    return dict(data=env(seed, created_at, idx, **{k: v for k, v in kw.items() if k in
                ("flags", "payload_len", "ver", "ptype")}), system_time=kw.get("st", ST),
                ik=ed.public_from_seed(seed), pre_advance=kw.get("pre"))


E = "envelope"
add(E, "ok min size 157", [one("e1", ST, 1, payload_len=16)])
add(E, "ok index 50", [one("e2", ST, 50)])
add(E, "index 0", [one("e3", ST, 0)])
add(E, "index 51", [one("e4", ST, 51)])
add(E, "index 65535", [one("e4b", ST, 65535)])
add(E, "index 0 and expired (zero first)", [one("e5", ST - W - 1, 0)])
add(E, "index 51 and expired (expired first)", [one("e6", ST - W - 1, 51)])
add(E, "expired by 1 ms", [one("e7", ST - W - 1, 1)])
add(E, "window lower bound inclusive", [one("e8", ST - W, 1)])
add(E, "future by 1 ms", [one("e9", ST + D + 1, 1)])
add(E, "future bound inclusive", [one("e10", ST + D, 1)])
add(E, "future and index 0 (future first)", [one("e11", ST + D + 1, 0)])
add(E, "floor above clock: expired by floor", [one("e12", ST - W + 5000 - 1, 1, pre=ST + 5000)])
add(E, "floor above clock: inside by floor", [one("e13", ST - W + 5000, 1, pre=ST + 5000)])
add(E, "floor above clock: future judged by system time", [one("e14", ST + D + 1, 1, pre=ST + 50000)])
add(E, "created_at 0", [one("e15", 0, 1)])
add(E, "throttle: expired twice", [one("e16", ST - W - 1, 1), one("e16", ST - W - 2, 2),
                                   one("e16", ST - W - 3, 3, st=ST + 600_000 - 1),
                                   one("e16", ST + 600_000 - W - 1, 4, st=ST + 600_000)])
# throttle window of 10 minutes: the Python result of every step is recorded, not assumed.
add(E, "frame 156 bytes", [dict(one("f1", ST, 1, payload_len=16), data=one("f1", ST, 1, payload_len=16)["data"][:-1])])
add(E, "frame empty", [dict(one("f2", ST, 1), data=b"")])
add(E, "version 1", [one("f3", ST, 1, ver=1)])
add(E, "type 1", [one("f4", ST, 1, ptype=1)])
add(E, "reserved flag 0x02", [one("f5", ST, 1, flags=2)])
add(E, "reserved flag 0x03", [one("f6", ST, 1, flags=3)])
add(E, "init payload 51", [one("f7", ST, 1, flags=1, payload_len=51)])
add(E, "init payload 52", [one("f8", ST, 1, flags=1, payload_len=52)])
add(E, "init payload 0", [one("f9", ST, 1, flags=1, payload_len=0)])
add(E, "bad signature after window", [dict(one("g1", ST, 1), data=(lambda d: d[:-1] + bytes([d[-1] ^ 1]))(one("g1", ST, 1)["data"]))])


def rb(tag, created_at, nonce_tag, to=None, flags=0, ver=None, trunc=None, ptype=None):
    seed = seed_for(tag)
    ik = ed.public_from_seed(seed)
    to = IK_B if to is None else to
    nonce = sha("proto221-nonce-" + nonce_tag)
    sig = ed.sign(seed, wire.signed_req_bundle(ik, to, created_at, nonce, 0))
    data = bytearray(wire.build_req_bundle(ik, to, created_at, nonce, 0, sig))
    data[106] = flags
    if ver is not None:
        data[0] = ver
    if ptype is not None:
        data[1] = ptype
    data = bytes(data)
    if trunc is not None:
        data = data[:trunc] if trunc < 0 or trunc < len(data) else data + bytes(trunc - len(data))
    return dict(data=data, system_time=ST, ik=ik)


R = "req_bundle"
add(R, "ok", [rb("r1", ST, "1")])
add(R, "length 170", [rb("r2", ST, "2", trunc=170)])
add(R, "length 172", [rb("r3", ST, "3", trunc=172)])
add(R, "version 1", [rb("r4", ST, "4", ver=1)])
add(R, "type 4", [rb("r5", ST, "5", ptype=4)])
add(R, "reserved flags 0x02", [rb("r6", ST, "6", flags=2)])
add(R, "hard reset flag ok frame", [rb("r6b", ST, "6b", flags=1)])
add(R, "wrong recipient", [rb("r7", ST, "7", to=sha("proto221-someone")[:32])])
add(R, "wrong recipient and unknown sender", [dict(rb("r8", ST, "8", to=sha("proto221-someone")[:32]), known=False)])
add(R, "unknown sender (caller's check)", [dict(rb("r9", ST, "9"), known=False)])
add(R, "future by 1 ms", [rb("r10", ST + D + 1, "10")])
add(R, "future bound inclusive", [rb("r11", ST + D, "11")])
add(R, "expired by 1 ms", [rb("r12", ST - W - 1, "12")])
add(R, "lower bound inclusive", [rb("r13", ST - W, "13")])
add(R, "expired twice (throttle)", [rb("r14", ST - W - 1, "14a"), rb("r14", ST - W - 1, "14b")])


def rc(tag, created_at, trunc=None, ver=None):
    seed = seed_for(tag)
    ik = ed.public_from_seed(seed)
    nonce = sha("proto221-ncontact-" + tag)
    sig = ed.sign(seed, wire.signed_req_contact(ik, created_at, nonce))
    data = bytes([wire.VER, wire.T_REQ_CONTACT]) + ik + created_at.to_bytes(8, "big") + nonce + sig
    if ver is not None:
        data = bytes([ver]) + data[1:]
    if trunc is not None:
        data = data[:trunc] if trunc < len(data) else data + bytes(trunc - len(data))
    return dict(data=data, system_time=ST, ik=ik)


C = "req_contact"
add(C, "ok", [rc("c1", ST)])
add(C, "length 137", [rc("c2", ST, trunc=137)])
add(C, "length 139", [rc("c3", ST, trunc=139)])
add(C, "version 1", [rc("c4", ST, ver=1)])
add(C, "future by 1 ms", [rc("c5", ST + D + 1)])
add(C, "future bound inclusive", [rc("c6", ST + D)])
add(C, "expired by 1 ms (silent drop EXPIRED)", [rc("c7", ST - W - 1)])
add(C, "lower bound inclusive", [rc("c8", ST - W)])

store.close()
tmp.cleanup()

doc = {"about": "task 221 Python reference, synthetic data (gen_proto_221.py)",
       "constants": {"own_ik": H(IK_B), "system_time": ST, "W": W, "D": D},
       "epoch": {"epoch_id": H(EPOCH_ID), "root": H(ROOT), "ck0": H(CK0), "ck1": H(ck_at(1)), "ck50": H(ck_at(50)), "seal": seal_cases, "open_at": open_cases},
       "sender": sender_doc, "incoming": cases,
       "reasons": {r.name: r.value for r in pa.Reason}, "actions": {a.name: a.value for a in pa.Action},
       "limits": {"MAX_TIME_MS": pa._MAX_TIME_MS, "EPOCH_MAX": pa.EPOCH_MAX}}
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print("seal", len(seal_cases), "open_at", len(open_cases), "sender steps", len(steps),
      "incoming cases", len(cases), "fills", len(fills))
