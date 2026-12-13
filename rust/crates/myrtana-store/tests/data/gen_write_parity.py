"""Reference of tests/write_parity.rs (task 212v, item 3 of the verdict: the byte/dump comparison with
Python of the operations not compared before). Four independent scenarios, each on its own base made
by `KeyStore.create` (a fixed password and salt); every `os.urandom` call is recorded (and answered
by a deterministic sequence); one logical dump per group after all its steps.

Usage: py -3 -I gen_write_parity.py <scratch_dir> <out_dir> [storage_dir]
  scratch_dir: where the databases are created (NOT the working directory of a Python node)
  out_dir:     write_parity_<G>_v2.json (the salt, the results of the calls, the 12-byte values returned
               by os.urandom in the order of the calls; the password is NOT written: it is a constant
               of this script and of tests/write_parity.rs) and write_parity_<G>_v2.txt (the logical
               dump of every table, the format of gen_write_ops_ref.py)
  storage_dir: directory with the crypto/v2 modules (default C:/Share/claude/myrtana_pub/crypto/v2);
               only read; no bytecode is written (sys.dont_write_bytecode)

Groups:
  A  KeyStore.create(..., node_seeds=(ik_seed, onion_seed)): the meta row node_seed_blob (92 bytes).
  B  garbage collection: collect_prekeys, collect_epoch_keys, collect_alice_pool, collect_all with
     rows expired / on the boundary (now_ms is the argument).
  C  tables 5-12: floor_advance, msg_id_insert / msg_id_purge_expired, err_throttle_put,
     bob_cooldown_put, nonce_cache_insert, rejected_put, pending_insert / pending_delete_peer /
     pending_delete_nonce, outbound_close_if_open, part_a_purge.
  D  send_queue_insert / expire / delete / delete_expired, epoch_put, address_book_remove,
     pending_hard_reset_put / delete, alice_drop_expired_conflicts.
"""
import hashlib
import json
import os
import sqlite3
import sys
import traceback

sys.dont_write_bytecode = True
if len(sys.argv) < 3:
    sys.exit("usage: gen_write_parity.py <scratch_dir> <out_dir> [storage_dir]")
SCRATCH = os.path.abspath(sys.argv[1])
OUT_DIR = os.path.abspath(sys.argv[2])
STORAGE_DIR = sys.argv[3] if len(sys.argv) > 3 else "C:/Share/claude/myrtana_pub/crypto/v2"
sys.path.insert(0, STORAGE_DIR)

import storage as S  # noqa: E402

PASSWORD = "myrtana-212v-write-parity-test-password"   # test constant (the same in write_parity.rs)
SALT = bytes(range(0xA0, 0xB0))

C1 = bytes([0x11]) * 32
C2 = bytes([0x12]) * 32
C3 = bytes([0x13]) * 32
IK_A = bytes([0x21]) * 32
IK_B = bytes([0x22]) * 32
ONION_A = "qnoaxndcgogtgh3meln2odtki7n45p3p2hafxr3db2jfbt3trxj6idad.onion"
ONION_B = "bihv7hkesajjzaoatbx33mg3444i4dpewldgxa73idan644e4ripwiqd.onion"
NA = [bytes([0x41 + i]) * 32 for i in range(6)]          # nonce_A values
RET = 604800 * 1000 + 300 * 1000                          # KEY_RETENTION_MS
NOW = 10_000_000_000
BND = NOW - RET                                           # the boundary: now_ms == mark + RET


def msg_id(i):
    return bytes([i]) * 16


def key_id(i):
    return bytes([i, 0, 0, 0])


assert RET == S.KEY_RETENTION_MS

# ---- os.urandom: recorded, deterministic (sha256 of a label, the group and the call number)
CALLS = []   # (length, hex, site)
GROUP = ["?"]


def fake_urandom(n):
    k = len(CALLS)
    out = b""
    c = 0
    while len(out) < n:
        out += hashlib.sha256(b"myrtana-212v-urandom|%s|%d|%d" % (GROUP[0].encode(), k, c)).digest()
        c += 1
    out = out[:n]
    frame = traceback.extract_stack()[-2]
    CALLS.append((n, out.hex(), frame.name))
    return out


os.urandom = fake_urandom


def esc(s):
    return s.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r")


def val(v):
    if v is None:
        return "NULL"
    if isinstance(v, bytes):
        return "x'" + v.hex() + "'"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return "'" + esc(v) + "'"
    raise TypeError(type(v))


def dump(path):
    c = sqlite3.connect(path)
    lines = []
    for t, name, tbl, sql in c.execute("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY name"):
        lines.append("M|%s|%s|%s|%s" % (t, name, tbl, "NULL" if sql is None else esc(sql)))
    tables = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
    for t in tables:
        n = len(c.execute('PRAGMA table_info("%s")' % t).fetchall())
        order = ",".join(str(i) for i in range(1, n + 1))
        for row in c.execute('SELECT * FROM "%s" ORDER BY %s' % (t, order)):
            lines.append("T|%s|%s" % (t, "|".join(val(v) for v in row)))
    c.close()
    return "\n".join(lines) + "\n"


def fresh(group, **create_kwargs):
    GROUP[0] = group
    del CALLS[:]
    p = os.path.join(SCRATCH, "write_parity_%s_v2.sqlite" % group)
    for suffix in ("", "-journal"):
        if os.path.exists(p + suffix):
            os.remove(p + suffix)
    ks = S.KeyStore.create(p, PASSWORD, salt=SALT, **create_kwargs)
    return p, ks


def finish(group, p, ks, results):
    try:
        ks.close()
    except Exception:
        pass
    odd = [(i, c) for i, c in enumerate(CALLS) if c[0] != 12]
    assert not odd, odd
    doc = {
        "format": "myrtana write_parity group %s v2 (task 212v)" % group,
        "salt_hex": SALT.hex(),
        "nonce_count": len(CALLS),
        "calls_not_12_bytes": [],
    }
    with open(os.path.join(OUT_DIR, "write_parity_%s_v2.json" % group), "w", encoding="utf-8",
              newline="\n") as f:
        f.write("{\n")
        for k, v in doc.items():
            f.write("  %s: %s,\n" % (json.dumps(k), json.dumps(v)))
        f.write('  "results": [\n')
        f.write(",\n".join("    %s" % json.dumps(r) for r in results))
        f.write("\n  ],\n")
        f.write('  "nonces": [\n')
        f.write(",\n".join('    "%s"' % c[1] for c in CALLS))
        f.write("\n  ],\n")
        f.write('  "sites": [\n')
        f.write(",\n".join('    "%s"' % c[2] for c in CALLS))
        f.write("\n  ]\n}\n")
    with open(os.path.join(OUT_DIR, "write_parity_%s_v2.txt" % group), "w", encoding="utf-8",
              newline="\n") as f:
        f.write(dump(p))
    with open(p, "rb") as f:
        print("group %s sha256(db) %s calls=%d" % (group, hashlib.sha256(f.read()).hexdigest(),
                                                   len(CALLS)))


os.makedirs(SCRATCH, exist_ok=True)
os.makedirs(OUT_DIR, exist_ok=True)

# ------------------------------------------------------------------------------------------ A
IK_SEED = bytes(range(0x30, 0x50))
ONION_SEED = bytes(range(0x50, 0x70))
p, ks = fresh("A", node_seeds=(IK_SEED, ONION_SEED))
res = []
c = sqlite3.connect(p)
blob = c.execute("SELECT value FROM meta WHERE name = ?", (S.META_NODE_SEED,)).fetchone()[0]
c.close()
assert len(blob) == 92
res.append("node_seed_blob_len=%d" % len(blob))
seeds = ks.node_seeds()
assert bytes(seeds[0]) == IK_SEED and bytes(seeds[1]) == ONION_SEED
res.append("node_seeds_roundtrip=ok")
finish("A", p, ks, res)

# ------------------------------------------------------------------------------------------ B
p, ks = fresh("B")
res = []
for i in range(1, 7):
    ks.put_prekey(C1, key_id(i), bytes([i]) * 32)
ks.put_prekey(C2, key_id(1), bytes([0x77]) * 32)
ks.set_status(C1, key_id(2), "DEPRECATED", now_ms=1000)           # expired
ks.set_status(C1, key_id(3), "DEPRECATED", now_ms=BND)            # boundary: stays at NOW
ks.set_status(C1, key_id(4), "DEPRECATED", now_ms=BND - 1)        # expired at NOW
with ks.transaction():
    ks.mark_prekey_used(C1, key_id(5), now_ms=2000)               # expired
    ks.mark_prekey_used(C1, key_id(6), now_ms=BND)                # boundary
E = [bytes([i]) * 16 for i in range(1, 5)]
with ks.transaction():
    ks.epoch_put(C1, E[0], bytes([0x51]) * 32, 0, 1000)           # expired
    ks.epoch_put(C1, E[1], bytes([0x52]) * 32, 1, 1000)
    ks.epoch_put(C1, E[1], bytes([0x52]) * 32, 2, BND)            # max(created, active) = BND
    ks.epoch_put(C1, E[2], bytes([0x53]) * 32, 2, BND - 1)        # expired at NOW
    ks.epoch_put(C1, E[3], bytes([0x54]) * 32, 3, 5)
    ks.epoch_put(C1, E[3], bytes([0x54]) * 32, 4, NOW - 1)        # created 5, active NOW-1: stays
with ks.transaction():
    ks.alice_store_pool(C1, NA[0], [(key_id(i), bytes([i]) * 32) for i in range(100)], 3000)
    ks.alice_store_pool(C2, NA[1], [(key_id(i), bytes([i + 1]) * 32) for i in range(100)], BND)
ks.alice_set_status(C1, key_id(0), "USED")                        # received 3000: expired
ks.alice_set_status(C1, key_id(1), "DEPRECATED", now_ms=BND)      # boundary
ks.alice_set_status(C1, key_id(2), "DEPRECATED", now_ms=BND - 1)  # expired
ks.alice_set_status(C2, key_id(0), "USED")                        # received BND: boundary
res.append("collect_prekeys(NOW)=%d" % ks.collect_prekeys(NOW))
res.append("collect_epoch_keys(NOW)=%d" % ks.collect_epoch_keys(NOW))
res.append("collect_alice_pool(NOW)=%d" % ks.collect_alice_pool(NOW))
r = ks.collect_all(NOW + 1)
res.append("collect_all(NOW+1)=prekeys:%d,epoch_keys:%d,alice_pool:%d"
           % (r["prekeys"], r["epoch_keys"], r["alice_pool"]))
r = ks.collect_all(NOW + 1)
res.append("collect_all(NOW+1)=prekeys:%d,epoch_keys:%d,alice_pool:%d"
           % (r["prekeys"], r["epoch_keys"], r["alice_pool"]))
finish("B", p, ks, res)

# ------------------------------------------------------------------------------------------ C
p, ks = fresh("C")
res = []
ks.floor_advance(C1, 100)
ks.floor_advance(C1, 50)            # never goes back
ks.floor_advance(C2, 7000)
ks.msg_id_insert(C1, msg_id(1), 100, 90, 100)
ks.msg_id_insert(C1, msg_id(2), 10, 20, 20)
ks.msg_id_insert(C2, msg_id(3), 6990, 6900, 6990)
ks.msg_id_insert(C3, msg_id(4), 10, 5, 10)
ks.msg_id_insert(C1, msg_id(1), 130, 120, 130)                    # INSERT OR REPLACE
res.append("msg_id_purge_expired(50,120)=%d" % ks.msg_id_purge_expired(50, 120))
ks.err_throttle_put(C1, 500)
ks.err_throttle_put(C1, 600)
ks.err_throttle_put(C2, 700)
ks.bob_cooldown_put(C1, 1000)
ks.bob_cooldown_put(C2, 2000)
ks.bob_cooldown_put(C1, 1500)
res.append("nonce_cache_insert=%s" % ks.nonce_cache_insert(C1, NA[0], 10, 20))
res.append("nonce_cache_insert=%s" % ks.nonce_cache_insert(C1, NA[0], 11, 99))
res.append("nonce_cache_insert=%s" % ks.nonce_cache_insert(C1, NA[1], 10, 10000))
res.append("nonce_cache_insert=%s" % ks.nonce_cache_insert(C2, NA[0], 10, 30))
ks.rejected_put(C1, NA[0], 100)
ks.rejected_put(C1, NA[0], 50)      # the period is not shortened
ks.rejected_put(C1, NA[0], 300)     # the period grows
ks.rejected_put(C2, NA[1], 40)
ks.pending_insert(NA[0], 1, C1, 5, 60)
ks.pending_insert(NA[1], 4, None, 6, 5000)
ks.pending_insert(NA[2], 1, C1, 7, 70)
ks.pending_insert(NA[3], 1, C2, 8, 90)
ks.pending_insert(NA[4], 4, C3, 9, 150)
res.append("pending_delete_peer(C2)=%d" % ks.pending_delete_peer(C2))
res.append("pending_delete_nonce=%d" % ks.pending_delete_nonce(NA[2]))
res.append("pending_delete_nonce=%d" % ks.pending_delete_nonce(NA[2]))
ks.outbound_insert(msg_id(1), C1, 5, "OPEN")
ks.outbound_insert(msg_id(2), C2, 6, "OPEN")
res.append("outbound_close_if_open=%d" % ks.outbound_close_if_open(msg_id(1), "CLOSED", "OPEN"))
res.append("outbound_close_if_open=%d" % ks.outbound_close_if_open(msg_id(1), "EXPIRED_ON_RECIPIENT", "OPEN"))
res.append("outbound_close_if_open=%d" % ks.outbound_close_if_open(msg_id(9), "CLOSED", "OPEN"))
with ks.transaction():
    r = ks.part_a_purge(200, C1, 100)
res.append("part_a_purge(200,C1,100)=nonce_cache:%d,rejected_contacts:%d,pending_requests:%d,bob_cooldown:%d"
           % (r["nonce_cache"], r["rejected_contacts"], r["pending_requests"], r["bob_cooldown"]))
with ks.transaction():
    r = ks.part_a_purge(100000, C1, 100)
res.append("part_a_purge(100000,C1,100)=nonce_cache:%d,rejected_contacts:%d,pending_requests:%d,bob_cooldown:%d"
           % (r["nonce_cache"], r["rejected_contacts"], r["pending_requests"], r["bob_cooldown"]))
finish("C", p, ks, res)

# ------------------------------------------------------------------------------------------ D
p, ks = fresh("D")
res = []
REQ171 = bytes((i * 7 + 1) % 256 for i in range(171))
REQ3731 = bytes((i * 11 + 3) % 256 for i in range(3731))
ks.address_book_add(IK_A, ONION_A, "Alice", 1234)
ks.address_book_add(IK_B, ONION_B, "Bob", 1235)
res.append("address_book_remove(A)=%s" % ks.address_book_remove(IK_A))
res.append("address_book_remove(A)=%s" % ks.address_book_remove(IK_A))
ks.send_queue_insert(C1, msg_id(1), 100, b"payload one")
ks.send_queue_insert(C1, msg_id(2), 200, b"two")
ks.send_queue_insert(C1, msg_id(3), 300, b"")
ks.send_queue_insert(C2, msg_id(4), 400, bytes(range(256)))
ks.send_queue_insert(C2, msg_id(6), 450, b"to be expired and kept")
res.append("send_queue_expire(C1,1)=%s" % ks.send_queue_expire(C1, msg_id(1)))
res.append("send_queue_expire(C1,1)=%s" % ks.send_queue_expire(C1, msg_id(1)))
res.append("send_queue_expire(C1,3)=%s" % ks.send_queue_expire(C1, msg_id(3)))
res.append("send_queue_expire(C2,6)=%s" % ks.send_queue_expire(C2, msg_id(6)))
res.append("send_queue_delete(C1,2)=%s" % ks.send_queue_delete(C1, msg_id(2)))
res.append("send_queue_delete(C1,2)=%s" % ks.send_queue_delete(C1, msg_id(2)))
ks.send_queue_insert(C1, msg_id(5), 500, b"waiting stays")
res.append("send_queue_delete_expired(C1)=%d" % ks.send_queue_delete_expired(C1))
res.append("send_queue_delete_expired(C3)=%d" % ks.send_queue_delete_expired(C3))
with ks.transaction():
    ks.epoch_put(C1, bytes([1]) * 16, bytes([0x61]) * 32, 3, 1000)
    ks.epoch_put(C1, bytes([2]) * 16, bytes([0x62]) * 32, 0, 3000)
with ks.transaction():
    ks.epoch_put(C1, bytes([1]) * 16, bytes([0x63]) * 32, 5, 2000)    # created stays 1000, ver 2
ks.pending_hard_reset_put(IK_A, NA[0], 10, 20, 30, REQ171)
ks.pending_hard_reset_put(IK_A, NA[1], 11, 21, 31, REQ3731)          # replaced, ver 2
ks.pending_hard_reset_put(IK_B, NA[2], 12, 22, 32, REQ171)
ks.pending_hard_reset_put(C3, NA[3], 13, 23, 33, REQ171)
res.append("pending_hard_reset_delete(A,wrong)=%d" % ks.pending_hard_reset_delete(IK_A, NA[0]))
res.append("pending_hard_reset_delete(B,nonce)=%d" % ks.pending_hard_reset_delete(IK_B, NA[2]))
res.append("pending_hard_reset_delete(A,None)=%d" % ks.pending_hard_reset_delete(IK_A))
res.append("pending_hard_reset_delete(A,None)=%d" % ks.pending_hard_reset_delete(IK_A))
with ks.transaction():
    ks.alice_store_pool(C1, NA[4], [(key_id(i), bytes([i]) * 32) for i in range(100)], 3000)
    ks.alice_store_pool(C2, NA[5], [(key_id(i), bytes([i + 1]) * 32) for i in range(100)], 3000)
ks.alice_set_status(C1, key_id(0), "USED")                            # received 3000: expired
ks.alice_set_status(C1, key_id(1), "DEPRECATED", now_ms=1000)         # expired
ks.alice_set_status(C1, key_id(2), "DEPRECATED", now_ms=BND)          # boundary
ks.alice_set_status(C2, key_id(0), "USED")                            # other contact
with ks.transaction():
    res.append("alice_drop_expired_conflicts(empty)=%d"
               % ks.alice_drop_expired_conflicts(C1, [], NOW))
    res.append("alice_drop_expired_conflicts(C1)=%d"
               % ks.alice_drop_expired_conflicts(
                   C1, [key_id(0), key_id(1), key_id(2), key_id(3), key_id(50)], NOW))
    res.append("alice_drop_expired_conflicts(C2)=%d"
               % ks.alice_drop_expired_conflicts(C2, [key_id(5)], NOW))
finish("D", p, ks, res)
print("ok")
