"""Task 217 (step 4.7): a small reference keys.sqlite v2 made by Python KeyStore, synthetic data.

Usage: python -B t217_make_ref.py <storage_dir> <out_db> <out_calls_json>
  storage_dir     crypto/v2 of the Python revision to use (only read; no bytecode)
  out_db          the database to create (must not exist; removed first if it does)
  out_calls_json  the os.urandom values in call order (12-byte AEAD nonces) and their call sites,
                  so that Rust can replay them through NonceSource / the `nonce` of
                  create_keystore_with_seeds and get the same bytes.

Password, salt, seeds: synthetic test constants (not secrets), repeated in the Rust test.
"""
import hashlib
import json
import os
import sys
import traceback

sys.dont_write_bytecode = True
STORAGE_DIR, OUT_DB, OUT_CALLS = sys.argv[1], os.path.abspath(sys.argv[2]), os.path.abspath(sys.argv[3])
sys.path.insert(0, STORAGE_DIR)

import storage as S  # noqa: E402

PASSWORD = "myrtana-217-compat-test-password"
SALT = bytes(range(0x70, 0x80))
IK_SEED = bytes(range(0x30, 0x50))
ONION_SEED = bytes(range(0x50, 0x70))

C1 = bytes([0x11]) * 32                     # a contact with prekeys
IK_A = bytes([0x21]) * 32
IK_B = bytes([0x22]) * 32
ONION_A = "qnoaxndcgogtgh3meln2odtki7n45p3p2hafxr3db2jfbt3trxj6idad.onion"
ONION_B = "bihv7hkesajjzaoatbx33mg3444i4dpewldgxa73idan644e4ripwiqd.onion"
NA = [bytes([0x41 + i]) * 32 for i in range(4)]   # nonce_A values
E1 = bytes([0x01]) * 16                     # epoch_id
CK1 = bytes([0x5A]) * 32


def key_id(i):
    return bytes([i, 0, 0, 0])


def msg_id(i):
    return bytes([i]) * 16


def prekey(i):
    return bytes([i]) * 32


def pool_entries():
    # 100 (Key_ID, public X25519) pairs, synthetic
    return [(bytes([0xB0, 0, 0, i]), hashlib.sha256(b"pool|%d" % i).digest()) for i in range(100)]


CALLS = []


def fake_urandom(n):
    k = len(CALLS)
    out = b""
    c = 0
    while len(out) < n:
        out += hashlib.sha256(b"myrtana-217-urandom|%d|%d" % (k, c)).digest()
        c += 1
    out = out[:n]
    CALLS.append((n, out.hex(), traceback.extract_stack()[-2].name))
    return out


os.urandom = fake_urandom


def build(ks):
    # prekeys: ACTIVE, DEPRECATED, USED
    for i in (1, 2, 3):
        ks.put_prekey(C1, key_id(i), prekey(i))
    ks.set_status(C1, key_id(2), "DEPRECATED", now_ms=5000)
    with ks.transaction():
        ks.mark_prekey_used(C1, key_id(3), now_ms=6000)
    # Alice's pool: 100 AVAILABLE, then one taken (USED)
    with ks.transaction():
        ks.alice_store_pool(IK_A, NA[0], pool_entries(), 4000)
    ks.alice_take_available(IK_A)
    # address book
    ks.address_book_add(IK_A, ONION_A, "Алиса", 1000)
    ks.address_book_add(IK_B, ONION_B, "Bob", 2000)
    # epoch
    with ks.transaction():
        ks.epoch_put(IK_A, E1, CK1, 3, 7000)
    # send queue: one WAITING_KEYS, one EXPIRED
    ks.send_queue_insert(IK_A, msg_id(1), 8000, b"queued payload 1")
    ks.send_queue_insert(IK_A, msg_id(2), 8100, b"queued payload 2")
    ks.send_queue_expire(IK_A, msg_id(2))
    # messages
    ks.messages_put(IK_A, msg_id(1), "OUT", "SENT", 9000, "привет")
    ks.messages_put(IK_A, msg_id(3), "IN", "RECEIVED", 9100, b"hi")
    # pending hard reset (REQ_BUNDLE length 171)
    ks.pending_hard_reset_put(IK_B, NA[1], 10000, 10001, 20000, bytes([0xC3]) * 171)
    # tables without MAC (5-12)
    ks.floor_advance(IK_A, 12345)
    ks.err_throttle_put(IK_A, 111)
    ks.bob_cooldown_put(IK_B, 222)
    ks.nonce_cache_insert(IK_A, NA[2], 300, 400)
    ks.rejected_put(IK_B, NA[3], 500)
    ks.msg_id_insert(IK_A, msg_id(4), 600, 601, 601)
    ks.pending_insert(NA[2], 1, IK_A, 700, 800)
    ks.outbound_insert(msg_id(5), IK_A, 900, "OPEN")


def main():
    for suffix in ("", "-journal"):
        if os.path.exists(OUT_DB + suffix):
            os.remove(OUT_DB + suffix)
    ks = S.KeyStore.create(OUT_DB, PASSWORD, salt=SALT, node_seeds=(IK_SEED, ONION_SEED))
    try:
        build(ks)
    finally:
        ks.close()
    with open(OUT_CALLS, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"format": "myrtana t217 urandom calls v1",
                   "salt_hex": SALT.hex(),
                   "calls": [{"len": n, "hex": h, "site": s} for n, h, s in CALLS]},
                  f, indent=1)
    with open(OUT_DB, "rb") as f:
        print("ok", OUT_DB, "sha256", hashlib.sha256(f.read()).hexdigest(), "urandom calls", len(CALLS))


main()
