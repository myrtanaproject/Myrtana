"""Task 217 (step 4.7): logical dump of a keys.sqlite v2 as JSON (for the Python <-> Rust comparison).

Usage:
  python -B t217_dump.py physical <db> <out_json>
      Raw SQLite content, no password, no Argon2, no storage.py: sqlite_master (type, name,
      tbl_name, sql) by name; every table, its column names and every row ORDER BY all columns.
      Values: null, int, text (str), blob = {"blob": "<hex>"}. Only what is on disk (ciphertexts,
      MACs, salt): no KEK, no derived key, no plaintext private key.
  python -B t217_dump.py semantic <storage_dir> <db> <out_json>
      Opens the base with KeyStore.open (password of t217_make_ref.py) and reads it through the
      public API. Secret values (prekey private keys, epoch CK, node seeds) are NOT written: only
      "decrypts" true/false and the length. Public values (pool public keys, contact onion/name,
      queued payloads and message texts of the synthetic data) are written as hex / text.
"""
import json
import os
import sqlite3
import sys

sys.dont_write_bytecode = True

PASSWORD = "myrtana-217-compat-test-password"
C1 = bytes([0x11]) * 32
IK_A = bytes([0x21]) * 32
IK_B = bytes([0x22]) * 32
E1 = bytes([0x01]) * 16
NA = [bytes([0x41 + i]) * 32 for i in range(4)]


def msg_id(i):
    return bytes([i]) * 16


def jv(v):
    if isinstance(v, (bytes, bytearray, memoryview)):
        return {"blob": bytes(v).hex()}
    if v is None or isinstance(v, (int, str)):
        return v
    if isinstance(v, (list, tuple)):
        return [jv(x) for x in v]
    raise TypeError(type(v))


def physical(db):
    # read-only URI: the dump never writes (no journal rollback, no WAL)
    c = sqlite3.connect("file:%s?mode=ro" % db.replace("\\", "/"), uri=True)
    try:
        master = [list(r) for r in c.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY name")]
        tables = {}
        for (name,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall():
            cols = [r[1] for r in c.execute('PRAGMA table_info("%s")' % name)]
            order = ",".join(str(i) for i in range(1, len(cols) + 1))
            rows = [jv(list(r)) for r in c.execute('SELECT * FROM "%s" ORDER BY %s' % (name, order))]
            tables[name] = {"columns": cols, "rows": rows}
    finally:
        c.close()
    return {"format": "myrtana t217 physical dump v1", "sqlite_master": master, "tables": tables}


def semantic(storage_dir, db):
    sys.path.insert(0, storage_dir)
    import storage as S
    ks = S.KeyStore.open(db, PASSWORD)
    out = {"format": "myrtana t217 semantic dump v1"}
    try:
        pk = []
        for cid in ks.list_contacts():
            for kid in ks.list_key_ids(cid):
                status, dep = ks.get_prekey_meta(cid, kid)
                try:
                    key = ks.get_prekey(cid, kid)
                    ok, ln = True, len(key)
                except Exception as e:        # noqa: BLE001 - recorded, not raised
                    ok, ln = "%s" % type(e).__name__, None
                pk.append({"contact": cid.hex(), "key_id": kid.hex(), "status": status,
                           "deprecated_at_ms": dep, "decrypts": ok, "len": ln})
        out["prekeys"] = pk
        pool = []
        c = sqlite3.connect("file:%s?mode=ro" % db.replace("\\", "/"), uri=True)
        pool_ids = c.execute("SELECT contact_id, key_id FROM alice_pool ORDER BY contact_id, key_id").fetchall()
        c.close()
        for cid, kid in pool_ids:
            pub, status = ks.alice_get_key(cid, kid)
            pool.append({"contact": cid.hex(), "key_id": kid.hex(), "public": bytes(pub).hex(), "status": status})
        out["alice_pool"] = pool
        out["alice_count"] = {"IK_A": ks.alice_count(IK_A), "IK_A_AVAILABLE": ks.alice_count(IK_A, "AVAILABLE")}
        out["contacts"] = [[ik.hex(), onion, name, added] for ik, onion, name, added in ks.address_book_list()]
        ck, last = ks.epoch_get(IK_A, E1)
        out["epoch"] = {"contact": IK_A.hex(), "epoch_id": E1.hex(), "last_msg_index": last,
                        "last_active_ms": ks.epoch_last_active(IK_A, E1), "ck_decrypts": len(ck) == 32}
        sq = []
        for mid, status, created in ks.send_queue_list(IK_A):
            st, cr, payload = ks.send_queue_get(IK_A, mid)
            sq.append({"msg_id": mid.hex(), "status": status, "created_at_ms": created,
                       "payload": None if payload is None else bytes(payload).hex()})
        out["send_queue"] = sq
        msgs = []
        for mid, direction, status, ts in ks.messages_list(IK_A, 100):
            msgs.append({"msg_id": mid.hex(), "direction": direction, "status": status, "ts_ms": ts,
                         "text": bytes(ks.messages_get(IK_A, mid)).decode("utf-8")})
        out["messages"] = msgs
        out["pending_hard_reset"] = [jv(list(r)) for r in ks.pending_hard_reset_rows()]
        seeds = ks.node_seeds()
        out["node_seeds"] = None if seeds is None else {"decrypts": True, "lens": [len(seeds[0]), len(seeds[1])]}
        out["tables_5_12"] = {
            "time_floor_IK_A": ks.time_floor_get(IK_A),
            "time_floor_max": ks.time_floor_get(),
            "err_throttle_IK_A": ks.err_throttle_get(IK_A),
            "bob_cooldown_IK_B": ks.bob_cooldown_get(IK_B),
            "nonce_cache_seen": ks.nonce_cache_seen(IK_A, NA[2]),
            "rejected_expires": ks.rejected_expires(IK_B, NA[3]),
            "msg_id_ttl_base": ks.msg_id_ttl_base(IK_A, msg_id(4)),
            "pending_get": jv(list(ks.pending_get(NA[2]) or [])),
            "outbound_get": jv(list(ks.outbound_get(msg_id(5)) or [])),
        }
    finally:
        ks.close()
    return out


def main():
    mode = sys.argv[1]
    if mode == "physical":
        doc, out = physical(os.path.abspath(sys.argv[2])), sys.argv[3]
    elif mode == "semantic":
        doc, out = semantic(sys.argv[2], os.path.abspath(sys.argv[3])), sys.argv[4]
    else:
        sys.exit("mode: physical | semantic")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        json.dump(doc, f, ensure_ascii=False, indent=1, sort_keys=True)
        f.write("\n")
    print("ok", out)


main()
