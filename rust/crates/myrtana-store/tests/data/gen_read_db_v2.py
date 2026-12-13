"""Generator of tests/data/read_real_db_v2.json and of the real Python keystore base (task 209, 4.3-b).

Usage: py -3 -I gen_read_db_v2.py <scratch_dir> [storage_dir] [output_json]
  scratch_dir: where the databases are written (NOT the working directory of a Python node)
  storage_dir: directory with crypto\\v2 modules (default C:/Share/claude/myrtana_pub/crypto/v2)
  output_json: default read_real_db_v2.json next to this file

The base is made by the API of storage.py (KeyStore.create, address_book_add, put_prekey, ...). The
salt is a parameter; every nonce comes from os.urandom, which is replaced here by a deterministic
generator (SHA-256 of a counter), so that two runs give the same file; the generator builds the base
twice (build_a, build_b) and records whether the SHA-256 is the same. The KEK comes from Argon2id
(argon2-cffi, deterministic). Corruption of rows is done afterwards with raw sqlite3 SQL (marked
"raw sqlite3 SQL" in the JSON); the other contents are made only through the API.

The password is a test constant (the same in tests/read_real_db.rs); it is not written to the JSON.
"""
import hashlib
import json
import logging
import os
import shutil
import sqlite3
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
if len(sys.argv) < 2:
    sys.exit("usage: gen_read_db_v2.py <scratch_dir> [storage_dir] [output_json]")
SCRATCH = os.path.abspath(sys.argv[1])
STORAGE_DIR = sys.argv[2] if len(sys.argv) > 2 else "C:/Share/claude/myrtana_pub/crypto/v2"
OUT = sys.argv[3] if len(sys.argv) > 3 else os.path.join(HERE, "read_real_db_v2.json")
sys.path.insert(0, STORAGE_DIR)

import derive  # noqa: E402
import storage as S  # noqa: E402

PASSWORD = "myrtana-209-read-real-db-test-password"   # test constant
SALT = bytes(range(0xB0, 0xC0))
BASE_NAME = "read_real_v2.sqlite"

# ---- deterministic os.urandom (the nonces of storage.py are os.urandom inline)
_counter = [0]


def det_urandom(n):
    out = b""
    while len(out) < n:
        out += hashlib.sha256(b"myrtana-209-drbg" + _counter[0].to_bytes(8, "big")).digest()
        _counter[0] += 1
    return out[:n]


os.urandom = det_urandom


def pat(seed, n=32):
    return hashlib.sha256(b"myrtana-209-fixed" + seed.encode()).digest()[:n]


IK1 = pat("ik1")
IK2 = pat("ik2")
IK_A = pat("ik_a")
NONCE_A1 = pat("nonce_a1")
NONCE_A2 = pat("nonce_a2")
NONCE_A3 = pat("nonce_a3")
NONCE_A4 = pat("nonce_a4")
ONION1 = derive.onion_address(pat("onion1"))
ONION2 = derive.onion_address(pat("onion2"))
NAME1 = "Alice-test"
NAME2 = "Bob-test"
KID = [bytes([0, 0, 0, i]) for i in range(1, 8)]
EP = [pat(f"epoch{i}", 16) for i in range(3)]
MSG = [pat(f"msg{i}", 16) for i in range(8)]
T0 = 1700000000000
T1 = 1700000001000
T2 = 1700000002000
T3 = 1700000003000
PHR_REQUEST = bytes((i * 7) & 0xFF for i in range(171))
SEEDS = (pat("ik_seed"), pat("onion_seed"))
PAYLOADS = {0: b"queued payload one", 1: b"queued payload two", 2: b"queued payload three"}
TEXTS = {0: "hello from the other side", 1: "reply text", 2: "second contact message"}

TABLES = ["meta", "prekeys", "alice_pool", "epoch_keys", "time_floor", "err_throttle",
          "nonce_cache", "rejected_contacts", "bob_cooldown", "msg_id_cache",
          "pending_requests", "outbound_pending", "pending_hard_reset", "send_queue",
          "contacts", "messages"]


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def build(path):
    """Creates the base through the API of storage.py; returns the list of API calls (names)."""
    _counter[0] = 0
    ks = S.KeyStore.create(path, PASSWORD, salt=SALT, node_seeds=SEEDS)
    try:
        ks.address_book_add(IK1, ONION1, NAME1, T0)
        ks.address_book_add(IK2, ONION2, NAME2, T1)
        # prekeys: ACTIVE, DEPRECATED, USED (IK1); ACTIVE (IK2)
        ks.put_prekey(IK1, KID[0], pat("pk0"))
        ks.put_prekey(IK1, KID[1], pat("pk1"))
        ks.put_prekey(IK1, KID[2], pat("pk2"))
        ks.put_prekey(IK2, KID[0], pat("pk3"))
        ks.set_status(IK1, KID[1], S.STATUS_DEPRECATED, now_ms=T1)
        with ks.transaction():
            ks.mark_prekey_used(IK1, KID[2], now_ms=T2)
        # alice_pool: 100 keys for each contact; IK1: one USED; IK2: all DEPRECATED
        pool1 = [(i.to_bytes(4, "big"), pat(f"apub1-{i}")) for i in range(100)]
        pool2 = [(i.to_bytes(4, "big"), pat(f"apub2-{i}")) for i in range(100)]
        with ks.transaction():
            ks.alice_store_pool(IK1, NONCE_A1, pool1, T0)
            ks.alice_store_pool(IK2, NONCE_A2, pool2, T1)
        with ks.transaction():
            ks.alice_take_available_in_tx(IK1)
        with ks.transaction():
            ks.alice_deprecate_available(IK2, T2)
        # epoch_keys: two rows of IK1, the first one written twice (ver 2); one row of IK2
        with ks.transaction():
            ks.epoch_put(IK1, EP[0], pat("ck0"), 0, T0)
            ks.epoch_put(IK1, EP[1], pat("ck1"), 3, T1)
            ks.epoch_put(IK2, EP[2], pat("ck2"), 1, T1)
        with ks.transaction():
            ks.epoch_put(IK1, EP[0], pat("ck0"), 5, T2)
        # pending_hard_reset
        ks.pending_hard_reset_put(IK_A, NONCE_A3, T0, T1, T3, PHR_REQUEST)
        # send_queue: two WAITING_KEYS (IK1, IK2), one EXPIRED (IK1)
        ks.send_queue_insert(IK1, MSG[0], T0, PAYLOADS[0])
        ks.send_queue_insert(IK1, MSG[1], T1, PAYLOADS[1])
        ks.send_queue_insert(IK2, MSG[2], T2, PAYLOADS[2])
        ks.send_queue_expire(IK1, MSG[1])
        # messages: IN, OUT (SENT -> DELIVERED), IN of the second contact
        ks.messages_put(IK1, MSG[3], "IN", "RECEIVED", T0, TEXTS[0])
        ks.messages_put(IK1, MSG[4], "OUT", "SENT", T1, TEXTS[1])
        ks.messages_put(IK2, MSG[5], "IN", "RECEIVED", T2, TEXTS[2])
        ks.messages_set_status(IK1, MSG[4], "DELIVERED")
        # the small tables of the protocol
        ks.floor_advance(IK1, T2)
        ks.err_throttle_put(IK1, T1)
        ks.nonce_cache_insert(IK_A, NONCE_A3, T0, T3)
        ks.rejected_put(IK_A, NONCE_A4, T3)
        ks.bob_cooldown_put(IK_A, T1)
        ks.msg_id_insert(IK1, MSG[6], T0, T1, T1)
        ks.pending_insert(NONCE_A4, 1, IK1, T0, T3)
        ks.pending_insert(NONCE_A3, 4, None, T1, T3)
        ks.outbound_insert(MSG[7], IK1, T0, "OPEN")
    finally:
        ks.close()


def corrupt_contact_name(path):
    """raw sqlite3 SQL: the first byte of the display_name ciphertext of the contact IK2 is flipped
    (row_mac stays, so contacts_state_mac still matches: the row is discarded with an event)."""
    return flip_sql(path, "contacts", "display_name", ["ik"], IK2)


def flip_sql(path, table, column, pk_cols, pk_value=None, index=0):
    """Executes (raw sqlite3 SQL) and returns the statement: byte `index` of BLOB column of the row
    (first by pk, or the one with pk_cols[0] = pk_value) xor 0x01."""
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        where = ""
        args = []
        if pk_value is not None:
            where = f" WHERE {pk_cols[0]} = ?"
            args = [pk_value]
        row = conn.execute(
            f"SELECT {', '.join(pk_cols)}, {column} FROM {table}{where}"
            f" ORDER BY {', '.join(pk_cols)} LIMIT 1", args).fetchone()
        *pk, val = row
        new = bytearray(val)
        new[index] ^= 0x01
        cond = " AND ".join(f"{c} = X'{v.hex()}'" for c, v in zip(pk_cols, pk))
        sql = f"UPDATE {table} SET {column} = X'{bytes(new).hex()}' WHERE {cond}"
        cur = conn.execute(sql)
        assert cur.rowcount == 1, sql
        return sql
    finally:
        conn.close()


def flip_meta_sql(path, name):
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        (val,) = conn.execute("SELECT value FROM meta WHERE name = ?", (name,)).fetchone()
        new = bytearray(val)
        new[0] ^= 0x01
        sql = f"UPDATE meta SET value = X'{bytes(new).hex()}' WHERE name = '{name}'"
        assert conn.execute(sql).rowcount == 1
        return sql
    finally:
        conn.close()


def delete_meta_sql(path, name):
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        sql = f"DELETE FROM meta WHERE name = '{name}'"
        assert conn.execute(sql).rowcount == 1
        return sql
    finally:
        conn.close()


class Events(logging.Handler):
    def __init__(self):
        super().__init__(logging.WARNING)
        self.records = []

    def emit(self, record):
        self.records.append(record.getMessage())


def open_result(path):
    """KeyStore.open on a file: (result dict, store or None, Events)."""
    log = logging.getLogger("myrtana.protocol")
    h = Events()
    log.addHandler(h)
    log.setLevel(logging.WARNING)
    log.propagate = False
    try:
        try:
            ks = S.KeyStore.open(path, PASSWORD)
        except Exception as e:  # noqa: BLE001
            return ({"outcome": "refused", "class": type(e).__name__, "text": str(e),
                     "row_mac_table": getattr(e, "table", None),
                     "events_at_open": list(h.records)}, None, h)
        return ({"outcome": "opened", "events_at_open": list(h.records)}, ks, h)
    finally:
        log.removeHandler(h)


def counts(path):
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in TABLES}
    finally:
        conn.close()


def meta_rows(path):
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return {n: len(v) for n, v in conn.execute("SELECT name, value FROM meta ORDER BY name")}
    finally:
        conn.close()


def table_status_counts(path, table, col):
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return {s: c for s, c in conn.execute(
            f"SELECT {col}, COUNT(*) FROM {table} GROUP BY {col} ORDER BY {col}")}
    finally:
        conn.close()


def python_reads(ks):
    """What Python returns through its API (no secrets: lengths and test constants)."""
    out = {}
    book = ks.address_book_list()          # one more event for the bad row
    out["address_book_list"] = [{"ik": ik.hex(), "onion_address": on, "display_name": nm,
                                 "added_at_ms": ad} for ik, on, nm, ad in book]
    out["list_contacts_with_prekeys"] = [c.hex() for c in ks.list_contacts()]
    pk = {}
    for c in (IK1, IK2):
        pk[c.hex()] = [{"key_id": k.hex(), "status": ks.get_status(c, k),
                        "deprecated_at_ms": ks.get_prekey_meta(c, k)[1],
                        "private_key_len": len(ks.get_prekey(c, k))}
                       for k in ks.list_key_ids(c)]
    out["prekeys"] = pk
    out["alice_count"] = {c.hex(): {"all": ks.alice_count(c),
                                    **{s: ks.alice_count(c, s)
                                       for s in ("AVAILABLE", "USED", "DEPRECATED")}}
                          for c in (IK1, IK2)}
    out["epoch"] = [{"contact": c.hex(), "epoch_id": e.hex(), "ck_len": len(ks.epoch_get(c, e)[0]),
                     "last_msg_index": ks.epoch_get(c, e)[1],
                     "last_active_ms": ks.epoch_last_active(c, e)}
                    for c, e in ((IK1, EP[0]), (IK1, EP[1]), (IK2, EP[2]))]
    out["send_queue"] = {c.hex(): [{"msg_id": m.hex(), "status": st, "created_at_ms": cr}
                                   for m, st, cr in ks.send_queue_list(c)]
                         for c in (IK1, IK2)}
    out["send_queue_waiting_payload_len"] = {
        MSG[0].hex(): len(ks.send_queue_get(IK1, MSG[0])[2]),
        MSG[2].hex(): len(ks.send_queue_get(IK2, MSG[2])[2])}
    out["messages_list"] = {c.hex(): [{"msg_id": m.hex(), "direction": d, "status": s,
                                       "ts_ms": t}
                                      for m, d, s, t in ks.messages_list(c, 100)]
                            for c in (IK1, IK2)}
    out["message_text_len"] = {MSG[3].hex(): len(ks.messages_get(IK1, MSG[3]))}
    out["pending_hard_reset"] = [{"ik_a": r[0].hex(), "nonce_a_len": len(r[1]),
                                  "created_at_ms": r[2], "received_at_ms": r[3],
                                  "expires_at_ms": r[4], "request_len": len(r[5])}
                                 for r in ks.pending_hard_reset_rows()]
    seeds = ks.node_seeds()
    out["node_seeds_lens"] = None if seeds is None else [len(seeds[0]), len(seeds[1])]
    out["time_floor"] = ks.time_floor_get(IK1)
    return out


def main():
    os.makedirs(SCRATCH, exist_ok=True)
    work = os.path.join(SCRATCH, "gen_read_db_v2")
    shutil.rmtree(work, ignore_errors=True)
    for d in ("build_a", "build_b", "cases"):
        os.makedirs(os.path.join(work, d))

    # two builds: reproducibility
    pa = os.path.join(work, "build_a", BASE_NAME)
    pb = os.path.join(work, "build_b", BASE_NAME)
    build(pa)
    build(pb)
    clean_a, clean_b = sha256_file(pa), sha256_file(pb)
    clean_size = os.path.getsize(pa)

    # raw sqlite3 SQL: the bad contact row (after the creation)
    bad_contact_sql = corrupt_contact_name(pa)
    corrupt_contact_name(pb)
    base = os.path.join(SCRATCH, BASE_NAME)
    if os.path.exists(base):
        os.remove(base)
    shutil.copyfile(pa, base)
    base_sha = sha256_file(base)
    base_sha_b = sha256_file(pb)
    base_size = os.path.getsize(base)

    # Python opens the base
    before = sha256_file(base)
    res, ks, _h = open_result(base)
    assert ks is not None, res
    log = logging.getLogger("myrtana.protocol")
    h2 = Events()
    log.addHandler(h2)
    try:
        events_open = list(res["events_at_open"])
        reads = python_reads(ks)
        reads["events_during_reads"] = list(h2.records)
    finally:
        log.removeHandler(h2)
        ks.close()
    after = sha256_file(base)

    doc = {
        "description": "Expected results of opening a real Python keystore (format 2, made by "
                       "crypto/v2/storage.py through its API; task 209, 4.3-b). The base is a "
                       "file outside the repository (scratch): the SHA-256 below identifies it. "
                       "The password is a test constant of the test, not stored here.",
        "generator": {"file": "gen_read_db_v2.py", "python": sys.version.split()[0],
                      "random": "os.urandom replaced by SHA-256(counter) generator; salt fixed",
                      "storage_py": STORAGE_DIR},
        "base_db": {
            "file": BASE_NAME, "sha256": base_sha, "size": base_size,
            "default_dir": SCRATCH.replace("\\", "/"),
            "env_var": "MYRTANA_REAL_DB",
            "reproducible_bytewise": clean_a == clean_b and base_sha == base_sha_b,
            "sha256_clean_before_raw_sql": clean_a, "size_clean": clean_size,
            "sha256_unchanged_by_python_open": before == after,
        },
        "raw sqlite3 SQL (base)": [
            {"purpose": "one bad contact row (display_name ciphertext of the contact IK2, byte 0 "
                        "flipped; row_mac and contacts_state_mac untouched)",
             "sql": bad_contact_sql}],
        "created_via_api": {
            "contacts": "address_book_add x2", "prekeys": "put_prekey x4, set_status, "
            "mark_prekey_used", "alice_pool": "alice_store_pool x2 (100 keys each), "
            "alice_take_available_in_tx, alice_deprecate_available",
            "epoch_keys": "epoch_put x4 (one row rewritten, ver 2)",
            "pending_hard_reset": "pending_hard_reset_put",
            "send_queue": "send_queue_insert x3, send_queue_expire",
            "messages": "messages_put x3, messages_set_status",
            "time_floor": "floor_advance", "err_throttle": "err_throttle_put",
            "nonce_cache": "nonce_cache_insert", "rejected_contacts": "rejected_put",
            "bob_cooldown": "bob_cooldown_put", "msg_id_cache": "msg_id_insert",
            "pending_requests": "pending_insert x2", "outbound_pending": "outbound_insert",
            "meta": "create (with node_seeds)",
            "not_filled_by_api": [],
        },
        "table_row_counts": counts(base),
        "meta_row_lengths": meta_rows(base),
        "status_counts": {
            "prekeys": table_status_counts(base, "prekeys", "status"),
            "alice_pool": table_status_counts(base, "alice_pool", "status"),
            "send_queue": table_status_counts(base, "send_queue", "status"),
            "messages": table_status_counts(base, "messages", "direction"),
        },
        "open_base": {
            "outcome": "opened",
            "events_at_open": [{"table": "contacts", "code": e} for e in events_open],
            "contacts_rejected_rows": len(events_open),
        },
        "python_reads": reads,
    }

    # ---- single-substitution cases: copies of the base + one raw sqlite3 SQL
    def case(name, what, mutate, expect_event_only=False):
        p = os.path.join(work, "cases", name + ".sqlite")
        shutil.copyfile(base, p)
        sql = mutate(p)
        pre = sha256_file(p)
        r, k, _ = open_result(p)
        if k is not None:
            k.close()
        post = sha256_file(p)
        entry = {"name": name, "what": what, "raw sqlite3 SQL": sql,
                 "python_sha256_after_sql_not_comparable": pre, "sha256_unchanged_by_python_open": pre == post}
        entry.update(r)
        if r["outcome"] == "opened":
            entry["events_at_open"] = [{"table": "contacts", "code": e} for e in r["events_at_open"]]
        return entry

    cases = [
        case("prekeys_row_mac", "MAC of a prekeys row (byte 0 of row_mac flipped)",
             lambda p: flip_sql(p, "prekeys", "row_mac", ["contact_id", "key_id"])),
        case("alice_pool_row_mac", "MAC of an alice_pool row (byte 0 of row_mac flipped)",
             lambda p: flip_sql(p, "alice_pool", "row_mac", ["contact_id", "key_id"])),
        case("epoch_keys_row_mac", "MAC of an epoch_keys row (byte 0 of row_mac flipped)",
             lambda p: flip_sql(p, "epoch_keys", "row_mac", ["contact_id", "epoch_id"])),
        case("send_queue_row_mac", "MAC of a send_queue row (byte 0 of row_mac flipped)",
             lambda p: flip_sql(p, "send_queue", "row_mac", ["contact_id", "msg_id"])),
        case("contacts_row_mac_event",
             "MAC of a contacts row: the other contact (IK1) is made bad as well, so two rows "
             "are bad (display_name byte 0 flipped; an event per row, not a refusal)",
             lambda p: flip_sql(p, "contacts", "display_name", ["ik"], IK1)),
        case("prekeys_state_mac", "state MAC of prekeys (byte 0 of the meta value flipped)",
             lambda p: flip_meta_sql(p, S.META_STATE_MAC)),
        case("alice_pool_state_mac", "state MAC of alice_pool",
             lambda p: flip_meta_sql(p, S.META_ALICE_STATE_MAC)),
        case("epoch_keys_state_mac", "state MAC of epoch_keys",
             lambda p: flip_meta_sql(p, S.META_EPOCH_STATE_MAC)),
        case("send_queue_state_mac", "state MAC of send_queue",
             lambda p: flip_meta_sql(p, S.META_SEND_QUEUE_STATE_MAC)),
        case("contacts_state_mac", "state MAC of contacts",
             lambda p: flip_meta_sql(p, S.META_CONTACTS_STATE_MAC)),
        case("pending_hard_reset_state_mac", "state MAC of pending_hard_reset",
             lambda p: flip_meta_sql(p, S.META_PHR_STATE_MAC)),
        case("prekeys_state_mac_absent", "meta row prekeys_state_mac deleted",
             lambda p: delete_meta_sql(p, S.META_STATE_MAC)),
        case("contacts_state_mac_absent", "meta row contacts_state_mac deleted",
             lambda p: delete_meta_sql(p, S.META_CONTACTS_STATE_MAC)),
    ]
    doc["cases"] = cases
    doc["summary"] = {
        "cases": len(cases),
        "refusals": sum(1 for c in cases if c["outcome"] == "refused"),
        "opened": sum(1 for c in cases if c["outcome"] == "opened"),
    }

    text = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    with open(OUT, "wb") as f:
        f.write(text.encode("ascii"))
    print(f"base {base} sha256 {base_sha} size {base_size}; reproducible "
          f"{doc['base_db']['reproducible_bytewise']}; cases {len(cases)} -> {OUT}")


main()
