"""Task 217, scenario 4 (Python side): one raw change to a copy of the reference base, then
KeyStore.open; records the exception class (and its MRO up to StorageError), the text, the table
of RowMacError and the STORE_INTEGRITY_FAILED records.

Usage: python -B t217_corrupt_py.py <storage_dir> <ref_db> <work_dir> <out_json>
"""
import json
import logging
import os
import shutil
import sqlite3
import sys

sys.dont_write_bytecode = True
STORAGE_DIR, REF, WORK, OUT = sys.argv[1:5]
sys.path.insert(0, STORAGE_DIR)
import storage as S  # noqa: E402

PASSWORD = "myrtana-217-compat-test-password"
IK_A = bytes([0x21]) * 32


class Grab(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record.getMessage())


grab = Grab()
logging.getLogger("myrtana.protocol").addHandler(grab)
logging.getLogger("myrtana.protocol").setLevel(logging.DEBUG)

CASES = [
    # (name, SQL list; the first byte of a blob is XOR 0xFF through Python, see flip())
    ("prekeys_status", ["UPDATE prekeys SET status = 'ACTIVE' WHERE key_id = X'02000000'"]),
    ("prekeys_row_mac", [("flip", "prekeys", "row_mac", "key_id = X'01000000'")]),
    ("prekeys_row_deleted", ["DELETE FROM prekeys WHERE key_id = X'01000000'"]),
    ("alice_pool_status", ["UPDATE alice_pool SET status = 'AVAILABLE' WHERE status = 'USED'"]),
    ("epoch_last_index", ["UPDATE epoch_keys SET last_msg_index = 4"]),
    ("epoch_ciphertext", [("flip", "epoch_keys", "ciphertext", "1")]),
    ("send_queue_created", ["UPDATE send_queue SET created_at_ms = 1 WHERE status = 'WAITING_KEYS'"]),
    ("send_queue_payload", [("flip", "send_queue", "payload", "status = 'WAITING_KEYS'")]),
    ("phr_expires", ["UPDATE pending_hard_reset SET expires_at_ms = 30000"]),
    ("contacts_name_ct", [("flip", "contacts", "display_name", "added_at_ms = 1000")]),
    ("messages_body", [("flip", "messages", "body", "direction = 'OUT'")]),
    ("messages_ts", ["UPDATE messages SET ts_ms = 1 WHERE direction = 'OUT'"]),
    ("table_5_12_time_floor", ["UPDATE time_floor SET max_observed_ms = 1"]),
    ("meta_mac", [("flip", "meta", "value", "name = 'meta_mac'")]),
    ("kek_salt", [("flip", "meta", "value", "name = 'kek_salt'")]),
    ("format_version_1", ["UPDATE meta SET value = X'01' WHERE name = 'format_version'"]),
    ("format_version_3", ["UPDATE meta SET value = X'03' WHERE name = 'format_version'"]),
    ("node_seed_blob", [("flip", "meta", "value", "name = 'node_seed_blob'")]),
    ("protocol_table_dropped", ["DROP TABLE err_throttle"]),
    ("phr_state_absent", ["DELETE FROM meta WHERE name = 'state_mac.pending_hard_reset'"]),
]


def apply(db, steps):
    c = sqlite3.connect(db, isolation_level=None)
    try:
        for s in steps:
            if isinstance(s, tuple):
                _, table, col, where = s
                rows = c.execute('SELECT "%s" FROM "%s" WHERE %s' % (col, table, where)).fetchall()
                assert len(rows) == 1, (table, where, len(rows))
                v = rows[0][0]
                v = bytes([v[0] ^ 0xFF]) + v[1:]
                n = c.execute('UPDATE "%s" SET "%s" = ? WHERE %s' % (table, col, where), (v,)).rowcount
                assert n == 1, (table, where, n)
            else:
                n = c.execute(s).rowcount
                assert n in (1, -1), (s, n)
    finally:
        c.close()


def err(e):
    return {"class": type(e).__name__,
            "mro": [k.__name__ for k in type(e).__mro__ if issubclass(k, Exception)][:-2],
            "text": str(e), "table": getattr(e, "table", None)}


def run(name, steps):
    db = os.path.join(WORK, "case_%s.sqlite" % name)
    for suffix in ("", "-journal"):
        if os.path.exists(db + suffix):
            os.remove(db + suffix)
    shutil.copyfile(REF, db)
    apply(db, steps)
    del grab.records[:]
    res = {"name": name}
    try:
        ks = S.KeyStore.open(db, PASSWORD)
    except Exception as e:      # noqa: BLE001
        res.update(outcome="refused", **err(e))
        res["events"] = list(grab.records)
        return res
    res["outcome"] = "opened"
    res["events_at_open"] = list(grab.records)
    # what a read reports afterwards (the corrupted row is read)
    del grab.records[:]
    reads = {}
    for label, fn in (
            ("address_book_list", lambda: len(ks.address_book_list())),
            ("messages_list", lambda: len(ks.messages_list(IK_A, 100))),
            ("messages_get_OUT", lambda: bytes(ks.messages_get(IK_A, bytes([1]) * 16)).decode()),
            ("node_seeds", lambda: ks.node_seeds() is not None),
            ("time_floor", lambda: ks.time_floor_get(IK_A))):
        try:
            reads[label] = fn()
        except Exception as e:  # noqa: BLE001
            reads[label] = err(e)
    res["reads"] = reads
    res["events_at_reads"] = list(grab.records)
    ks.close()
    return res


os.makedirs(WORK, exist_ok=True)
out = [run(n, s) for n, s in CASES]
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    json.dump(out, f, ensure_ascii=False, indent=1)
for r in out:
    print(r["name"], r["outcome"], r.get("class"), "|", r.get("text"), "|", r.get("table"),
          "" if r["outcome"] == "refused" else json.dumps(r["reads"], ensure_ascii=False)[:300])
