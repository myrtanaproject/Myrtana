"""Reference of tests/write_ops_ref.rs (task 212b, byte comparison with Python): a base made by
`KeyStore` with a fixed password and salt, the operations that write blind indexes and sealed blobs,
every `os.urandom` call recorded (and answered by a deterministic sequence), the logical dump of the
result.

Usage: py -3 -I gen_write_ops_ref.py <scratch_dir> <out_json> <out_dump> [storage_dir]
  scratch_dir: where the database is created (NOT the working directory of a Python node)
  out_json:    write_ops_ref_v2.json: the salt and the 12-byte values returned by os.urandom, in the
               order of the calls (the password is NOT written; it is a constant of this script and
               of tests/write_ops_ref.rs)
  out_dump:    write_ops_dump_v2.txt: the logical dump of every table (the format of
               gen_write_dump_v2.py, `write_dump_v2.txt`)
  storage_dir: directory with the crypto/v2 modules (default C:/Share/claude/myrtana_pub/crypto/v2);
               only read; no bytecode is written (sys.dont_write_bytecode)
The SHA-256 of the database file is printed (the same inputs give the same file).

Operations (the order is the order of tests/write_ops_ref.rs):
  address_book_add x2, address_book_rename, messages_put IN and OUT (+ one more IN, non-ASCII),
  alice_store_pool (100 keys: Python requires exactly ALICE_POOL_SIZE), alice_set_status USED and
  DEPRECATED.
"""
import hashlib
import json
import os
import sqlite3
import sys
import traceback

sys.dont_write_bytecode = True
if len(sys.argv) < 4:
    sys.exit("usage: gen_write_ops_ref.py <scratch_dir> <out_json> <out_dump> [storage_dir]")
SCRATCH = os.path.abspath(sys.argv[1])
OUT_JSON = os.path.abspath(sys.argv[2])
OUT_DUMP = os.path.abspath(sys.argv[3])
STORAGE_DIR = sys.argv[4] if len(sys.argv) > 4 else "C:/Share/claude/myrtana_pub/crypto/v2"
sys.path.insert(0, STORAGE_DIR)

import storage as S  # noqa: E402

PASSWORD = "myrtana-212b-write-ops-ref-test-password"   # test constant (the same in write_ops_ref.rs)
SALT = bytes(range(0xD0, 0xE0))

CONTACT = bytes([0x11]) * 32
IK_A = bytes([0x21]) * 32
IK_B = bytes([0x22]) * 32
ONION_A = "qnoaxndcgogtgh3meln2odtki7n45p3p2hafxr3db2jfbt3trxj6idad.onion"
ONION_B = "bihv7hkesajjzaoatbx33mg3444i4dpewldgxa73idan644e4ripwiqd.onion"


def msg_id(i):
    return bytes([i]) * 16


# ---- os.urandom: recorded, deterministic (sha256 of a label and the call number)
CALLS = []   # (length, hex, site)


def fake_urandom(n):
    k = len(CALLS)
    out = b""
    c = 0
    while len(out) < n:
        out += hashlib.sha256(b"myrtana-212b-urandom|%d|%d" % (k, c)).digest()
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


os.makedirs(SCRATCH, exist_ok=True)
p = os.path.join(SCRATCH, "write_ops_ref_v2.sqlite")
for suffix in ("", "-journal"):
    if os.path.exists(p + suffix):
        os.remove(p + suffix)

ks = S.KeyStore.create(p, PASSWORD, salt=SALT)
n_create = len(CALLS)

ks.address_book_add(IK_A, ONION_A, "Alice", 1234)
ks.address_book_add(IK_B, ONION_B, "\u0411\u043e\u0431 \U0001f642", 1234)
ks.address_book_rename(IK_A, "Alicia")
ks.messages_put(CONTACT, msg_id(1), "IN", "RECEIVED", 777, b"hello")
ks.messages_put(CONTACT, msg_id(2), "OUT", "SENT", 778, b"out")
ks.messages_put(CONTACT, msg_id(3), "IN", "RECEIVED", 779, "\u043f\u0440\u0438\u0432\u0435\u0442".encode("utf-8"))
entries = [(bytes([i, 0, 0, 0]), bytes([i]) * 32) for i in range(100)]
with ks.transaction():
    ks.alice_store_pool(CONTACT, bytes([7]) * 32, entries, 5000)
ks.alice_set_status(CONTACT, bytes([0, 0, 0, 0]), "USED")
ks.alice_set_status(CONTACT, bytes([1, 0, 0, 0]), "DEPRECATED", now_ms=4242)
try:
    ks.close()
except Exception:
    pass

odd = [(i, c) for i, c in enumerate(CALLS) if c[0] != 12]
doc = {
    "format": "myrtana write_ops_ref v2 (task 212b)",
    "salt_hex": SALT.hex(),
    "nonce_count": len(CALLS),
    "calls_during_create": n_create,
    "calls_not_12_bytes": [[i, c[0], c[2]] for i, c in odd],
}
with open(OUT_JSON, "w", encoding="utf-8", newline="\n") as f:
    f.write("{\n")
    for k, v in doc.items():
        f.write("  %s: %s,\n" % (json.dumps(k), json.dumps(v)))
    f.write('  "nonces": [\n')
    f.write(",\n".join('    "%s"' % c[1] for c in CALLS))
    f.write("\n  ],\n")
    f.write('  "sites": [\n')
    f.write(",\n".join('    "%s"' % c[2] for c in CALLS))
    f.write("\n  ]\n}\n")
with open(OUT_DUMP, "w", encoding="utf-8", newline="\n") as f:
    f.write(dump(p))
with open(p, "rb") as f:
    print("sha256", hashlib.sha256(f.read()).hexdigest())
print("ok calls=%d (create=%d, not-12-byte=%d)" % (len(CALLS), n_create, len(odd)))
