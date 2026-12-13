"""Logical dump of a fresh `KeyStore.create` base (task 212, Q17), the reference of tests/write_tx.rs.

Usage: py -3 -I gen_write_dump_v2.py <scratch_dir> <output_txt> [storage_dir]
  scratch_dir: where the database is created (NOT the working directory of a Python node)
  storage_dir: directory with the crypto/v2 modules (default C:/Share/claude/myrtana_pub/crypto/v2);
               only read; no bytecode is written (sys.dont_write_bytecode)

Dump format (the same function is in tests/write_tx.rs, `logical_dump`):
  M|type|name|tbl_name|sql         sqlite_master, ORDER BY name (sql: NULL, or escaped text)
  T|table|v1|v2|...                every table (sqlite_master type='table', ORDER BY name), every row,
                                   ORDER BY all columns 1..n; blob = x'hex', text = 'escaped'
Escaping of text: a backslash is doubled, LF becomes backslash+n, CR becomes backslash+r.
"""
import os
import sqlite3
import sys

sys.dont_write_bytecode = True
if len(sys.argv) < 3:
    sys.exit("usage: gen_write_dump_v2.py <scratch_dir> <output_txt> [storage_dir]")
SCRATCH = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
STORAGE_DIR = sys.argv[3] if len(sys.argv) > 3 else "C:/Share/claude/myrtana_pub/crypto/v2"
sys.path.insert(0, STORAGE_DIR)

import storage as S  # noqa: E402

PASSWORD = "myrtana-212-write-dump-test-password"   # test constant (the same in tests/write_tx.rs)
SALT = bytes(range(0xC0, 0xD0))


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
p = os.path.join(SCRATCH, "write_dump_v2.sqlite")
if os.path.exists(p):
    os.remove(p)
ks = S.KeyStore.create(p, PASSWORD, salt=SALT)
try:
    ks.close()
except Exception:
    pass
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(dump(p))
print("ok", OUT)
