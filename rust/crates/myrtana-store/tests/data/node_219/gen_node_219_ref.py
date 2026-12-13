"""Reference for tests/node_marker_219.rs and tests/node_list_219.rs (task 219, step 4.9).

Runs node_marker.py / node_list.py of format 2 (myrtana_pub/crypto/v2) on a synthetic scenario and
writes node_219_ref.json: a FLAT JSON object, one `"key": "value"` per line, values are plain ASCII
(bytes are lower-case hex; paths are relative to the scratch root with '/' separators). The Rust
tests build the same scenario (the tables are repeated in the tests) and compare.

Usage: py -3 -I gen_node_219_ref.py <out_json> [storage_dir]
  storage_dir: directory with the crypto/v2 modules (default C:/Share/claude/myrtana_pub/crypto/v2);
               only read; no bytecode is written. Only synthetic data: fixed numbers, temporary
               folders (removed at the end), no real paths or names.
"""
import json
import os
import shutil
import sqlite3
import sys
import tempfile

sys.dont_write_bytecode = True
out_json = sys.argv[1]
sdir = sys.argv[2] if len(sys.argv) > 2 else "C:/Share/claude/myrtana_pub/crypto/v2"
sys.path.insert(0, sdir)
import node_list as nl  # noqa: E402
import node_marker as nm  # noqa: E402

A = "00112233445566778899aabbccddeeff"
B = "ffeeddccbbaa99887766554433221100"
C = "0123456789abcdef0123456789abcdef"
E = "e0e1e2e3e4e5e6e7e8e9eaebecedeeef"
F = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
G = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
H = "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
I = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
J = "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
K = "1a1b1c1d1e1f10111213141516171819"
HDR = b"SQLite format 3\x00" + b"\x00" * 84
NL = b"\n"

# (relative path, bytes): the scenario tree. Must be the same in the Rust tests.
TREE = [
    ("n1/keys.sqlite", HDR), ("n1/myrtana.id", A.encode() + NL),
    ("n2/sub/keys.sqlite", HDR), ("n2/sub/myrtana.id", B.encode() + NL),
    ("dup1/keys.sqlite", HDR), ("dup1/myrtana.id", C.encode() + NL),
    ("dup2/keys.sqlite", HDR), ("dup2/myrtana.id", C.encode() + NL),
    ("bad/keys.sqlite", HDR), ("bad/myrtana.id", b"ZZ\n"),
    ("d1/d2/d3/d4/keys.sqlite", HDR), ("d1/d2/d3/d4/myrtana.id", E.encode() + NL),
    ("$hid/keys.sqlite", HDR), ("$hid/myrtana.id", F.encode() + NL),
    ("System Volume Information/keys.sqlite", HDR),
    ("System Volume Information/myrtana.id", G.encode() + NL),
    ("aaa/keys.sqlite", HDR), ("aaa/myrtana.id", H.encode() + NL),
    ("zrel/keys.sqlite", HDR), ("zrel/myrtana.id", H.encode() + NL),
    ("crlf/keys.sqlite", HDR), ("crlf/myrtana.id", b"  " + I.encode() + b"\r\n"),
    ("nohdr/keys.sqlite", b"hello"), ("nohdr/myrtana.id", J.encode() + NL),
    ("up/keys.sqlite", HDR), ("up/myrtana.id", K.upper().encode() + NL),
    ("big/keys.sqlite", HDR), ("big/myrtana.id", b"a" * 257),
    ("nonascii/keys.sqlite", HDR), ("nonascii/myrtana.id", b"\xd0\x90" + A[2:].encode() + NL),
    ("emptymark/keys.sqlite", HDR), ("emptymark/myrtana.id", b""),
    ("nomark/keys.sqlite", HDR),
]


def make_store(path, rows):
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE meta (name TEXT PRIMARY KEY, value BLOB)")
    conn.execute("CREATE TABLE prekeys (id INTEGER PRIMARY KEY)")
    for r in rows:
        conn.execute("INSERT INTO meta VALUES (?, x'00')", (r,))
    conn.commit()
    conn.close()


def rel(root, p):
    if p is None:
        return "None"
    return os.path.relpath(p, root).replace(os.sep, "/")


res = {}
root = tempfile.mkdtemp(prefix="myrtana-ref219-")
try:
    for p, data in TREE:
        full = os.path.join(root, *p.split("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as f:
            f.write(data)
    os.makedirs(os.path.join(root, "store"))
    make_store(os.path.join(root, "store", "keys.sqlite"),
               ["format_version", "kek_salt", "meta_mac"])
    os.makedirs(os.path.join(root, "store2"))
    make_store(os.path.join(root, "store2", "keys.sqlite"), ["format_version", "kek_salt"])
    os.makedirs(os.path.join(root, "folder_only"))
    P = lambda *a: os.path.join(root, *a)  # noqa: E731

    # ---- marker
    res["marker_text_hex"] = (A + "\n").encode().hex()
    res["marker_valid_A"] = str(nm.is_valid_node_id(A))
    res["marker_valid_upper"] = str(nm.is_valid_node_id(A.upper()))
    res["marker_valid_short"] = str(nm.is_valid_node_id(A[:31]))
    res["marker_valid_nonhex"] = str(nm.is_valid_node_id("g" * 32))
    wdir = P("written")
    os.makedirs(wdir)
    nm.write_marker(wdir, A)
    with open(os.path.join(wdir, "myrtana.id"), "rb") as f:
        res["marker_written_hex"] = f.read().hex()
    for name in ("n1", "nomark", "bad", "up", "crlf", "big", "nonascii", "emptymark"):
        st, nid = nm.read_marker(P(name))
        res["read_" + name] = st + ":" + (nid or "-")
    errs = {}
    for label, fn in (
        ("again", lambda: nm.write_marker(wdir, B)),
        ("bad_id", lambda: nm.write_marker(wdir, B.upper(), overwrite=True)),
        ("no_folder", lambda: nm.write_marker(P("nonexistent"), B)),
    ):
        try:
            fn()
            errs[label] = "no error"
        except nm.MarkerError as e:
            errs[label] = str(e)
    for k, v in errs.items():
        res["write_err_" + k] = v
    nm.write_marker(wdir, B, overwrite=True)
    res["write_overwrite_read"] = "%s:%s" % nm.read_marker(wdir)

    # ---- check_node_file
    def chk(label, path, expected=None):
        c = nm.check_node_file(path, expected)
        res["check_" + label] = "%s|%s|%s|%s" % (c.ok, c.code, c.node_id or "-", c.has_marker)

    chk("empty", "")
    chk("blank", "   ")
    chk("nofile", P("none", "keys.sqlite"))
    chk("isdir", P("n1"))
    chk("badmarker", P("bad", "keys.sqlite"))
    chk("badmarker_expected", P("bad", "keys.sqlite"), A)
    chk("ok", P("n1", "keys.sqlite"))
    chk("ok_expected", P("n1", "keys.sqlite"), A)
    chk("mismatch", P("n1", "keys.sqlite"), B)
    chk("nomark_plain", P("nomark", "keys.sqlite"))
    chk("nomark_expected", P("nomark", "keys.sqlite"), A)
    chk("nohdr_marker", P("nohdr", "keys.sqlite"))
    chk("store_nomarker", P("store", "keys.sqlite"))
    chk("store_incomplete", P("store2", "keys.sqlite"))
    chk("upper_marker", P("up", "keys.sqlite"))
    chk("crlf_marker", P("crlf", "keys.sqlite"))
    chk("padded_path", "  " + P("n1", "keys.sqlite") + "  ")

    # ---- find_node
    def fnd(label, nid, roots, rel_folder=None, **kw):
        res["find_" + label] = rel(root, nm.find_node(nid, roots, rel_folder, **kw))

    fnd("n1", A, [root])
    fnd("n2", B, [root])
    fnd("dup_first", C, [root])
    fnd("crlf", I, [root])
    fnd("bad_marker_skipped", K, [root])
    fnd("deep_default", E, [root])
    fnd("deep_depth4", E, [root], max_depth=4)
    fnd("hidden", F, [root])
    fnd("svi", G, [root])
    fnd("rel_none", H, [root])
    fnd("rel_zrel", H, [root], "zrel")
    fnd("rel_wrong", H, [root], "nothing")
    fnd("maxdirs_3", B, [root], max_dirs=3)
    fnd("maxdirs_1000", B, [root], max_dirs=1000)
    fnd("invalid_id", "XYZ", [root])
    fnd("upper_id", A.upper(), [root])
    fnd("roots_skip", B, [P("missing"), P("nomark"), "", root])
    fnd("no_roots", A, [])
    fnd("only_missing", A, [P("missing"), ""])
    fnd("root_is_file", A, [P("n1", "keys.sqlite")])
    fnd("depth0_root_only", A, [root], max_depth=0)
    fnd("depth1", A, [root], max_depth=1)
    fnd("depth1_n2", B, [root], max_depth=1)
    res["relative_folder_1"] = repr(nm.relative_folder("E:\\M\\keys.sqlite")) if os.sep == "\\" else "skip"
    res["relative_folder_root"] = repr(nm.relative_folder("E:\\keys.sqlite")) if os.sep == "\\" else "skip"
    res["relative_folder_blank"] = repr(nm.relative_folder("  "))
finally:
    shutil.rmtree(root, ignore_errors=True)

# ---- the list
E1 = {"path": "E:\\Nodes\\Alice\\keys.sqlite", "volume_serial": "ABCD-1234", "node_id": A,
      "name": "Alice", "removable": True}
E2 = {"path": "D:\\\u0423\u0437\u0435\u043b \u00fc\\keys.sqlite", "volume_serial": None,
      "node_id": None, "name": "\u0423\u0437\u0435\u043b \"q\" \\ \u00fc\t\n\u0001 \U0001F600",
      "removable": False}
E3 = {"path": "  F:\\x\\keys.sqlite  ", "volume_serial": 5, "node_id": B, "name": "  spaced  ",
      "removable": "yes"}
INVALID1 = {"path": "   ", "name": "n"}
INVALID2 = {"path": "G:\\keys.sqlite", "name": "n", "node_id": "BAD"}
d = tempfile.mkdtemp(prefix="myrtana-ref219l-")
try:
    lp = os.path.join(d, "sub", "nodes.json")
    nl.save_nodes(lp, [E1, E2, E3, INVALID1, INVALID2])
    with open(lp, "rb") as f:
        res["list_three_hex"] = f.read().hex()
    ents, msg = nl.load_nodes(lp)
    res["list_three_roundtrip"] = ";".join(
        "%s|%s|%s|%s|%s" % (e["path"], e["volume_serial"], e["node_id"], e["name"],
                            str(e["removable"]).lower()) for e in ents).encode("utf-8").hex()
    res["list_three_msg"] = str(msg)
    nl.save_nodes(lp, [])
    with open(lp, "rb") as f:
        res["list_empty_hex"] = f.read().hex()
    left = sorted(n for n in os.listdir(os.path.dirname(lp)))
    res["list_dir_after"] = ",".join(left)

    def load(label, raw):
        p = os.path.join(d, "t.json")
        with open(p, "wb") as f:
            f.write(raw)
        ents, msg = nl.load_nodes(p)
        s = ";".join("%s|%s|%s|%s|%s" % (e["path"], e["volume_serial"], e["node_id"], e["name"],
                                        str(e["removable"]).lower()) for e in ents)
        res["load_" + label] = "%d|%s|%s" % (len(ents), "DAMAGED" if msg else "None",
                                            s.encode("utf-8").hex())

    load("notjson", b"{")
    load("array", b"[]")
    load("nonodes", b'{"nodes": {}}')
    load("empty", b"")
    load("badutf8", b'{"nodes": [], "x": "\xff"}')
    load("skip", b'{"nodes":[1,"s",{"path":"p","name":"n"},{"path":" "},'
                 b'{"path":"q","name":"n","node_id":"BAD"}]}')
    load("nan", b'{"nodes": [], "x": NaN, "y": -Infinity}')
    load("dupkeys", b'{"nodes": [], "nodes": [{"path":"p","name":"n"}]}')
    load("bom", b'\xef\xbb\xbf{"nodes": []}')
    load("flags", b'{"nodes":[{"path":"p","name":"n","removable":"yes"},'
                  b'{"path":"p2","name":"n","removable":0},{"path":"p3","name":"n","volume_serial":5}]}')
    load("trailing", b'{"nodes": []} x')
    load("ws", b'  \n{"nodes": []}\n ')
    load("escapes", b'{"nodes":[{"path":"p\\u00e9\\ud83d\\ude00","name":"n\\/\\b"}]}')
    load("toobig", b'{"nodes": [], "pad": "' + b"a" * (1024 * 1024) + b'"}')
    load("exact_max", b'{"nodes": [], "pad": "' + b"a" * (1024 * 1024 - 24) + b'"}')
    load("over_by_one", b'{"nodes": [], "pad": "' + b"a" * (1024 * 1024 - 23) + b'"}')

    # ---- entries
    ents = [E1, dict(E1, path="E:\\Nodes\\Bob\\keys.sqlite", name="Bob", node_id=B)]
    res["has_dup_no"] = str(nl.has_identity_duplicates(ents))
    ents2 = ents + [dict(E1, path="D:\\Copy\\keys.sqlite", name="Copy")]
    res["has_dup_yes"] = str(nl.has_identity_duplicates(ents2))
    if os.sep == "\\":
        res["same_case"] = str(nl._same_path("E:\\A\\k", "e:/a/./k"))
        res["find_by_path_case"] = str(nl.find_by_path(ents, "e:\\nodes\\ALICE\\keys.sqlite") is not None)
        res["list_path_localapp"] = nl.default_list_path({"LOCALAPPDATA": "X:\\L"})
finally:
    shutil.rmtree(d, ignore_errors=True)

with open(out_json, "w", encoding="ascii", newline="\n") as f:
    f.write("{\n")
    items = list(res.items())
    for i, (k, v) in enumerate(items):
        f.write("  %s: %s%s\n" % (json.dumps(k), json.dumps(v), "," if i + 1 < len(items) else ""))
    f.write("}\n")
print("keys:", len(res))
