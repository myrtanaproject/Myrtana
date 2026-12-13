"""Generator of vectors/safety_number_vectors.json (stage 3.8 of the Rust port, task 194).

Run:  python -B gen_safety_number_vectors.py <crypto\\v2 directory> <vectors\\vectors-safety-number.md> <output>
The module safety_number.py of crypto\\v2 is imported unchanged; nothing is written next to it
(-B, PYTHONDONTWRITEBYTECODE=1).

Positive and negative cases of safety_number.safety_number_digits, format_for_display and
confirm_manually. The 9 vectors of vectors-safety-number.md (computed with OpenSSL and hashlib) are
read from the table; the generator stops unless safety_number.py reproduces each of them, and they
are repeated in the output with source "vectors-safety-number.md". Every other output and every
rejection is what Python returns or raises.

Format: a JSON array of flat objects, one field per line, fields always in FIELDS order. Bytes are
lower-case hex, text inputs/outputs of format/confirm are hex of their UTF-8 bytes (so the file is
ASCII without escapes), absent values are null. `output`: the 60 digits (op digits), hex UTF-8 of
the display string (op format), "true"/"false" (op confirm). `error` is
"<exception class>: <message>". The record "py-isdigit-ranges" lists the inclusive code-point ranges
with str.isdigit() ("lo-hi" in hex, comma separated).
"""
import hashlib
import re
import sys
import unicodedata

sys.path.insert(0, sys.argv[1])

import safety_number as sn  # noqa: E402

MD, OUT = sys.argv[2], sys.argv[3]

FIELDS = ["id", "source", "op", "ik_a", "ik_b", "expected", "input", "expect", "error", "output"]

records = []


def u8(s):
    return s.encode("utf-8").hex()


def add(rid, op, source="generated", *, ik_a=None, ik_b=None, expected=None, input=None):
    r = dict(id=rid, source=source, op=op, ik_a=None, ik_b=None, expected=None, input=None,
             expect="ok", error=None, output=None)
    try:
        if op == "digits":
            r["ik_a"], r["ik_b"] = ik_a.hex(), ik_b.hex()
            r["output"] = sn.safety_number_digits(ik_a, ik_b)
        elif op == "format":
            r["input"] = u8(input)
            r["output"] = u8(sn.format_for_display(input))
        elif op == "confirm":
            r["expected"], r["input"] = u8(expected), u8(input)
            r["output"] = "true" if sn.confirm_manually(expected, input) else "false"
        else:
            raise AssertionError(op)
    except Exception as e:  # noqa: BLE001 - the class is recorded
        r["expect"] = "error"
        r["error"] = f"{type(e).__name__}: {e}"
        r["output"] = None
    assert not any(r["id"] == x["id"] for x in records), rid
    records.append(r)
    return r


# --- the table of vectors-safety-number.md -----------------------------------------------------
row = re.compile(r"^\| ([a-z0-9-]+) \| `([0-9a-f]{64})` \| `([0-9a-f]{64})` \| (yes|no) \| `([0-9]{60})` \|$")
md_rows = []
with open(MD, encoding="utf-8") as fh:
    for line in fh:
        m = row.match(line.rstrip("\n"))
        if m:
            md_rows.append(m.groups())
assert len(md_rows) == 9, len(md_rows)
for name, a, b, a_gt_b, digits in md_rows:
    ia, ib = bytes.fromhex(a), bytes.fromhex(b)
    assert (ia > ib) == (a_gt_b == "yes"), name
    r = add(f"md-{name}", "digits", "vectors-safety-number.md", ik_a=ia, ik_b=ib)
    assert r["output"] == digits, name

# --- digits: more pairs -------------------------------------------------------------------------
def ik(label):
    return hashlib.sha256(label.encode()).digest()


add("digits-zero-ff", "digits", ik_a=b"\x00" * 32, ik_b=b"\xff" * 32)
add("digits-ff-zero", "digits", ik_a=b"\xff" * 32, ik_b=b"\x00" * 32)
add("digits-zero-zero", "digits", ik_a=b"\x00" * 32, ik_b=b"\x00" * 32)
add("digits-prefix-order", "digits", ik_a=b"\x01" + b"\x00" * 31, ik_b=b"\x00" + b"\xff" * 31)
for n in range(1, 5):
    add(f"digits-label-{n}", "digits", ik_a=ik(f"sn-extra-a-{n}"), ik_b=ik(f"sn-extra-b-{n}"))
for la, lb in ((0, 32), (31, 32), (33, 32), (32, 0), (32, 31), (32, 33), (64, 32), (16, 16)):
    add(f"digits-len-{la}-{lb}", "digits", ik_a=b"\x07" * la, ik_b=b"\x08" * lb)

# --- format_for_display ------------------------------------------------------------------------
d1 = next(r["output"] for r in records if r["id"] == "md-pair-1")
add("format-pair-1", "format", input=d1)
add("format-zeros", "format", input="0" * 60)
add("format-arabic-indic", "format", input="٠" * 60)
add("format-superscript-two", "format", input="²" * 60)
add("format-fullwidth", "format", input="０" * 60)
add("format-mixed-unicode-digits", "format", input=d1[:55] + "०¹①\U0001d7ce١")
add("format-59", "format", input=d1[:59])
add("format-61", "format", input=d1 + "0")
add("format-empty", "format", input="")
add("format-letter", "format", input=d1[:59] + "a")
add("format-roman-numeral", "format", input=d1[:59] + "Ⅻ")
add("format-vulgar-half", "format", input=d1[:59] + "½")
add("format-cjk-numeral", "format", input=d1[:59] + "一")
add("format-space-inside", "format", input=d1[:30] + " " + d1[31:])
add("format-already-formatted", "format", input=sn.format_for_display(d1))

# --- confirm_manually ---------------------------------------------------------------------------
fmt1 = sn.format_for_display(d1)
other = ("1" if d1[0] != "1" else "2") + d1[1:]
add("confirm-exact", "confirm", expected=d1, input=d1)
add("confirm-formatted", "confirm", expected=d1, input=fmt1)
add("confirm-spaces-around", "confirm", expected=d1, input="   " + fmt1 + "  ")
add("confirm-spaces-everywhere", "confirm", expected=d1, input=" ".join(d1))
add("confirm-one-digit-wrong", "confirm", expected=d1, input=other)
add("confirm-last-digit-wrong", "confirm", expected=d1,
    input=d1[:59] + ("0" if d1[59] != "0" else "1"))
add("confirm-tabs", "confirm", expected=d1, input=fmt1.replace(" ", "\t"))
add("confirm-nbsp", "confirm", expected=d1, input=fmt1.replace(" ", " "))
add("confirm-newline", "confirm", expected=d1, input=d1 + "\n")
add("confirm-59", "confirm", expected=d1, input=d1[:59])
add("confirm-61", "confirm", expected=d1, input=d1 + "0")
add("confirm-empty", "confirm", expected=d1, input="")
add("confirm-fullwidth", "confirm", expected=d1,
    input="".join(chr(0xFF10 + int(c)) for c in d1))
add("confirm-arabic-indic", "confirm", expected=d1,
    input="".join(chr(0x0660 + int(c)) for c in d1))
add("confirm-dash-separated", "confirm", expected=d1, input=fmt1.replace(" ", "-"))
add("confirm-expected-formatted", "confirm", expected=fmt1, input=d1)
add("confirm-expected-short", "confirm", expected=d1[:59], input=d1)
add("confirm-expected-non-ascii-typed-valid", "confirm", expected="٠" * 60, input="0" * 60)
add("confirm-expected-non-ascii-typed-invalid", "confirm", expected="٠" * 60, input="0" * 59)
add("confirm-expected-non-ascii-short", "confirm", expected="٠", input=d1)

ranges = []
for c in range(0x110000):
    if chr(c).isdigit():
        if ranges and ranges[-1][1] == c - 1:
            ranges[-1][1] = c
        else:
            ranges.append([c, c])
records.append(dict(id="py-isdigit-ranges", source="generated", op="py_isdigit", ik_a=None,
                    ik_b=None, expected=None, input=None, expect="ok", error=None,
                    output=",".join("%x-%x" % (a, b) for a, b in ranges)))


def render(r):
    lines = []
    for f in FIELDS:
        val = r[f]
        if val is None:
            s = "null"
        else:
            assert '"' not in val and "\\" not in val and val.isascii(), val
            s = f'"{val}"'
        lines.append(f'    "{f}": {s}')
    return "  {\n" + ",\n".join(lines) + "\n  }"


with open(OUT, "w", encoding="ascii", newline="\n") as f:
    f.write("[\n" + ",\n".join(render(r) for r in records) + "\n]\n")

ok = sum(r["expect"] == "ok" for r in records)
print(f"Python {sys.version.split()[0]}, unicodedata {unicodedata.unidata_version}")
print(f"{len(records)} records: {ok} ok, {len(records) - ok} error -> {OUT}")
for r in records:
    if r["expect"] == "error" or r["op"] == "confirm":
        print(f"  {r['id']}: {r['error'] or r['output']}")
