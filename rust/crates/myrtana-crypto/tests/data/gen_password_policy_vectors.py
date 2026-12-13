"""Generator of vectors/password_policy_vectors.json (stage 3.8 of the Rust port, task 194).

Run:  python -B gen_password_policy_vectors.py <crypto\\v2 directory> <output>
The module password_policy.py of crypto\\v2 is imported unchanged; nothing is written next to it
(-B, PYTHONDONTWRITEBYTECODE=1).

Accepted and rejected passwords of password_policy.check_password, with the boundary of 12 code
points after NFC approached from both sides, including inputs whose length changes under NFC.
Every outcome is what Python returns or raises.

Format: a JSON array of flat objects, one field per line, fields always in FIELDS order. `input`
is hex of the UTF-8 bytes (the file is ASCII without escapes); `chars` / `nfc_chars` are the
code-point counts before / after NFC (informative); `error` is "<exception class>: <message>".
"""
import sys
import unicodedata

sys.path.insert(0, sys.argv[1])

import password_policy as pp  # noqa: E402

OUT = sys.argv[2]

FIELDS = ["id", "input", "chars", "nfc_chars", "expect", "error"]

CASES = [
    ("empty", ""),
    ("ascii-1", "a"),
    ("ascii-11", "abcdefghijk"),
    ("ascii-12", "abcdefghijkl"),
    ("ascii-13", "abcdefghijklm"),
    ("ascii-64", "x" * 64),
    ("spaces-12", " " * 12),
    ("spaces-11", " " * 11),
    ("tabs-newlines-12", "\t\n" * 6),
    ("nul-12", "\x00" * 12),
    ("cyrillic-11", "парольпарол"),
    ("cyrillic-12", "парольпароль"),
    ("cjk-12", "密" * 12),
    ("cjk-11", "密" * 11),
    ("emoji-12", "\U0001F600" * 12),
    ("emoji-11", "\U0001F600" * 11),
    # NFC shortens: e + COMBINING ACUTE -> U+00E9
    ("nfd-e-acute-6x", "é" * 6),
    ("nfd-e-acute-11x", "é" * 11),
    ("nfd-e-acute-12x", "é" * 12),
    ("nfc-e-acute-12", "é" * 12),
    ("nfc-e-acute-11", "é" * 11),
    ("nfd-mixed-11-plus-1", "é" * 11 + "x"),
    ("hangul-jamo-6", "가" * 6),
    ("hangul-jamo-12", "가" * 12),
    # singletons: same length after NFC
    ("angstrom-sign-12", "Å" * 12),
    ("ohm-sign-11", "Ω" * 11),
    # NFC lengthens: U+0344 -> U+0308 U+0301; U+0F73 -> U+0F71 U+0F72
    ("u0344-6", "̈́" * 6),
    ("u0344-5", "̈́" * 5),
    ("u0344-5-plus-1", "̈́" * 5 + "a"),
    ("u0f73-6", "ཱི" * 6),
    # NFC keeps compatibility characters (not NFKC)
    ("fullwidth-12", "ａ" * 12),
    ("ligature-fi-11", "ﬁ" * 11),
    ("combining-only-12", "́" * 12),
    ("combining-only-11", "́" * 11),
    ("zero-width-12", "​" * 12),
    ("bom-plus-11", "﻿" + "a" * 11),
]

records = []
for rid, s in CASES:
    r = dict(id=rid, input=s.encode("utf-8").hex(), chars=len(s),
             nfc_chars=len(unicodedata.normalize("NFC", s)), expect="accept", error=None)
    try:
        assert pp.check_password(s) is None
    except pp.PasswordPolicyError as e:
        r["expect"] = "reject"
        r["error"] = f"{type(e).__name__}: {e}"
    records.append(r)

# Non-str arguments are rejected with the same text (no Rust counterpart: &str only).
for bad in (None, b"abcdefghijklmnop", 123456789012):
    try:
        pp.check_password(bad)
    except pp.PasswordPolicyError as e:
        assert str(e) == pp.REJECT_TEXT
    else:
        raise AssertionError(bad)


def render(r):
    lines = []
    for f in FIELDS:
        val = r[f]
        if val is None:
            s = "null"
        elif isinstance(val, int):
            s = str(val)
        else:
            assert '"' not in val and "\\" not in val and val.isascii(), val
            s = f'"{val}"'
        lines.append(f'    "{f}": {s}')
    return "  {\n" + ",\n".join(lines) + "\n  }"


with open(OUT, "w", encoding="ascii", newline="\n") as f:
    f.write("[\n" + ",\n".join(render(r) for r in records) + "\n]\n")

acc = sum(r["expect"] == "accept" for r in records)
print(f"Python {sys.version.split()[0]}, unicodedata {unicodedata.unidata_version}")
print(f"{len(records)} records: {acc} accept, {len(records) - acc} reject -> {OUT}")
for r in records:
    print(f"  {r['id']}: {r['chars']} -> {r['nfc_chars']} {r['expect']}")
