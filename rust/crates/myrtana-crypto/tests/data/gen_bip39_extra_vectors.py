"""Generator of vectors/bip39_extra_vectors.json (stage 3.8 of the Rust port, task 194).

Run:  python -B gen_bip39_extra_vectors.py <crypto\\v2 directory> <vectors\\bip39_vectors.json> <output>
The modules bip39.py and derive.py of crypto\\v2 are imported unchanged; nothing is written next
to them (-B, PYTHONDONTWRITEBYTECODE=1).

Positive and negative cases of bip39.entropy_to_mnemonic, bip39.mnemonic_to_entropy,
bip39.generate_mnemonic (os.urandom replaced by bytes(range(n)) for the run) and
derive.mnemonic_to_master_seed, beyond the official file bip39_vectors.json (which stays as it is;
the generator stops unless Python reproduces all 24 English entries of it). Every output and every
rejection is what Python returns or raises.

Format: a JSON array of flat objects, one field per line, fields always in FIELDS order. Strings
are hex of their UTF-8 bytes (so the file is ASCII without escapes), bytes are lower-case hex,
absent values are null, `words` is an integer. `error` is "<exception class>: <message>".
The record "py-isspace" lists the code points with str.isspace() (hex, comma separated).
"""
import hashlib
import json
import os
import sys
import unicodedata

sys.path.insert(0, sys.argv[1])

import bip39  # noqa: E402
import derive  # noqa: E402

OFFICIAL, OUT = sys.argv[2], sys.argv[3]

FIELDS = ["id", "op", "input", "passphrase", "words", "expect", "error", "output"]

records = []


def u8(s):
    return s.encode("utf-8").hex()


def add(rid, op, *, input=None, passphrase=None, words=None):
    r = dict(id=rid, op=op, input=None, passphrase=None, words=words, expect="ok", error=None,
             output=None)
    try:
        if op == "to_mnemonic":
            r["input"] = input.hex()
            r["output"] = u8(bip39.entropy_to_mnemonic(input))
        elif op == "to_entropy":
            r["input"] = u8(input)
            r["output"] = bip39.mnemonic_to_entropy(input).hex()
        elif op == "master_seed":
            r["input"] = u8(input)
            r["passphrase"] = u8(passphrase)
            r["output"] = derive.mnemonic_to_master_seed(input, passphrase).hex()
        elif op == "generate":
            real = os.urandom
            os.urandom = lambda n: bytes(range(n))
            try:
                r["output"] = u8(bip39.generate_mnemonic(words))
            finally:
                os.urandom = real
        else:
            raise AssertionError(op)
    except Exception as e:  # noqa: BLE001 - the class is recorded
        r["expect"] = "error"
        r["error"] = f"{type(e).__name__}: {e}"
        r["output"] = None
    assert not any(r["id"] == x["id"] for x in records), rid
    records.append(r)
    return r


# --- the official file must be reproduced (not copied into the output) -------------------------
with open(OFFICIAL, "rb") as fh:
    official = json.loads(fh.read().decode("utf-8"))["english"]
assert len(official) == 24
for ent_hex, mnem, seed_hex, _ in official:
    ent = bytes.fromhex(ent_hex)
    assert bip39.entropy_to_mnemonic(ent) == mnem
    assert bip39.mnemonic_to_entropy(mnem) == ent
    assert derive.mnemonic_to_master_seed(mnem, "TREZOR").hex() == seed_hex

# --- entropy -> mnemonic ------------------------------------------------------------------------
mn = {}
for n in (16, 20, 24, 28, 32):
    ent = hashlib.sha256(b"bip39-extra-%d" % n).digest()[:n]
    mn[n] = bip39.entropy_to_mnemonic(ent)
    add(f"to-mnemonic-{n}", "to_mnemonic", input=ent)
add("to-mnemonic-ff32", "to_mnemonic", input=b"\xff" * 32)
add("to-mnemonic-80-16", "to_mnemonic", input=b"\x80" + b"\x00" * 15)
add("to-mnemonic-01-28", "to_mnemonic", input=b"\x00" * 27 + b"\x01")
for n in (0, 1, 15, 17, 19, 31, 33, 64):
    add(f"to-mnemonic-len-{n}", "to_mnemonic", input=b"\x5a" * n)

# --- mnemonic -> entropy: positive --------------------------------------------------------------
for n, m in mn.items():
    add(f"to-entropy-{n}", "to_entropy", input=m)
m12 = mn[16]
w12 = m12.split(" ")
add("to-entropy-ideographic-space", "to_entropy", input="　".join(w12))
add("to-entropy-nbsp", "to_entropy", input=" ".join(w12))
add("to-entropy-tab-newline", "to_entropy", input="\t\n".join(w12))
add("to-entropy-crlf-vt-ff", "to_entropy", input="\r\n\x0b\x0c".join(w12))
add("to-entropy-x1c-x1f", "to_entropy", input="\x1c\x1d\x1e\x1f".join(w12))
add("to-entropy-nel", "to_entropy", input="\x85".join(w12))
add("to-entropy-line-sep", "to_entropy", input="  ".join(w12))
add("to-entropy-en-space-narrow-nbsp", "to_entropy", input="  ".join(w12))
add("to-entropy-ogham-space", "to_entropy", input=" ".join(w12))
add("to-entropy-leading-trailing", "to_entropy", input="  \t" + m12 + " \n ")
add("to-entropy-double-spaces", "to_entropy", input="  ".join(w12))
add("to-entropy-fullwidth-letters", "to_entropy",
    input=" ".join("".join(chr(ord(c) - 0x61 + 0xFF41) for c in w) for w in w12))
add("to-entropy-official-0", "to_entropy", input=official[0][1])
# --- mnemonic -> entropy: negative --------------------------------------------------------------
add("to-entropy-empty", "to_entropy", input="")
add("to-entropy-spaces-only", "to_entropy", input="   \t ")
add("to-entropy-11-words", "to_entropy", input=" ".join(w12[:11]))
add("to-entropy-13-words", "to_entropy", input=" ".join(w12 + w12[:1]))
add("to-entropy-25-words", "to_entropy", input=mn[32] + " abandon")
add("to-entropy-3-words", "to_entropy", input="abandon ability able")
add("to-entropy-11-unknown", "to_entropy", input=" ".join(["zzzz"] * 11))
add("to-entropy-unknown-word", "to_entropy", input=" ".join(w12[:11] + ["zzzz"]))
add("to-entropy-uppercase-word", "to_entropy", input=" ".join([w12[0].upper()] + w12[1:]))
add("to-entropy-capitalized-word", "to_entropy",
    input=" ".join([w12[0].capitalize()] + w12[1:]))
add("to-entropy-accented-word", "to_entropy", input=" ".join(["abandoń"] + ["abandon"] * 10
                                                              + ["about"]))
add("to-entropy-trailing-punct", "to_entropy", input=m12 + ".")
add("to-entropy-zero-width-space", "to_entropy", input="​".join(w12))
add("to-entropy-mongolian-vs", "to_entropy", input="᠎".join(w12))
add("to-entropy-checksum-12", "to_entropy", input=" ".join(["abandon"] * 12))
add("to-entropy-checksum-15", "to_entropy", input=" ".join(["abandon"] * 15))
add("to-entropy-checksum-18", "to_entropy", input=" ".join(["abandon"] * 18))
add("to-entropy-checksum-21", "to_entropy", input=" ".join(["abandon"] * 21))
add("to-entropy-checksum-24", "to_entropy", input=" ".join(["abandon"] * 24))
add("to-entropy-checksum-last-word", "to_entropy",
    input=" ".join(w12[:11] + ["zoo" if w12[11] != "zoo" else "abandon"]))
add("to-entropy-unknown-before-checksum", "to_entropy", input=" ".join(["abandon"] * 11 + ["xyz"]))

# --- generate_mnemonic --------------------------------------------------------------------------
for n in (12, 15, 18, 21, 24):
    add(f"generate-{n}", "generate", words=n)
for n in (0, 1, 11, 13, 25, 48):
    add(f"generate-bad-{n}", "generate", words=n)

# --- mnemonic_to_master_seed --------------------------------------------------------------------
o0 = official[0][1]
add("seed-official-0-empty", "master_seed", input=o0, passphrase="")
add("seed-official-0-trezor", "master_seed", input=o0, passphrase="TREZOR")
add("seed-official-23-trezor", "master_seed", input=official[23][1], passphrase="TREZOR")
add("seed-passphrase-nfc", "master_seed", input=m12, passphrase="café")
add("seed-passphrase-nfd", "master_seed", input=m12, passphrase="café")
add("seed-passphrase-fullwidth", "master_seed", input=o0, passphrase="ＴＲＥＺＯＲ")
add("seed-passphrase-cyrillic", "master_seed", input=m12, passphrase="пароль")
add("seed-passphrase-spaces", "master_seed", input=m12, passphrase="  ")
add("seed-not-a-mnemonic", "master_seed", input="foo bar", passphrase="")
add("seed-bad-checksum", "master_seed", input=" ".join(["abandon"] * 12), passphrase="")
add("seed-ideographic-space", "master_seed", input="　".join(w12), passphrase="")
add("seed-single-space", "master_seed", input=" ".join(w12), passphrase="")
add("seed-double-spaces", "master_seed", input="  ".join(w12), passphrase="")
add("seed-leading-space", "master_seed", input=" " + m12, passphrase="")
add("seed-fullwidth-letters", "master_seed",
    input=" ".join("".join(chr(ord(c) - 0x61 + 0xFF41) for c in w) for w in w12), passphrase="")
add("seed-ligature", "master_seed", input="ﬁsh", passphrase="")
add("seed-empty", "master_seed", input="", passphrase="")
add("seed-spaces", "master_seed", input="   ", passphrase="TREZOR")
add("seed-tab-newline", "master_seed", input="\t\n", passphrase="")
add("seed-x1c-x1f", "master_seed", input="\x1c\x1d\x1e\x1f", passphrase="")
add("seed-ideographic-only", "master_seed", input="　 ", passphrase="")
add("seed-zero-width-only", "master_seed", input="​", passphrase="")

# Cross-checks of Python (no expectation is imposed on the records themselves).
by = {r["id"]: r for r in records}
assert by["seed-passphrase-nfc"]["output"] == by["seed-passphrase-nfd"]["output"]
assert by["seed-passphrase-fullwidth"]["output"] == by["seed-official-0-trezor"]["output"]
assert by["seed-official-0-trezor"]["output"] == official[0][2]
assert by["seed-ideographic-space"]["output"] == by["seed-single-space"]["output"]

space = [c for c in range(0x110000) if chr(c).isspace()]
records.append(dict(id="py-isspace", op="py_isspace", input=None, passphrase=None, words=None,
                    expect="ok", error=None, output=",".join("%x" % c for c in space)))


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

ok = sum(r["expect"] == "ok" for r in records)
print(f"Python {sys.version.split()[0]}, unicodedata {unicodedata.unidata_version}")
print(f"{len(records)} records: {ok} ok, {len(records) - ok} error -> {OUT}")
for r in records:
    if r["expect"] == "error":
        print(f"  {r['id']}: {r['error']}")
