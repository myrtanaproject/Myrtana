"""Records the behaviour of wire.py / wire_verify.py for the Rust port (stage 3.1/3.2).

Wraps every parse_* / verify_* entry point and ed25519_lib.check_signature, then runs the
Python suites test_wire, test_wire_boundaries_pytest, test_wire_kat, test_wire_verify,
test_b2_pkgE_kat (they must pass) and a deterministic fuzz corpus built with fuzz_wire's
generator. Output: bases.txt, cases.txt, oracle.txt in the directory given as argv[1].

Reproduce (outside the Python project, never inside it): copy wire.py, wire_verify.py,
ed25519_lib.py, ed25519_strict.py, test_wire.py, test_wire_boundaries_pytest.py, test_wire_kat.py,
test_wire_verify.py, test_b2_pkgE_kat.py, fuzz_wire.py and vectors\\errors_0x10_0x14.json from
crypto\\v2 into <dir>\\src, put this script into <dir>, then
  python -B -W ignore <dir>\\gen_wire_corpus.py <out> 200
(used: CPython 3.14.7, cryptography 51.0.0; PYTHONDONTWRITEBYTECODE=1).
"""
import dataclasses
import hashlib
import os
import random
import sys
import unittest

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "src")
sys.path.insert(0, SRC)
os.chdir(SRC)

import ed25519_lib  # noqa: E402
import wire  # noqa: E402
import wire_verify  # noqa: E402

OUT = sys.argv[1]
FUZZ_N = int(sys.argv[2]) if len(sys.argv) > 2 else 120
MAX_INPUT = 8192
MAX_ENC = 1500

CASES = []          # (fn, peer, data, outcome_kind, outcome_text, describe)
ORACLE = {}         # (pk, sha(msg), sig) -> outcome
_depth = [0]
CUR = set()         # oracle keys consulted by the current top-level call
USED = {}           # (fn, peer, data) -> oracle keys


def describe(obj):
    parts = []
    for f in dataclasses.fields(obj):
        v = getattr(obj, f.name)
        if isinstance(v, (bytes, bytearray)):
            # long fields (keys, block, payload, body, header) as SHA-256 to keep the file small
            s = bytes(v).hex() if len(v) <= 64 else "sha256:" + hashlib.sha256(bytes(v)).hexdigest()
        elif isinstance(v, dict):
            s = "{" + ",".join(f"{k}:{(bytes(x).hex() if isinstance(x, (bytes, bytearray)) else x)}"
                               for k, x in sorted(v.items())) + "}"
        else:
            s = str(v)
        parts.append(f"{f.name}={s}")
    return ";".join(parts)


def classify(e):
    if type(e) is wire.ParseError:
        return "parse", str(e)
    if type(e) is wire_verify.SignatureError:
        return "sig", e.reason
    if type(e) is ValueError:
        return "value", str(e)
    return "other", f"{type(e).__name__}: {e}"


def wrap(mod, name):
    orig = getattr(mod, name)

    def w(data, *args):
        top = _depth[0] == 0
        if top:
            CUR.clear()
        _depth[0] += 1
        peer = bytes(args[0]).hex() if args else "-"
        try:
            r = orig(data, *args)
        except Exception as e:
            if top and len(data) <= MAX_INPUT:
                k, t = classify(e)
                CASES.append((name, peer, bytes(data), k, t, ""))
                USED.setdefault((name, peer, bytes(data)), set()).update(CUR)
            raise
        finally:
            _depth[0] -= 1
        if top and len(data) <= MAX_INPUT:
            CASES.append((name, peer, bytes(data), "ok", "", describe(r)))
            USED.setdefault((name, peer, bytes(data)), set()).update(CUR)
        return r
    setattr(mod, name, w)


for n in ["parse_req_bundle", "parse_res_bundle", "parse_ack_bundle", "parse_req_contact",
          "parse_res_contact", "parse_error", "parse_envelope"]:
    wrap(wire, n)
for n in ["verify_req_bundle", "verify_res_bundle", "verify_ack_bundle", "verify_req_contact",
          "verify_res_contact", "verify_error", "verify_envelope"]:
    wrap(wire_verify, n)

_orig_check = ed25519_lib.check_signature


def check_rec(pk, msg, sig):
    key = (bytes(pk).hex(), hashlib.sha256(bytes(msg)).hexdigest(), bytes(sig).hex())
    CUR.add(key)
    try:
        _orig_check(pk, msg, sig)
    except ed25519_lib.Ed25519Error as e:
        prev = ORACLE.setdefault(key, e.reason)
        assert prev == e.reason
        raise
    prev = ORACLE.setdefault(key, "ok")
    assert prev == "ok"


ed25519_lib.check_signature = check_rec

# ---- the Python suites (imported after patching: FIXED_PACKETS binds functions at import)
suite_names = ["test_wire", "test_wire_boundaries_pytest", "test_wire_kat", "test_wire_verify",
               "test_b2_pkgE_kat"]
suite = unittest.defaultTestLoader.loadTestsFromNames(suite_names)
res = unittest.TextTestRunner(stream=open(os.devnull, "w")).run(suite)
assert res.wasSuccessful(), (res.failures, res.errors)
n_suite = len(CASES)

# ---- fuzz corpus (fuzz_wire's generator, seed 180, FUZZ_N inputs per target)
import fuzz_wire  # noqa: E402

valid = fuzz_wire._valid_packets()
for name, _fn, kind, extra, _allowed in fuzz_wire.TARGETS:
    mod, fname = name.split(".")
    fn = getattr(wire if mod == "wire" else wire_verify, fname)
    rng = random.Random(fuzz_wire.SEED)
    for i in range(FUZZ_N):
        data = fuzz_wire._make_input(rng, i, valid, kind)
        args = fuzz_wire._make_extra(rng, extra)
        try:
            fn(data, *args)
        except Exception:
            pass

# ---- bases: every valid packet seen, deduplicated
bases = []
seen = set()
for c in CASES[:n_suite]:
    if c[3] == "ok" and c[2] not in seen:
        seen.add(c[2])
        bases.append(c[2])


def encode(data):
    raw = "r:" + data.hex()
    best = raw
    for bi, b in enumerate(bases):
        if abs(len(b) - len(data)) > len(raw):
            continue
        n = min(len(b), len(data))
        patches = [f"{i}={data[i]:02x}" for i in range(n) if data[i] != b[i]]
        enc = f"b:{bi}:{len(data)}:{','.join(patches)}:{data[n:].hex()}"
        if len(enc) < len(best):
            best = enc
    return best


os.makedirs(OUT, exist_ok=True)
with open(os.path.join(OUT, "bases.txt"), "w", newline="\n") as f:
    for b in bases:
        f.write(b.hex() + "\n")
suite_set = set(CASES[:n_suite])
dedup = []
seen_c = set()
for c in CASES:
    key = (c[0], c[1], c[2])
    if key in seen_c:
        continue
    seen_c.add(key)
    dedup.append(c)
skipped = 0
kept = []
for c in dedup:
    enc = encode(c[2])
    if len(enc) > MAX_ENC and c not in suite_set:
        skipped += 1
        continue
    kept.append((c, enc))
dedup = [c for c, _ in kept]
used = set()
for c in dedup:
    used |= USED.get((c[0], c[1], c[2]), set())
with open(os.path.join(OUT, "cases.txt"), "w", newline="\n") as f:
    for (fn, peer, data, k, t, d), enc in kept:
        assert "\t" not in t and "\n" not in t
        f.write("\t".join([fn, peer, enc, k, t, d]) + "\n")
with open(os.path.join(OUT, "oracle.txt"), "w", newline="\n") as f:
    for (pk, h, sig), o in sorted(ORACLE.items()):
        f.write("\t".join([pk, h, sig, o]) + "\n")
print("fuzz inputs skipped (encoding longer than", MAX_ENC, "chars):", skipped, "oracle used", len(used))

kinds = {}
for c in dedup:
    kinds[(c[0], c[3])] = kinds.get((c[0], c[3]), 0) + 1
print("suite calls", n_suite, "total cases", len(dedup), "bases", len(bases), "oracle", len(ORACLE))
for k in sorted(kinds):
    print(k, kinds[k])
others = [c for c in dedup if c[3] in ("other",)]
print("other exceptions:", len(others))
