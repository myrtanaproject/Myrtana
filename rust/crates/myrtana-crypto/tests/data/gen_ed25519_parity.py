"""Generator of tests/data/ed25519_parity.txt (stage 3.6 of the Rust port, task 191).

Run with the crypto\\v2 directory on sys.path (argv[1]); writes argv[2]:
    python -B gen_ed25519_parity.py <...>\\crypto\\v2 ed25519_parity.txt

For every input the verdict of the oracle (`ed25519_strict.check_signature`) and of the production
wrapper (`ed25519_lib.check_signature`, cryptography) is recorded. The generator stops if they
differ: the file holds only cases where Python agrees with itself.

The inputs follow test_ed25519_strict.py, test_ed25519_lib.py and test_verify_oracle.py, plus the
Tor self-signatures of vectors\\ed25519_vectors.inc (ED25519_SELF_SIGNATURES: the public key
signed by its own seed; the message is the public key).

Format (LF, '#' comments, '-' = empty hex):
    check <name> <public> <message> <signature> <reason|ok>
    pub <name> <seed> <public>
    sign <name> <seed> <message> <signature>
"""
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, sys.argv[1])

import ed25519_lib as lib  # noqa: E402
import ed25519_strict as ed  # noqa: E402
from test_ed25519_strict import RFC8032, SMALL_ORDER  # noqa: E402

out = []


def h(b):
    return bytes(b).hex() or "-"


def reason(fn, pub, msg, sig):
    try:
        fn(pub, msg, sig)
    except ed.Ed25519Error as e:
        return e.reason
    return "ok"


def check(name, pub, msg, sig):
    pub, msg, sig = bytes(pub), bytes(msg), bytes(sig)
    want = reason(ed.check_signature, pub, msg, sig)
    got = reason(lib.check_signature, pub, msg, sig)
    assert want == got, (name, want, got)
    assert lib.verify_strict(pub, msg, sig) == (want == "ok"), name
    out.append(f"check {name} {h(pub)} {h(msg)} {h(sig)} {want}")


def pub_line(name, seed):
    p = lib.public_from_seed(seed)
    assert p == ed.public_from_seed(seed), name
    out.append(f"pub {name} {h(seed)} {h(p)}")
    return p


def sign_line(name, seed, msg):
    s = lib.sign(seed, msg)
    assert s == ed.sign(seed, msg), name
    out.append(f"sign {name} {h(seed)} {h(msg)} {h(s)}")
    return s


def c_array(text, name):
    m = re.search(r"\b" + re.escape(name) + r"\[\]\s*=\s*\{(.*?)\};", text, re.S)
    items = []
    for chunk in m.group(1).split(","):
        parts = re.findall(r'"([0-9a-fA-F]*)"', chunk)
        if parts:
            items.append(bytes.fromhex("".join(parts)))
    return items


rfc = [(n, bytes.fromhex(sk), bytes.fromhex(pk), bytes.fromhex(m), bytes.fromhex(s))
       for n, sk, pk, m, s in RFC8032]

out.append("# RFC 8032 7.1 (test_ed25519_strict.RFC8032): accepted, public key and signature")
for n, sk, pk, m, s in rfc:
    tag = n.replace(" ", "_").replace("(", "").replace(")", "")
    check(f"rfc.{tag}", pk, m, s)
    assert pub_line(f"rfc.{tag}", sk) == pk
    assert sign_line(f"rfc.{tag}", sk, m) == s

out.append("# Tor ed25519_vectors.inc: ED25519_SELF_SIGNATURES (message = public key)")
inc = open(os.path.join(sys.argv[1], "vectors", "ed25519_vectors.inc"), encoding="utf-8").read()
seeds = c_array(inc, "ED25519_SECRET_KEYS")
pubs = c_array(inc, "ED25519_PUBLIC_KEYS")
sigs = c_array(inc, "ED25519_SELF_SIGNATURES")
assert len(seeds) == len(pubs) == len(sigs) == 10
for i, (sd, pk, sg) in enumerate(zip(seeds, pubs, sigs)):
    check(f"tor_self.{i}", pk, pk, sg)
    assert pub_line(f"tor.{i}", sd) == pk
    assert sign_line(f"tor_self.{i}", sd, pk) == sg

out.append("# bad lengths (test_bad_lengths)")
_, _, pk0, m0, s0 = rfc[0]
for i, (p, s) in enumerate(((pk0[:31], s0), (pk0 + b"\x00", s0), (pk0, s0[:63]),
                            (pk0, s0 + b"\x00"), (b"", b""))):
    check(f"len.{i}", p, m0, s)

out.append("# S boundary (test_S_boundary, test_S_boundary_agrees, test_S_equal_L_rejected)")
for tag, s in (("0", 0), ("L-1", ed.L - 1), ("L", ed.L), ("L+1", ed.L + 1), ("max", 2**256 - 1)):
    check(f"S.{tag}", pk0, m0, s0[:32] + s.to_bytes(32, "little"))

out.append("# bit flips, altered message, foreign key (test_wrong_message_key_and_bitflips_agree)")
for n, _, pk, m, s in rfc:
    tag = n.replace(" ", "_").replace("(", "").replace(")", "")
    check(f"flip.{tag}.msg", pk, m + b"\x00", s)
    check(f"flip.{tag}.foreign_key", rfc[0][2] if pk != rfc[0][2] else rfc[1][2], m, s)
    for i in range(64):
        for bit in (0x01, 0x80):
            bad = bytearray(s)
            bad[i] ^= bit
            check(f"flip.{tag}.sig{i}.{bit:02x}", pk, m, bad)
    for i in range(32):
        for bit in (0x01, 0x80):
            bad = bytearray(pk)
            bad[i] ^= bit
            check(f"flip.{tag}.key{i}.{bit:02x}", bad, m, s)

out.append("# oracle signatures, altered message, previous key (test_oracle_signatures_accepted...)")
prev = rfc[0][2]
for i in range(32):
    seed = hashlib.sha256(b"myrtana-lib-differential-%d" % i).digest()
    msg = hashlib.sha512(seed).digest()[: i * 3]
    p = pub_line(f"diff.{i}", seed)
    s = sign_line(f"diff.{i}", seed, msg)
    check(f"diff.{i}.ok", p, msg, s)
    check(f"diff.{i}.msg", p, msg + b"x", s)
    check(f"diff.{i}.prev_key", prev, msg, s)
    prev = p

out.append("# mixed-order key (test_mixed_order_key_not_rejected)")
seed = hashlib.sha256(b"myrtana-lib-mixed-order").digest()
a_pt = ed.decode_point(ed.public_from_seed(seed))
torsion = ed.decode_point(bytes.fromhex(
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"))
mixed = ed.encode_point(ed._add(a_pt, torsion))
check("mixed_order", mixed, b"m", ed.sign(seed, b"m"))

out.append("# negative zero (NegativeZero)")
seed7 = bytes([7]) * 32
pub7 = pub_line("seed7", seed7)
sig7 = sign_line("seed7", seed7, b"negative zero")
check("minus_zero.ok", pub7, b"negative zero", sig7)
for y in (1, ed.P - 1):
    enc = (y | (1 << 255)).to_bytes(32, "little")
    check(f"minus_zero.A.y{'1' if y == 1 else 'p-1'}", enc, b"negative zero", sig7)
    check(f"minus_zero.R.y{'1' if y == 1 else 'p-1'}", pub7, b"negative zero", enc + sig7[32:])

out.append("# small-order points as A and as R (CurveConstants.test_small_order_list)")
for i, enc in enumerate(sorted(SMALL_ORDER)):
    e = bytes.fromhex(enc)
    check(f"small.A.{i}", e, m0, s0)
    check(f"small.R.{i}", pk0, m0, e + s0[32:])

out.append("# y = p + k, k = 0..18, both signs (test_decode_rejects_noncanonical_y)")
for k in range(19):
    for sgn in (0, 1):
        enc = ((ed.P + k) | (sgn << 255)).to_bytes(32, "little")
        check(f"ync.A.{k}.{sgn}", enc, m0, s0)
        check(f"ync.R.{k}.{sgn}", pk0, m0, enc + s0[32:])

with open(os.path.join(sys.argv[1], "ed25519_negative_vectors.json"), encoding="ascii") as f:
    neg = json.load(f)
assert len(neg) == 57

with open(sys.argv[2], "w", encoding="ascii", newline="\n") as fh:
    fh.write("# Ed25519 parity corpus (stage 3.6), generated by gen_ed25519_parity.py from "
             "ed25519_strict.py + ed25519_lib.py (cryptography %s)\n" % lib.library_version())
    fh.write("\n".join(out) + "\n")
print(len(out), "lines")
