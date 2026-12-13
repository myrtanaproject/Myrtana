"""Generator of vectors/hpke_vectors.json (stage 3.7 of the Rust port, task 193).

Run:  python -B gen_hpke_vectors.py <crypto\\v2 directory> <vectors-rfc.md> <vectors-init-stdlib.md> <output>
The modules of crypto\\v2 (hpke.py, derive.py, ed25519_strict.py) are imported unchanged; nothing is
written next to them (-B, PYTHONDONTWRITEBYTECODE=1).

The cases are the inputs of the Python HPKE tests (test_epoch.HpkeSelf, test_b2_35f, test_b2_35g,
test_memory_hygiene.HpkeTests / test_t132_memory.HpkeTests), with random keys of those tests replaced
by fixed ones, plus edge cases of the same functions (lengths, small-order points, non-canonical
u, export length bounds, a long info). Every output and every rejection is what hpke.py returns or
raises; nothing is asserted about the expected outcome except the published RFC 9180 A.2.1 values
and docs\\vectors-init-stdlib.md (the generator stops if Python disagrees with them).

Format: a JSON array of flat objects, one field per line, fields always in FIELDS order. Bytes are
lower-case hex ("" = empty), absent values are null, exp_len is an integer. `error` is
"<exception class>: <message>" of the first exception Python raised.
"""
import hashlib
import re
import sys

sys.path.insert(0, sys.argv[1])

import ed25519_strict as ed  # noqa: E402
import hpke  # noqa: E402

RFC_MD, INIT_MD, OUT = sys.argv[2], sys.argv[3], sys.argv[4]

FIELDS = ["id", "source", "op", "sk_r", "pk_r", "sk_e", "enc", "info", "exp_ctx", "exp_len",
          "expect", "error", "out_pk", "out_enc", "out_export", "exporter_secret", "shared_secret",
          "key_schedule_context", "secret", "key", "base_nonce"]
MID = ["shared_secret", "key_schedule_context", "secret", "key", "base_nonce"]

records = []


def err(e):
    return f"{type(e).__name__}: {e}"


def rec(**kw):
    r = {f: None for f in FIELDS}
    for k, v in kw.items():
        assert k in r, k
        r[k] = bytes(v).hex() if isinstance(v, (bytes, bytearray)) else v
    assert not any(x["id"] == r["id"] for x in records), r["id"]
    records.append(r)
    return r


def public(id_, source, sk):
    try:
        pk = hpke.public_from_private(sk)
    except Exception as e:  # noqa: BLE001 - every rejection is recorded as it is
        return rec(id=id_, source=source, op="public", sk_r=sk, expect="reject", error=err(e))
    return rec(id=id_, source=source, op="public", sk_r=sk, expect="accept", out_pk=pk)


def sender(id_, source, pk_r, info, sk_e, ctx=b"", length=32):
    r = rec(id=id_, source=source, op="sender", pk_r=pk_r, sk_e=sk_e, info=info, exp_ctx=ctx,
            exp_len=length, expect="accept")
    try:
        enc, c = hpke.setup_base_s(pk_r, info, sk_e)
        r["out_enc"] = enc.hex()
        r["exporter_secret"] = c._exporter_secret.hex()
        r["out_export"] = c.export(ctx, length).hex()
    except Exception as e:  # noqa: BLE001
        r["expect"], r["error"] = "reject", err(e)
    return r


def receiver(id_, source, enc, sk_r, info, ctx=b"", length=32):
    r = rec(id=id_, source=source, op="receiver", enc=enc, sk_r=sk_r, info=info, exp_ctx=ctx,
            exp_len=length, expect="accept")
    try:
        c = hpke.setup_base_r(enc, sk_r, info)
        mid = hpke._test_key_schedule(enc, sk_r, info)
        assert mid["exporter_secret"] == c._exporter_secret
        r["exporter_secret"] = c._exporter_secret.hex()
        for name in MID:
            r[name] = mid[name].hex()
        r["out_export"] = c.export(ctx, length).hex()
    except Exception as e:  # noqa: BLE001
        r["expect"], r["error"] = "reject", err(e)
    return r


def both(id_, source, sk_r, info, sk_e, ctx=b"", length=32):
    """Sender to public_from_private(sk_r), then the receiver of the produced enc."""
    s = sender(id_ + "-s", source, hpke.public_from_private(sk_r), info, sk_e, ctx, length)
    rv = receiver(id_ + "-r", source, bytes.fromhex(s["out_enc"]), sk_r, info, ctx, length)
    return s, rv


h = bytes.fromhex
SRC_EPOCH = "test_epoch.HpkeSelf"
SRC_35F = "test_b2_35f.InvalidEncDropped"
SRC_35G = "test_b2_35g"
SRC_MEM = "test_memory_hygiene.HpkeTests, test_t132_memory.HpkeTests"
SRC_EDGE = "hpke.py (edge case, no Python test)"

# ---- RFC 9180 A.2.1 (test_epoch.HpkeSelf.test_rfc9180_a2_1_vectors), from vectors-rfc.md
text = open(RFC_MD, encoding="utf-8").read().split("\n")
start = [i for i, line in enumerate(text) if line.startswith("## RFC 9180")]
assert len(start) == 1
v, exports = {}, []
for line in text[start[0] + 1:]:
    if line.startswith("## "):
        break
    m = re.fullmatch(r"- context: '([0-9a-f]*)', L: (\d+), value: ([0-9a-f]+)", line)
    if m:
        exports.append((h(m.group(1)), int(m.group(2)), m.group(3)))
        continue
    m = re.fullmatch(r"- (\w+)(?: \([^)]*\))?: (.*)", line)
    if m:
        v[m.group(1)] = m.group(2)
assert (int(v["mode"]), int(v["kem_id"]), int(v["kdf_id"]), int(v["aead_id"])) == \
    (hpke.MODE_BASE, hpke.KEM_ID, hpke.KDF_ID, hpke.AEAD_ID)
assert len(exports) == 3
src = SRC_EPOCH + ".test_rfc9180_a2_1_vectors"
assert public("rfc9180-a21-pkEm", src, h(v["skEm"]))["out_pk"] == v["pkEm"]
assert public("rfc9180-a21-pkRm", src, h(v["skRm"]))["out_pk"] == v["pkRm"]
for n, (ctx, length, value) in enumerate(exports):
    s = sender(f"rfc9180-a21-export{n}-s", src, h(v["pkRm"]), h(v["info"]), h(v["skEm"]), ctx, length)
    r = receiver(f"rfc9180-a21-export{n}-r", src, h(v["enc"]), h(v["skRm"]), h(v["info"]), ctx, length)
    assert s["out_enc"] == v["enc"] and s["out_export"] == value and r["out_export"] == value
    assert s["exporter_secret"] == r["exporter_secret"] == v["exporter_secret"]
    for name in MID:
        assert r[name] == v[name], name

# ---- test_epoch.HpkeSelf: round trip and binding (os.urandom keys replaced by fixed keys)
SK_SELF = hashlib.sha256(b"myrtana-193-hpke-self-recipient").digest()
SKE_SELF = hashlib.sha256(b"myrtana-193-hpke-self-ephemeral").digest()
s, r = both("self-roundtrip", SRC_EPOCH + ".test_sender_and_receiver_export_same_root",
            SK_SELF, b"info", SKE_SELF, b"x", 32)
assert s["out_export"] == r["out_export"]
src = SRC_EPOCH + ".test_info_and_label_bind_the_export"
s, _ = both("bind-base", src, SK_SELF, b"info", SKE_SELF, b"myrtana-v2-epoch-root", 32)
o = receiver("bind-other-info-r", src, h(s["out_enc"]), SK_SELF, b"other", b"myrtana-v2-epoch-root", 32)
lab = sender("bind-other-label-s", src, hpke.public_from_private(SK_SELF), b"info", SKE_SELF,
             b"other-label", 32)
assert o["out_export"] != s["out_export"] and lab["out_export"] != s["out_export"]

# ---- test_b2_35g: public keys and the end-to-end init vector
src = SRC_35G + ".StdlibHpke.test_x25519_matches_project_public_keys"
public("35g-pub-a32", src, b"a" * 32)
public("35g-pub-sha256-35g", src, hashlib.sha256(b"35g").digest())
src = SRC_35G + ".InitVectorStdlib.test_init_chain_matches_protocol"
IK_A = ed.public_from_seed(hashlib.sha256(b"myrtana-test-proto-A").digest())
IK_B = ed.public_from_seed(hashlib.sha256(b"myrtana-test-proto-B").digest())
sk_b = hashlib.sha256(b"myrtana-35g-bob-prekey").digest()
sk_e = hashlib.sha256(b"myrtana-35g-sender-eph").digest()
info = b"myrtana-v2-epoch-init" + IK_A + IK_B + bytes(range(16)) + b"\x01\x02\x03\x04"
s, r = both("35g-init", src, sk_b, info, sk_e, b"myrtana-v2-epoch-root", 32)
doc = open(INIT_MD, encoding="utf-8").read()
assert s["out_enc"] in doc and s["out_export"] in doc and r["out_export"] == s["out_export"]

# ---- test_memory_hygiene / test_t132_memory: HpkeTests
src = SRC_MEM
public("mem-pub-1..32", src, bytes(range(1, 33)))
public("mem-pub-07x32", src, bytes([7]) * 32)
public("mem-check-private-31", src, bytes(31))
sender("mem-setup-s", src, hpke.public_from_private(bytes([7]) * 32), b"info", bytes(range(1, 33)))

# ---- test_b2_35f: invalid enc at the recipient (setup_base_r(enc, priv, b"x"))
SK_35F = hashlib.sha256(b"myrtana-193-35f-prekey").digest()
receiver("35f-zero-enc", SRC_35F + ".test_zero_enc_dropped_as_bad_mac_silently", bytes(32), SK_35F, b"x")
receiver("35f-one-enc", SRC_35F + ".test_small_order_enc_dropped_as_bad_mac",
         (1).to_bytes(32, "little"), SK_35F, b"x")
both("35f-valid-after-drop", SRC_35F + ".test_prekey_not_consumed_then_valid_envelope_accepted",
     SK_35F, b"x", hashlib.sha256(b"myrtana-193-35f-eph").digest())

# ---- edge cases of hpke.py (no Python test; Python's own behaviour is recorded)
P = 2 ** 255 - 19
SMALL = {
    "u0": 0, "u1": 1,
    "u-order8a": 325606250916557431795983626356110631294008115727848805560023387167927233504,
    "u-order8b": 39382357235489614581723060781553021112529911719440698176882885853963445705823,
    "u-p-1": P - 1, "u-p": P, "u-p+1": P + 1,
}
for name, u in SMALL.items():
    enc = u.to_bytes(32, "little")
    receiver(f"small-{name}-r", SRC_EDGE, enc, SK_35F, b"x")
    sender(f"small-{name}-s", SRC_EDGE, enc, b"x", SKE_SELF)
    if not enc[31] & 0x80:
        hi = enc[:31] + bytes([enc[31] | 0x80])
        receiver(f"small-{name}-bit255-r", SRC_EDGE, hi, SK_35F, b"x")
# non-canonical but valid u: bit 255 set, and u = p + 2 (same point as u = 2)
pk = hpke.public_from_private(SK_SELF)
nc = sender("noncanon-bit255-s", SRC_EDGE, pk[:31] + bytes([pk[31] | 0x80]), b"info", SKE_SELF)
sender("noncanon-u2-s", SRC_EDGE, (2).to_bytes(32, "little"), b"info", SKE_SELF)
sender("noncanon-u-p+2-s", SRC_EDGE, (P + 2).to_bytes(32, "little"), b"info", SKE_SELF)
enc_s = h(nc["out_enc"])  # the canonical ephemeral public key
receiver("noncanon-enc-bit255-r", SRC_EDGE, enc_s[:31] + bytes([enc_s[31] | 0x80]), SK_SELF, b"info")
receiver("noncanon-enc-u-p+2-r", SRC_EDGE, (P + 2).to_bytes(32, "little"), SK_SELF, b"info")
# private keys that clamping changes
public("pub-zero-sk", SRC_EDGE, bytes(32))
public("pub-ff-sk", SRC_EDGE, b"\xff" * 32)
both("zero-sk-r", SRC_EDGE, bytes(32), b"info", b"\xff" * 32)
# lengths of keys; order of the checks (the public key / enc is checked first)
public("pub-sk-33", SRC_EDGE, bytes(33))
public("pub-sk-0", SRC_EDGE, b"")
sender("len-pk31-s", SRC_EDGE, pk[:31], b"info", SKE_SELF)
sender("len-pk33-s", SRC_EDGE, pk + b"\x00", b"info", SKE_SELF)
sender("len-ske31-s", SRC_EDGE, pk, b"info", SKE_SELF[:31])
sender("len-ske0-s", SRC_EDGE, pk, b"info", b"")
sender("len-both-s", SRC_EDGE, pk[:31], b"info", SKE_SELF[:31])
sender("len-small-pk-bad-ske-s", SRC_EDGE, bytes(32), b"info", SKE_SELF[:31])
receiver("len-enc31-r", SRC_EDGE, pk[:31], SK_SELF, b"info")
receiver("len-enc0-r", SRC_EDGE, b"", SK_SELF, b"info")
receiver("len-skr33-r", SRC_EDGE, pk, SK_SELF + b"\x00", b"info")
receiver("len-both-r", SRC_EDGE, pk[:31], SK_SELF[:31], b"info")
receiver("len-small-enc-bad-skr-r", SRC_EDGE, bytes(32), SK_SELF[:31], b"info")
# export length bounds and contexts; info lengths
for length in (1, 32, 255, 8160, 0, 8161, 65535, 65536):
    both(f"export-len{length}", SRC_EDGE, SK_SELF, b"info", SKE_SELF, b"ctx", length)
both("info-empty", SRC_EDGE, SK_SELF, b"", SKE_SELF, b"", 32)
both("info-65531", SRC_EDGE, SK_SELF, bytes(i % 251 for i in range(65531)), SKE_SELF, b"c", 32)
both("ctx-1000", SRC_EDGE, SK_SELF, b"info", SKE_SELF, bytes(i % 7 for i in range(1000)), 64)


def render(r):
    lines = []
    for f in FIELDS:
        val = r[f]
        if val is None:
            s = "null"
        elif isinstance(val, int):
            s = str(val)
        else:
            assert '"' not in val and "\\" not in val, val
            s = f'"{val}"'
        lines.append(f'    "{f}": {s}')
    return "  {\n" + ",\n".join(lines) + "\n  }"


with open(OUT, "w", encoding="ascii", newline="\n") as f:
    f.write("[\n" + ",\n".join(render(r) for r in records) + "\n]\n")

acc = sum(r["expect"] == "accept" for r in records)
print(f"{len(records)} records: {acc} accept, {len(records) - acc} reject -> {OUT}")
for r in records:
    if r["expect"] == "reject":
        print(f"  {r['id']}: {r['error']}")
