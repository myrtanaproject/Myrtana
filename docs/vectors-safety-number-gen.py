"""Safety Number vectors (protocol-v2.md, section 10). The generator is separate from the project.

Two independent ways of PBKDF2-HMAC-SHA512: OpenSSL CLI (openssl kdf) and hashlib.
The mapping DK -> 60 digits is written here again following steps 4–7 of section 10 (not taken from safety_number.py).
If the two ways diverge, the script stops.
"""
import hashlib
import json
import subprocess
import sys

SALT = b"MyrtanaFingerprint"  # 18 bytes of ASCII
ITER = 5200
OUT = sys.argv[1]


def ik(label: str) -> bytes:
    return hashlib.sha256(label.encode("ascii")).digest()


def flip(b: bytes, index: int, mask: int) -> bytes:
    arr = bytearray(b)
    arr[index] ^= mask
    return bytes(arr)


def sorted_pair(a: bytes, b: bytes):
    # bytewise lexicographic comparison (this is how bytes compare in Python)
    return (a, b) if a <= b else (b, a)


def pbkdf2_hashlib(p: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha512", p, SALT, ITER, dklen=60)


def pbkdf2_openssl(p: bytes) -> bytes:
    cmd = ["openssl", "kdf", "-keylen", "60", "-kdfopt", "digest:SHA512",
           "-kdfopt", "hexpass:" + p.hex(), "-kdfopt", "hexsalt:" + SALT.hex(),
           "-kdfopt", "iter:%d" % ITER, "PBKDF2"]
    out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    hex_text = out.strip().replace(":", "")
    dk = bytes.fromhex(hex_text)
    if len(dk) != 60:
        raise SystemExit("openssl returned %d bytes instead of 60" % len(dk))
    return dk


def dk_to_digits(dk: bytes) -> str:
    # steps 4–7 of section 10, written separately from the project
    parts = []
    for i in range(12):
        b0, b1, b2, b3, b4 = dk[5 * i: 5 * i + 5]
        val = (b0 << 32) | (b1 << 24) | (b2 << 16) | (b3 << 8) | b4
        parts.append("%05d" % (val % 100000))
    return "".join(parts)


base = ik("myrtana-sn-base")
cases = [
    ("pair-1", ik("myrtana-sn-v1-a"), ik("myrtana-sn-v1-b")),
    ("pair-2", ik("myrtana-sn-v2-a"), ik("myrtana-sn-v2-b")),
    ("pair-3", ik("myrtana-sn-v3-a"), ik("myrtana-sn-v3-b")),
    ("pair-4", ik("myrtana-sn-v4-a"), ik("myrtana-sn-v4-b")),
    ("pair-5", ik("myrtana-sn-v5-a"), ik("myrtana-sn-v5-b")),
    ("only-byte0", base, flip(base, 0, 0x01)),
    ("only-byte31", base, flip(base, 31, 0x80)),
    ("equal-keys", base, base),
]

results = []
for name, a, b in cases:
    lo, hi = sorted_pair(a, b)
    p = lo + hi
    d_h = dk_to_digits(pbkdf2_hashlib(p))
    d_o = dk_to_digits(pbkdf2_openssl(p))
    if d_h != d_o:
        raise SystemExit("DISCREPANCY for %s: hashlib=%s openssl=%s" % (name, d_h, d_o))
    # order check: the input in reverse order must give the same string
    lo2, hi2 = sorted_pair(b, a)
    if (lo2 + hi2) != p:
        raise SystemExit("sorting is not symmetric for %s" % name)
    results.append({"name": name, "ik_a": a.hex(), "ik_b": b.hex(),
                    "a_gt_b": a > b, "digits": d_h, "digits_openssl": d_o})

# a separate order check: the same pair in reverse order (pair-1, a_gt_b may be anything)
r1 = next(r for r in results if r["name"] == "pair-1")
results.append({"name": "pair-1-reversed", "ik_a": r1["ik_b"], "ik_b": r1["ik_a"],
                "a_gt_b": not r1["a_gt_b"], "digits": r1["digits"],
                "digits_openssl": r1["digits_openssl"]})

with open(OUT, "w", encoding="utf-8") as f:
    json.dump(results, f, ensure_ascii=False, indent=1)
for r in results:
    print(r["name"], "a_gt_b=%s" % r["a_gt_b"], r["digits"])
print("OK, no discrepancies:", len(results), "vectors")
