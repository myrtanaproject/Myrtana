"""Subpackage 35g: the end-to-end init vector (stdlib) and the contact floor.

1. An independent implementation on the standard library (hashlib, hmac): X25519 per RFC 7748 and
   HPKE base mode per RFC 9180 (DHKEM X25519 + HKDF-SHA256 + ChaCha20Poly1305, only the KEM and
   export). Verified: (a) against RFC 9180 A.2.1 from docs\\vectors-rfc.md; (b) the end-to-end init
   (info → epoch_root → CK_0) matches the protocol implementation in crypto\\v2.
2. End-to-end floor test: after receiving an init, time_floor holds the contact's floor (the IK
   of the sender) and the own floor (the IK of the recipient, Bob). Both equal the system time of receipt.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_35g -v
"""

import hashlib
import hmac
import os
import re
import unittest

import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)

import epoch
import hpke
from test_epoch import EpochBase
from test_protocol_a import IK_A, IK_B, T0

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "..", "..", "docs", "vectors-rfc.md")

P = 2 ** 255 - 19
A24 = 121665
BASE_U = (9).to_bytes(32, "little")
EPOCH_ID = bytes(range(16))
KEY_ID = b"\x01\x02\x03\x04"

KEM_SUITE = b"KEM" + (0x0020).to_bytes(2, "big")
SUITE = (b"HPKE" + (0x0020).to_bytes(2, "big") + (0x0001).to_bytes(2, "big")
         + (0x0003).to_bytes(2, "big"))


# ----------------------------------------------------------- stdlib: X25519 (RFC 7748)
def x25519(k_bytes: bytes, u_bytes: bytes) -> bytes:
    k = bytearray(k_bytes)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(bytes(k), "little")
    x1 = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = pow(da + cb, 2, P)
        z3 = x1 * pow(da - cb, 2, P) % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    out = x2 * pow(z2, P - 2, P) % P
    return out.to_bytes(32, "little")


# ----------------------------------------------------------- stdlib: HKDF and HPKE (RFC 9180 §5.1)
def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def labeled_extract(salt: bytes, label: bytes, ikm: bytes, suite: bytes) -> bytes:
    return hkdf_extract(salt, b"HPKE-v1" + suite + label + ikm)


def labeled_expand(prk: bytes, label: bytes, info: bytes, length: int, suite: bytes) -> bytes:
    return hkdf_expand(prk, length.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info, length)


def hpke_base_seal_side(pk_r: bytes, info: bytes, sk_e: bytes):
    """Sender, mode_base. Returns (enc, shared_secret, key, base_nonce, exporter_secret)."""
    enc = x25519(sk_e, BASE_U)
    dh = x25519(sk_e, pk_r)
    eae_prk = labeled_extract(b"", b"eae_prk", dh, KEM_SUITE)
    shared = labeled_expand(eae_prk, b"shared_secret", enc + pk_r, 32, KEM_SUITE)
    psk_id_hash = labeled_extract(b"", b"psk_id_hash", b"", SUITE)
    info_hash = labeled_extract(b"", b"info_hash", info, SUITE)
    ksc = b"\x00" + psk_id_hash + info_hash
    secret = labeled_extract(shared, b"secret", b"", SUITE)
    key = labeled_expand(secret, b"key", ksc, 32, SUITE)
    base_nonce = labeled_expand(secret, b"base_nonce", ksc, 12, SUITE)
    exporter_secret = labeled_expand(secret, b"exp", ksc, 32, SUITE)
    return enc, shared, key, base_nonce, exporter_secret


def hpke_export(exporter_secret: bytes, context: bytes, length: int) -> bytes:
    return labeled_expand(exporter_secret, b"sec", context, length, SUITE)


_A21_NEEDED = {"info", "skEm", "pkRm", "enc", "shared_secret", "key", "base_nonce", "exporter_secret"}


def _rfc_a21_fields():
    """RFC 9180 A.2.1 fields from docs\\vectors-rfc.md (the same format as in test_epoch)."""
    with open(VECTORS, encoding="utf-8") as f:
        lines = f.read().split("\n")
    start = [i for i, line in enumerate(lines) if line.startswith("## RFC 9180, appendix A.2.1")]
    assert len(start) == 1, "section A.2.1 not found unambiguously"
    fields = {}
    for line in lines[start[0] + 1:]:
        if line.startswith("## "):
            break
        m = re.fullmatch(r"- (\w+): ([0-9a-f]+)", line)
        if m and m.group(1) in _A21_NEEDED and len(m.group(2)) % 2 == 0:
            fields.setdefault(m.group(1), bytes.fromhex(m.group(2)))
    return fields


class StdlibHpke(unittest.TestCase):
    def test_x25519_matches_project_public_keys(self):
        for seed in (b"a" * 32, hashlib.sha256(b"35g").digest()):
            self.assertEqual(x25519(seed, BASE_U), hpke.public_from_private(seed))

    def test_rfc9180_a21_sender_side(self):
        v = _rfc_a21_fields()
        info = v.get("info")
        self.assertIsNotNone(info, "docs\\vectors-rfc.md has no info field for A.2.1")
        enc, shared, key, nonce, exp = hpke_base_seal_side(v["pkRm"], info, v["skEm"])
        self.assertEqual(enc, v["enc"])
        self.assertEqual(shared, v["shared_secret"])
        self.assertEqual(key, v["key"])
        self.assertEqual(nonce, v["base_nonce"])
        self.assertEqual(exp, v["exporter_secret"])


class InitVectorStdlib(unittest.TestCase):
    """End-to-end init: info → enc → epoch_root → CK_0; stdlib against the protocol implementation."""

    def setUp(self):
        self.sk_b = hashlib.sha256(b"myrtana-35g-bob-prekey").digest()
        self.sk_e = hashlib.sha256(b"myrtana-35g-sender-eph").digest()
        self.info = b"myrtana-v2-epoch-init" + IK_A + IK_B + EPOCH_ID + KEY_ID

    def test_init_chain_matches_protocol(self):
        pk_b = x25519(self.sk_b, BASE_U)
        enc, shared, key, nonce, exp = hpke_base_seal_side(pk_b, self.info, self.sk_e)
        root = hpke_export(exp, b"myrtana-v2-epoch-root", 32)
        ck0 = hkdf_extract(EPOCH_ID, root)                    # CK_0 = HKDF-Extract(epoch_id, root)

        enc_p, ctx_p = hpke.setup_base_s(hpke.public_from_private(self.sk_b), self.info, self.sk_e)
        root_p = ctx_p.export(epoch.LABEL_EPOCH_ROOT, 32)
        ck0_p = epoch.chain_init(EPOCH_ID, root_p)

        self.assertEqual(enc, enc_p)
        self.assertEqual(root, root_p)
        self.assertEqual(ck0, ck0_p)

    def test_vector_document_matches_computed_values(self):
        """docs\\vectors-init-stdlib.md contains exactly these values."""
        pk_b = x25519(self.sk_b, BASE_U)
        enc, _, _, _, exp = hpke_base_seal_side(pk_b, self.info, self.sk_e)
        root = hpke_export(exp, b"myrtana-v2-epoch-root", 32)
        ck0 = hkdf_extract(EPOCH_ID, root)
        with open(os.path.join(HERE, "..", "..", "docs", "vectors-init-stdlib.md"),
                  encoding="utf-8") as f:
            doc = f.read()
        for value in (enc, root, ck0):
            self.assertIn(value.hex(), doc)

    def test_wrong_key_id_changes_chain(self):
        """info includes KEY_ID: a different KEY_ID gives a different root (binding to the prekey)."""
        pk_b = x25519(self.sk_b, BASE_U)
        _, _, _, _, exp1 = hpke_base_seal_side(pk_b, self.info, self.sk_e)
        other = b"myrtana-v2-epoch-init" + IK_A + IK_B + EPOCH_ID + b"\x09\x09\x09\x09"
        _, _, _, _, exp2 = hpke_base_seal_side(pk_b, other, self.sk_e)
        self.assertNotEqual(hpke_export(exp1, b"myrtana-v2-epoch-root", 32),
                            hpke_export(exp2, b"myrtana-v2-epoch-root", 32))


class FloorEndToEnd(EpochBase):
    """after receiving an init, the contact floor and the own floor are recorded in time_floor."""

    def test_floor_rows_after_init(self):
        d = self.init(b"hello")
        self.assertEqual(d.action.name, "ACCEPT")
        rows = dict(self.store.protocol_a_db().execute(
            "SELECT contact_id, max_observed_ms FROM time_floor").fetchall())
        self.assertIn(IK_A, rows)             # contact floor (sender of the init)
        self.assertIn(IK_B, rows)             # own floor of the recipient (Bob)
        self.assertEqual(rows[IK_A], T0)
        self.assertEqual(rows[IK_B], T0)


if __name__ == "__main__":
    unittest.main()
