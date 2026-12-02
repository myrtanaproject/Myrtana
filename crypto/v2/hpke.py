"""HPKE, RFC 9180, Base mode, variant B (section 17.3).

Suite: KEM 0x0020 DHKEM(X25519, HKDF-SHA256), KDF 0x0001 HKDF-SHA256, AEAD 0x0003
ChaCha20-Poly1305 (in suite_id; HPKE AEAD is not applied to messages). Only
`Context.export()` and the KEM are used. There is no HPKE context encryption here.

All formulas follow the text of RFC 9180 (section 4.1 DHKEM, section 5.1 LabeledExtract/Expand,
section 5.1 KeySchedule, section 5.3 Export). RFC 9180 test vectors (A.2.1) and
RFC 8439 (2.8.2) are in `docs\\vectors-rfc.md` and are checked by the tests in
`crypto\\v2\\test_epoch.py`.

Primitives: X25519 from `cryptography`, HKDF-SHA256 from `derive.py` (HMAC-SHA256).
"""

import derive
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

KEM_ID = 0x0020
KDF_ID = 0x0001
AEAD_ID = 0x0003
MODE_BASE = 0x00
NSECRET = 32          # DHKEM(X25519): shared_secret length
NH = 32               # HKDF-SHA256

KEM_SUITE_ID = b"KEM" + KEM_ID.to_bytes(2, "big")
SUITE_ID = b"HPKE" + KEM_ID.to_bytes(2, "big") + KDF_ID.to_bytes(2, "big") + AEAD_ID.to_bytes(2, "big")
_V1 = b"HPKE-v1"


class HpkeError(ValueError):
    """HPKE error: invalid key length, empty DH result, etc."""


def _labeled_extract(salt: bytes, label: bytes, ikm: bytes, suite_id: bytes) -> bytes:
    # RFC 9180 §5.1: LabeledExtract(salt, label, ikm) = Extract(salt, "HPKE-v1" || suite_id || label || ikm)
    return derive.hkdf_extract(salt, _V1 + suite_id + label + ikm)


def _labeled_expand(prk: bytes, label: bytes, info: bytes, length: int, suite_id: bytes) -> bytes:
    # RFC 9180 §5.1: LabeledExpand(prk, label, info, L) = Expand(prk, I2OSP(L,2) || "HPKE-v1" || suite_id || label || info, L)
    labeled_info = length.to_bytes(2, "big") + _V1 + suite_id + label + info
    return derive.hkdf_expand(prk, labeled_info, length)


def _check_public(pk: bytes) -> bytes:
    if not isinstance(pk, (bytes, bytearray)) or len(pk) != 32:
        raise HpkeError("X25519 public key: 32 bytes")
    return bytes(pk)


def _check_private(sk: bytes) -> bytes:
    if not isinstance(sk, (bytes, bytearray)) or len(sk) != 32:
        raise HpkeError("X25519 private key: 32 bytes")
    # without a bytes() copy; X25519PrivateKey.from_private_bytes accepts bytearray
    return sk


def _extract_and_expand(dh: bytes, kem_context: bytes) -> bytes:
    # RFC 9180 §4.1: ExtractAndExpand(dh, kem_context)
    eae_prk = _labeled_extract(b"", b"eae_prk", dh, KEM_SUITE_ID)
    return _labeled_expand(eae_prk, b"shared_secret", kem_context, NSECRET, KEM_SUITE_ID)


def _dh(sk: bytes, pk: bytes) -> bytes:
    try:
        return X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pk))
    except ValueError as e:
        # a DH result from a small-order point (zero) — rejection
        raise HpkeError("DH: invalid point") from e


def public_from_private(sk: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(_check_private(sk)).public_key().public_bytes_raw()


class Context:
    """HPKE Base context. Only the export is taken from it (RFC 9180 §5.3)."""

    def __init__(self, exporter_secret: bytes):
        self._exporter_secret = exporter_secret

    def export(self, exporter_context: bytes, length: int) -> bytes:
        # RFC 9180 §5.3: Export(exporter_context, L) = LabeledExpand(exporter_secret, "sec", exporter_context, L)
        return _labeled_expand(self._exporter_secret, b"sec", exporter_context, length, SUITE_ID)


def _key_schedule_values(shared_secret: bytes, info: bytes) -> tuple[bytes, bytes, bytes]:
    # RFC 9180 §5.1 KeySchedule, mode Base: psk = "", psk_id = ""
    # Returns (key_schedule_context, secret, exporter_secret).
    psk_id_hash = _labeled_extract(b"", b"psk_id_hash", b"", SUITE_ID)
    info_hash = _labeled_extract(b"", b"info_hash", info, SUITE_ID)
    key_schedule_context = bytes([MODE_BASE]) + psk_id_hash + info_hash
    secret = _labeled_extract(shared_secret, b"secret", b"", SUITE_ID)
    exporter_secret = _labeled_expand(secret, b"exp", key_schedule_context, NH, SUITE_ID)
    return key_schedule_context, secret, exporter_secret


def _key_schedule(shared_secret: bytes, info: bytes) -> Context:
    return Context(_key_schedule_values(shared_secret, info)[2])


def _test_key_schedule(enc: bytes, sk_r: bytes, info: bytes) -> dict[str, bytes]:
    """FOR TESTS ONLY: the recipient's intermediate values per RFC 9180 §4.1 and §5.1.

    Relies on the same derivation code as setup_base_r (_dh, _extract_and_expand,
    _key_schedule_values). Additionally derives key (Nk = 32) and base_nonce (Nn = 12),
    which the main path does not compute: HPKE AEAD is not used in the protocol.
    Do not call it in protocol code."""
    enc = _check_public(enc)
    sk_r = _check_private(sk_r)
    shared = _extract_and_expand(_dh(sk_r, enc), enc + public_from_private(sk_r))
    key_schedule_context, secret, exporter_secret = _key_schedule_values(shared, info)
    return {
        "shared_secret": shared,
        "key_schedule_context": key_schedule_context,
        "secret": secret,
        "key": _labeled_expand(secret, b"key", key_schedule_context, 32, SUITE_ID),
        "base_nonce": _labeled_expand(secret, b"base_nonce", key_schedule_context, 12, SUITE_ID),
        "exporter_secret": exporter_secret,
    }


def setup_base_s(pk_r: bytes, info: bytes, sk_e: bytes) -> tuple[bytes, Context]:
    """SetupBaseS: the sender. sk_e is the ephemeral private key (set explicitly for tests).
    Returns (enc, context)."""
    pk_r = _check_public(pk_r)
    sk_e = _check_private(sk_e)
    enc = public_from_private(sk_e)
    dh = _dh(sk_e, pk_r)
    shared = _extract_and_expand(dh, enc + pk_r)
    return enc, _key_schedule(shared, info)


def setup_base_r(enc: bytes, sk_r: bytes, info: bytes) -> Context:
    """SetupBaseR: the recipient (prekey) — sk_r is the private key of the prekey."""
    enc = _check_public(enc)
    sk_r = _check_private(sk_r)
    pk_r = public_from_private(sk_r)
    dh = _dh(sk_r, enc)
    shared = _extract_and_expand(dh, enc + pk_r)
    return _key_schedule(shared, info)
