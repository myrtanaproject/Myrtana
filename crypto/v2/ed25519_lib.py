"""The production strict check of Ed25519: preliminary checks + the library `cryptography`.

Specification: docs\\protocol-v2.md, items 1.7 and 17.4. Our own `ed25519_strict` is the test oracle; the signature is checked by the library `cryptography`
(version 50.0.2), and before its call the wrapper rejects:
  * wrong lengths of the key and the signature;
  * S outside 0 <= S < L;
  * non-canonical encodings of A and R (y >= 2^255 - 19; x = 0 with the sign bit 1);
  * the points A and R not on the curve;
  * the points A and R of small order ([8]P = the neutral element).
Keys of mixed order are not rejected (item 1.7).

The order of the checks and the codes of the reasons are the same as in `ed25519_strict.check_signature`.
The parsing of the points and the check of the small order are taken from `ed25519_strict`: they
work only with public data, so the absence of constant time here is safe.

If the library is unavailable, the check does NOT fall back to the oracle: `Ed25519LibraryUnavailable`
is raised, and no signature is accepted.
"""

import ed25519_strict as ed
from ed25519_strict import Ed25519Error

__all__ = [
    "LIBRARY_VERSION", "Ed25519Error", "Ed25519LibraryUnavailable",
    "precheck", "check_signature", "verify_strict", "check_public_key",
    "library_version", "library_verify_raw", "sign", "public_from_seed",
]

LIBRARY_VERSION = "51.0.0"  # the approved version of `cryptography`


class Ed25519LibraryUnavailable(RuntimeError):
    """The library `cryptography` does not load. This is an error of the environment, not a
    refusal of the signature; the signature is not considered checked in that case."""


_lib = None  # (Ed25519PublicKey, InvalidSignature) after the first load


def _load_library():
    global _lib
    if _lib is None:
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        except Exception as e:  # ImportError, a failure of loading the bindings
            raise Ed25519LibraryUnavailable(f"cryptography: {type(e).__name__}: {e}") from e
        _lib = (Ed25519PublicKey, InvalidSignature)
    return _lib


def library_version() -> str:
    """The version of the installed `cryptography` (for the reports and the version test)."""
    try:
        import cryptography
    except Exception as e:
        raise Ed25519LibraryUnavailable(f"cryptography: {type(e).__name__}: {e}") from e
    return cryptography.__version__


def library_verify_raw(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """A check by the library alone, WITHOUT the preliminary checks. Only for the
    tests and the reports (what the library itself accepts); not to be called in the protocol."""
    key_cls, invalid = _load_library()
    try:
        key_cls.from_public_bytes(bytes(public_key)).verify(bytes(signature), bytes(message))
    except (invalid, ValueError):
        return False
    return True


def check_public_key(public_key: bytes) -> None:
    """A strict check of the public key (length, canonicity, the curve, the order)."""
    ed.check_public_key(public_key)


def precheck(public_key: bytes, signature: bytes) -> None:
    """The checks before the call of the library. Ed25519Error(reason) on a refusal."""
    public_key, signature = bytes(public_key), bytes(signature)
    if len(public_key) != 32 or len(signature) != 64:
        raise Ed25519Error(ed.R_BAD_LENGTH)
    if int.from_bytes(signature[32:], "little") >= ed.L:
        raise Ed25519Error(ed.R_S_RANGE)
    ed.check_public_key(public_key)
    try:
        r_pt = ed._decode(signature[:32], True)
    except ed._DecodeError as e:
        raise Ed25519Error(ed.R_R_NONCANONICAL if e.kind == "noncanonical"
                           else ed.R_R_NOT_ON_CURVE) from None
    if ed.is_small_order(r_pt):
        raise Ed25519Error(ed.R_R_SMALL_ORDER)


def check_signature(public_key: bytes, message: bytes, signature: bytes) -> None:
    """A strict check. None on success; Ed25519Error(reason) on a refusal;
    Ed25519LibraryUnavailable if the library does not load."""
    public_key, message, signature = bytes(public_key), bytes(message), bytes(signature)
    precheck(public_key, signature)
    key_cls, invalid = _load_library()
    try:
        key_cls.from_public_bytes(public_key).verify(signature, message)
    except (invalid, ValueError):
        raise Ed25519Error(ed.R_BAD_SIGNATURE) from None


def _load_signer():
    """The loading of the signing classes of `cryptography`. A failure — Ed25519LibraryUnavailable."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except Exception as e:  # ImportError, a failure of loading the bindings
        raise Ed25519LibraryUnavailable(f"cryptography: {type(e).__name__}: {e}") from e
    return Ed25519PrivateKey


def _seed_view(seed):
    """bytes and bytearray — as they are (the bytearray of the caller is not copied and is erased by it);
    other types — bytes(seed), as before."""
    return seed if isinstance(seed, (bytes, bytearray)) else bytes(seed)


def sign(seed: bytes, message: bytes) -> bytes:
    """The Ed25519 signature (RFC 8032) through `cryptography` — the working path of the signature
    (the working signature goes only through ed25519_lib). The seed — 32 bytes of the
    private key; it is not stored and does not get into the exceptions."""
    # bytes/bytearray — without a bytes() copy (from_private_bytes accepts a bytearray,
    # cryptography 50.0.2); other types are converted, as before
    seed = _seed_view(seed)
    if len(seed) != 32:
        raise ValueError("seed: 32 bytes")
    key_cls = _load_signer()
    return key_cls.from_private_bytes(seed).sign(bytes(message))


def public_from_seed(seed: bytes) -> bytes:
    """The public key of Ed25519 from the seed through `cryptography`."""
    seed = _seed_view(seed)          # bytes/bytearray — without a copy
    if len(seed) != 32:
        raise ValueError("seed: 32 bytes")
    return _load_signer().from_private_bytes(seed).public_key().public_bytes_raw()


def verify_strict(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """True only for a signature that passed the strict check. A refusal of the signature — False.
    The unavailability of the library — the exception Ed25519LibraryUnavailable (not False and
    not True: it is a failure of the environment, it must not be confused with a bad signature)."""
    try:
        check_signature(public_key, message, signature)
    except Ed25519Error:
        return False
    return True
