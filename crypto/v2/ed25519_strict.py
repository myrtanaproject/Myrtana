"""Strict check of Ed25519 (RFC 8032, PureEdDSA) for Myrtana v2.

Specification: docs\\protocol-v2.md, items 1.7 and 17.4. Beyond RFC 8032 the check
rejects:
  * S outside 0 <= S < L;
  * non-canonical encodings of the points A and R: y >= 2^255 - 19, and also x = 0 with
    the sign bit set;
  * points A and R of small order ([8]P = the neutral element);
  * points not on the curve.
The equation is checked without the cofactor: [S]B = R + [k]A.

Pure Python, only the standard library. This module is the test oracle: the working signature,
the signature check and the public keys from secrets go through `cryptography` (ed25519_lib);
derive uses only expand_seed from here (SHA-512 and the clamping, no scalar multiplication).

WARNING. The arithmetic here is not constant-time. The signature check works only with public
data, for which this is safe. The functions with a secret (`public_from_seed`, `sign`, `expand_seed`) admit a leak
through side channels and are suitable for the tests and for offline key derivation, but not for signing in a working node.
"""

import hashlib

__all__ = [
    "P", "L", "Ed25519Error", "check_signature", "verify_strict",
    "decode_point", "encode_point", "is_small_order",
    "expand_seed", "public_from_seed", "public_from_scalar", "sign",
]

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, P - 2, P)) % P
_SQRT_M1 = pow(2, (P - 1) // 4, P)

# The codes of the reasons of refusal (Ed25519Error.reason).
R_BAD_LENGTH = "bad_length"
R_S_RANGE = "S_not_canonical"
R_A_NONCANONICAL = "A_noncanonical"
R_A_NOT_ON_CURVE = "A_not_on_curve"
R_A_SMALL_ORDER = "A_small_order"
R_R_NONCANONICAL = "R_noncanonical"
R_R_NOT_ON_CURVE = "R_not_on_curve"
R_R_SMALL_ORDER = "R_small_order"
R_BAD_SIGNATURE = "bad_signature"


class Ed25519Error(ValueError):
    """A signature or a key is rejected. `reason` — the code of the reason (for the log and the tests)."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class _DecodeError(ValueError):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind  # "noncanonical" | "not_on_curve"


# ------------------------------------------------------------ point arithmetic
# Extended coordinates (X, Y, Z, T), x = X/Z, y = Y/Z, x*y = T/Z (RFC 8032, 5.1.4).

def _add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * t1 * t2 * _D % P
    d = 2 * z1 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _mul(s: int, pt):
    q = _IDENTITY
    while s > 0:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _neg(pt):
    x, y, z, t = pt
    return ((-x) % P, y, z, (-t) % P)


def _eq(p1, p2) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


def _recover_x(y: int, sign: int):
    """x from y (y is already < P). None — if there is no point with such y on the curve."""
    y2 = y * y % P
    u = (y2 - 1) % P
    v = (_D * y2 + 1) % P
    x2 = u * pow(v, P - 2, P) % P
    if x2 == 0:
        return 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * _SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


_IDENTITY = (0, 1, 1, 0)
_BY = 4 * pow(5, P - 2, P) % P
_BX = _recover_x(_BY, 0)
_B = (_BX, _BY, 1, _BX * _BY % P)


def _decode(data: bytes, strict: bool):
    """The parsing of a 32-byte encoding of a point.

    strict=True — y >= P and the "negative zero" (x = 0, sign bit 1) are rejected.
    strict=False — the behaviour of lenient libraries (y is taken modulo P, the sign bit
    at x = 0 is ignored); it is needed only by the tests to show the difference.
"""
    if len(data) != 32:
        raise _DecodeError("noncanonical")
    n = int.from_bytes(data, "little")
    sign = n >> 255
    y = n & ((1 << 255) - 1)
    if y >= P:
        if strict:
            raise _DecodeError("noncanonical")
        y -= P
    x = _recover_x(y, sign)
    if x is None:
        raise _DecodeError("not_on_curve")
    if x == 0 and sign == 1:
        if strict:
            raise _DecodeError("noncanonical")
    return (x, y, 1, x * y % P)


def decode_point(data: bytes):
    """The strict parsing of the encoding of a point. Ed25519Error on non-canonicity."""
    try:
        return _decode(data, True)
    except _DecodeError as e:
        raise Ed25519Error("point_" + e.kind) from None


def encode_point(pt) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, P - 2, P)
    x, y = x * zi % P, y * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def is_small_order(pt) -> bool:
    """True if [8]P is the neutral element (order 1, 2, 4 or 8)."""
    q = _add(pt, pt)
    q = _add(q, q)
    q = _add(q, q)
    return _eq(q, _IDENTITY)


# ------------------------------------------------------------ strict check

def _hram(r: bytes, a: bytes, msg: bytes) -> int:
    return int.from_bytes(hashlib.sha512(r + a + msg).digest(), "little") % L


def check_signature(public_key: bytes, message: bytes, signature: bytes) -> None:
    """The strict check. Returns None on success, otherwise Ed25519Error(reason).

    The order of the checks is fixed: the lengths, S, A (canonicity, the curve, the order),
    R (the same), the equation.
"""
    public_key, message, signature = bytes(public_key), bytes(message), bytes(signature)
    if len(public_key) != 32 or len(signature) != 64:
        raise Ed25519Error(R_BAD_LENGTH)
    r_bytes, s_bytes = signature[:32], signature[32:]
    s = int.from_bytes(s_bytes, "little")
    if s >= L:
        raise Ed25519Error(R_S_RANGE)
    try:
        a_pt = _decode(public_key, True)
    except _DecodeError as e:
        raise Ed25519Error(R_A_NONCANONICAL if e.kind == "noncanonical" else R_A_NOT_ON_CURVE) from None
    if is_small_order(a_pt):
        raise Ed25519Error(R_A_SMALL_ORDER)
    try:
        r_pt = _decode(r_bytes, True)
    except _DecodeError as e:
        raise Ed25519Error(R_R_NONCANONICAL if e.kind == "noncanonical" else R_R_NOT_ON_CURVE) from None
    if is_small_order(r_pt):
        raise Ed25519Error(R_R_SMALL_ORDER)
    k = _hram(r_bytes, public_key, message)
    # [S]B - [k]A == R
    if not _eq(_add(_mul(s, _B), _neg(_mul(k, a_pt))), r_pt):
        raise Ed25519Error(R_BAD_SIGNATURE)


def verify_strict(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """True only for a signature that passed the strict check. It raises no exceptions
    for any byte inputs."""
    try:
        check_signature(public_key, message, signature)
    except Ed25519Error:
        return False
    return True


def check_public_key(public_key: bytes) -> None:
    """The strict check of a public key separately from the signature (for example, on the import
    of a contact card)."""
    public_key = bytes(public_key)
    if len(public_key) != 32:
        raise Ed25519Error(R_BAD_LENGTH)
    try:
        a_pt = _decode(public_key, True)
    except _DecodeError as e:
        raise Ed25519Error(R_A_NONCANONICAL if e.kind == "noncanonical" else R_A_NOT_ON_CURVE) from None
    if is_small_order(a_pt):
        raise Ed25519Error(R_A_SMALL_ORDER)


# ------------------------------------------------------------ keys and signature
# Not constant-time — see the warning at the beginning of the module.

def expand_seed(seed: bytes) -> bytes:
    """h = SHA-512(seed) with the clamping of the first 32 bytes (RFC 8032, 5.1.5).

    The result (64 bytes) — the expanded secret key; it matches the format
    of ED25519-V3 of the Tor network: the scalar (LE) || the prefix for the nonce.
"""
    if len(seed) != 32:
        raise ValueError("seed: 32 bytes")
    h = bytearray(hashlib.sha512(seed).digest())
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    return bytes(h)


def public_from_scalar(scalar32: bytes) -> bytes:
    """The public key = B * scalar (the scalar — 32 bytes LE, already after the clamping)."""
    if len(scalar32) != 32:
        raise ValueError("scalar: 32 bytes")
    return encode_point(_mul(int.from_bytes(scalar32, "little"), _B))


def public_from_seed(seed: bytes) -> bytes:
    return public_from_scalar(expand_seed(seed)[:32])


def sign(seed: bytes, message: bytes) -> bytes:
    """The signature per RFC 8032, 5.1.6. Only for the tests and the offline tools."""
    h = expand_seed(seed)
    a = int.from_bytes(h[:32], "little")
    pub = encode_point(_mul(a, _B))
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % L
    r_bytes = encode_point(_mul(r, _B))
    k = _hram(r_bytes, pub, message)
    s = (r + k * a) % L
    return r_bytes + s.to_bytes(32, "little")
