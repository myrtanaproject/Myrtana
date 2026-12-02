"""The binary parser of the service packets of Myrtana v2.

Layout: docs\\protocol-v2.md (sections 2–10). The module only parses and assembles the bytes: the signature checks (Ed25519), HPKE, HKDF, the Safety Number, the time windows,
the caches and the cooldowns are not implemented here. For the signature check the module gives the signed data
(signed_*); the cryptographic module computes them.

The standard library, without external dependencies.
"""

from dataclasses import dataclass
from typing import Optional

VER = 0x02
DOMAIN = b"MYRTANA-v2"  # 10 bytes of ASCII

T_DATA_ENVELOPE = 0x00
T_REQ_BUNDLE = 0x01
T_RES_BUNDLE = 0x02
T_ACK_BUNDLE = 0x03
T_REQ_CONTACT = 0x04
T_RES_CONTACT = 0x05
T_ERR_RATE_LIMITED = 0x10
T_ERR_STALE_REQUEST = 0x11
T_ERR_EPOCH_EXCEEDED = 0x12
T_ERR_KEY_LOST = 0x13
T_ERR_EXPIRED = 0x14

IK_LEN = 32
NONCE_LEN = 32
MSG_ID_LEN = 16
EPOCH_ID_LEN = 16
SIG_LEN = 64
KEY_COUNT = 100                     # fixed (17.2)
KEY_ENTRY_LEN = 4 + 32              # KEY_ID (BE) || X25519 public
KEYS_LEN = KEY_COUNT * KEY_ENTRY_LEN  # 3600

ENVELOPE_HEADER_LEN = 77
ENVELOPE_MIN_LEN = ENVELOPE_HEADER_LEN + 16 + SIG_LEN   # 157: payload >= MAC
EPOCH_INIT_MIN_PAYLOAD = 4 + 32 + 16                     # KEY_ID + HPKE encap + MAC

FLAG_EPOCH_INIT = 0x01   # DATA_ENVELOPE, bit 0
FLAG_RESET = 0x01        # RES_BUNDLE, bit 0
FLAG_HARD_RESET = 0x01   # REQ_BUNDLE, bit 0
FLAG_BUNDLE_ATTACHED = 0x01  # ACK_BUNDLE, bit 0
FLAG_RESPONSE_TO_REQ = 0x02  # ACK_BUNDLE, bit 1

ACK_LEN_NO_BLOCK = 116
ACK_LEN_WITH_BLOCK = 52 + NONCE_LEN + 1 + KEYS_LEN + SIG_LEN  # 3749

ERR_LEN = {
    T_ERR_RATE_LIMITED: 134,
    T_ERR_STALE_REQUEST: 130,
    T_ERR_EPOCH_EXCEEDED: 132,
    T_ERR_KEY_LOST: 134,
    T_ERR_EXPIRED: 114,
}


class ParseError(ValueError):
    """A packet that does not conform to the layout. The text is for the log, not for the user."""


# ---------------------------------------------------------------- common checks

def _check_header(data: bytes, ptype: int, length: int) -> None:
    if len(data) != length:
        raise ParseError(f"type 0x{ptype:02x}: length {len(data)}, expected {length}")
    if data[0] != VER:
        raise ParseError(f"unknown version 0x{data[0]:02x}")
    if data[1] != ptype:
        raise ParseError(f"type 0x{data[1]:02x}, expected 0x{ptype:02x}")


def _u(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _p(v: int, n: int) -> bytes:
    if v < 0 or v >= 1 << (8 * n):
        raise ValueError(f"value {v} does not fit into {n} bytes")
    return v.to_bytes(n, "big")


def _ensure(cond: bool, msg: str) -> None:
    if not cond:
        raise ParseError(msg)


# ---------------------------------------------------------------- 0x01 REQ_BUNDLE

@dataclass(frozen=True)
class ReqBundle:
    ik_a: bytes          # the requester (signer)
    ik_b: bytes          # the intended recipient (the issuer of the bundle), covered by the signature
    created_at: int
    nonce_a: bytes
    flags: int
    sig: bytes


# Layout (section 4): VER(1) || 0x01(1) || IK_A(32) @2 || IK_B(32) @34 || created_at(8, BE) @66 ||
# nonce_A(32) @74 || flags(1) @106 || sig(64) @107 — 171 bytes.
REQ_BUNDLE_LEN = 171
_RB_FLAGS = 106


def parse_req_bundle(data: bytes) -> ReqBundle:
    _check_header(data, T_REQ_BUNDLE, REQ_BUNDLE_LEN)
    _ensure(data[_RB_FLAGS] & ~FLAG_HARD_RESET == 0,
            f"REQ_BUNDLE: non-zero reserved bits of flags 0x{data[_RB_FLAGS]:02x}")
    return ReqBundle(
        ik_a=data[2:34],
        ik_b=data[34:66],
        created_at=_u(data[66:74]),
        nonce_a=data[74:106],
        flags=data[_RB_FLAGS],
        sig=data[107:171],
    )


def build_req_bundle(ik_a: bytes, ik_b: bytes, created_at: int, nonce_a: bytes, flags: int,
                     sig: bytes) -> bytes:
    """The assembly of REQ_BUNDLE (171 bytes). ik_b is the recipient; the signature is over
    signed_req_bundle(IK_A, IK_B, ...)."""
    _ensure(len(ik_a) == IK_LEN and len(ik_b) == IK_LEN and len(nonce_a) == NONCE_LEN
            and len(sig) == SIG_LEN, "field size")
    return (bytes([VER, T_REQ_BUNDLE]) + ik_a + ik_b + _p(created_at, 8) + nonce_a
            + bytes([flags]) + sig)


def signed_req_bundle(ik_a: bytes, ik_b: bytes, created_at: int, nonce_a: bytes, flags: int) -> bytes:
    """DOMAIN || 0x01 || IK_A || IK_B || created_at || nonce_A || flags — 116 bytes.

    IK_B (the recipient) binds the request to one issuer: a request forwarded to another
    contact does not verify there (pre-audit item M1)."""
    _ensure(len(ik_a) == IK_LEN and len(ik_b) == IK_LEN, "field size")
    return (DOMAIN + bytes([T_REQ_BUNDLE]) + ik_a + ik_b + _p(created_at, 8) + nonce_a
            + bytes([flags]))


# ---------------------------------------------------------------- 0x02 RES_BUNDLE

@dataclass(frozen=True)
class ResBundle:
    ik_b: bytes
    nonce_a: bytes
    flags: int
    keys: bytes      # KEY_COUNT * KEY_ENTRY_LEN bytes
    sig: bytes


RES_BUNDLE_LEN = 68 + KEYS_LEN + SIG_LEN  # 3732


def parse_res_bundle(data: bytes) -> ResBundle:
    _check_header(data, T_RES_BUNDLE, RES_BUNDLE_LEN)
    flags = data[66]
    _ensure(flags & ~FLAG_RESET == 0, f"RES_BUNDLE: non-zero reserved bits of flags 0x{flags:02x}")
    _ensure(data[67] == KEY_COUNT, f"RES_BUNDLE: count {data[67]}, expected {KEY_COUNT}")
    return ResBundle(
        ik_b=data[2:34],
        nonce_a=data[34:66],
        flags=flags,
        keys=data[68:68 + KEYS_LEN],
        sig=data[68 + KEYS_LEN:],
    )


def signed_res_bundle(ik_a: bytes, ik_b: bytes, nonce_a: bytes, flags: int, keys: bytes) -> bytes:
    """DOMAIN || 0x02 || IK_A || IK_B || nonce_A || flags || count || keys — 3709 bytes."""
    return (DOMAIN + bytes([T_RES_BUNDLE]) + ik_a + ik_b + nonce_a
            + bytes([flags, KEY_COUNT]) + keys)


def build_res_bundle(ik_b: bytes, nonce_a: bytes, flags: int, keys: bytes, sig: bytes) -> bytes:
    """The assembly of RES_BUNDLE (3732 bytes). The signature — over signed_res_bundle(IK_A, IK_B, ...)."""
    _ensure(len(ik_b) == IK_LEN and len(nonce_a) == NONCE_LEN, "field size")
    _ensure(len(keys) == KEYS_LEN and len(sig) == SIG_LEN, "field size")
    _ensure(flags & ~FLAG_RESET == 0, f"RES_BUNDLE: non-zero reserved bits of flags 0x{flags:02x}")
    return (bytes([VER, T_RES_BUNDLE]) + ik_b + nonce_a
            + bytes([flags, KEY_COUNT]) + keys + sig)


# ---------------------------------------------------------------- 0x03 ACK_BUNDLE

@dataclass(frozen=True)
class AckBundle:
    ik_b: bytes
    msg_id: bytes
    ack_kind: int          # 0x00 NEW, 0x01 DUPLICATE
    flags: int
    block: bytes           # b"" if bit 0 is not set, otherwise nonce_A || count || keys
    sig: bytes


def parse_ack_bundle(data: bytes) -> AckBundle:
    _ensure(len(data) >= 2 and data[0] == VER and data[1] == T_ACK_BUNDLE,
            "ACK_BUNDLE: version or type")
    _ensure(len(data) >= 52, "ACK_BUNDLE: shorter than the header")
    flags = data[51]
    _ensure(flags & ~(FLAG_BUNDLE_ATTACHED | FLAG_RESPONSE_TO_REQ) == 0, f"ACK_BUNDLE: non-zero reserved bits of flags 0x{flags:02x}")
    has_block = bool(flags & FLAG_BUNDLE_ATTACHED)
    expected = ACK_LEN_WITH_BLOCK if has_block else ACK_LEN_NO_BLOCK
    _ensure(len(data) == expected, f"ACK_BUNDLE: length {len(data)}, expected {expected}")
    ack_kind = data[50]
    _ensure(ack_kind in (0x00, 0x01), f"ACK_BUNDLE: ack_kind 0x{ack_kind:02x}")
    block = b""
    if has_block:
        block = data[52:-SIG_LEN]
        _ensure(block[NONCE_LEN] == KEY_COUNT, f"ACK_BUNDLE: count {block[NONCE_LEN]}, expected {KEY_COUNT}")
    return AckBundle(
        ik_b=data[2:34],
        msg_id=data[34:50],
        ack_kind=ack_kind,
        flags=flags,
        block=block,
        sig=data[-SIG_LEN:],
    )


def signed_ack_bundle(ik_a: bytes, ik_b: bytes, msg_id: bytes, ack_kind: int, flags: int, block: bytes) -> bytes:
    """DOMAIN || 0x03 || IK_A || IK_B || msg_id || ack_kind || flags || [block]."""
    return (DOMAIN + bytes([T_ACK_BUNDLE]) + ik_a + ik_b + msg_id
            + bytes([ack_kind, flags]) + block)


def build_ack_bundle(ik_b: bytes, msg_id: bytes, ack_kind: int, flags: int, block: bytes, sig: bytes) -> bytes:
    """The assembly of ACK_BUNDLE without a bundle block (116 bytes) or with a block (3749 bytes).
    The signature — over signed_ack_bundle(IK_A, IK_B, ...), where IK_A is the addressee of the packet."""
    _ensure(len(ik_b) == IK_LEN and len(msg_id) == MSG_ID_LEN, "field size")
    _ensure(len(sig) == SIG_LEN, "field size")
    _ensure(ack_kind in (0x00, 0x01), f"ACK_BUNDLE: ack_kind 0x{ack_kind:02x}")
    _ensure(flags & ~(FLAG_BUNDLE_ATTACHED | FLAG_RESPONSE_TO_REQ) == 0, f"ACK_BUNDLE: flags 0x{flags:02x}")
    has_block = bool(flags & FLAG_BUNDLE_ATTACHED)
    _ensure(len(block) == (NONCE_LEN + 1 + KEYS_LEN if has_block else 0),
            "ACK_BUNDLE: the bundle block does not match flags")
    return (bytes([VER, T_ACK_BUNDLE]) + ik_b + msg_id
            + bytes([ack_kind, flags]) + block + sig)


# ---------------------------------------------------------------- 0x04 REQ_CONTACT

@dataclass(frozen=True)
class ReqContact:
    ik_a: bytes
    created_at: int
    nonce_a: bytes
    sig: bytes


REQ_CONTACT_LEN = 138


def parse_req_contact(data: bytes) -> ReqContact:
    _check_header(data, T_REQ_CONTACT, REQ_CONTACT_LEN)
    return ReqContact(
        ik_a=data[2:34],
        created_at=_u(data[34:42]),
        nonce_a=data[42:74],
        sig=data[74:138],
    )


def signed_req_contact(ik_a: bytes, created_at: int, nonce_a: bytes) -> bytes:
    """DOMAIN || 0x04 || IK_A || created_at || nonce_A — 83 bytes."""
    return DOMAIN + bytes([T_REQ_CONTACT]) + ik_a + _p(created_at, 8) + nonce_a


# ---------------------------------------------------------------- 0x05 RES_CONTACT

@dataclass(frozen=True)
class ResContact:
    ik_b: bytes
    nonce_a: bytes
    keys: bytes
    sig: bytes


RES_CONTACT_LEN = 67 + KEYS_LEN + SIG_LEN  # 3731


def parse_res_contact(data: bytes) -> ResContact:
    _check_header(data, T_RES_CONTACT, RES_CONTACT_LEN)
    _ensure(data[66] == KEY_COUNT, f"RES_CONTACT: count {data[66]}, expected {KEY_COUNT}")
    return ResContact(
        ik_b=data[2:34],
        nonce_a=data[34:66],
        keys=data[67:67 + KEYS_LEN],
        sig=data[67 + KEYS_LEN:],
    )


def signed_res_contact(ik_a: bytes, ik_b: bytes, nonce_a: bytes, keys: bytes) -> bytes:
    """DOMAIN || 0x05 || IK_A || IK_B || nonce_A || count || keys — 3708 bytes."""
    return DOMAIN + bytes([T_RES_CONTACT]) + ik_a + ik_b + nonce_a + bytes([KEY_COUNT]) + keys


# ---------------------------------------------------------------- 0x10–0x14 errors

@dataclass(frozen=True)
class SignedError:
    ptype: int
    signer: bytes           # the IK of the signer, a packet field at offset 2
    ref: dict               # the ref fields by type
    sig: bytes


def parse_error(data: bytes) -> SignedError:
    _ensure(len(data) >= 2, "error: shorter than the header")
    ptype = data[1]
    _ensure(ptype in ERR_LEN, f"error: unknown type 0x{ptype:02x}")
    _check_header(data, ptype, ERR_LEN[ptype])
    signer = data[2:34]
    sig = data[-SIG_LEN:]
    if ptype == T_ERR_RATE_LIMITED:
        ref = {"nonce_a": data[34:66], "retry_after_s": _u(data[66:70])}
    elif ptype == T_ERR_STALE_REQUEST:
        ref = {"nonce_a": data[34:66]}
    elif ptype == T_ERR_EPOCH_EXCEEDED:
        ref = {"msg_id": data[34:50], "epoch_id": data[50:66], "msg_index": _u(data[66:68])}
    elif ptype == T_ERR_KEY_LOST:
        ref = {"msg_id": data[34:50], "epoch_id": data[50:66], "key_id": _u(data[66:70])}
    else:  # T_ERR_EXPIRED
        ref = {"msg_id": data[34:50]}
    return SignedError(ptype=ptype, signer=signer, ref=ref, sig=sig)


def signed_error(ptype: int, ik_a: bytes, ik_b: bytes, ik_s: bytes, ik_r: bytes, ref: dict) -> bytes:
    """The signed data of the error.

    0x10–0x11: DOMAIN || TYPE || IK_A (addressee) || IK_B (signer) || ...
    0x12–0x14: DOMAIN || TYPE || IK_S (signer) || IK_R (addressee) || ...
    The order of the keys is different and is set by the specification (section 9).
"""
    head = DOMAIN + bytes([ptype])
    if ptype == T_ERR_RATE_LIMITED:
        return head + ik_a + ik_b + ref["nonce_a"] + _p(ref["retry_after_s"], 4)
    if ptype == T_ERR_STALE_REQUEST:
        return head + ik_a + ik_b + ref["nonce_a"]
    if ptype == T_ERR_EPOCH_EXCEEDED:
        return head + ik_s + ik_r + ref["msg_id"] + ref["epoch_id"] + _p(ref["msg_index"], 2)
    if ptype == T_ERR_KEY_LOST:
        return head + ik_s + ik_r + ref["msg_id"] + ref["epoch_id"] + _p(ref["key_id"], 4)
    if ptype == T_ERR_EXPIRED:
        return head + ik_s + ik_r + ref["msg_id"]
    raise ValueError(f"not an error: 0x{ptype:02x}")


def build_error(ptype: int, signer: bytes, ref: dict, sig: bytes) -> bytes:
    """The assembly of a signed error 0x10–0x14 (section 9): VER || TYPE || IK_of_signer || ref || sig.

    The inverse of parse_error: the ref fields are the same keys that parse_error returns for this
    type. The signature — over signed_error(...) with the key of the signer. The length — ERR_LEN[ptype].
    The field values do not get into the error text.
"""
    _ensure(ptype in ERR_LEN, f"error: unknown type 0x{ptype:02x}")
    _ensure(len(signer) == IK_LEN and len(sig) == SIG_LEN, "field size")
    if ptype in (T_ERR_RATE_LIMITED, T_ERR_STALE_REQUEST):
        _ensure(len(ref["nonce_a"]) == NONCE_LEN, "field size")
        body = bytes(ref["nonce_a"])
        if ptype == T_ERR_RATE_LIMITED:
            body += _p(ref["retry_after_s"], 4)
    else:
        _ensure(len(ref["msg_id"]) == MSG_ID_LEN, "field size")
        body = bytes(ref["msg_id"])
        if ptype == T_ERR_EPOCH_EXCEEDED:
            _ensure(len(ref["epoch_id"]) == EPOCH_ID_LEN, "field size")
            body += bytes(ref["epoch_id"]) + _p(ref["msg_index"], 2)
        elif ptype == T_ERR_KEY_LOST:
            _ensure(len(ref["epoch_id"]) == EPOCH_ID_LEN, "field size")
            body += bytes(ref["epoch_id"]) + _p(ref["key_id"], 4)
    out = bytes([VER, ptype]) + bytes(signer) + body + bytes(sig)
    _ensure(len(out) == ERR_LEN[ptype], "error: packet length")
    return out


# ---------------------------------------------------------------- 0x00 DATA_ENVELOPE

@dataclass(frozen=True)
class Envelope:
    ik_s: bytes
    epoch_id: bytes
    msg_index: int
    msg_id: bytes
    created_at: int
    flags: int
    header: bytes           # bytes 0..76 — these are the same as the AAD
    payload: bytes
    sig: bytes
    key_id: Optional[int]   # only with IS_EPOCH_INIT
    hpke_encap: Optional[bytes]
    body: bytes             # ciphertext || MAC (without the prefix KEY_ID and the encap)


def parse_envelope(data: bytes) -> Envelope:
    _ensure(len(data) >= ENVELOPE_MIN_LEN, f"DATA_ENVELOPE: length {len(data)} < {ENVELOPE_MIN_LEN}")
    _ensure(data[0] == VER, f"DATA_ENVELOPE: version 0x{data[0]:02x}")
    _ensure(data[1] == T_DATA_ENVELOPE, f"DATA_ENVELOPE: type 0x{data[1]:02x}")
    header = data[:ENVELOPE_HEADER_LEN]
    payload = data[ENVELOPE_HEADER_LEN:-SIG_LEN]
    flags = header[76]
    _ensure(flags & ~FLAG_EPOCH_INIT == 0, f"DATA_ENVELOPE: non-zero reserved bits of flags 0x{flags:02x}")
    key_id = None
    hpke_encap = None
    body = payload
    if flags & FLAG_EPOCH_INIT:
        _ensure(len(payload) >= EPOCH_INIT_MIN_PAYLOAD,
                f"DATA_ENVELOPE: payload {len(payload)} < {EPOCH_INIT_MIN_PAYLOAD} with IS_EPOCH_INIT")
        key_id = _u(payload[0:4])
        hpke_encap = payload[4:36]
        body = payload[36:]
    return Envelope(
        ik_s=header[2:34],
        epoch_id=header[34:50],
        msg_index=_u(header[50:52]),
        msg_id=header[52:68],
        created_at=_u(header[68:76]),
        flags=flags,
        header=header,
        payload=payload,
        sig=data[-SIG_LEN:],
        key_id=key_id,
        hpke_encap=hpke_encap,
        body=body,
    )


def signed_envelope(header: bytes, payload: bytes) -> bytes:
    """DOMAIN || 0x00 || header[0..76] || payload. The header is 77 bytes."""
    _ensure(len(header) == ENVELOPE_HEADER_LEN, "envelope header: 77 bytes")
    return DOMAIN + bytes([T_DATA_ENVELOPE]) + header + payload


def build_envelope_header(ik_s: bytes, epoch_id: bytes, msg_index: int, msg_id: bytes,
                          created_at: int, flags: int) -> bytes:
    """The header of DATA_ENVELOPE, 77 bytes (section 17.3, the same layout as parse_envelope):
    VER(1) || type(1) || IK_S(32) || epoch_id(16) || msg_index(2, BE) || msg_id(16) ||
    created_at(8, BE) || flags(1). Only a check of the types and lengths; the admissibility of msg_index
    1..50 is checked by the sender of the epochs (12.1), here — only the 16-bit range."""
    _ensure(isinstance(ik_s, bytes) and len(ik_s) == 32, "build_envelope_header: IK_S must be 32 bytes")
    _ensure(isinstance(epoch_id, bytes) and len(epoch_id) == 16, "build_envelope_header: epoch_id must be 16 bytes")
    _ensure(isinstance(msg_id, bytes) and len(msg_id) == 16, "build_envelope_header: msg_id must be 16 bytes")
    _ensure(type(msg_index) is int and 0 <= msg_index <= 0xFFFF, "build_envelope_header: msg_index must be 16 bits")
    _ensure(type(created_at) is int and 0 <= created_at < 2 ** 64, "build_envelope_header: created_at must be 64 bits")
    _ensure(type(flags) is int and flags & ~FLAG_EPOCH_INIT == 0, "build_envelope_header: flags")
    return (bytes([VER, T_DATA_ENVELOPE]) + ik_s + epoch_id + msg_index.to_bytes(2, "big")
            + msg_id + created_at.to_bytes(8, "big") + bytes([flags]))
