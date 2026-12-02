"""Strict verification of Myrtana v2 packet signatures on top of the wire.py parser.

wire.py is not changed: parsing and the signed data (signed_*) are taken from it,
the signature is checked by ed25519_lib.check_signature (item 1.7 of the specification): strict
checks before the library call, then the library `cryptography`. The own implementation
ed25519_strict is not used here — it is only the reference in the tests.
Each function first parses the packet (exact length, version, type), then
checks the signature, and only after that returns the parsed structure.

There is no business logic here: time windows, nonce/msg_id caches, cooldowns, checking
`IK` against the contact database are the job of the calling code. The key of the counterparty that is not in
the packet (peer) is taken by the caller from its own contact database.

Errors: wire.ParseError — layout; SignatureError — signature or key;
ed25519_lib.Ed25519LibraryUnavailable — the library does not load (an environment failure:
it is not caught, and the signature is not accepted in that case).
"""

import ed25519_lib
import wire

LibraryError = ed25519_lib.Ed25519LibraryUnavailable   # re-export for layer 2

# The reason code of SignatureError when the recipient field of REQ_BUNDLE is not the verifier's IK
# (pre-audit item M1). It is not an Ed25519 code: the signature is not checked in that case.
R_WRONG_RECIPIENT = "WRONG_RECIPIENT"

__all__ = [
    "SignatureError", "verify_req_bundle", "verify_res_bundle", "verify_ack_bundle",
    "verify_req_contact", "verify_res_contact", "verify_error", "verify_envelope",
]


class SignatureError(ValueError):
    """The packet signature was rejected by the strict check. `reason` is the reason code of
    ed25519_lib (the same codes as the reference ed25519_strict)."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _check(signer: bytes, signed: bytes, sig: bytes) -> None:
    try:
        ed25519_lib.check_signature(signer, signed, sig)
    except ed25519_lib.Ed25519Error as e:
        raise SignatureError(e.reason) from None


def _peer(key: bytes) -> bytes:
    key = bytes(key)
    if len(key) != wire.IK_LEN:
        raise ValueError("counterparty key: 32 bytes")
    return key


def verify_req_bundle(data: bytes, ik_b: bytes) -> wire.ReqBundle:
    """0x01. The signer is IK_A from the packet; ik_b is the verifier's own key (the recipient).

    Pre-audit item M1: the IK_B field of the packet must equal ik_b (otherwise SignatureError
    with reason R_WRONG_RECIPIENT, before the library call), and the signed data are built with
    the verifier's own ik_b, so a signature made for another recipient does not verify."""
    p = wire.parse_req_bundle(data)
    ik_b = _peer(ik_b)
    if p.ik_b != ik_b:
        raise SignatureError(R_WRONG_RECIPIENT)
    _check(p.ik_a, wire.signed_req_bundle(p.ik_a, ik_b, p.created_at, p.nonce_a, p.flags), p.sig)
    return p


def verify_res_bundle(data: bytes, ik_a: bytes) -> wire.ResBundle:
    """0x02. The signer is IK_B from the packet; ik_a is the requester's own key."""
    p = wire.parse_res_bundle(data)
    _check(p.ik_b, wire.signed_res_bundle(_peer(ik_a), p.ik_b, p.nonce_a, p.flags, p.keys), p.sig)
    return p


def verify_ack_bundle(data: bytes, ik_a: bytes) -> wire.AckBundle:
    """0x03. The signer is IK_B from the packet; the signature covers the pool block, if there is one."""
    p = wire.parse_ack_bundle(data)
    _check(p.ik_b, wire.signed_ack_bundle(_peer(ik_a), p.ik_b, p.msg_id, p.ack_kind, p.flags, p.block), p.sig)
    return p


def verify_req_contact(data: bytes) -> wire.ReqContact:
    """0x04. The signer is IK_A from the packet."""
    p = wire.parse_req_contact(data)
    _check(p.ik_a, wire.signed_req_contact(p.ik_a, p.created_at, p.nonce_a), p.sig)
    return p


def verify_res_contact(data: bytes, ik_a: bytes) -> wire.ResContact:
    """0x05. The signer is IK_B from the packet; ik_a is the requester's own key."""
    p = wire.parse_res_contact(data)
    _check(p.ik_b, wire.signed_res_contact(_peer(ik_a), p.ik_b, p.nonce_a, p.keys), p.sig)
    return p


def verify_error(data: bytes, addressee: bytes) -> wire.SignedError:
    """0x10–0x14. The signer is the key from the packet (offset 2); addressee is the addressee's key.

    The order of keys in the signed data is set by wire.signed_error:
    0x10–0x11 — addressee, signer; 0x12–0x14 — signer, addressee.
"""
    p = wire.parse_error(data)
    addressee = _peer(addressee)
    signed = wire.signed_error(p.ptype, ik_a=addressee, ik_b=p.signer,
                               ik_s=p.signer, ik_r=addressee, ref=p.ref)
    _check(p.signer, signed, p.sig)
    return p


def verify_envelope(data: bytes) -> wire.Envelope:
    """0x00. The signer is IK_S from the header; the signature covers the header 0..76 and the payload."""
    p = wire.parse_envelope(data)
    _check(p.ik_s, wire.signed_envelope(p.header, p.payload), p.sig)
    return p
