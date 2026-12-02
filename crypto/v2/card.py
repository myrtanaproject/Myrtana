"""Contact card of Myrtana v2: the onion address and the IK in one string.

Format
------
    payload  = onion_pubkey (32) || ik_pub (32) || checksum (2)        — 66 bytes
    checksum = SHA3-256(b"myrtana-card-v1" || onion_pubkey || ik_pub)[:2]
    card     = "myrtana:" || Base32(payload)                           — RFC 4648, upper case,
               no "=" padding, exactly 106 characters after the prefix

decode_card accepts the prefix and Base32 regardless of case; spaces at the ends of the string are discarded;
inside, only the Base32 alphabet is allowed. Both halves must be canonical Ed25519 points
(ed25519_strict.decode_point). Any error is a ValueError with a constant text: the card value, the keys and the
address do not get into the exception.

Also here are the checks that the calling code performs around the receipt of RES_CONTACT:
the check of IK_B against the card (verify_against_card) and the check of the address book pin by the
onion address (pin_status). The module writes nothing to the database and keeps no logs (the event
STORE_INTEGRITY_FAILED for a damaged row is written by the store).
"""

import base64
import binascii
import hashlib
import hmac

import derive
import ed25519_strict
import storage

CARD_PREFIX = "myrtana:"
CARD_B32_LEN = 106

CARD_CHECKSUM_DOMAIN = b"myrtana-card-v1"
_KEY_LEN = 32
_CHECKSUM_LEN = 2
_PAYLOAD_LEN = 2 * _KEY_LEN + _CHECKSUM_LEN            # 66 bytes -> 106 Base32 characters
_B32_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
_B32_PAD = "=" * (-CARD_B32_LEN % 8)                   # 6 characters up to a multiple of 8

_ERR_CARD = "contact card: invalid format"
_ERR_CARD_IK = "contact card: invalid identity key"   # I2: an IK of small order (no values)

# Results of pin_status.
PIN_NONE = "NONE"            # there is no record for the address in the address book — first introduction
PIN_MATCH = "MATCH"          # a record for the address exists, the IK matches
PIN_MISMATCH = "MISMATCH"    # a record for the address exists, the IK is different — refusal
PIN_UNKNOWN = "UNKNOWN"      # the address book cannot be read (integrity) — refusal


def _checksum(onion_pubkey: bytes, ik_pub: bytes) -> bytes:
    return hashlib.sha3_256(CARD_CHECKSUM_DOMAIN + onion_pubkey + ik_pub).digest()[:_CHECKSUM_LEN]


def _key(value, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError(f"{name}: bytes expected")
    value = bytes(value)
    if len(value) != _KEY_LEN:
        raise ValueError(f"{name}: expected {_KEY_LEN} bytes")
    return value


def _point_ok(data: bytes) -> bool:
    try:
        ed25519_strict.decode_point(data)
    except Exception:
        return False
    return True


def _ik_ok(ik_pub: bytes) -> bool:
    """I2: the IK of an imported card is a strict Ed25519 public key (ed25519_strict.check_public_key:
    canonical, on the curve, not of small order)."""
    try:
        ed25519_strict.check_public_key(ik_pub)
    except Exception:
        return False
    return True


def encode_card(onion_pubkey: bytes, ik_pub: bytes) -> str:
    """A card from onion_pubkey and ik_pub (32 bytes each). ValueError for a wrong type or
    length (the text carries no values). The points are not checked here: decode_card does that."""
    onion_pubkey = _key(onion_pubkey, "onion_pubkey")
    ik_pub = _key(ik_pub, "ik_pub")
    payload = onion_pubkey + ik_pub + _checksum(onion_pubkey, ik_pub)
    body = base64.b32encode(payload).decode("ascii").rstrip("=")
    if len(body) != CARD_B32_LEN:                       # format invariant
        raise ValueError(_ERR_CARD)
    return CARD_PREFIX + body


def decode_card(text: str) -> tuple:
    """(onion_pubkey, ik_pub) from the card. Error — ValueError with a common text."""
    if not isinstance(text, str):
        raise ValueError(_ERR_CARD)
    text = text.strip()
    if text[:len(CARD_PREFIX)].lower() != CARD_PREFIX:
        raise ValueError(_ERR_CARD)
    body = text[len(CARD_PREFIX):].upper()
    if len(body) != CARD_B32_LEN or any(c not in _B32_ALPHABET for c in body):
        raise ValueError(_ERR_CARD)
    try:
        payload = base64.b32decode(body + _B32_PAD)
    except (binascii.Error, ValueError):
        raise ValueError(_ERR_CARD) from None
    if len(payload) != _PAYLOAD_LEN:
        raise ValueError(_ERR_CARD)
    # Canonical form: the trailing bits of the last character must be zero.
    if base64.b32encode(payload).decode("ascii").rstrip("=") != body:
        raise ValueError(_ERR_CARD)
    onion_pubkey = payload[:_KEY_LEN]
    ik_pub = payload[_KEY_LEN:2 * _KEY_LEN]
    checksum = payload[2 * _KEY_LEN:]
    if not hmac.compare_digest(checksum, _checksum(onion_pubkey, ik_pub)):
        raise ValueError(_ERR_CARD)
    if not _point_ok(onion_pubkey) or not _point_ok(ik_pub):
        raise ValueError(_ERR_CARD)
    if not _ik_ok(ik_pub):
        raise ValueError(_ERR_CARD_IK)
    return onion_pubkey, ik_pub


def onion_address_from_pubkey(onion_pubkey: bytes) -> str:
    """A canonical onion v3 address (derive.onion_address)."""
    return derive.onion_address(_key(onion_pubkey, "onion_pubkey"))


def verify_against_card(card_pub: bytes, ik_b: bytes) -> bool:
    """IK_B from RES_CONTACT matches the ik_pub of the card (comparison in constant time).

    False — refusal: the calling code does not accept the packet and burns the nonce_A of the request
    (ProtocolA.cancel_request), so a repeat of the same reply no longer passes. Wrong types or
    lengths — False."""
    try:
        card_pub = _key(card_pub, "card_pub")
        ik_b = _key(ik_b, "IK_B")
    except ValueError:
        return False
    return hmac.compare_digest(card_pub, ik_b)


def pin_status(store, onion_address: str, ik_b: bytes) -> str:
    """Check of the address book pin by the onion address: PIN_NONE, PIN_MATCH, PIN_MISMATCH or PIN_UNKNOWN.
    One row of contacts is read by onion_address (KeyStore.address_book_get_by_onion, UNIQUE field),
    in the style of address_book_has.

    PIN_NONE — there is no row; PIN_MATCH — the row is valid, the IK matches; PIN_MISMATCH — the row is valid,
    the IK is different (refusal). PIN_UNKNOWN — refusal: the row is damaged (row_mac or the field shape; the
    event STORE_INTEGRITY_FAILED without values is written by the store), or the address book cannot be read
    (storage.RowMacError, storage.CorruptedStoreError). A damaged row does NOT give PIN_NONE.
    A wrong address or IK — ValueError with a constant text."""
    try:
        derive.onion_pubkey_from_address(onion_address)
    except (ValueError, TypeError, AttributeError, UnicodeError, binascii.Error):
        raise ValueError("onion_address: not an onion v3 address") from None
    ik_b = _key(ik_b, "IK_B")
    try:
        row = store.address_book_get_by_onion(onion_address)
    except (storage.RowMacError, storage.CorruptedStoreError):
        return PIN_UNKNOWN
    except ValueError:                                  # the shape of the address was rejected by the store
        raise ValueError("onion_address: not an onion v3 address") from None
    if row is None:
        return PIN_NONE
    return PIN_MATCH if hmac.compare_digest(bytes(row[0]), ik_b) else PIN_MISMATCH
