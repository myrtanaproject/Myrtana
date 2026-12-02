"""The issue of RES_CONTACT on Bob's side (Myrtana v2).

The statement: the record "The statement: the issue of RES_CONTACT on Bob's side"
. The specification: docs\\protocol-v2.md, section 7 (REQ_CONTACT), section 8
(RES_CONTACT), 13.2 (Bob: the receipt of a request), 12.5 item 7 and 13.7 (the storage of pre-keys).

Design: a NEW module, not a function in protocol_a.py
-----------------------------------------------------
The statement forbids changing the existing functions; protocol_a.py is part A (the windows, the caches, the checks without the issue of keys),
and the issue of a bundle with the generation of X25519 and the signature by IK_B has already been moved into the separate module protocol_b1b.py. RES_CONTACT is arranged in the same way as
RES_BUNDLE, therefore the issue lies next to it in a separate module and does not touch protocol_a.py, protocol_b1b.py, storage.py, link.py or wire.py.

What issue_res_contact does
----------------------------
  1. node.check_req_contact(req, system_time) — the existing check of 1.8/13.2 (parsing, the created_at window, the signature of IK_A, the time floor of IK_A, the tombstones). Not ACCEPT — the decision
     is returned as it is: Silent Drop, there is no reply (13.2).
  2. A known contact (is_known_contact(IK_A), by default store.has_contact) — DROP with the reason
     ContactIssueReason.KNOWN_CONTACT, without a reply: the same rule as
     in link.Link (REQ_CONTACT from a known IK — without a buffer); the loss of the database by a known contact goes
     through Hard Reset (12.6, scenario A, REQ_BUNDLE with the flag).
  3. ONE transaction storage.KeyStore.transaction():
       - a repeated check "the contact is unknown" (the race of two "Accept");
       - 100 new pairs X25519, Key_ID 4 bytes BE from the CSPRNG, without coincidence with the live
         Key_IDs of the contact; the private keys — put_prekey(IK_A, Key_ID, priv, ACTIVE);
       - a check: the ACTIVE rows of the contact are exactly 100 and they are exactly the new Key_IDs, otherwise
         PoolEmptyError (an incomplete packet is not issued);
       - the Ed25519 signature by the seed of IK_B over wire.signed_res_contact(IK_A, IK_B, nonce_A,
         keys) — section 8; a failure of the signature rolls back everything.
     A failure at any point — a rollback: not a single pre-key is written.
  4. The assembly of the packet (wire.build_res_contact does not exist, wire.py is not changed) — here,
     _build_res_contact; the result is checked by the parsing of wire.parse_res_contact and the length
     wire.RES_CONTACT_LEN (3731).

The pool of keys (the question of the statement, item 1)
-----------------------------------
There is no general "pool of ACTIVE pre-keys of Bob" in the specification or in storage: a pre-key
is identified by the pair (contact, Key_ID) (13.7 item 1), the wrapper is derived from contact_id
(13.7 item 2), RES_BUNDLE issues keys for a specific IK_A (protocol_b1b._issue_tx).
For an unknown IK_A (and RES_CONTACT is issued only to it) there are no ACTIVE rows by definition: has_contact(IK_A) = False means that prekeys has not a single row
of this contact. One cannot take "the existing ACTIVE", and Bob must keep the private keys of the bundle until use (12.5 item 7, 13.3: otherwise Alice's IS_EPOCH_INIT could not be decrypted). Therefore the issue is the generation of 100 new keys for IK_A, exactly as in
_issue_tx. The statuses of the previous keys do not change: the contact has no previous ACTIVE, the step "the old ACTIVE → DEPRECATED" (11.6) is empty here and is not performed. Section 8 does not
require otherwise.

What is written to the store
-----------------------
Only prekeys: 100 rows (IK_A, Key_ID) in the status ACTIVE (with row_mac and state_mac by means of storage). The packet RES_CONTACT itself is not stored anywhere: section 8 does not
require it (the reply packet without created_at, the freshness — by nonce_A at Alice's, 11.2).
nonce_A is not written to nonce_cache (as in check_req_contact: the repeats of Alice go with the same
packet, 13.1); the cooldown of REQ_BUNDLE is not started; pending_hard_reset, alice_pool,
contacts (the address book: there are no onion addresses in REQ_CONTACT) are not touched. A side
write of an existing function: check_req_contact raises the time floor of IK_A (11.1) —
that is its behaviour, not of this module.

The limit of the frequency (13.2, "1 request per hour per IK")
--------------------------------------------------
It refers to the RECEIPT of new nonce_A into the buffer Pending Contacts, not to the issue of the reply:
the issue goes by the manual "Accept" (13.2, "After 'Accept' RES_CONTACT is sent"). link.ReqContactRateLimiter is already applied in link.Link._req_contact before
PendingContacts.admit. It is not used here. A repeated issue for the same IK_A is closed
otherwise: after the issue has_contact(IK_A) = True, the next issue — DROP KNOWN_CONTACT (and link discards REQ_CONTACT of a known contact).

What is not here: the sending over the network and Tor, the interface "Accept"/"Reject", the deletion of the slot
PendingContacts (the caller: PendingContacts.remove(nonce_A) after ACCEPT), the write to the address book, the check of the Safety Number.

The secrets: the seed IK_B is not stored; the private keys — only in storage (Scheme B).
The IK, nonce_A, Key_ID and the keys do not get into the log and the exception texts.
"""

import enum
import secrets
from dataclasses import dataclass
from typing import Callable, Optional

import ed25519_lib
import protocol_a as pa
import storage
import wire
from protocol_a import Action, Decision, Reason

__all__ = [
    "issue_res_contact", "IssuedContact", "ContactIssueReason", "PoolEmptyError",
    "ISSUE_KEY_COUNT",
]

ISSUE_KEY_COUNT = wire.KEY_COUNT        # 100, fixed (section 8, 17.2)


class PoolEmptyError(Exception):
    """The bundle for RES_CONTACT is not complete: the ACTIVE keys of the contact are not exactly 100 new ones.
    The transaction is rolled back, the packet is not issued. The text is constant, without identifiers."""

    def __init__(self):
        super().__init__("RES_CONTACT bundle not complete: packet not issued")


class ContactIssueReason(enum.Enum):
    """The reasons of refusal of the issue that are not in protocol_a.Reason (it must not be changed)."""
    KNOWN_CONTACT = "KNOWN_CONTACT"     # IK_A is already known: REQ_CONTACT without a reply


@dataclass(frozen=True)
class IssuedContact:
    """The result of the issue: the ready RES_CONTACT (3731 bytes) and the Key_ID of the bundle in order."""
    response: bytes
    key_ids: tuple


def _x25519():
    """X25519 from `cryptography`; it is checked before the transaction (as in protocol_b1b)."""
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    except Exception as e:  # ImportError, a failure of the bindings
        raise ed25519_lib.Ed25519LibraryUnavailable(
            f"cryptography: {type(e).__name__}") from e
    return X25519PrivateKey


def _build_res_contact(ik_b: bytes, nonce_a: bytes, keys: bytes, sig: bytes) -> bytes:
    """Section 8: VER(1) || 0x05(1) || IK_B(32) || nonce_A(32) || count(1) = 100 ||
    keys(3600) || sig(64) — 3731 bytes. There is no field flags."""
    if (len(ik_b) != wire.IK_LEN or len(nonce_a) != wire.NONCE_LEN
            or len(keys) != wire.KEYS_LEN or len(sig) != wire.SIG_LEN):
        raise ValueError("RES_CONTACT: field size")
    out = (bytes([wire.VER, wire.T_RES_CONTACT]) + ik_b + nonce_a
           + bytes([wire.KEY_COUNT]) + keys + sig)
    if len(out) != wire.RES_CONTACT_LEN:
        raise ValueError("RES_CONTACT: packet length")
    return out


def issue_res_contact(node: pa.ProtocolA, store: storage.KeyStore, own_ik: bytes,
                      own_seed: bytes, req_contact_bytes: bytes, system_time: int, *,
                      is_known_contact: Optional[Callable[[bytes], bool]] = None) -> Decision:
    """The issue of RES_CONTACT for a REQ_CONTACT accepted by the person (13.2, section 8).

    Returns protocol_a.Decision:
      ACCEPT/OK, packet — IssuedContact (response — 3731 bytes, sent by the caller);
      the decision of check_req_contact if it is not ACCEPT (DROP: MALFORMED, FUTURE, EXPIRED,
        BAD_SIGNATURE, TOMBSTONE, LIBRARY_UNAVAILABLE) — Silent Drop, nothing is written;
      DROP/ContactIssueReason.KNOWN_CONTACT — IK_A is already known; nothing is written.
    Exceptions (nothing is written, the transaction is rolled back):
      ValueError — the arguments (own_ik is not the IK of the node, the seed is not from own_ik);
      ed25519_lib.Ed25519LibraryUnavailable — no X25519 (before any write);
      PoolEmptyError — the bundle is not assembled exactly from 100 new ACTIVE keys;
      storage.RowMacError / storage.CorruptedStoreError — a damaged row or the layout; before the raise one security event by table (as in
        protocol_b1b._issue);
      other failures of the signature and of the write — as they are, after the rollback.
"""
    own_ik = bytes(own_ik)
    own_seed = bytes(own_seed)
    if len(own_ik) != wire.IK_LEN or own_ik != node.own_ik:
        raise ValueError("own_ik does not match the node IK")
    if len(own_seed) != 32:
        raise ValueError("seed: 32 bytes")
    if ed25519_lib.public_from_seed(own_seed) != own_ik:
        raise ValueError("seed does not match the node IK")
    if is_known_contact is None:
        is_known_contact = store.has_contact
    elif not callable(is_known_contact):
        raise TypeError("is_known_contact: a function is required")

    _x25519()                                   # the library is checked before any write
    d = node.check_req_contact(req_contact_bytes, system_time)
    if d.action is not Action.ACCEPT:
        return d                                # Silent Drop (13.2)
    p = d.packet                                # wire.ReqContact, the signature is checked
    if is_known_contact(p.ik_a):
        return Decision(Action.DROP, ContactIssueReason.KNOWN_CONTACT)

    try:
        return _issue_tx(store, own_ik, own_seed, p, is_known_contact)
    except (storage.RowMacError, storage.CorruptedStoreError) as e:
        pa._store_integrity_raise_event(e)      # after the rollback, before the raise; only the code
        raise


def _issue_tx(store: storage.KeyStore, own_ik: bytes, own_seed: bytes, p,
              is_known_contact: Callable[[bytes], bool]) -> Decision:
    X25519PrivateKey = _x25519()
    contact, nonce_a = p.ik_a, p.nonce_a

    with store.transaction():
        if is_known_contact(contact):           # a race: another "Accept" was earlier
            return Decision(Action.DROP, ContactIssueReason.KNOWN_CONTACT)

        taken = set(store.list_key_ids(contact))
        new = []                                # (key_id, private, public)
        while len(new) < ISSUE_KEY_COUNT:
            key_id = secrets.token_bytes(4)
            if key_id in taken:
                continue
            taken.add(key_id)
            priv = X25519PrivateKey.generate()
            new.append((key_id, priv.private_bytes_raw(),
                        priv.public_key().public_bytes_raw()))

        for key_id, raw, _pub in new:
            store.put_prekey(contact, key_id, raw, storage.STATUS_ACTIVE)

        key_ids = tuple(k for k, _r, _p in new)
        active = store.list_key_ids(contact, status=storage.STATUS_ACTIVE)
        if len(active) != ISSUE_KEY_COUNT or set(active) != set(key_ids):
            raise PoolEmptyError()              # a rollback: an incomplete packet is not issued

        keys = b"".join(k + pub for k, _r, pub in new)
        if len(keys) != wire.KEYS_LEN:
            raise PoolEmptyError()
        signed = wire.signed_res_contact(contact, own_ik, nonce_a, keys)
        sig = ed25519_lib.sign(own_seed, signed)   # a failure → a rollback of everything
        response = _build_res_contact(own_ik, nonce_a, keys, sig)
        wire.parse_res_contact(response)        # the layout of section 8 (length, count)

    return Decision(Action.ACCEPT, Reason.OK,
                    IssuedContact(response=response, key_ids=key_ids))
