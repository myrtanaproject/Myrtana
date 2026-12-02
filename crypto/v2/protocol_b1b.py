"""Layer 2, part B1b (Myrtana v2): the issue of a RES_BUNDLE bundle on Bob's side.

Specification: docs\\protocol-v2.md, section 12.5 (steps 5–7), 11.6, 17.1 (Scheme B),
13.7.

What is here
------------
BobIssuer.handle_req_bundle — REQ_BUNDLE from a known contact:
  1. protocol_a.ProtocolA.check_req_bundle — the checks 1–6 of section 12.5, read only:
     a repeat of nonce_A → DROP; an active cooldown → ERR_RATE_LIMITED;
     the window and the signature → REPLY_STALE / DROP / ACCEPT. Nothing is written.
  2. On ACCEPT — ONE transaction storage.KeyStore.transaction():
     - the repeated check and the write of nonce_A and the cooldown (ProtocolA.bob_reserve);
     - generation of 100 X25519 pairs, Key_ID 4 bytes BE, random and not coinciding
       with the live keys of the contact; the write of the private keys as ACTIVE;
     - the former ACTIVE → DEPRECATED (11.6);
     - the signature of the reply by IK_B through ed25519_lib.sign.
     A failure at any point rolls back everything: nonce_A, the cooldown and the keys are not written,
     a repeat of the same request goes through.

Part B2, item 35a (12.6, Scenario A): handle_req_bundle with HARD_RESET_UNCONFIRMED
keeps the waiting state (ProtocolA.hold_hard_reset); BobIssuer.confirm_hard_reset — the issue
on "Accept" by the same path _issue/bob_reserve (hard_reset_confirmed=True removes only the
check of the flag); the waiting state is deleted in the same transaction.

What is not here: sending to the network, Tor, the interface, saving the pool of the bundle on
Alice's side, the deletion of DEPRECATED by the period of 11.6 — this is not done (step 38, item 4).

Secrets: the seed IK_B is passed to the constructor and is not stored; the private keys
of the bundle are kept only in storage (the blobs of Scheme B). Key material does not get into the exceptions and logs.
"""

import secrets
import threading
from dataclasses import dataclass
from typing import Callable

import ed25519_lib
import protocol_a as pa
import storage
import wire
from protocol_a import Action, Decision, Reason

__all__ = ["BobIssuer", "Issued", "ISSUE_KEY_COUNT"]

ISSUE_KEY_COUNT = wire.KEY_COUNT   # 100, fixed (17.2)


def _x25519():
    """The X25519 classes from `cryptography`. Checked before the transaction: if the library
    is unavailable, neither the cooldown nor nonce_A is written."""
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    except Exception as e:  # ImportError, a failure of the bindings
        raise ed25519_lib.Ed25519LibraryUnavailable(
            f"cryptography: {type(e).__name__}: {e}") from e
    return X25519PrivateKey


@dataclass(frozen=True)
class Issued:
    """The result of the issue of a bundle: the ready RES_BUNDLE and the Key_ID of the new bundle."""
    response: bytes          # wire.build_res_bundle(...), 3732 bytes
    key_ids: tuple           # 100 values of 4 bytes, in the order of writing into the packet


class BobIssuer:
    """Bob: the processing of REQ_BUNDLE with the issue of a bundle (steps 1–7 of section 12.5)."""

    def __init__(self, node: pa.ProtocolA, store: storage.KeyStore, own_seed: bytes):
        # its own bytearray copy of the seed; close() erases it
        own_seed = bytearray(own_seed)
        try:
            if len(own_seed) != 32:
                raise ValueError("seed: 32 bytes")
            if ed25519_lib.public_from_seed(own_seed) != node.own_ik:
                raise ValueError("seed does not match the node IK")
        except BaseException:
            storage._wipe(own_seed)
            raise
        self._node = node
        self._store = store
        self._seed = own_seed
        self._closed = False
        # close() is called from the command thread, the signing — in the node's thread: the erasing must not
        # get into the middle of a signature
        self._seed_lock = threading.Lock()

    def close(self) -> None:
        """Erase the copy of the seed. A repeated call — nothing. After close()
        a signature is impossible: _sign() — ValueError (a signature with a zero seed is not issued;
        inside the transaction of the issue it is a rollback, as with any failure of the signature)."""
        with self._seed_lock:
            storage._wipe(self._seed)
            self._closed = True

    def _sign(self, signed: bytes) -> bytes:
        """The signature of the IK of the node with a copy of the seed; after close() — ValueError."""
        with self._seed_lock:
            if self._closed:
                raise ValueError("BobIssuer closed: seed wiped")
            return ed25519_lib.sign(self._seed, signed)

    def handle_req_bundle(self, data: bytes, system_time: int,
                          is_known_contact: Callable[[bytes], bool]) -> Decision:
        """ACCEPT → Decision(ACCEPT, OK, Issued) after a successful transaction.
        The other decisions — as in check_req_bundle; with them nothing is written.
        A damaged row at the issue (storage.RowMacError: pending_hard_reset or
        prekeys) — a rollback, a security event by table (item 46 (a)), the exception
        is raised to the caller. Item 49 (a): storage.CorruptedStoreError (the layout not
        in the format) at the issue — likewise: a rollback, one event STORE_INTEGRITY_FAILED,
        the exception."""
        _x25519()                       # the library is checked before any write
        d = self._node.check_req_bundle(data, system_time, is_known_contact)
        if d.reason is Reason.HARD_RESET_UNCONFIRMED:   # 12.6: the waiting state of the confirmation (B2)
            return self._node.hold_hard_reset(d.packet, data, system_time)
        if d.action is not Action.ACCEPT:
            return d
        return self._issue(d.packet, system_time)

    # ------------------------------------------------------------ Hard Reset: "Accept" (12.6, B2)

    def confirm_hard_reset(self, ik_a: bytes, nonce_a: bytes, system_time: int,
                           is_known_contact: Callable[[bytes], bool]) -> Decision:
        """"Accept" on the Hard Reset screen.

        The order: the X25519 library before any write; ProtocolA.hard_reset_prepare
        (the row, the contact, the repeated signature check of the saved packet, the window); the issue
        by the same _issue/bob_reserve with hard_reset_confirmed=True — the waiting state is deleted in the
        same transaction. In the same transaction the AVAILABLE keys
        of Alice's pool of this contact → DEPRECATED (alice_deprecate_available);
        epoch_keys, the msg_id cache and outbound_pending do not change. After ACCEPT the caller
        recreates the session in memory (EpochSender.reset_peer, RetryCounters.begin_reset)
        and requests a bundle (request_pool_after_reset).

        Returns:
          ACCEPT/OK, packet — Issued: RES_BUNDLE is sent by the caller;
          DROP/RATE_LIMITED, packet — RateLimited: the cooldown is in effect; the waiting state remains,
            retry_after_s — only for a timer for the person, ERR_RATE_LIMITED is NOT sent to Alice;
          REPLY_STALE — expired, the waiting state is deleted; the caller sends ERR_STALE_REQUEST;
          DROP/UNKNOWN_SENDER, DROP/BAD_SIGNATURE, DROP/ERR_THROTTLED, DROP/FUTURE,
          DROP/NONCE_REPLAY — without a reply;
          DROP/STORE_FAILED — a damaged row (storage.RowMacError: pending_hard_reset in
            hard_reset_prepare or at the issue, prekeys at the issue), item 44: a security event by table
            (STORE_INTEGRITY_PENDING_HARD_RESET, ...), a rollback, the waiting state
            in place. Before item 44 storage.RowMacError went out here. Item 49 (a):
            storage.CorruptedStoreError at the issue — likewise DROP/STORE_FAILED, one event
            STORE_INTEGRITY_FAILED (it is written by _issue).
        Exceptions: ValueError (the arguments), protocol_a.HardResetNotPending,
        ed25519_lib.Ed25519LibraryUnavailable (before the transaction, nothing is written);
        any other failure of the signature or of the write — an exception after the rollback (the waiting state in place).
"""
        _x25519()                       # the library is checked before any write
        d = self._node.hard_reset_prepare(ik_a, nonce_a, system_time, is_known_contact)
        if d.action is not Action.ACCEPT:
            return d
        try:
            d = self._issue(d.packet, system_time, hard_reset_confirmed=True)
        except (storage.RowMacError, storage.CorruptedStoreError):
            # Item 44: a damaged row (pending_hard_reset when the waiting state is deleted in
            # bob_reserve, or prekeys at the issue) — the rollback is already done, DROP STORE_FAILED.
            # The waiting state is in place, there are no keys and no cooldown. Item 46 (a): the event by table is already
            # written by _issue — there is no second one here. Item 49 (a): CorruptedStoreError — likewise.
            return Decision(Action.DROP, Reason.STORE_FAILED)
        if d.action is Action.ACCEPT:
            pa.security_event("HARD_RESET_CONFIRMED")
        elif d.reason is Reason.RATE_LIMITED:
            return Decision(Action.DROP, Reason.RATE_LIMITED, d.packet)   # no ERR_RATE_LIMITED to Alice
        return d

    def request_pool_after_reset(self, ik_a: bytes, system_time: int) -> bytes:
        """The request of a bundle from the contact after "Accept" (12.4): called
        by the caller AFTER ACCEPT from confirm_hard_reset (the transaction of the issue is already
        committed). A fresh nonce_A (32 random bytes) is written by the request
        ProtocolA.open_request(KIND_REQ_BUNDLE, nonce, ik_a, system_time) — the previous request to
        this contact is annulled; created_at — the opened_at of the request (the node's clock); flags = 0
        (an ordinary request, not Hard Reset). The recipient IK_B in the packet and in the signed
        data is ik_a — the contact's IK known from the contact card (pre-audit item M1).
        The signature — the IK of this node. Returns REQ_BUNDLE
        (171 bytes); it does not send to the network. A failure of the signature — the request is removed, the exception
        goes out without the nonce and the key material in the text."""
        ik_a = bytes(pa._blob(ik_a, wire.IK_LEN, "IK_A"))
        own_ik = self._node.own_ik
        nonce_a = secrets.token_bytes(wire.NONCE_LEN)
        rec = self._node.open_request(pa.KIND_REQ_BUNDLE, nonce_a, ik_a, system_time)
        try:
            created_at = rec.opened_at
            signed = wire.signed_req_bundle(own_ik, ik_a, created_at, nonce_a, 0)
            sig = self._sign(signed)
            return wire.build_req_bundle(own_ik, ik_a, created_at, nonce_a, 0, sig)
        except BaseException:
            self._node.cancel_request(nonce_a)
            raise

    # ------------------------------------------------------------ the issue (one transaction)

    def _issue(self, p, system_time: int, hard_reset_confirmed: bool = False) -> Decision:
        """The issue in one transaction. Item 46 (a): storage.RowMacError (the waiting row in
        bob_reserve, the prekeys row at the issue) — after the rollback exactly one security event by table
        (protocol_a._store_integrity_event: only the code, without Contact_ID, Key_ID, the mark and the row content),
        then the exception goes to the caller. The only place of the event for the issue: handle_req_bundle lets the exception
        pass, confirm_hard_reset turns it into DROP STORE_FAILED without a second event.
        Item 49 (a): storage.CorruptedStoreError (the layout not in the format: in the store a
        SQLite layout error is wrapped, item 49 (b)) — likewise one event
        (STORE_INTEGRITY_FAILED) and the exception."""
        try:
            return self._issue_tx(p, system_time, hard_reset_confirmed)
        except (storage.RowMacError, storage.CorruptedStoreError) as e:
            pa._store_integrity_raise_event(e)    # after the rollback of the transaction, before the raise
            raise

    def _issue_tx(self, p, system_time: int, hard_reset_confirmed: bool) -> Decision:
        X25519PrivateKey = _x25519()
        store, own_ik = self._store, self._node.own_ik
        contact, nonce_a = p.ik_a, p.nonce_a

        with store.transaction():
            reserved = self._node.bob_reserve(                    # nonce_A, cooldown, waiting state
                p, system_time, hard_reset_confirmed=hard_reset_confirmed)
            if reserved.action is not Action.ACCEPT:
                if hard_reset_confirmed and reserved.reason is Reason.NONCE_REPLAY:
                    # nonce_A is already burned: this waiting state can never be confirmed
                    self._node._discard_pending_hard_reset(contact, nonce_a)
                return reserved                                   # a race: there is no record

            taken = set(store.list_key_ids(contact))
            old_active = store.list_key_ids(contact, status=storage.STATUS_ACTIVE)

            new = []                                              # (key_id, private, public)
            while len(new) < ISSUE_KEY_COUNT:
                key_id = secrets.token_bytes(4)
                if key_id in taken:
                    continue
                taken.add(key_id)
                priv = X25519PrivateKey.generate()
                new.append((key_id, priv.private_bytes_raw(),
                            priv.public_key().public_bytes_raw()))

            keys = b"".join(key_id + pub for key_id, _raw, pub in new)
            signed = wire.signed_res_bundle(contact, own_ik, nonce_a, 0, keys)
            sig = self._sign(signed)                              # a failure → rollback of everything
            response = wire.build_res_bundle(own_ik, nonce_a, 0, keys, sig)

            for key_id, raw, _pub in new:
                store.put_prekey(contact, key_id, raw, storage.STATUS_ACTIVE)
            now_ms = self._node.peek(contact, system_time).now
            for key_id in old_active:                             # 11.6; the time mark — in the same UPDATE
                store.set_status(contact, key_id, storage.STATUS_DEPRECATED, now_ms=now_ms)
            if hard_reset_confirmed:
                # The persistent part
                # of the recreation of the session — in the same transaction, before the commit. Alice's pool
                # (the keys received from this contact) AVAILABLE → DEPRECATED, the mark —
                # the same local time of receipt. epoch_keys, the msg_id cache and outbound_pending
                # are not touched. A failure (including RowMacError of alice_pool) — a rollback of the whole issue.
                store.alice_deprecate_available(contact, now_ms)

        return Decision(Action.ACCEPT, Reason.OK,
                        Issued(response=response, key_ids=tuple(k for k, _r, _p in new)))
