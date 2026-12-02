"""Layer 2, part A (Myrtana v2): time windows and caches. No network, no Tor.

Specification: docs\\protocol-v2.md, sections 1.8, 9, 11.1–11.4, 12.2, 12.5
(steps 1–5), 13.2, 17.1. The window rule of 11.1 is the decision rule; W + D is the retention period,
not a condition of acceptance.

What is here
------------
* The monotonic time floor (11.1), stored in keys.sqlite.
* The created_at window for packets 0x00, 0x01, 0x04 (11.1) — check_created_at.
* Bob: receipt of REQ_BUNDLE up to step 5 of section 12.5 inclusive (the nonce_A cache, 11.3);
  receipt of REQ_CONTACT per 1.8/13.2 up to the tombstones inclusive; the rejected_contacts tombstones (11.3).
* The msg_id cache (11.4).
* Alice: pending_requests and outbound_pending, checks of replies without created_at
  (Variant B, 11.2): RES_BUNDLE, RES_CONTACT, ERR_* (0x10–0x14).

What is NOT here (part B and later): the cooldown and the issue of a bundle (12.5, steps 6–7),
epochs, Message Key, parsing of DATA_ENVELOPE and ACK_BUNDLE, the Pending Contacts buffer and the
limit of 1 request per hour (13.2), the manual reset of the floor (11.1), the network. The module sends
nothing: each check returns a Decision, and the calling code acts on it. The module keeps no logs (1.12),
with one exception: if the signature library does not load (wire_verify.LibraryError from wire_verify.verify_*),
the packet is rejected (DROP, Reason.LIBRARY_UNAVAILABLE), the exception does not leave the module, and one
record at level WARNING is written to the logger "myrtana.protocol": only the reason code. There is no packet
kind, class name, error text, packet content, IK, Contact_ID or onion address in the record.
The second exception is the events of Hard Reset: see security_event and the section "Part B2" below;
the record format is the same — only the code.

Time is Unix, in milliseconds (like created_at in the packets). The system time is always passed as the
parameter system_time_ms; the module reads no clock itself, except for the helper function system_time_ms().

The window rule (11.1)
----------------------
    max_observed(IK) = max(max_observed(IK), system_time)  # per contact; the system clock only
    now              = max(system_time, max_observed(IK))  # age and garbage collection
    accepted:        max_observed(IK) − W ≤ created_at ≤ system_time + D
    expired:         created_at < max_observed(IK) − W
    from the future: created_at > system_time + D   -> reset BEFORE the signature check
Both bounds are inclusive. created_at of packets never affects the floor.
The floor is individual for each contact (contact_id = IK, 32 B). The floor is raised only after a
successful signature check (advance); before that only a read (peek) is made, so that an unauthenticated packet
cannot write to the database.

Order of the checks (1.8, 12.5)
-------------------------------
parse -> [REQ_BUNDLE: is IK_A known] -> window -> SIGNATURE -> cache/tombstone.
The signature is checked BEFORE the nonce_A cache is consulted (11.3): a forged packet can neither read nor fill
the cache. A repeat of a seen nonce_A — DROP; the cooldown (step 6) is not reached, because step 6 is run by the
caller only on Action.ACCEPT.

Signatures are checked only by the functions wire_verify.verify_*; there is no signature check of its own here.

The retention period is not a condition of acceptance
-----------------------------------------------------
A nonce_A record is kept until created_at + W + D, a tombstone for W + D from the moment of rejection. These periods
are used only in purge(). Acceptance of a packet is decided by the single window of 11.1. Invariant: a record is deleted
when now > created_at + W + D, and a packet with this created_at already fails the window when max_observed > created_at + W,
so a deleted record does not open a repeat (the floor of the contact only grows, see KeyStore.floor_advance).

Tables (keys.sqlite; the schema is storage.PROTOCOL_A_SCHEMA, created only by
storage.KeyStore.create(); protocol_a_db() merely returns the connection)
---------------------------------------------------------------------------
time_floor(contact_id, max_observed_ms)                       PK contact_id
    The monotonic time floor, separately for each contact (11.1).
nonce_cache(ik_a, nonce_a, created_at_ms, expires_at_ms)      PK (ik_a, nonce_a)
    Bob. Accepted REQ_BUNDLE. expires_at = created_at + W + D.
err_throttle(ik, last_sent_ms)                                 PK ik
    Throttling of outgoing ERR_* per IK (ERR_THROTTLE_MS). The table has no MAC: see section 5 of the plan.
rejected_contacts(ik_a, nonce_a, expires_at_ms)               PK (ik_a, nonce_a)
    Bob. Tombstones of rejected REQ_CONTACT. expires_at = the moment of rejection + W + D.
msg_id_cache(ik_s, msg_id, received_at_ms, created_at_ms, ttl_base_ms)
                                                              PK (ik_s, msg_id)
    The recipient of the envelope. ttl_base = max(receipt time, created_at). The length of the TTL is not stored in the
    table: it is not approved (see MSG_ID_TTL below).
pending_requests(nonce_a, kind, peer_ik, opened_at_ms, expires_at_ms)
                                                              PK nonce_a
    Alice. kind: 1 = REQ_BUNDLE, 4 = REQ_CONTACT. peer_ik is the IK of the addressee, or
    NULL (REQ_CONTACT by address, the IK is not yet known).
outbound_pending(msg_id, peer_ik, created_at_ms, status)      PK msg_id
    The sender of the envelope. status: OPEN | CLOSED | EXPIRED_ON_RECIPIENT.
    Only what the check of 11.2 and section 9 need; the queue and the payload are part B.
pending_hard_reset(ik_a, nonce_a, created_at_ms, received_at_ms, expires_at_ms, request)
                                                              PK ik_a
    Bob. A REQ_BUNDLE with HARD_RESET_FLAG awaiting confirmation by a person (12.6, part B2,
    the Hard Reset design document). One row per contact; expires_at = created_at + W; request is the original packet,
    171 bytes, for a repeated signature check on "Accept". The same table also keeps RES_CONTACT from a known IK
    (Alice; ik_a = IK_B, nonce_a = the nonce_A of the packet, created_at_ms = the time of receipt, request — 3731 bytes)
    until confirm_res_contact. Rows are told apart by the length of request (171 / 3731, _phr_row): the functions of
    scenario A do not see rows of 3731 bytes, confirm_res_contact does not see rows of 171; purge removes both by
    expires_at. Covered by row_mac and state_mac in format 2 (docs\\integrity-layer-v1.md, item 36): read and written only
    through storage.KeyStore.pending_hard_reset_rows/get/put/delete; there is no direct SQL to the table here.
    A MAC mismatch is storage.RowMacError: on the network path (hold_hard_reset) and on "Accept" (hard_reset_prepare,
    BobIssuer.confirm_hard_reset; item 44) — DROP STORE_FAILED without a change of state; on "Reject", the list,
    purge and the ordinary issue — an exception after the rollback of the transaction. In all these cases, except the
    ordinary issue, a security event for the table is written (items 43, 44; see STORE_INTEGRITY_CODES).

Implementation decisions (they are not in the specification) are marked in the code with the words
"IMPLEMENTER DECISION".

MSG_ID_TTL
----------
The TTL of the msg_id cache = W + D = 7 days 5 minutes (11.4). The default value is MSG_ID_TTL_MS; the caller may pass its own.

Part B1 (the rules of the plan, stage 2)
----------------------------------------
* Bob: a cooldown of REQ_BUNDLE of 10 minutes per contact (table bob_cooldown). A repeat of nonce_A → DROP;
  an active cooldown → ERR_RATE_LIMITED with retry_after_s, and nonce_A is not written in that case.
* Alice: ERR_RATE_LIMITED does not change the request; ERR_STALE_REQUEST cancels the request.

Part B2, item 35a: confirmation of Hard Reset (12.6, Scenario A)
------------------------------------------------------------------
Design notes:
* hold_hard_reset — a valid request with the flag from a known contact (after the window, the signature and the
  repeat check; the cooldown does not apply to receiving a request with the flag) is saved to pending_hard_reset.
  A repeat of the same nonce_A — the same waiting state; a new nonce_A replaces the waiting state only when its
  created_at is strictly greater than that of the waiting state (the old nonce_A is burned in nonce_cache),
  otherwise DROP/HARD_RESET_SUPERSEDED without changes. There is no network reply.
* list_pending_hard_reset — live waiting states (now ≤ created_at + W).
* reject_hard_reset — a rejection without a network reply; nonce_A is burned.
* hard_reset_prepare — checks before issuing on "Accept": the row, the contact, a REPEATED signature check of the saved
  packet, the window. Issue — protocol_b1b.
* bob_reserve(hard_reset_confirmed=True) removes only the check of HARD_RESET_FLAG; the repeat of nonce_A and the
  cooldown still apply. In the same transaction the waiting state is deleted: on confirmation, exactly that pair —
  otherwise HardResetNotPending; on an ordinary issue without the flag — the whole waiting state of the contact.
* Security log: the project has no separate log; events are written to the logger "myrtana.protocol"
  at level WARNING, the message is only the event code (HARD_RESET_CONFIRMED, HARD_RESET_REJECTED,
  HARD_RESET_BAD_SIGNATURE, HARD_RESET_UNKNOWN_SENDER), without IK, Contact_ID, nonce_A and the packet content.
"""

import collections
import enum
import logging
import sqlite3
import time
from dataclasses import dataclass
from typing import Callable, Optional

import epoch
import hpke
import storage
import wire
import wire_verify as wv

_log = logging.getLogger("myrtana.protocol")

__all__ = [
    "PendingContacts", "PendingAdmit", "PENDING_CONTACTS_CAP", "PENDING_CONTACTS_CAPACITY",
    "PENDING_CONTACTS_TTL_S", "PENDING_CONTACTS_TTL_MS",
    "ERR_THROTTLE_MS",
    "W_MS", "Q_MS", "D_MS", "L_MAX_MS", "EPOCH_MAX", "NONCE_RETENTION_MS",
    "TOMBSTONE_TTL_MS", "PENDING_TTL_REQ_BUNDLE_MS", "PENDING_TTL_REQ_CONTACT_MS",
    "COOLDOWN_REQ_BUNDLE_MS", "MSG_ID_TTL_MS",
    "Window", "Action", "Reason", "MsgIdResult", "TimeView", "Decision", "RateLimited",
    "PendingRequest", "OutboundRecord", "check_created_at", "system_time_ms",
    "ProtocolA", "PendingHardReset", "HardResetNotPending", "security_event",
    "HARD_RESET_TTL_MS", "PHR_LEN_HARD_RESET", "PHR_LEN_RES_CONTACT",
]

# ---------------------------------------------------------------- constants (17.1)

W_S = 604800       # recv_window
Q_S = 518400       # queue_days
D_S = 300          # clock_drift
L_MAX_S = 120      # delivery timeout
EPOCH_MAX = epoch.MAX_MSG_INDEX    # 12.1: the single source is epoch.py (audit cosmetics)

W_MS = W_S * 1000
Q_MS = Q_S * 1000
D_MS = D_S * 1000
L_MAX_MS = L_MAX_S * 1000

# Invariant 17.1: Q ≤ W − (D + L_max).
assert Q_S <= W_S - (D_S + L_MAX_S)

NONCE_RETENTION_MS = W_MS + D_MS   # 11.3: the retention period of a nonce_A record from created_at
TOMBSTONE_TTL_MS = W_MS + D_MS     # 11.3: TTL of the tombstone
PENDING_TTL_REQ_BUNDLE_MS = Q_MS   # 12.2: cleanup of hanging requests
# IMPLEMENTER DECISION: for a REQ_CONTACT request the specification names no local TTL;
# W is taken — the period after which Alice passes to "Timeout" (13.1).
PENDING_TTL_REQ_CONTACT_MS = W_MS
COOLDOWN_REQ_BUNDLE_MS = 10 * 60 * 1000   # 12.5, step 6: one REQ_BUNDLE per 10 minutes per contact
# Decision: outgoing ERR_* for one IK (ERR_STALE_REQUEST — REPLY_STALE, ERR_EXPIRED — REPLY_EXPIRED,
# ERR_KEY_LOST — REPLY_KEY_LOST) share one window per IK: no more often than once per 10 minutes; the others are silent.
#
ERR_THROTTLE_MS = 10 * 60 * 1000
MSG_ID_TTL_MS = W_MS + D_MS               # 11.4: TTL of the msg_id cache = W + D
HARD_RESET_TTL_MS = W_MS                  # 12.6, B2: the waiting state of Hard Reset lives until created_at + W

KIND_REQ_BUNDLE = wire.T_REQ_BUNDLE     # 1
KIND_REQ_CONTACT = wire.T_REQ_CONTACT   # 4

# Row layout: the rows of pending_hard_reset are told apart by the length of request —
# 171 bytes (REQ_BUNDLE, scenario A) and 3731 bytes (RES_CONTACT, scenario B). The functions of
# scenario A see only the rows of 171, the functions of scenario B — only those of 3731 (_phr_row).
PHR_LEN_HARD_RESET = wire.REQ_BUNDLE_LEN    # 171, scenario A
PHR_LEN_RES_CONTACT = wire.RES_CONTACT_LEN  # 3731, scenario B

NONCE_BLOCK_OFFSET = wire.NONCE_LEN + 1   # ACK_BUNDLE block: nonce_A || count || keys
STATUS_OPEN = "OPEN"
STATUS_CLOSED = "CLOSED"
STATUS_EXPIRED_ON_RECIPIENT = "EXPIRED_ON_RECIPIENT"
_OUTBOUND_STATUSES = (STATUS_OPEN, STATUS_CLOSED, STATUS_EXPIRED_ON_RECIPIENT)

# The upper bound of the system time: all values written to SQLite
# (time + W + D, time + TTL) must fit into signed 64-bit integers.
_MAX_TIME_MS = 1 << 62


# ---------------------------------------------------------------- decision types

class Window(enum.Enum):
    """The result of the created_at window check (11.1)."""
    OK = "OK"
    EXPIRED = "EXPIRED"   # created_at < max_observed − W
    FUTURE = "FUTURE"     # created_at > system_time + D


class Action(enum.Enum):
    ACCEPT = "ACCEPT"            # the checks of part A passed, the caller continues
    DROP = "DROP"                # a silent reset: there is no network reply, the state does not change
    REPLY_STALE = "REPLY_STALE"  # REQ_BUNDLE only: the caller sends a signed ERR_STALE_REQUEST
    REPLY_RATE_LIMITED = "REPLY_RATE_LIMITED"  # REQ_BUNDLE only: ERR_RATE_LIMITED, nonce_A is not burned
    REPLY_EXPIRED = "REPLY_EXPIRED"            # a DATA_ENVELOPE older than 7 days: the caller sends ERR_EXPIRED (9)
    REPLY_EPOCH_EXCEEDED = "REPLY_EPOCH_EXCEEDED"  # msg_index > 50: the caller sends ERR_EPOCH_EXCEEDED (9)
    REPLY_KEY_LOST = "REPLY_KEY_LOST"          # there is no epoch or pre-key key: the caller sends ERR_KEY_LOST (17.3)
    REPLY_ACK = "REPLY_ACK"                    # a repeat of msg_id from the cache: the caller sends ACK_BUNDLE DUPLICATE (11.4)


class Reason(enum.Enum):
    OK = "OK"
    MALFORMED = "MALFORMED"                # version, type, length, layout
    UNKNOWN_SENDER = "UNKNOWN_SENDER"      # REQ_BUNDLE from an unknown IK (1.10)
    FUTURE = "FUTURE"                      # reset before the signature
    ERR_THROTTLED = "ERR_THROTTLED"        # an outgoing ERR to this IK was already sent in the last 10 minutes
    EXPIRED = "EXPIRED"                    # outside the window into the past
    BAD_SIGNATURE = "BAD_SIGNATURE"
    NONCE_REPLAY = "NONCE_REPLAY"          # nonce_A is already in the cache (11.3)
    RATE_LIMITED = "RATE_LIMITED"          # the cooldown of 12.5, step 6 is still in effect
    TOMBSTONE = "TOMBSTONE"                # (IK_A, nonce_A) was rejected earlier (11.3)
    NO_PENDING = "NO_PENDING"              # there is no open request with such nonce_A (11.2)
    PENDING_EXPIRED = "PENDING_EXPIRED"    # the local TTL of the request has expired (11.2)
    KIND_MISMATCH = "KIND_MISMATCH"        # a reply of a type other than the request's
    SIGNER_MISMATCH = "SIGNER_MISMATCH"    # the signer is not the addressee of the request or message
    NO_OUTBOUND = "NO_OUTBOUND"            # there is no outbound_pending record (11.2)
    OUTBOUND_CLOSED = "OUTBOUND_CLOSED"    # the record is closed (11.2)
    STORE_FAILED = "STORE_FAILED"          # Alice's pool was not written: nonce_A is not burned (12.2)
    EPOCH_INDEX_ZERO = "EPOCH_INDEX_ZERO"  # msg_index = 0: discarded without an error (12.1)
    EPOCH_EXCEEDED = "EPOCH_EXCEEDED"      # msg_index > 50 (9, 12.4)
    BAD_MAC = "BAD_MAC"                    # AEAD/MAC failed: silently, the state does not change (17.3)
    KEY_LOST = "KEY_LOST"                  # there is no pre-key or epoch state (17.3)
    DUPLICATE_INIT = "DUPLICATE_INIT"      # a repeated IS_EPOCH_INIT with the same epoch_id (17.3)
    STALE_INDEX = "STALE_INDEX"            # msg_index <= last_msg_index: silently (17.3)
    INIT_INDEX = "INIT_INDEX"              # IS_EPOCH_INIT with msg_index not 1 (17.3)
    DUPLICATE_MSG_ID = "DUPLICATE_MSG_ID"  # (IK_S, msg_id) is already in the cache: the state does not change, ACK DUPLICATE (11.4)
    HARD_RESET_UNCONFIRMED = "HARD_RESET_UNCONFIRMED"  # REQ_BUNDLE with HARD_RESET_FLAG: RES_BUNDLE is not issued before confirmation by a person (12.5, 12.6)
    # A Hard Reset waiting state with another nonce_A and created_at
    # not less than that of the new request — the new request is discarded, the waiting state and nonce_cache do not change.
    HARD_RESET_SUPERSEDED = "HARD_RESET_SUPERSEDED"
    LIBRARY_UNAVAILABLE = "LIBRARY_UNAVAILABLE"   # the signature library does not load
    # Scenario B (12.6, step 4): RES_CONTACT from an already known IK_B is saved in
    # pending_hard_reset (a row of 3731 bytes) until explicit confirmation by a person
    # (confirm_res_contact). There is no network reply; the packet is not returned to the caller.
    RES_CONTACT_UNCONFIRMED = "RES_CONTACT_UNCONFIRMED"
    # The nonce_A of the saved RES_CONTACT does not match the nonce_a of the waiting row.
    NONCE_MISMATCH = "NONCE_MISMATCH"
    # RES_CONTACT for a request without peer_ik: IK_B is not in the address book, and the TOFU is not confirmed
    # by the caller (tofu_confirm is not set, returned not True or raised an exception). The request
    # stays open, nonce_A is not burned.
    TOFU_UNCONFIRMED = "TOFU_UNCONFIRMED"
    # Pre-audit item M1: the IK_B field of REQ_BUNDLE is not this node's own IK (for example a
    # request that a contact forwarded to another node). Silent drop before the signature check:
    # no reply, no nonce_A, no cooldown, the floor does not change.
    WRONG_RECIPIENT = "WRONG_RECIPIENT"


class MsgIdResult(enum.Enum):
    NEW = "NEW"
    DUPLICATE = "DUPLICATE"   # 11.4: the state does not change; the reply is ACK_BUNDLE with ack_kind = DUPLICATE


@dataclass(frozen=True)
class TimeView:
    """A snapshot of the time after the update of the floor (11.1)."""
    system_time: int
    max_observed: int

    @property
    def now(self) -> int:
        """now = max(system_time, max_observed) — for age and garbage collection."""
        return max(self.system_time, self.max_observed)


@dataclass(frozen=True)
class PendingRequest:
    nonce_a: bytes
    kind: int
    peer_ik: Optional[bytes]
    opened_at: int
    expires_at: int


@dataclass(frozen=True)
class OutboundRecord:
    msg_id: bytes
    peer_ik: bytes
    created_at: int
    status: str


@dataclass(frozen=True)
class RateLimited:
    """The data for ERR_RATE_LIMITED (section 9): the echo of nonce_A, retry_after_s and the addressee of the reply
    ik_a — the IK_A of the checked REQ_BUNDLE (stage 2, package 1, IK_A completion)."""
    nonce_a: bytes
    retry_after_s: int
    ik_a: bytes


@dataclass(frozen=True)
class Decision:
    """The decision of the check. packet is filled only for ACCEPT, REPLY_* and DROP with
    HARD_RESET_UNCONFIRMED (the request for the Hard Reset screen, 12.6); plaintext — for ACCEPT
    of the envelope after decryption (receive_envelope)."""
    action: Action
    reason: Reason
    packet: object = None
    plaintext: Optional[bytes] = None
    # ACK_BUNDLE (6) for the recipient-sender of the envelope: NEW on ACCEPT, DUPLICATE on
    # REPLY_ACK. None — the ACK is not issued: either the signer ack_signer is not set (ProtocolA without
    # a signing key), or the decision does not assume an ACK (errors, DROP, lost key).
    ack: Optional[bytes] = None

    @property
    def accepted(self) -> bool:
        return self.action is Action.ACCEPT


@dataclass(frozen=True)
class PendingHardReset:
    """A waiting Hard Reset request (12.6) — for the interface, without the raw packet.
    The Safety Number is computed by the interface itself from ik_a."""
    ik_a: bytes
    nonce_a: bytes
    created_at_ms: int
    received_at_ms: int
    expires_at_ms: int


class HardResetNotPending(Exception):
    """There is no waiting state with this pair (IK_A, nonce_A): it was replaced by a new request, rejected, expired and
    removed, or already confirmed. The interface updates the list."""


def security_event(code: str) -> None:
    """A security log event. There is no separate log:
    a record in the logger "myrtana.protocol", level WARNING, the message is only the event code.
    The record contains no contact identifier, nonce_A or packet content."""
    _log.warning(code)


# STORE_FAILED because of a
# damaged row (storage.RowMacError: row_mac or state_mac) — a security event.
# The code is the table in which the MAC did not match; an unknown table — the common code. There is no IK of the contact,
# no Key_ID, no epoch_id, no nonce, and no exception text or row content in the record.
STORE_INTEGRITY_FAILED = "STORE_INTEGRITY_FAILED"
# The incoming text is not written to the chat (messages) — only the code, without the text,
# the contact and msg_id. The receipt is not cancelled: Decision ACCEPT carries the plaintext as before.
MESSAGE_STORE_FAILED = "MESSAGE_STORE_FAILED"


def _message_store_in(store, contact: bytes, msg_id: bytes, ts_ms: int, plaintext) -> None:
    """the write of IN (status RECEIVED) to messages inside the receive_envelope transaction.
    A store without messages_put — nothing. A refusal (text outside 1..4096 bytes or not UTF-8, a repeat of
    msg_id, a store failure) — the event MESSAGE_STORE_FAILED; a failed SQLite insert rolls back only its own statement,
    the state of the epoch and msg_id remain in the transaction. If SQLite rolled back the whole transaction, the
    exception propagates (the receipt is rejected as a write failure)."""
    put = getattr(store, "messages_put", None)
    if put is None:
        return
    try:
        put(contact, msg_id, storage.MSG_DIR_IN, storage.MSG_STATUS_RECEIVED, ts_ms, plaintext)
    except (storage.StorageError, sqlite3.Error, ValueError):
        db = getattr(store, "protocol_a_db", None)
        if db is not None and not db().in_transaction:
            raise
        security_event(MESSAGE_STORE_FAILED)


STORE_INTEGRITY_CODES = {
    storage.TABLE_PREKEYS: "STORE_INTEGRITY_PREKEYS",
    storage.TABLE_EPOCH_KEYS: "STORE_INTEGRITY_EPOCH",
    storage.TABLE_ALICE_POOL: "STORE_INTEGRITY_ALICE_POOL",
    storage.TABLE_PENDING_HARD_RESET: "STORE_INTEGRITY_PENDING_HARD_RESET",
}


def _store_integrity_code(exc: BaseException) -> Optional[str]:
    """The event code for a damaged row, or None (a write failure, a Key_ID collision, and so on)."""
    if not isinstance(exc, storage.RowMacError):
        return None
    return STORE_INTEGRITY_CODES.get(getattr(exc, "table", None), STORE_INTEGRITY_FAILED)


def _store_integrity_event(exc: BaseException) -> None:
    """A security event if the reason is a damaged row (RowMacError); otherwise nothing.
    Item 44: it is called also where the exception is then passed to the caller (list,
    "Reject", purge) — the event is written BEFORE the raise.
 (audit cosmetics 70): the flag _EVENT_WRITTEN is set on the exception right after
    the write and is checked here and in _store_integrity_raise_event — one refusal, one event,
    even if the exception passes both handlers."""
    if getattr(exc, _EVENT_WRITTEN, False):
        return
    code = _store_integrity_code(exc)
    if code is not None:
        security_event(code)
        setattr(exc, _EVENT_WRITTEN, True)


def _drop_store_failed(exc: BaseException) -> Decision:
    """DROP STORE_FAILED; if the reason is a damaged row, a security event goes before it
    (security_event, only the code). Other reasons of STORE_FAILED write no event."""
    _store_integrity_event(exc)
    return _drop(Reason.STORE_FAILED)


def _drop_store_integrity(exc: BaseException) -> Decision:
    """Item 46 (b): the common handler of the waiting path of Hard Reset (hold_hard_reset,
    hard_reset_prepare) for storage.RowMacError and storage.CorruptedStoreError — DROP
    STORE_FAILED and exactly one event: RowMacError — the code by table (unknown —
    STORE_INTEGRITY_FAILED); CorruptedStoreError (the structure of the database is not in the format) — the table
    is unknown, STORE_INTEGRITY_FAILED (as in open_store). Only the event code.
    Item 47: the same handler on all paths with the decision DROP STORE_FAILED —
    accept_res_bundle, check_ack_bundle, receive_envelope (other write failures there go through
    _drop_store_failed, without an event)."""
    _store_integrity_raise_event(exc)
    return _drop(Reason.STORE_FAILED)


def _store_integrity_raise_event(exc: BaseException) -> None:
    """Item 49 (a): exactly one event for storage.RowMacError or storage.CorruptedStoreError
    — the code by table (unknown, including CorruptedStoreError, — STORE_INTEGRITY_FAILED).
    For the paths without a decision (list_pending_hard_reset, reject_hard_reset, purge,
    protocol_b1b.BobIssuer._issue): the event is written before the raise, the exception stays with
    the caller. Common with _drop_store_integrity; only the event code.
    Item 64 (a): an exception from _store_sql already carries the event (_EVENT_WRITTEN) — there is no second one."""
    if getattr(exc, _EVENT_WRITTEN, False):
        return
    security_event(_store_integrity_code(exc) or STORE_INTEGRITY_FAILED)
    setattr(exc, _EVENT_WRITTEN, True)


# Item 64 (a): the flag "event already written" on the exception (exactly one event per refusal).
_EVENT_WRITTEN = storage._EVENT_WRITTEN     # the same line that KeyStore.open sets


def _store_sql(method, *args):
    """Item 64 (a),: the tables of part A (time_floor, nonce_cache, err_throttle,
    bob_cooldown, rejected_contacts, msg_id_cache, pending_requests, outbound_pending) — only
    through the methods of KeyStore. A layout error (no table or column, a file that is not a database —
    storage._is_layout_error) arrives as storage.CorruptedStoreError from _layout_guard; here
    it is turned into a constant text with the event STORE_INTEGRITY_FAILED (the protocol table is not
    in STORE_INTEGRITY_CODES), the original SQLite error goes to __cause__, the flag _EVENT_WRITTEN.
    The event is written here because such an error also leaves from methods without a decision (check_*, peek, advance);
    the handlers _drop_store_integrity and _store_integrity_raise_event write no second event. Other exceptions
    ("database is locked", sqlite3.IntegrityError and the like) pass through unchanged and without an event."""
    try:
        return method(*args)
    except storage.CorruptedStoreError as e:
        if getattr(e, _EVENT_WRITTEN, False):
            raise
        err = storage.CorruptedStoreError("protocol table layout does not match the format")
        security_event(STORE_INTEGRITY_FAILED)
        setattr(err, _EVENT_WRITTEN, True)
        raise err from e.__cause__


class _PrekeyBlobError(storage.RowMacError):
    """Item 44 (d): the pre-key blob is not decrypted (get_prekey → InvalidTag) on receipt of IS_EPOCH_INIT.
    Inside receive_envelope it is equated with a damaged row of prekeys: the transaction is rolled back, the event
    STORE_INTEGRITY_PREKEYS is written, DROP STORE_FAILED. It does not leave the module; the text is constant,
    without Contact_ID and Key_ID."""

    def __init__(self):
        super().__init__("prekey blob cannot be decrypted", table=storage.TABLE_PREKEYS)


class _PrekeyRowGoneError(storage.RowMacError):
    """Item 64 (a): the pre-key row, checked by get_prekey_meta in the same transaction, is not found when it moves to USED
    (mark_prekey_used) (KeyNotFoundError) — an integrity violation of the table prekeys: rollback, the event
    STORE_INTEGRITY_PREKEYS, DROP STORE_FAILED. The ver desynchronisation is reported by storage itself as RowMacError
    of the table prekeys. It does not leave the module; the text is constant.
    the same if get_prekey_meta finds the row but get_prekey raises KeyNotFoundError in the same transaction
    (a mismatch of metadata and row) — not ERR_KEY_LOST."""

    def __init__(self):
        super().__init__("prekey row disappeared before the transition to USED",
                         table=storage.TABLE_PREKEYS)


def open_store(path, password: str, *, now_ms: Optional[int] = None) -> storage.KeyStore:
    """storage.KeyStore.open (items 43, 44). the security event
    STORE_INTEGRITY_FAILED on RowMacError or CorruptedStoreError of the opening is written by
    storage.KeyStore.open itself (exactly one, the flag _EVENT_WRITTEN on the exception); there is no second
    event here — the exception passes to the caller unchanged."""
    return storage.KeyStore.open(path, password, now_ms=now_ms)


def _drop(reason: Reason) -> Decision:
    return Decision(Action.DROP, reason)


def _drop_library_unavailable() -> Decision:
    """The signature library is unavailable: the packet is not accepted, a log record, without a crash.

    The log message is only the reason code. The exception is not passed here:
    its class, text and traceback are not logged, nor is the packet kind.
"""
    _log.warning(Reason.LIBRARY_UNAVAILABLE.value)
    return _drop(Reason.LIBRARY_UNAVAILABLE)


# ---------------------------------------------------------------- pure functions

def system_time_ms() -> int:
    """The system clock, ms. The only place where the module reads the clock."""
    return time.time_ns() // 1_000_000


def _time(value, name: str) -> int:
    if type(value) is not int or not 0 <= value <= _MAX_TIME_MS:
        raise ValueError(f"{name}: expected an integer number of milliseconds, 0..2^62")
    return value


def _blob(value, length: int, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)) or len(value) != length:
        raise ValueError(f"{name}: expected {length} bytes")
    return bytes(value)


def _ttl(value, name: str) -> int:
    if type(value) is not int or not 0 < value <= _MAX_TIME_MS:
        raise ValueError(f"{name}: expected a positive integer number of milliseconds")
    return value


def check_created_at(created_at: int, view: TimeView) -> Window:
    """The window 11.1. Both bounds are inclusive.

    The future is checked first (such a packet is reset before the signature), then
    the expiry. created_at is as in the packet, u64; it does not affect the floor.
"""
    if type(created_at) is not int or created_at < 0:
        raise ValueError("created_at: expected a non-negative integer")
    if created_at > view.system_time + D_MS:
        return Window.FUTURE
    if created_at < view.max_observed - W_MS:
        return Window.EXPIRED
    return Window.OK


# ---------------------------------------------------------------- state

# ---------------------------------------------------------------- the Pending Contacts buffer (13.2)

# 13.2 / L5: the capacity of the buffer of incoming REQ_CONTACT, in slots; in memory, cleared on restart.
PENDING_CONTACTS_CAPACITY = 20
PENDING_CONTACTS_CAP = PENDING_CONTACTS_CAPACITY   # the old name, kept for compatibility
# 13.2: the lifetime of a slot is W (604800 s); after it the slot is freed without a network response.
PENDING_CONTACTS_TTL_S = W_S
PENDING_CONTACTS_TTL_MS = PENDING_CONTACTS_TTL_S * 1000


class PendingAdmit(enum.Enum):
    ADDED = "ADDED"          # a free slot is taken
    DUPLICATE = "DUPLICATE"  # the same nonce_A is already in the buffer: no new slot is created (13.2)
    REPLACED = "REPLACED"    # the same IK_A, created_at is newer: the slot is overwritten
    EVICTED = "EVICTED"      # the buffer is full: the earliest received request is evicted
    DROPPED = "DROPPED"      # Silent Drop: not newer than the slot of the same IK, or received not later
                             # than the earliest received slot of a full buffer


class PendingContacts:
    """The buffer of incoming REQ_CONTACT (13.2). Memory only; cleared on restart.

    The buffer has PENDING_CONTACTS_CAPACITY (20) slots. Flood protection outside the buffer: Tor PoW
    (layer 3) and the per-IK limit plus the node-wide quota in link.ReqContactRateLimiter (L5).
    The rules apply ONLY after a successful signature check (wire_verify):
      * one slot per IK_A; a newer created_at overwrites the older slot of the same IK;
      * the buffer is full — the slot with the earliest time of RECEIPT by this node (received_at)
        is evicted (on equality — the first one in insertion order). created_at is chosen by the
        sender and plays no part in the choice, so a forged created_at neither protects a slot nor
        pushes out a legitimate one. A new request evicts only if it was received strictly later
        than the slot it replaces; its created_at may be older than that slot's;
      * the same nonce_A is already there — no new slot is created;
      * expiry (13.2, lifetime W): at the start of every admit, before any other rule, each slot with
        created_at < now - PENDING_CONTACTS_TTL_MS is freed silently (the expiry rule of 11.1,
        strict: a slot exactly W old remains). now = max(received_at of this call, the latest
        received_at seen by the buffer) — the monotonic receive floor of the buffer, the analogue of
        now = max(system_time, max_observed) used by purge(): a step back of the clock frees nothing
        early. Freeing sends nothing to the network and does not touch the node-wide quota.
    Slot: nonce_A -> (IK_A, created_at, received_at). The OrderedDict order is the order of insertion.

    received_at — the system time of receipt (ms) passed by the caller (link.Link passes system_time).
    None — a logical receive clock of the buffer: one tick after the latest receive time seen, so
    calls without a time are ordered by arrival.
"""

    def __init__(self, capacity: int = PENDING_CONTACTS_CAPACITY):
        if type(capacity) is not int or capacity < 1:
            raise ValueError("capacity: a positive integer")
        self._cap = capacity
        self._slots: "collections.OrderedDict[bytes, tuple[bytes, int, int]]" = collections.OrderedDict()
        self._latest_rx = 0                # the latest received_at seen (for received_at=None)

    def __len__(self) -> int:
        return len(self._slots)

    def admit(self, ik_a: bytes, nonce_a: bytes, created_at: int,
              received_at: Optional[int] = None) -> PendingAdmit:
        """Accept a REQ_CONTACT request into the buffer. Call after the signature check."""
        ik_a = _blob(ik_a, wire.IK_LEN, "IK_A")
        nonce_a = _blob(nonce_a, wire.NONCE_LEN, "nonce_A")
        created_at = _time(created_at, "created_at")
        if received_at is None:
            received_at = min(self._latest_rx + 1, _MAX_TIME_MS)
        received_at = _time(received_at, "received_at")
        self._latest_rx = max(self._latest_rx, received_at)
        self._expire(self._latest_rx)
        if nonce_a in self._slots:
            return PendingAdmit.DUPLICATE
        same_ik = [n for n, (ik, _, _) in self._slots.items() if ik == ik_a]
        if same_ik:
            old = same_ik[0]
            if created_at <= self._slots[old][1]:
                return PendingAdmit.DROPPED
            del self._slots[old]
            self._slots[nonce_a] = (ik_a, created_at, received_at)
            return PendingAdmit.REPLACED
        if len(self._slots) < self._cap:
            self._slots[nonce_a] = (ik_a, created_at, received_at)
            return PendingAdmit.ADDED
        # the earliest received slot; on equality — the first one in insertion order
        oldest = min(self._slots, key=lambda n: self._slots[n][2])
        if received_at <= self._slots[oldest][2]:
            return PendingAdmit.DROPPED
        del self._slots[oldest]
        self._slots[nonce_a] = (ik_a, created_at, received_at)
        return PendingAdmit.EVICTED

    def _expire(self, now: int) -> int:
        """Free the slots whose created_at < now - PENDING_CONTACTS_TTL_MS (11.1, strict: on equality
        the slot remains). Memory only: no network response, no event, no quota. Returns the count."""
        limit = now - PENDING_CONTACTS_TTL_MS
        stale = [n for n, (_, created_at, _) in self._slots.items() if created_at < limit]
        for n in stale:
            del self._slots[n]
        return len(stale)

    def __contains__(self, nonce_a) -> bool:
        """True — a slot with this nonce_A is in the buffer (a read without a change)."""
        return bytes(nonce_a) in self._slots if isinstance(nonce_a, (bytes, bytearray)) else False

    def remove(self, nonce_a: bytes) -> bool:
        """Remove a slot (accepted or rejected by the user). True — the slot existed."""
        return self._slots.pop(_blob(nonce_a, wire.NONCE_LEN, "nonce_A"), None) is not None

    def clear(self) -> int:
        """"Reset all new requests". Returns the number of removed slots."""
        n = len(self._slots)
        self._slots.clear()
        return n


class ProtocolA:
    """The windows and caches of part A over an open storage.KeyStore.

    own_ik — the public IK of this node (32 bytes): it is the addressee in the signed data of the replies
    (RES_*, ERR_*); it is not in the packets.
"""

    def __init__(self, store: storage.KeyStore, own_ik: bytes,
                 ack_signer: Optional[Callable[[bytes], bytes]] = None):
        """ack_signer — the signer of ACK_BUNDLE: a function bytes -> signature (64 bytes) with the key IK_B
        (own_ik). It is assembled by the calling code, for example through the signing function of part B1b with the seed IK_B;
        the module itself does no signing and keeps no secret. None — no ACK is issued
        (Decision.ack = None)."""
        self._own_ik = _blob(own_ik, wire.IK_LEN, "own_ik")
        self._store = store                # pending_hard_reset — through the storage methods (MAC)
        self._ack_signer = ack_signer

    @property
    def own_ik(self) -> bytes:
        """The public IK of this node (for part B1b and the signature checks)."""
        return self._own_ik

    def _build_ack(self, ik_a: bytes, msg_id: bytes, ack_kind: int) -> Optional[bytes]:
        """ACK_BUNDLE without a bundle block (flags = 0): signed with IK_B. IK_A is the addressee of the packet,
        the sender of the envelope (6). The bundle block is not added here: the refill is only in reply
        to an open REQ_BUNDLE (6), and this function does not know it. Without a signer — None."""
        if self._ack_signer is None:
            return None
        signed = wire.signed_ack_bundle(ik_a, self._own_ik, msg_id, ack_kind, 0, b"")
        sig = self._ack_signer(signed)
        return wire.build_ack_bundle(self._own_ik, msg_id, ack_kind, 0, b"", sig)

    # ------------------------------------------------------------ transactions

    def _tx(self):
        """The storage transaction: opening with an immediate lock, COMMIT or
        ROLLBACK, recomputing the MAC of the changed tables — in KeyStore.transaction()."""
        return self._store.transaction()

    # ------------------------------------------------------------ the time floor (11.1)

    def _local_view(self, system_time: int) -> TimeView:
        """The local TTL of requests: the node's own system clock is recorded in the field of the node's own
        IK (it does not depend on the packets); the floor is the maximum over all rows."""
        self.advance(self._own_ik, system_time)
        return self.peek(None, system_time)

    def _floor_of(self, ik: Optional[bytes]) -> int:
        """The floor from the database (ms). ik = None — the maximum over all contacts (0 if the table is empty).
        Read only."""
        if ik is not None:
            ik = _blob(ik, wire.IK_LEN, "IK")
        return _store_sql(self._store.time_floor_get, ik)

    def max_observed(self, ik: Optional[bytes] = None) -> int:
        """The current floor (ms) of the contact, as written in the database. The floor is not changed."""
        return self._floor_of(ik)

    def peek(self, ik: Optional[bytes], system_time: int) -> TimeView:
        """A snapshot of the time WITHOUT writing the floor: for packets before the signature check.

        ik = None — contact-independent operations (garbage collection, opening a request by address):
        the floor is taken as the maximum over all contacts.
"""
        system_time = _time(system_time, "system_time")
        floor = self._floor_of(ik)
        return TimeView(system_time=system_time, max_observed=max(floor, system_time))

    def advance(self, ik: bytes, system_time: int) -> TimeView:
        """max_observed(IK) = max(max_observed(IK), system_time); return the snapshot of the time.

        The only place where the floor changes. Call ONLY after a successful signature check of the packet
        from this contact. The source is the system clock; the floor only grows (the UPDATE takes the maximum in the
        database itself). IMPLEMENTER DECISION: the floor is stored in keys.sqlite and survives a restart
        (otherwise a clock rollback with a restart would reopen the window).
"""
        ik = _blob(ik, wire.IK_LEN, "IK")
        system_time = _time(system_time, "system_time")
        _store_sql(self._store.floor_advance, ik, system_time)   #
        return self.peek(ik, system_time)

    # ------------------------------------------------------------ Bob: REQ_BUNDLE (12.5, steps 1–5)

    def check_req_bundle(self, data: bytes, system_time: int,
                         is_known_contact: Callable[[bytes], bool]) -> Decision:
        """Steps 1–6 of section 12.5. The issue of the bundle (step 7) belongs to the caller, and only
        on Action.ACCEPT.

        ACCEPT             — the signature is valid, created_at is in the window, nonce_A is new, there is no cooldown.
                             Nothing is written: the write is bob_reserve in the transaction of the bundle issue
                             (part B1b).
        REPLY_STALE        — the signature of a known contact is valid, created_at is expired:
                             the caller sends ERR_STALE_REQUEST. The cache is not touched.
        REPLY_RATE_LIMITED — the cooldown is in effect: the caller sends ERR_RATE_LIMITED
                             (packet — RateLimited). nonce_A is not written. A request with
                             HARD_RESET_FLAG is not answered this way.
        DROP               — everything else, without a reply. Including HARD_RESET_FLAG
                             from a known contact (Reason.HARD_RESET_UNCONFIRMED,
                             packet — the request): RES_BUNDLE is not issued before confirmation by a person
                             (12.5, 12.6). Nothing is written.

        IMPLEMENTER DECISION (open question 17.2): ERR_STALE_REQUEST — only
        for an expiry into the past; a packet from the future (created_at > system_time + D)
        is reset before the signature without a reply.
"""
        try:                                                    # step 1
            p = wire.parse_req_bundle(bytes(data))
        except wire.ParseError:
            return _drop(Reason.MALFORMED)
        if p.ik_b != self._own_ik:                              # M1: addressed to another node
            return _drop(Reason.WRONG_RECIPIENT)
        if not is_known_contact(p.ik_a):                        # step 2: Silent Drop
            return _drop(Reason.UNKNOWN_SENDER)
        view = self.peek(p.ik_a, system_time)                   # read only before the signature
        window = check_created_at(p.created_at, view)           # step 3
        if window is Window.FUTURE:
            return _drop(Reason.FUTURE)                         # before the signature check
        try:                                                    # step 4: the signature
            p = wv.verify_req_bundle(bytes(data), self._own_ik)  # over this node's own IK_B
        except (wire.ParseError, wv.SignatureError):
            return _drop(Reason.BAD_SIGNATURE)
        except wv.LibraryError:                                 # the cache is not touched
            return _drop_library_unavailable()
        view = self.advance(p.ik_a, system_time)                # the floor of the contact — after the signature
        if window is Window.EXPIRED:
            if not self._err_allowed(p.ik_a, view.now):         # the throttling only after the signature
                return _drop(Reason.ERR_THROTTLED)
            return Decision(Action.REPLY_STALE, Reason.EXPIRED, p)
        return self._bob_check(p, view.now)

    def _err_allowed(self, ik: bytes, now: int) -> bool:
        """Whether an outgoing ERR_* may be sent to this IK (the 10-minute throttling).

        Call only after a successful signature check of the incoming packet. The right is fixed at the moment of the
        decision: a repeat within the window is a silent drop. The Circuit
        Breaker does not take part here (part B3).
"""
        ik = _blob(ik, wire.IK_LEN, "IK")
        with self._tx():
            last = _store_sql(self._store.err_throttle_get, ik)
            if last is not None and now < last + ERR_THROTTLE_MS:
                return False
            _store_sql(self._store.err_throttle_put, ik, now)
        return True

    def _bob_check(self, p, now: int, hard_reset_confirmed: bool = False) -> Decision:
        """Steps 5–6 of section 12.5, read only.

        A repeat of nonce_A → DROP. An active cooldown → ERR_RATE_LIMITED with
        retry_after_s. Otherwise ACCEPT. Nothing is written: nonce_A and the cooldown
        are burned and started only when a bundle is issued — in the transaction
        bob_reserve (the specification, line 384).

        HARD_RESET_FLAG (12.5, the last paragraph; 12.6, Scenario A): from a known
        contact the automatic RES_BUNDLE is blocked until confirmation by a person →
        DROP with Reason.HARD_RESET_UNCONFIRMED. Without a network reply; nonce_A is not burned,
        the cooldown is not started. The check is here, and not only in check_req_bundle, so that
        bob_reserve (the issue transaction) does not pass the flag either. The issue after the manual
        "Accept" (12.6, part B2) — hard_reset_confirmed=True: only this check is removed; the repeat of nonce_A and the
        cooldown apply as usual.

        A request with the flag is NOT blocked by the cooldown before
        confirmation — the flag check goes before the cooldown, there is no ERR_RATE_LIMITED reply, the waiting state is
        written or overwritten by a new nonce_A (hold_hard_reset). The cooldown is checked only when a bundle is issued:
        an ordinary request without the flag and "Accept" (hard_reset_confirmed=True) — as before.
"""
        if self.nonce_seen(p.ik_a, p.nonce_a):                   # step 5: a repeat
            return _drop(Reason.NONCE_REPLAY)
        if p.flags & wire.FLAG_HARD_RESET and not hard_reset_confirmed:   # 12.5: until confirmation
            return Decision(Action.DROP, Reason.HARD_RESET_UNCONFIRMED, p)  # a7: until the cooldown
        started = _store_sql(self._store.bob_cooldown_get, p.ik_a)
        if started is not None and now < started + COOLDOWN_REQ_BUNDLE_MS:   # step 6
            left_ms = started + COOLDOWN_REQ_BUNDLE_MS - now
            retry_after_s = max(1, -(-left_ms // 1000))                  # ceil, not less than 1 s
            return Decision(Action.REPLY_RATE_LIMITED, Reason.RATE_LIMITED,
                            RateLimited(p.nonce_a, retry_after_s, p.ik_a))
        return Decision(Action.ACCEPT, Reason.OK, p)

    def bob_reserve(self, p, system_time: int, *, hard_reset_confirmed: bool = False) -> Decision:
        """Step 7 of section 12.5: the repeated check and the WRITE of nonce_A and of the cooldown.

        Call ONLY inside storage.KeyStore.transaction() — the key bundle is written there too; a failure of the
        transaction rolls back both nonce_A and the cooldown. The repeated check is needed because another
        request could have issued a bundle between check_req_bundle and the transaction.
        Returns ACCEPT if nonce_A and the cooldown are written; otherwise — the decision of _bob_check.

        Part B2 (12.6): hard_reset_confirmed=True — the issue on "Accept"; it removes only the check of HARD_RESET_FLAG.
        In the same transaction the waiting state pending_hard_reset of this pair is deleted; if there is no row —
        HardResetNotPending (the transaction is rolled back).
        An ordinary issue (without the flag) deletes the live waiting state of the contact and burns its nonce_A.
"""
        if type(hard_reset_confirmed) is not bool:
            raise ValueError("hard_reset_confirmed: bool")
        now = self.advance(p.ik_a, system_time).now
        d = self._bob_check(p, now, hard_reset_confirmed)
        if d.action is not Action.ACCEPT:
            return d
        if hard_reset_confirmed and not p.flags & wire.FLAG_HARD_RESET:
            raise ValueError("hard_reset_confirmed: request without HARD_RESET_FLAG")
        if not self._nonce_insert(p.ik_a, p.nonce_a, p.created_at):
            return _drop(Reason.NONCE_REPLAY)
        _store_sql(self._store.bob_cooldown_put, p.ik_a, now)
        self._settle_pending_hard_reset(p, hard_reset_confirmed)
        return Decision(Action.ACCEPT, Reason.OK, p)

    def _settle_pending_hard_reset(self, p, confirmed: bool) -> None:
        """The waiting state of Hard Reset when a bundle is issued (inside the transaction of the issue).

        confirmed — delete strictly the row (IK_A, nonce_A) of the request being confirmed;
        rowcount ≠ 1 — HardResetNotPending (the caller rolls back the transaction).
        Otherwise (an ordinary REQ_BUNDLE without the flag) — delete the waiting state of the
        contact, if there is one, and burn its nonce_A with the period created_at + W + D.
        IMPLEMENTER DECISION: the nonce_A of the removed waiting state is burned, as on an overwrite:
        otherwise a repeat of the same packet by Alice on backoff would show the Hard Reset screen again
        for a contact that has just received a bundle.
        The rows are read and deleted through the store: row_mac and state_mac are checked,
        state_mac is recomputed before the COMMIT of the issue transaction (item 36).
"""
        if confirmed:
            row = self._phr_row(p.ik_a, PHR_LEN_HARD_RESET)       # scenario A only
            if (row is None or row[1] != p.nonce_a
                    or self._store.pending_hard_reset_delete(p.ik_a, p.nonce_a) != 1):
                raise HardResetNotPending()
            return
        row = self._phr_row(p.ik_a, PHR_LEN_HARD_RESET)   # the row of scenario B (3731) is not touched
        if row is None:
            return
        self._store.pending_hard_reset_delete(p.ik_a)
        self._nonce_insert(p.ik_a, row[1], row[2])

    def _phr_row(self, ik: bytes, length: int):
        """the pending_hard_reset row of the contact, only if the length of request equals
        length (PHR_LEN_HARD_RESET — scenario A, PHR_LEN_RES_CONTACT — scenario B); otherwise
        None. The check of row_mac/state_mac is in pending_hard_reset_get (RowMacError)."""
        row = self._store.pending_hard_reset_get(ik)
        if row is None or len(row[5]) != length:
            return None
        return row

    # ------------------------------------------------------------ Bob: Hard Reset (12.6, part B2)

    def hold_hard_reset(self, p, raw: bytes, system_time: int) -> Decision:
        """Save the waiting state of the Hard Reset confirmation (12.6). Called from
        BobIssuer.handle_req_bundle, when check_req_bundle returned
        DROP/HARD_RESET_UNCONFIRMED (the window, the signature and the repeat are already passed; the cooldown for
        a request with the flag is not checked —, a7: with an active cooldown the
        waiting state is written or overwritten in the same way, there is no ERR_RATE_LIMITED).

        One transaction; _bob_check is repeated inside it (a race with the issue):
          * there is no waiting state — INSERT;
          * a waiting state with the same nonce_A — nothing is written (a repeat by backoff);
          * a waiting state with another nonce_A and the created_at of the new request STRICTLY greater than the
            created_at of the waiting state — the row is replaced, the old nonce_A is burned in
            nonce_cache (created_at + W + D);
          * a waiting state with another nonce_A and the created_at of the new request not greater —
            DROP/HARD_RESET_SUPERSEDED (packet — the request): the row does not change, the nonce_A of the new
            request is not burned.
        Returns DROP/HARD_RESET_UNCONFIRMED (packet — the request), DROP/HARD_RESET_SUPERSEDED,
        or the decision of _bob_check if the state has changed in the meantime. There is no network reply.
        A mismatch of row_mac/state_mac of pending_hard_reset (item 36) — DROP/STORE_FAILED:
        the transaction is rolled back as a whole (the floor, nonce_A and the waiting state do not change).
        The event — by table (item 43); storage.CorruptedStoreError — also DROP/STORE_FAILED,
        event STORE_INTEGRITY_FAILED (item 46: the handler is common with hard_reset_prepare).
"""
        raw = _blob(raw, wire.REQ_BUNDLE_LEN, "REQ_BUNDLE")
        parsed = wire.parse_req_bundle(raw)
        if (parsed.ik_a, parsed.ik_b, parsed.nonce_a, parsed.created_at, parsed.flags) != (
                p.ik_a, p.ik_b, p.nonce_a, p.created_at, p.flags) or p.ik_b != self._own_ik:
            raise ValueError("REQ_BUNDLE: the packet does not match the verified request")
        try:
            with self._tx():
                now = self.advance(p.ik_a, system_time).now
                d = self._bob_check(p, now)
                if d.reason is not Reason.HARD_RESET_UNCONFIRMED:
                    return d
                # the row of scenario B (3731) is not visible here and is overwritten;
                # its nonce_A is Alice's own nonce, and it does not go into nonce_cache.
                row = self._phr_row(p.ik_a, PHR_LEN_HARD_RESET)
                if row is not None and row[1] == p.nonce_a:
                    return d                                      # the same waiting state
                if row is not None:
                    if p.created_at <= row[2]:                    # only a newer one
                        return Decision(Action.DROP, Reason.HARD_RESET_SUPERSEDED, p)
                    self._nonce_insert(p.ik_a, row[1], row[2])    # the old nonce_A is annulled
                self._store.pending_hard_reset_put(
                    p.ik_a, p.nonce_a, p.created_at, now, p.created_at + HARD_RESET_TTL_MS, raw)
        except (storage.RowMacError, storage.CorruptedStoreError) as e:
            return _drop_store_integrity(e)           # the event by table (items 43, 46)
        return d

    def list_pending_hard_reset(self, system_time: int) -> list:
        """The live waiting states of Hard Reset (read only), by received_at_ms. Expired ones
        (now > expires_at_ms, now = max(system_time, the floor of the contact)) are not returned,
        even if purge has not run yet. The floor does not change. The row_mac of all rows and the state_mac
        are checked (item 36): a mismatch — storage.RowMacError; before the raise — the event
        STORE_INTEGRITY_PENDING_HARD_RESET (item 44; the table is unknown —
        STORE_INTEGRITY_FAILED). The method returns a list; there is no decision, so the exception stays.
        Item 49 (a): storage.CorruptedStoreError (a layout not in the format) — likewise one
        event STORE_INTEGRITY_FAILED, then the exception."""
        system_time = _time(system_time, "system_time")
        try:
            rows = sorted(self._store.pending_hard_reset_rows(), key=lambda r: (r[3], r[0]))
        except (storage.RowMacError, storage.CorruptedStoreError) as e:
            _store_integrity_raise_event(e)
            raise
        return [PendingHardReset(*r[:5]) for r in rows
                if len(r[5]) == PHR_LEN_HARD_RESET               # scenario A only
                and self.peek(r[0], system_time).now <= r[4]]

    def reject_hard_reset(self, ik_a: bytes, nonce_a: bytes) -> bool:
        """"Reject" (12.6): delete the waiting state if the pair matches and burn nonce_A
        (the period is from the created_at of the row, so the time is not needed). There is no network reply.
        True — deleted; False — there is no waiting state with this pair.
        A row that has expired but has not yet been removed by purge is deleted too (True).
        A mismatch of row_mac/state_mac (item 36) — storage.RowMacError, nothing changes
        (the transaction is rolled back); before the raise — the event STORE_INTEGRITY_PENDING_HARD_RESET
        (item 44). The method returns a bool; there is no decision, so the exception stays.
        Item 49 (a): storage.CorruptedStoreError — rollback, one event
        STORE_INTEGRITY_FAILED, then the exception."""
        ik_a = _blob(ik_a, wire.IK_LEN, "IK_A")
        nonce_a = _blob(nonce_a, wire.NONCE_LEN, "nonce_A")
        try:
            with self._tx():
                row = self._phr_row(ik_a, PHR_LEN_HARD_RESET)   # scenario A only
                if row is None or row[1] != nonce_a:
                    return False
                self._store.pending_hard_reset_delete(ik_a)
                self._nonce_insert(ik_a, nonce_a, row[2])
        except (storage.RowMacError, storage.CorruptedStoreError) as e:
            _store_integrity_raise_event(e)               # after the rollback, before the raise
            raise
        security_event("HARD_RESET_REJECTED")
        return True

    def _discard_pending_hard_reset(self, ik_a: bytes, nonce_a: bytes) -> None:
        self._store.pending_hard_reset_delete(ik_a, nonce_a)

    def hard_reset_prepare(self, ik_a: bytes, nonce_a: bytes, system_time: int,
                           is_known_contact: Callable[[bytes], bool]) -> Decision:
        """The checks of "Accept" before the issue transaction (the design document, section 3, steps 2–5).

          * there is no row (IK_A, nonce_A) — HardResetNotPending;
          * the contact was removed — DROP/UNKNOWN_SENDER, the row is deleted, a log event;
          * a REPEATED signature check of the saved packet (wire_verify) and the match of
            ik_a, nonce_a, created_at with the columns and the presence of the flag; a failure —
            DROP/BAD_SIGNATURE, the row is deleted, a log event;
          * the window 11.1 by the current floor: expired — the row is deleted, REPLY_STALE
            (the throttling _err_allowed; inside the throttling window — DROP/ERR_THROTTLED);
            from the future (the system clock was set back) — DROP/FUTURE, the row remains.
        ACCEPT — packet: the checked request; the issue — BobIssuer (bob_reserve with
        hard_reset_confirmed=True). The signature library is unavailable — the exception
        wire_verify.LibraryError, nothing is written, the row stays in place.
        A mismatch of row_mac/state_mac (item 36) — DROP/STORE_FAILED (item 44: the method
        returns the decision) with the event STORE_INTEGRITY_PENDING_HARD_RESET (the table is
        unknown — STORE_INTEGRITY_FAILED); the row is not deleted, there is no issue. Before item 44
        storage.RowMacError went out here. Item 46 (b): storage.CorruptedStoreError
        (the structure of the database is not in the format) — likewise DROP/STORE_FAILED with the event
        STORE_INTEGRITY_FAILED; the handler is common with hold_hard_reset (_drop_store_integrity).
"""
        ik_a = _blob(ik_a, wire.IK_LEN, "IK_A")
        nonce_a = _blob(nonce_a, wire.NONCE_LEN, "nonce_A")
        system_time = _time(system_time, "system_time")
        try:
            return self._hard_reset_prepare(ik_a, nonce_a, system_time, is_known_contact)
        except (storage.RowMacError, storage.CorruptedStoreError) as e:
            return _drop_store_integrity(e)               # the event (items 44, 46)

    def _hard_reset_prepare(self, ik_a: bytes, nonce_a: bytes, system_time: int,
                            is_known_contact: Callable[[bytes], bool]) -> Decision:
        """The body of hard_reset_prepare; the arguments are already checked."""
        row = self._phr_row(ik_a, PHR_LEN_HARD_RESET)  # row_mac/state_mac (36); 171 —
        if row is None or row[1] != nonce_a:
            raise HardResetNotPending()
        created_at, request = row[2], row[5]
        if not is_known_contact(ik_a):
            self._discard_pending_hard_reset(ik_a, nonce_a)
            security_event("HARD_RESET_UNKNOWN_SENDER")
            return _drop(Reason.UNKNOWN_SENDER)
        try:
            p = wv.verify_req_bundle(bytes(request), self._own_ik)   # M1: over own IK_B
        except (wire.ParseError, wv.SignatureError):
            p = None
        if (p is None or (p.ik_a, p.ik_b, p.nonce_a, p.created_at)
                != (ik_a, self._own_ik, nonce_a, created_at)
                or not p.flags & wire.FLAG_HARD_RESET):
            self._discard_pending_hard_reset(ik_a, nonce_a)
            security_event("HARD_RESET_BAD_SIGNATURE")
            return _drop(Reason.BAD_SIGNATURE)
        view = self.advance(ik_a, system_time)                    # after the signature
        window = check_created_at(p.created_at, view)
        if window is Window.FUTURE:
            return _drop(Reason.FUTURE)
        if window is Window.EXPIRED:
            self._discard_pending_hard_reset(ik_a, nonce_a)
            if not self._err_allowed(ik_a, view.now):
                return _drop(Reason.ERR_THROTTLED)
            return Decision(Action.REPLY_STALE, Reason.EXPIRED, p)
        return Decision(Action.ACCEPT, Reason.OK, p)

    def _nonce_insert(self, ik_a: bytes, nonce_a: bytes, created_at: int) -> bool:
        """Write nonce_A to the cache. False — the record already exists (a repeat).

        Called only after a successful signature check and window check.
        IMPLEMENTER DECISION: the cache key is the pair (IK_A, nonce_A), as for the tombstones:
        one contact cannot occupy the nonce of another.
"""
        return _store_sql(self._store.nonce_cache_insert, ik_a, nonce_a, created_at,
                          created_at + NONCE_RETENTION_MS)

    def nonce_seen(self, ik_a: bytes, nonce_a: bytes) -> bool:
        """Whether there is a record of nonce_A in the cache (read only)."""
        return _store_sql(self._store.nonce_cache_seen,
                          _blob(ik_a, wire.IK_LEN, "IK_A"),
                          _blob(nonce_a, wire.NONCE_LEN, "nonce_A"))

    # ------------------------------------------------------------ Bob: REQ_CONTACT (13.2) and tombstones

    def check_req_contact(self, data: bytes, system_time: int) -> Decision:
        """The checks of 1.8 for REQ_CONTACT up to the tombstones inclusive.

        Any refusal is a Silent Drop: ERR_STALE_REQUEST and ERR_RATE_LIMITED are not sent for
        REQ_CONTACT (13.2). An unknown IK_A is allowed (1.10).
        On ACCEPT the caller does the rest of 13.2 (the deduplication of the slot,
        the buffer of 20 slots, the limit of 1 request per hour) — this is not part A. The nonce_A of REQ_CONTACT
        is not written to the cache: Alice's legitimate repeats go with the same packet and the same nonce_A (13.1).
"""
        try:
            p = wire.parse_req_contact(bytes(data))
        except wire.ParseError:
            return _drop(Reason.MALFORMED)
        view = self.peek(p.ik_a, system_time)     # IK_A is not authenticated before the signature
        window = check_created_at(p.created_at, view)
        if window is Window.FUTURE:
            return _drop(Reason.FUTURE)       # before the signature check
        if window is Window.EXPIRED:
            return _drop(Reason.EXPIRED)      # Silent Drop, the signature is not needed
        try:
            p = wv.verify_req_contact(bytes(data))
        except (wire.ParseError, wv.SignatureError):
            return _drop(Reason.BAD_SIGNATURE)
        except wv.LibraryError:
            return _drop_library_unavailable()
        view = self.advance(p.ik_a, system_time)  # the floor of the contact — after the signature
        if self.is_rejected(p.ik_a, p.nonce_a, view):
            return _drop(Reason.TOMBSTONE)
        return Decision(Action.ACCEPT, Reason.OK, p)

    def reject_contact(self, ik_a: bytes, nonce_a: bytes, system_time: int) -> None:
        """Put a tombstone (IK_A, nonce_A) when a request is rejected (13.2).

        IMPLEMENTER DECISION: TTL = W + D is counted from the moment of rejection (now), not from created_at:
        this is not shorter than the period during which the packet still passes the window. A repeated rejection does not shorten the period.
"""
        ik_a = _blob(ik_a, wire.IK_LEN, "IK_A")
        nonce_a = _blob(nonce_a, wire.NONCE_LEN, "nonce_A")
        expires = self.advance(ik_a, system_time).now + TOMBSTONE_TTL_MS
        _store_sql(self._store.rejected_put, ik_a, nonce_a, expires)

    def is_rejected(self, ik_a: bytes, nonce_a: bytes, view: TimeView) -> bool:
        """Whether the tombstone (IK_A, nonce_A) is in force. An expired tombstone that has not yet been removed
        is not in force: the result does not depend on when purge ran."""
        expires = _store_sql(self._store.rejected_expires,
                             _blob(ik_a, wire.IK_LEN, "IK_A"),
                             _blob(nonce_a, wire.NONCE_LEN, "nonce_A"))
        return expires is not None and view.now <= expires

    # ------------------------------------------------------------ the msg_id cache (11.4)

    def msg_id_seen(self, ik_s: bytes, msg_id: bytes, system_time: int, *,
                    msg_id_ttl_ms: int = MSG_ID_TTL_MS) -> bool:
        """Whether there is a valid record (IK_S, msg_id). It does not change the state,
        except the floor. msg_id_ttl_ms by default is W + D (11.4)."""
        ttl = _ttl(msg_id_ttl_ms, "msg_id_ttl_ms")
        now = self.peek(ik_s, system_time).now
        base = _store_sql(self._store.msg_id_ttl_base,
                          _blob(ik_s, wire.IK_LEN, "IK_S"),
                          _blob(msg_id, wire.MSG_ID_LEN, "msg_id"))
        return base is not None and now <= base + ttl

    def msg_id_record(self, ik_s: bytes, msg_id: bytes, created_at: int,
                      system_time: int, *, msg_id_ttl_ms: int = MSG_ID_TTL_MS) -> MsgIdResult:
        """Mark msg_id as accepted (called after the successful delivery of an envelope
        that passed the window and the signature).

        NEW        — there was no record (or its TTL expired): a record is created.
        DUPLICATE  — a valid record exists: nothing changes in the database (11.4).

        The TTL is counted from ttl_base = max(receipt time, created_at); the receipt time is now by 11.1.
        msg_id_ttl_ms by default is W + D (11.4).
        IMPLEMENTER DECISION: the cache key is the pair (IK_S, msg_id): one contact
        cannot occupy the msg_id of another in advance.
"""
        ik_s = _blob(ik_s, wire.IK_LEN, "IK_S")
        msg_id = _blob(msg_id, wire.MSG_ID_LEN, "msg_id")
        created_at = _time(created_at, "created_at")
        ttl = _ttl(msg_id_ttl_ms, "msg_id_ttl_ms")
        now = self.advance(ik_s, system_time).now     # called after the signature check
        with self._tx():
            return self._msg_id_put(ik_s, msg_id, created_at, now, ttl)

    def _msg_id_put(self, ik_s: bytes, msg_id: bytes, created_at: int, now: int,
                    ttl: int) -> MsgIdResult:
        """The check and the write of (IK_S, msg_id) WITHOUT a transaction of their own: called inside
        an already open one (msg_id_record has its own; receive_envelope uses store.transaction(), so that
        the msg_id record and the state of the epoch are committed in one commit, 11.4).
        DUPLICATE — a valid record exists, nothing changes in the database; NEW — the record is created
        (or the expired one is replaced). The arguments are already checked by the caller."""
        base = _store_sql(self._store.msg_id_ttl_base, ik_s, msg_id)
        if base is not None and now <= base + ttl:
            return MsgIdResult.DUPLICATE
        _store_sql(self._store.msg_id_insert,                    #
                   ik_s, msg_id, now, created_at, max(now, created_at))
        return MsgIdResult.NEW

    # ------------------------------------------------------------ Alice: pending_requests (12.2, 13.1)

    def open_request(self, kind: int, nonce_a: bytes, peer_ik: Optional[bytes],
                     system_time: int, *, ttl_ms: Optional[int] = None) -> PendingRequest:
        """Write nonce_A before sending REQ_BUNDLE / REQ_CONTACT.

        No more than one open request per contact: the earlier requests to the same
        peer_ik are deleted (the old nonce_A is annulled, and the reply to it will be
        dropped). peer_ik = None is allowed only for REQ_CONTACT (the IK of the addressee is still
        unknown); for such requests the rule "one per contact" is not checked here — the contact is set by the address,
        which is the transport layer's job.
        ttl_ms by default: REQ_BUNDLE — Q (12.2), REQ_CONTACT — W (see
        PENDING_TTL_REQ_CONTACT_MS). A busy nonce_A — ValueError.
"""
        if kind not in (KIND_REQ_BUNDLE, KIND_REQ_CONTACT):
            raise ValueError("kind: REQ_BUNDLE (1) or REQ_CONTACT (4)")
        nonce_a = _blob(nonce_a, wire.NONCE_LEN, "nonce_A")
        if peer_ik is None:
            if kind != KIND_REQ_CONTACT:
                raise ValueError("peer_ik: required for REQ_BUNDLE")
        else:
            peer_ik = _blob(peer_ik, wire.IK_LEN, "peer_ik")
        if ttl_ms is None:
            ttl_ms = (PENDING_TTL_REQ_BUNDLE_MS if kind == KIND_REQ_BUNDLE
                      else PENDING_TTL_REQ_CONTACT_MS)
        ttl_ms = _ttl(ttl_ms, "ttl_ms")
        now = self.advance(self._own_ik, system_time).now   # the local TTL: the node's own clock
        rec = PendingRequest(nonce_a, kind, peer_ik, now, now + ttl_ms)
        try:
            with self._tx():
                if peer_ik is not None:
                    _store_sql(self._store.pending_delete_peer, peer_ik)
                _store_sql(self._store.pending_insert, rec.nonce_a, rec.kind, rec.peer_ik,
                           rec.opened_at, rec.expires_at)
        except sqlite3.IntegrityError:
            raise ValueError("nonce_A is already taken by an open request") from None
        return rec

    def get_request(self, nonce_a: bytes) -> Optional[PendingRequest]:
        row = _store_sql(self._store.pending_get, _blob(nonce_a, wire.NONCE_LEN, "nonce_A"))
        return None if row is None else PendingRequest(*row)

    def cancel_request(self, nonce_a: bytes) -> bool:
        """Annul the request. True — the record existed."""
        return _store_sql(self._store.pending_delete_nonce,
                          _blob(nonce_a, wire.NONCE_LEN, "nonce_A")) == 1

    def _pending_for(self, nonce_a: bytes, kind: int, signer: bytes,
                     view: TimeView) -> Optional[Reason]:
        """The local window of the reply with nonce_A (11.2). None — the request is open and fits.

        Performed before the signature check (1.8, step 3).
"""
        rec = self.get_request(nonce_a)
        if rec is None:
            return Reason.NO_PENDING
        if view.now > rec.expires_at:
            return Reason.PENDING_EXPIRED
        if rec.kind != kind:
            return Reason.KIND_MISMATCH
        if rec.peer_ik is not None and rec.peer_ik != signer:
            return Reason.SIGNER_MISMATCH
        return None

    # ------------------------------------------------------------ Alice: replies without created_at (11.2)

    def check_res_bundle(self, data: bytes, system_time: int, *, consume: bool = True) -> Decision:
        """RES_BUNDLE: an open REQ_BUNDLE request with this nonce_A, the signer is
        the addressee of the request, the signature is valid. On ACCEPT the nonce is burned (12.2): the same
        reply a second time gives DROP. An invalid signature does not touch the request.
        consume=False — a check only, the nonce is not burned: accept_res_bundle does that
        in one transaction with the pool write."""
        try:
            p = wire.parse_res_bundle(bytes(data))
        except wire.ParseError:
            return _drop(Reason.MALFORMED)
        reason = self._pending_for(p.nonce_a, KIND_REQ_BUNDLE, p.ik_b,
                                   self._local_view(system_time))
        if reason is not None:
            return _drop(reason)
        try:
            p = wv.verify_res_bundle(bytes(data), self._own_ik)
        except (wire.ParseError, wv.SignatureError):
            return _drop(Reason.BAD_SIGNATURE)
        except wv.LibraryError:                                 # the request stays open
            return _drop_library_unavailable()
        self.advance(p.ik_b, system_time)                       # the floor — after the signature
        if consume and not self.cancel_request(p.nonce_a):
            return _drop(Reason.NO_PENDING)
        return Decision(Action.ACCEPT, Reason.OK, p)

    def accept_res_bundle(self, data: bytes, system_time: int, store) -> Decision:
        """Receipt of RES_BUNDLE with the saving of Alice's pool (12.2) — one transaction.

        The check (signature, open request, nonce_A) — check_res_bundle(consume=False).
        Then in ONE transaction of storage.KeyStore: burning nonce_A (cancel_request)
        and writing 100 keys to alice_pool. Any write failure rolls back everything: the request and
        nonce_A remain open, the pool is not written (STORE_FAILED). The keys of the contact's previous
        bundle in status AVAILABLE are moved to DEPRECATED in the same transaction.

        Collision of Key_ID: before AVAILABLE → DEPRECATED
        and before the insert, in the same transaction, only the conflicting rows of the same contact
        with an expired period are deleted: USED — received_at_ms + W + D, DEPRECATED —
        deprecated_at_ms + W + D (alice_drop_expired_conflicts). A collision with AVAILABLE or with an
        unexpired row — STORE_FAILED, as before. The transition AVAILABLE → DEPRECATED
        writes deprecated_at_ms = system_time (11.6, the statement of 2026-11-17, item 2).

        The collection (11.6, "Starting the collectors": pre-keys, epochs, Alice's pool) is performed in the same
        transaction of the receipt, before the new bundle is written: first the expired rows, then the write.
        The order in transaction(): cancel_request → store.collect_all(system_time) (a pass in the already
        open transaction, without a nested one) → alice_drop_expired_conflicts →
        alice_deprecate_available → alice_store_pool. A failure of any step, including the collection,
        rolls back the receipt as a whole: STORE_FAILED, nonce_A is not burned, nothing is deleted.
"""
        d = self.check_res_bundle(data, system_time, consume=False)
        if d.action is not Action.ACCEPT:
            return d
        p = d.packet
        entries = [(p.keys[i:i + 4], p.keys[i + 4:i + 36])
                   for i in range(0, wire.KEYS_LEN, 36)]
        try:
            with store.transaction():
                if not self.cancel_request(p.nonce_a):
                    return _drop(Reason.NO_PENDING)          # nothing to roll back: there was no record
                store.collect_all(system_time)               # 11.6: the collection in the transaction of the receipt,
                                                             # before the write (first the expired rows)
                store.alice_drop_expired_conflicts(          # a Key_ID collision: only USED/DEPRECATED
                    p.ik_b, [k for k, _pub in entries], system_time)  # with an expired period (11.6)
                store.alice_deprecate_available(p.ik_b, system_time)  # AVAILABLE → DEPRECATED (12.2, 11.6)
                store.alice_store_pool(p.ik_b, p.nonce_a, entries, system_time)  # 11.6: received
        except (storage.RowMacError, storage.CorruptedStoreError) as e:
            return _drop_store_integrity(e)              # the event by table (items 43, 47)
        except (storage.StorageError, sqlite3.Error, ValueError) as e:
            return _drop_store_failed(e)                 # another write failure — without an event
        return d

    @staticmethod
    def _collect_after_accept(store, system_time: int, source: str = "ACK_BUNDLE") -> None:
        """The collection after the refill of the pool through ACK_BUNDLE: pre-keys, epochs, Alice's pool —
        one pass of store.collect_all in its own transaction(), already after the commit of the receipt.
        It is used only by the ACK_BUNDLE path (check_ack_bundle); the receipt of RES_BUNDLE does the
        collection inside its own transaction (11.6, subpackage 35b). Subpackage 35c: the move
        is not done — 11.6 ("Starting the collectors") names only the opening of KeyStore and the receipt of
        RES_BUNDLE, it does not name refills through ACK_BUNDLE; the bundle block in the ACK is deferred to step 48
        (11.4); this is an open question. source goes only into the log text.

        A failure does not reject the receipt (it is already committed): the pass is rolled back as a whole, the error
        is written to the module's log with a traceback, and the rows remain until the next pass
        (the opening of KeyStore with now_ms, or the next receipt of a bundle).
        Item 64 (a): storage.RowMacError and storage.CorruptedStoreError — one security event by table
        (_store_integrity_raise_event), in the module's log — a record without a traceback and without the exception text;
        the answer is still ACCEPT."""
        try:
            store.collect_all(system_time)
        except (storage.RowMacError, storage.CorruptedStoreError) as e:
            _store_integrity_raise_event(e)
            _log.error("assembly (prekeys, epochs, Alice's pool) after receiving %s "
                       "was not done: storage integrity violation; the rows remain "
                       "until the next assembly pass", source)
        except Exception:
            _log.error("assembly (prekeys, epochs, Alice's pool) after receiving %s "
                       "was not done; the rows remain until the next assembly pass",
                       source, exc_info=True)

    def check_res_contact(self, data: bytes, system_time: int, *,
                          tofu_confirm: Optional[Callable[[bytes], bool]] = None) -> Decision:
        """RES_CONTACT: an open REQ_CONTACT request with this nonce_A and a correct
        signature of IK_B from the packet (13.1). If the request has a peer_ik recorded, the signer
        must match it. If there is no peer_ik (the first introduction by address):
        IK_B is in the address book (contacts) with a valid row_mac — the packet is accepted
        without calling the confirmation; there is no record — tofu_confirm(IK_B) is called
        (a callback; the Safety Number is computed and
        shown by the caller). The reply True — the packet is accepted; tofu_confirm is not set
        (None), returned not True, or raised an exception — DROP/TOFU_UNCONFIRMED, the request
        stays open and nonce_A is not burned. A damaged row of the address book —
        DROP/STORE_FAILED with an event, nonce_A is not burned, the confirmation is
        not called. The check against the card (card.verify_against_card) and against the pin
        by the onion address (card.pin_status) is done by the caller: the module knows no addresses and cards.
        On ACCEPT the nonce is burned.

        (12.6, scenario B, step 4): if IK_B is already known (store.has_contact(IK_B) — True), the packet is NOT accepted
        as an ordinary contact. The order: nonce_A is checked against the open REQ_CONTACT request
        (_pending_for, before the signature), the signature is valid; then in ONE transaction the request
        is closed (cancel_request) and the full packet (3731 bytes) is put into pending_hard_reset:
        ik_a = IK_B, nonce_a = the nonce_A of the packet, created_at_ms = system_time, received_at_ms =
        now, expires_at_ms = system_time + W, request = the packet. One row per contact: a new one overwrites the previous one
        (of scenario A or B; the nonce_A of the previous row of scenario A is burned
        in nonce_cache, as on an overwrite in hold_hard_reset). The nonce_A of RES_CONTACT is not
        written to nonce_cache. Return — DROP/RES_CONTACT_UNCONFIRMED without the packet and without a reply; the keys
        the caller gets only from confirm_res_contact. A write failure — rollback (the request stays
        open): DROP/STORE_FAILED (a damaged row — with an event by table).
        An unknown IK_B — the path is unchanged."""
        try:
            p = wire.parse_res_contact(bytes(data))
        except wire.ParseError:
            return _drop(Reason.MALFORMED)
        reason = self._pending_for(p.nonce_a, KIND_REQ_CONTACT, p.ik_b,
                                   self._local_view(system_time))
        if reason is not None:
            return _drop(reason)
        try:
            p = wv.verify_res_contact(bytes(data), self._own_ik)
        except (wire.ParseError, wv.SignatureError):
            return _drop(Reason.BAD_SIGNATURE)
        except wv.LibraryError:                                 # the request stays open
            return _drop_library_unavailable()
        now = self.advance(p.ik_b, system_time).now             # the floor — after the signature
        if _store_sql(self._store.has_contact, p.ik_b):         # scenario B
            return self._hold_res_contact(p, bytes(data), system_time, now)
        rec = self.get_request(p.nonce_a)
        if rec is None:
            return _drop(Reason.NO_PENDING)
        if rec.peer_ik is None:                                 # first introduction: the pin / TOFU
            try:
                pinned = self._address_book_pinned(p.ik_b)
            except (storage.RowMacError, storage.CorruptedStoreError) as e:
                return _drop_store_integrity(e)                 # nonce_A is not burned
            except (storage.StorageError, sqlite3.Error) as e:
                return _drop_store_failed(e)
            if not pinned and not self._tofu_confirmed(tofu_confirm, p.ik_b):
                return _drop(Reason.TOFU_UNCONFIRMED)           # nonce_A is not burned
        if not self.cancel_request(p.nonce_a):
            return _drop(Reason.NO_PENDING)
        return Decision(Action.ACCEPT, Reason.OK, p)

    def _address_book_pinned(self, ik: bytes) -> bool:
        """Whether the IK is in the address book (contacts): address_book_get with a check of row_mac and the MAC
        of the state. No row — False; a damaged row or table — RowMacError (passed to the caller)."""
        try:
            _store_sql(self._store.address_book_get, ik)
        except storage.KeyNotFoundError:
            return False
        return True

    @staticmethod
    def _tofu_confirmed(tofu_confirm, ik: bytes) -> bool:
        """The confirmation of TOFU by the caller: True only if the reply is exactly True. No function,
        another reply, or an exception — a refusal. The text of the exception and the values are not written to the log."""
        if tofu_confirm is None:
            return False
        try:
            return tofu_confirm(bytes(ik)) is True
        except Exception:
            _log.warning("TOFU confirmation not done: callback error; refusal")
            return False

    def _hold_res_contact(self, p, raw: bytes, system_time: int, now: int) -> Decision:
        """close the REQ_CONTACT request and save RES_CONTACT from a known IK_B
        into pending_hard_reset (one transaction). See check_res_contact."""
        try:
            with self._tx():
                if not self.cancel_request(p.nonce_a):          # the check has already passed — close
                    return _drop(Reason.NO_PENDING)
                old = self._phr_row(p.ik_b, PHR_LEN_HARD_RESET)
                if old is not None:                             # the previous waiting state of scenario A
                    self._nonce_insert(p.ik_b, old[1], old[2])  # annulled (as a3)
                self._store.pending_hard_reset_put(
                    p.ik_b, p.nonce_a, system_time, now, system_time + HARD_RESET_TTL_MS, raw)
        except (storage.RowMacError, storage.CorruptedStoreError) as e:
            return _drop_store_integrity(e)               # the event by table (items 43, 46)
        except (storage.StorageError, sqlite3.Error, ValueError) as e:
            return _drop_store_failed(e)                  # another write failure — without an event
        return _drop(Reason.RES_CONTACT_UNCONFIRMED)

    def confirm_res_contact(self, ik: bytes, system_time: int) -> Decision:
        """the confirmation of RES_CONTACT from a known IK (12.6, scenario B) — ONLY
        by an explicit command of the user (it is called by the interface; the network path does not call it).

        One transaction:
          * there is no row for ik, or its request is not 3731 bytes (a row of scenario A) — DROP/NO_PENDING;
          * now = max(system_time, the floor of the contact) > expires_at_ms — DROP/PENDING_EXPIRED,
            the row remains until purge;
          * the signature of the saved packet (wire_verify.verify_res_contact relative to own_ik)
            does not match — DROP/BAD_SIGNATURE, the event RES_CONTACT_BAD_SIGNATURE;
          * the IK_B of the packet is not equal to ik — DROP/SIGNER_MISMATCH;
          * the nonce_A of the packet is not equal to nonce_a of the row (not of the request: it no longer exists) —
            DROP/NONCE_MISMATCH;
          * the signature library is unavailable — DROP/LIBRARY_UNAVAILABLE;
          * a damaged row — DROP/STORE_FAILED with an event by table; another write failure —
            DROP/STORE_FAILED without an event.
        In all refusals the row is NOT deleted, nothing changes.
        Otherwise: the floor of the contact is raised, the row is deleted, the event RES_CONTACT_CONFIRMED,
        the return ACCEPT/OK with packet — wire.ResContact, as the ACCEPT of check_res_contact for
        an unknown IK (the has_contact gate is bypassed). The pool of 100 keys and the pinning of the IK belong to
        the caller, by the same path as for the ACCEPT of check_res_contact. nonce_A is not
        written to nonce_cache."""
        ik = _blob(ik, wire.IK_LEN, "IK")
        system_time = _time(system_time, "system_time")
        try:
            with self._tx():
                row = self._phr_row(ik, PHR_LEN_RES_CONTACT)
                if row is None:
                    return _drop(Reason.NO_PENDING)
                nonce_a, expires_at, raw = row[1], row[4], row[5]
                if self.peek(ik, system_time).now > expires_at:
                    return _drop(Reason.PENDING_EXPIRED)
                try:
                    p = wv.verify_res_contact(bytes(raw), self._own_ik)
                except (wire.ParseError, wv.SignatureError):
                    security_event("RES_CONTACT_BAD_SIGNATURE")
                    return _drop(Reason.BAD_SIGNATURE)
                except wv.LibraryError:
                    return _drop_library_unavailable()
                if p.ik_b != ik:
                    return _drop(Reason.SIGNER_MISMATCH)
                if p.nonce_a != nonce_a:
                    return _drop(Reason.NONCE_MISMATCH)
                self.advance(ik, system_time)
                if self._store.pending_hard_reset_delete(ik, nonce_a) != 1:
                    return _drop(Reason.NO_PENDING)
        except (storage.RowMacError, storage.CorruptedStoreError) as e:
            return _drop_store_integrity(e)
        except (storage.StorageError, sqlite3.Error, ValueError) as e:
            return _drop_store_failed(e)
        security_event("RES_CONTACT_CONFIRMED")
        return Decision(Action.ACCEPT, Reason.OK, p)

    def check_error(self, data: bytes, system_time: int) -> Decision:
        """Signed errors 0x10–0x14 (section 9, 11.2).

        0x10, 0x11 — the check of nonce_A against an open REQ_BUNDLE request (these errors are
        never sent for REQ_CONTACT); the signer is the addressee of the request. 0x10 (ERR_RATE_LIMITED): the request stays open,
        nonce_A is the same, a repeat after retry_after_s (p.ref["retry_after_s"]). 0x11
        (ERR_STALE_REQUEST): on ACCEPT the request is annulled; the caller shows
        "The delivery period has expired" and puts the contact into the queue for a new request.
        0x12–0x14 — the outbound_pending record by msg_id is open and the IK_S of the signer
        matches the IK of the addressee of the message; otherwise Silent Drop BEFORE the signature
        check. For ERR_EXPIRED on ACCEPT the record is closed with the status
        EXPIRED_ON_RECIPIENT; showing the error to the user is the duty of the caller.
"""
        try:
            p = wire.parse_error(bytes(data))
        except wire.ParseError:
            return _drop(Reason.MALFORMED)
        by_nonce = p.ptype in (wire.T_ERR_RATE_LIMITED, wire.T_ERR_STALE_REQUEST)
        if by_nonce:   # the local TTL of the request — by the maximum of the floors (read only)
            reason = self._pending_for(p.ref["nonce_a"], KIND_REQ_BUNDLE, p.signer,
                                       self._local_view(system_time))
            if reason is not None:
                return _drop(reason)
        else:
            rec = self.get_outbound(p.ref["msg_id"])
            if rec is None:
                return _drop(Reason.NO_OUTBOUND)
            if rec.status != STATUS_OPEN:
                return _drop(Reason.OUTBOUND_CLOSED)
            if rec.peer_ik != p.signer:
                return _drop(Reason.SIGNER_MISMATCH)     # before the signature check
        try:
            p = wv.verify_error(bytes(data), self._own_ik)
        except (wire.ParseError, wv.SignatureError):
            return _drop(Reason.BAD_SIGNATURE)
        except wv.LibraryError:                                 # the request and the record are not touched
            return _drop_library_unavailable()
        self.advance(p.signer, system_time)                     # the floor — after the signature
        if p.ptype == wire.T_ERR_RATE_LIMITED:
            pass   # rule 6 of part B: the state does not change, the request and nonce_A remain
        elif p.ptype == wire.T_ERR_STALE_REQUEST:
            # rule 6 of part B: the request is closed; the text "The delivery period has expired" and
            # putting the contact into the queue for a new request is done by the caller
            self.cancel_request(p.ref["nonce_a"])
        if p.ptype == wire.T_ERR_EXPIRED:
            if not self._close_outbound_if_open(p.ref["msg_id"], STATUS_EXPIRED_ON_RECIPIENT):
                return _drop(Reason.OUTBOUND_CLOSED)
        return Decision(Action.ACCEPT, Reason.OK, p)

    # ------------------------------------------------------------ outbound_pending

    def add_outbound(self, msg_id: bytes, peer_ik: bytes, created_at: int) -> None:
        """Open a record about a sent unconfirmed message."""
        try:
            _store_sql(self._store.outbound_insert,
                       _blob(msg_id, wire.MSG_ID_LEN, "msg_id"),
                       _blob(peer_ik, wire.IK_LEN, "peer_ik"),
                       _time(created_at, "created_at"), STATUS_OPEN)
        except sqlite3.IntegrityError:
            raise ValueError("msg_id is already in outbound_pending") from None

    def get_outbound(self, msg_id: bytes) -> Optional[OutboundRecord]:
        row = _store_sql(self._store.outbound_get, _blob(msg_id, wire.MSG_ID_LEN, "msg_id"))
        return None if row is None else OutboundRecord(*row)

    def _close_outbound_if_open(self, msg_id: bytes, status: str) -> bool:
        return _store_sql(self._store.outbound_close_if_open, msg_id, status,
                          STATUS_OPEN) == 1

    def close_outbound(self, msg_id: bytes, status: str = STATUS_CLOSED) -> bool:
        """Close the open record. True — the record was open. The record is not
        deleted (silent deletion of a message is forbidden, section 9)."""
        if status not in _OUTBOUND_STATUSES or status == STATUS_OPEN:
            raise ValueError("status: CLOSED or EXPIRED_ON_RECIPIENT")
        return self._close_outbound_if_open(_blob(msg_id, wire.MSG_ID_LEN, "msg_id"), status)

    # ------------------------------------------------------------ Alice: ACK_BUNDLE (6, 11.2, 12.2)

    def check_ack_bundle(self, data: bytes, system_time: int, store) -> Decision:
        """ACK_BUNDLE from the recipient of the envelope (section 6).

        The confirmation closes the outbound_pending record (both for NEW and for DUPLICATE:
        both mean delivery). The bundle block is a refill only when flags == 0x03 and
        its nonce_A matches an open REQ_BUNDLE request of this recipient; otherwise
        the block is not stored, and the confirmation is processed normally (6, partial parsing).
        The closing of the record, the burning of nonce_A and the write of the pool are one transaction of store.transaction().
        A failure of the pool write — STORE_FAILED, nothing changes (the implementer's decision).

        The refill of the pool follows the same rules as accept_res_bundle (the statement of 2026-11-17,
        item 1): in the transaction the order is cancel_request → alice_drop_expired_conflicts (the collision of
        Key_ID is removed only for the expired USED/DEPRECATED rows of the same contact; AVAILABLE
        or an unexpired row — STORE_FAILED, nonce_A is not burned) →
        alice_deprecate_available(…, system_time) → alice_store_pool. After the commit, only
        if the pool was refilled, the collection collect_all runs in a separate transaction
        (_collect_after_accept): a failure is written to the log, the reply remains ACCEPT.
"""
        try:
            p = wire.parse_ack_bundle(bytes(data))
        except wire.ParseError:
            return _drop(Reason.MALFORMED)
        rec = self.get_outbound(p.msg_id)
        if rec is None:
            return _drop(Reason.NO_OUTBOUND)
        if rec.status != STATUS_OPEN:
            return _drop(Reason.OUTBOUND_CLOSED)
        if rec.peer_ik != p.ik_b:
            return _drop(Reason.SIGNER_MISMATCH)                 # before the signature check
        try:
            p = wv.verify_ack_bundle(bytes(data), self._own_ik)
        except (wire.ParseError, wv.SignatureError):
            return _drop(Reason.BAD_SIGNATURE)
        except wv.LibraryError:
            return _drop_library_unavailable()
        self.advance(p.ik_b, system_time)                        # the floor of the contact — after the signature

        # 11.4 (receipt of flags): the checks above (length, outbound_pending, signature, floor) do not depend
        # on flags. The bundle block — only if flags & 0x03 == 0x03 and nonce_A matches the open
        # request; otherwise only the block is discarded, and the ACK by msg_id is processed normally.
        pool_nonce = None
        if p.flags & 0x03 == 0x03 and p.block:
            nonce = p.block[:wire.NONCE_LEN]
            req = self.get_request(nonce)
            if (req is not None and req.kind == KIND_REQ_BUNDLE and req.peer_ik == p.ik_b
                    and self._pending_for(nonce, KIND_REQ_BUNDLE, p.ik_b,
                                          self._local_view(system_time)) is None):
                pool_nonce = nonce
        refilled = False
        try:
            with store.transaction():
                self._close_outbound_if_open(p.msg_id, STATUS_CLOSED)
                # the pool is refilled only if the request was really closed (cancel_request); otherwise — do not refill
                if pool_nonce is not None and self.cancel_request(pool_nonce):
                    entries = [(p.block[NONCE_BLOCK_OFFSET + i:NONCE_BLOCK_OFFSET + i + 4],
                                p.block[NONCE_BLOCK_OFFSET + i + 4:NONCE_BLOCK_OFFSET + i + 36])
                               for i in range(0, wire.KEYS_LEN, 36)]
                    store.alice_drop_expired_conflicts(          # a Key_ID collision: only USED/DEPRECATED
                        p.ik_b, [k for k, _pub in entries], system_time)  # with an expired period (11.6)
                    store.alice_deprecate_available(p.ik_b, system_time)  # AVAILABLE → DEPRECATED
                    store.alice_store_pool(p.ik_b, pool_nonce, entries, system_time)  # 11.6: received
                    refilled = True
        except (storage.RowMacError, storage.CorruptedStoreError) as e:
            return _drop_store_integrity(e)               # the event by table (items 43, 47)
        except (storage.StorageError, sqlite3.Error, ValueError) as e:
            return _drop_store_failed(e)                  # another write failure — without an event
        if refilled:
            self._collect_after_accept(store, system_time, "ACK_BUNDLE")
        return Decision(Action.ACCEPT, Reason.OK, p)

    # ------------------------------------------------------------ DATA_ENVELOPE before decryption (3, 9, 11.1, 12.1)

    def check_envelope(self, data: bytes, system_time: int) -> Decision:
        """The checks of the envelope that do not require the keys of the epoch (17.3 — decryption is not implemented here).

        The order: parse → the window of created_at (a packet from the future — before the signature) → the signature →
        the floor of the contact (the write after the signature) → msg_index 0 — silently (12.1) →
        ERR_EXPIRED (expiry, through the common window _err_allowed) → msg_index more than 50 — ERR_EPOCH_EXCEEDED.
        ACCEPT means "the checks of the protocol passed"; decryption is outside the module.
"""
        try:
            p = wire.parse_envelope(bytes(data))
        except wire.ParseError:
            return _drop(Reason.MALFORMED)
        view = self.peek(p.ik_s, system_time)                    # IK_S is not authenticated before the signature
        window = check_created_at(p.created_at, view)
        if window is Window.FUTURE:
            return _drop(Reason.FUTURE)
        try:
            p = wv.verify_envelope(bytes(data))
        except (wire.ParseError, wv.SignatureError):
            return _drop(Reason.BAD_SIGNATURE)
        except wv.LibraryError:
            return _drop_library_unavailable()
        view = self.advance(p.ik_s, system_time)
        if p.msg_index == 0:                                      # 12.1: silently, before ERR_EXPIRED
            return _drop(Reason.EPOCH_INDEX_ZERO)
        if window is Window.EXPIRED:
            if not self._err_allowed(p.ik_s, view.now):          # one window of 10 minutes per IK (item 2)
                return _drop(Reason.ERR_THROTTLED)
            return Decision(Action.REPLY_EXPIRED, Reason.EXPIRED, p)
        if p.msg_index > EPOCH_MAX:
            return Decision(Action.REPLY_EPOCH_EXCEEDED, Reason.EPOCH_EXCEEDED, p)
        return Decision(Action.ACCEPT, Reason.OK, p)

    # ------------------------------------------------------------ DATA_ENVELOPE: epochs and decryption (17.3)

    def receive_envelope(self, data: bytes, system_time: int, store) -> Decision:
        """Receipt of DATA_ENVELOPE with decryption (17.3).

        check_envelope (the window, the signature, msg_index), then in ONE transaction store.transaction():
          * the msg_id cache FIRST (11.4): a valid record (IK_S, msg_id) — a repeat; REPLY_ACK is returned with the
            ACK_BUNDLE ack_kind = DUPLICATE. Neither the index nor the key is checked before that:
            neither INIT_INDEX, nor DUPLICATE_INIT, nor STALE_INDEX, nor KEY_LOST, nor AEAD. The state does not
            change (neither epoch_keys, nor pre-keys, nor the cache). This repeat is not returned as plaintext.
          * IS_EPOCH_INIT: msg_index must be 1; a repeat of the epoch_id — silently; the pre-key
            (IK_S, KEY_ID) must exist and be usable: ACTIVE, or DEPRECATED within the period
            (W + D from the mark of the transition), USED — no. Otherwise ERR_KEY_LOST. DEPRECATED with a mark that is set
            but is not a non-negative integer — DROP STORE_FAILED (correction A4, variant 1: a substitution or a
            failure of the row, 13.7 item 4) with the event STORE_INTEGRITY_PREKEYS (item 44 (b)).
            The blob of the pre-key is not decrypted (InvalidTag) — rollback, the event
            STORE_INTEGRITY_PREKEYS, DROP STORE_FAILED (item 44 (d)). The root of the epoch is the HPKE export,
            CK_0 = HKDF-Extract(epoch_id, root); the root and CK_0 are erased after use.
          * otherwise: the state (CK, last) from epoch_keys; none — ERR_KEY_LOST.
          * msg_index <= last — silently; forward-skip and AEAD (open_at); an AEAD error — silently.
          * after a successful AEAD — the write of msg_id to the cache (11.4) with the same commit as the state;
            the cache is already checked above, so a repeat cannot occur here. When AEAD fails, the cache
            is not touched.
          * the write of (CK_j, j); with IS_EPOCH_INIT the pre-key is moved to USED (12.1) — all in one
            transaction with the write of msg_id.
        ACK_BUNDLE (6): on ACCEPT — ack_kind = NEW, on REPLY_ACK — DUPLICATE; Decision.ack is formed
        through the signer ack_signer (None — no ACK is issued). The ACK is built inside the transaction,
        so a failure of the signature rolls back the write. On a failure of the signature/window/AEAD no ACK is issued.
        ERR_KEY_LOST — in the common 10-minute window _err_allowed; it is called AFTER the transaction
        (_err_allowed opens its own transaction). ERR_THROTTLED does not apply to the ACK.
        An envelope of an epoch (IS_EPOCH_INIT = 0) without epoch_keys — REPLY_KEY_LOST without a check of the window
        (ERR_KEY_LOST is not sent for it, 17.3): the window is not spent.
"""
        d = self.check_envelope(data, system_time)
        if d.action is not Action.ACCEPT:
            return d
        p = d.packet
        contact = p.ik_s
        init = bool(p.flags & wire.FLAG_EPOCH_INIT)
        key_lost = False
        ack = None
        secrets = []                       # bytearray, erased in finally
        try:
            with store.transaction():
                # 11.4: the msg_id cache — before the index, the key and the AEAD. A repeat — only the ACK DUPLICATE.
                if self.msg_id_seen(contact, p.msg_id, system_time):
                    return Decision(Action.REPLY_ACK, Reason.DUPLICATE_MSG_ID, p,
                                    ack=self._build_ack(contact, p.msg_id, 0x01))
                if init:
                    if p.msg_index != 1:
                        return _drop(Reason.INIT_INDEX)
                    if store.epoch_exists(contact, p.epoch_id):
                        return _drop(Reason.DUPLICATE_INIT)
                    key_id = p.key_id.to_bytes(4, "big")
                    # Item 64 (b), 17.3: the DEPRECATED period — from the floor of the sender's contact (IK_S),
                    # read only: max(system_time, floor of IK_S); if there is no floor row — system_time.
                    # The node's own clock is recorded in the field of the node's own IK, as in _local_view
                    #; the floor of the node's own IK does not affect the DEPRECATED period.
                    self.advance(self._own_ik, system_time)
                    now = self.peek(contact, system_time).now
                    sk = None
                    try:
                        status, dep_ms = store.get_prekey_meta(contact, key_id)
                        # A4: the DEPRECATED mark is set,
                        # but it is not an integer (including bool), a negative number
                        # or a number outside 0..2^63-1 — a substitution or a failure of the row: DROP
                        # STORE_FAILED (13.7 item 4), without ERR_KEY_LOST, without the window _err_allowed,
                        # without an exception and without arithmetic on the mark. ERR_KEY_LOST — only
                        # when there is no row, the status is USED, the period has run out, or there is no mark (None).
                        # A mark changed in the file without the KEK does not reach here:
                        # get_prekey_meta gives RowMacError → the same DROP STORE_FAILED.
                        # Item 44 (b): the A4 branch writes the event STORE_INTEGRITY_PREKEYS — only the
                        # code, without Contact_ID, Key_ID and the value of the mark.
                        if (status == storage.STATUS_DEPRECATED and dep_ms is not None
                                and not storage._sql_int(dep_ms, 0)):
                            security_event(STORE_INTEGRITY_CODES[storage.TABLE_PREKEYS])
                            return _drop(Reason.STORE_FAILED)
                        usable = (status == storage.STATUS_ACTIVE
                                  or (status == storage.STATUS_DEPRECATED and dep_ms is not None
                                      and now <= dep_ms + W_MS + D_MS))
                        if usable:
                            # Item 44 (d): a damaged blob (row_mac does not cover it) —
                            # InvalidTag from get_prekey. Turned into _PrekeyBlobError (RowMacError
                            # of the table prekeys): the transaction is rolled back, below — the event
                            # STORE_INTEGRITY_PREKEYS and DROP STORE_FAILED.
                            # the metadata is found, but the row is not (KeyNotFoundError in
                            # the same transaction) — a damage, not an absence of the pre-key:
                            # _PrekeyRowGoneError (RowMacError prekeys) — rollback, the event
                            # STORE_INTEGRITY_PREKEYS, DROP STORE_FAILED, without ERR_KEY_LOST.
                            try:
                                sk = bytearray(store.get_prekey(contact, key_id))
                            except storage.InvalidTag:     # the AEAD class, as storage sees it
                                raise _PrekeyBlobError() from None
                            except storage.KeyNotFoundError:
                                raise _PrekeyRowGoneError() from None
                            secrets.append(sk)
                    except storage.KeyNotFoundError:
                        usable = False
                    if not usable:
                        key_lost = True
                    else:
                        info = b"myrtana-v2-epoch-init" + contact + self._own_ik + p.epoch_id + key_id
                        try:
                            ctx = hpke.setup_base_r(p.hpke_encap, sk, info)   # without a copy
                        except hpke.HpkeError:
                            return _drop(Reason.BAD_MAC)
                        root = bytearray(ctx.export(epoch.LABEL_EPOCH_ROOT, 32))
                        secrets.append(root)
                        ck = bytearray(epoch.chain_init(p.epoch_id, root))
                        secrets.append(ck)
                        storage._wipe(root)            # the root of the epoch is no longer needed
                        last = 0
                        body = p.body
                else:
                    try:
                        ck, last = store.epoch_get(contact, p.epoch_id)
                    except storage.KeyNotFoundError:
                        key_lost = True
                    if not key_lost and p.msg_index <= last:
                        return _drop(Reason.STALE_INDEX)
                    body = p.body
                if not key_lost:
                    try:
                        plaintext, ck_j = epoch.open_at(ck, last, p.msg_index, p.header, body)
                    except (epoch.AeadError, epoch.EpochError, ValueError):
                        return _drop(Reason.BAD_MAC)
                    secrets.append(ck_j)           # a bytearray: erased after the write
                    # 11.4: the write of msg_id — in the same transaction as the state of the epoch. The cache is already
                    # checked at the start of the function, so MsgIdResult.DUPLICATE is impossible here;
                    # just in case, with it nothing has been written yet and the same ACK DUPLICATE is returned.
                    rx_now = self.peek(contact, system_time).now     # the time of receipt of the transaction
                    if self._msg_id_put(contact, p.msg_id, p.created_at,
                                        rx_now, MSG_ID_TTL_MS) is MsgIdResult.DUPLICATE:
                        return Decision(Action.REPLY_ACK, Reason.DUPLICATE_MSG_ID, p,
                                        ack=self._build_ack(contact, p.msg_id, 0x01))
                    if init:
                        # 12.1: in the same commit; used_at_ms = the time of receipt (item 48, period 11.6)
                        # Item 64 (a): the desynchronisation of ver is reported by storage as RowMacError
                        # of the table prekeys; a vanished row — _PrekeyRowGoneError (the same):
                        # rollback, the event STORE_INTEGRITY_PREKEYS, DROP STORE_FAILED.
                        try:
                            store.mark_prekey_used(contact, key_id, now_ms=rx_now)
                        except storage.KeyNotFoundError:
                            raise _PrekeyRowGoneError() from None
                    store.epoch_put(contact, p.epoch_id, ck_j, p.msg_index, rx_now)
                    # the text of the incoming message — into the chat (messages, IN) in the same
                    # transaction as the state of the epoch; a write failure does not cancel the receipt.
                    _message_store_in(store, contact, p.msg_id, rx_now, plaintext)
                    ack = self._build_ack(contact, p.msg_id, 0x00)     # NEW: the delivery is accepted
        except (storage.RowMacError, storage.CorruptedStoreError) as e:
            return _drop_store_integrity(e)               # the event by table (items 43, 44, 47)
        except (storage.StorageError, sqlite3.Error) as e:
            return _drop_store_failed(e)                  # another write failure — without an event
        finally:
            for buf in secrets:
                storage._wipe(buf)
        if key_lost:
            if not init:
                # 17.3: an envelope of an epoch without
                # epoch_keys — ERR_KEY_LOST is not sent (Link.error_reply gives None), the window
                # _err_allowed is not spent: the next IS_EPOCH_INIT = 1 will get ERR_KEY_LOST.
                return Decision(Action.REPLY_KEY_LOST, Reason.KEY_LOST, p)
            now = self.peek(contact, system_time).now
            if not self._err_allowed(contact, now):
                return _drop(Reason.ERR_THROTTLED)
            return Decision(Action.REPLY_KEY_LOST, Reason.KEY_LOST, p)
        return Decision(Action.ACCEPT, Reason.OK, p, plaintext, ack=ack)

    # ------------------------------------------------------------ garbage collection

    def purge(self, system_time: int, *, msg_id_ttl_ms: int = MSG_ID_TTL_MS) -> dict:
        """Delete the records with an expired RETENTION period. It has nothing to do with the receipt of packets:
        the receipt is decided only by the window 11.1.

        The time of the collection — now = max(system_time, max_observed) (11.1), so a rollback of the system clock
        deletes nothing before the period, and a shift forward raises the floor too. A record is deleted when
        now > the period (on equality it remains).
          nonce_cache        — created_at + W + D
          rejected_contacts  — the moment of rejection + W + D
          pending_requests   — the moment of opening + the TTL of the request
          bob_cooldown       — the moment the cooldown started + 10 minutes
          msg_id_cache       — max(receipt time, created_at) + msg_id_ttl_ms
                               (by default MSG_ID_TTL_MS = W + D, 11.4).
          pending_hard_reset — created_at + W (12.6, part B2);
                               the nonce_A of an expired waiting state is not burned.
        outbound_pending is not cleaned here (part B).
        Returns the number of deleted rows by table.
        A mismatch of row_mac/state_mac of pending_hard_reset — storage.RowMacError after the rollback of
        the whole collection; before the raise — the event by table (item 44), without the contact.
        Item 49 (a): storage.CorruptedStoreError in the pending_hard_reset block — likewise one
        event (STORE_INTEGRITY_FAILED), a rollback of the whole collection, the exception.
"""
        ttl = _ttl(msg_id_ttl_ms, "msg_id_ttl_ms")
        system_time = _time(system_time, "system_time")
        removed = {}
        # "Now" for the row — max(system_time, the floor of its contact): the deletion is not earlier
        # than the packet of this contact would stop passing the window. For requests — the node's own floor.
        # The SQL of the tables of part A is in KeyStore.part_a_purge.
        # (a): the try covers the whole transaction, including the recomputation of state_mac
        # (KeyStore.transaction → _phr_write_state) and the COMMIT on exit from the with. Item 44:
        # the event by table (without the contact) after the rollback, then the exception — as before:
        # purge returns a dictionary, there is no decision; the whole transaction of the collection is rolled back.
        # Item 49 (a): CorruptedStoreError — the same, the code STORE_INTEGRITY_FAILED. An exception
        # that already carries the event (_store_sql, _EVENT_WRITTEN) gets no second event.
        try:
            with self._tx():
                removed.update(_store_sql(self._store.part_a_purge, system_time,
                                          self._own_ik, COOLDOWN_REQ_BUNDLE_MS))
                removed["msg_id_cache"] = _store_sql(                  #
                    self._store.msg_id_purge_expired, ttl, system_time)
                # pending_hard_reset — through the store (row_mac, state_mac; item 36); the same
                # condition as for the other tables: expires_at < max(system_time, the floor of the contact)
                n = 0
                for r in self._store.pending_hard_reset_rows():
                    if r[4] < max(system_time, self._floor_of(r[0])):
                        n += self._store.pending_hard_reset_delete(r[0], r[1])
                removed["pending_hard_reset"] = n
        except (storage.RowMacError, storage.CorruptedStoreError) as e:
            _store_integrity_raise_event(e)               # after the rollback, before the raise
            raise
        return removed
