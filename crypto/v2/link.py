"""Routing of incoming packets to the methods of crypto\\v2 (stage 2, package C1).

Specification: docs\\protocol-v2.md, items 1.8, 1.10 (Silent Drop), 11.1, 12.5, 13.2.
The logic of crypto\\v2 is not changed: the module only selects, by the packet type (transport.peek_type), the method
of ProtocolA or BobIssuer and returns its Decision. None means Silent Drop: there is no reply.

What is done
------------
Link.route(data, system_time):
  * the type is not recognised (peek_type returned None) — None, code DROP_TYPE;
  * 0x01 REQ_BUNDLE — BobIssuer.handle_req_bundle(data, system_time, is_known);
  * 0x02 RES_BUNDLE — ProtocolA.accept_res_bundle(data, system_time, store);
  * 0x03 ACK_BUNDLE — ProtocolA.check_ack_bundle(data, system_time, store);
  * 0x00 DATA_ENVELOPE — the sender IK_S from the header; an unknown IK — None,
    code DROP_UNKNOWN_IK; a known one — ProtocolA.receive_envelope(data, system_time,
    store). receive_envelope ITSELF calls check_envelope (the window, the signature, the floor,
    msg_index), so a separate call of check_envelope is not made here: otherwise the signature
    would be checked twice, and the floor of IK_S (advance) would move twice.
    The check is_known(IK_S) is performed on the header before the signature check — it is a
    pure read without a write. The outcome is the same as with a check after the signature:
    an unknown IK is discarded silently with any signature, and a known one is
    accepted only if the signature of this IK passed in receive_envelope.
    In addition, an unknown IK does not move the time floor in the store.
    An unparseable envelope is passed to receive_envelope as it is: it returns
    DROP MALFORMED without a write;
  * 0x04 REQ_CONTACT — ProtocolA.check_req_contact (the created_at window, the floor, the signature,
    the tombstones — inside, not duplicated here); not ACCEPT — None; IK_A is taken from
    the checked body; a known contact — None (without a buffer);
    then the limit "1 REQ_CONTACT per hour per IK_A" (ReqContactRateLimiter, 13.2;
    the check allowed() without a write) — exceeded:
    None, code DROP_RATE_LIMIT; then the node-wide quota (L5: REQ_CONTACT_NODE_QUOTA accepted
    requests per REQ_CONTACT_NODE_WINDOW_S for the whole node) — exhausted: None, code
    DROP_NODE_QUOTA; otherwise PendingContacts.admit(IK_A, nonce_A, created_at,
    received_at=system_time), and record() is called only on ADDED/REPLACED/EVICTED. There is never a reply to REQ_CONTACT —
    always None;
  * 0x05 RES_CONTACT — ProtocolA.check_res_contact(data, system_time,
    tofu_confirm=<closure>): for a request without peer_ik and without a pin of IK_B in the address
    book, the closure computes the Safety Number (own_ik, IK_B) and calls confirm_tofu(IK_B, Safety Number)
    of the window in a separate thread (daemon) with the timeout TOFU_TIMEOUT_S = 60 s (N1);
    no confirm_tofu, a timeout or an exception — a refusal (DROP/TOFU_UNCONFIRMED);
    no reply goes to the network on a refusal.
    Asynchronous TOFU: if tofu_enqueue is set, confirm_tofu is not called
    and the thread does not wait — (IK_B, Safety Number, the bytes of the packet) are put into the queue of the core, the outcome
    is DROP/TOFU_UNCONFIRMED without a pin, without burning nonce_A and without a reply. After the decision of the person
    the core calls confirm_res_contact (a full repeated run of check_res_contact) or
    reject_res_contact (closing the slot of pending_requests);
  * 0x10–0x14 ERR_* — ProtocolA.check_error(data, system_time).

Link.error_reply(decision, data) -> bytes | None (stage 2, package 1, outgoing ERR_*):
the signed error of section 9 by the decision of route() for the same packet data. The reply
is assembled ONLY for the REPLY_* decisions (crypto\\v2 issues them only after the signature check
of a known contact; REPLY_STALE, REPLY_EPOCH_EXCEEDED, REPLY_EXPIRED and REPLY_KEY_LOST with IS_EPOCH_INIT
also after the throttling window _err_allowed; REPLY_RATE_LIMITED is limited by the cooldown of
REQ_BUNDLE, not by _err_allowed; REPLY_KEY_LOST without IS_EPOCH_INIT spends no window and gets no reply;
Silent Drop remains silent):
  * REPLY_STALE          (packet — the checked ReqBundle)  → 0x11 ERR_STALE_REQUEST;
  * REPLY_RATE_LIMITED   (packet — RateLimited, the addressee ik_a) → 0x10 ERR_RATE_LIMITED;
    the addressee IK_A — from the checked data (REQ_BUNDLE), nonce_A must match;
  * REPLY_EPOCH_EXCEEDED (packet — the checked Envelope)    → 0x12 ERR_EPOCH_EXCEEDED;
  * REPLY_KEY_LOST       (packet — the checked Envelope)    → 0x13 ERR_KEY_LOST, only
    with IS_EPOCH_INIT (the KEY_ID is in the envelope). For an envelope of an epoch without a KEY_ID the
    key_id field of section 9 is not defined by the specification — there is no reply (the gap in the
    specification is left open; the value is not invented);
  * REPLY_EXPIRED        (packet — the checked Envelope)    → 0x14 ERR_EXPIRED.
The signature — err_signer(bytes) -> 64 bytes with the key IK of this node (node.own_ik); the key is not kept in
Link. No err_signer or IK of the node — None. A failure of the signature or the assembly — None
and the code ERR_REPLY_FAILED in the log (without values). Executed in the node's thread.

is_known(ik) -> bool can be injected from outside; by default — first
store.address_book_has (a row in contacts with a check of the row's MAC),
on False — the fallback store.has_contact (rows of the contact in prekeys or epoch_keys).

The limit of REQ_CONTACT: a counter in memory by IK_A, not in the database; it is reset
on restart (a known, accepted risk). The time is
system_time in milliseconds, as everywhere in crypto\\v2. A refusal if
system_time < last + REQ_CONTACT_INTERVAL_MS (the boundary is inclusive: exactly one
hour later — allowed), as COOLDOWN_REQ_BUNDLE_MS and ERR_THROTTLE_MS in protocol_a.
The order (the REQ_CONTACT limit is spent only on a
successful admit): first only the check allowed() without a write; then
PendingContacts.admit; the mark record() is set only if the buffer accepted the request
(ADDED, REPLACED, EVICTED). A request discarded by the buffer (DROPPED, DUPLICATE)
does not spend the hour. The node-wide quota (L5) follows the same order: it is checked
without a write and spent by the same record() call, so only accepted requests count.

What is not here, and why
-------------------------
  * The duplicate of PendingContacts from transport.py was removed;
    only protocol_a.PendingContacts is used.
  * Sending replies to the network, Tor, the interface — not here.

The exceptions of crypto\\v2 and of the libraries are not caught. Log: the logger
"myrtana.link", the message is only the event code ("link: <CODE>") — without the IK,
addresses, keys and nonce.
"""

import collections
import logging
import threading
from typing import Callable, Optional

import protocol_a as pa
import safety_number
import wire
from protocol_a import Decision
from transport import peek_type

__all__ = ["Link", "ReqContactRateLimiter", "REQ_CONTACT_INTERVAL_MS", "DROP_TYPE",
           "REQ_CONTACT_NODE_QUOTA", "REQ_CONTACT_NODE_WINDOW_S", "REQ_CONTACT_RATE_MAX_ENTRIES",
           "DROP_UNKNOWN_IK", "DROP_CONTACT_REJECTED", "DROP_KNOWN_CONTACT",
           "DROP_RATE_LIMIT", "DROP_NODE_QUOTA", "PENDING_ADMIT", "TOFU_TIMEOUT_S", "TOFU_PENDING",
           "TOFU_QUEUE_REFUSED", "ERR_REPLY_FAILED"]

_log = logging.getLogger("myrtana.link")

# The codes of the log events.
DROP_TYPE = "DROP_TYPE"
DROP_UNKNOWN_IK = "DROP_UNKNOWN_IK"
DROP_CONTACT_REJECTED = "DROP_CONTACT_REJECTED"
DROP_KNOWN_CONTACT = "DROP_KNOWN_CONTACT"
DROP_RATE_LIMIT = "DROP_RATE_LIMIT"
DROP_NODE_QUOTA = "DROP_NODE_QUOTA"      # the node-wide REQ_CONTACT quota is exhausted (L5)
PENDING_ADMIT = "PENDING_ADMIT"
TOFU_PENDING = "TOFU_PENDING"            # RES_CONTACT without a pin was queued for the window
TOFU_QUEUE_REFUSED = "TOFU_QUEUE_REFUSED"  # the queue did not accept (full, no IK of the node, a failure)
ERR_REPLY_FAILED = "ERR_REPLY_FAILED"      # the signed ERR_* was not assembled (a failure of the signature/assembly)

# 13.2: one REQ_CONTACT per hour per IK_A; milliseconds.
REQ_CONTACT_INTERVAL_MS = 3600 * 1000

# L5: the node-wide quota on top of the per-IK limit. At most REQ_CONTACT_NODE_QUOTA requests
# accepted by the buffer within a sliding window of REQ_CONTACT_NODE_WINDOW_S seconds for the whole
# node, whatever IK_A they carry (a flood with fresh IKs passes the per-IK limit, not this one).
REQ_CONTACT_NODE_QUOTA = 20
REQ_CONTACT_NODE_WINDOW_S = 3600

# L5: the upper bound on the number of per-IK marks kept in memory; when it is exceeded the oldest
# marks are evicted first, so the table cannot grow without limit under a flood of distinct IKs.
REQ_CONTACT_RATE_MAX_ENTRIES = 4096

# N1: the limit of waiting for the reply of the window on TOFU, seconds; on expiry — a refusal.
# It is read on each call.
TOFU_TIMEOUT_S = 60.0

# The outcomes of PendingContacts.admit at which the buffer accepted the request.
_ADMIT_ACCEPTED = frozenset({
    pa.PendingAdmit.ADDED, pa.PendingAdmit.REPLACED, pa.PendingAdmit.EVICTED,
})

_ERR_TYPES = frozenset({
    wire.T_ERR_RATE_LIMITED, wire.T_ERR_STALE_REQUEST, wire.T_ERR_EPOCH_EXCEEDED,
    wire.T_ERR_KEY_LOST, wire.T_ERR_EXPIRED,
})


def _event(code: str) -> None:
    _log.info("link: %s", code)


def _confirm_with_timeout(fn: Callable[[bytes, str], bool], ik_b: bytes, sn: str,
                          timeout_s: float) -> bool:
    """Call confirm_tofu(ik_b, sn) in a separate thread (daemon) with waiting for no longer than
    timeout_s seconds (N1). True — only if the function managed to return
    exactly True. A timeout — a refusal (False); the thread is not waited for any longer and its
    late reply is not counted; an exception in confirm_tofu — a refusal. The values are not
    written to the log."""
    done = threading.Event()
    box = {"ok": False}

    def _worker() -> None:
        try:
            ok = fn(ik_b, sn) is True
        except Exception:
            ok = False
        if not done.is_set():
            box["ok"] = ok
            done.set()

    t = threading.Thread(target=_worker, name="myrtana-tofu-confirm", daemon=True)
    t.start()
    if not done.wait(timeout_s):
        done.set()                           # the late reply of the window is no longer counted
        return False
    return box["ok"] is True


class ReqContactRateLimiter:
    """The limit "1 REQ_CONTACT per hour per IK_A" (13.2). Memory only, not written to the DB;
    it is reset on restart.

    allowed(ik_a, system_time) -> bool: only the check, writes nothing. For an IK_A
    without a mark — True; earlier than REQ_CONTACT_INTERVAL_MS after the last mark —
    False; exactly at the interval and later — True.
    record(ik_a, system_time) -> None: sets the mark (the time of the last request
    accepted by the buffer). Link calls it only after a successful admit.
    allow(ik_a, system_time) -> bool: a compatible wrapper (allowed + record on
    True); not used in Link.
    system_time — milliseconds. A wrong length of IK_A or system_time — ValueError.

    L5, the node-wide quota on top of the per-IK limit: at most node_quota requests recorded
    within a sliding window of node_window_ms for the whole node, whatever IK_A they carry.
    allowed() is True only if both the per-IK limit and the node quota allow;
    ik_allowed() and node_allowed() check each part separately (Link uses them to pick the
    log code). The quota is spent by record() only, i.e. only by requests accepted by the buffer.
    The per-IK table holds at most max_entries marks; beyond that the oldest marks are evicted.
"""

    def __init__(self, interval_ms: int = REQ_CONTACT_INTERVAL_MS, *,
                 node_quota: int = REQ_CONTACT_NODE_QUOTA,
                 node_window_ms: int = REQ_CONTACT_NODE_WINDOW_S * 1000,
                 max_entries: int = REQ_CONTACT_RATE_MAX_ENTRIES):
        if type(interval_ms) is not int or interval_ms < 1:
            raise ValueError("interval_ms: a positive integer")
        for name, value in (("node_quota", node_quota), ("node_window_ms", node_window_ms),
                            ("max_entries", max_entries)):
            if type(value) is not int or value < 1:
                raise ValueError(f"{name}: a positive integer")
        self._interval = interval_ms
        self._node_quota = node_quota
        self._node_window = node_window_ms
        self._max_entries = max_entries
        # IK_A -> the system_time of the last accepted one; the order is by the time of the mark (old ones first).
        self._last: "collections.OrderedDict[bytes, int]" = collections.OrderedDict()
        # The times of the accepted requests of the whole node (old ones first); never longer than the quota.
        self._node: "collections.deque[int]" = collections.deque(maxlen=node_quota)

    def __len__(self) -> int:
        return len(self._last)

    def node_count(self, system_time: int) -> int:
        """The number of accepted requests of the node within the window ending at system_time."""
        if type(system_time) is not int or system_time < 0:
            raise ValueError("system_time: a non-negative integer (ms)")
        return sum(1 for t in self._node if system_time < t + self._node_window)

    @staticmethod
    def _check_args(ik_a, system_time) -> bytes:
        if not isinstance(ik_a, (bytes, bytearray)) or len(ik_a) != wire.IK_LEN:
            raise ValueError("IK_A: expected 32 bytes")
        if type(system_time) is not int or system_time < 0:
            raise ValueError("system_time: a non-negative integer (ms)")
        return bytes(ik_a)

    def ik_allowed(self, ik_a: bytes, system_time: int) -> bool:
        """Only the per-IK check (1 per interval per IK_A); the state does not change."""
        ik_a = self._check_args(ik_a, system_time)
        last = self._last.get(ik_a)
        return last is None or system_time >= last + self._interval

    def node_allowed(self, system_time: int) -> bool:
        """Only the node-wide quota check; the state does not change. The boundary is inclusive:
        a mark stops counting exactly node_window_ms after it was set."""
        return self.node_count(system_time) < self._node_quota

    def allowed(self, ik_a: bytes, system_time: int) -> bool:
        """Only the check of the limit (per IK_A and the node quota); the state does not change."""
        return self.ik_allowed(ik_a, system_time) and self.node_allowed(system_time)

    def record(self, ik_a: bytes, system_time: int) -> None:
        """The mark: the request of IK_A was accepted by the buffer at system_time."""
        ik_a = self._check_args(ik_a, system_time)
        self._last[ik_a] = system_time
        self._last.move_to_end(ik_a)
        self._node.append(system_time)       # the node quota; maxlen drops marks beyond the quota
        self._expire(system_time)
        while len(self._last) > self._max_entries:
            self._last.popitem(last=False)   # the size bound: the oldest marks go first

    def _expire(self, now: int) -> None:
        """Deletion of the records after the interval has expired (3600 s). After the expiry allowed() gives
        True anyway, so the behaviour does not change. Only the old records at the front are deleted;
        a record behind an unexpired one is not touched (if the time order is broken — a deferred deletion)."""
        while self._last:
            _, t = next(iter(self._last.items()))
            if now < t + self._interval:
                break
            self._last.popitem(last=False)

    def allow(self, ik_a: bytes, system_time: int) -> bool:
        """A compatible wrapper: allowed(), and on True — record(). Not used in Link."""
        if not self.allowed(ik_a, system_time):
            return False
        self.record(ik_a, system_time)
        return True

    def clear(self) -> None:
        self._last.clear()
        self._node.clear()


class Link:
    """Routing of an incoming packet to the method of crypto\\v2 by its type."""

    def __init__(self, *, node: pa.ProtocolA, store, bob,
                 is_known: Optional[Callable[[bytes], bool]] = None,
                 pending: Optional[pa.PendingContacts] = None,
                 limiter: Optional[ReqContactRateLimiter] = None,
                 confirm_tofu: Optional[Callable[[bytes, str], bool]] = None,
                 own_ik: Optional[bytes] = None,
                 tofu_enqueue: Optional[Callable[[bytes, str, bytes], bool]] = None,
                 err_signer: Optional[Callable[[bytes], bytes]] = None):
        """confirm_tofu(ik_b, safety_number) -> bool — the TOFU confirmation by the window:
        the IK of the correspondent (32 bytes) and the Safety Number for display
        (safety_number.format_for_display). True — accept; anything else, an exception, or
        confirm_tofu=None — a refusal. The call goes in a separate thread; no reply within
        TOFU_TIMEOUT_S (60 s) — a refusal, the thread is not waited for (N1). own_ik — the IK of the node for the Safety Number;
        None — node.own_ik is taken at the call; the IK of the node was not obtained — a refusal.

        tofu_enqueue(ik_b, safety_number, packet) -> bool — the asynchronous TOFU:
        RES_CONTACT without a pin is queued, the thread does not wait,
        the packet is not accepted (DROP/TOFU_UNCONFIRMED, nonce_A is not burned, there is no reply).
        The outcome — later through confirm_res_contact / reject_res_contact. If set —
        confirm_tofu is not called.

        err_signer(message) -> signature (64 bytes) with the key of the IK of the node — the signer of outgoing ERR_*
        (error_reply), like ack_signer of ProtocolA. None — the ERR_* are not sent."""
        if confirm_tofu is not None and not callable(confirm_tofu):
            raise TypeError("confirm_tofu: a function is required")
        if err_signer is not None and not callable(err_signer):
            raise TypeError("err_signer: a function is required")
        if tofu_enqueue is not None and not callable(tofu_enqueue):
            raise TypeError("tofu_enqueue: a function is required")
        if own_ik is not None:
            if not isinstance(own_ik, (bytes, bytearray)) or len(own_ik) != wire.IK_LEN:
                raise ValueError("own_ik: expected 32 bytes")
            own_ik = bytes(own_ik)
        if is_known is None:
            def is_known(ik: bytes) -> bool:
                # First the address book contacts (with a check of the row's MAC),
                # the fallback path — has_contact (prekeys or epoch_keys).
                if store.address_book_has(ik):
                    return True
                return store.has_contact(ik)
        elif not callable(is_known):
            raise TypeError("is_known: a function is required")
        self._node = node
        self._store = store
        self._bob = bob
        self._is_known = is_known
        self._pending = pending if pending is not None else pa.PendingContacts()
        self._limiter = limiter if limiter is not None else ReqContactRateLimiter()
        self._confirm_tofu = confirm_tofu
        self._tofu_enqueue = tofu_enqueue
        self._own_ik = own_ik
        self._err_signer = err_signer

    def _safety_number(self, ik_b: bytes) -> Optional[str]:
        """The Safety Number (own_ik, IK_B) for display; the IK of the node was not obtained — None."""
        own_ik = self._own_ik
        if own_ik is None:
            own_ik = getattr(self._node, "own_ik", None)
        if not isinstance(own_ik, (bytes, bytearray)) or len(own_ik) != wire.IK_LEN:
            return None
        return safety_number.format_for_display(
            safety_number.safety_number_digits(bytes(own_ik), bytes(ik_b)))

    def _tofu_confirm(self, ik_b: bytes) -> bool:
        """The synchronous path (compatibility, without tofu_enqueue): the Safety Number and the call of
        confirm_tofu in a separate thread with the timeout TOFU_TIMEOUT_S. No confirm_tofu or
        the IK of the node — a refusal (False); a timeout or an exception in confirm_tofu — a refusal (False).
        The core does not use this path (the asynchronous TOFU through tofu_enqueue).
        The values are not written to the log."""
        if self._confirm_tofu is None:
            return False
        sn = self._safety_number(ik_b)
        if sn is None:
            return False
        return _confirm_with_timeout(self._confirm_tofu, bytes(ik_b), sn, TOFU_TIMEOUT_S)

    def _tofu_defer(self, data: bytes) -> Callable[[bytes], bool]:
        """The asynchronous TOFU: the closure for check_res_contact. Called only after the check
        of nonce_A and the signature, when there is no pin of IK_B. It puts (IK_B, Safety Number,
        the bytes of the packet) into the queue tofu_enqueue and immediately returns False: the packet is not accepted,
        the pin is not created, nonce_A is not burned, there is no reply to the network. The thread does not wait."""
        raw = bytes(data)

        def defer(ik_b: bytes) -> bool:
            sn = self._safety_number(ik_b)
            if sn is None:
                return False
            try:
                queued = self._tofu_enqueue(bytes(ik_b), sn, raw) is True
            except Exception:
                queued = False
            _event(TOFU_PENDING if queued else TOFU_QUEUE_REFUSED)
            return False
        return defer

    def confirm_res_contact(self, data: bytes, ik_b: bytes,
                            system_time: int) -> Optional[Decision]:
        """The repeated check of the saved RES_CONTACT after the confirmation by the person
        (tofu_answer accept=True). A full run of check_res_contact (nonce_A, the request period,
        the signature, the pin) with the confirmation only for that IK_B that was shown to the window.
        Not RES_CONTACT or a foreign IK_B — None. Executed in the node's thread."""
        if peek_type(data) != wire.T_RES_CONTACT:
            return None
        expected = bytes(ik_b)
        return self._node.check_res_contact(
            data, system_time, tofu_confirm=lambda ik: bytes(ik) == expected)

    def reject_res_contact(self, data: bytes) -> bool:
        """The refusal by the person (tofu_answer accept=False): the pending_requests slot with the nonce_A
        of the saved packet is closed without a network reply. True — the slot existed.
        Executed in the node's thread."""
        try:
            nonce_a = wire.parse_res_contact(bytes(data)).nonce_a
        except wire.ParseError:
            return False
        return self._node.cancel_request(nonce_a)

    @property
    def pending(self) -> pa.PendingContacts:
        return self._pending

    @property
    def limiter(self) -> "ReqContactRateLimiter":
        return self._limiter

    def route(self, data: bytes, system_time: int) -> Optional[Decision]:
        """The Decision of a method of crypto\\v2, or None (Silent Drop, there is no reply)."""
        t = peek_type(data)
        if t is None:
            _event(DROP_TYPE)
            return None
        if t == wire.T_REQ_BUNDLE:
            return self._bob.handle_req_bundle(data, system_time, self._is_known)
        if t == wire.T_RES_BUNDLE:
            return self._node.accept_res_bundle(data, system_time, self._store)
        if t == wire.T_ACK_BUNDLE:
            return self._node.check_ack_bundle(data, system_time, self._store)
        if t == wire.T_DATA_ENVELOPE:
            return self._envelope(data, system_time)
        if t == wire.T_REQ_CONTACT:
            self._req_contact(data, system_time)
            return None                      # there is never a reply to REQ_CONTACT (13.2)
        if t == wire.T_RES_CONTACT:
            confirm = (self._tofu_defer(data) if self._tofu_enqueue is not None
                       else self._tofu_confirm)
            return self._node.check_res_contact(data, system_time, tofu_confirm=confirm)
        if t in _ERR_TYPES:
            return self._node.check_error(data, system_time)
        _event(DROP_TYPE)                    # peek_type allowed a type that is not in the link
        return None

    def error_reply(self, decision: Optional[Decision], data: bytes) -> Optional[bytes]:
        """The signed ERR_* (section 9) by the decision of route(data), or None (there is no reply).

        Only the decisions REPLY_STALE, REPLY_RATE_LIMITED, REPLY_EPOCH_EXCEEDED, REPLY_KEY_LOST,
        REPLY_EXPIRED; everything else (ACCEPT, DROP, REPLY_ACK, None) — None. The right to a reply
        (the signature of the incoming packet, a known contact, the throttling _err_allowed) is already decided in
        crypto\\v2; here only the assembly and the signature. Executed in the node's thread."""
        if decision is None or self._err_signer is None:
            return None
        own_ik = getattr(self._node, "own_ik", None)
        if not isinstance(own_ik, (bytes, bytearray)) or len(own_ik) != wire.IK_LEN:
            return None
        own_ik = bytes(own_ik)
        try:
            spec = self._error_spec(decision, data)
            if spec is None:
                return None
            ptype, peer, ref = spec
            signed = wire.signed_error(ptype, ik_a=peer, ik_b=own_ik,
                                       ik_s=own_ik, ik_r=peer, ref=ref)
            sig = self._err_signer(signed)
            return wire.build_error(ptype, own_ik, ref, bytes(sig))
        except Exception:
            _event(ERR_REPLY_FAILED)         # only the code: without IK, nonce_A, msg_id
            return None

    @staticmethod
    def _error_spec(decision: Decision, data: bytes):
        """(type, IK of the addressee, ref) for ERR_* by the decision; None — the decision gives no reply.

        0x10–0x11: the addressee — the IK_A of the request; 0x12–0x14: the addressee — the IK_S of the envelope (section 9).
        The ref fields are the keys of wire.parse_error."""
        action, p = decision.action, decision.packet
        if action is pa.Action.REPLY_STALE:
            if not isinstance(p, wire.ReqBundle):
                return None
            return wire.T_ERR_STALE_REQUEST, p.ik_a, {"nonce_a": p.nonce_a}
        if action is pa.Action.REPLY_RATE_LIMITED:
            # The addressee is RateLimited.ik_a (the IK_A of the checked REQ_BUNDLE, set by protocol_a);
            # the incoming bytes are not parsed again.
            if not isinstance(p, pa.RateLimited):
                return None
            ik_a = p.ik_a
            if not isinstance(ik_a, (bytes, bytearray)) or len(ik_a) != wire.IK_LEN:
                return None
            return (wire.T_ERR_RATE_LIMITED, bytes(ik_a),
                    {"nonce_a": p.nonce_a, "retry_after_s": p.retry_after_s})
        if action not in (pa.Action.REPLY_EPOCH_EXCEEDED, pa.Action.REPLY_KEY_LOST,
                          pa.Action.REPLY_EXPIRED) or not isinstance(p, wire.Envelope):
            return None
        if action is pa.Action.REPLY_EXPIRED:
            return wire.T_ERR_EXPIRED, p.ik_s, {"msg_id": p.msg_id}
        if action is pa.Action.REPLY_EPOCH_EXCEEDED:
            return (wire.T_ERR_EPOCH_EXCEEDED, p.ik_s,
                    {"msg_id": p.msg_id, "epoch_id": p.epoch_id, "msg_index": p.msg_index})
        if p.key_id is None:
            # An envelope of an epoch (IS_EPOCH_INIT = 0): ERR_KEY_LOST is not sent (the specification,
            # sections 9 and 17.3); the window _err_allowed
            # is not spent in that case — protocol_a does not check it (17.3).
            return None
        return (wire.T_ERR_KEY_LOST, p.ik_s,
                {"msg_id": p.msg_id, "epoch_id": p.epoch_id, "key_id": p.key_id})

    def _envelope(self, data: bytes, system_time: int) -> Optional[Decision]:
        try:
            ik_s = wire.parse_envelope(bytes(data)).ik_s
        except wire.ParseError:
            # receive_envelope → check_envelope returns DROP MALFORMED without a write
            return self._node.receive_envelope(data, system_time, self._store)
        if not self._is_known(ik_s):
            _event(DROP_UNKNOWN_IK)
            return None
        # receive_envelope runs check_envelope itself (the window, the signature, the floor, msg_index)
        return self._node.receive_envelope(data, system_time, self._store)

    def _req_contact(self, data: bytes, system_time: int) -> None:
        d = self._node.check_req_contact(data, system_time)
        if not d.accepted:
            _event(DROP_CONTACT_REJECTED)
            return
        p = d.packet                         # wire.ReqContact after the signature check
        if self._is_known(p.ik_a):
            _event(DROP_KNOWN_CONTACT)       # a known contact: without a buffer
            return
        if not self._limiter.ik_allowed(p.ik_a, system_time):   # the check only, without a write
            _event(DROP_RATE_LIMIT)          # only the code, without the IK
            return
        if not self._limiter.node_allowed(system_time):         # L5: the node-wide quota, no write
            _event(DROP_NODE_QUOTA)          # silent (no reply); only the code, without the IK
            return
        # L5: the buffer evicts by the time of receipt by this node (system_time), not by created_at
        res = self._pending.admit(p.ik_a, p.nonce_a, p.created_at, received_at=system_time)
        if res in _ADMIT_ACCEPTED:
            self._limiter.record(p.ik_a, system_time)   # the hour is spent only when the buffer accepts the request
        _event(PENDING_ADMIT)
