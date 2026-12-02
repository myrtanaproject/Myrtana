"""Counters of repeats and the circuit breaker of the outgoing side (Myrtana v2, stage 2, package C2).

Specification: docs\\protocol-v2.md, 11.5, 12.2, 12.3, 12.4. The counters
are in memory only,
like the limit of REQ_CONTACT (link.ReqContactRateLimiter); a reset on restart is an accepted known risk.

the state machine of the queue Option A (SendQueue, 12.3) on top of the table send_queue
(storage.KeyStore.send_queue_*). The state of the machine
is only in the rows of the database: the terminal is derived from the rows and survives a restart. RetryCounters
 was not changed.

Time is injected: all the methods take now_ms (Unix, ms); time.time() is not called.
The module keeps no logs; the exception texts contain neither contact_id nor msg_id.
"""

import storage
import wire

# 12.2: the backoff of the repeats of REQ_BUNDLE, minutes; the ceiling is 12 hours.
BACKOFF_MINUTES = (1, 5, 15, 60, 120, 240, 480, 720)
BACKOFF_CAP_MINUTES = 720
_MINUTE_MS = 60_000

# 12.4
MAX_CONTACT_ERRORS = 3        # consecutive ERR_KEY_LOST / ERR_EPOCH_EXCEEDED from a contact → freezing
MAX_RESET_ATTEMPTS = 1        # the recreation of the session; after a failure the automation is switched off
MAX_RETRIES = 1               # for one message
MAX_REQ_BUNDLE_RETRIES = 10   # the limit of repeats per contact

# 11.5, 12.3: the delivery period from the created_at of the message; it is not extended by freezing.
QUEUE_DAYS_S = 518400
QUEUE_DAYS_MS = QUEUE_DAYS_S * 1000

CRYPTO_ERROR_TYPES = frozenset({wire.T_ERR_KEY_LOST, wire.T_ERR_EPOCH_EXCEEDED})

# Result codes (the texts of the interface — package D).
ERROR_COUNTED = "ERROR_COUNTED"          # the error is counted, the threshold is not reached
CONTACT_FROZEN = "CONTACT_FROZEN"        # the threshold MAX_CONTACT_ERRORS: freezing, a reset is needed
AUTOMATION_OFF = "AUTOMATION_OFF"        # MAX_RESET_ATTEMPTS is exhausted: only manual actions
RETRY = "RETRY"                          # the message can be re-encrypted and resent (12.1)
FATAL = "FATAL"                          # MAX_RETRIES is exhausted: "Cryptographic failure at the recipient"

_MSG_ID_LEN = 16


def backoff_ms(retry_number: int) -> int:
    """The delay before the repeat No. retry_number (1, 2, ...) of REQ_BUNDLE, ms (12.2).
    The repeats after the eighth — by the ceiling of 720 minutes."""
    if type(retry_number) is not int or retry_number < 1:
        raise ValueError("retry_number: an integer >= 1")
    minutes = BACKOFF_MINUTES[min(retry_number, len(BACKOFF_MINUTES)) - 1]
    return min(minutes, BACKOFF_CAP_MINUTES) * _MINUTE_MS


def queue_deadline_ms(created_at_ms: int) -> int:
    """The moment the delivery period of the message expires: created_at + 518400 s (11.5).
    It depends only on created_at: the freezing of the queue does not extend the period (12.4)."""
    _check_ms(created_at_ms, "created_at_ms")
    return created_at_ms + QUEUE_DAYS_MS


def queue_expired(created_at_ms: int, now_ms: int) -> bool:
    """True when the delivery period has been reached (11.5: "on reaching"): now >= created_at + 518400 s.
    The boundary is inclusive by the word "reached" — noted in the report as an interpretation."""
    _check_ms(now_ms, "now_ms")
    return now_ms >= queue_deadline_ms(created_at_ms)


def _check_ms(v, name: str) -> None:
    if type(v) is not int or v < 0:
        raise ValueError(f"{name}: a non-negative integer (ms)")


def _check_contact(contact_id) -> bytes:
    if not isinstance(contact_id, (bytes, bytearray)) or len(contact_id) != wire.IK_LEN:
        raise ValueError("contact_id: expected 32 bytes")
    return bytes(contact_id)


def _check_msg_id(msg_id) -> bytes:
    if not isinstance(msg_id, (bytes, bytearray)) or len(msg_id) != _MSG_ID_LEN:
        raise ValueError("msg_id: expected 16 bytes")
    return bytes(msg_id)


class _ContactState:
    __slots__ = ("errors", "frozen", "reset_attempts", "automation_off",
                 "req_retries", "req_next_ms")

    def __init__(self):
        self.errors = 0            # consecutive cryptographic errors
        self.frozen = False        # the queue is frozen by the circuit breaker (12.4)
        self.reset_attempts = 0    # attempts of recreation of the session during the current freezing
        self.automation_off = False
        self.req_retries = 0       # repeats of REQ_BUNDLE in the current cycle
        self.req_next_ms = None    # not earlier than this moment — the next repeat


class RetryCounters:
    """The counters of 12.2 and 12.4 in memory, by contact (contact_id = the IK of the contact, 32 B) and by
    message (msg_id, 16 B). They write nothing to the DB and keep no log.

    The circuit breaker (12.4):
      record_crypto_error(contact_id, err_type) -> ERROR_COUNTED | CONTACT_FROZEN | AUTOMATION_OFF
          err_type — wire.T_ERR_KEY_LOST or wire.T_ERR_EPOCH_EXCEEDED, anything else — ValueError.
          On the MAX_CONTACT_ERRORS-th error in a row — CONTACT_FROZEN (the caller starts the recreation of the session:
          begin_reset, then REQ_BUNDLE with a new nonce_A).
      record_success(contact_id) — the first successful reply: the counter of errors in a row = 0.
          It does not remove the freezing (only the reply to a fresh nonce_A removes it — reset_succeeded).
      begin_reset(contact_id) -> bool — True if an attempt of recreation is allowed
          (fewer than MAX_RESET_ATTEMPTS in the current freezing); the attempt is counted.
      reset_failed(contact_id) — a failure of the recreation: when MAX_RESET_ATTEMPTS is exhausted,
          the automation of the contact is switched off (automation_enabled -> False).
      reset_succeeded(contact_id) — the reply to a fresh nonce_A is accepted: the freezing is removed,
          the counters of errors and of attempts of recreation are zeroed, the automation is switched on.
      is_frozen(contact_id), automation_enabled(contact_id), consecutive_errors(contact_id).

    The repeat of a message (12.4, MAX_RETRIES = 1):
      record_message_error(msg_id) -> RETRY | FATAL; forget_message(msg_id).

    The repeats of REQ_BUNDLE (12.2, the limit of 10 per contact):
      record_req_bundle_sent(contact_id, now_ms) -> int | None — counts the sending
          (the first one is not a repeat; the next ones are repeats); returns the moment before which the next repeat
          is not allowed, or None if MAX_REQ_BUNDLE_RETRIES is exhausted.
      req_bundle_due(contact_id, now_ms) -> bool — a repeat is allowed now (the boundary is inclusive); False before
          the first sending and when the limit is exhausted. It does not check the freezing
          and the terminal — that is the decision of the queue's state machine.
      req_bundle_retries(contact_id) -> int; clear_req_bundle(contact_id) — a new cycle.
"""

    def __init__(self):
        self._contacts: dict = {}
        self._msg_errors: dict = {}

    def _get(self, contact_id) -> _ContactState:
        cid = _check_contact(contact_id)
        st = self._contacts.get(cid)
        if st is None:
            st = self._contacts[cid] = _ContactState()
        return st

    def _peek(self, contact_id):
        return self._contacts.get(_check_contact(contact_id))

    # ---------------------------------------------------- the circuit breaker (12.4)

    def record_crypto_error(self, contact_id, err_type: int) -> str:
        if err_type not in CRYPTO_ERROR_TYPES:
            raise ValueError("err_type: expected ERR_KEY_LOST or ERR_EPOCH_EXCEEDED")
        st = self._get(contact_id)
        if st.automation_off:
            return AUTOMATION_OFF
        st.errors += 1
        if st.errors >= MAX_CONTACT_ERRORS:
            st.frozen = True
            return CONTACT_FROZEN
        return ERROR_COUNTED

    def record_success(self, contact_id) -> None:
        self._get(contact_id).errors = 0

    def begin_reset(self, contact_id) -> bool:
        st = self._get(contact_id)
        if st.automation_off or st.reset_attempts >= MAX_RESET_ATTEMPTS:
            return False
        st.reset_attempts += 1
        return True

    def reset_failed(self, contact_id) -> None:
        st = self._get(contact_id)
        if st.reset_attempts >= MAX_RESET_ATTEMPTS:
            st.automation_off = True

    def reset_succeeded(self, contact_id) -> None:
        st = self._get(contact_id)
        st.errors = 0
        st.frozen = False
        st.reset_attempts = 0
        st.automation_off = False

    def is_frozen(self, contact_id) -> bool:
        st = self._peek(contact_id)
        return st is not None and st.frozen

    def automation_enabled(self, contact_id) -> bool:
        st = self._peek(contact_id)
        return st is None or not st.automation_off

    def consecutive_errors(self, contact_id) -> int:
        st = self._peek(contact_id)
        return 0 if st is None else st.errors

    # ---------------------------------------------- the repeat of a message (12.4)

    def record_message_error(self, msg_id) -> str:
        mid = _check_msg_id(msg_id)
        n = self._msg_errors.get(mid, 0)
        if n >= MAX_RETRIES:
            return FATAL
        self._msg_errors[mid] = n + 1
        return RETRY

    def forget_message(self, msg_id) -> None:
        self._msg_errors.pop(_check_msg_id(msg_id), None)

    # --------------------------------------------- the repeats of REQ_BUNDLE (12.2)

    def record_req_bundle_sent(self, contact_id, now_ms: int):
        _check_ms(now_ms, "now_ms")
        st = self._get(contact_id)
        if st.req_next_ms is not None:          # this is a repeat, not the first sending
            if st.req_retries >= MAX_REQ_BUNDLE_RETRIES:
                return None
            st.req_retries += 1
        if st.req_retries >= MAX_REQ_BUNDLE_RETRIES:
            st.req_next_ms = now_ms
            return None
        st.req_next_ms = now_ms + backoff_ms(st.req_retries + 1)
        return st.req_next_ms

    def req_bundle_due(self, contact_id, now_ms: int) -> bool:
        _check_ms(now_ms, "now_ms")
        st = self._peek(contact_id)
        if st is None or st.req_next_ms is None:
            return False
        if st.req_retries >= MAX_REQ_BUNDLE_RETRIES:
            return False
        return now_ms >= st.req_next_ms

    def req_bundle_retries(self, contact_id) -> int:
        st = self._peek(contact_id)
        return 0 if st is None else st.req_retries

    def clear_req_bundle(self, contact_id) -> None:
        st = self._peek(contact_id)
        if st is not None:
            st.req_retries = 0
            st.req_next_ms = None

    def clear(self) -> None:
        self._contacts.clear()
        self._msg_errors.clear()


class SendQueue:
    """The state machine of the queue Option A (12.3, 11.5) on top of KeyStore (the table send_queue).

    The statuses of the row: WAITING_KEYS — waits for the bundle; EXPIRED — the delivery period
    has expired, the payload is nulled (ver + 1). A sent row is deleted from send_queue; the accounting of
    the sending remains in outbound_pending and is not touched here.

    The terminal of the contact: derived from the rows, there is no flag in memory. terminal() first
    moves to EXPIRED each row WAITING_KEYS for which now >= created_at + 518400 s
    (the oldest row expires first: the order (created_at_ms, msg_id)), then the terminal = the contact
    has a row EXPIRED. After a restart the same state is derived from the same rows. The exit is only the explicit
    restart_with_new_nonce (the button "Repeat the key request"): the EXPIRED rows are deleted, the calling code
    issues REQ_BUNDLE with a new nonce_A. While in the terminal, on_keys_received sends nothing: the bundle with the old
    nonce_A does not remove the block (12.3).

    Only sending is blocked (can_send); the reception of incoming packets is not affected by this class.
    The automatic REQ_BUNDLE is not started by the class; auto_req_bundle_allowed() — False in
    the terminal, the calling code stops the cycle of repeats by it (12.3).

    Time is injected (now_ms, Unix ms). There are no logs; the exception texts contain neither
    contact_id, nor msg_id, nor payload.
"""

    def __init__(self, store):
        self._store = store

    def enqueue(self, contact_id, msg_id, created_at_ms: int, payload: bytes) -> None:
        """Queue a message: a WAITING_KEYS row (12.3: sending in the interface is not blocked and in the terminal — the message waits for the exit from the terminal). A repeat of the pair
        (contact_id, msg_id) — storage.KeyExistsError."""
        _check_ms(created_at_ms, "created_at_ms")
        self._store.send_queue_insert(_check_contact(contact_id), _check_msg_id(msg_id),
                                      created_at_ms, payload)

    def _expire_due(self, cid: bytes, now_ms: int) -> int:
        """Move to EXPIRED all the expired WAITING_KEYS rows of the contact (11.5)."""
        n = 0
        for msg_id, _status, created in self._store.send_queue_list(cid, storage.SQ_WAITING_KEYS):
            if not queue_expired(created, now_ms):
                break                      # the order by created_at_ms: after that the rows are younger
            if self._store.send_queue_expire(cid, msg_id):
                n += 1
        return n

    def terminal(self, contact_id, now_ms: int) -> bool:
        """The terminal of the contact: the expired WAITING_KEYS rows (starting from the
        oldest, the boundary now >= created_at + 518400 s) are moved to EXPIRED with the payload nulled;
        the terminal — there is a row EXPIRED. In the terminal the automatic REQ_BUNDLE is not started
        (auto_req_bundle_allowed)."""
        _check_ms(now_ms, "now_ms")
        cid = _check_contact(contact_id)
        oldest = self._store.send_queue_oldest_waiting(cid)
        if oldest is not None and queue_expired(oldest[1], now_ms):
            self._expire_due(cid, now_ms)
        return self._store.send_queue_has_expired(cid)

    def can_send(self, contact_id, now_ms: int) -> bool:
        """Sending is allowed — the contact is not in the terminal. The reception is not limited by this (12.3)."""
        return not self.terminal(contact_id, now_ms)

    def auto_req_bundle_allowed(self, contact_id, now_ms: int) -> bool:
        """The automatic cycle of REQ_BUNDLE is allowed — the contact is not in the terminal (12.3)."""
        return not self.terminal(contact_id, now_ms)

    def on_keys_received(self, contact_id, now_ms: int, send) -> list:
        """The bundle is received (12.3): the WAITING_KEYS rows of the contact in order (created_at_ms,
        msg_id) are passed to send(msg_id, payload), and after its successful return they are deleted
        from send_queue. Returns the list of the msg_ids of the sent messages.

        First terminal(now_ms): in the terminal nothing is sent, [] is returned.
        An exception from send interrupts the pass: this and the following rows remain WAITING_KEYS,
        the already sent ones are deleted; the exception goes out without changes."""
        cid = _check_contact(contact_id)
        if self.terminal(cid, now_ms):
            return []
        sent = []
        for msg_id, _status, _created in self._store.send_queue_list(cid, storage.SQ_WAITING_KEYS):
            status, _c, payload = self._store.send_queue_get(cid, msg_id)
            if status != storage.SQ_WAITING_KEYS or payload is None:
                continue
            send(msg_id, payload)
            self._store.send_queue_delete(cid, msg_id)
            sent.append(msg_id)
        return sent

    def restart_with_new_nonce(self, contact_id) -> int:
        """The exit from the terminal — only by this explicit call (the button "Repeat the key request",
        12.3). It deletes the EXPIRED rows of the contact (their payload is already NULL; the accounting of messages —
        in outbound_pending) and returns their number. REQ_BUNDLE with a new nonce_A is issued by the caller;
        the WAITING_KEYS rows do not change. If at the time of the next terminal() expired WAITING_KEYS are found,
        the contact will enter the terminal again."""
        return self._store.send_queue_delete_expired(_check_contact(contact_id))

    def pending(self, contact_id) -> list:
        """[(msg_id, status, created_at_ms)] of the contact — for the interface and the check after a restart."""
        return self._store.send_queue_list(_check_contact(contact_id))
