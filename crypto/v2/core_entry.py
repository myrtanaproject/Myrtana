"""Entry point of the core on top of crypto\\v2 (step 3). The old channel\\ folder is not used.

Start from crypto\\v2:  .venv\\Scripts\\python.exe core_entry.py --pipe <channel name>

The core listens on a local channel (local_ipc: a named pipe on Windows; Linux/macOS are not implemented)
and answers the commands of core_ipc. Step 1 "open_node": daily login with the password, without the mnemonic —
open_node(password) opens the store (node_layer.NodeLayer) at the path from the core configuration
(store_path(): MYRTANA_STORE_PATH or %LOCALAPPDATA%\\Myrtana\\keys.sqlite; the window does not pass the path),
takes onion_seed from it and starts Tor (tor_control.TorNode, network enabled); then the incoming listener
onion_transport.OnionListener (64 connections, frame timeout 20 s) passes packets to Link.route in the node's
thread, and the onion service is published through TorNode. close_node() closes the listener, Tor and the node.
Step 2 "create_node": create_node(password) — the first start: a new mnemonic, the store at the path from store_path()
(the core sets the path), opening of the node as in open_node; the mnemonic is shown once in the reply and is not stored anywhere.
The node commands (queue, pending_hard_reset, send) without an open node give NODE_NOT_OPEN; otherwise (N2)
send puts the message into SendQueue and sends it; when Tor is unavailable (no listener, the node's Tor or the second
SOCKS process) it is only queued, reply NETWORK_FAILURE (the reply codes are in _send).
Passwords, seeds and addresses are not logged and do not get into replies or error texts (the exception is
own_card: the card of the node itself, only to the window role connection). The criterion "delivered" is the command
delivery: queued / delivered for A, decrypted for B; since then it is only for the window role connection (like own_card).
restore_node(password, mnemonic) — for the window only: 12 words (bip39, checksum; otherwise BAD_MNEMONIC) -> store ->
open the node as create_node; the reply is {}, the mnemonic is not returned and not stored.
export_contacts(password, path) and import_contacts(password, path) — for the window only; the contacts file
(contacts_file), the path outside the repository; replies {} and {"added": N}.
Emergency wipe: emergency_wipe(state) (secrets first, then Tor with a timeout), the command emergency_wipe (for the window
only, reply {}), and a signal handler in run (Windows — SetConsoleCtrlHandler; otherwise SIGINT/SIGTERM): the wipe, then exit
with code 0. Files are not deleted.
Command shutdown (window only, reply {}) — the same wipe, then exit with code 0 (for the windowed build, where
CTRL_BREAK cannot reach the core).

Exit codes: 0 — normal stop, 1 — unhandled error, 2 — wrong arguments.
"""

import argparse
import logging
import os
import re
import secrets
import sys
import threading
import time

import bip39
import contacts_file
import core_ipc
import derive
import local_ipc
import memlock
import node_layer
import password_policy
import safety_number
import storage
import ui_texts
import wire

EXIT_OK = 0
EXIT_INTERNAL = 1
EXIT_ARGS = 2

DEFAULT_PIPE = "colony"
_HEX_IK = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_MSG_ID = re.compile(r"^[0-9a-fA-F]{32}$")     # msg_id — 16 bytes, as in send

# The event "the chat row was not written / the status was not updated" — the same logger and
# level as protocol_a.security_event; the message carries only the code (no text, IK or msg_id).
_log = logging.getLogger("myrtana.protocol")
MESSAGE_STORE_FAILED = "MESSAGE_STORE_FAILED"
MESSAGES_LIST_DEFAULT = 50                           # the default limit of messages_list

STORE_PATH_ENV = "MYRTANA_STORE_PATH"


# ------------------------------------------------------------ store path (core configuration)

def default_store_path(environ=None):
    """Default path: <LOCALAPPDATA or ~>\\Myrtana\\keys.sqlite. The environment is read at call time."""
    env = os.environ if environ is None else environ
    base = env.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "Myrtana", "keys.sqlite")


def store_path(environ=None):
    """Path to keys.sqlite: MYRTANA_STORE_PATH (if set and not empty), otherwise default_store_path().

    The folder is not created. The path is not logged and does not get into replies or error texts."""
    env = os.environ if environ is None else environ
    override = env.get(STORE_PATH_ENV)
    if override:
        return override
    return default_store_path(env)


def _ik(hex_text):
    if not isinstance(hex_text, str) or not _HEX_IK.match(hex_text):
        raise core_ipc.CoreError("BAD_ARG")
    return bytes.fromhex(hex_text)


def _safety_number(ik_a, ik_b):
    try:
        digits = safety_number.safety_number_digits(_ik(ik_a), _ik(ik_b))
    except ValueError:
        raise core_ipc.CoreError("BAD_ARG") from None
    return {"digits": digits, "display": safety_number.format_for_display(digits)}


def _queue_state(status):
    try:
        return {"text": ui_texts.queue_state_text(status)}
    except ValueError:
        raise core_ipc.CoreError("BAD_ARG") from None


# ------------------------------------------------------------ core state

def _default_tor_factory(onion_seed):
    # The import is here: stem is needed only when Tor starts, not for the other core commands.
    # N1: the working factory uses the network; tests replace
    # CoreState.tor_factory with a fake factory.
    import tor_control
    return tor_control.TorNode(onion_seed=onion_seed, network=True)


# N1: the incoming listener: up to 64 connections, frame timeout 20 s.
# Setting: MYRTANA_LISTENER_MAX_CONNECTIONS, default 64,
# bounds 1–256. Outside the bounds or not a number — a start error (main, EXIT_ARGS), not a substitution.
LISTENER_MAX_CONNECTIONS = 64
LISTENER_MAX_CONNECTIONS_ENV = "MYRTANA_LISTENER_MAX_CONNECTIONS"
LISTENER_MAX_CONNECTIONS_MIN = 1
LISTENER_MAX_CONNECTIONS_MAX = 256
LISTENER_READ_TIMEOUT_S = 20
# Per-connection limits of the incoming listener (see onion_transport.OnionListener).
LISTENER_CONN_LIFETIME_S = 60     # s, the maximum total duration of one incoming connection
LISTENER_MAX_FRAMES_PER_CONN = 32  # the maximum number of frames served on one connection
LISTENER_IDLE_TIMEOUT_S = 10      # s, the maximum idle wait between frames on one connection


class ConfigError(ValueError):
    """An invalid settings value from the environment. The text does not carry the variable value."""


def listener_max_connections(environ=None):
    """The number of listener connections: from the environment or LISTENER_MAX_CONNECTIONS (if not set).
    An empty string counts as not set (as for MYRTANA_STORE_PATH). Not a number or outside the bounds —
    ConfigError."""
    env = os.environ if environ is None else environ
    raw = env.get(LISTENER_MAX_CONNECTIONS_ENV)
    if raw is None or raw == "":
        return LISTENER_MAX_CONNECTIONS
    if not re.fullmatch(r"[0-9]{1,4}", raw):
        raise ConfigError("%s: expected an integer" % LISTENER_MAX_CONNECTIONS_ENV)
    value = int(raw)
    if not LISTENER_MAX_CONNECTIONS_MIN <= value <= LISTENER_MAX_CONNECTIONS_MAX:
        raise ConfigError("%s: out of range %d–%d" % (
            LISTENER_MAX_CONNECTIONS_ENV, LISTENER_MAX_CONNECTIONS_MIN, LISTENER_MAX_CONNECTIONS_MAX))
    return value

# Auto-close: after PUBLISH_MAX_FAILURES failed publications of the
# address in a row the node is closed (TOR_START_FAILED); a retry happens on send, no more often than
# once per PUBLISH_RETRY_MS (compared by state.clock(), no sleep).
PUBLISH_MAX_FAILURES = 3
PUBLISH_RETRY_MS = 10_000


def _now_ms():
    """System time, Unix, milliseconds (system_time for Link.route, as everywhere in crypto\\v2)."""
    return int(time.time() * 1000)


# The TOFU confirmation queue (asynchronous TOFU; section 13.1): in
# memory, at most TOFU_QUEUE_MAX pending requests, FIFO, deduplication by the nonce_A of the packet
# RES_CONTACT; the lifetime of a pending request is TOFU_PENDING_TTL_MS (604800 s = 7 days, W) from the moment
# it is queued, by state.clock().
TOFU_QUEUE_MAX = 8
TOFU_PENDING_TTL_MS = 604800 * 1000


def _res_contact_nonce(packet):
    """nonce_A from the bytes of RES_CONTACT (wire.parse_res_contact) or None. The value is not shown."""
    if packet is None:
        return None
    try:
        import wire
        return bytes(wire.parse_res_contact(bytes(packet)).nonce_a)
    except Exception:  # noqa: BLE001 — ParseError and others; the text is not shown
        return None


class TofuQueue:
    """The queue of TOFU confirmation requests for the window (asynchronous, without waiting in the node's thread).

    request(ik_b, sn, packet) — tofu_enqueue for Link: queues the request (with the RES_CONTACT bytes in
    memory) and immediately returns True (queued or already present) / False (the queue is full, wrong
    arguments, nonce_A not parsed). A repeated RES_CONTACT with the same nonce_A while the request is pending
    creates no second record and does not replace the first packet (13.1). The window sees the first request (FIFO)
    through pending(): id, Safety Number and the first 8 hex characters of the IK (not the whole IK). take(id) —
    takes the request on the window's decision. Requests older than TOFU_PENDING_TTL_MS (by clock(), ms) are removed
    on any access to the queue; on_expire(packet) is called for each — outside the queue lock
    (13.1: "timeout" — the pending_requests slot is closed without a network reply).

    Neither the IK, nor the Safety Number, nor nonce_A, nor id, nor the packet is logged or gets into error texts."""

    def __init__(self, clock=None, on_expire=None):
        self._lock = threading.Lock()
        self._clock = clock if clock is not None else _now_ms
        self._on_expire = on_expire
        self._items = []          # FIFO: dict(id, ik, sn, fp, nonce, packet, created_ms)

    def __repr__(self):  # without field values
        with self._lock:
            return "TofuQueue(pending=%d)" % len(self._items)

    __str__ = __repr__

    def _now(self):
        try:
            now = self._clock()
        except Exception:  # noqa: BLE001
            return None
        return now if type(now) is int else None

    def _purge_locked(self, now):
        """Remove requests with an expired period and return their list (for _expired after the lock is released).
        now=None (the clock is unavailable) — nothing is removed."""
        if now is None:
            return []
        keep, expired = [], []
        for it in self._items:
            (keep if now - it["created_ms"] < TOFU_PENDING_TTL_MS else expired).append(it)
        self._items = keep
        return expired

    def _expired(self, items):
        """Outside the queue lock: on_expire(packet) for each expired request.
        Errors are swallowed and not shown."""
        if self._on_expire is None:
            return
        for it in items:
            try:
                self._on_expire(it["packet"])
            except Exception:  # noqa: BLE001
                pass

    def request(self, ik_b, sn, packet=None):
        """Queue a request without waiting for a reply. True — the request is in the queue (new or a duplicate by
        nonce_A: there is no second record, the first packet remains); False — the queue is full, wrong
        arguments, or nonce_A from the packet was not parsed."""
        try:
            ik = bytes(ik_b)
        except Exception:  # noqa: BLE001 — the value is not shown
            return False
        if len(ik) != 32 or not isinstance(sn, str):
            return False
        try:
            packet = bytes(packet)
        except Exception:  # noqa: BLE001 — including packet=None
            return False
        nonce = _res_contact_nonce(packet)
        if nonce is None:
            return False
        now = self._now()
        if now is None:
            return False
        with self._lock:
            expired = self._purge_locked(now)
            # A request with this nonce_A has just expired: the slot is closed (_expired), and a new record
            # with the same nonce_A would hang over a closed slot — we do not queue it.
            stale = any(secrets.compare_digest(it["nonce"], nonce) for it in expired)
            dup = (not stale) and any(secrets.compare_digest(it["nonce"], nonce)
                                      for it in self._items)
            if stale:
                result = False
            elif dup:
                result = True
            elif len(self._items) >= TOFU_QUEUE_MAX:
                result = False
            else:
                self._items.append({"id": secrets.token_hex(16), "ik": ik, "sn": sn,
                                    "fp": ik[:4].hex(), "nonce": nonce, "packet": packet,
                                    "created_ms": now})
                result = True
        self._expired(expired)
        return result

    def pending(self):
        """{"request": None} or the first request of the FIFO: id, safety_number, fingerprint."""
        now = self._now()
        with self._lock:
            expired = self._purge_locked(now)
            if not self._items:
                out = {"request": None}
            else:
                item = self._items[0]
                out = {"request": {"id": item["id"], "safety_number": item["sn"],
                                   "fingerprint": item["fp"]}}
        self._expired(expired)
        return out

    def _find_locked(self, id):  # noqa: A002
        for item in self._items:
            if secrets.compare_digest(item["id"].encode("ascii"),
                                      id.encode("utf-8", "surrogatepass")):
                return item
        return None

    def take(self, id):  # noqa: A002 — the name of the argument of the command tofu_answer
        """Remove the request from the queue and return (ik_b, packet). An unknown, already answered or expired
        id — BAD_ARG (without values)."""
        if not isinstance(id, str):
            raise core_ipc.CoreError("BAD_ARG")
        now = self._now()
        with self._lock:
            expired = self._purge_locked(now)
            item = self._find_locked(id)
            if item is not None:
                self._items.remove(item)
        self._expired(expired)
        if item is None:
            raise core_ipc.CoreError("BAD_ARG")
        return item["ik"], item["packet"]

    def answer(self, id, accept):  # noqa: A002 — the name of the argument of the command tofu_answer
        """Queue only (without the node): checking the arguments and removing the request. The repeated check of
        RES_CONTACT and the closing of the slot are done by _tofu_answer. accept that is not a bool — BAD_ARG."""
        if not isinstance(accept, bool):
            raise core_ipc.CoreError("BAD_ARG")
        self.take(id)
        return {}

    def cancel_all(self):
        """Closing the node: all pending requests are removed (no pin is created, there is no reply).

        on_expire is NOT called here, and the pending_requests slots are deliberately not touched: the node
        closes, and 13.1 treats the slot as closed by the restart (the queue in memory is lost, a new request
        comes with a new nonce_A). Calling reject during closing would run in the node's thread that is closing."""
        with self._lock:
            self._items = []


# Import of a contact card ("policy for conflicts of the card import"):
# at most CARD_IMPORT_MAX unfinished requests in memory; the lifetime of a token is
# TOKEN_TTL_MS (10 minutes) from created, by state.clock().
CARD_IMPORT_MAX = 8
TOKEN_TTL_MS = 10 * 60 * 1000


def _clock_value(clock):
    """A clock reading (ms, int/float) or None (the clock is unavailable / not a number)."""
    try:
        now = clock()
    except Exception:  # noqa: BLE001
        return None
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        return None
    return now


class CardImports:
    """Unfinished card imports: token -> {ik, onion, created}. Memory only.
    A request older than TOKEN_TTL_MS (now - created >= TTL, by clock()) has expired: expired ones
    are removed on any access (as in TofuQueue); take() of an expired token — TOKEN_EXPIRED.
    Neither the token, nor the IK, nor the address is logged or gets into error texts."""

    def __init__(self, clock=None):
        self._lock = threading.Lock()
        self._clock = clock if clock is not None else _now_ms
        self._items = {}

    def __repr__(self):  # without values
        with self._lock:
            return "CardImports(pending=%d)" % len(self._items)

    __str__ = __repr__

    @staticmethod
    def _is_expired(item, now):
        created = item.get("created")
        if now is None or isinstance(created, bool) or not isinstance(created, (int, float)):
            return False
        return now - created >= TOKEN_TTL_MS

    def _purge_locked(self, now):
        """Remove expired requests. now=None (the clock is unavailable) — nothing is removed."""
        if now is None:
            return
        for key in [k for k, it in self._items.items() if self._is_expired(it, now)]:
            del self._items[key]

    def add(self, ik, onion, created):
        """A new request; token (32 hex). Above CARD_IMPORT_MAX — QUEUE_FULL (after clearing the expired ones)."""
        now = _clock_value(self._clock)
        with self._lock:
            self._purge_locked(now)
            if len(self._items) >= CARD_IMPORT_MAX:
                raise core_ipc.CoreError("QUEUE_FULL")
            token = secrets.token_hex(16)
            self._items[token] = {"ik": bytes(ik), "onion": onion, "created": created}
            return token

    def _find_locked(self, token):
        for key in self._items:
            if secrets.compare_digest(key.encode("ascii"),
                                      token.encode("utf-8", "surrogatepass")):
                return key
        return None

    def take(self, token):
        """Take (remove) the request by token. An unknown token — BAD_ARG; an expired one is removed,
        TOKEN_EXPIRED. Other expired requests are removed too."""
        if not isinstance(token, str):
            raise core_ipc.CoreError("BAD_ARG")
        now = _clock_value(self._clock)
        with self._lock:
            key = self._find_locked(token)
            item = self._items.pop(key) if key is not None else None
            self._purge_locked(now)
            if item is None:
                raise core_ipc.CoreError("BAD_ARG")
            if self._is_expired(item, now):
                raise core_ipc.CoreError("TOKEN_EXPIRED")
            return item

    def clear(self):
        with self._lock:
            self._items = {}


class DeliveryCounters:
    """Delivery counters of the open node (the criterion "delivered" for N3), memory only, by the IK of the contact;
    they are reset when the node is closed (CoreState.close).

    delivered — on the sender's side (A): the SendQueue row is removed after ACK_BUNDLE (the result SENT
    of the queue pass); decrypted — on the recipient's side (B): the envelope of the contact was decrypted
    (Decision ACCEPT with the plaintext from receive_envelope). The plaintext, msg_id and addresses are not
    stored here; there are no values in repr."""

    def __init__(self):
        self._lock = threading.Lock()
        self._delivered = {}
        self._decrypted = {}

    def __repr__(self):
        return "DeliveryCounters()"

    __str__ = __repr__

    def note_delivered(self, contact_id):
        with self._lock:
            key = bytes(contact_id)
            self._delivered[key] = self._delivered.get(key, 0) + 1

    def note_decrypted(self, contact_id):
        with self._lock:
            key = bytes(contact_id)
            self._decrypted[key] = self._decrypted.get(key, 0) + 1

    def delivered(self, contact_id):
        with self._lock:
            return self._delivered.get(bytes(contact_id), 0)

    def decrypted(self, contact_id):
        with self._lock:
            return self._decrypted.get(bytes(contact_id), 0)

    def clear(self):
        with self._lock:
            self._delivered = {}
            self._decrypted = {}


def _delivery_of(state):
    """DeliveryCounters of the state, or None (state stubs in tests without counters)."""
    counters = getattr(state, "delivery", None)
    return counters if isinstance(counters, DeliveryCounters) else None


def _decrypted_sender(decision):
    """IK_S of a decrypted envelope (Decision ACCEPT with the plaintext) or None. The plaintext is not read
    and is not passed anywhere: only its presence is checked."""
    if decision is None or getattr(decision, "accepted", False) is not True:
        return None
    if not isinstance(getattr(decision, "plaintext", None), (bytes, bytearray)):
        return None
    ik_s = getattr(getattr(decision, "packet", None), "ik_s", None)
    if not isinstance(ik_s, (bytes, bytearray)) or len(ik_s) != wire.IK_LEN:
        return None
    return bytes(ik_s)


def _own_card_in_node(store):
    """The node's thread: the card of the node itself (card.encode_card: onion_pubkey and IK) or None if there are
    no seeds. Only a read of the store. Our own copies of the seeds are erased; the store's buffers are not
    touched (store.close() erases them); bytes copies are a residual risk."""
    import card
    import ed25519_lib
    seeds = store.node_seeds()
    if seeds is None:
        return None
    ik_seed, onion_seed = bytearray(seeds[0]), bytearray(seeds[1])
    try:
        # without bytes() copies; OnionKeys (a bytes copy of the seed and of the expanded secret)
        # is not built — only the public key
        ik_pub = ed25519_lib.public_from_seed(ik_seed)
        onion_pub = derive.onion_public_from_seed(onion_seed)
    finally:
        _wipe(ik_seed)
        _wipe(onion_seed)
    return card.encode_card(onion_pub, ik_pub)


def _card_conflict(store, onion, ik_pub):
    """Runs in the node's thread. An error code of the card import, or None (it can be added).
    PIN_MISMATCH — another IK is recorded for the address; CONTACT_EXISTS — the same pair already exists, or this IK
    is already in the book under another address; STORAGE_ERROR — the row is damaged or the book cannot be read."""
    import card
    try:
        status = card.pin_status(store, onion, ik_pub)
    except ValueError:
        return "BAD_ARG"
    if status == card.PIN_MISMATCH:
        return "PIN_MISMATCH"
    if status == card.PIN_MATCH:
        return "CONTACT_EXISTS"
    if status != card.PIN_NONE:          # PIN_UNKNOWN and anything unexpected — a refusal
        return "STORAGE_ERROR"
    if store.address_book_has(ik_pub):
        return "CONTACT_EXISTS"
    return None


def _card_prepare_in_node(store, onion, ik_pub):
    """The node's thread: (refusal code, None) or (None, IK of the node). The card of the node itself (ik_pub == IK of the node) —
    OWN_CARD. Our own copy of ik_seed is erased; the store's buffers are not touched (store.close() erases them);
    the bytes copy is a residual risk."""
    import ed25519_lib
    seeds = store.node_seeds()
    if seeds is None:
        return "NODE_NEEDS_MNEMONIC", None
    seed = bytearray(seeds[0])
    try:
        ik_node = ed25519_lib.public_from_seed(seed)     # without a bytes() copy
    finally:
        _wipe(seed)
    if secrets.compare_digest(bytes(ik_node), bytes(ik_pub)):   # OWN_CARD before the conflicts of the book
        return "OWN_CARD", None
    code = _card_conflict(store, onion, ik_pub)
    if code is not None:
        return code, None
    return None, ik_node


def _card_add_in_node(store, onion, ik_pub, display_name, added_at_ms):
    """The node's thread: a repeated check of conflicts and the write. A refusal code or None (written).
    KeyExistsError is caught here: NodeLayer.run would turn it into STORAGE_ERROR."""
    code = _card_conflict(store, onion, ik_pub)
    if code is not None:
        return code
    try:
        store.address_book_add(ik_pub, onion, display_name, added_at_ms)
    except storage.KeyExistsError:
        return "CONTACT_EXISTS"
    except ValueError:
        return "BAD_ARG"
    return None


def _build_link(store, tofu=None):
    """Runs in the node's thread. Link over the open store: ProtocolA (with the ACK signature by the IK of the node),
    BobIssuer and Link (with the signature of the outgoing ERR_* by the same key; stage 2, package 1).
    ik_seed is not taken out of the node's thread: the signer takes it from the store on each call (in the same
    thread). Without seeds — None.

    tofu (TofuQueue) — tofu_enqueue = tofu.request: RES_CONTACT without a pin is queued for the window
    without waiting (tofu_pending / tofu_answer). Without tofu — a refusal (as in Link)."""
    import ed25519_lib
    import link
    import protocol_a
    import protocol_b1b

    seeds = store.node_seeds()
    if seeds is None:
        return None
    # seeds[0] (a bytearray of the store) — without bytes() copies; BobIssuer keeps its own
    # bytearray copy and erases it in close()
    ik_public = ed25519_lib.public_from_seed(seeds[0])

    def ack_signer(message):
        own = store.node_seeds()
        return ed25519_lib.sign(own[0], message)

    node = protocol_a.ProtocolA(store, ik_public, ack_signer=ack_signer)
    bob = protocol_b1b.BobIssuer(node, store, seeds[0])
    enqueue = tofu.request if tofu is not None else None
    return link.Link(node=node, store=store, bob=bob, tofu_enqueue=enqueue,
                     err_signer=ack_signer)


def _reply_bytes(decision, lnk=None, packet=None):
    """The ready reply bytes from the Decision: ACK_BUNDLE (d.ack), RES_BUNDLE (Issued.response)
    or a signed ERR_* (lnk.error_reply(decision, packet), stage 2, package 1).

    ERR_* is assembled and signed only when lnk and packet are passed — call it in the
    node's thread (the signer takes the IK seed from the store). Link without error_reply — no ERR_*.
    Anything else — no reply (Silent Drop)."""
    if decision is None:
        return None
    ack = getattr(decision, "ack", None)
    if isinstance(ack, (bytes, bytearray)):
        return bytes(ack)
    response = getattr(getattr(decision, "packet", None), "response", None)
    if isinstance(response, (bytes, bytearray)):
        return bytes(response)
    error_reply = getattr(lnk, "error_reply", None) if packet is not None else None
    if callable(error_reply):
        err = error_reply(decision, packet)
        if isinstance(err, (bytes, bytearray)):
            return bytes(err)
    return None


def _route_in_node(lnk, packet, system_time, on_decrypted=None):
    """The node's thread: Link.route and the assembly of the reply bytes (including the signature of ERR_*) — the seed of the IK
    is not taken out of the node's thread. Only the ready reply bytes or None leave it.

    on_decrypted(ik_s) — called only if the envelope was decrypted (ACCEPT with the plaintext,
    the receive_envelope transaction is already written), before the ACK is assembled. The plaintext is
    not passed. An error in on_decrypted is swallowed and not shown: reception does not depend on it."""
    decision = lnk.route(packet, system_time)
    if on_decrypted is not None:
        sender = _decrypted_sender(decision)
        if sender is not None:
            try:
                on_decrypted(sender)
            except Exception:  # noqa: BLE001 — the text is not shown
                pass
    return _reply_bytes(decision, lnk, packet)


def _make_route(state, lnk):
    """route(packet) for OnionListener: called in the thread that owns the listener and passes the packet to
    Link.route in the node's thread (SQLite is used only there) with system_time = _now_ms().
    The reply bytes (ACK_BUNDLE, RES_BUNDLE, ERR_*) are assembled there too, in the node's thread.
    A decrypted envelope is counted in state.delivery (decrypted), if the counters exist."""
    counters = _delivery_of(state)
    on_decrypted = counters.note_decrypted if counters is not None else None

    def route(packet):
        return state.node.run(lambda _store: _route_in_node(
            lnk, packet, state.clock(), on_decrypted))
    return route


def _wipe(buf):
    """Erase a bytearray (bytes are immutable and are not erased — a residual risk)."""
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


def _take_onion_seed(store):
    """Runs in the node's thread. Our own copy of onion_seed (a bytearray), or None if there are no seeds.

    ik_seed is not taken out of the node's thread. The buffers of the store itself (node_seeds() returns its own
    bytearrays) are not touched: store.close() erases them.
"""
    seeds = store.node_seeds()
    if seeds is None:
        return None
    # the seed buffers of the store are pinned in memory (VirtualLock, where possible;
    # a failure does not stop the opening). Unpinning and erasing are done by store.close().
    for buf in seeds:
        memlock.lock(buf)
    return bytearray(seeds[1])


def _close_link_secrets(lnk):
    """erase the seed copy of the BobIssuer of Link (lnk._bob). Errors are swallowed."""
    close = getattr(getattr(lnk, "_bob", None), "close", None)
    if callable(close):
        try:
            close()
        except Exception:  # noqa: BLE001
            pass


def _close_outgoing_secrets(out):
    """an Outgoing that did not get into the state (an opening failure) — close it and erase its secrets."""
    if out is not None:
        try:
            out.close()
        except Exception:  # noqa: BLE001
            pass


class CoreState:
    """The state of the core for one run: the node (the store), the started Tor and the Tor factory."""

    def __init__(self, node=None, tor_factory=None):
        self.node = node if node is not None else node_layer.NodeLayer()
        self.tor = None
        self.listener = None      # onion_transport.OnionListener (N1), only when Tor is running
        self.tor_factory = tor_factory if tor_factory is not None else _default_tor_factory
        self.clock = _now_ms      # system_time for Link.route, ms; tests may replace it
        self.link = None          # Link of the open node (for the repeated publication from send)
        self.publish_failures = 0     # failed publications of the address in a row
        self.publish_attempt_ms = None  # state.clock() of the last failed attempt
        # TOFU confirmation by the window (tofu_pending / tofu_answer); the period is by state.clock();
        # an expired request closes the pending_requests slot in the same way as a refusal (13.1)
        self.tofu = TofuQueue(clock=lambda: self.clock(), on_expire=self._tofu_expired)
        # contact card import by the window (card_import_prepare / card_import_confirm), in memory
        self.card_imports = CardImports(clock=lambda: self.clock())
        # the "delivered" (A) and "decrypted" (B) counters of the open node, in memory
        self.delivery = DeliveryCounters()
        # N2: the outgoing side of the open node (Outgoing) and the sender of one attempt
        # sender_factory(state) -> an object with send(onion, packet) -> bytes | None; tests replace it.
        self.outgoing = None
        self.sender_factory = _default_sender_factory
        # N2, step 3 (variant (a)): one second Tor process
        # onion_transport.SocksTor per node, only for sending. socks_factory() -> an object with
        # start() -> port and stop(). None — "by default": the real SocksTor, if the Tor of the node is
        # also real (the default tor_factory); when tor_factory is replaced (tests), the second
        # process is not started until the test sets socks_factory itself.
        self.socks_factory = None
        self.socks = None         # the running sending process (SocksTor)
        self.socks_port = None    # its SOCKS port (for OnionSender)
        self.socks_attempt_ms = None  # state.clock() of the last failed start attempt
        # Restoring Tor (the second process, the address publication) happens from send (the command thread) and
        # from the queue-processing timer (the send-timer thread): socks, socks_port, listener,
        # publish_* and the auto-close change only under this lock (fix 2, 2026-11-24).
        # _ensure_socks holds it for the whole check and the start of the second process, but not for
        # _on_tor_back (the node's thread, the queue passes).
        self.tor_lock = threading.RLock()

    def __repr__(self):  # without secrets, paths and addresses
        return "CoreState(node_open=%s, tor=%s, listener=%s)" % (
            self.node_open(), self.tor is not None, self.listener is not None)

    __str__ = __repr__

    def node_open(self):
        try:
            return bool(self.node.is_open())
        except Exception:  # noqa: BLE001
            return False

    def _tofu_expired(self, packet):
        """Timeout of a TOFU request (13.1): the pending_requests slot with the nonce_A of the packet is closed without a
        network reply — Link.reject_res_contact, as on a refusal of the window, in the node's thread through
        node.run (the expiry is also noticed outside it: in the window's channel thread). If the node is closed or there
        is no Link — the record has already been removed from the queue, nothing more. Errors are swallowed and not shown."""
        lnk = self.link
        if packet is None or lnk is None or not self.node_open():
            return
        try:
            self.node.run(lambda _s: lnk.reject_res_contact(packet))
        except Exception:  # noqa: BLE001 — NodeError (the node was closed) and others; the text is not shown
            pass

    def close(self):
        """First the pending TOFU requests (they are removed), then the listener, Tor and the node, last —
        the delivery counters. Errors of closing are swallowed and not shown."""
        try:
            self.tofu.cancel_all()
        except Exception:  # noqa: BLE001
            pass
        self.card_imports.clear()
        _close_outgoing(self)        # the timer is stopped: no new recovery attempts will follow
        with self.tor_lock:          # wait for the Tor recovery attempt in progress through the timer
            _stop_socks(self)        # N2, step 3: the second Tor process (sending)
            lnk, self.link = self.link, None
            self.publish_failures = 0
            self.publish_attempt_ms = None
            listener, self.listener = self.listener, None
            if listener is not None:
                try:
                    listener.stop()
                except Exception:  # noqa: BLE001
                    pass
            tor, self.tor = self.tor, None
            if tor is not None:
                try:
                    tor.stop()
                except Exception:  # noqa: BLE001
                    pass
        # the listener is stopped — the seed copy of BobIssuer Link is erased; the CK of the epochs and
        # the seed of BobIssuer of the outgoing side are erased in _close_outgoing (Outgoing.close); the KEK, the MAC keys
        # and the seeds of the store — node.close() → KeyStore.close() (VirtualUnlock, then erasing)
        _close_link_secrets(lnk)
        try:
            self.node.close()
        except Exception:  # noqa: BLE001
            pass
        self.delivery.clear()        # the node is closed: no new delivery marks will follow

    close_all = close


def _node_call(fn):
    """A call to the node layer: NodeError -> CoreError with the same code (without the exception text)."""
    try:
        return fn()
    except node_layer.NodeError as e:
        raise core_ipc.CoreError(e.code) from None


def _require_open(state):
    if not state.node_open():
        raise core_ipc.CoreError("NODE_NOT_OPEN")


def _close_node_quietly(state):
    try:
        state.node.close()
    except Exception:  # noqa: BLE001
        pass


# ------------------------------------------------------------ node commands

def _open_node(state, password, path):
    if not isinstance(password, str) or not isinstance(path, str):
        raise core_ipc.CoreError("BAD_ARG")
    if state.node_open() or state.tor is not None:
        raise core_ipc.CoreError("NODE_ALREADY_OPEN")
    # The password goes into the container and at once into open(); it does not remain in the frame's local variables.
    box = [password]
    del password
    try:
        _node_call(lambda: state.node.open(path, box.pop()))
    finally:
        box.clear()

    try:
        seed_buf = _node_call(lambda: state.node.run(_take_onion_seed))
    except core_ipc.CoreError:
        _close_node_quietly(state)
        raise
    except Exception:  # noqa: BLE001 — the exception text is not shown
        _close_node_quietly(state)
        raise core_ipc.CoreError("INTERNAL") from None
    if seed_buf is None:
        _close_node_quietly(state)
        raise core_ipc.CoreError("NODE_NEEDS_MNEMONIC")

    # N1: Link over the store — in the node's thread (SQLite only there).
    lnk = outgoing = None
    try:
        lnk = _node_call(lambda: state.node.run(_build_link, state.tofu))
        if lnk is None:
            raise core_ipc.CoreError("NODE_NEEDS_MNEMONIC")
        # N2: the outgoing side (ProtocolA, EpochSender, SendQueue, RetryCounters) — also
        # in the node's thread.
        outgoing = _node_call(lambda: state.node.run(_build_outgoing))
        if outgoing is None:
            raise core_ipc.CoreError("NODE_NEEDS_MNEMONIC")
    except core_ipc.CoreError:
        _wipe(seed_buf)
        _close_link_secrets(lnk)          # the seed copy of BobIssuer
        _close_node_quietly(state)
        raise
    except Exception:  # noqa: BLE001 — the exception text is not shown
        _wipe(seed_buf)
        _close_link_secrets(lnk)          #
        _close_node_quietly(state)
        raise core_ipc.CoreError("INTERNAL") from None

    # One Tor process per node; after the start — the listener and the publication of the onion service.
    tor = listener = None
    try:
        try:
            tor = state.tor_factory(bytes(seed_buf))
        finally:
            _wipe(seed_buf)
            del seed_buf
        tor.start()
    except Exception:  # noqa: BLE001 — the exception text is not shown
        if tor is not None:
            try:
                tor.stop()
            except Exception:  # noqa: BLE001
                pass
        _close_link_secrets(lnk)              # copies of the seed and of CK do not remain
        _close_outgoing_secrets(outgoing)
        _close_node_quietly(state)
        raise core_ipc.CoreError("TOR_START_FAILED") from None
    state.tor = tor  # Tor is running: the node stays open even if the publication fails
    state.link = lnk
    state.outgoing = outgoing
    _start_timer(state, outgoing)        # N2, step 2: the timer of the queue pass (rows from the previous run too)
    state.publish_failures = 0
    state.publish_attempt_ms = None

    # N2, step 3: the second Tor process for sending. A failed start does not close the node and does not
    # touch the listener: send puts the message in the queue, answers NETWORK_FAILURE and retries the start
    # (_ensure_socks).
    state.socks_attempt_ms = None
    _start_socks(state)

    # The first publication attempt. A failure does not close the node (this is the first failure of
    # PUBLISH_MAX_FAILURES): there is no listener, send queues the message, answers
    # NETWORK_FAILURE and retries.
    _try_publish(state)
    return {}


def _try_publish(state):
    """One attempt: OnionListener -> start() -> publish(tor). Success — state.listener is set, the counter is reset;
    a failure — the listener is stopped, the counter +1, the time mark = state.clock(). Returns True on success.
    The exception texts and the address are not shown."""
    listener = None
    try:
        import onion_transport  # here: stem is needed only when Tor starts
        listener = onion_transport.OnionListener(
            route=_make_route(state, state.link),
            max_connections=listener_max_connections(),
            read_timeout=LISTENER_READ_TIMEOUT_S,
            max_conn_lifetime=LISTENER_CONN_LIFETIME_S,
            max_frames=LISTENER_MAX_FRAMES_PER_CONN,
            idle_timeout=LISTENER_IDLE_TIMEOUT_S)
        listener.start()
        listener.publish(state.tor)  # the address is not logged and not returned
    except Exception:  # noqa: BLE001 — the exception text is not shown
        if listener is not None:
            try:
                listener.stop()
            except Exception:  # noqa: BLE001
                pass
        state.listener = None
        state.publish_failures += 1
        state.publish_attempt_ms = state.clock()
        return False
    state.listener = listener
    state.publish_failures = 0
    state.publish_attempt_ms = None
    return True


def _autoclose_node(state):
    """Auto-close after PUBLISH_MAX_FAILURES failed publications: Tor is stopped and
    state.tor is reset (otherwise open_node would answer NODE_ALREADY_OPEN), then the node — via
    _close_node_quietly. Errors are swallowed."""
    try:
        state.tofu.cancel_all()          # the node is closing: the pending TOFU requests are removed
    except Exception:  # noqa: BLE001
        pass
    state.card_imports.clear()           # and the unfinished card imports
    _close_outgoing(state)               # N2: the passes of the queue are stopped (the rows are in the store)
    with state.tor_lock:
        _stop_socks(state)               # N2, step 3: the second Tor process (sending)
        tor, state.tor = state.tor, None
        if tor is not None:
            try:
                tor.stop()
            except Exception:  # noqa: BLE001
                pass
        state.listener = None
        lnk, state.link = state.link, None
        _close_link_secrets(lnk)             # the seed copy of BobIssuer Link
        state.publish_failures = 0
        state.publish_attempt_ms = None
    _close_node_quietly(state)


def _retry_publish(state):
    """Called from send, when the node is open. The listener exists — nothing. A pause since the last failure
    shorter than PUBLISH_RETRY_MS — no attempt. Otherwise one attempt; after PUBLISH_MAX_FAILURES failures
    in a row the node is closed and TOR_START_FAILED is raised. Under state.tor_lock: the queue-processing timer
    also repeats the publication (_restore_tor)."""
    with state.tor_lock:
        if state.listener is not None or state.tor is None or state.link is None:
            return
        if state.publish_failures == 0:      # a repeat only after a failure
            return
        last = state.publish_attempt_ms
        if last is not None and state.clock() - last < PUBLISH_RETRY_MS:
            return
        if _try_publish(state):
            _on_tor_back(state)              # N2: the address is published again — "Tor is available again"
            return
        if state.publish_failures >= PUBLISH_MAX_FAILURES:
            _autoclose_node(state)
            raise core_ipc.CoreError("TOR_START_FAILED")


# The store file and the SQLite service files next to it (removed after a failed create).
_STORE_FILE_SUFFIXES = ("", "-journal", "-wal", "-shm")


def _remove_created_files(path, preexisting):
    """Remove the store files that did not exist before the command. Errors of removal are swallowed (without the path)."""
    for suffix in _STORE_FILE_SUFFIXES:
        name = path + suffix
        if name in preexisting:
            continue
        try:
            if os.path.exists(name):
                os.remove(name)
        except OSError:
            pass


def _ensure_store_dir(path):
    """Create the store folder if it does not exist (the first start on a clean machine). An error — STORAGE_ERROR without the path."""
    folder = os.path.dirname(path)
    if folder and not os.path.isdir(folder):
        try:
            os.makedirs(folder, exist_ok=True)
        except OSError:
            raise core_ipc.CoreError("STORAGE_ERROR") from None


def _create_node(state, password, path):
    """The first start: a new mnemonic -> seeds -> a new store -> opening of the node as open_node.

    The mnemonic is returned once in the reply and is not stored anywhere (neither in the state, nor in the log,
    nor in files). The password, the mnemonic, the seeds and the path do not get into error texts."""
    if not isinstance(password, str) or not isinstance(path, str):
        raise core_ipc.CoreError("BAD_ARG")
    try:
        password_policy.check_password(password)
    except password_policy.PasswordPolicyError:
        raise core_ipc.CoreError("PASSWORD_POLICY") from None
    if state.node_open() or state.tor is not None:
        raise core_ipc.CoreError("NODE_ALREADY_OPEN")
    if os.path.exists(path):
        raise core_ipc.CoreError("STORE_EXISTS")
    preexisting = {path + s for s in _STORE_FILE_SUFFIXES if os.path.exists(path + s)}
    _ensure_store_dir(path)

    try:
        words = bip39.generate_mnemonic(12)
    except Exception:  # noqa: BLE001 — the exception text is not shown
        raise core_ipc.CoreError("INTERNAL") from None
    box = [password]
    del password
    try:
        _store_from_mnemonic_and_open(state, box.pop(), path, words, preexisting)
    finally:
        box.clear()
    return {"mnemonic": words, "warning": ui_texts.MNEMONIC_WARNING}


# The number of words of the node's mnemonic (create_node generates 12; restore_node accepts only 12).
MNEMONIC_WORDS = 12


def _canonical_mnemonic(mnemonic):
    """A mnemonic string -> the canonical form "word word …" (NFKD, lower case, single spaces) after the bip39 check
    (words and checksum). An error — BAD_MNEMONIC without the exception text and without the words. The entropy of the check is erased."""
    import unicodedata
    entropy = None
    try:
        words = unicodedata.normalize("NFKD", mnemonic).lower().split()
        if len(words) != MNEMONIC_WORDS:
            raise ValueError
        canon = " ".join(words)
        del words
        entropy = bytearray(bip39.mnemonic_to_entropy(canon))
    except Exception:  # noqa: BLE001 — the exception text (and the words) are not shown
        raise core_ipc.CoreError("BAD_MNEMONIC") from None
    finally:
        _wipe(entropy)
    return canon


def _restore_node(state, password, mnemonic, path):
    """Restoring the node from the mnemonic: mnemonic check -> seeds -> a new store -> opening of the node as
    open_node. The mnemonic is not returned, not stored in the state, the log or files, and does not get into error
    texts. The reply is {}."""
    if not isinstance(password, str) or not isinstance(mnemonic, str) or not isinstance(path, str):
        raise core_ipc.CoreError("BAD_ARG")
    box = [mnemonic]
    del mnemonic
    try:
        words = _canonical_mnemonic(box.pop())
    finally:
        box.clear()
    try:
        password_policy.check_password(password)
    except password_policy.PasswordPolicyError:
        raise core_ipc.CoreError("PASSWORD_POLICY") from None
    if state.node_open() or state.tor is not None:
        raise core_ipc.CoreError("NODE_ALREADY_OPEN")
    if os.path.exists(path):
        raise core_ipc.CoreError("STORE_EXISTS")
    preexisting = {path + s for s in _STORE_FILE_SUFFIXES if os.path.exists(path + s)}
    _ensure_store_dir(path)

    _store_from_mnemonic_and_open(state, password, path, words, preexisting)
    return {}


def _store_from_mnemonic_and_open(state, password, path, words, preexisting):
    """The common part of create_node and restore_node: seeds from the mnemonic -> a new store -> opening of the node as
    open_node. The preconditions (the password policy, the node is closed, no store, the folder is created) are
    checked by the caller. Returns nothing; the mnemonic and the password do not get into error texts. A failed opening —
    the node is closed, and the created files are removed."""
    ik_seed = onion_seed = None
    try:
        entropy = master = None
        try:
            entropy = bytearray(bip39.mnemonic_to_entropy(words))  # check of the words and the checksum
            master = bytearray(derive.mnemonic_to_master_seed(words))  # empty passphrase
            seeds = derive.derive_seeds(master)
            ik_seed, onion_seed = bytearray(seeds[0]), bytearray(seeds[1])
            del seeds
        except Exception:  # noqa: BLE001 — the exception text is not shown
            raise core_ipc.CoreError("INTERNAL") from None
        finally:
            _wipe(master)
            _wipe(entropy)

        try:
            store = storage.KeyStore.create(path, password, node_seeds=(ik_seed, onion_seed))
            store.close()
        except Exception:  # noqa: BLE001 — StorageError and SQLite/OS errors; the text is not shown
            _remove_created_files(path, preexisting)
            raise core_ipc.CoreError("STORAGE_ERROR") from None
    finally:
        _wipe(ik_seed)
        _wipe(onion_seed)

    #The node is opened by the same path as open_node (Tor through state.tor_factory).
    #CoreError is passed on with its code; the mnemonic does not get into the reply on an error.
    #On an opening failure the node is closed (before the deletion: on Windows an open file cannot be deleted),
    #then the created files are removed, so that a repeated create_node does not answer STORE_EXISTS.
    box = [password]
    del password
    try:
        _open_node(state, box.pop(), path)
    except core_ipc.CoreError:
        if state.node_open():
            _close_node_quietly(state)
        _remove_created_files(path, preexisting)
        raise
    except Exception:  # noqa: BLE001 — the exception text is not shown
        if state.node_open():
            _close_node_quietly(state)
        _remove_created_files(path, preexisting)
        raise core_ipc.CoreError("INTERNAL") from None
    finally:
        box.clear()


def _close_node(state):
    if not state.node_open():
        raise core_ipc.CoreError("NODE_NOT_OPEN")
    state.close_all()
    return {}


def _pending_hard_reset(state):
    _require_open(state)
    return {"count": _node_call(state.node.pending_hard_reset_count)}


def _queue(state, contact):
    contact_id = _ik(contact)
    _require_open(state)
    return {"counts": dict(_node_call(lambda: state.node.queue_counts(contact_id)))}


def _delivery(state, contact):
    """the criterion "delivered" for a contact (read only). The reply
    {"queued", "delivered", "decrypted"}: queued — the WAITING_KEYS rows in SendQueue ("in the queue");
    delivered — messages to the contact confirmed by ACK_BUNDLE while the node was open (the row is removed);
    decrypted — envelopes from the contact decrypted by this node (B).
    An invalid contact — BAD_ARG; the node is closed — NODE_NOT_OPEN. The reply contains no texts and no msg_id."""
    contact_id = _ik(contact)
    _require_open(state)
    counts = _node_call(lambda: state.node.queue_counts(contact_id))
    counters = _delivery_of(state)
    return {
        "queued": int(counts.get(storage.SQ_WAITING_KEYS, 0)),
        "delivered": counters.delivered(contact_id) if counters is not None else 0,
        "decrypted": counters.decrypted(contact_id) if counters is not None else 0,
    }


def _own_card(state):
    """the card of the node itself (the onion address and the IK, card.encode_card) — {"card": text}.
    Only a read of the store in the node's thread. The node is closed — NODE_NOT_OPEN; no seeds —
    NODE_NEEDS_MNEMONIC; an assembly failure — INTERNAL (without text). The card is not logged."""
    _require_open(state)
    try:
        text = _node_call(lambda: state.node.run(_own_card_in_node))
    except core_ipc.CoreError:
        raise
    except Exception:  # noqa: BLE001 — the exception text is not shown
        raise core_ipc.CoreError("INTERNAL") from None
    if text is None:
        raise core_ipc.CoreError("NODE_NEEDS_MNEMONIC")
    return {"card": text}


def _tor_available(state):
    """Tor is up: the TorNode and the listener exist, and the tor process (if visible) has not terminated."""
    tor = state.tor
    if tor is None or state.listener is None:
        return False
    proc = getattr(tor, "_proc", None)
    poll = getattr(proc, "poll", None)
    if callable(poll):
        try:
            if poll() is not None:
                return False
        except Exception:  # noqa: BLE001
            return False
    return True


# ------------------------------------------------------------ N2: outgoing sending
#
# The send plan, section 7:
#   * each message first goes into SendQueue (the store, encrypted), then it is sent; the row
#     is removed only after ACK_BUNDLE (outbound_pending is closed with the status CLOSED);
#   * reply codes: NOT_IN_CONTACTS (not queued, CoreError), QUEUED_NO_KEYS,
#     QUEUED_TERMINAL, SENT, NETWORK_FAILURE (the reply {"status", "text"}); the texts are in ui_texts;
#   * the node is closed — NODE_NOT_OPEN without the queue;
#   * send waits for the result no longer than SEND_WAIT_S, then NETWORK_FAILURE; the sending goes on
#     in the background, the message stays in the queue;
#   * freezing (is_frozen) and automation_off — into the queue without sending, QUEUED_TERMINAL.
# The store is used only in the node's thread (state.node.run); the network (sender.send, up to 120 s) is outside it,
# in the background thread of the contact's queue pass. The messages of a contact go strictly in the order of the
# queue (created_at_ms, msg_id), one at a time: otherwise a later epoch index that was accepted
# first would make a repeat of an earlier envelope "stale" (STALE_INDEX at the recipient).

SEND_WAIT_S = 30.0                 # the wait for the result of send, with (a parameter, not a protocol constant)
SEND_SENDER_TIMEOUT_S = 120.0      # the upper bound of one OnionSender.send (L_MAX)
# The longest envelope is IS_EPOCH_INIT: header + KEY_ID + HPKE enc + MAC + signature; the frame does not
# exceed onion_transport.MAX_PACKET (= wire.ACK_LEN_WITH_BLOCK).
SEND_MAX_TEXT_BYTES = (wire.ACK_LEN_WITH_BLOCK - wire.ENVELOPE_HEADER_LEN
                       - wire.EPOCH_INIT_MIN_PAYLOAD - wire.SIG_LEN)

# Step 2 of N2 (item 3): a repeat WITH THE SAME envelope after a network
# failure. Attempts in total: ENVELOPE_MAX_ATTEMPTS = 5: the first + 4 repeats; the interval before repeat
# No. n — ENVELOPE_RETRY_INTERVALS_S[n-1] seconds (10, 30, 120, 300; 900 s is not used).
# After the 5th failure there is no automatic repeat; the row stays in the queue (until "Tor is available again").
# outbox.backoff_ms (the schedule of REQ_BUNDLE, minutes, ceiling 12 h) is NOT used for the envelope.
ENVELOPE_RETRY_INTERVALS_S = (10, 30, 120, 300)
ENVELOPE_MAX_ATTEMPTS = 1 + len(ENVELOPE_RETRY_INTERVALS_S)
# Item 6: one timer of the queue pass (the interval is a separate parameter, not backoff_ms; 10 s).
QUEUE_DRAIN_INTERVAL_S = 10.0

SEND_NOT_IN_CONTACTS = "NOT_IN_CONTACTS"
SEND_QUEUED_NO_KEYS = "QUEUED_NO_KEYS"
SEND_QUEUED_TERMINAL = "QUEUED_TERMINAL"
SEND_SENT = "SENT"
SEND_NETWORK_FAILURE = "NETWORK_FAILURE"

_SEND_THREAD_PREFIX = "send-"
_RESEND = "RESEND"                 # internal outcome: the envelope is re-encrypted, repeat at once
_SKIP = "SKIP"                     # internal outcome: the message is no longer sent automatically


def _default_sender_factory(state):
    """The sender for one attempt: OnionSender on the SOCKS port of the second Tor process of the node
    (state.socks_port, step 3). No port — TransportError (the outcome NETWORK_FAILURE). Tests
    replace CoreState.sender_factory."""
    import onion_transport  # here: stem is needed only when working with Tor
    port = state.socks_port
    if not port:
        raise onion_transport.TransportError("send SOCKS port is not running")
    return onion_transport.OnionSender(port, timeout=SEND_SENDER_TIMEOUT_S)


# Step 3: a repeated start of the second Tor process from send — no more often than once per SOCKS_RETRY_MS
# (by state.clock(), as PUBLISH_RETRY_MS).
SOCKS_RETRY_MS = 10_000


def _default_socks_factory():
    """The second Tor process with only a SocksPort (onion_transport.SocksTor, the network is enabled,
    ControlPort 0). tor_control.py is not changed."""
    import onion_transport  # here: stem is needed only when working with Tor
    return onion_transport.SocksTor(network=True)


def _socks_factory_for(state):
    """The factory of the second process, or None (do not start): the explicit state.socks_factory; otherwise
    the real one — only with the real Tor of the node (the default tor_factory)."""
    if state.socks_factory is not None:
        return state.socks_factory
    if state.tor_factory is _default_tor_factory:
        return _default_socks_factory
    return None


def _stop_socks(state):
    """Stop the second Tor process (if any). Errors are swallowed and not shown."""
    socks, state.socks = state.socks, None
    state.socks_port = None
    if socks is not None:
        try:
            socks.stop()
        except Exception:  # noqa: BLE001
            pass


def _start_socks(state):
    """Start the second Tor process (the previous one, if any, is stopped). The port is an integer > 0 that is not the
    port of the listener. Success — True; a failure (TransportError, TorError, no tor and others) — the process is
    stopped, state.socks = None, a time mark of the attempt, False. The listener, the node's Tor and the node are not
    touched. The exception text and the port are not shown."""
    _stop_socks(state)
    factory = _socks_factory_for(state)
    if factory is None:
        return False
    socks = None
    try:
        socks = factory()
        port = socks.start()
        listener_port = getattr(state.listener, "port", None)
        if type(port) is not int or port <= 0 or port == listener_port:
            raise ValueError("send port")
    except Exception:  # noqa: BLE001
        if socks is not None:
            try:
                socks.stop()
            except Exception:  # noqa: BLE001
                pass
        state.socks_attempt_ms = state.clock()
        return False
    state.socks = socks
    state.socks_port = port
    state.socks_attempt_ms = None
    return True


def _socks_available(state):
    """The second Tor process is started: the object and the port exist, the process (if visible) has not terminated."""
    socks = state.socks
    if socks is None or not state.socks_port:
        return False
    poll = getattr(getattr(socks, "_proc", None), "poll", None)
    if callable(poll):
        try:
            if poll() is not None:
                return False
        except Exception:  # noqa: BLE001
            return False
    return True


def _ensure_socks(state):
    """From send and the timer (_restore_tor): the second process is available — True. Otherwise a repeated
    start no more often than once per SOCKS_RETRY_MS; on success — the event "Tor is available again" (_on_tor_back)
    and True.

    The check, the rate limit and the start go entirely under state.tor_lock: two threads do not start two
    SocksTor processes (one would leak). A second thread, after a successful start, first sees the process as available
    and returns True without a new start. _on_tor_back is called only after the lock is released: it goes to the node's
    thread and wakes the queue passes."""
    with state.tor_lock:
        if _socks_available(state):
            return True
        if _socks_factory_for(state) is None:
            return False
        last = state.socks_attempt_ms
        if last is not None and state.clock() - last < SOCKS_RETRY_MS:
            return False
        if not _start_socks(state):
            return False
    _on_tor_back(state)
    return True


class _Waiter:
    """The wait for the outcome of one message by the send command.

    armed — the row is already in the queue and send is about to start the pass (Outgoing.arm): only from this
    moment does the wait accept the common stop code of the contact (Outgoing.end_pass)."""
    __slots__ = ("contact_id", "event", "code", "armed")

    def __init__(self, contact_id):
        self.contact_id = contact_id
        self.event = threading.Event()
        self.code = None
        self.armed = False

    def set(self, code):
        if self.code is None:
            self.code = code
        self.event.set()


class Outgoing:
    """The outgoing side of the open node (N2). It is created when the node is opened in the node's thread
    (_build_outgoing), and reset on closing and auto-closing. The crypto\\v2 objects (ProtocolA, EpochSender,
    SendQueue) are touched only in the node's thread.

    envelopes — ready envelopes by msg_id (a repeat with the same envelope; memory only: after a restart the envelope
    is built again, a new epoch). skipped — msg_ids that are no longer sent automatically (FATAL under 12.4 or ERR_EXPIRED
    at the recipient); the row stays in the queue (silent deletion is forbidden). There are no values in repr.

    waiters — the waits of send. The outcome of one's own message (notify) is accepted by the wait from the moment of
    registration; the common stop code of the contact (end_pass) — only after arm, that is,
    when the row is already in the queue. Closing (close) completes all waits."""

    def __init__(self, protocol, epochs, retry, queue, issuer=None):
        self.protocol = protocol
        self.epochs = epochs
        self.retry = retry
        self.queue = queue
        self.issuer = issuer       # protocol_b1b.BobIssuer: assembly of REQ_BUNDLE (a fresh nonce_A)
        self.lock = threading.Lock()
        self.envelopes = {}
        self.skipped = set()
        self.waiters = {}          # msg_id -> _Waiter
        self.running = set()       # contact_id with an active queue pass
        self.rekick = set()        # contact_id: new messages arrived during the pass
        self.closed = False
        # Step 2: the schedule of envelope repeats (memory only): msg_id -> the number of network
        # failures; msg_id -> the moment (state.clock(), ms) before which the next repeat does not happen.
        self.attempts = {}
        self.next_due = {}
        self.needs_keys = set()    # contact_id: the last assembly gave PoolEmpty
        self.req_started = set()   # contact_id: the automatic REQ_BUNDLE has already been sent
        self.net_down = False      # there was a network failure; the first success is "Tor is available again"
        self.stop = threading.Event()   # stop of the queue-pass timer
        self.timer = None

    def __repr__(self):
        return "Outgoing(closed=%s)" % self.closed

    __str__ = __repr__

    def add_waiter(self, msg_id, contact_id):
        w = _Waiter(contact_id)
        with self.lock:
            self.waiters[msg_id] = w
        return w

    def drop_waiter(self, msg_id):
        with self.lock:
            self.waiters.pop(msg_id, None)

    def arm(self, msg_id):
        """The row of the message is already in the queue: the wait starts to accept the common stop code
        of the contact (end_pass)."""
        with self.lock:
            w = self.waiters.get(msg_id)
            if w is not None:
                w.armed = True

    def notify(self, msg_id, code):
        """The outcome of one message; accepted also before arm (from the moment the wait was registered)."""
        with self.lock:
            w = self.waiters.get(msg_id)
        if w is not None:
            w.set(code)

    def end_pass(self, contact_id, code):
        """The end of the contact's queue pass (finally in _drain_contact). True — new messages arrived during
        the pass (rekick) and the node is not closed: the caller starts a new pass, the waits are not touched.
        Otherwise the contact is removed from running, and all armed (arm) waits of the contact get the common
        stop code (None — NETWORK_FAILURE); False.

        The snapshot of the armed waits is taken under the same lock as the removal of running:
        _kick arms a wait and checks running atomically (under self.lock). Therefore either the arming was earlier —
        then there is a rekick and the pass repeats without a stop code, or later — then the wait is not in the snapshot,
        and _kick starts a new pass. A pass that ended before the row was queued (for example, on an empty queue) does
        not overwrite the outcome of a send that has not yet queued its own message."""
        with self.lock:
            if contact_id in self.rekick and not self.closed:
                self.rekick.discard(contact_id)
                return True
            self.running.discard(contact_id)
            ws = [w for w in self.waiters.values()
                  if w.contact_id == contact_id and w.armed]
        code = code or SEND_NETWORK_FAILURE
        for w in ws:
            w.set(code)
        return False

    def close(self):
        """Closing the node: the passes stop, the waiting sends get NETWORK_FAILURE."""
        with self.lock:
            self.closed = True
            ws = list(self.waiters.values())
            self.envelopes.clear()
        self.stop.set()
        for w in ws:
            w.set(SEND_NETWORK_FAILURE)
        # the secrets of the outgoing side in memory — the CK of the sending epochs (EpochSender)
        # and the seed copy of the IK of BobIssuer. Both close() take their own lock: the erasing does not get into
        # the middle of a send/signature in the node's thread. Errors are swallowed and not shown.
        for obj in (self.epochs, self.issuer):
            close = getattr(obj, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:  # noqa: BLE001
                    pass

    # --------------------------------------------- the schedule of envelope repeats (step 2)

    def due(self, msg_id, now):
        """A repeat of the envelope is allowed now: the first attempt has not happened yet, or the time of the next
        repeat has come and the limit is not exhausted."""
        n = self.attempts.get(msg_id, 0)
        if n == 0:
            return True
        due = self.next_due.get(msg_id)
        return due is not None and now >= due

    def record_failure(self, msg_id, now):
        """A network failure of attempt No. n: the next repeat is after ENVELOPE_RETRY_INTERVALS_S[n-1];
        after ENVELOPE_MAX_ATTEMPTS failures there are no automatic repeats (next_due = None) until "Tor is
        available again"."""
        n = self.attempts.get(msg_id, 0) + 1
        self.attempts[msg_id] = n
        intervals = ENVELOPE_RETRY_INTERVALS_S
        if n < ENVELOPE_MAX_ATTEMPTS and n <= len(intervals):
            self.next_due[msg_id] = now + int(intervals[n - 1] * 1000)
        else:
            self.next_due[msg_id] = None

    def forget(self, msg_id):
        self.attempts.pop(msg_id, None)
        self.next_due.pop(msg_id, None)
        self.envelopes.pop(msg_id, None)

    def reset_schedule(self):
        """"Tor is available again": a new series of repeats for all messages."""
        self.attempts.clear()
        self.next_due.clear()


def _build_outgoing(store):
    """Runs in the node's thread. Outgoing over the open store, or None (no seeds).
    ik_seed is not taken out of the node's thread: the signer takes it from the store on each call."""
    import ed25519_lib
    import epoch_send
    import outbox
    import protocol_a
    import protocol_b1b

    seeds = store.node_seeds()
    if seeds is None:
        return None
    ik_public = ed25519_lib.public_from_seed(seeds[0])    # without a bytes() copy

    def sign(message):
        own = store.node_seeds()
        return ed25519_lib.sign(own[0], message)

    proto = protocol_a.ProtocolA(store, ik_public)
    epochs = epoch_send.EpochSender(store, ik_public, sign)
    # BobIssuer — only for the assembly of REQ_BUNDLE (request_pool_after_reset: a fresh nonce_A,
    # the request in pending_requests, flags = 0); the seed is kept in the same way as the BobIssuer in Link.
    issuer = protocol_b1b.BobIssuer(proto, store, seeds[0])
    try:
        return Outgoing(proto, epochs, outbox.RetryCounters(), outbox.SendQueue(store), issuer)
    except BaseException:
        issuer.close()           # a failure of the assembly — the seed copy is erased
        raise


def _close_outgoing(state):
    out, state.outgoing = state.outgoing, None
    if out is not None:
        try:
            out.close()
        except Exception:  # noqa: BLE001
            pass


def _blocked_code(out, contact_id, now):
    """The node's thread. QUEUED_TERMINAL — the terminal of the queue (12.3), freezing or automation_off
    (12.4): automatic sending does not go on. Otherwise None."""
    if not out.queue.can_send(contact_id, now):
        return SEND_QUEUED_TERMINAL
    if out.retry.is_frozen(contact_id) or not out.retry.automation_enabled(contact_id):
        return SEND_QUEUED_TERMINAL
    return None


def _enqueue_in_node(store, out, contact_id, msg_id, created_ms, payload):
    """The node's thread. Not in the address book — NOT_IN_CONTACTS (not queued). Otherwise
    a WAITING_KEYS row in SendQueue; then QUEUED_TERMINAL (no sending) or None.
    in the same transaction — a chat row OUT with the status SENT (ts_ms =
    created_ms); a failure of either of the two writes rolls back both (send — STORAGE_ERROR)."""
    if not store.address_book_has(contact_id):
        return SEND_NOT_IN_CONTACTS
    if hasattr(store, "messages_put"):
        with store.transaction():
            out.queue.enqueue(contact_id, msg_id, created_ms, payload)
            store.messages_put(contact_id, msg_id, storage.MSG_DIR_OUT, storage.MSG_STATUS_SENT,
                               created_ms, payload)
    else:
        out.queue.enqueue(contact_id, msg_id, created_ms, payload)
    return _blocked_code(out, contact_id, created_ms)


def _message_delivered_in_node(store, contact_id, msg_id):
    """The node's thread. ACK_BUNDLE received (the queue row is removed) — the status of the chat row
    OUT -> DELIVERED, in its own transaction after the queue row is removed: a failure here does not cancel
    the delivery — the event MESSAGE_STORE_FAILED (only the code), without an exception."""
    set_status = getattr(store, "messages_set_status", None)
    if set_status is None:
        return
    try:
        if not set_status(contact_id, msg_id, storage.MSG_STATUS_DELIVERED):
            _log.warning(MESSAGE_STORE_FAILED)
    except (storage.StorageError, ValueError):
        _log.warning(MESSAGE_STORE_FAILED)


def _next_in_node(store, out, contact_id, now):
    """The node's thread. The next step of the queue pass of the contact:
    ("SEND", msg_id, onion, envelope) — send it; (code, msg_id | None) — stop
    (QUEUED_TERMINAL, QUEUED_NO_KEYS, NETWORK_FAILURE); (SENT, msg_id) — the row has already been confirmed
    earlier and removed; (_SKIP, msg_id) — the message is not sent automatically;
    (None, None) — the queue is empty."""
    import epoch_send
    import protocol_a

    blocked = _blocked_code(out, contact_id, now)
    if blocked is not None:
        return blocked, None
    for msg_id, _status, _created in store.send_queue_list(contact_id, storage.SQ_WAITING_KEYS):
        if msg_id in out.skipped:
            continue
        rec = out.protocol.get_outbound(msg_id)
        if rec is not None and rec.status == protocol_a.STATUS_CLOSED:
            store.send_queue_delete(contact_id, msg_id)      # the ACK was already there: delivered
            _message_delivered_in_node(store, contact_id, msg_id)     #
            out.forget(msg_id)
            return SEND_SENT, msg_id
        if rec is not None and rec.status != protocol_a.STATUS_OPEN:
            out.skipped.add(msg_id)                          # EXPIRED_ON_RECIPIENT
            out.forget(msg_id)
            return _SKIP, msg_id
        if not out.due(msg_id, now):
            # step 2: the time of the next repeat has not come or the repeats are exhausted; the messages
            # of the contact go strictly in order — the pass stops
            return SEND_NETWORK_FAILURE, msg_id
        try:
            onion = store.address_book_get(contact_id)[0]
        except storage.KeyNotFoundError:
            return SEND_NETWORK_FAILURE, msg_id              # the contact was removed: the rows remain
        envelope = out.envelopes.get(msg_id)
        if envelope is None:
            status, created, payload = store.send_queue_get(contact_id, msg_id)
            if status != storage.SQ_WAITING_KEYS or payload is None:
                continue
            try:
                envelope = out.epochs.send(contact_id, msg_id, created, payload)
            except epoch_send.PoolEmpty:
                out.needs_keys.add(contact_id)               # step 2: the timer will request a bundle
                return SEND_QUEUED_NO_KEYS, msg_id
            out.needs_keys.discard(contact_id)
            if rec is None:
                out.protocol.add_outbound(msg_id, contact_id, created)
            out.envelopes[msg_id] = envelope
        return "SEND", msg_id, onion, envelope
    return None, None


def _reply_in_node(store, out, contact_id, msg_id, reply, now):
    """The node's thread. Parsing of the reply to an envelope (item 9 of the plan): ACK_BUNDLE — the check
    ProtocolA.check_ack_bundle; ERR_EPOCH_EXCEEDED / ERR_KEY_LOST / ERR_EXPIRED —
    check_error. Delivered (outbound_pending CLOSED) — the row is removed, SENT.
    A crypto error for this msg_id: accounted in RetryCounters (12.4); RETRY — re-encryption
    (reencrypt, the key has changed) and an immediate repeat (_RESEND); FATAL or ERR_EXPIRED — _SKIP;
    freezing/automation_off — QUEUED_TERMINAL. Anything else (no reply, a foreign type, a failed
    check) — NETWORK_FAILURE; the envelope is kept for a repeat with the same envelope."""
    import epoch_send
    import outbox
    import protocol_a
    import transport

    t = transport.peek_type(reply) if reply else None
    decision = None
    if t == wire.T_ACK_BUNDLE:
        decision = out.protocol.check_ack_bundle(reply, now, store)
    elif t in (wire.T_ERR_EPOCH_EXCEEDED, wire.T_ERR_KEY_LOST, wire.T_ERR_EXPIRED):
        decision = out.protocol.check_error(reply, now)
    rec = out.protocol.get_outbound(msg_id)
    if rec is not None and rec.status == protocol_a.STATUS_CLOSED:
        store.send_queue_delete(contact_id, msg_id)
        _message_delivered_in_node(store, contact_id, msg_id)         #
        out.forget(msg_id)
        out.retry.record_success(contact_id)
        out.retry.forget_message(msg_id)
        return SEND_SENT
    if decision is None or not decision.accepted or t == wire.T_ACK_BUNDLE:
        out.record_failure(msg_id, now)      # step 2: a repeat with the same envelope by the schedule
        return SEND_NETWORK_FAILURE
    ref = getattr(decision.packet, "ref", None) or {}
    if ref.get("msg_id") != msg_id:
        out.record_failure(msg_id, now)
        return SEND_NETWORK_FAILURE
    out.forget(msg_id)                       # a new envelope — a new series of repeats
    if t == wire.T_ERR_EXPIRED:
        out.skipped.add(msg_id)
        return _SKIP
    verdict = out.retry.record_crypto_error(contact_id, t)
    if verdict in (outbox.CONTACT_FROZEN, outbox.AUTOMATION_OFF):
        return SEND_QUEUED_TERMINAL
    if out.retry.record_message_error(msg_id) == outbox.FATAL:
        out.skipped.add(msg_id)
        return _SKIP
    status, created, payload = store.send_queue_get(contact_id, msg_id)
    if status != storage.SQ_WAITING_KEYS or payload is None:
        return _SKIP
    try:
        out.envelopes[msg_id] = out.epochs.reencrypt(contact_id, msg_id, created, payload)
    except epoch_send.PoolEmpty:
        out.needs_keys.add(contact_id)
        return SEND_QUEUED_NO_KEYS
    return _RESEND


def _network_send(state, onion, envelope):
    """Outside the node's thread: one attempt of sending. The reply (bytes) or None; any error
    (TransportError, no SOCKS port and others) — None. The text of the exception is not shown."""
    try:
        sender = state.sender_factory(state)
        reply = sender.send(onion, envelope)
    except Exception:  # noqa: BLE001
        return None
    return bytes(reply) if isinstance(reply, (bytes, bytearray)) else None


def _drain_contact(state, out, contact_id):
    """The background pass of the contact's queue (the send-* thread): one message at a time, in order.
    Each waiting send gets the outcome of its own message; on a stop (no keys, terminal,
    a network failure) — all waiters of this contact get the same code."""
    stop_code = SEND_NETWORK_FAILURE
    try:
        while not out.closed and state.outgoing is out:
            step = state.node.run(_next_in_node, out, contact_id, state.clock())
            code, msg_id = step[0], step[1]
            if code == "SEND":
                reply = _network_send(state, step[2], step[3])
                if out.closed or state.outgoing is not out:
                    break
                tor_back = _note_network(out, reply)
                code = state.node.run(_reply_in_node, out, contact_id, msg_id, reply,
                                      state.clock())
                if tor_back:
                    _on_tor_back(state, out)
                if code == _RESEND:
                    continue
            if code is None:
                stop_code = None
                break
            if code == SEND_SENT:
                # the row is removed after ACK_BUNDLE — "delivered" on the sender's side
                counters = _delivery_of(state)
                if counters is not None:
                    counters.note_delivered(contact_id)
                out.notify(msg_id, SEND_SENT)
                continue
            if code == _SKIP:
                out.notify(msg_id, SEND_NETWORK_FAILURE)
                continue
            stop_code = code
            break
    except Exception:  # noqa: BLE001 — NodeError (the node is closed), a store failure; the text is not shown
        stop_code = SEND_NETWORK_FAILURE
    finally:
        # The atomicity of the removal of running and the snapshot of the waits — see Outgoing.end_pass.
        if out.end_pass(contact_id, stop_code):
            _start_drain_thread(state, out, contact_id)


def _start_drain_thread(state, out, contact_id):
    threading.Thread(target=_drain_contact, args=(state, out, contact_id),
                     name=_SEND_THREAD_PREFIX + "drain", daemon=True).start()


def _kick(state, out, contact_id, arm_msg_id=None):
    """Start a pass of the contact's queue; if it is already running — mark a repeat of the pass.

    arm_msg_id — the send wait that is armed (armed) under the same lock as the check of running: the arming and the
    start/repeat of the pass are atomic relative to the end of the pass in _drain_contact (see the snapshot of waits there)."""
    with out.lock:
        if out.closed:
            return
        if arm_msg_id is not None:
            w = out.waiters.get(arm_msg_id)
            if w is not None:
                w.armed = True
        if contact_id in out.running:
            out.rekick.add(contact_id)
            return
        out.running.add(contact_id)
    _start_drain_thread(state, out, contact_id)


# ------------------------------------------------ N2, step 2: the queue-pass timer and REQ_BUNDLE

def _note_network(out, reply):
    """The accounting of the network state by the outcome of an attempt. A failure (no reply) — net_down. The first attempt
    with a reply after a failure — True: the event "Tor is available again"."""
    with out.lock:
        if reply is None:
            out.net_down = True
            return False
        if out.net_down:
            out.net_down = False
            return True
        return False


def _contacts_with_rows(store):
    """The node's thread. The IKs of the contacts of the address book that have WAITING_KEYS rows."""
    return [ik for ik, _onion, _name, _added in store.address_book_list()
            if store.send_queue_list(ik, storage.SQ_WAITING_KEYS)]


def _tor_back_in_node(store, out):
    out.reset_schedule()
    return _contacts_with_rows(store)


def _on_tor_back(state, out=None):
    """The event "Tor is available again" (item 6 of the plan): a new series of repeats of the envelopes for all
    messages, and a pass of each contact's queue with rows. Errors are swallowed."""
    out = out if out is not None else state.outgoing
    if out is None or out.closed:
        return
    try:
        contacts = state.node.run(_tor_back_in_node, out)
    except Exception:  # noqa: BLE001 — the node is closed and others; the text is not shown
        return
    for ik in contacts:
        _kick(state, out, ik)


def _tick_in_node(store, out, now):
    """The node's thread. One tick of the timer: (contacts_to_kick, [(ik, onion, REQ_BUNDLE)]).

    Terminal, freezing, automation_off — neither sending nor REQ_BUNDLE (items 7, 8).
    A contact waits for keys (PoolEmpty): if AVAILABLE entries have appeared in the pool — a pass; otherwise an
    automatic REQ_BUNDLE — the first at once, repeats by RetryCounters.req_bundle_due
    (the schedule outbox.backoff_ms, limit MAX_REQ_BUNDLE_RETRIES). Otherwise — a pass, if the time of the repeat
    of the first message has come (ENVELOPE_RETRY_INTERVALS_S)."""
    kicks, reqs = [], []
    for ik, onion, _name, _added in store.address_book_list():
        rows = store.send_queue_list(ik, storage.SQ_WAITING_KEYS)
        if not rows or _blocked_code(out, ik, now) is not None:
            continue
        if ik in out.needs_keys:
            if store.alice_count(ik, "AVAILABLE") > 0:
                out.needs_keys.discard(ik)
                kicks.append(ik)
                continue
            if not out.retry.automation_enabled(ik) or out.retry.is_frozen(ik):
                continue
            if not out.queue.auto_req_bundle_allowed(ik, now):
                continue
            if ik in out.req_started and not out.retry.req_bundle_due(ik, now):
                continue
            req = out.issuer.request_pool_after_reset(ik, now)
            out.retry.record_req_bundle_sent(ik, now)
            out.req_started.add(ik)
            reqs.append((ik, onion, req))
            continue
        head = next((m for m, _s, _c in rows if m not in out.skipped), None)
        if head is not None and out.due(head, now):
            kicks.append(ik)
    return kicks, reqs


def _req_reply_in_node(store, out, contact_id, reply, now):
    """The node's thread. The reply to REQ_BUNDLE: RES_BUNDLE — accept_res_bundle (the pool is refilled: the REQ_BUNDLE
    cycle is closed, True); ERR_RATE_LIMITED / ERR_STALE_REQUEST — check_error (rules 0x10/0x11; the next repeat —
    by the backoff_ms schedule). Otherwise False."""
    import transport

    t = transport.peek_type(reply) if reply else None
    if t == wire.T_RES_BUNDLE:
        d = out.protocol.accept_res_bundle(reply, now, store)
        if d.accepted:
            out.retry.clear_req_bundle(contact_id)
            out.req_started.discard(contact_id)
            out.needs_keys.discard(contact_id)
            return True
    elif t in (wire.T_ERR_RATE_LIMITED, wire.T_ERR_STALE_REQUEST):
        out.protocol.check_error(reply, now)
    return False


def _send_req_bundle(state, out, contact_id, onion, packet):
    """The send-req thread: REQ_BUNDLE over the network (outside the node's thread), the reply — in the node's thread; the pool
    is refilled — a pass of the contact's queue (instead of SendQueue.on_keys_received, which would remove the row before ACK_BUNDLE)."""
    try:
        reply = _network_send(state, onion, packet)
        if out.closed or state.outgoing is not out:
            return
        tor_back = _note_network(out, reply)
        ok = state.node.run(_req_reply_in_node, out, contact_id, reply, state.clock())
        if tor_back:
            _on_tor_back(state, out)
        if ok:
            _kick(state, out, contact_id)
    except Exception:  # noqa: BLE001 — the text is not shown
        pass


def _has_pending_in_node(store):
    """The node's thread. Whether the queue has at least one waiting message (any status)."""
    return any(store.send_queue_list(ik) for ik, _onion, _name, _added in store.address_book_list())


def _restore_tor(state, out):
    """The queue-pass timer: while there are waiting messages and
    Tor is unavailable, the repeated publication of the address and the second SOCKS process are tried no more often than once per
    10 s (the pauses PUBLISH_RETRY_MS and SOCKS_RETRY_MS inside _retry_publish and _ensure_socks).
    Envelope repeats are not added. Errors are swallowed; the text is not shown."""
    if out.closed or state.outgoing is not out:
        return
    if _tor_available(state) and _socks_available(state):
        return
    try:
        if not state.node.run(_has_pending_in_node):
            return
    except Exception:  # noqa: BLE001 — the node is closed and others
        return
    try:
        _retry_publish(state)          # TOR_START_FAILED: the node is closed — as in send
    except core_ipc.CoreError:
        return
    except Exception:  # noqa: BLE001
        return
    if state.node_open():
        _ensure_socks(state)


def _queue_tick(state, out=None):
    """One tick of the queue-pass timer. Errors are swallowed (the node is closed and others)."""
    out = out if out is not None else state.outgoing
    if out is None or out.closed:
        return
    _restore_tor(state, out)
    try:
        kicks, reqs = state.node.run(_tick_in_node, out, state.clock())
    except Exception:  # noqa: BLE001
        return
    for ik in kicks:
        _kick(state, out, ik)
    for ik, onion, packet in reqs:
        threading.Thread(target=_send_req_bundle, args=(state, out, ik, onion, packet),
                         name=_SEND_THREAD_PREFIX + "req", daemon=True).start()


def _timer_loop(state, out):
    while not out.stop.wait(QUEUE_DRAIN_INTERVAL_S):
        if out.closed or state.outgoing is not out:
            break
        _queue_tick(state, out)


def _start_timer(state, out):
    """One queue-pass timer per open node; it is stopped by Outgoing.close()."""
    t = threading.Thread(target=_timer_loop, args=(state, out),
                         name=_SEND_THREAD_PREFIX + "timer", daemon=True)
    out.timer = t
    t.start()


def _send_result(code, msg_id):
    """The reply of send: msg_id — 32 hex of the random identifier of the message
    (wire.MSG_ID_LEN bytes from secrets, the same as in SendQueue); it contains no text and no address."""
    return {"status": code, "text": ui_texts.send_result_text(code), "msg_id": msg_id.hex()}


def _send(state, contact=None, text=None):
    """N2: sending a message to a contact.

    The node is not open — NODE_NOT_OPEN (without the queue). Without a listener — a repeated publication of the address
    (_retry_publish, as in N1): no more often than once per 10 s; after 3 failures in a row the node is closed —
    TOR_START_FAILED (the node is closed, nothing is queued). An invalid contact (64 hex) or text
    (a non-empty string, UTF-8 no longer than SEND_MAX_TEXT_BYTES) — BAD_ARG. Not in the address book —
    NOT_IN_CONTACTS (not queued).

    Otherwise the message is put into SendQueue (the store). Tor is unavailable (item 6
    of section 7 of the plan): there is no Tor of the node or the listener (_tor_available), or the second
    Tor process (SOCKS for sending, step 3) is not started, and the repeated start failed or it is too early
    (SOCKS_RETRY_MS) — the row stays in the queue, send does not wait for the pass and answers
    NETWORK_FAILURE; the queue is processed by the timer and by the event "Tor is available again". TOR_UNAVAILABLE
    is not used in send. Tor is available — a background pass of the contact's queue; send waits for the outcome
    no longer than SEND_WAIT_S. The reply {"status": code, "text": text, "msg_id": 32 hex}: SENT
    (ACK_BUNDLE, the row is removed), QUEUED_NO_KEYS, QUEUED_TERMINAL (terminal, freezing,
    automation_off — no sending; it takes priority even when Tor is unavailable), NETWORK_FAILURE
    (Tor is unavailable, a network failure, or the outcome was not awaited — the row is in the queue). msg_id —
    the identifier of this message in SendQueue, for the check of delivery; on an error (CoreError) there is no reply
    with msg_id. The text of the message, the IK and the address are not logged and do not get into the reply;
    msg_id is not logged."""
    _require_open(state)
    _retry_publish(state)
    contact_id = _ik(contact)
    if not isinstance(text, str) or text == "":
        raise core_ipc.CoreError("BAD_ARG")
    try:
        # the plaintext — in a bytearray, erased after the write (finally);
        # the bytes copy of the encode and the str of the command — a residual risk (they are immutable)
        payload = bytearray(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise core_ipc.CoreError("BAD_ARG") from None
    try:
        return _send_payload(state, contact_id, payload)
    finally:
        _wipe(payload)


def _send_payload(state, contact_id, payload):
    """The continuation of _send."""
    if len(payload) > SEND_MAX_TEXT_BYTES:
        raise core_ipc.CoreError("BAD_ARG")
    out = state.outgoing
    if out is None:
        raise core_ipc.CoreError("NODE_NOT_OPEN")
    # Step 3: the second Tor process (sending) — a repeated start no more often than SOCKS_RETRY_MS; the listener
    # is not touched. Tor is unavailable — the message only goes into the queue, the reply NETWORK_FAILURE.
    socks_ok = _ensure_socks(state)
    online = _tor_available(state) and socks_ok
    msg_id = secrets.token_bytes(wire.MSG_ID_LEN)
    created_ms = int(state.clock())
    # The wait is registered BEFORE the queueing: the background pass (the timer, "Tor is available again",
    # a pass of another send) may send the message before send starts waiting,
    # and the outcome would be lost (a race, a remark of the reviewer of 2026-11-24). The outcome of one's own message
    # (notify) is accepted from the moment of registration; the common stop code of the contact (end_pass)
    # — only after arm, when the row is already in the queue: a pass that ended before the queueing
    # (for example, on an empty queue) does not overwrite the outcome. The arming is done by _kick under out.lock
    # together with the check of running (atomically): a pass that ended earlier does not see the wait,
    # and _kick starts a new one; a pass still running gets a rekick and repeats.
    waiter = out.add_waiter(msg_id, contact_id)
    try:
        code = _node_call(lambda: state.node.run(
            _enqueue_in_node, out, contact_id, msg_id, created_ms, payload))
        if code == SEND_NOT_IN_CONTACTS:
            raise core_ipc.CoreError(SEND_NOT_IN_CONTACTS)
        if code is not None:
            return _send_result(code, msg_id)
        if not online:
            return _send_result(SEND_NETWORK_FAILURE, msg_id)
        _kick(state, out, contact_id, arm_msg_id=msg_id)
        waiter.event.wait(SEND_WAIT_S)
        code = waiter.code or SEND_NETWORK_FAILURE
    finally:
        out.drop_waiter(msg_id)
    return _send_result(code, msg_id)


# ------------------------------------------------------------ TOFU: the window's decision

def _tofu_answer(state, id, accept):  # noqa: A002 — the name of the argument of the command tofu_answer
    """The window's decision on a TOFU request. The request is removed from the queue in any case.

    accept=True: in the node's thread a repeated full run of check_res_contact for the stored packet
    (nonce_A, the request period, the signature) with the confirmation only for the shown IK_B;
    the reply {"accepted": True|False}. accept=False: the pending_requests slot (13.1) is closed
    without a network reply; the reply {"accepted": False}. An unknown id or an accept that is not a bool —
    BAD_ARG. The node is not open (the queue is cleared on closing anyway) or there is no packet — the request
    is removed, {"accepted": False}. The values do not get into the reply or the log."""
    if not isinstance(accept, bool) or not isinstance(id, str):
        raise core_ipc.CoreError("BAD_ARG")
    ik_b, packet = state.tofu.take(id)
    lnk = state.link
    if packet is None or lnk is None or not state.node_open():
        return {"accepted": False}
    if not accept:
        _node_call(lambda: state.node.run(lambda _s: lnk.reject_res_contact(packet)))
        return {"accepted": False}
    import protocol_a
    decision = _node_call(lambda: state.node.run(
        lambda _s: lnk.confirm_res_contact(packet, ik_b, state.clock())))
    ok = decision is not None and decision.action is protocol_a.Action.ACCEPT
    return {"accepted": ok}


# ------------------------------------------------------------ import of a contact card

def _card_import_prepare(state, card_text):
    """Step 1: parsing of the card, a check of the conflicts of the address book, the Safety Number. Nothing is written
    to the book. The reply {"token", "safety_number"}. The text of the card, the address, the IK, the token and the
    Safety Number are not logged and do not get into error texts."""
    import card
    _require_open(state)
    if not isinstance(card_text, str):
        raise core_ipc.CoreError("BAD_ARG")
    try:
        onion_pub, ik_pub = card.decode_card(card_text)
        onion = card.onion_address_from_pubkey(onion_pub)
    except (ValueError, TypeError):
        raise core_ipc.CoreError("BAD_ARG") from None
    ik_pub = bytes(ik_pub)
    code, ik_a = _node_call(lambda: state.node.run(_card_prepare_in_node, onion, ik_pub))
    if code is not None:
        raise core_ipc.CoreError(code)
    try:
        digits = safety_number.safety_number_digits(ik_a, ik_pub)
        shown = safety_number.format_for_display(digits)
    except ValueError:
        raise core_ipc.CoreError("BAD_ARG") from None
    token = state.card_imports.add(ik_pub, onion, state.clock())
    return {"token": token, "safety_number": shown}


def _card_import_confirm(state, token, display_name):
    """Step 2: writing the contact into the address book. The node is not open — NODE_NOT_OPEN (the token
    remains). An unknown token — BAD_ARG; an expired one (TOKEN_TTL_MS) — TOKEN_EXPIRED.
    Otherwise the token is removed in any outcome. A name that is not a string — BAD_ARG; an empty name or a name of
    whitespace only — the onion address of the contact is used instead
    (the store requires 1..64 characters); a non-empty name is passed as it is. In the node's thread — a repeated
    check of the conflicts (the codes as in prepare) and address_book_add. The reply {"added": True}."""
    _require_open(state)
    item = state.card_imports.take(token)
    if not isinstance(display_name, str):
        raise core_ipc.CoreError("BAD_ARG")
    name = display_name if display_name.strip() != "" else item["onion"]
    code = _node_call(lambda: state.node.run(
        _card_add_in_node, item["onion"], item["ik"], name, int(state.clock())))
    if code is not None:
        raise core_ipc.CoreError(code)
    return {"added": True}


# ------------------------------------------------------------ contacts file

# The repository root (crypto\v2\core_entry.py -> two levels up): the contacts file is not written there
# and not read from there.
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _contacts_path(path):
    """The checked absolute path of the contacts file. Not a string, empty, with NUL, a folder, or a path inside the
    repository (after realpath: links and junctions are resolved) — BAD_ARG. The path does not get into error texts."""
    if not isinstance(path, str) or not path or "\x00" in path:
        raise core_ipc.CoreError("BAD_ARG")
    try:
        full = os.path.realpath(os.path.abspath(path))
        root = os.path.normcase(os.path.realpath(_REPO_ROOT))
    except (ValueError, OSError):
        raise core_ipc.CoreError("BAD_ARG") from None
    try:
        inside = os.path.commonpath([os.path.normcase(full), root]) == root
    except ValueError:                   # different drives — therefore outside the repository
        inside = False
    if inside or os.path.isdir(full):
        raise core_ipc.CoreError("BAD_ARG")
    return full


def _same_file_stat(a, b):
    """True if two os.stat results describe the same file (device and file id; without a file id —
    the same size and modification time)."""
    if a.st_ino and b.st_ino:
        return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
    return a.st_size == b.st_size and a.st_mtime_ns == b.st_mtime_ns


def _remove_reservation(path, reserved):
    """Remove the empty placeholder created by _write_atomic, only if it is still the same file."""
    try:
        st = os.stat(path)
        if st.st_size == 0 and _same_file_stat(st, reserved):
            os.remove(path)
    except OSError:
        pass


def _write_atomic(path, data):
    """Writing to a temporary file next to it (O_EXCL), fsync, then os.replace. If the target file already exists —
    FILE_EXISTS; an OS error — FILE_ERROR (the temporary file is removed). The path does not get into the text.

    L13: the target name is first reserved by an exclusive create (O_CREAT | O_EXCL) of an empty
    placeholder, so a file that appears after the exists check is never overwritten (FILE_EXISTS);
    os.replace then replaces only this placeholder. On a failure the placeholder is removed if it is
    still the same empty file."""
    if os.path.exists(path):
        raise core_ipc.CoreError("FILE_EXISTS")
    excl = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        rfd = os.open(path, excl, 0o600)
    except FileExistsError:
        raise core_ipc.CoreError("FILE_EXISTS") from None
    except OSError:
        raise core_ipc.CoreError("FILE_ERROR") from None
    try:
        reserved = os.fstat(rfd)
    except OSError:
        reserved = None
    finally:
        os.close(rfd)
    if reserved is None:
        raise core_ipc.CoreError("FILE_ERROR")
    folder = os.path.dirname(path)
    tmp = os.path.join(folder, ".%s.%s.tmp" % (os.path.basename(path), secrets.token_hex(8)))
    try:
        fd = os.open(tmp, excl, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                fd = None
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        finally:
            if fd is not None:
                os.close(fd)
        os.replace(tmp, path)
    except OSError:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        _remove_reservation(path, reserved)
        raise core_ipc.CoreError("FILE_ERROR") from None


def _read_limited(path):
    """The content of the file is not larger than contacts_file.MAX_FILE_SIZE. Larger — BAD_FILE; no file or an
    OS error — FILE_ERROR."""
    limit = contacts_file.MAX_FILE_SIZE
    try:
        with open(path, "rb") as f:
            data = f.read(limit + 1)
    except OSError:
        raise core_ipc.CoreError("FILE_ERROR") from None
    if len(data) > limit:
        raise core_ipc.CoreError("BAD_FILE")
    return data


def _export_contacts(state, password, path):
    """The address book -> an encrypted file at path (outside the repository), atomically. The password — under the node's
    password policy (PASSWORD_POLICY). Reading the book — in the node's thread; Argon2 and the encryption — in the
    thread of the command. The reply {}. The password, the path and the content are not logged and do not get into the
    reply or error texts."""
    _require_open(state)
    if not isinstance(password, str):
        raise core_ipc.CoreError("BAD_ARG")
    full = _contacts_path(path)
    try:
        password_policy.check_password(password)
    except password_policy.PasswordPolicyError:
        raise core_ipc.CoreError("PASSWORD_POLICY") from None
    contacts = _node_call(lambda: state.node.run(contacts_file.list_for_export))
    box = [password]
    del password
    try:
        data = contacts_file.encode_contacts_file(box.pop(), contacts)
    finally:
        box.clear()
    del contacts
    _write_atomic(full, data)
    return {}


def _import_contacts(state, password, path):
    """An encrypted file -> contacts into an empty address book. Decryption — in the thread of the command,
    the write — in the node's thread in one transaction (CONTACT_EXISTS if the book is not empty: nothing is
    written). The reply {"added": N}. The file codes — contacts_file (BAD_FILE, BAD_PASSWORD)."""
    _require_open(state)
    if not isinstance(password, str):
        raise core_ipc.CoreError("BAD_ARG")
    full = _contacts_path(path)
    data = _read_limited(full)
    box = [password]
    del password
    try:
        contacts = contacts_file.decode_contacts_file(box.pop(), data)
    finally:
        box.clear()
    del data
    now = int(state.clock())
    added = _node_call(lambda: state.node.run(contacts_file.add_imported, contacts, now))
    return {"added": added}


# ------------------------------------------------------------ chat

def _msg_id_arg(hex_text):
    """msg_id of the command: 32 hex (16 bytes, as in the reply of send), otherwise BAD_ARG."""
    if not isinstance(hex_text, str) or not _HEX_MSG_ID.match(hex_text):
        raise core_ipc.CoreError("BAD_ARG")
    return bytes.fromhex(hex_text)


def _messages_list(state, contact=None, limit=MESSAGES_LIST_DEFAULT, before_ts=None):
    """The list of the contact's messages without the text: {"messages": [{"msg_id", "direction", "status",
    "ts_ms"}, ...]} — from new to old. contact — 64 hex (IK); limit — an integer 1..100;
    before_ts — None or an integer >= 0 (only ts_ms < before_ts). Otherwise BAD_ARG; the node is closed —
    NODE_NOT_OPEN; a store failure — STORAGE_ERROR. A damaged row does not get into the reply."""
    contact_id = _ik(contact)
    if type(limit) is not int or not 1 <= limit <= storage.MESSAGES_LIST_MAX:
        raise core_ipc.CoreError("BAD_ARG")
    if before_ts is not None and (type(before_ts) is not int
                                  or not 0 <= before_ts <= storage.MAX_SQL_INT):
        raise core_ipc.CoreError("BAD_ARG")
    _require_open(state)
    rows = _node_call(lambda: state.node.run(
        lambda store: store.messages_list(contact_id, limit, before_ts)))
    return {"messages": [{"msg_id": msg_id.hex(), "direction": direction, "status": status,
                          "ts_ms": ts_ms} for msg_id, direction, status, ts_ms in rows]}


def _contacts_list_in_node(store):
    """The node's thread: [(ik, name, added_at_ms)] from the address book — the onion address is dropped here
    and does not leave the node's thread. The order — by added_at_ms, on equality by IK."""
    rows = [(ik, name, added) for ik, _onion, name, added in store.address_book_list()]
    rows.sort(key=lambda r: (r[2], r[0]))
    return rows


def _contacts_list(state):
    """The address book for the contacts screen (an addition to): {"contacts": [{"ik": 64 hex,
    "name": str, "added_at_ms": int}, ...]} in ascending order of added_at_ms (on equality — by IK).
    Read only; there are no onion addresses or message texts in the reply. An empty book —
    {"contacts": []}; the node is closed — NODE_NOT_OPEN; the book cannot be read (the state MAC, the schema) —
    STORAGE_ERROR (the code of the node layer, without text). A row with a wrong row_mac does not get into the reply
    (address_book_list discards it)."""
    _require_open(state)
    rows = _node_call(lambda: state.node.run(_contacts_list_in_node))
    return {"contacts": [{"ik": ik.hex(), "name": name, "added_at_ms": added}
                         for ik, name, added in rows]}


def _message_get_in_node(store, contact_id, msg_id):
    """The node's thread: a bytearray of the text, or None (the contact has no such message)."""
    try:
        return store.messages_get(contact_id, msg_id)
    except storage.KeyNotFoundError:
        return None


def _message_get(state, contact=None, msg_id=None):
    """The text of a message: {"text": "..."} — the only command that returns a text. contact —
    64 hex, msg_id — 32 hex (otherwise BAD_ARG); there is no such message for this contact (including a message of another
    contact) — NOT_FOUND; a damaged row (row_mac, the body tag) — STORAGE_ERROR; the node is closed — NODE_NOT_OPEN.
    The decrypted bytearray is erased after the reply is assembled (finally); the str of the reply is immutable — a residual risk."""
    contact_id = _ik(contact)
    mid = _msg_id_arg(msg_id)
    _require_open(state)
    buf = _node_call(lambda: state.node.run(_message_get_in_node, contact_id, mid))
    if buf is None:
        raise core_ipc.CoreError("NOT_FOUND")
    try:
        return {"text": buf.decode("utf-8")}
    except UnicodeDecodeError:
        raise core_ipc.CoreError("STORAGE_ERROR") from None
    finally:
        _wipe(buf)


def _peer_is_window(peer):
    """A connection of the window role. peer — core_ipc.Peer or None (the call is not from the channel — a refusal).
    The role on the connection is present — compared with local_ipc.ROLE_WINDOW. Otherwise the peer_sid is checked against
    the list of SIDs of the window role: MYRTANA_SIDS_WINDOW, and if the variable is not set — the account of the process
    (as for the channel's listener). An unknown SID or a list that was not obtained — a refusal."""
    if peer is None:
        return False
    role = getattr(peer, "role", None)
    if role is not None:
        return isinstance(role, str) and role == local_ipc.ROLE_WINDOW
    sid = getattr(peer, "peer_sid", None)
    if not isinstance(sid, str) or not sid:
        return False
    try:
        allowed = local_ipc.allowed_sids_from_env(local_ipc.ROLE_WINDOW)
        if allowed is None:
            if sys.platform != "win32":
                return False
            import local_ipc_win
            allowed = [local_ipc_win.current_user_sid()]
    except Exception:  # noqa: BLE001 — the text (which could carry a SID) is not shown
        return False
    return sid in allowed


def _window_only(fn):
    """A command only for a connection of the window role: the dispatcher passes the connection details (core_ipc.Peer) as the
    first positional argument. No window role — FORBIDDEN_ROLE (without the SID and without the channel name). The client cannot
    substitute the peer: a "peer" key in the request gives BAD_ARG."""
    def wrapped(peer=None, /, **kwargs):
        if not _peer_is_window(peer):
            raise core_ipc.CoreError("FORBIDDEN_ROLE")
        return fn(**kwargs)
    wrapped.core_wants_peer = True
    return wrapped


def handlers(state=None, *, shutdown_exit=None):
    """The table of the core commands. Without a state a new CoreState() is created. shutdown_exit — for tests of
    the shutdown command."""
    if state is None:
        state = CoreState()
    return {
        "ping": lambda: {"pong": True},
        "texts": lambda: {"texts": {
            "ERR_UNREACHABLE": ui_texts.ERR_UNREACHABLE,
            "WAIT_BUNDLE": ui_texts.WAIT_BUNDLE,
            "DELIVERY_EXPIRED": ui_texts.DELIVERY_EXPIRED,
            "HARD_RESET_WARNING": ui_texts.HARD_RESET_WARNING,
            "HARD_RESET_WORD": ui_texts.HARD_RESET_WORD,
            "MNEMONIC_WARNING": ui_texts.MNEMONIC_WARNING,
            "PASSWORD_TOO_SHORT": ui_texts.PASSWORD_TOO_SHORT_TEXT,
        }},
        "queue_state": _queue_state,
        "safety_number": _safety_number,
        "hard_reset_check": lambda word: {"confirmed": ui_texts.hard_reset_word_ok(word)},
        "pending_hard_reset": lambda: _pending_hard_reset(state),
        "queue": lambda contact: _queue(state, contact),
        "send": lambda **kwargs: _send(state, **kwargs),
        "open_node": lambda password: _open_node(state, password, store_path()),
        "create_node": lambda password: _create_node(state, password, store_path()),
        "close_node": lambda: _close_node(state),
        # Only a connection of the window role (FORBIDDEN_ROLE otherwise); peer is passed by core_ipc.Dispatcher.
        "tofu_pending": _window_only(lambda: state.tofu.pending()),
        "tofu_answer": _window_only(
            lambda id, accept: _tofu_answer(state, id, accept)),  # noqa: A002
        "card_import_prepare": _window_only(
            lambda card: _card_import_prepare(state, card)),
        "card_import_confirm": _window_only(
            lambda token, display_name: _card_import_confirm(state, token, display_name)),
        # the card of the node itself — only for the window; the criterion "delivered"
        # (the delivery counters) — also only for the window, otherwise FORBIDDEN_ROLE without the counter data
        "own_card": _window_only(lambda: _own_card(state)),
        "delivery": _window_only(lambda contact: _delivery(state, contact)),
        # restoring the node from the mnemonic — only for the window (the mnemonic goes over the window's
        # channel); the reply {} — the mnemonic is not returned back
        "restore_node": _window_only(
            lambda password, mnemonic: _restore_node(state, password, mnemonic, store_path())),
        # export and import of contacts to an encrypted file — only for the window
        "export_contacts": _window_only(
            lambda password, path: _export_contacts(state, password, path)),
        "import_contacts": _window_only(
            lambda password, path: _import_contacts(state, password, path)),
        # emergency wipe — only for the window; the reply {}; the node is already closed —
        # NODE_NOT_OPEN (an ordinary code, a repeat is safe)
        "emergency_wipe": _window_only(lambda: _emergency_wipe_cmd(state)),
        # wipe, then exit with code 0 — window only; reply {}
        "shutdown": _window_only(lambda: _shutdown_cmd(state, exit_fn=shutdown_exit)),
        # chat — only for the window; the list without the text, the text — only message_get
        "messages_list": _window_only(lambda **kw: _messages_list(state, **kw)),
        "message_get": _window_only(lambda **kw: _message_get(state, **kw)),
        # an addition to the list of the contacts of the screen (IK, name, added_at_ms; without onion) —
        # only for the window, read only, without arguments (an extra argument — BAD_ARG of the dispatcher)
        "contacts_list": _window_only(lambda: _contacts_list(state)),
    }


# ------------------------------------------------------------ emergency wipe
#
# The order: phase 1 — secrets in memory, without the network (TOFU, card imports, Outgoing: CK and BobIssuer,
# the seed copy of BobIssuer Link, node.close -> KeyStore.close: keys, seeds, KEK; the counters of
# delivery); phase 2 — the regular CoreState.close (the second Tor process, the listener, the node's Tor; repeated
# steps of phase 1 are safe). Each phase — in a daemon thread with join(timeout): the handler does not
# wait for the network longer than EMERGENCY_NETWORK_TIMEOUT_S. The store files are not deleted or changed.
# The log — only the fact EMERGENCY_WIPE_LOG, without values, paths or names.

EMERGENCY_WIPE_LOG = "core: emergency wipe completed"
EMERGENCY_SECRETS_TIMEOUT_S = 2.0   # phase 1 (secrets): the wait for the wipe thread
EMERGENCY_NETWORK_TIMEOUT_S = 2.0   # phase 2 (Tor, listener): no longer than 2 s
_EMERGENCY_LOCK = threading.Lock()  # one wipe at a time (the signal and the command)

# Windows console events (wincon.h)
CTRL_C_EVENT = 0
CTRL_BREAK_EVENT = 1
CTRL_CLOSE_EVENT = 2
CTRL_LOGOFF_EVENT = 5
CTRL_SHUTDOWN_EVENT = 6
EMERGENCY_CTRL_EVENTS = (CTRL_C_EVENT, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT,
                         CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT)


# A failed wipe step is reported (emergency_wipe returns False) and logged by its code
# only — a constant step name, never a value, a path or an exception text.
EMERGENCY_STEP_FAILED_LOG = "core: emergency wipe step failed: %s"
WIPE_STEP_TOFU = "TOFU_QUEUE"
WIPE_STEP_CARD_IMPORTS = "CARD_IMPORTS"
WIPE_STEP_OUTGOING = "OUTGOING"
WIPE_STEP_LINK = "LINK_SECRETS"
WIPE_STEP_NODE = "NODE_CLOSE"
WIPE_STEP_DELIVERY = "DELIVERY_COUNTERS"
WIPE_STEP_STATE_CLOSE = "STATE_CLOSE"


def _wipe_secrets(state):
    """Phase 1: secrets in memory, without network operations. Each step separately; errors do not stop
    the next step and their texts are not shown. Returns the list of the codes of the failed steps
    (empty — every step succeeded)."""
    steps = (
        (WIPE_STEP_TOFU, lambda: state.tofu.cancel_all()),
        (WIPE_STEP_CARD_IMPORTS, lambda: state.card_imports.clear()),
        # Outgoing.close: the CK of the epochs, the seed of BobIssuer
        (WIPE_STEP_OUTGOING, lambda: _close_outgoing(state)),
        (WIPE_STEP_LINK, lambda: _close_link_secrets(state.link)),  # the seed copy of BobIssuer Link
        (WIPE_STEP_NODE, lambda: state.node.close()),              # KeyStore.close: keys, seeds, KEK
        (WIPE_STEP_DELIVERY, lambda: state.delivery.clear()),
    )
    failed = []
    for code, step in steps:
        try:
            step()
        except Exception:  # noqa: BLE001 — the text is not shown
            failed.append(code)
    return failed


def _log_wipe_step_failed(code):
    """Log one failed wipe step by its constant code. A failure of the output does not interfere."""
    try:
        err = sys.stderr
        if err is not None:
            print(EMERGENCY_STEP_FAILED_LOG % code, file=err, flush=True)
    except Exception:  # noqa: BLE001
        pass


def _run_bounded(fn, timeout):
    """fn() in a daemon thread, waiting no longer than timeout seconds. True — fn finished in time.
    Exceptions of fn are swallowed and not shown."""
    done = threading.Event()

    def body():
        try:
            fn()
        except BaseException:  # noqa: BLE001
            pass
        finally:
            done.set()

    t = threading.Thread(target=body, name="core-emergency-wipe", daemon=True)
    t.start()
    t.join(timeout)
    return done.is_set()


def _log_emergency():
    """Log: only the fact of the wipe (a constant without values). A failure of the output does not interfere."""
    try:
        err = sys.stderr
        if err is not None:
            print(EMERGENCY_WIPE_LOG, file=err, flush=True)
    except Exception:  # noqa: BLE001
        pass


def emergency_wipe(state, *, secrets_timeout=EMERGENCY_SECRETS_TIMEOUT_S,
                   network_timeout=EMERGENCY_NETWORK_TIMEOUT_S):
    """Emergency wipe of the keys and decrypted data in memory.

    Phase 1 (_wipe_secrets) — the secrets without the network, then phase 2 — CoreState.close (the second Tor process,
    the listener, the node's Tor, a repeated closing of the node). Each phase is waited for no longer than its timeout
    (by default 2 s + 2 s); a hung Tor does not delay the return. Nothing is deleted on disk.
    A repeated call is safe (all steps are idempotent). If the wipe is already running in another thread, the wait for
    its end is no longer than the sum of the timeouts. The log — EMERGENCY_WIPE_LOG, if phase 1 finished.
    The return: True — both phases finished in time and no step failed; False — not (the secrets may have been
    erased, and Tor has not yet been stopped; or a step raised: I6, the step code is logged by
    EMERGENCY_STEP_FAILED_LOG without values). Raises no exceptions."""
    if not _EMERGENCY_LOCK.acquire(timeout=secrets_timeout + network_timeout):
        return False
    failed = []

    def phase1():
        failed.extend(_wipe_secrets(state))

    def phase2():
        try:
            state.close()
        except Exception:  # noqa: BLE001 — the text is not shown
            failed.append(WIPE_STEP_STATE_CLOSE)

    try:
        secrets_ok = _run_bounded(phase1, secrets_timeout)
        network_ok = _run_bounded(phase2, network_timeout)
    finally:
        _EMERGENCY_LOCK.release()
    for code in list(failed):
        _log_wipe_step_failed(code)
    if secrets_ok:
        _log_emergency()
    return bool(secrets_ok and network_ok and not failed)


def _emergency_wipe_cmd(state):
    """The command emergency_wipe (for the window only). The node is not open (including a repeat after the wipe) —
    NODE_NOT_OPEN; otherwise the wipe and the reply {}. The core keeps running (the exit is only by a signal)."""
    if not state.node_open():
        raise core_ipc.CoreError("NODE_NOT_OPEN")
    emergency_wipe(state)
    return {}


# command shutdown (window only, reply {}). The windowed build (Myrtana.exe, no
# console) cannot deliver CTRL_BREAK to the core, so the window asks the core itself: wipe the
# secrets (emergency_wipe, also when no node is open), then exit with code 0. The exit runs in a
# daemon thread after SHUTDOWN_EXIT_DELAY_S so that the reply {} is written to the pipe first.
SHUTDOWN_LOG = "core: shutdown requested by the window; wipe done, exiting"
SHUTDOWN_EXIT_DELAY_S = 0.3


def _shutdown_cmd(state, *, exit_fn=None, delay=SHUTDOWN_EXIT_DELAY_S):
    """Command shutdown: emergency_wipe(state), then exit_fn(EXIT_OK) (default
    os._exit) from a daemon thread after delay seconds. Reply {}. Never NODE_NOT_OPEN: the wipe
    is idempotent and the core exits in any case."""
    try:
        emergency_wipe(state)
    except Exception:  # noqa: BLE001
        pass
    try:
        err = sys.stderr
        if err is not None:
            print(SHUTDOWN_LOG, file=err, flush=True)
    except Exception:  # noqa: BLE001
        pass

    def later():
        time.sleep(delay)
        _flush_std()
        (exit_fn if exit_fn is not None else os._exit)(EXIT_OK)

    threading.Thread(target=later, name="core-shutdown", daemon=True).start()
    return {}


def _flush_std():
    for f in (sys.stdout, sys.stderr):
        try:
            if f is not None:
                f.flush()
        except Exception:  # noqa: BLE001
            pass


def on_emergency_signal(state, code=None, *, exit_fn=None):
    """The handler of the signal/termination event: emergency_wipe(state), then exit_fn(EXIT_OK)
    (by default os._exit — the process ends with code 0, even if the channel thread is busy).
    code (the event or signal code) is not used in the output. Tests pass their own exit_fn;
    if it returned — the result True. Raises no exceptions."""
    try:
        emergency_wipe(state)
    except Exception:  # noqa: BLE001
        pass
    _flush_std()
    (exit_fn if exit_fn is not None else os._exit)(EXIT_OK)
    return True


def console_ctrl_handler(state, ctrl_type, *, exit_fn=None):
    """The Windows HandlerRoutine (without ctypes, for tests): an event from EMERGENCY_CTRL_EVENTS —
    on_emergency_signal and True (the event is handled); otherwise — False (pass it on)."""
    if ctrl_type not in EMERGENCY_CTRL_EVENTS:
        return False
    try:
        on_emergency_signal(state, ctrl_type, exit_fn=exit_fn)
    except BaseException:  # noqa: BLE001
        pass
    return True


def install_emergency_handlers(state, *, exit_fn=None):
    """Registration of the emergency wipe handler. Windows — SetConsoleCtrlHandler (ctypes):
    CTRL_C, CTRL_BREAK, CTRL_CLOSE, CTRL_LOGOFF, CTRL_SHUTDOWN. Otherwise — signal.SIGINT and
    SIGTERM (if present; only from the main thread). The return (installed, uninstall): installed —
    a tuple of the names of the installed events/signals, uninstall() — removes the handlers. A registration
    failure does not stop the core from starting (installed is empty)."""
    if sys.platform == "win32":
        return _install_console_ctrl(state, exit_fn)
    return _install_posix_signals(state, exit_fn)


def _install_console_ctrl(state, exit_fn):
    try:
        import ctypes
        from ctypes import wintypes
        handler_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # its own instance: argtypes are local
        set_handler = k32.SetConsoleCtrlHandler
        set_handler.argtypes = (handler_type, wintypes.BOOL)
        set_handler.restype = wintypes.BOOL

        def routine(ctrl_type):
            return bool(console_ctrl_handler(state, int(ctrl_type), exit_fn=exit_fn))

        cb = handler_type(routine)   # the reference is held by the closure of uninstall (it is not collected by the GC)
        if not set_handler(cb, True):
            return (), lambda: None
    except Exception:  # noqa: BLE001
        return (), lambda: None

    def uninstall():
        try:
            set_handler(cb, False)
        except Exception:  # noqa: BLE001
            pass

    installed = ("CTRL_C_EVENT", "CTRL_BREAK_EVENT", "CTRL_CLOSE_EVENT",
                 "CTRL_LOGOFF_EVENT", "CTRL_SHUTDOWN_EVENT")
    return installed, uninstall


def _install_posix_signals(state, exit_fn):
    import signal
    previous = []
    for name in ("SIGINT", "SIGTERM"):
        signum = getattr(signal, name, None)
        if signum is None:
            continue
        try:
            old = signal.signal(
                signum, lambda s, _f: on_emergency_signal(state, s, exit_fn=exit_fn))
        except (ValueError, OSError):   # not the main thread, or the signal is not available
            continue
        previous.append((name, signum, old))

    def uninstall():
        for _name, signum, old in previous:
            try:
                signal.signal(signum, old)
            except (ValueError, OSError, TypeError):
                pass

    return tuple(name for name, _s, _o in previous), uninstall


def run(pipe_name, *, listener_factory=None, install_signals=None, exit_fn=None):
    """Listen on the channel until closing. The clients of the channel have the role window (the SID from MYRTANA_SIDS_WINDOW or
    the account of the process). listener_factory(name, role) — for tests (replacing the listener).
    The state of the core (the node, Tor) is one per run; on exit it is closed (Tor, then the node).
    at the start the emergency wipe handler is registered (install_emergency_handlers); install_signals=None — only
    with a real listener (listener_factory is not set), so that tests with a replacement do not catch the Ctrl+C of the test
    process. exit_fn — for tests (by default os._exit). On exit the handler is removed."""
    factory = listener_factory or local_ipc.open_listener
    state = CoreState()
    if install_signals is None:
        install_signals = listener_factory is None
    uninstall = None
    if install_signals:
        _installed, uninstall = install_emergency_handlers(state, exit_fn=exit_fn)
    try:
        try:
            listener = factory(pipe_name, local_ipc.ROLE_WINDOW)
            try:
                core_ipc.serve(listener, core_ipc.Dispatcher(handlers(state)))
            finally:
                listener.close()
        finally:
            state.close_all()
    finally:
        if uninstall is not None:
            uninstall()
    return EXIT_OK


def main(argv=None):
    parser = argparse.ArgumentParser(description="Myrtana core on top of crypto\\v2")
    parser.add_argument("--pipe", default=DEFAULT_PIPE,
                        help="local channel name (letters, digits, _ . -)")
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return EXIT_ARGS
    try:
        listener_max_connections()          # a settings error — at the start, before the channel
    except ConfigError as e:
        print("core: %s" % e, file=sys.stderr)
        return EXIT_ARGS
    try:
        return run(args.pipe)
    except KeyboardInterrupt:
        return EXIT_OK
    except local_ipc.LocalIPCError as e:
        print("core: %s" % e, file=sys.stderr)
        return EXIT_INTERNAL


if __name__ == "__main__":
    sys.exit(main())
