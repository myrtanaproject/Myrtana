"""The conversation screen: contacts, the chat, sending, introduction requests.

Pure functions (without tkinter, tested without a screen):
    normalize_contact_ik(text)          -> 64 hex in lower case or None
    short_ik(ik_hex)                    -> "abcdef01…89abcdef" (the shortened IK)
    contact_label(entry)                -> the name of the contact or the shortened IK
    format_ts(ts_ms)                    -> "DD.MM.YYYY HH:MM" (local time) or "—"
    direction_text(direction), status_text(status)
    message_line(msg)                   -> a line of the list of messages (without the message text)
    unread_text()                       -> "—" (the core has no read flag)
    error_text(code), exc_error_text(exc), send_status_text(status)
    utf8_len(text), validate_send_text(text) -> (ok, error text)
    parse_messages_reply(reply)         -> the list of messages (dict) from new to old
    merge_messages(old, new)            -> the union without repeats, from new to old
    next_before_ts(messages)            -> before_ts for loading earlier ones, or None
    load_contact_summary(client, entry) -> the summary of the contact (time of the last, error)
    load_contacts(client, entries)      -> summaries for the list of contacts
    load_messages(client, ik, before_ts=None, limit=100) -> (ok, messages | error text)
    get_message_text(client, ik, msg_id) -> (ok, message text | error text)
    do_send(client, ik, text)           -> (ok, text for the screen, status, msg_id)
    load_contacts_from_core(client)     -> (ok, [{"ik", "name"}] | error text) — contacts_list
    requests_list()                     -> [] (the core has no command for introduction requests)
 ("Add contact", the existing core commands card_import_prepare / card_import_confirm):
    card_error_text(exc)                -> English text by the core error code (no exception text)
    validate_contact_name(name)         -> (ok, error text); 1..NAME_MAX_CHARS characters
    check_card(client, card_text)       -> (ok, {"token", "safety_number"} | error text)
    confirm_card(client, token, name)   -> (ok, text, keep_token); no token — refused, no call
 (the conversation view; the existing core commands messages_list / message_get / send):
    bubble_side(direction)              -> "right" (own, OUT) or "left" (incoming, IN)
    chronological(messages)             -> the messages oldest first (time order, top to bottom)
    layout_bubbles(messages, texts)     -> render items {"msg_id", "side", "own", "text",
                                           "has_text", "time", "status", "show_status"}
    meta_text(item)                     -> the caption under a bubble: "date time" or
                                           "date time · Sent|Delivered" (own messages only)
    message_parts(item)                 -> the order of parts: incoming ["bubble", "nickname", "meta"],
                                           own ["bubble", "meta"] (used by ChatScreen._render)
    fetch_message_texts(client, ik, messages, texts) -> the first error text or None
    scroll_fraction(anchor_px, offset_px, total_px) -> the yview fraction (keeps the position)
 fix (incoming messages while the chat window is open; polling every CHAT_POLL_MS):
    next_new_ids(messages, cached_ids)  -> the msg_ids that still need message_get (no text yet)
    should_auto_scroll(view_fraction_bottom) -> True when the view was at the bottom
    poll_error_once(last_error, new_error) -> (the text to show or None, the new last error)

The client is an object with the method call(name, **kwargs) -> dict (like core_client.CoreClient); a core
error is an exception with the attribute code (core_ipc.CoreError). SharedClient is a wrapper with a lock: one
connection to the core for all screens; a long send goes in a separate thread, and the short requests of the screen
during the sending do not wait for the lock, but get the code BUSY.

The screens on tkinter — ContactsScreen, CoreContactsScreen, ChatScreen, RequestsScreen,
AddContactDialog; tkinter is imported only inside them, so the module is imported without a display.

Deviations from the statement (limitations of the core):
  * "unread" — the core has no read flag; "—" is shown with a note;
  * the list of contacts — the core command contacts_list:
    CoreContactsScreen; ContactsScreen with an explicit list (the launcher — --contact)
    remains a fallback;
  * introduction requests — the core has no command for requests; the screen shows "no requests".

Security: the text of the messages, the names and the IKs of the contacts are not logged, not printed and
do not get into the exception texts. The text during the length check is encoded into a bytearray and erased.
A residual risk: str (the reply of message_get, the input field) is immutable and is not erased; the Tk widgets
hold the text in the memory of Tcl until it is cleared or the window is closed (the screen clears them when the message changes,
after sending and on closing).
"""

import re
import threading
import time

# ------------------------------------------------------------------ constants

SCREEN_MAX_TEXT_BYTES = 4096        # the limit of the screen (UTF-8)
# The limit of the core: core_entry.SEND_MAX_TEXT_BYTES (the longest envelope IS_EPOCH_INIT). The core
# rejects a longer text with the code BAD_ARG; the screen does not get around it, but shows a clear text.
# core_entry is not imported here (it pulls in Tor, the store and cryptography).
CORE_SEND_MAX_TEXT_BYTES = 3556
MESSAGES_PAGE = 100                 # the last 100 messages (storage.MESSAGES_LIST_MAX)
# fix: messages_list poll period while a chat window is open.
CHAT_POLL_MS = 5000                 # poll interval, 5 s
# yview()[1] at or above 1 - this value counts as "at the bottom" (auto-scroll on new messages).
AUTO_SCROLL_EPS = 0.001

DIR_IN = "IN"
DIR_OUT = "OUT"
STATUS_RECEIVED = "RECEIVED"
STATUS_SENT = "SENT"
STATUS_DELIVERED = "DELIVERED"
_VALID_STATUS = {DIR_IN: (STATUS_RECEIVED,), DIR_OUT: (STATUS_SENT, STATUS_DELIVERED)}

SEND_STATUSES = ("SENT", "QUEUED_NO_KEYS", "QUEUED_TERMINAL", "NETWORK_FAILURE")

_HEX_IK = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_MSG_ID = re.compile(r"^[0-9a-fA-F]{32}$")

# ------------------------------------------------------------------ texts of the screens

CONTACTS_TITLE = "Contacts"
COL_CONTACT = "Contact"
COL_LAST = "Last message"
COL_UNREAD = "Unread"
NO_VALUE = "—"
UNREAD_NOTE = "Unread: \"—\" means the core has no read status."
CONTACTS_SOURCE_NOTE = ("Showing the contacts given at startup (--contact IK), "
                        "not the core address book.")
CONTACTS_EMPTY = "No contacts given. Use --contact <IK, 64 hex> at startup."
CONTACTS_CORE_NOTE = "Contacts are from the node address book (core command contacts_list)."
CONTACTS_CORE_EMPTY = "The address book is empty. Add a contact using its card."
OPEN_CHAT_BUTTON = "Open chat"
REFRESH_BUTTON = "Refresh"
REQUESTS_BUTTON = "Contact requests"
CONTACTS_LOADED = "List updated."

CHAT_TITLE = "Chat"
OLDER_BUTTON = "Load older (scroll up)"
SEND_BUTTON = "Send"
SEND_BUSY = "Sending… Please wait."
NO_OLDER = "No older messages."
NO_MESSAGES = "No messages."
SELECT_HINT = "Select a message to see its text."
BYTES_COUNTER = "%d / %d bytes"
# conversation view.
TEXT_UNAVAILABLE = "[Text unavailable]"
META_SEP = " · "
SIDE_OWN = "right"
SIDE_PEER = "left"

REQUESTS_TITLE = "Contact requests"
REQUESTS_EMPTY = "No requests."
REQUESTS_NOTE = ("The core has no contact request command yet, so no data is requested "
                 "or invented. Each request will be confirmed manually once the command "
                 "exists.")

ERR_TEXT_EMPTY = "Enter the message text."
ERR_TEXT_TOO_LONG = "The message is longer than %d UTF-8 bytes (now %d)."
ERR_TEXT_ENCODING = "The text contains invalid characters."
ERR_CORE_TOO_LONG = ("The core accepts messages up to %d UTF-8 bytes (now %d). "
                     "Shorten the text; it is kept in the field.")
ERR_BAD_REPLY = "The core returned an invalid reply."
ERR_SEND_BAD_REPLY = ("The core returned an invalid reply to send. The text is kept in the "
                      "field; check the message list before retrying.")
ERR_NO_CONTACT = "No contact selected."
ERR_UNKNOWN = "Unknown core error."
ERR_EXCHANGE = "Communication with the core failed."

_ERROR_TEXTS = {
    "NOT_IN_CONTACTS": "The contact is not in the address book. Add it using its card.",
    "NODE_NOT_OPEN": "The node is closed. Open the node and try again.",
    "NOT_FOUND": "Message not found.",
    "STORAGE_ERROR": "Storage error: the record is damaged or unavailable.",
    "BAD_ARG": "Invalid request data.",
    "FORBIDDEN_ROLE": "This command is available only to the Myrtana window.",
    "TOR_START_FAILED": "Could not start Tor. The node is closed.",
    "QUEUE_FULL": "The send queue is full.",
    "NODE_BUSY": "The node is busy. Try again later.",
    "BUSY": "Sending in progress. Try again when it finishes.",
    "NOT_CONNECTED": "No connection to the core.",
    "INTERNAL": "Internal core error.",
    # open_node (the launcher, the key --open)
    "WRONG_PASSWORD": "Wrong password.",
    "BAD_PASSWORD": "Wrong password.",
    "NO_STORE_FILE": "Node store not found.",
    "NODE_ALREADY_OPEN": "The node is already open.",
    "NODE_NEEDS_MNEMONIC": "Sign-in with the recovery phrase is required.",
}

# "Add contact" dialog (Chat tab). The card text and the token are never logged and
# never put into error texts or exception texts.
NAME_MAX_CHARS = 64                 # storage: display name 1..64 characters
_HEX_TOKEN = re.compile(r"^[0-9a-fA-F]{32}$")

ADD_CONTACT_BUTTON = "Add contact"
ADD_CONTACT_TITLE = "Add contact"
CARD_LABEL = "Contact card (paste it here):"
CHECK_CARD_BUTTON = "Check card"
SAFETY_LABEL = "Safety number (compare it with your contact):"
NAME_LABEL = "Name"
CONFIRM_BUTTON = "Confirm"
CANCEL_BUTTON = "Cancel"
MSG_OPEN_NODE_FIRST = "Open a node first."
MSG_CARD_CHECKED = ("Compare the safety number with your contact, enter a name and press "
                    "Confirm.")
MSG_CONTACT_ADDED = "Contact added."
ERR_CARD_EMPTY = "Paste the contact card."
ERR_CARD_NOT_RECOGNIZED = "Card not recognized"
ERR_CONTACT_EXISTS = "Contact already exists"
ERR_CHECK_AGAIN = "Check the card again"
ERR_NO_TOKEN = "Check the card first."
ERR_NAME_LENGTH = "The name must be 1 to %d characters." % NAME_MAX_CHARS
ERR_OWN_CARD = "This is your own card."
ERR_IMPORT_QUEUE_FULL = "Too many cards are being checked. Try again later."

_CARD_ERROR_TEXTS = {
    "BAD_ARG": ERR_CARD_NOT_RECOGNIZED,
    "NODE_NOT_OPEN": MSG_OPEN_NODE_FIRST,
    "CONTACT_EXISTS": ERR_CONTACT_EXISTS,
    "PIN_MISMATCH": ERR_CONTACT_EXISTS,      # the address is in the book with another key
    "TOKEN_EXPIRED": ERR_CHECK_AGAIN,
    "OWN_CARD": ERR_OWN_CARD,
    "QUEUE_FULL": ERR_IMPORT_QUEUE_FULL,
}

_SEND_STATUS_TEXTS = {
    "SENT": "Sent.",
    "QUEUED_NO_KEYS": "Queued: waiting for the contact's keys. It will be sent automatically.",
    "QUEUED_TERMINAL": "Queued: the contact is in a terminal state; a manual action is needed.",
    "NETWORK_FAILURE": "Queued: no connection to the contact; will retry later.",
}

_DIRECTION_TEXTS = {DIR_IN: "←", DIR_OUT: "→"}
_STATUS_TEXTS = {
    STATUS_RECEIVED: "Received",
    STATUS_SENT: "Sent",
    STATUS_DELIVERED: "Delivered",
}


class ChatReplyError(ValueError):
    """The reply of the core is of another kind. The text is fixed, without the content of the reply."""

    def __init__(self):
        super().__init__(ERR_BAD_REPLY)


class CoreBusy(Exception):
    """The connection is busy with sending (SharedClient.nowait). The code BUSY, as for CoreError."""
    code = "BUSY"

    def __init__(self):
        super().__init__("BUSY")


# ------------------------------------------------------------------ the client with a lock

class SharedClient:
    """One connection to the core for all screens: call — under the lock (it waits), nowait() — an object whose
    call does not wait for the lock and, when the connection is busy, raises CoreBusy."""

    def __init__(self, client):
        self._client = client
        self._lock = threading.Lock()

    def call(self, name, **kwargs):
        with self._lock:
            return self._client.call(name, **kwargs)

    def nowait(self):
        return _NoWait(self)


class _NoWait:
    def __init__(self, shared):
        self._shared = shared

    def call(self, name, **kwargs):
        lock = self._shared._lock
        if not lock.acquire(blocking=False):
            raise CoreBusy()
        try:
            return self._shared._client.call(name, **kwargs)
        finally:
            lock.release()


# ------------------------------------------------------------------ pure functions

def normalize_contact_ik(text):
    """The IK of a contact: 64 hex -> lower case; otherwise None (the value is not printed)."""
    if not isinstance(text, str):
        return None
    text = text.strip()
    if not _HEX_IK.match(text):
        return None
    return text.lower()


def short_ik(ik_hex):
    """The shortened IK for the screen: the first 8 and the last 8 hex characters. A wrong IK — "—"."""
    ik = normalize_contact_ik(ik_hex)
    if ik is None:
        return NO_VALUE
    return ik[:8] + "…" + ik[-8:]


def contact_label(entry):
    """entry — a dict {"ik": hex, "name": str | None} or an IK string. The name (if not empty) or
    the shortened IK. Only for the widget of the screen; it is not written to the log."""
    if isinstance(entry, str):
        return short_ik(entry)
    if not isinstance(entry, dict):
        return NO_VALUE
    name = entry.get("name")
    if isinstance(name, str) and name.strip():
        return name.strip()
    return short_ik(entry.get("ik"))


def format_ts(ts_ms):
    """ts_ms (ms since the epoch) -> "DD.MM.YYYY HH:MM" of the local time; missing/wrong — "—"."""
    if type(ts_ms) is not int or ts_ms < 0:
        return NO_VALUE
    try:
        return time.strftime("%d.%m.%Y %H:%M", time.localtime(ts_ms // 1000))
    except (OverflowError, OSError, ValueError):
        return NO_VALUE


def direction_text(direction):
    return _DIRECTION_TEXTS.get(direction, "?")


def status_text(status):
    return _STATUS_TEXTS.get(status, NO_VALUE)


def unread_text():
    """The core has no "read" flag — the number of unread messages is not computed."""
    return NO_VALUE


def message_line(msg):
    """A line of the list of messages: time, direction, status. The text of the message is not in it."""
    return "%s  %s %s" % (format_ts(msg.get("ts_ms")), direction_text(msg.get("direction")),
                          status_text(msg.get("status")))


def error_text(code):
    """A clear text by the code of the core error; an unknown code — a common text (the code is not printed)."""
    if isinstance(code, str) and code in _ERROR_TEXTS:
        return _ERROR_TEXTS[code]
    return ERR_UNKNOWN


def exc_error_text(exc):
    """The text by the exception: the core code — error_text; a channel failure — "no connection"; other —
    a common text. The text of the exception is not used."""
    code = getattr(exc, "code", None)
    if isinstance(code, str):
        return error_text(code)
    if type(exc).__name__ == "LocalIPCError":
        return error_text("NOT_CONNECTED")
    return ERR_EXCHANGE


def send_status_text(status):
    """The text by the status of the reply of send; an unknown one — None."""
    return _SEND_STATUS_TEXTS.get(status) if isinstance(status, str) else None


def _wipe(buf):
    for i in range(len(buf)):
        buf[i] = 0


def utf8_len(text):
    """The length of the text in bytes of UTF-8 (through a bytearray, erased). Not encodable — None."""
    if not isinstance(text, str):
        return None
    try:
        buf = bytearray(text.encode("utf-8"))
    except UnicodeEncodeError:
        return None
    try:
        return len(buf)
    finally:
        _wipe(buf)


def strip_trailing_blank(text):
    """Text without trailing whitespace and newlines; inner newlines and leading
    text stay. Used before sending and for the bubble text. A non-str value is returned as is."""
    if not isinstance(text, str):
        return text
    return text.rstrip()


def validate_send_text(text):
    """A check of the text on the screen: non-empty (not only spaces), encodable in UTF-8, not longer than
    SCREEN_MAX_TEXT_BYTES. (True, "") or (False, the error text). The limit of the core
    (CORE_SEND_MAX_TEXT_BYTES) is checked by the core — the screen shows its refusal."""
    if not isinstance(text, str) or not text.strip():
        return False, ERR_TEXT_EMPTY
    n = utf8_len(text)
    if n is None:
        return False, ERR_TEXT_ENCODING
    if n > SCREEN_MAX_TEXT_BYTES:
        return False, ERR_TEXT_TOO_LONG % (SCREEN_MAX_TEXT_BYTES, n)
    return True, ""


def _parse_message(item):
    if not isinstance(item, dict):
        raise ChatReplyError()
    msg_id = item.get("msg_id")
    direction = item.get("direction")
    status = item.get("status")
    ts_ms = item.get("ts_ms")
    if (not isinstance(msg_id, str) or not _HEX_MSG_ID.match(msg_id)
            or direction not in _VALID_STATUS or status not in _VALID_STATUS[direction]
            or type(ts_ms) is not int or ts_ms < 0):
        raise ChatReplyError()
    return {"msg_id": msg_id.lower(), "direction": direction, "status": status, "ts_ms": ts_ms}


def parse_messages_reply(reply):
    """The reply of messages_list -> the list of {"msg_id", "direction", "status", "ts_ms"} (the order of the core:
    from new to old). A wrong kind — ChatReplyError."""
    if not isinstance(reply, dict) or not isinstance(reply.get("messages"), list):
        raise ChatReplyError()
    return [_parse_message(m) for m in reply["messages"]]


def merge_messages(old, new):
    """Merge the lists without repeats of msg_id (the new data replace the old ones — the status could have
    changed SENT -> DELIVERED). The result is from new to old."""
    by_id = {}
    for m in list(old) + list(new):
        by_id[m["msg_id"]] = m
    return sorted(by_id.values(), key=lambda m: (m["ts_ms"], m["msg_id"]), reverse=True)


def next_before_ts(messages):
    """before_ts for loading earlier ones: the ts_ms of the oldest one shown; empty — None.
    The core returns only ts_ms < before_ts: messages with the same ts_ms that did not fit into the page
    are not loaded this way (a limitation of the command messages_list)."""
    ts = [m["ts_ms"] for m in messages]
    return min(ts) if ts else None


def load_contact_summary(client, entry):
    """The summary of a contact through messages_list(contact, limit=1) — without the text.
    {"ik", "label", "last_ts", "last_text", "unread", "error"}; error — the text or None."""
    ik = normalize_contact_ik(entry if isinstance(entry, str) else
                              (entry.get("ik") if isinstance(entry, dict) else None))
    summary = {"ik": ik, "label": contact_label(entry), "last_ts": None,
               "last_text": NO_VALUE, "unread": unread_text(), "error": None}
    if ik is None:
        summary["error"] = error_text("BAD_ARG")
        return summary
    try:
        msgs = parse_messages_reply(client.call("messages_list", contact=ik, limit=1))
    except ChatReplyError:
        summary["error"] = ERR_BAD_REPLY
        return summary
    except Exception as e:  # noqa: BLE001 — only the text by the code
        summary["error"] = exc_error_text(e)
        return summary
    if msgs:
        summary["last_ts"] = msgs[0]["ts_ms"]
        summary["last_text"] = format_ts(msgs[0]["ts_ms"])
    return summary


def load_contacts(client, entries):
    """The summaries for the list of contacts (the order is kept)."""
    return [load_contact_summary(client, e) for e in entries]


def load_messages(client, contact_ik, before_ts=None, limit=MESSAGES_PAGE):
    """messages_list(contact, limit, before_ts) -> (True, messages from new to old) or
    (False, the error text)."""
    ik = normalize_contact_ik(contact_ik)
    if ik is None:
        return False, ERR_NO_CONTACT
    kwargs = {"contact": ik, "limit": limit}
    if before_ts is not None:
        kwargs["before_ts"] = before_ts
    try:
        return True, parse_messages_reply(client.call("messages_list", **kwargs))
    except ChatReplyError:
        return False, ERR_BAD_REPLY
    except Exception as e:  # noqa: BLE001
        return False, exc_error_text(e)


def get_message_text(client, contact_ik, msg_id):
    """message_get(contact, msg_id) -> (True, the message text) or (False, the error text).
    The text is taken from the reply (pop); the reply is not stored."""
    ik = normalize_contact_ik(contact_ik)
    if ik is None:
        return False, ERR_NO_CONTACT
    if not isinstance(msg_id, str) or not _HEX_MSG_ID.match(msg_id):
        return False, error_text("BAD_ARG")
    try:
        reply = client.call("message_get", contact=ik, msg_id=msg_id)
    except Exception as e:  # noqa: BLE001
        return False, exc_error_text(e)
    if not isinstance(reply, dict):
        return False, ERR_BAD_REPLY
    text = reply.pop("text", None)
    reply.clear()
    if not isinstance(text, str):
        return False, ERR_BAD_REPLY
    return True, text


# ------------------------------------------------------------------ conversation view

def bubble_side(direction):
    """Own messages (OUT) on the right, incoming (IN) and anything else on the left."""
    return SIDE_OWN if direction == DIR_OUT else SIDE_PEER


def _time_key(m):
    ts = m.get("ts_ms")
    mid = m.get("msg_id")
    return (ts if type(ts) is int else 0, mid if isinstance(mid, str) else "")


def chronological(messages):
    """Messages in time order, oldest first (ties by msg_id, as merge_messages)."""
    return sorted(messages, key=_time_key)


def layout_bubbles(messages, texts=None):
    """Render items for the conversation view, oldest first (top to bottom).
    texts — {msg_id: text} from message_get; a missing text gives TEXT_UNAVAILABLE and
    has_text=False. Status (core value shown as status_text: "Sent" / "Delivered") is set for
    EVERY own message; incoming messages have no status. No display needed."""
    texts = texts if isinstance(texts, dict) else {}
    items = []
    for m in chronological(messages):
        own = m.get("direction") == DIR_OUT
        status = m.get("status")
        show = own and status in _VALID_STATUS[DIR_OUT]
        text = texts.get(m.get("msg_id"))
        has_text = isinstance(text, str)
        items.append({
            "msg_id": m.get("msg_id"),
            "side": bubble_side(m.get("direction")),
            "own": own,
            "text": text if has_text else TEXT_UNAVAILABLE,
            "has_text": has_text,
            "time": format_ts(m.get("ts_ms")),
            "status": status_text(status) if show else "",
            "show_status": show,
        })
    return items


def meta_text(item):
    """Small caption under a bubble: date and time, then the status for own messages."""
    if item.get("show_status") and item.get("status"):
        return item.get("time", NO_VALUE) + META_SEP + item["status"]
    return item.get("time", NO_VALUE)


PART_BUBBLE = "bubble"
PART_NICKNAME = "nickname"
PART_META = "meta"


def message_parts(item):
    """Ordered part names of one rendered item (from layout_bubbles), top to bottom:
    incoming -> ["bubble", "nickname", "meta"]; own -> ["bubble", "meta"]. "meta" is the
    date/time caption (plus the status for own messages, see meta_text). No display needed;
    ChatScreen._render inserts the parts in this order; for incoming, "nickname" and "meta"
    are rendered on one line as "<nickname> · <date and time>"."""
    own = bool(item.get("own")) if isinstance(item, dict) else False
    if own:
        return [PART_BUBBLE, PART_META]
    return [PART_BUBBLE, PART_NICKNAME, PART_META]


def sender_caption(contact_display_name, short_address):
    """Small caption under an incoming bubble, before the date line:
    the contact's display name as in the contact list; empty/whitespace name -> the short contact address (never
    the full one). Screen only; never logged or put into error texts."""
    if isinstance(contact_display_name, str) and contact_display_name.strip():
        return contact_display_name.strip()
    return short_address if isinstance(short_address, str) and short_address else NO_VALUE


# Captions (time, nickname, status) are one size smaller than TkSmallCaptionFont.
CAPTION_FONT_BASE = "TkSmallCaptionFont"
CAPTION_FONT_MIN_PT = 6


def smaller_font_size(size):
    """Tk font size one step smaller: points (>0) -1, not below CAPTION_FONT_MIN_PT;
    pixels (<0) one pixel smaller; 0/invalid -> CAPTION_FONT_MIN_PT + 1."""
    if type(size) is not int or size == 0:
        return CAPTION_FONT_MIN_PT + 1
    if size > 0:
        return max(CAPTION_FONT_MIN_PT, size - 1)
    return min(-CAPTION_FONT_MIN_PT, size + 1)


# Errors after which further message_get calls in the same pass are pointless.
_FETCH_STOP_CODES = ("BUSY", "NODE_NOT_OPEN", "NOT_CONNECTED", "FORBIDDEN_ROLE")


def fetch_message_texts(client, contact_ik, messages, texts):
    """message_get for each message whose msg_id is not yet in texts (dict, updated in place).
    Returns the first error text (by core error code only, never message text) or None.
    A failed message is not cached, so the next render retries it. Stops on errors that would
    repeat for every message (busy connection, closed node, no core)."""
    stop = {error_text(c) for c in _FETCH_STOP_CODES} | {ERR_EXCHANGE}
    error = None
    for m in messages:
        mid = m.get("msg_id")
        if not isinstance(mid, str) or mid in texts:
            continue
        ok, data = get_message_text(client, contact_ik, mid)
        if ok:
            texts[mid] = data
        else:
            if error is None:
                error = data
            if data in stop:
                break
        del data
    return error


def scroll_fraction(anchor_px, offset_px, total_px):
    """yview fraction that puts the view top offset_px below the anchor (the message that was
    the first one before "Load older"), so already shown messages do not move. Clamped 0..1."""
    if not isinstance(total_px, (int, float)) or total_px <= 0:
        return 0.0
    frac = (anchor_px + offset_px) / float(total_px)
    return min(1.0, max(0.0, frac))


def next_new_ids(messages, cached_ids):
    """msg_ids (in the given order, no repeats) of messages whose text is not cached yet, i.e.
    the ones that need message_get. cached_ids — dict / set / list of msg_ids. No core call."""
    cached = set(cached_ids) if cached_ids is not None else set()
    out = []
    for m in messages:
        mid = m.get("msg_id") if isinstance(m, dict) else None
        if isinstance(mid, str) and mid not in cached and mid not in out:
            out.append(mid)
    return out


def should_auto_scroll(view_fraction_bottom):
    """True when the view bottom (Text.yview()[1]) is at the end, so new messages may scroll
    the view down; False when the user is reading older messages or the value is invalid."""
    if isinstance(view_fraction_bottom, bool) or not isinstance(view_fraction_bottom,
                                                                (int, float)):
        return False
    return view_fraction_bottom >= 1.0 - AUTO_SCROLL_EPS


def poll_error_once(last_error, new_error):
    """Status update for a poll tick: (text to show or None, new last error). An error is shown
    once until it changes; None means no status change. new_error=None (poll OK) clears it."""
    if new_error is None:
        return None, None
    if new_error == last_error:
        return None, last_error
    return new_error, new_error


def do_send(client, contact_ik, text):
    """Check the text and call send(contact, text). Returns (ok, the text for the screen, status,
    msg_id): ok=True — the core accepted the message (SENT or queued), the field can be cleared;
    ok=False — an error, the text in the field is kept. The text of the message is not part of the reply of the function."""
    ik = normalize_contact_ik(contact_ik)
    if ik is None:
        return False, ERR_NO_CONTACT, None, None
    text = strip_trailing_blank(text)          # no trailing blank lines are sent
    ok, err = validate_send_text(text)
    if not ok:
        return False, err, None, None
    try:
        reply = client.call("send", contact=ik, text=text)
    except Exception as e:  # noqa: BLE001 — only the text by the code
        code = getattr(e, "code", None)
        if code == "BAD_ARG":
            n = utf8_len(text)
            if n is not None and n > CORE_SEND_MAX_TEXT_BYTES:
                return False, ERR_CORE_TOO_LONG % (CORE_SEND_MAX_TEXT_BYTES, n), None, None
        return False, exc_error_text(e), None, None
    if not isinstance(reply, dict):
        return False, ERR_SEND_BAD_REPLY, None, None
    status = reply.get("status")
    msg_id = reply.get("msg_id")
    message = send_status_text(status)
    if message is None or not isinstance(msg_id, str) or not _HEX_MSG_ID.match(msg_id):
        return False, ERR_SEND_BAD_REPLY, None, None
    return True, message, status, msg_id.lower()


def _parse_contact(item):
    if not isinstance(item, dict):
        raise ChatReplyError()
    ik = item.get("ik")
    name = item.get("name")
    added = item.get("added_at_ms")
    if (not isinstance(ik, str) or not _HEX_IK.match(ik) or not isinstance(name, str)
            or type(added) is not int or added < 0):
        raise ChatReplyError()
    return {"ik": ik.lower(), "name": name}


def load_contacts_from_core(client):
    """contacts_list of the core -> (True, [{"ik": 64 hex, "name": str}, ...] in the order of the core) or
    (False, the error text). A wrong kind of the reply (including a repeated IK) — ERR_BAD_REPLY without
    the content of the reply; a core error — the text by the code (exc_error_text)."""
    try:
        reply = client.call("contacts_list")
    except Exception as e:  # noqa: BLE001 — only the text by the code
        return False, exc_error_text(e)
    try:
        if not isinstance(reply, dict) or not isinstance(reply.get("contacts"), list):
            raise ChatReplyError()
        entries = [_parse_contact(c) for c in reply["contacts"]]
        if len({e["ik"] for e in entries}) != len(entries):
            raise ChatReplyError()
    except ChatReplyError:
        return False, ERR_BAD_REPLY
    return True, entries


def requests_list():
    """Introduction requests: the core has no command — the list is always empty; no data is invented."""
    return []


# ------------------------------------------------------------------ add contact

def card_error_text(exc):
    """English text for a card_import_prepare / card_import_confirm failure, by core error code
    only (the exception text is never used, so no card text or token can leak into it)."""
    code = getattr(exc, "code", None)
    if isinstance(code, str) and code in _CARD_ERROR_TEXTS:
        return _CARD_ERROR_TEXTS[code]
    return exc_error_text(exc)


def validate_contact_name(name):
    """(True, "") or (False, ERR_NAME_LENGTH): 1..NAME_MAX_CHARS characters after strip."""
    if not isinstance(name, str):
        return False, ERR_NAME_LENGTH
    name = name.strip()
    if not 1 <= len(name) <= NAME_MAX_CHARS:
        return False, ERR_NAME_LENGTH
    return True, ""


def check_card(client, card_text):
    """card_import_prepare(card=...) -> (True, {"token": 32 hex, "safety_number": str}) or
    (False, error text). An empty card is refused without a core call. Nothing is written to
    the address book by this step."""
    if not isinstance(card_text, str) or not card_text.strip():
        return False, ERR_CARD_EMPTY
    try:
        reply = client.call("card_import_prepare", card=card_text.strip())
    except Exception as e:  # noqa: BLE001 — text by code only
        return False, card_error_text(e)
    if not isinstance(reply, dict):
        return False, ERR_BAD_REPLY
    token = reply.get("token")
    shown = reply.get("safety_number")
    reply.clear()
    if (not isinstance(token, str) or not _HEX_TOKEN.match(token)
            or not isinstance(shown, str) or not shown.strip()):
        return False, ERR_BAD_REPLY
    return True, {"token": token, "safety_number": shown}


def confirm_card(client, token, name):
    """card_import_confirm(token, display_name) -> (ok, text, keep_token).
    No token — (False, ERR_NO_TOKEN, False) without a core call; invalid name —
    (False, ERR_NAME_LENGTH, True) without a call. The core removes the token on any outcome
    except NODE_NOT_OPEN, so keep_token is True only then (and for a name error)."""
    if not isinstance(token, str) or not _HEX_TOKEN.match(token):
        return False, ERR_NO_TOKEN, False
    ok, err = validate_contact_name(name)
    if not ok:
        return False, err, True
    try:
        reply = client.call("card_import_confirm", token=token, display_name=name.strip())
    except Exception as e:  # noqa: BLE001 — text by code only
        return False, card_error_text(e), getattr(e, "code", None) == "NODE_NOT_OPEN"
    if not isinstance(reply, dict) or reply.get("added") is not True:
        return False, ERR_BAD_REPLY, False
    return True, MSG_CONTACT_ADDED, False


# ------------------------------------------------------------------ screens (tkinter)

def _new_window(master):
    import tkinter as tk
    return tk.Toplevel(master) if master is not None else tk.Tk()


def _set_readonly_text(widget, text):
    widget.config(state="normal")
    widget.delete("1.0", "end")
    if text:
        widget.insert("1.0", text)
    widget.config(state="disabled")


class ContactsScreen:
    """The list of contacts: the name (or the shortened IK), the time of the last message, "unread"
    (always "—": there is no read flag in the core). A double click or "Open chat" — ChatScreen.
    entries — an explicit list of contacts ({"ik", "name"} or IK strings): the core has no list command.
    client — SharedClient (or an object with call; then it is wrapped)."""

    SOURCE_NOTE = CONTACTS_SOURCE_NOTE   # a note about the source of the list (a subclass replaces it)

    def __init__(self, master, client, entries, on_close=None, embed=False):
        self._master = master
        self._client = client if isinstance(client, SharedClient) else SharedClient(client)
        self._entries = list(entries)
        self._on_close = on_close
        # embed=True — the screen is built in a frame inside master (a notebook tab
        # of tools\myrtana_app.py) instead of its own window; chats still open as windows.
        self._embed = bool(embed)
        self._win = self._tree = self._status = None
        self._summaries = []
        self._chats = []

    def show(self):
        import tkinter as tk
        from tkinter import ttk
        if self._embed:
            win = tk.Frame(self._master)
            win.pack(fill="both", expand=True)
        else:
            win = _new_window(self._master)
            win.title(CONTACTS_TITLE)
            win.protocol("WM_DELETE_WINDOW", self.close)
        self._win = win
        tree = ttk.Treeview(win, columns=("last", "unread"), height=12, selectmode="browse")
        tree.heading("#0", text=COL_CONTACT)
        tree.heading("last", text=COL_LAST)
        tree.heading("unread", text=COL_UNREAD)
        tree.column("#0", width=220)
        tree.column("last", width=150)
        tree.column("unread", width=110, anchor="center")
        tree.pack(padx=12, pady=(12, 4), fill="both", expand=True)
        tree.bind("<Double-1>", lambda _e: self.open_selected())
        self._tree = tree
        tk.Label(win, text=UNREAD_NOTE, justify="left").pack(padx=12, anchor="w")
        tk.Label(win, text=self.SOURCE_NOTE, wraplength=480,
                 justify="left").pack(padx=12, anchor="w")
        bar = tk.Frame(win)
        bar.pack(padx=12, pady=8, anchor="w")
        tk.Button(bar, text=OPEN_CHAT_BUTTON, command=self.open_selected).pack(side="left")
        self._add_buttons(bar)
        tk.Button(bar, text=REFRESH_BUTTON, command=self.refresh).pack(side="left", padx=6)
        tk.Button(bar, text=REQUESTS_BUTTON, command=self.open_requests).pack(side="left")
        self._status = tk.Label(win, text="", wraplength=480, justify="left")
        self._status.pack(padx=12, pady=(0, 12), anchor="w")
        self.refresh()
        return win

    def _add_buttons(self, bar):
        """hook for extra buttons right after "Open chat" (none here)."""

    def refresh(self):
        if self._tree is None:
            return
        self._tree.delete(*self._tree.get_children())
        if not self._entries:
            self._summaries = []
            self._status.config(text=CONTACTS_EMPTY)
            return
        try:
            self._summaries = load_contacts(self._client.nowait(), self._entries)
        except Exception as e:  # noqa: BLE001
            self._status.config(text=exc_error_text(e))
            return
        errors = []
        for i, s in enumerate(self._summaries):
            self._tree.insert("", "end", iid=str(i), text=s["label"],
                              values=(s["last_text"], s["unread"]))
            if s["error"] and s["error"] not in errors:
                errors.append(s["error"])
        self._status.config(text=" ".join(errors) if errors else CONTACTS_LOADED)

    def open_selected(self):
        sel = self._tree.selection() if self._tree is not None else ()
        if not sel:
            self._status.config(text=ERR_NO_CONTACT)
            return
        s = self._summaries[int(sel[0])]
        if s["ik"] is None:
            self._status.config(text=error_text("BAD_ARG"))
            return
        chat = ChatScreen(self._win, self._client, s["ik"], s["label"],
                          on_close=self._forget_chat,
                          node_open=getattr(self, "_node_open", None))
        self._chats.append(chat)
        chat.show()

    def _forget_chat(self, chat=None):
        self._chats = [c for c in self._chats if c is not chat and c.is_open()]

    def open_requests(self):
        RequestsScreen(self._win).show()

    def close(self):
        for chat in list(self._chats):
            chat.close()
        self._chats = []
        win, self._win = self._win, None
        self._tree = None
        if win is not None:
            try:
                win.destroy()
            except Exception:  # noqa: BLE001
                pass
        cb, self._on_close = self._on_close, None
        if cb is not None:
            cb()


class CoreContactsScreen(ContactsScreen):
    """The contacts screen with the list from the core (contacts_list): "Refresh" requests the address book again,
    then the summaries (messages_list, limit=1). entries — the initial list (load_contacts_from_core);
    when shown it is read again anyway. An error of contacts_list — an empty list and the error text in the status line."""

    SOURCE_NOTE = CONTACTS_CORE_NOTE

    def __init__(self, master, client, entries, on_close=None, embed=False, node_open=None):
        super().__init__(master, client, entries, on_close=on_close, embed=embed)
        # node_open — callable -> bool (is a node open now); None — the screen exists
        # only while a node is open (tools\myrtana_app.py ChatTab), so "Add contact" is enabled.
        self._node_open = node_open
        self._add_button = None
        self._add_dialog = None

    def add_contact_enabled(self):
        if self._node_open is None:
            return True
        try:
            return bool(self._node_open())
        except Exception:  # noqa: BLE001
            return False

    def _add_buttons(self, bar):
        import tkinter as tk
        self._add_button = tk.Button(bar, text=ADD_CONTACT_BUTTON, command=self.open_add_contact)
        self._add_button.pack(side="left", padx=(6, 0))

    def _update_add_button(self):
        enabled = self.add_contact_enabled()
        if self._add_button is not None:
            self._add_button.config(state="normal" if enabled else "disabled")
        if not enabled and self._status is not None:
            self._status.config(text=MSG_OPEN_NODE_FIRST)
        return enabled

    def open_add_contact(self):
        if self._win is None or not self._update_add_button():
            return
        dialog = self._add_dialog
        if dialog is not None and dialog.is_open():
            dialog.lift()
            return
        self._add_dialog = AddContactDialog(self._win, self._client, on_added=self._contact_added,
                                            node_open=self.add_contact_enabled,
                                            on_close=self._forget_add_dialog)
        self._add_dialog.show()

    def _forget_add_dialog(self, dialog=None):
        if self._add_dialog is dialog or dialog is None:
            self._add_dialog = None

    def _contact_added(self):
        self.refresh()
        if self._status is not None and self._status.cget("text") == CONTACTS_LOADED:
            self._status.config(text=MSG_CONTACT_ADDED)

    def refresh(self):
        if self._tree is None:
            return
        ok, data = load_contacts_from_core(self._client.nowait())
        if not ok or not data:
            self._tree.delete(*self._tree.get_children())
            self._summaries = []
            if ok:
                self._entries = []
            self._status.config(text=data if not ok else CONTACTS_CORE_EMPTY)
            self._update_add_button()
            return
        self._entries = data
        super().refresh()
        self._update_add_button()

    def close(self):
        dialog, self._add_dialog = self._add_dialog, None
        if dialog is not None:
            dialog.close()
        self._add_button = None
        super().close()


class AddContactDialog:
    """add a contact from its card with the existing core commands.
    "Check card" — card_import_prepare: the safety number is shown and the "Name" field and
    "Confirm" are enabled. "Confirm" — card_import_confirm with the token of the check; on
    success the card field is cleared, on_added() is called (the contacts list refreshes) and
    the dialog closes. "Cancel" / window close — nothing is saved; the card and name fields
    are cleared before the window is destroyed. Editing the card after a check drops the token
    (check again). The card text and the token are not logged and not shown in error texts."""

    def __init__(self, master, client, on_added=None, node_open=None, on_close=None):
        self._master = master
        self._client = client if isinstance(client, SharedClient) else SharedClient(client)
        self._on_added = on_added
        self._node_open = node_open
        self._on_close = on_close
        self._token = None
        self._win = self._card = self._safety = self._name = None
        self._confirm_btn = self._status = None

    def is_open(self):
        return self._win is not None

    def lift(self):
        if self._win is not None:
            try:
                self._win.lift()
            except Exception:  # noqa: BLE001
                pass

    def show(self):
        import tkinter as tk
        win = _new_window(self._master)
        self._win = win
        win.title(ADD_CONTACT_TITLE)
        win.protocol("WM_DELETE_WINDOW", self.cancel)
        tk.Label(win, text=CARD_LABEL).pack(padx=12, pady=(12, 2), anchor="w")
        self._card = tk.Text(win, width=60, height=6, wrap="char", undo=False)
        self._card.pack(padx=12, fill="x")
        self._card.bind("<<Modified>>", lambda _e: self._card_changed())
        tk.Button(win, text=CHECK_CARD_BUTTON, command=self.check).pack(
            padx=12, pady=6, anchor="w")
        tk.Label(win, text=SAFETY_LABEL).pack(padx=12, anchor="w")
        self._safety = tk.Label(win, text=NO_VALUE, font=("TkFixedFont", 11, "bold"),
                                justify="left")
        self._safety.pack(padx=12, pady=(0, 6), anchor="w")
        row = tk.Frame(win)
        row.pack(padx=12, pady=2, anchor="w")
        tk.Label(row, text=NAME_LABEL).pack(side="left")
        self._name = tk.Entry(row, width=40, state="disabled")
        self._name.pack(side="left", padx=(6, 0))
        bar = tk.Frame(win)
        bar.pack(padx=12, pady=6, anchor="w")
        self._confirm_btn = tk.Button(bar, text=CONFIRM_BUTTON, command=self.confirm,
                                      state="disabled")
        self._confirm_btn.pack(side="left")
        tk.Button(bar, text=CANCEL_BUTTON, command=self.cancel).pack(side="left", padx=6)
        self._status = tk.Label(win, text="", wraplength=440, justify="left")
        self._status.pack(padx=12, pady=(0, 12), anchor="w")
        return win

    def _node_is_open(self):
        if self._node_open is None:
            return True
        try:
            return bool(self._node_open())
        except Exception:  # noqa: BLE001
            return False

    def _set_status(self, text):
        if self._status is not None:
            self._status.config(text=text)

    def _drop_token(self):
        self._token = None
        if self._safety is not None:
            self._safety.config(text=NO_VALUE)
        if self._confirm_btn is not None:
            self._confirm_btn.config(state="disabled")
        if self._name is not None:
            self._name.config(state="disabled")

    def _card_changed(self):
        if self._card is None:
            return
        try:
            self._card.edit_modified(False)
        except Exception:  # noqa: BLE001
            pass
        if self._token is not None:
            self._drop_token()
            self._set_status(ERR_CHECK_AGAIN)

    def check(self):
        if self._win is None:
            return
        self._drop_token()
        if not self._node_is_open():
            self._set_status(MSG_OPEN_NODE_FIRST)
            return
        text = self._card.get("1.0", "end-1c")
        ok, data = check_card(self._client.nowait(), text)
        del text
        try:
            self._card.edit_modified(False)
        except Exception:  # noqa: BLE001
            pass
        if not ok:
            self._set_status(data)
            return
        self._token = data.pop("token")
        self._safety.config(text=data.pop("safety_number"))
        self._name.config(state="normal")
        self._confirm_btn.config(state="normal")
        self._set_status(MSG_CARD_CHECKED)
        try:
            self._name.focus_set()
        except Exception:  # noqa: BLE001
            pass

    def confirm(self):
        if self._win is None:
            return
        if self._token is None:
            self._set_status(ERR_NO_TOKEN)
            return
        if not self._node_is_open():
            self._set_status(MSG_OPEN_NODE_FIRST)
            return
        ok, text, keep = confirm_card(self._client.nowait(), self._token, self._name.get())
        if not keep:
            self._drop_token()
        if not ok:
            self._set_status(text)
            return
        self._clear_fields()
        cb = self._on_added
        self.close()
        if cb is not None:
            try:
                cb()
            except Exception:  # noqa: BLE001
                pass

    def cancel(self):
        """Nothing is saved: the token is dropped (it expires in the core)."""
        self.close()

    def _clear_fields(self):
        for widget, start in ((self._card, "1.0"), (self._name, 0)):
            if widget is None:
                continue
            try:
                widget.config(state="normal")
                widget.delete(start, "end")
            except Exception:  # noqa: BLE001
                pass

    def close(self):
        win, self._win = self._win, None
        self._token = None
        if win is not None:
            self._clear_fields()
            try:
                win.destroy()
            except Exception:  # noqa: BLE001
                pass
        self._card = self._safety = self._name = self._confirm_btn = self._status = None
        cb, self._on_close = self._on_close, None
        if cb is not None:
            cb(self)


class ChatScreen:
    """Chat with a contact as a conversation: the last 100 messages (messages_list,
    no text) in time order top to bottom, own on the right, incoming on the left; each is a
    bubble with its text (message_get), and under it a small caption with date and time, plus
    the status for own messages. "Load older" loads by before_ts and keeps the scroll position.
    Input field and "Send" (send in a separate thread); Ctrl+Enter sends, Enter is a newline.
    Send error — a clear text, the field keeps the text; success — the field is cleared.
    Message texts are kept only in the view widget and self._texts, cleared on close."""

    POLL_MS = 100
    BUBBLE_INDENT = 120               # px: the free side of a bubble (other side margin)
    BUBBLE_MARGIN = 8
    OWN_BG = "#d9f2d0"
    PEER_BG = "#ececec"
    META_FG = "#707070"

    def __init__(self, master, client, contact_ik, label, on_close=None, node_open=None):
        ik = normalize_contact_ik(contact_ik)
        if ik is None:
            raise ValueError("invalid contact IK")
        self._master = master
        self._client = client if isinstance(client, SharedClient) else SharedClient(client)
        self._ik = ik
        self._label = label
        self._on_close = on_close
        # fix: node_open — callable -> bool; None — assume open (the core still answers
        # NODE_NOT_OPEN if it is not). Polling runs only while the window is open.
        self._node_open = node_open
        self._poll_id = None           # after() id of the next messages_list poll
        self._poll_error = None        # last poll error shown (shown once until it changes)
        self._messages = []            # newest first (as the core)
        self._texts = {}               # msg_id -> text (message_get), cleared on close
        self._marks = []               # Tk marks at the start of each bubble
        self._win = self._view = self._entry = None
        self._counter = self._status = self._send_btn = None
        self._result = None
        self._cap_font = None          # caption font (one size smaller), created in _setup_tags

    def is_open(self):
        return self._win is not None

    def show(self):
        import tkinter as tk
        win = _new_window(self._master)
        self._win = win
        win.title("%s — %s" % (CHAT_TITLE, self._label))
        win.protocol("WM_DELETE_WINDOW", self.close)
        tk.Button(win, text=OLDER_BUTTON, command=self.load_older).pack(
            padx=12, pady=(12, 4), anchor="w")
        frame = tk.Frame(win)
        frame.pack(padx=12, fill="both", expand=True)
        scroll = tk.Scrollbar(frame, orient="vertical")
        self._view = tk.Text(frame, width=60, height=20, wrap="word", state="disabled",
                             undo=False, cursor="arrow", yscrollcommand=scroll.set,
                             padx=4, pady=4)
        scroll.config(command=self._view.yview)
        self._view.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self._setup_tags()
        self._entry = tk.Text(win, width=60, height=4, wrap="word", undo=False)
        self._entry.pack(padx=12, pady=(6, 0), fill="x")
        self._entry.bind("<KeyRelease>", lambda _e: self._update_counter())
        # Ctrl+Enter sends; plain Enter keeps the default (newline).
        self._entry.bind("<Control-Return>", self._on_ctrl_enter)
        self._entry.bind("<Control-KP_Enter>", self._on_ctrl_enter)
        bar = tk.Frame(win)
        bar.pack(padx=12, pady=6, fill="x")
        self._counter = tk.Label(bar, text=BYTES_COUNTER % (0, SCREEN_MAX_TEXT_BYTES))
        self._counter.pack(side="left")
        self._send_btn = tk.Button(bar, text=SEND_BUTTON, command=self._submit)
        self._send_btn.pack(side="right")
        self._status = tk.Label(win, text="", wraplength=440, justify="left")
        self._status.pack(padx=12, pady=(0, 12), anchor="w")
        self.reload()
        self._schedule_poll()
        return win

    # --- periodic poll for new messages

    def _node_is_open(self):
        if self._node_open is None:
            return True
        try:
            return bool(self._node_open())
        except Exception:  # noqa: BLE001
            return False

    def _schedule_poll(self):
        if self._win is None:
            return
        try:
            self._poll_id = self._win.after(CHAT_POLL_MS, self._poll_tick)
        except Exception:  # noqa: BLE001 — window already destroyed
            self._poll_id = None

    def _poll_tick(self):
        self._poll_id = None
        if self._win is None or self._view is None:
            return
        try:
            self._poll_messages()
        except Exception:  # noqa: BLE001 — no exception text on screen; keep polling
            pass
        self._schedule_poll()

    def _show_poll_error(self, error):
        """Poll status: an error is shown once until it changes (text by core code only); BUSY
        (send in progress) is skipped; on recovery the old poll error is cleared."""
        if error == error_text("BUSY") or self._status is None:
            return
        old = self._poll_error
        text, self._poll_error = poll_error_once(old, error)
        if text is not None:
            self._status.config(text=text)
        elif error is None and old is not None and self._status.cget("text") == old:
            self._status.config(text="")

    def _poll_messages(self):
        """messages_list (no text); message_get only for msg_ids not cached yet. Re-renders only
        when something changed; scrolls to the end only if the view was at the bottom,
        otherwise keeps the scroll position."""
        if self._result is not None or not self._node_is_open():
            return
        ok, data = load_messages(self._client.nowait(), self._ik)
        if not ok:
            self._show_poll_error(data)
            return
        merged = merge_messages(self._messages, data)
        if merged == self._messages and not next_new_ids(merged, self._texts):
            self._show_poll_error(None)
            return
        try:
            top, bottom = self._view.yview()
        except Exception:  # noqa: BLE001
            top, bottom = 0.0, 1.0
        at_bottom = should_auto_scroll(bottom)
        top_px = 0 if at_bottom else top * self._ypixels("1.0", "end")
        cached = len(self._texts)
        changed = merged != self._messages
        self._messages = merged
        error = self._fetch_texts()
        if changed or len(self._texts) != cached:
            self._render()
            if at_bottom:
                self._scroll_to_end()
            else:
                try:
                    self._view.update_idletasks()
                except Exception:  # noqa: BLE001
                    pass
                self._view.yview_moveto(scroll_fraction(top_px, 0, self._ypixels("1.0", "end")))
            if self._messages and self._status.cget("text") == NO_MESSAGES:
                self._status.config(text="")
        self._show_poll_error(error)

    # --- conversation view

    def _caption_font(self):
        """Font for captions: TkSmallCaptionFont one size smaller (fallback: the named font)."""
        if self._cap_font is not None:
            return self._cap_font
        try:
            import tkinter.font as tkfont
            base = tkfont.nametofont(CAPTION_FONT_BASE, root=self._view)
            attrs = base.actual()
            attrs["size"] = smaller_font_size(attrs.get("size"))
            self._cap_font = tkfont.Font(root=self._view, **attrs)
        except Exception:  # noqa: BLE001 — keep the named font
            return CAPTION_FONT_BASE
        return self._cap_font

    def _setup_tags(self):
        v, ind, mar = self._view, self.BUBBLE_INDENT, self.BUBBLE_MARGIN
        cap = self._caption_font()
        v.tag_configure("bubble_right", justify="right", lmargin1=ind, lmargin2=ind,
                        rmargin=mar, background=self.OWN_BG, spacing1=6, font="TkTextFont")
        v.tag_configure("bubble_left", justify="left", lmargin1=mar, lmargin2=mar,
                        rmargin=ind, background=self.PEER_BG, spacing1=6, font="TkTextFont")
        v.tag_configure("meta_right", justify="right", lmargin1=ind, rmargin=mar,
                        foreground=self.META_FG, font=cap)
        v.tag_configure("meta_left", justify="left", lmargin1=mar, rmargin=ind,
                        foreground=self.META_FG, font=cap)
        v.tag_configure("sender_left", justify="left", lmargin1=mar, rmargin=ind,
                        foreground=self.META_FG, font=cap)
        v.tag_configure("missing", foreground=self.META_FG)
        v.tag_configure("gap", font="TkSmallCaptionFont")

    def _ypixels(self, index1, index2):
        """Pixel height between two indexes (0 on any Tk failure)."""
        try:
            res = self._view.count(index1, index2, "update", "ypixels")
        except Exception:  # noqa: BLE001
            return 0
        if isinstance(res, (tuple, list)):
            res = res[0] if res else 0
        try:
            return int(res) if res is not None else 0
        except (TypeError, ValueError):
            return 0

    def _fetch_texts(self):
        """message_get for loaded messages without a text yet; returns an error text or None."""
        return fetch_message_texts(self._client.nowait(), self._ik, self._messages, self._texts)

    def _render(self):
        view = self._view
        items = layout_bubbles(self._messages, self._texts)
        view.config(state="normal")
        for name in self._marks:
            try:
                view.mark_unset(name)
            except Exception:  # noqa: BLE001
                pass
        self._marks = []
        view.delete("1.0", "end")
        sender = sender_caption(self._label, short_ik(self._ik))
        for it in items:
            side = it["side"]
            start = view.index("end-1c")
            # Parts in the order of message_parts(it). correction: the nickname of an
            # incoming message and its date/time share one line under the bubble:
            # "<nickname> · <date and time>"; no nickname -> date and time only.
            for part in message_parts(it):
                if part == PART_BUBBLE:
                    tags = ("bubble_" + side,) + (() if it["has_text"] else ("missing",))
                    view.insert("end", strip_trailing_blank(it["text"]), tags)  #
                    # Tk fills the justification gap before the first chunk with the
                    # tag background (so the right-justified own bubble already spans the line),
                    # but the gap after the last chunk only when the newline carries the tag.
                    # Tag the newline of an incoming bubble so its grey spans the line too.
                    view.insert("end", "\n", tags if side == "left" else ())
                elif part == PART_NICKNAME:
                    if sender and sender != NO_VALUE:
                        view.insert("end", sender + META_SEP, ("sender_" + side,))
                elif part == PART_META:
                    view.insert("end", meta_text(it) + "\n", ("meta_" + side,))
            view.insert("end", "\n", ("gap",))
            if isinstance(it["msg_id"], str):
                mark = "msg_" + it["msg_id"]
                view.mark_set(mark, start)
                view.mark_gravity(mark, "left")
                self._marks.append(mark)
        view.config(state="disabled")
        items.clear()

    def _scroll_to_end(self):
        try:
            self._view.see("end")
            self._view.yview_moveto(1.0)
        except Exception:  # noqa: BLE001
            pass

    def reload(self):
        """The last MESSAGES_PAGE messages (merged with the shown ones), then scroll to the
        last message."""
        if self._result is not None:
            self._status.config(text=error_text("BUSY"))
            return
        ok, data = load_messages(self._client.nowait(), self._ik)
        if not ok:
            self._status.config(text=data)
            return
        self._messages = merge_messages(self._messages, data)
        error = self._fetch_texts()
        self._render()
        self._scroll_to_end()
        self._poll_error = None
        self._status.config(text=error or ("" if self._messages else NO_MESSAGES))

    def load_older(self):
        """Earlier messages (before_ts); the messages already shown keep their place on screen."""
        if self._win is None:
            return
        if self._result is not None:
            self._status.config(text=error_text("BUSY"))
            return
        before = next_before_ts(self._messages)
        if before is None:
            self.reload()
            return
        ok, data = load_messages(self._client.nowait(), self._ik, before_ts=before)
        if not ok:
            self._status.config(text=data)
            return
        if not data:
            self._status.config(text=NO_OLDER)
            return
        # Remember the first shown message and how far the view top is below it.
        oldest = chronological(self._messages)
        anchor = ("msg_" + oldest[0]["msg_id"]) if oldest else None
        offset = self._ypixels(anchor, "@0,0") if anchor in self._marks else 0
        self._messages = merge_messages(self._messages, data)
        error = self._fetch_texts()
        self._render()
        if anchor in self._marks:
            try:
                self._view.update_idletasks()
            except Exception:  # noqa: BLE001
                pass
            frac = scroll_fraction(self._ypixels("1.0", anchor), offset,
                                   self._ypixels("1.0", "end"))
            self._view.yview_moveto(frac)
        self._status.config(text=error or "")

    # --- sending

    def _on_ctrl_enter(self, _event=None):
        self._submit()
        return "break"            # no newline in the field

    def _update_counter(self):
        n = utf8_len(self._entry.get("1.0", "end-1c"))
        self._counter.config(text=BYTES_COUNTER % (n if n is not None else 0,
                                                   SCREEN_MAX_TEXT_BYTES))

    def _submit(self):
        if self._result is not None or self._win is None:
            return
        text = strip_trailing_blank(self._entry.get("1.0", "end-1c"))   #
        ok, err = validate_send_text(text)
        if not ok:
            del text
            self._status.config(text=err)
            return
        self._send_btn.config(state="disabled")
        self._status.config(text=SEND_BUSY)
        box = []
        self._result = box
        client, ik = self._client, self._ik
        holder = [text]
        del text

        def work():
            try:
                box.append(do_send(client, ik, holder[0]))
            except Exception:  # noqa: BLE001 — the exception text is not printed
                box.append((False, ERR_EXCHANGE, None, None))
            finally:
                holder.clear()

        threading.Thread(target=work, daemon=True).start()
        self._win.after(self.POLL_MS, self._poll)

    def _poll(self):
        box = self._result
        if box is None or self._win is None:
            return
        if not box:
            self._win.after(self.POLL_MS, self._poll)
            return
        ok, message = box[0][0], box[0][1]
        box.clear()
        self._result = None
        self._send_btn.config(state="normal")
        if ok:
            self._entry.delete("1.0", "end")
            self._update_counter()
            self.reload()
        self._status.config(text=message)

    def close(self):
        win, self._win = self._win, None
        self._result = None
        poll_id, self._poll_id = self._poll_id, None
        self._poll_error = None
        if win is not None and poll_id is not None:
            try:
                win.after_cancel(poll_id)
            except Exception:  # noqa: BLE001
                pass
        if win is not None:
            for widget, start in ((self._entry, "1.0"), (self._view, "1.0")):
                try:
                    widget.config(state="normal")
                    widget.delete(start, "end")
                except Exception:  # noqa: BLE001
                    pass
            try:
                win.destroy()
            except Exception:  # noqa: BLE001
                pass
        self._messages = []
        self._texts.clear()
        self._marks = []
        self._view = self._entry = None
        cb, self._on_close = self._on_close, None
        if cb is not None:
            cb(self)


class RequestsScreen:
    """Introduction requests: a manual confirmation of each request. The core has no command for requests —
    the list is empty (requests_list), the screen shows "No requests" and does not invent data."""

    def __init__(self, master):
        self._master = master
        self._win = None

    def show(self):
        import tkinter as tk
        win = _new_window(self._master)
        self._win = win
        win.title(REQUESTS_TITLE)
        win.protocol("WM_DELETE_WINDOW", self.close)
        items = requests_list()
        text = REQUESTS_EMPTY if not items else ""
        tk.Label(win, text=text, font=("TkDefaultFont", 10, "bold")).pack(
            padx=16, pady=(16, 4), anchor="w")
        tk.Label(win, text=REQUESTS_NOTE, wraplength=420, justify="left").pack(
            padx=16, pady=(0, 8), anchor="w")
        tk.Button(win, text="Close", command=self.close).pack(pady=(4, 16))
        return win

    def close(self):
        win, self._win = self._win, None
        if win is not None:
            try:
                win.destroy()
            except Exception:  # noqa: BLE001
                pass
