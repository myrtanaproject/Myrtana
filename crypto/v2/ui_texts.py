"""Texts of the minimal interface (package D, step 3): exact strings from the specification.

The texts are taken verbatim from protocol-v2.md (sections 11.5, 12.2, 12.3, 12.6).
The queue state codes are the same as storage.SQ_* (checked in tests); the text is not invented.
"""

import password_policy

ERR_UNREACHABLE = ("[ERR_UNREACHABLE] Contact is not responding (retry limit reached). "
                   "The queue is frozen until the node responds or the session is reset manually.")
WAIT_BUNDLE = "[WAIT_BUNDLE] Waiting for the contact's key bundle. The queue is paused."
DELIVERY_EXPIRED = "Delivery period expired"

HARD_RESET_WARNING = (
    "Warning: The database is encrypted and unavailable. You will permanently lose ALL local "
    "chat history and an UNKNOWN number of unsent messages in the queues. "
    "This data cannot be recovered. Type \"DELETE DATABASE\" to create "
    "a clean profile from the seed phrase."
)
HARD_RESET_WORD = "DELETE DATABASE"

# Warning at node creation. The text is fixed.
MNEMONIC_WARNING = ("Save your recovery phrase: without it, the node cannot be recovered "
                    "if you forget the password.")

# Password policy refusal (create_node -> PASSWORD_POLICY): the text matches the rule.
PASSWORD_TOO_SHORT_TEXT = password_policy.REJECT_TEXT

# There are no node seeds in the storage: input by mnemonic is needed (the input itself is stage 3; for now only the code
# NODE_NEEDS_MNEMONIC error).
NEEDS_MNEMONIC_TEXT = "Sign-in with the recovery phrase is required."

# Queue state codes (they match storage.SQ_WAITING_KEYS / SQ_EXPIRED).
_QUEUE_TEXTS = {
    "WAITING_KEYS": WAIT_BUNDLE,
    "EXPIRED": DELIVERY_EXPIRED,
}


# N2: response codes of the send command.
# The interface texts are in English, verbatim from the approved text.
SEND_NOT_IN_CONTACTS = "Contact not found. Add it first using its card."
SEND_QUEUED_NO_KEYS = ("Message queued: waiting for the contact's keys. "
                       "It will be sent automatically.")
SEND_QUEUED_TERMINAL = ("Contact is in a terminal state. Message queued; "
                        "it will be sent after a manual action.")
SEND_SENT = "Sent."
SEND_NETWORK_FAILURE = "No connection to the contact. Will retry later."
# Node closed (item 5 of plan N2): the message is not queued. The text is fixed.
SEND_NODE_NOT_OPEN = "The node is closed. Open it and send the message again."

_SEND_TEXTS = {
    "NOT_IN_CONTACTS": SEND_NOT_IN_CONTACTS,
    "QUEUED_NO_KEYS": SEND_QUEUED_NO_KEYS,
    "QUEUED_TERMINAL": SEND_QUEUED_TERMINAL,
    "SENT": SEND_SENT,
    "NETWORK_FAILURE": SEND_NETWORK_FAILURE,
    "NODE_NOT_OPEN": SEND_NODE_NOT_OPEN,
}


def send_result_text(code: str) -> str:
    """Text for a send response code. Unknown code — ValueError, without an invented text."""
    try:
        return _SEND_TEXTS[code]
    except (KeyError, TypeError):
        raise ValueError("unknown send result code") from None


def queue_state_text(status: str) -> str:
    """Text for a queue row status. Unknown status — ValueError, without an invented text."""
    try:
        return _QUEUE_TEXTS[status]
    except KeyError:
        raise ValueError("unknown queue status") from None


def hard_reset_word_ok(typed: str) -> bool:
    """Hard Reset confirmation: the string must match exactly the confirmation phrase defined in the code (case matters)."""
    return isinstance(typed, str) and typed == HARD_RESET_WORD
