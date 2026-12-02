"""Packet types of the onion channel of Myrtana v2 (stage 2): the set of allowed types and peek_type.

Specification: docs\\protocol-v2.md, items 1.10 (Silent Drop) and 12.5. The module contains only
ALLOWED_TYPES and peek_type: a fast detection of the packet type from the first two bytes
(version and type), without parsing and without signature checks. Routing of incoming packets is in
link.py (Link.route); the REQ_CONTACT request buffer is protocol_a.PendingContacts.

The earlier transport.Router and transport.PendingContacts were removed (duplicate of PendingContacts).

The module opens no files and no keys.sqlite, does not access the network, does not start tor,
and does not write to the log.
"""

import wire

__all__ = ["ALLOWED_TYPES", "peek_type"]

ALLOWED_TYPES = frozenset({
    wire.T_DATA_ENVELOPE, wire.T_REQ_BUNDLE, wire.T_RES_BUNDLE, wire.T_ACK_BUNDLE,
    wire.T_REQ_CONTACT, wire.T_RES_CONTACT,
    wire.T_ERR_RATE_LIMITED, wire.T_ERR_STALE_REQUEST, wire.T_ERR_EPOCH_EXCEEDED,
    wire.T_ERR_KEY_LOST, wire.T_ERR_EXPIRED,
})


def peek_type(data: bytes) -> "int | None":
    """Packet type if the version wire.VER and the type are allowed; otherwise None. Does not raise."""
    try:
        if len(data) >= 2 and data[0] == wire.VER and data[1] in ALLOWED_TYPES:
            return data[1]
    except (TypeError, IndexError):
        pass
    return None
