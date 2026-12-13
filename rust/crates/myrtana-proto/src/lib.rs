//! Myrtana v2 protocol layer (stage 5).
//!
//! - [`epoch`] (step 5.1): sealing and forward-skip opening of epoch messages (`epoch.py`, format
//!   2); the key derivations themselves are `myrtana_crypto::epoch`.
//! - [`epoch_send`] (step 5.1): the sending side of epochs (`epoch_send.py`): the epoch state in
//!   memory, a new epoch from Alice's pool key (`myrtana_store`), the transition after index 50.
//! - [`incoming`] (step 5.2): the checks of an incoming packet of `protocol_a.py` part 1 — size,
//!   addressee, epoch generation, created_at window, message index; the refusal codes verbatim.
//! - [`receive`] (step 5.3): `check_envelope` and `receive_envelope` of `protocol_a.py` part 2 —
//!   the signature, the msg_id cache, the HPKE opening of a new epoch, the epoch state, the ACK,
//!   with the store transactions of Python.
//! - [`contact`] (step 5.4): Bob's side of REQ_CONTACT (`check_req_contact`, the tombstones) and
//!   REQ_BUNDLE (`check_req_bundle`, REPLY_STALE of an expired request), the signatures of
//!   `BobIssuer` (`protocol_b1b.py`) and the RES_CONTACT assembly (`protocol_bob_contact.py`).
//! - [`outbox`] (step 5.5 part 1): `outbox.py` — the backoff of REQ_BUNDLE, the queue period,
//!   `RetryCounters` in memory and `SendQueue` over the `send_queue` table (task 227).
//! - [`link`] (step 5.6): `link.py` — the routing by the packet type, the sender gate of
//!   DATA_ENVELOPE, the REQ_CONTACT order with `ReqContactRateLimiter` (per IK_A and the node
//!   quota), the signed ERR_* reply; the TOFU thread and the transport are not ported.
//! - [`card`] (step 5.7): `card.py` — the contact card `myrtana:` (Base32, the SHA3-256 checksum,
//!   the strict Ed25519 point checks), `verify_against_card`, `pin_status`.
//! - [`node_layer`] (step 5.7): the card against the store (the node-thread functions of the card
//!   import of `core_entry.py`, the codes of `node_layer.NodeError`); no network.
//! - [`pending`] (step 5.7, task 230): `PendingContacts` (13.2), the TOFU queue of the window
//!   (`core_entry.TofuQueue`), Alice's `check_res_contact` with scenario B, the confirmation and
//!   the refusal of RES_CONTACT, the timeout of the window as a parameter.
//! - [`loopback`] (step 5.8, task 231): the synthetic loopback (two frame queues in memory, no
//!   sockets) and the scenario driver of `tests/data/proto_231/frames_231.json`; since task 233
//!   (step 6.4) `loopback::LoopbackPort` implements the transport interface
//!   `myrtana_tor::transport::Transport` for the tests.
//! - [`alice`] (step 8.3, task 240): Alice's side of the replies of a peer (`protocol_a.py`):
//!   `check_res_bundle` / `accept_res_bundle`, `check_ack_bundle`, `check_error`, the
//!   `outbound_pending` records; the record and the addressee are checked before the signature,
//!   the signature before the body.
//! - [`outgoing`] (step 8.3, task 240): the node-thread part of the outgoing side of
//!   `core_entry.py` (`Outgoing` in memory, `_next_in_node`, `_reply_in_node`, `_tick_in_node`,
//!   `_req_reply_in_node`, the schedule of the envelope repeats); the queue is the store.
//!
//! No network transport here (the onion transport is `myrtana_tor`). Error texts are constants (never key material or packet content).

#![forbid(unsafe_code)]

pub mod alice;
pub mod card;
pub mod contact;
pub mod epoch;
pub mod epoch_send;
pub mod incoming;
pub mod link;
pub mod loopback;
pub mod node_layer;
pub mod outbox;
pub mod outgoing;
pub mod pending;
pub mod receive;

#[cfg(test)]
mod tests {
    #[test]
    fn skeleton_builds() {
        assert_eq!(2 + 2, 4);
    }
}
