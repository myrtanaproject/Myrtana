//! Step 6.4: `transport.py` (the allowed packet types, `peek_type`) and the interface of the
//! transport through which the protocol and the link work.
//!
//! The Python code has no abstract class: `OnionSender.send(address, packet) -> bytes | None` is
//! the sending side and the `route(packet) -> bytes | None` callback of `OnionListener` is the
//! receiving side. Here they are the traits [`Transport`] and [`Route`]. The onion
//! implementation is [`crate::sender::OnionSender`] / [`crate::listener::OnionListener`]; the
//! synthetic loopback of task 231 (`myrtana_proto::loopback`) implements [`Transport`] for the
//! tests.

use std::fmt;

use myrtana_wire::{
    T_ACK_BUNDLE, T_DATA_ENVELOPE, T_ERR_EPOCH_EXCEEDED, T_ERR_EXPIRED, T_ERR_KEY_LOST,
    T_ERR_RATE_LIMITED, T_ERR_STALE_REQUEST, T_REQ_BUNDLE, T_REQ_CONTACT, T_RES_BUNDLE,
    T_RES_CONTACT, VER,
};

use crate::error::TransportError;

/// `transport.ALLOWED_TYPES`, in the order of `wire.py`.
pub const ALLOWED_TYPES: [u8; 11] = [
    T_DATA_ENVELOPE,
    T_REQ_BUNDLE,
    T_RES_BUNDLE,
    T_ACK_BUNDLE,
    T_REQ_CONTACT,
    T_RES_CONTACT,
    T_ERR_RATE_LIMITED,
    T_ERR_STALE_REQUEST,
    T_ERR_EPOCH_EXCEEDED,
    T_ERR_KEY_LOST,
    T_ERR_EXPIRED,
];

/// `transport.peek_type(data)`: the packet type if the version is `wire.VER` and the type is
/// allowed; otherwise `None`. Never fails.
pub fn peek_type(data: &[u8]) -> Option<u8> {
    match data {
        [v, t, ..] if *v == VER && ALLOWED_TYPES.contains(t) => Some(*t),
        _ => None,
    }
}

/// The sending side (`OnionSender.send`): one packet to `address` (an onion v3 address with or
/// without `.onion`, any case); the reply packet of the peer, or `None` when the peer closed the
/// connection without a reply. The error texts never contain the address or the packet.
pub trait Transport {
    fn send(&mut self, address: &str, packet: &[u8]) -> Result<Option<Vec<u8>>, TransportError>;
}

/// What [`Route::route`] returns: the reply packet (sent back as a frame) and, for the frame log
/// of the listener, the names of the decision (`action` / `reason` of `Link.route`; `None` when
/// the handler does not give them).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteReply {
    pub reply: Option<Vec<u8>>,
    pub action: Option<String>,
    pub reason: Option<String>,
}

impl RouteReply {
    /// No reply, no decision names (`route` returned `None`).
    pub fn none() -> Self {
        Self::default()
    }

    /// A reply packet without decision names (`route` returned bytes).
    pub fn bytes(reply: Vec<u8>) -> Self {
        RouteReply {
            reply: Some(reply),
            ..Self::default()
        }
    }
}

/// The handler raised (`ROUTE_EXCEPTION` in the frame log): the connection is closed, the
/// listener keeps working. It carries nothing (no packet content reaches a log).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RouteFailed;

impl fmt::Display for RouteFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("route failed")
    }
}

impl std::error::Error for RouteFailed {}

/// The receiving side (`route(packet)` of `OnionListener`, a wrapper over `Link.route`). It runs
/// only in the owning thread of the listener; the packets of all connections pass through it in
/// turn.
pub trait Route {
    fn route(&mut self, packet: &[u8]) -> Result<RouteReply, RouteFailed>;
}

impl<F: FnMut(&[u8]) -> Result<RouteReply, RouteFailed>> Route for F {
    fn route(&mut self, packet: &[u8]) -> Result<RouteReply, RouteFailed> {
        self(packet)
    }
}
