//! Task 233, step 6.4: the interface of the transport (`transport.py`: `ALLOWED_TYPES`,
//! `peek_type`; the traits `Transport` and `Route`, `RouteReply`, `RouteFailed`).
//!
//! `Transport` is exercised through `myrtana_proto::loopback::LoopbackPort` (the synthetic
//! loopback of task 231, a dev-dependency of this crate): a send to a known onion address is
//! queued for the peer and returns `Ok(None)`; an unknown address is refused with the text of the
//! SOCKS code 0xF0 (reference: socks-13 "rep-f0", the same text as the real sender gives); the
//! address and the packet are checked as the real sender checks them (addr-* and socks-41/42 of
//! the reference: `contact address: invalid onion v3 format`, the frame errors). `Route` is
//! exercised through plain closures. No sockets, no Tor.

mod support_233;

use myrtana_proto::loopback::{Loopback, LoopbackPort, Side};
use myrtana_tor::TransportError;
use myrtana_tor::sender::socks_refused;
use myrtana_tor::texts;
use myrtana_tor::transport::{ALLOWED_TYPES, Route, RouteFailed, RouteReply, Transport, peek_type};
use myrtana_wire::{
    T_ACK_BUNDLE, T_DATA_ENVELOPE, T_ERR_EPOCH_EXCEEDED, T_ERR_EXPIRED, T_ERR_KEY_LOST,
    T_ERR_RATE_LIMITED, T_ERR_STALE_REQUEST, T_REQ_BUNDLE, T_REQ_CONTACT, T_RES_BUNDLE,
    T_RES_CONTACT, VER,
};
use support_233::{packet, record, req, res};

const ADDR_B: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx";
const ADDR_OTHER: &str = "bcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxy";

fn port(net: &mut Loopback) -> LoopbackPort<'_> {
    LoopbackPort {
        net,
        from: Side::A,
        peers: vec![(ADDR_B.to_owned(), Side::B)],
    }
}

/// A function that is generic over the trait, as the protocol code is.
fn send_via<T: Transport>(
    t: &mut T,
    address: &str,
    p: &[u8],
) -> Result<Option<Vec<u8>>, TransportError> {
    t.send(address, p)
}

#[test]
fn allowed_types_and_peek_type() {
    assert_eq!(
        ALLOWED_TYPES,
        [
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
        ]
    );
    assert_eq!(
        ALLOWED_TYPES,
        [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x10, 0x11, 0x12, 0x13, 0x14
        ]
    );
    for t in ALLOWED_TYPES {
        assert_eq!(peek_type(&[VER, t]), Some(t));
        assert_eq!(peek_type(&[VER, t, 1, 2, 3]), Some(t));
        // another version: not allowed
        assert_eq!(peek_type(&[VER ^ 1, t]), None, "type {t:#04x}");
        assert_eq!(peek_type(&[0x00, t]), None);
    }
    for t in [0x06u8, 0x0f, 0x15, 0x63, 0xff] {
        assert_eq!(peek_type(&[VER, t]), None, "type {t:#04x}");
    }
    assert_eq!(peek_type(&[]), None);
    assert_eq!(peek_type(&[VER]), None);
    assert_eq!(peek_type(&req()), Some(T_REQ_CONTACT));
    assert_eq!(peek_type(&res()), Some(T_RES_CONTACT));
}

#[test]
fn send_to_a_known_address_is_queued_for_the_peer() {
    let mut net = Loopback::new();
    let mut p = port(&mut net);
    let r = send_via(&mut p, ADDR_B, &req()).expect("send");
    assert_eq!(r, None, "the reply of the peer travels as its own frame");
    drop(p);
    assert_eq!(net.waiting(Side::B), 1);
    assert_eq!(net.waiting(Side::A), 0);
    let f = net.take(Side::B).expect("frame queued");
    assert_eq!(f.bytes, req());
    assert_eq!(f.from, Side::A);
    assert_eq!(f.to, Side::B);
    assert_eq!(net.take(Side::B), None);
}

#[test]
fn address_spelling_is_normalised_as_the_real_sender_does() {
    let mut net = Loopback::new();
    for spelled in [
        ADDR_B.to_owned(),
        format!("{ADDR_B}.onion"),
        ADDR_B.to_uppercase(),
        format!(" {}.ONION ", ADDR_B.to_uppercase()),
    ] {
        let mut p = port(&mut net);
        assert_eq!(p.send(&spelled, &req()).expect("send"), None, "{spelled:?}");
    }
    assert_eq!(net.waiting(Side::B), 4);
    // the peer may be registered with the suffix and upper case too
    let mut p = LoopbackPort {
        net: &mut net,
        from: Side::B,
        peers: vec![(format!("{}.ONION", ADDR_B.to_uppercase()), Side::A)],
    };
    p.send(ADDR_B, &res()).expect("send");
    assert_eq!(net.take(Side::A).expect("to A").bytes, res());
}

#[test]
fn unknown_address_is_refused_with_the_descriptor_not_found_text() {
    let r = record("socks-13");
    assert_eq!(r.req_text('a'), "rep-f0");
    let want = r.req_text('f');
    assert_eq!(
        want,
        "SOCKS: CONNECT refused (0xf0: onion service descriptor not found)"
    );
    let mut net = Loopback::new();
    let mut p = port(&mut net);
    let e = send_via(&mut p, ADDR_OTHER, &req()).expect_err("unknown peer");
    assert_eq!(e.text(), want);
    assert_eq!(e, socks_refused(0xF0));
    assert!(!e.is_frame_error());
    // the text does not carry the address or the packet
    assert!(!e.text().contains(ADDR_OTHER));
    drop(p);
    assert_eq!(
        net.waiting(Side::A) + net.waiting(Side::B),
        0,
        "nothing queued"
    );
}

#[test]
fn bad_address_and_bad_packet_are_refused_before_the_peer_lookup() {
    let mut net = Loopback::new();
    let mut p = port(&mut net);
    for bad in [
        "short.onion",
        "",
        "1111111111111111111111111111111111111111111111111111111z",
    ] {
        let e = p.send(bad, &req()).expect_err(bad);
        assert_eq!(e.text(), texts::CONTACT_ADDRESS_INVALID, "{bad:?}");
    }
    // a packet that is too short for its type (socks-42) and an oversized one (socks-41)
    let mut short = req();
    short.pop();
    let e = p.send(ADDR_B, &short).expect_err("short");
    assert_eq!(e.text(), record("socks-42").req_text('f'));
    assert!(e.is_frame_error());
    let e = p
        .send(ADDR_B, &packet([2, 3], 4002, 0))
        .expect_err("oversized");
    assert_eq!(e.text(), record("socks-41").req_text('f'));
    let e = p.send(ADDR_B, &[]).expect_err("empty");
    assert_eq!(e.text(), texts::FRAME_SHORTER_THAN_HEADER);
    // an unknown address with a bad packet: the packet check comes first (as in the real sender)
    let e = p.send(ADDR_OTHER, &short).expect_err("short, unknown");
    assert_eq!(e.text(), texts::FRAME_SHORTER_THAN_TYPE_MIN);
    drop(p);
    assert_eq!(net.waiting(Side::B), 0);
}

#[test]
fn frames_keep_their_order_and_both_directions_are_separate() {
    let mut net = Loopback::new();
    let mut a = port(&mut net);
    for k in 1..=3u8 {
        a.send(ADDR_B, &packet([2, 4], 138, k)).expect("send");
    }
    drop(a);
    let mut b = LoopbackPort {
        net: &mut net,
        from: Side::B,
        peers: vec![(ADDR_B.to_owned(), Side::A)],
    };
    b.send(ADDR_B, &res()).expect("reply");
    for k in 1..=3u8 {
        assert_eq!(net.take(Side::B).expect("queued").bytes[2], k);
    }
    assert_eq!(net.take(Side::A).expect("queued").bytes, res());
}

#[test]
fn route_closure_returns_the_reply_and_the_decision_names() {
    let mut calls = 0;
    let mut route = |p: &[u8]| -> Result<RouteReply, RouteFailed> {
        calls += 1;
        assert_eq!(p, &req()[..]);
        Ok(RouteReply {
            reply: Some(res()),
            action: Some("ACCEPT".to_owned()),
            reason: Some("OK".to_owned()),
        })
    };
    let out = Route::route(&mut route, &req()).expect("route");
    assert_eq!(out.reply, Some(res()));
    assert_eq!(out.action.as_deref(), Some("ACCEPT"));
    assert_eq!(out.reason.as_deref(), Some("OK"));
    assert_eq!(calls, 1);
}

#[test]
fn route_reply_constructors_and_failure_text() {
    let n = RouteReply::none();
    assert_eq!((n.reply, n.action, n.reason), (None, None, None));
    assert_eq!(RouteReply::none(), RouteReply::default());
    let b = RouteReply::bytes(vec![1, 2, 3]);
    assert_eq!(b.reply, Some(vec![1, 2, 3]));
    assert_eq!((b.action, b.reason), (None, None));
    assert_eq!(RouteFailed.to_string(), "route failed");
    let mut failing = |_: &[u8]| -> Result<RouteReply, RouteFailed> { Err(RouteFailed) };
    assert_eq!(Route::route(&mut failing, &req()), Err(RouteFailed));
}

#[test]
fn route_is_stateful_across_calls_in_one_owner() {
    // the handler of the listener is one value called in turn by all connections
    let mut seen: Vec<u8> = Vec::new();
    let mut route = |p: &[u8]| -> Result<RouteReply, RouteFailed> {
        seen.push(p[2]);
        Ok(RouteReply::bytes(vec![seen.len() as u8]))
    };
    for k in 10..13u8 {
        let r = route.route(&[VER, T_REQ_CONTACT, k]).expect("route");
        assert_eq!(r.reply, Some(vec![k - 9]));
    }
    assert_eq!(seen, [10, 11, 12]);
}
