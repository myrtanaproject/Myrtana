//! Task 239, the network assembly of the open node: what `open_node` starts and in which order,
//! what `close_node` / `CoreState::close` / the auto-close stop, the refusals, the reopening and
//! the address of the node, checked against the Python reference `py_node_239.json` (kinds
//! `open`, `close`, `reopen`, `addr`).
//!
//! The network is a fake (`support_239`): it logs the calls of the core (`tor.start`,
//! `socks.start`, `tor.publish`, `socks.stop`, `tor.stop`) and probes the REAL listener of the
//! core by a TCP connect (`listener.start` = the port accepts before the publication,
//! `listener.stop` = the port no longer accepts). The events of the reference that the fake
//! cannot see (`node.open`, `link.build`, `outgoing.build`, `timer.start`, `outgoing.close`,
//! `link.close`, `node.close`) are not compared; the order of the rest is. The store access is
//! `FastStores` (no Argon2id).
//!
//! Not covered (the reason in each line):
//! - the live Rust <-> Rust exchange through onion services: the messages (step 8.3) are not
//!   built; here only the assembly is checked (the real Tor is `real_tor_239.rs`);
//! - RES_BUNDLE / ACK_BUNDLE / ERR_* are not handled by the route (8.3), dropped without a reply;
//! - the timer of the outgoing side does not process the send queue (8.3): the tick is every
//!   10 s and only restores the publication and the second Tor while the queue has rows; the
//!   repeat window of the second Tor (`socks_retry_window`, `ensure_socks`) is `pub(crate)` and
//!   cannot be driven from outside without waiting for the timer: not checked;
//! - the exit of the tor process is visible in the status (`tor` = false, task 240), but there is no
//!   restart (`is_alive` of the working
//!   handle is `is_running`; the fake always answers `true`);
//! - the IK seed is not pinned in memory (no mlock) while the node is open;
//! - the integrity events of the opening go only to the journal (see `integrity_239.rs`);
//! - a failed Tor start: Python's fake logs `tor.stop` of the factory; in Rust the factory stops
//!   what it started itself, so the core does not call `stop` (the event is not expected);
//! - the parameters of the listener (64, 20 s, 60 s, 32, 10 s) are checked as constants only
//!   (`OnionListener` does not expose its configuration).
mod support_238;
mod support_239;

use std::ffi::OsString;
use std::sync::atomic::Ordering;
use std::time::Duration;

use myrtana_core::net::{
    CONFIG_NOT_INTEGER, CONFIG_OUT_OF_RANGE, LISTENER_CONN_LIFETIME, LISTENER_IDLE_TIMEOUT,
    LISTENER_MAX_CONNECTIONS, LISTENER_MAX_FRAMES_PER_CONN, LISTENER_READ_TIMEOUT,
    PUBLISH_MAX_FAILURES, PUBLISH_RETRY_MS, SOCKS_RETRY_MS, listener_max_connections_from,
};
use myrtana_core::{CoreState, NetStatus};
use support_238::code_of;
use support_239::{
    Net, Shared, Store, T0, case, kind_counts, listener_up, onion_address_of, onion_seed,
    sha_of_bytes, sha_text,
};

fn counts(a: &std::sync::atomic::AtomicUsize, b: &std::sync::atomic::AtomicUsize) -> String {
    format!("{},{}", Shared::count(a), Shared::count(b))
}

fn failures(net: &Net) -> usize {
    usize::try_from(net.state.net_status().publish_failures).expect("counter fits")
}

fn all_down() -> NetStatus {
    NetStatus::default()
}

#[test]
fn reference_has_fifty_records_of_the_four_kinds() {
    assert_eq!(kind_counts(), (30, 11, 6, 3));
}

#[test]
fn constants_match_the_reference() {
    let c = |name: &str| case(&format!("const:{name}")).req_text('b');
    assert_eq!(PUBLISH_MAX_FAILURES.to_string(), c("PUBLISH_MAX_FAILURES"));
    assert_eq!(PUBLISH_RETRY_MS.to_string(), c("PUBLISH_RETRY_MS"));
    assert_eq!(SOCKS_RETRY_MS.to_string(), c("SOCKS_RETRY_MS"));
    assert_eq!(
        LISTENER_MAX_CONNECTIONS.to_string(),
        c("LISTENER_MAX_CONNECTIONS")
    );
    assert_eq!(
        LISTENER_READ_TIMEOUT.as_secs().to_string(),
        c("LISTENER_READ_TIMEOUT_S")
    );
    assert_eq!(
        LISTENER_CONN_LIFETIME.as_secs().to_string(),
        c("LISTENER_CONN_LIFETIME_S")
    );
    assert_eq!(
        LISTENER_MAX_FRAMES_PER_CONN.to_string(),
        c("LISTENER_MAX_FRAMES_PER_CONN")
    );
    assert_eq!(
        LISTENER_IDLE_TIMEOUT.as_secs().to_string(),
        c("LISTENER_IDLE_TIMEOUT_S")
    );
    assert_eq!(LISTENER_READ_TIMEOUT, Duration::from_secs(20));
    // the listener parameters of the open node (record open_ok, field g)
    assert_eq!(case("open_ok").req_text('g'), "64,20,60,32,10");
}

#[test]
fn listener_max_connections_from_the_environment() {
    let from = |v: Option<&str>| listener_max_connections_from(|_| v.map(OsString::from));
    assert_eq!(from(None), Ok(64), "not set");
    assert_eq!(from(Some("")), Ok(64), "empty");
    assert_eq!(from(Some("1")), Ok(1), "lowest");
    assert_eq!(from(Some("256")), Ok(256), "highest");
    let low = from(Some("0")).expect_err("0 is out of range");
    assert_eq!(low.to_string(), CONFIG_OUT_OF_RANGE);
    let high = from(Some("257")).expect_err("257 is out of range");
    assert_eq!(high.to_string(), CONFIG_OUT_OF_RANGE);
    let text = from(Some("12a")).expect_err("not an integer");
    assert_eq!(text.to_string(), CONFIG_NOT_INTEGER);
    let long = from(Some("00064")).expect_err("more than 4 digits");
    assert_eq!(long.to_string(), CONFIG_NOT_INTEGER);
}

// ------------------------------------------------------------------------------ open

#[test]
fn open_ok_starts_tor_socks_listener_and_publishes_in_order() {
    let r = case("open_ok");
    let net = Net::new();
    assert_eq!(net.open(), r.req_text('b'), "reply");
    assert_eq!(net.events(), r.net_events('c'), "order of the starts");
    assert_eq!(net.flags5(), r.flags5('d'), "flags");
    let seeds = net.shared.seeds();
    assert_eq!(seeds.len(), 1, "one Tor start");
    assert_eq!(sha_of_bytes(&seeds[0]), r.req_text('e'), "seed of the Tor");
    let sh = &net.shared;
    assert_eq!(
        format!(
            "{},{},{}",
            Shared::count(&sh.tor_starts),
            Shared::count(&sh.tor_publishes),
            Shared::count(&sh.socks_starts)
        ),
        r.req_text('f'),
        "starts of tor / publications / starts of socks"
    );
    assert_eq!(net.state.net_status().publish_failures, 0);
    assert_eq!(
        net.state.socks_port(),
        Some(41000),
        "port of the second Tor"
    );
    let port = sh.last_port().expect("the listener port was published");
    assert!(
        listener_up(port),
        "the listener accepts while the node is open"
    );
}

#[test]
fn open_ok_uses_the_second_node_seed() {
    let r = case("open_ok_seed_is_second_node_seed");
    let net = Net::new();
    assert_eq!(net.open(), r#"{"ok":true}"#);
    let seed = net.shared.seeds()[0];
    assert_eq!(
        seed == onion_seed(),
        r.num('b') == 1,
        "the onion seed is the second"
    );
    assert_eq!(sha_of_bytes(&onion_seed()), r.req_text('c'));
    assert_eq!(sha_of_bytes(&seed), r.req_text('c'));
    assert_ne!(seed, support_239::ik_seed(), "not the IK seed");
    assert_eq!(r.req_text('d'), "1");
}

#[test]
fn open_while_open_is_refused_and_starts_nothing() {
    let r = case("open_while_open");
    let net = Net::new();
    assert_eq!(net.open(), r#"{"ok":true}"#);
    let _ = net.events();
    assert_eq!(net.open(), r.req_text('b'));
    assert_eq!(net.events(), r.net_events('c'));
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(Shared::count(&net.shared.tor_starts), r.num('e'));
    assert_eq!(Shared::count(&net.shared.socks_made), r.num('f'));
}

#[test]
fn open_tor_start_failed_closes_the_node() {
    let r = case("open_tor_start_failed");
    let net = Net::new();
    net.shared.plan.tor_fail.store(true, Ordering::SeqCst);
    let rep = net.open();
    assert_eq!(rep, r.req_text('b'));
    assert_eq!(code_of(&rep), "TOR_START_FAILED");
    // the factory stops what it started itself: no `tor.stop` through the core
    let expected: Vec<String> = r
        .net_events('c')
        .into_iter()
        .filter(|l| l != "tor.stop")
        .collect();
    assert_eq!(net.events(), expected);
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(net.state.net_status(), all_down());
    assert_eq!(
        Shared::count(&net.shared.tor_starts),
        1,
        "the Tor was asked once"
    );
    assert_eq!(Shared::count(&net.shared.socks_starts), 0, "no second Tor");
    assert_eq!(
        Shared::count(&net.shared.tor_publishes),
        0,
        "no publication"
    );
    assert!(!rep.contains(PASSWORD_TEXT), "no password in the reply");
    let after = case("open_tor_start_failed_node_closed");
    assert_eq!(net.probe_code(), code_of(&after.req_text('b')));
    assert_eq!(net.close(), after.req_text('b'));
    assert_eq!(net.flags5(), after.flags5('d'));
}

const PASSWORD_TEXT: &str = support_239::PASSWORD;

#[test]
fn open_publish_failed_keeps_the_node_open() {
    let r = case("open_publish_failed_node_stays_open");
    let net = Net::new();
    net.shared.plan.publish_fail.store(1, Ordering::SeqCst);
    assert_eq!(net.open(), r.req_text('b'), "reply is ok");
    assert_eq!(
        net.events(),
        r.net_events('c'),
        "the listener is stopped after the refusal"
    );
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(net.flags5(), "1,1,0,1,1");
    let st = net.state.net_status();
    assert_eq!(st.publish_failures, 1);
    assert_eq!(Shared::count(&net.shared.tor_publishes), 1);
    assert_eq!(
        counts(&net.shared.tor_starts, &net.shared.tor_stops),
        r.req_text('h')
    );
    assert_eq!(r.req_text('e'), "1,1");
    let port = net
        .shared
        .last_port()
        .expect("the port was offered to the Tor");
    assert!(!listener_up(port), "the failed listener is stopped");
    assert_eq!(net.probe_code(), "ok", "the node is open and usable");
}

#[test]
fn open_socks_failed_keeps_the_node_open_with_the_listener() {
    let r = case("open_socks_failed_node_stays_open");
    let net = Net::new();
    net.shared.plan.socks_fail.store(true, Ordering::SeqCst);
    assert_eq!(net.open(), r.req_text('b'));
    // the failed second Tor is stopped by the factory itself: no `socks.stop` through the core
    let expected: Vec<String> = r
        .net_events('c')
        .into_iter()
        .filter(|l| l != "socks.stop")
        .collect();
    assert_eq!(net.events(), expected);
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(net.flags5(), "1,1,1,0,1");
    assert_eq!(net.state.socks_port(), None);
    assert_eq!(Shared::count(&net.shared.socks_starts), 1);
    assert_eq!(r.req_text('e'), "1,1");
    assert_eq!(failures(&net), r.num('h'));
    let port = net.shared.last_port().expect("the listener was published");
    assert!(listener_up(port));
}

#[test]
fn publish_failure_counter_and_retry_window_to_autoclose() {
    let r = case("publish_retry_to_autoclose");
    let net = Net::new();
    net.shared.plan.publish_fail.store(1, Ordering::SeqCst);
    assert_eq!(net.open(), r#"{"ok":true}"#);
    let _ = net.events(); // the opening is `open_publish_failed_node_stays_open`
    let calls = || Shared::count(&net.shared.tor_publishes);
    let failures = || net.state.net_status().publish_failures;
    let mut seq = Vec::new();

    // PUBLISH_RETRY_MS - 1 after the failure: no attempt
    net.set_time(T0 + PUBLISH_RETRY_MS - 1);
    net.state
        .retry_publish()
        .expect("before the window: no attempt, no error");
    seq.push(format!("early:OK:{}:{}", calls(), failures()));
    assert!(net.events().is_empty(), "no attempt before the window");

    // exactly at the window: one attempt, it fails
    net.set_time(T0 + PUBLISH_RETRY_MS);
    net.shared.plan.publish_fail.store(1, Ordering::SeqCst);
    net.state
        .retry_publish()
        .expect("second failure: the node stays open");
    seq.push(format!("at_window:OK:{}:{}", calls(), failures()));
    assert_eq!(net.flags5(), "1,1,0,1,1");

    // the third failure in a row closes the node
    net.set_time(T0 + 2 * PUBLISH_RETRY_MS);
    net.shared.plan.publish_fail.store(1, Ordering::SeqCst);
    let e = net
        .state
        .retry_publish()
        .expect_err("third failure closes the node");
    assert_eq!(e.code, "TOR_START_FAILED");
    seq.push(format!("third:TOR_START_FAILED:{}:{}", calls(), failures()));

    // `send` of Python says NETWORK_FAILURE where `retry_publish` is Ok
    assert_eq!(
        seq.join("|"),
        r.req_text('b').replace("NETWORK_FAILURE", "OK")
    );
    assert_eq!(net.events(), r.net_events('c'), "the order of the stops");
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(net.state.net_status(), all_down());
    assert_eq!(
        counts(&net.shared.tor_starts, &net.shared.tor_stops),
        r.req_text('e')
    );
    assert_eq!(Shared::count(&net.shared.socks_stops), r.num('f'));
    assert!(!net.state.node_open(), "the node is closed");
    assert_eq!(net.probe_code(), "NODE_NOT_OPEN");
}

#[test]
fn publish_retry_success_resets_the_counter() {
    let r = case("publish_retry_success_resets");
    let net = Net::new();
    net.shared.plan.publish_fail.store(2, Ordering::SeqCst);
    assert_eq!(net.open(), r#"{"ok":true}"#);
    assert_eq!(net.state.net_status().publish_failures, 1);
    net.set_time(T0 + PUBLISH_RETRY_MS);
    net.state.retry_publish().expect("second failure");
    assert_eq!(net.state.net_status().publish_failures, 2);
    net.set_time(T0 + 2 * PUBLISH_RETRY_MS);
    net.state
        .retry_publish()
        .expect("the third attempt succeeds");
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(failures(&net), r.num('e'));
    assert_eq!(Shared::count(&net.shared.tor_publishes), r.num('f'));
    assert_eq!(
        counts(&net.shared.tor_starts, &net.shared.tor_stops),
        r.req_text('g')
    );
    let port = net.shared.last_port().expect("a port");
    assert!(listener_up(port), "the third listener is up");
    // with the listener up there is nothing to retry
    net.set_time(T0 + 5 * PUBLISH_RETRY_MS);
    net.state.retry_publish().expect("nothing to do");
    assert_eq!(Shared::count(&net.shared.tor_publishes), 3);
}

// ------------------------------------------------------------------------------ close

#[test]
fn close_ok_stops_in_the_reverse_order() {
    let r = case("close_ok_order");
    let net = Net::new();
    net.open();
    let _ = net.events();
    let port = net.shared.last_port().expect("port");
    assert_eq!(net.close(), r.req_text('b'));
    assert_eq!(net.events(), r.net_events('c'));
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(net.state.net_status(), all_down());
    assert_eq!(
        counts(&net.shared.tor_starts, &net.shared.tor_stops),
        r.req_text('e')
    );
    assert_eq!(
        counts(&net.shared.socks_starts, &net.shared.socks_stops),
        r.req_text('f')
    );
    assert_eq!(net.state.socks_port(), None);
    assert!(!listener_up(port), "the listener is stopped");

    let twice = case("close_twice");
    assert_eq!(net.close(), twice.req_text('b'));
    assert_eq!(net.events(), twice.net_events('c'));
    let after = case("commands_after_close");
    assert_eq!(net.probe_code(), code_of(&after.req_text('b')));
    assert_eq!(net.flags5(), after.flags5('d'));
}

#[test]
fn close_without_listener_stops_socks_and_tor() {
    let r = case("close_without_listener");
    let net = Net::new();
    net.shared.plan.publish_fail.store(1, Ordering::SeqCst);
    net.open();
    let _ = net.events();
    assert_eq!(net.close(), r.req_text('b'));
    assert_eq!(net.events(), r.net_events('c'));
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(
        counts(&net.shared.tor_starts, &net.shared.tor_stops),
        r.req_text('e')
    );
    assert_eq!(failures(&net), r.num('f'));
}

#[test]
fn close_without_socks_stops_listener_and_tor() {
    let r = case("close_without_socks");
    let net = Net::new();
    net.shared.plan.socks_fail.store(true, Ordering::SeqCst);
    net.open();
    let _ = net.events();
    assert_eq!(net.close(), r.req_text('b'));
    assert_eq!(net.events(), r.net_events('c'));
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(
        counts(&net.shared.tor_starts, &net.shared.tor_stops),
        r.req_text('e')
    );
    assert_eq!(
        Shared::count(&net.shared.socks_stops),
        0,
        "no second Tor to stop"
    );
}

#[test]
fn close_all_of_the_state_is_the_same_order_and_idempotent() {
    let r = case("close_all_order");
    let net = Net::new();
    net.open();
    let _ = net.events();
    net.state.close();
    assert_eq!(net.events(), r.net_events('c'));
    assert_eq!(net.flags5(), r.flags5('d'));
    let again = case("close_all_twice");
    net.state.close();
    assert_eq!(
        net.events(),
        again.net_events('c'),
        "the second close stops nothing"
    );
    assert_eq!(net.flags5(), again.flags5('d'));
    assert_eq!(counts(&net.shared.tor_starts, &net.shared.tor_stops), "1,1");
    assert_eq!(
        counts(&net.shared.socks_starts, &net.shared.socks_stops),
        "1,1"
    );
}

#[test]
fn autoclose_stops_in_the_order_of_close() {
    let r = case("autoclose_order");
    let net = Net::new();
    net.shared.plan.publish_fail.store(3, Ordering::SeqCst);
    net.open();
    net.set_time(T0 + PUBLISH_RETRY_MS);
    net.state.retry_publish().expect("second failure");
    let _ = net.events();
    net.set_time(T0 + 2 * PUBLISH_RETRY_MS);
    let e = net
        .state
        .retry_publish()
        .expect_err("the third failure closes the node");
    assert_eq!(
        e.code,
        r.req_text('b')
            .replace(r#"{"ok":false,"code":""#, "")
            .replace("\"}", "")
    );
    assert_eq!(net.events(), r.net_events('c'));
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(
        counts(&net.shared.tor_starts, &net.shared.tor_stops),
        r.req_text('e')
    );
    assert_eq!(
        counts(&net.shared.socks_starts, &net.shared.socks_stops),
        r.req_text('f')
    );
    assert_eq!(failures(&net), r.num('g'));
    assert_eq!(Shared::count(&net.shared.tor_publishes), r.num('h'));
}

#[test]
fn close_while_a_failed_publication_left_no_listener_does_not_probe_a_stale_port() {
    // After a refused publication the listener is stopped; closing must not need it.
    let net = Net::new();
    net.shared.plan.publish_fail.store(1, Ordering::SeqCst);
    net.open();
    let port = net.shared.last_port().expect("port");
    assert!(!listener_up(port));
    assert_eq!(net.close(), r#"{"ok":true}"#);
    assert_eq!(net.state.net_status(), all_down());
}

// ------------------------------------------------------------------------------ reopen

#[test]
fn reopen_after_close_gives_the_same_seed_and_address() {
    let r = case("reopen_ok");
    let net = Net::new();
    assert_eq!(net.open(), r.req_text('b'));
    assert_eq!(net.close(), r#"{"ok":true}"#);
    assert_eq!(net.open(), r#"{"ok":true}"#);
    assert_eq!(
        net.events(),
        r.net_events('c'),
        "the events of the whole sequence"
    );
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(
        counts(&net.shared.tor_starts, &net.shared.socks_made),
        r.req_text('e')
    );
    let seeds = net.shared.seeds();
    assert_eq!(seeds.len(), 2);
    assert_eq!(seeds[0], seeds[1], "the same onion seed");
    assert_eq!(seeds[0], onion_seed());
    assert_eq!(r.num('f'), 1);
    let a1 = onion_address_of(&seeds[0]);
    let a2 = onion_address_of(&seeds[1]);
    assert_eq!(a1, a2, "the same address");
    assert_eq!(r.num('g'), 1);
    assert_eq!(counts(&net.shared.tor_starts, &net.shared.tor_stops), "2,1");
    assert_eq!(
        counts(&net.shared.socks_starts, &net.shared.socks_stops),
        "2,1"
    );
    let port = net.shared.last_port().expect("port");
    assert!(listener_up(port), "the new listener is up");
}

#[test]
fn reopen_after_tor_failure() {
    let r = case("reopen_after_tor_failure");
    let net = Net::new();
    net.shared.plan.tor_fail.store(true, Ordering::SeqCst);
    assert_eq!(net.open(), r.req_text('b'));
    net.shared.plan.tor_fail.store(false, Ordering::SeqCst);
    assert_eq!(net.open(), r.req_text('f'));
    let expected: Vec<String> = r
        .net_events('c')
        .into_iter()
        .enumerate()
        .filter(|(i, l)| !(l == "tor.stop" && *i == 1))
        .map(|(_, l)| l)
        .collect();
    assert_eq!(net.events(), expected);
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(Shared::count(&net.shared.tor_starts), r.num('e'));
    assert!(net.state.net_status().listener, "{}", r.req_text('g'));
    let seeds = net.shared.seeds();
    assert_eq!(onion_address_of(&seeds[0]), onion_address_of(&seeds[1]));
    assert_eq!(r.num('h'), 1);
}

#[test]
fn reopen_after_autoclose() {
    let r = case("reopen_after_autoclose");
    let net = Net::new();
    net.shared.plan.publish_fail.store(3, Ordering::SeqCst);
    net.open();
    net.set_time(T0 + PUBLISH_RETRY_MS);
    net.state.retry_publish().expect("second failure");
    net.set_time(T0 + 2 * PUBLISH_RETRY_MS);
    let e = net.state.retry_publish().expect_err("third failure");
    assert_eq!(e.code, "TOR_START_FAILED");
    assert_eq!(net.open(), r.req_text('f'));
    assert_eq!(net.events(), r.net_events('c'));
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(Shared::count(&net.shared.tor_starts), r.num('e'));
    assert!(
        net.state.net_status().listener,
        "the address is published again"
    );
    assert_eq!(failures(&net), r.num('h'));
    assert_eq!(r.req_text('g'), "1");
    let seeds = net.shared.seeds();
    assert_eq!(onion_address_of(&seeds[0]), onion_address_of(&seeds[1]));
}

#[test]
fn open_close_three_times() {
    let r = case("open_close_three_times");
    let net = Net::new();
    let mut codes = Vec::new();
    for _ in 0..3 {
        codes.push(code_of(&net.open()));
        codes.push(code_of(&net.close()));
    }
    assert_eq!(codes.join(","), r.req_text('b'));
    assert_eq!(net.events(), r.net_events('c'));
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(
        counts(&net.shared.tor_starts, &net.shared.socks_made),
        r.req_text('e')
    );
    assert_eq!(
        counts(&net.shared.tor_starts, &net.shared.tor_stops),
        "3,3",
        "tor starts and stops"
    );
    assert_eq!(
        counts(&net.shared.socks_starts, &net.shared.socks_stops),
        "3,3"
    );
    let seeds = net.shared.seeds();
    let first = onion_address_of(&seeds[0]);
    assert!(
        seeds.iter().all(|s| onion_address_of(s) == first),
        "one address"
    );
    assert_eq!(r.num('h'), 1);
}

// ------------------------------------------------------------------------------ address

#[test]
fn address_of_the_onion_seed_matches_the_reference() {
    let r = case("address_of_onion_seed");
    let addr = onion_address_of(&onion_seed());
    assert_eq!(sha_text(&addr), r.req_text('b'));
    assert_eq!(addr.len(), r.num('g'));
    assert_eq!(addr.len(), 62);
    assert!(addr.ends_with(".onion"));
    assert!(
        addr[..56]
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)),
        "56 base32 characters"
    );
    assert_ne!(
        addr,
        onion_address_of(&support_239::ik_seed()),
        "another seed, another address"
    );
    assert_eq!(addr, onion_address_of(&onion_seed()), "deterministic");
    assert_eq!(
        (
            r.req_text('c'),
            r.req_text('d'),
            r.req_text('e'),
            r.req_text('f')
        ),
        ("1".into(), "1".into(), "1".into(), "1".into())
    );
}

#[test]
fn address_is_the_same_after_open_close_open() {
    let r = case("address_open_close_open");
    let net = Net::new();
    net.open();
    net.close();
    net.open();
    let seeds = net.shared.seeds();
    assert_eq!(seeds.len(), 2);
    let a_open = onion_address_of(&seeds[0]);
    assert_eq!(sha_text(&a_open), r.req_text('b'));
    assert_eq!(onion_address_of(&seeds[1]), a_open);
    assert_eq!(onion_address_of(&onion_seed()), a_open);
    assert_eq!((r.req_text('c'), r.req_text('d')), ("1".into(), "1".into()));
}

#[test]
fn drop_of_the_state_stops_the_network() {
    let net = Net::new();
    net.open();
    let shared = std::sync::Arc::clone(&net.shared);
    let port = shared.last_port().expect("port");
    assert!(listener_up(port));
    drop(net);
    assert_eq!(counts(&shared.tor_starts, &shared.tor_stops), "1,1");
    assert_eq!(counts(&shared.socks_starts, &shared.socks_stops), "1,1");
    assert!(!listener_up(port), "the listener is stopped with the state");
}

#[test]
fn state_without_network_started_is_all_down() {
    let net = Net::with_store(Store::Seeded);
    assert_eq!(net.state.net_status(), all_down());
    assert_eq!(net.state.socks_port(), None);
    assert!(!net.state.node_open());
    let _: &CoreState = &net.state;
}
