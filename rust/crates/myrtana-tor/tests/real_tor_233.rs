//! Task 233, steps 6.3-6.5: integration tests over a REAL Tor and the real Tor network (onion
//! service published by `TorNode`, client `SocksTor`, `OnionSender`, `OnionListener`). All tests
//! are `#[ignore]`: they need the path of tor in MYRTANA_TOR_PATH (tor 0.4.9.16 or newer; for the
//! network tests a working Internet connection, a bootstrap and a descriptor publication take
//! minutes). Run explicitly:
//!
//!   MYRTANA_TOR_PATH="C:/Program Files/Myrtana/tor/tor.exe" \
//!     cargo test -p myrtana-tor --test real_tor_233 -- --ignored
//!
//! Without MYRTANA_TOR_PATH the tests FAIL with an explicit text (never skip silently).
//!
//! Compared with the Python reference `tests/data/proto_233/py_onion_233.json` (records made over
//! the real network; no key or address in them):
//!   tor_keys-00 (offline node: c publish returned the address, d keys gone after stop, e not
//!   observable, f / g error texts, h restart with the seed and publish give the same address,
//!   a SHA-256 of the address);
//!   tor_deliver-00 (REQ -> RES over onion: what the listener saw = REQ, stats flags, frame-log
//!   row, the address is v3 form, the node and client logs hold no onion address);
//!   tor_env-00 (DATA_ENVELOPE -> ACK_BUNDLE: reply type 3, length 116, frame-log row);
//!   tor_err-00 / tor_err-01 (rate_limited -> type 0x10 length 134, stale -> type 0x11 length
//!   130, the frame-log rows).
//! LIMIT: the Python scenarios tor_env / tor_err run the whole protocol (Alice and Bob, signatures,
//! decisions: fields c, d, e, g, h of tor_env and d, e, f, g of tor_err). Here the handler of the
//! listener is a synthetic packet table, so only the transport part is compared (reply type and
//! length, the frame-log rows); the protocol decisions are covered by the protocol tests of
//! myrtana-proto.

mod support_233;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use myrtana_tor::listener::{ListenerConfig, OnionListener};
use myrtana_tor::node::{NodeSeed, STARTUP_TIMEOUT, SocksTor, TorNode};
use myrtana_tor::safecookie::NONCE_LEN;
use myrtana_tor::sender::OnionSender;
use myrtana_tor::texts;
use myrtana_tor::transport::{RouteFailed, RouteReply};
use sha2::{Digest, Sha512};
use support_233::{packet, record, req, res, rows, sha256_hex};

const IGNORE: &str = "real Tor: needs MYRTANA_TOR_PATH and (network tests) the Tor network; \
                      run: cargo test -p myrtana-tor --test real_tor_233 -- --ignored";

fn tor_path() -> PathBuf {
    let p = std::env::var("MYRTANA_TOR_PATH")
        .expect("MYRTANA_TOR_PATH is not set: the real-Tor tests need the path of tor");
    assert!(!p.trim().is_empty(), "MYRTANA_TOR_PATH is empty");
    let p = PathBuf::from(p);
    assert!(p.is_file(), "MYRTANA_TOR_PATH does not point to a file");
    p
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Synthetic "random" bytes (the workspace has no random source): SHA-512 of the time, the pid
/// and a counter. Only for throw-away test nodes.
fn fresh_bytes() -> Vec<u8> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let mut h = Sha512::new();
    h.update(nanos.to_be_bytes());
    h.update(std::process::id().to_be_bytes());
    h.update(COUNTER.fetch_add(1, Ordering::SeqCst).to_be_bytes());
    h.finalize().to_vec()
}

fn fill(n: &mut [u8; NONCE_LEN]) {
    let b = fresh_bytes();
    n.copy_from_slice(&b[..NONCE_LEN]);
}

/// Any run of 56 base32 characters (an onion address body) in the text.
fn has_onion_token(text: &str) -> bool {
    text.to_lowercase()
        .split(|c: char| !(c.is_ascii_lowercase() || ('2'..='7').contains(&c)))
        .any(|t| t.len() >= 56)
}

#[test]
#[ignore = "real Tor: needs MYRTANA_TOR_PATH; run: cargo test -p myrtana-tor --test real_tor_233 -- --ignored"]
fn offline_node_publishes_and_restarts_with_the_same_address() {
    let _ = IGNORE;
    let r = record("tor_keys-00");
    let seed = Sha512::digest(b"myrtana-233-synthetic-seed").to_vec();
    let other = Sha512::digest(b"myrtana-233-other-seed").to_vec();
    let mut node = TorNode::new(NodeSeed::Master(&seed)).expect("node");
    node.set_tor_path(Some(tor_path()));
    let addr = node.onion_address().to_owned();
    assert_eq!(sha256_hex(addr.as_bytes()), r.req_text('a'));
    node.start(None, &mut fill).expect("start (offline tor)");
    assert!(node.is_running());
    let id = node.publish(None).expect("publish");
    assert_eq!(
        format!("{id}.onion"),
        addr,
        "published address is the derived one (c)"
    );
    node.stop();
    assert!(!node.has_keys(), "d");
    assert!(!node.is_running());
    let e = node.start(None, &mut fill).expect_err("keys erased");
    assert_eq!(e.to_string(), r.req_text('f'));
    let e = node
        .start(Some(NodeSeed::Master(&other)), &mut fill)
        .expect_err("foreign seed");
    assert_eq!(e.to_string(), r.req_text('g'));
    assert_eq!(e.to_string(), texts::SEED_DOES_NOT_MATCH);
    node.start(Some(NodeSeed::Master(&seed)), &mut fill)
        .expect("restart with the seed");
    let id = node.publish(None).expect("publish again");
    assert_eq!(format!("{id}.onion"), addr, "h");
    node.stop();
    assert!(!node.has_keys());
}

/// A client tor with network, bootstrapped; its sender with a 60 s timeout.
fn client() -> (SocksTor, OnionSender) {
    let mut c = SocksTor::new(true, STARTUP_TIMEOUT, false);
    c.set_tor_path(Some(tor_path()));
    c.start(&mut fill).expect("client tor start");
    assert!(
        c.wait_bootstrapped(Duration::from_secs(180)),
        "client tor did not bootstrap within 180 s"
    );
    let s = c.sender(Duration::from_secs(60)).expect("sender");
    (c, s)
}

/// A node with network, a listener on it with the given handler, published; waits for the node to
/// bootstrap. Returns (node, listener, the address `<56>.onion`).
fn service(
    make: impl FnOnce() -> Box<dyn FnMut(&[u8]) -> Result<RouteReply, RouteFailed> + Send>
    + Send
    + 'static,
) -> (TorNode, OnionListener, String) {
    let mut node = TorNode::with_options(NodeSeed::Master(&fresh_bytes()), true, STARTUP_TIMEOUT)
        .expect("node");
    node.set_tor_path(Some(tor_path()));
    node.start(None, &mut fill).expect("node start");
    let mut lst = OnionListener::new(make, ListenerConfig::default()).expect("listener");
    lst.start().expect("listener start");
    let id = lst.publish(&mut node).expect("publish");
    let addr = format!("{id}.onion");
    assert_eq!(addr, node.onion_address());
    let deadline = Instant::now() + Duration::from_secs(180);
    while Instant::now() < deadline && !node.log_text().contains("Bootstrapped 100%") {
        thread::sleep(Duration::from_millis(500));
    }
    assert!(
        node.log_text().contains("Bootstrapped 100%"),
        "the node tor did not bootstrap within 180 s"
    );
    (node, lst, addr)
}

/// `send_retry`: the descriptor takes time to spread, so the send is repeated (window 600 s, a
/// pause of 15 s). The window covers a hung rendezvous circuit that Tor holds for about three
/// minutes before it abandons it (diagnosis 2026-12-09: no RENDEZVOUS2 from the service, a 60 s
/// socket timeout per attempt, a new circuit after about 3 minutes). Returns the reply and the
/// number of attempts.
fn send_retry(sender: &OnionSender, addr: &str, p: &[u8]) -> (Vec<u8>, u32) {
    let deadline = Instant::now() + Duration::from_secs(600);
    let mut attempts = 0;
    while Instant::now() < deadline {
        attempts += 1;
        if let Ok(Some(r)) = sender.send(addr, p) {
            return (r, attempts);
        }
        thread::sleep(Duration::from_secs(15));
    }
    panic!("delivery over onion failed after {attempts} attempts");
}

/// The rows of the log must be the reference rows; with a retry (attempts > 1) the log may hold
/// repeated rows, so then every row must equal one of the reference rows ignoring the sequence.
fn check_rows(got: &str, want: &str, attempts: u32, what: &str) {
    if attempts == 1 {
        assert_eq!(got, want, "{what}: frame log");
        return;
    }
    let strip = |s: &str| -> Vec<String> {
        s.lines()
            .map(|l| l.split_once(' ').expect("row").1.to_owned())
            .collect()
    };
    let want_rows = strip(want);
    let got_rows = strip(got);
    assert!(got_rows.len() >= want_rows.len(), "{what}: {got:?}");
    for g in &got_rows {
        assert!(want_rows.contains(g), "{what}: unexpected row {g:?}");
    }
}

#[test]
#[ignore = "real Tor: needs MYRTANA_TOR_PATH and the Tor network; run: cargo test -p myrtana-tor --test real_tor_233 -- --ignored"]
fn deliver_over_onion_req_res_data_ack_and_errors() {
    let (mut client_tor, sender) = client();

    // 1. REQ -> RES (tor_deliver-00)
    let d = record("tor_deliver-00");
    let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let seen2 = Arc::clone(&seen);
    let (mut node, mut lst, addr) = service(move || {
        Box::new(move |p: &[u8]| {
            seen2.lock().expect("lock").push(p.to_vec());
            Ok(RouteReply::bytes(res()))
        })
    });
    let (reply, attempts) = send_retry(&sender, &addr, &req());
    thread::sleep(Duration::from_millis(500));
    assert_eq!(reply, res());
    assert_eq!(reply, d.req_bytes('b'));
    assert_eq!(
        seen.lock().expect("lock").first(),
        Some(&req()),
        "c: the listener saw REQ"
    );
    assert_eq!(req(), d.req_bytes('a'));
    let st = lst.stats();
    assert!(
        st.accepted >= 1 && st.frames >= 1 && st.replies >= 1,
        "d: {st:?}"
    );
    assert_eq!(st.dropped, 0);
    check_rows(
        &rows(&lst.frame_log()),
        &d.req_text('e'),
        attempts,
        "tor_deliver",
    );
    // f: the address is the v3 form
    assert_eq!(addr.len(), 62);
    assert!(myrtana_tor::sender::onion_host(&addr).is_ok());
    // g: no onion address in the logs of the node and the client
    let (nl, cl) = (node.log_text(), client_tor.log_text());
    assert!(
        !nl.contains(&addr) && !cl.contains(&addr),
        "address in a log"
    );
    assert!(
        !has_onion_token(&nl) && !has_onion_token(&cl),
        "an onion token in a log"
    );
    assert!(attempts >= 1);
    lst.stop().expect("stop");
    node.stop();

    // 2. DATA_ENVELOPE -> ACK_BUNDLE (tor_env-00): transport level, synthetic handler
    let e = record("tor_env-00");
    let ack_type = u8::try_from(e.num('a')).expect("type");
    let ack_len = e.num('b') as usize;
    assert_eq!((ack_type, ack_len), (3, 116));
    let ack = packet([2, ack_type], ack_len, 0x77);
    let ack2 = ack.clone();
    let (mut node, mut lst, addr) =
        service(move || Box::new(move |_| Ok(RouteReply::bytes(ack2.clone()))));
    let envelope = packet([2, 0], 157, 0x55);
    let (reply, attempts) = send_retry(&sender, &addr, &envelope);
    assert_eq!(reply[1], ack_type);
    assert_eq!(reply.len(), ack_len);
    assert_eq!(reply, ack);
    check_rows(
        &rows(&lst.frame_log()),
        &e.req_text('f'),
        attempts,
        "tor_env",
    );
    lst.stop().expect("stop");
    node.stop();

    // 3. ERR_RATE_LIMITED / ERR_STALE_REQUEST (tor_err-00 / 01): the reply depends on the request
    let (e0, e1) = (record("tor_err-00"), record("tor_err-01"));
    assert_eq!(
        (e0.req_text('a'), e1.req_text('a')),
        ("rate_limited".into(), "stale".into())
    );
    let (t0, l0) = (e0.num('b') as u8, e0.num('c') as usize);
    let (t1, l1) = (e1.num('b') as u8, e1.num('c') as usize);
    assert_eq!((t0, l0, t1, l1), (0x10, 134, 0x11, 130));
    let (rl_req, st_req) = (packet([2, 1], 171, 0x01), packet([2, 1], 171, 0x02));
    let (rl_req2, st_req2) = (rl_req.clone(), st_req.clone());
    let (mut node, mut lst, addr) = service(move || {
        Box::new(move |p: &[u8]| {
            if p == rl_req2 {
                Ok(RouteReply::bytes(packet([2, t0], l0, 0)))
            } else if p == st_req2 {
                Ok(RouteReply::bytes(packet([2, t1], l1, 0)))
            } else {
                Err(RouteFailed)
            }
        })
    });
    let (r0, a0) = send_retry(&sender, &addr, &rl_req);
    assert_eq!((r0[1], r0.len()), (t0, l0));
    check_rows(
        &rows(&lst.frame_log()),
        &e0.req_text('h'),
        a0,
        "tor_err rate_limited",
    );
    let (r1, a1) = send_retry(&sender, &addr, &st_req);
    assert_eq!((r1[1], r1.len()), (t1, l1));
    check_rows(
        &rows(&lst.frame_log()),
        &e1.req_text('h'),
        a0 + a1 - 1,
        "tor_err stale",
    );
    lst.stop().expect("stop");
    node.stop();
    client_tor.stop();
}
