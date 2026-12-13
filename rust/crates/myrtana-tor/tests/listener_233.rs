//! Task 233, step 6.3: `OnionListener` on loopback (the handler is a closure given as the route
//! factory; it runs in the owning thread), the frame log, the counters.
//!
//! Compared with the Python reference `tests/data/proto_233/py_onion_233.json`:
//!   listener-00..16 (scenario outcome, route calls, "accepted;frames;replies;dropped", frame-log
//!   rows). listener-12 (max-connections-2): the `dropped` field is "-" (not stable) in the
//!   reference, so only the flag `dropped >= 1` and the other three counters are compared.
//!   listener-08 (reply-not-bytes) is a Python-only case (the handler returned a `str`); the type
//!   `RouteReply` cannot express it, see `reply_not_bytes_is_python_only`.
//!   lctor-02..09 (constructor ValueError texts; lctor-01 route-str, lctor-03 read-timeout-none and
//!   lctor-08 max-frames-bool are Python-only type errors), lctor-10..13 (life-cycle texts).
//! Own tests: the queue of replies in order, `FrameRecord::log_line` word for word (the INFO line
//! of Python), `FRAME_LOG_MAX`, the handler decision names in the log. No Tor.

mod support_233;

use std::io::Write;
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use myrtana_tor::frame::{L_MAX, MAX_PACKET, encode_frame, read_frame};
use myrtana_tor::listener::{
    FRAME_LOG_MAX, FrameRecord, ListenerConfig, ListenerStats, OnionListener,
    REASON_ROUTE_EXCEPTION,
};
use myrtana_tor::node::{NodeSeed, TorNode};
use myrtana_tor::texts;
use myrtana_tor::transport::{Route, RouteFailed, RouteReply};
use myrtana_tor::{OnionError, ValueError};
use support_233::{Rec, hex, packet, req, res, rows};

type Handler = Box<dyn FnMut(&[u8]) -> Result<RouteReply, RouteFailed> + Send>;

/// A started listener, the number of handler calls, its port.
struct Rig {
    lst: OnionListener,
    port: u16,
    calls: Arc<AtomicUsize>,
}

fn rig(make: impl FnOnce() -> Handler + Send + 'static, cfg: ListenerConfig) -> Rig {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let mut lst = OnionListener::new(
        move || {
            let mut inner = make();
            move |p: &[u8]| {
                counter.fetch_add(1, Ordering::SeqCst);
                inner(p)
            }
        },
        cfg,
    )
    .expect("listener");
    let port = lst.start().expect("start");
    assert_eq!(lst.port(), Some(port));
    Rig { lst, port, calls }
}

fn const_route() -> Handler {
    Box::new(|_| Ok(RouteReply::bytes(res())))
}

fn connect(port: u16) -> TcpStream {
    let s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(6))).ok();
    s
}

/// `closed(s, wait)`: the server closed the connection (end of data or a reset) within `wait`.
fn closed(s: &mut TcpStream, wait: Duration) -> bool {
    use std::io::Read;
    s.set_read_timeout(Some(wait)).expect("timeout");
    let mut b = [0u8; 1];
    match s.read(&mut b) {
        Ok(n) => n == 0,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ),
    }
}

/// `rt(connect)`: a new connection, one REQ frame, the reply (`None`: no reply frame).
fn roundtrip(port: u16) -> Option<Vec<u8>> {
    let mut s = connect(port);
    s.write_all(&encode_frame(&req()).expect("frame")).ok()?;
    read_frame(&mut s, Some(Duration::from_secs(5)))
        .ok()
        .flatten()
}

struct Done {
    outcome: String,
    calls: usize,
    stats: ListenerStats,
    log: Vec<FrameRecord>,
}

/// Runs the scenario, stops the listener (so every counter is final) and collects the results.
fn finish(mut r: Rig, outcome: String) -> Done {
    r.lst.stop().expect("stop");
    Done {
        outcome,
        calls: r.calls.load(Ordering::SeqCst),
        stats: r.lst.stats(),
        log: r.lst.frame_log(),
    }
}

fn stats_text(s: &ListenerStats) -> String {
    format!("{};{};{};{}", s.accepted, s.frames, s.replies, s.dropped)
}

fn check_record(d: &Done, r: &Rec, stable: bool) {
    let id = &r.id;
    assert_eq!(d.outcome, r.req_text('c'), "{id}: outcome");
    assert_eq!(d.calls as u64, r.num('d'), "{id}: route calls");
    if stable {
        assert_eq!(stats_text(&d.stats), r.req_text('e'), "{id}: stats");
    } else {
        // "-" in the reference: the last counter is not stable
        let want = r.req_text('e');
        assert!(want.ends_with(";-"), "{id}");
        let head = format!(
            "{};{};{}",
            d.stats.accepted, d.stats.frames, d.stats.replies
        );
        assert_eq!(format!("{head};-"), want, "{id}: stats");
    }
    assert_eq!(
        rows(&d.log),
        r.text('f').unwrap_or_default(),
        "{id}: frame log"
    );
}

fn lrec(name: &str) -> Rec {
    support_233::records("listener")
        .into_iter()
        .find(|r| r.text('a').as_deref() == Some(name))
        .unwrap_or_else(|| panic!("no listener record {name}"))
}

/// `sc_raw`: send raw bytes, report the closing, then a round trip on a new connection.
fn raw_scenario(
    make: impl FnOnce() -> Handler + Send + 'static,
    raw: Vec<u8>,
    then_roundtrip: bool,
) -> Done {
    let r = rig(make, ListenerConfig::default());
    let mut s = connect(r.port);
    s.write_all(&raw).expect("write raw");
    let mut out = if closed(&mut s, Duration::from_secs(6)) {
        "closed".to_owned()
    } else {
        "open".to_owned()
    };
    if then_roundtrip {
        out += if roundtrip(r.port).as_deref() == Some(&res()[..]) {
            "+reply"
        } else {
            "+noreply"
        };
    }
    finish(r, out)
}

#[test]
fn basic_request_gets_the_reply() {
    let r = rig(const_route, ListenerConfig::default());
    let got = roundtrip(r.port).expect("reply");
    assert_eq!(got, res());
    let d = finish(r, format!("reply:{}", hex(&got)));
    check_record(&d, &lrec("basic"), true);
    // the frame log row without decision names, as the generator prints it
    assert_eq!(rows(&d.log), "1 T_REQ_CONTACT None None True 3731");
}

#[test]
fn handler_without_reply_leaves_the_connection_silent() {
    let r = rig(
        || Box::new(|_| Ok(RouteReply::none())),
        ListenerConfig::default(),
    );
    let mut s = connect(r.port);
    s.write_all(&encode_frame(&req()).expect("frame"))
        .expect("write");
    // nothing comes back within 0.7 s (the reference "silent")
    let silent = !closed(&mut s, Duration::from_millis(700));
    drop(s);
    let d = finish(r, if silent { "silent" } else { "data" }.to_owned());
    check_record(&d, &lrec("route-none"), true);
    assert_eq!(d.stats.replies, 0);
    assert_eq!(d.stats.dropped, 0);
}

#[test]
fn bad_frames_close_the_connection_and_the_listener_goes_on() {
    let mut unknown = 2u32.to_be_bytes().to_vec();
    unknown.extend_from_slice(&[0xff, 0xff]);
    let mut below = 50u32.to_be_bytes().to_vec();
    below.extend_from_slice(&req()[..50]);
    for (name, raw, then) in [
        (
            "len-3750",
            ((MAX_PACKET + 1) as u32).to_be_bytes().to_vec(),
            true,
        ),
        ("len-ffffffff", u32::MAX.to_be_bytes().to_vec(), true),
        ("unknown-type-2", unknown, true),
        ("below-min", below, false),
        ("len-0", 0u32.to_be_bytes().to_vec(), false),
    ] {
        let d = raw_scenario(const_route, raw, then);
        check_record(&d, &lrec(name), true);
        // the bad frame never reached the handler or the log
        assert!(d.outcome.starts_with("closed"), "{name}");
        assert!(d.stats.dropped >= 1, "{name}");
    }
}

#[test]
fn handler_failure_closes_only_that_connection() {
    let first = Arc::new(AtomicUsize::new(0));
    let d = raw_scenario(
        {
            let first = Arc::clone(&first);
            move || {
                Box::new(move |_| {
                    if first.fetch_add(1, Ordering::SeqCst) == 0 {
                        Err(RouteFailed)
                    } else {
                        Ok(RouteReply::bytes(res()))
                    }
                })
            }
        },
        encode_frame(&req()).expect("frame"),
        true,
    );
    check_record(&d, &lrec("route-exception"), true);
    assert_eq!(d.log[0].reason.as_deref(), Some(REASON_ROUTE_EXCEPTION));
    assert_eq!(REASON_ROUTE_EXCEPTION, "ROUTE_EXCEPTION");
    assert_eq!(d.log[0].action, None);
    assert!(!d.log[0].replied);
}

#[test]
fn reply_not_bytes_is_python_only() {
    // listener-08: `route` returned "string" in Python; the record is "no reply, not dropped
    // twice". `RouteReply.reply` is `Option<Vec<u8>>`: a non-bytes reply does not exist in Rust.
    let r = lrec("reply-not-bytes");
    assert_eq!(r.req_text('c'), "closed+reply");
    assert_eq!(r.req_text('e'), "2;2;1;1");
}

#[test]
fn reply_too_large_is_logged_then_the_connection_is_dropped() {
    let big = packet([2, 3], MAX_PACKET + 2, 0);
    let d = raw_scenario(
        move || Box::new(move |_| Ok(RouteReply::bytes(big.clone()))),
        encode_frame(&req()).expect("frame"),
        false,
    );
    check_record(&d, &lrec("reply-too-large"), true);
    assert_eq!(d.log[0].reply_len, 3751);
    assert!(d.log[0].replied);
    assert_eq!((d.stats.replies, d.stats.dropped), (0, 1));
}

#[test]
fn several_frames_on_one_connection_are_answered_in_order() {
    let r = rig(const_route, ListenerConfig::default());
    let mut s = connect(r.port);
    let mut got = Vec::new();
    for _ in 0..3 {
        s.write_all(&encode_frame(&req()).expect("frame"))
            .expect("write");
        got.push(read_frame(&mut s, Some(Duration::from_secs(5))).expect("read") == Some(res()));
    }
    assert_eq!(got, [true, true, true]);
    let out = format!(
        "replies:{}",
        got.iter()
            .map(|x| if *x { "1" } else { "0" })
            .collect::<Vec<_>>()
            .join(",")
    );
    drop(s);
    let d = finish(r, out);
    check_record(&d, &lrec("multi-frame"), true);
}

#[test]
fn two_frames_in_one_write() {
    let r = rig(const_route, ListenerConfig::default());
    let mut s = connect(r.port);
    let mut both = encode_frame(&req()).expect("frame");
    both.extend_from_slice(&both.clone());
    s.write_all(&both).expect("write");
    let n = (0..2)
        .filter(|_| read_frame(&mut s, Some(Duration::from_secs(5))).expect("read") == Some(res()))
        .count();
    drop(s);
    let d = finish(r, format!("replies:{n}"));
    check_record(&d, &lrec("two-in-one"), true);
}

#[test]
fn reply_queue_keeps_the_order_of_the_requests() {
    // the replies differ by the call number: 1, 2, 3 must come back as 1, 2, 3
    let n = Arc::new(AtomicUsize::new(0));
    let r = rig(
        {
            let n = Arc::clone(&n);
            move || {
                Box::new(move |_| {
                    let k = n.fetch_add(1, Ordering::SeqCst) as u8 + 1;
                    Ok(RouteReply::bytes(packet([2, 5], 3731, k)))
                })
            }
        },
        ListenerConfig::default(),
    );
    let mut s = connect(r.port);
    let mut all = Vec::new();
    for _ in 0..3 {
        all.extend_from_slice(&encode_frame(&req()).expect("frame"));
    }
    s.write_all(&all).expect("write three frames at once");
    for want in 1..=3u8 {
        let p = read_frame(&mut s, Some(Duration::from_secs(5)))
            .expect("read")
            .expect("reply");
        assert_eq!(p[2], want);
        assert_eq!(p.len(), 3731);
    }
    drop(s);
    let d = finish(r, String::new());
    assert_eq!(stats_text(&d.stats), "1;3;3;0");
    assert_eq!(d.calls, 3);
    let seqs: Vec<u64> = d.log.iter().map(|r| r.seq).collect();
    assert_eq!(seqs, [1, 2, 3]);
}

#[test]
fn max_connections_drops_the_extra_one() {
    let cfg = ListenerConfig {
        max_connections: 2,
        ..ListenerConfig::default()
    };
    let r = rig(const_route, cfg);
    let mut c1 = connect(r.port);
    let mut c2 = connect(r.port);
    for c in [&mut c1, &mut c2] {
        c.write_all(&encode_frame(&req()).expect("frame"))
            .expect("write");
        assert!(
            read_frame(c, Some(Duration::from_secs(5)))
                .expect("read")
                .is_some()
        );
    }
    let mut c3 = connect(r.port);
    let _ = c3.write_all(&encode_frame(&req()).expect("frame"));
    let third_closed = closed(&mut c3, Duration::from_secs(6));
    c1.shutdown(Shutdown::Both).ok();
    drop(c1);
    // a slot is free again: a new connection is served (retry while the slot is released)
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut reply = None;
    while Instant::now() < deadline && reply.is_none() {
        reply = roundtrip(r.port);
        if reply.is_none() {
            thread::sleep(Duration::from_millis(100));
        }
    }
    let dropped_flag = r.lst.stats().dropped >= 1;
    let out = format!(
        "{}+{};dropped>=1:{}",
        if third_closed {
            "third-closed"
        } else {
            "third-open"
        },
        if reply == Some(res()) {
            "reply"
        } else {
            "noreply"
        },
        if dropped_flag { "1" } else { "0" }
    );
    drop((c2, c3));
    let d = finish(r, out);
    check_record(&d, &lrec("max-connections-2"), false);
    assert_eq!(d.stats.accepted, 3);
}

#[test]
fn frame_limit_per_connection() {
    let cfg = ListenerConfig {
        max_frames: 2,
        ..ListenerConfig::default()
    };
    let r = rig(const_route, cfg);
    let mut s = connect(r.port);
    let mut got = 0;
    for _ in 0..3 {
        if s.write_all(&encode_frame(&req()).expect("frame")).is_err() {
            break;
        }
        match read_frame(&mut s, Some(Duration::from_secs(3))) {
            Ok(Some(p)) if p == res() => got += 1,
            _ => break,
        }
    }
    let out = format!(
        "replies:{got};closed:{}",
        u8::from(closed(&mut s, Duration::from_secs(6)))
    );
    drop(s);
    let d = finish(r, out);
    check_record(&d, &lrec("max-frames-2"), true);
}

#[test]
fn idle_and_lifetime_limits_close_the_connection() {
    for (name, cfg, label) in [
        (
            "idle-1s",
            ListenerConfig {
                idle_timeout: Duration::from_secs(1),
                ..ListenerConfig::default()
            },
            "closed-by-idle",
        ),
        (
            "lifetime-1s",
            ListenerConfig {
                max_conn_lifetime: Duration::from_secs(1),
                ..ListenerConfig::default()
            },
            "closed-by-lifetime",
        ),
    ] {
        let r = rig(const_route, cfg);
        let mut s = connect(r.port);
        s.write_all(&encode_frame(&req()).expect("frame"))
            .expect("write");
        let got = read_frame(&mut s, Some(Duration::from_secs(3))).expect("read") == Some(res());
        let out = format!(
            "reply:{};{label}:{}",
            u8::from(got),
            u8::from(closed(&mut s, Duration::from_secs(6)))
        );
        drop(s);
        let d = finish(r, out);
        check_record(&d, &lrec(name), true);
        assert_eq!(d.stats.dropped, 1, "{name}");
    }
}

#[test]
fn partial_header_times_out() {
    let cfg = ListenerConfig {
        read_timeout: Duration::from_secs(1),
        ..ListenerConfig::default()
    };
    let r = rig(const_route, cfg);
    let mut s = connect(r.port);
    s.write_all(&[0, 0]).expect("two bytes of the header");
    let out = if closed(&mut s, Duration::from_secs(8)) {
        "closed"
    } else {
        "open"
    };
    drop(s);
    let d = finish(r, out.to_owned());
    check_record(&d, &lrec("partial-header-timeout-1s"), true);
}

#[test]
fn listener_records_are_all_covered() {
    // 17 records: 16 compared by the tests above, listener-08 documented as Python-only
    let names: Vec<String> = support_233::records("listener")
        .iter()
        .map(|r| r.req_text('a'))
        .collect();
    assert_eq!(
        names,
        [
            "basic",
            "route-none",
            "len-3750",
            "len-ffffffff",
            "unknown-type-2",
            "below-min",
            "len-0",
            "route-exception",
            "reply-not-bytes",
            "reply-too-large",
            "multi-frame",
            "two-in-one",
            "max-connections-2",
            "max-frames-2",
            "idle-1s",
            "lifetime-1s",
            "partial-header-timeout-1s"
        ]
    );
}

#[test]
fn log_line_is_the_info_line_of_python() {
    let rec = |seq, ptype: &str, a: Option<&str>, r: Option<&str>, replied, n| FrameRecord {
        seq,
        ptype: ptype.to_owned(),
        action: a.map(str::to_owned),
        reason: r.map(str::to_owned),
        replied,
        reply_len: n,
    };
    assert_eq!(
        rec(1, "T_REQ_CONTACT", None, None, true, 3731).log_line(),
        "onion: frame #1 type=T_REQ_CONTACT action=None reason=None reply=True/3731"
    );
    assert_eq!(
        rec(12, "T_DATA_ENVELOPE", Some("ACCEPT"), Some("OK"), true, 116).log_line(),
        "onion: frame #12 type=T_DATA_ENVELOPE action=ACCEPT reason=OK reply=True/116"
    );
    assert_eq!(
        rec(3, "0x63", None, Some("ROUTE_EXCEPTION"), false, 0).log_line(),
        "onion: frame #3 type=0x63 action=None reason=ROUTE_EXCEPTION reply=False/0"
    );
}

#[test]
fn decision_names_reach_the_log_and_the_log_is_bounded() {
    let r = rig(
        || {
            Box::new(|_| {
                Ok(RouteReply {
                    reply: Some(packet([2, 3], 116, 0)),
                    action: Some("ACCEPT".to_owned()),
                    reason: Some("OK".to_owned()),
                })
            })
        },
        ListenerConfig::default(),
    );
    let got = {
        let mut s = connect(r.port);
        s.write_all(&encode_frame(&packet([2, 0], 157, 7)).expect("frame"))
            .expect("write");
        read_frame(&mut s, Some(Duration::from_secs(5))).expect("read")
    };
    assert_eq!(got, Some(packet([2, 3], 116, 0)));
    let log = r.lst.frame_log();
    assert_eq!(log.len(), 1);
    assert_eq!(
        log[0].log_line(),
        "onion: frame #1 type=T_DATA_ENVELOPE action=ACCEPT reason=OK reply=True/116"
    );
    // the log keeps the last FRAME_LOG_MAX records, numbered on
    assert_eq!(FRAME_LOG_MAX, 200);
    for _ in 0..FRAME_LOG_MAX + 5 {
        r.lst.frame_record("T_REQ_CONTACT", None, None, Some(1));
    }
    let log = r.lst.frame_log();
    assert_eq!(log.len(), FRAME_LOG_MAX);
    assert_eq!(log[0].seq, 7);
    assert_eq!(log[FRAME_LOG_MAX - 1].seq, (FRAME_LOG_MAX + 6) as u64);
    // no packet bytes anywhere in a record
    assert!(!format!("{:?}", log[0]).contains("0x07"));
}

#[test]
fn constructor_value_errors_match_the_reference() {
    let d = ListenerConfig::default;
    let cases: Vec<(&str, ListenerConfig)> = vec![
        (
            "read-timeout-0",
            ListenerConfig {
                read_timeout: Duration::ZERO,
                ..d()
            },
        ),
        (
            "route-timeout-0",
            ListenerConfig {
                route_timeout: Duration::ZERO,
                ..d()
            },
        ),
        (
            "route-timeout-over",
            ListenerConfig {
                route_timeout: L_MAX + Duration::from_secs(1),
                ..d()
            },
        ),
        (
            "lifetime-0",
            ListenerConfig {
                max_conn_lifetime: Duration::ZERO,
                ..d()
            },
        ),
        (
            "max-frames-0",
            ListenerConfig {
                max_frames: 0,
                ..d()
            },
        ),
        (
            "idle-0",
            ListenerConfig {
                idle_timeout: Duration::ZERO,
                ..d()
            },
        ),
    ];
    for (name, cfg) in cases {
        let r = lrec_ctor(name);
        assert_eq!(r.req_text('b'), "ValueError", "{name}");
        let want = r.req_text('c');
        assert_eq!(cfg.check().expect_err(name).0, want, "{name}");
        let e = OnionListener::new(|| const_route(), cfg).expect_err(name);
        assert_eq!(e.to_string(), want, "{name}");
    }
    // L_MAX itself is allowed
    let ok = ListenerConfig {
        route_timeout: L_MAX,
        ..d()
    };
    assert_eq!(ok.check(), Ok(()));
    assert_eq!(d().check(), Ok(()));
    // the texts as constants
    assert_eq!(
        ValueError(texts::ROUTE_TIMEOUT_RANGE).to_string(),
        "route_timeout: a positive number of seconds not greater than L_MAX"
    );
}

fn lrec_ctor(name: &str) -> Rec {
    support_233::records("lctor")
        .into_iter()
        .find(|r| r.text('a').as_deref() == Some(name))
        .unwrap_or_else(|| panic!("no lctor record {name}"))
}

#[test]
fn lifecycle_texts_match_the_reference() {
    let mut node = TorNode::new(NodeSeed::Onion(&[7u8; 32])).expect("node");
    let mut lst = OnionListener::new(const_route, ListenerConfig::default()).expect("listener");
    assert_eq!(lst.port(), None);
    // publish before start
    let e = lst.publish(&mut node).expect_err("not started");
    assert!(matches!(e, OnionError::Transport(_)));
    assert_eq!(
        e.to_string(),
        lrec_ctor("publish-before-start").req_text('c')
    );
    assert_eq!(e.to_string(), "listener is not running");
    // start twice
    lst.start().expect("start");
    let e = lst.start().expect_err("twice");
    assert_eq!(e.text(), lrec_ctor("start-twice").req_text('c'));
    assert_eq!(e.text(), "listener is already running");
    // stop twice is harmless; start after stop
    lst.stop().expect("stop");
    lst.stop().expect("second stop");
    let e = lst.start().expect_err("after stop");
    assert_eq!(e.text(), lrec_ctor("start-after-stop").req_text('c'));
    assert_eq!(e.text(), "listener stopped for good; a new one is needed");
    // run_owner after stop
    let e = lst
        .run_owner(|_: &mut dyn Route| 1)
        .expect_err("owner stopped");
    assert_eq!(e.text(), lrec_ctor("run-owner-after-stop").req_text('c'));
    assert_eq!(e.text(), "the listener's owning thread has stopped");
}

#[test]
fn run_owner_runs_in_the_owning_thread_and_stop_from_it_is_refused() {
    let mut lst = OnionListener::new(const_route, ListenerConfig::default()).expect("listener");
    let here = thread::current().id();
    let (id, in_owner) = {
        // the handler is `FnMut`; the job sees it as `&mut dyn Route` and can route a packet
        let got = lst
            .run_owner(move |route: &mut dyn Route| {
                let out = route.route(&req()).expect("route");
                (thread::current().id(), out.reply)
            })
            .expect("run_owner");
        (got.0, got.1)
    };
    assert_ne!(id, here);
    assert_eq!(in_owner, Some(res()));
    assert!(!lst.in_owner());
    let from_owner = lst
        .run_owner(|_: &mut dyn Route| thread::current().id())
        .expect("again");
    assert_eq!(from_owner, id, "the same owning thread every time");
    lst.stop().expect("stop");
}
