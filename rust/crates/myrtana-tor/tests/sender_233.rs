//! Task 233, step 6.3: `OnionSender` (SOCKS5 by hand) against a fake SOCKS server on loopback (a
//! port of `FakeSocks` of the generator).
//!
//! Compared with the Python reference `tests/data/proto_233/py_onion_233.json`:
//!   socks-00..43 with socks_pkt-00..42: the outcome (reply / none / error), the reply packet,
//!   the error class and the EXACT text, the greeting and the CONNECT request the server saw, the
//!   packet the server received; this includes every refusal code 0x01..0x08, 0xF0..0xF7 and the
//!   unknown codes (rep-09, rep-0a, rep-7f, rep-f8, rep-ff); the timeouts (hello_silent,
//!   connect_silent, reply_silent), the breaks (hello_eof, connect_eof, reply_eof, reply_trunc ...),
//!   the checks before the network (pre-oversized, pre-short), the closed SOCKS port
//!   (unreachable); socksrep-00..15 (`socks_reply_text`); addr-00..16 (`onion_host`; addr-08 and
//!   addr-09 are Python non-str arguments, not expressible in Rust); lctor-00 and lctor-14.
//! No Tor: the "Tor" is the fake server. Synthetic address only.

mod support_233;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use myrtana_tor::TransportError;
use myrtana_tor::frame::{MAX_PACKET, encode_frame, read_frame};
use myrtana_tor::node::SocksTor;
use myrtana_tor::sender::{OnionSender, onion_host, socks_refused, socks_reply_text};
use myrtana_tor::texts;
use myrtana_tor::transport::Transport;
use support_233::{Rec, hex, packet, record, records, req, res};

const FAKE_ADDR: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx";

#[derive(Default, Clone)]
struct Seen {
    greeting: Option<Vec<u8>>,
    connect_req: Option<Vec<u8>>,
    packet: Option<Vec<u8>>,
}

fn exact(c: &mut std::net::TcpStream, n: usize) -> Option<Vec<u8>> {
    let mut b = vec![0u8; n];
    c.read_exact(&mut b).ok()?;
    Some(b)
}

/// The fake SOCKS server: one connection, the behaviour by `mode` (names of the generator).
fn serve(mode: &str, rep: u8, seen: &mut Seen, c: &mut std::net::TcpStream) -> Option<()> {
    c.set_read_timeout(Some(Duration::from_secs(15))).ok()?;
    seen.greeting = Some(exact(c, 3)?);
    match mode {
        "hello_eof" => return Some(()),
        "hello_silent" => {
            thread::sleep(Duration::from_millis(2500));
            return Some(());
        }
        "hello_badmethod" => {
            c.write_all(b"\x05\xff").ok()?;
            return Some(());
        }
        "hello_badver" => {
            c.write_all(b"\x04\x00").ok()?;
            return Some(());
        }
        "hello_partial" => {
            c.write_all(b"\x05").ok()?;
            return Some(());
        }
        _ => {}
    }
    c.write_all(b"\x05\x00").ok()?;
    let head = exact(c, 5)?;
    let mut full = head.clone();
    full.extend_from_slice(&exact(c, usize::from(head[4]) + 2)?);
    seen.connect_req = Some(full);
    match mode {
        "connect_eof" => return Some(()),
        "connect_silent" => {
            thread::sleep(Duration::from_millis(2500));
            return Some(());
        }
        "connect_badver" => {
            c.write_all(b"\x04\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                .ok()?;
            return Some(());
        }
        "bad_atyp" => {
            c.write_all(b"\x05\x00\x00\x09\x00\x00\x00\x00\x00\x00")
                .ok()?;
            return Some(());
        }
        "connect_partial" => {
            c.write_all(b"\x05\x00").ok()?;
            return Some(());
        }
        "rep" => {
            c.write_all(&[5, rep, 0, 1, 0, 0, 0, 0, 0, 0]).ok()?;
            return Some(());
        }
        "atyp_domain" => c.write_all(b"\x05\x00\x00\x03\x03abc\x00\x00").ok()?,
        "atyp_ipv6" => {
            let mut v = b"\x05\x00\x00\x04".to_vec();
            v.extend_from_slice(&[0u8; 18]);
            c.write_all(&v).ok()?;
        }
        "atyp_trunc" => {
            c.write_all(b"\x05\x00\x00\x01\x00\x00").ok()?;
            return Some(());
        }
        _ => c
            .write_all(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            .ok()?,
    }
    seen.packet = read_frame(c, Some(Duration::from_secs(5))).ok().flatten();
    match mode {
        "reply_eof" => return Some(()),
        "reply_big" => c.write_all(&((MAX_PACKET as u32) + 1).to_be_bytes()).ok()?,
        "reply_trunc" => {
            let f = encode_frame(&res()).ok()?;
            c.write_all(&f[..20]).ok()?;
        }
        "reply_silent" => thread::sleep(Duration::from_millis(2500)),
        _ => c.write_all(&encode_frame(&res()).ok()?).ok()?,
    }
    thread::sleep(Duration::from_millis(300));
    Some(())
}

struct Fake {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: JoinHandle<Seen>,
}

impl Fake {
    fn start(mode: &'static str, rep: u8) -> Fake {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind fake socks");
        l.set_nonblocking(true).expect("nonblocking");
        let port = l.local_addr().expect("addr").port();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut seen = Seen::default();
            let deadline = Instant::now() + Duration::from_secs(20);
            while !flag.load(Ordering::SeqCst) && Instant::now() < deadline {
                match l.accept() {
                    Ok((mut c, _)) => {
                        c.set_nonblocking(false).expect("blocking");
                        let _ = serve(mode, rep, &mut seen, &mut c);
                        break;
                    }
                    Err(_) => thread::sleep(Duration::from_millis(10)),
                }
            }
            seen
        });
        Fake { port, stop, handle }
    }

    fn finish(self) -> Seen {
        // the connection (if any) is served to its end; a never-used server is stopped
        thread::sleep(Duration::from_millis(50));
        self.stop.store(true, Ordering::SeqCst);
        self.handle.join().expect("fake server thread")
    }
}

struct Case {
    name: String,
    mode: &'static str,
    rep: u8,
    addr: String,
    port: u16,
    timeout: u64,
    pkt: Vec<u8>,
}

fn case(name: &str, mode: &'static str) -> Case {
    Case {
        name: name.to_owned(),
        mode,
        rep: 0,
        addr: FAKE_ADDR.to_owned(),
        port: 80,
        timeout: 10,
        pkt: req(),
    }
}

fn cases() -> Vec<Case> {
    let mut v = vec![case("ok", "ok")];
    v.push(Case {
        addr: format!("{}.ONION", FAKE_ADDR.to_uppercase()),
        port: 8080,
        ..case("ok-upper-port8080", "ok")
    });
    v.push(Case {
        addr: format!("  {FAKE_ADDR}.onion "),
        ..case("ok-spaces", "ok")
    });
    v.push(case("atyp_domain", "atyp_domain"));
    v.push(case("atyp_ipv6", "atyp_ipv6"));
    let codes: Vec<u8> = (1..=8)
        .chain(0xF0..=0xF7)
        .chain([0x09, 0x0A, 0x7F, 0xF8, 0xFF])
        .collect();
    for code in codes {
        v.push(Case {
            rep: code,
            ..case(&format!("rep-{code:02x}"), "rep")
        });
    }
    for m in [
        "hello_eof",
        "hello_badmethod",
        "hello_badver",
        "hello_partial",
        "connect_eof",
        "connect_badver",
        "bad_atyp",
        "connect_partial",
        "atyp_trunc",
        "reply_eof",
        "reply_big",
        "reply_trunc",
    ] {
        v.push(case(m, m));
    }
    for m in ["hello_silent", "connect_silent", "reply_silent"] {
        v.push(Case {
            timeout: 1,
            ..case(m, m)
        });
    }
    v.push(Case {
        pkt: packet([2, 3], 4002, 0),
        ..case("pre-oversized", "ok")
    });
    let mut short = req();
    short.pop();
    v.push(Case {
        pkt: short,
        ..case("pre-short", "ok")
    });
    v
}

struct Outcome {
    result: Result<Option<Vec<u8>>, TransportError>,
    seen: Seen,
    elapsed: Duration,
}

fn run(c: &Case) -> Outcome {
    let fake = Fake::start(c.mode, c.rep);
    let sender = OnionSender::with_options(
        fake.port,
        Ipv4Addr::LOCALHOST,
        Duration::from_secs(c.timeout),
    )
    .expect("sender");
    let t0 = Instant::now();
    let result = sender.send_to_port(&c.addr, &c.pkt, c.port);
    let elapsed = t0.elapsed();
    Outcome {
        result,
        seen: fake.finish(),
        elapsed,
    }
}

/// Checks one outcome against the `socks` and `socks_pkt` records of the same name.
fn check(c: &Case, o: &Outcome, rec: &Rec, pkt: &Rec) {
    let id = &rec.id;
    assert_eq!(rec.req_text('a'), c.name, "{id}");
    assert_eq!(
        rec.text('b').as_deref(),
        Some(c.addr.as_str()),
        "{id}: address"
    );
    assert_eq!(rec.num('c'), u64::from(c.port), "{id}: port");
    match (rec.req_text('d').as_str(), &o.result) {
        ("reply", Ok(Some(r))) => assert_eq!(r.as_slice(), rec.req_bytes('e'), "{id}"),
        ("none", Ok(None)) => {}
        ("error", Err(e)) => {
            assert_eq!(e.text(), rec.req_text('f'), "{id}: text");
            assert_eq!(
                e.is_frame_error(),
                rec.req_text('e') == "FrameError",
                "{id}: class"
            );
        }
        (want, got) => panic!("{id}: reference {want}, got {got:?}"),
    }
    assert_eq!(o.seen.greeting.as_deref(), rec.bytes('g'), "{id}: greeting");
    assert_eq!(
        o.seen.connect_req.as_deref(),
        rec.bytes('h'),
        "{id}: CONNECT request"
    );
    assert_eq!(pkt.req_text('a'), c.name, "{}", pkt.id);
    assert_eq!(
        o.seen.packet.as_deref(),
        pkt.bytes('b'),
        "{}: packet",
        pkt.id
    );
}

fn records_of(name: &str) -> (Rec, Rec) {
    let socks = records("socks")
        .into_iter()
        .find(|r| r.text('a').as_deref() == Some(name))
        .unwrap_or_else(|| panic!("no socks record {name}"));
    let pkt = records("socks_pkt")
        .into_iter()
        .find(|r| r.text('a').as_deref() == Some(name))
        .unwrap_or_else(|| panic!("no socks_pkt record {name}"));
    (socks, pkt)
}

fn run_named(names: &[&str]) {
    for c in cases().iter().filter(|c| names.contains(&c.name.as_str())) {
        let o = run(c);
        let (socks, pkt) = records_of(&c.name);
        check(c, &o, &socks, &pkt);
    }
}

#[test]
fn every_case_has_its_reference_record_and_vice_versa() {
    let mut names: Vec<String> = cases().into_iter().map(|c| c.name).collect();
    names.push("unreachable".to_owned());
    let mut ref_names: Vec<String> = records("socks").iter().map(|r| r.req_text('a')).collect();
    names.sort();
    ref_names.sort();
    assert_eq!(names, ref_names);
    assert_eq!(records("socks").len(), 44);
    assert_eq!(records("socks_pkt").len(), 43);
}

#[test]
fn successful_exchange_sends_the_greeting_connect_and_the_frame() {
    run_named(&[
        "ok",
        "ok-upper-port8080",
        "ok-spaces",
        "atyp_domain",
        "atyp_ipv6",
    ]);
    // the CONNECT request of "ok": 05 01 00 03 <62> <host> 00 50 (port 80), no address leaked
    // beyond the host name
    let o = run(&case("ok", "ok"));
    let want = format!("\u{5}\u{1}\u{0}\u{3}>{FAKE_ADDR}.onion\u{0}P").into_bytes();
    assert_eq!(o.seen.connect_req.as_deref(), Some(&want[..]));
    assert_eq!(o.result.expect("reply"), Some(res()));
    assert_eq!(o.seen.packet, Some(req()));
}

#[test]
fn refusal_text_for_every_code() {
    let (mut known, mut unknown) = (0, 0);
    for c in cases().iter().filter(|c| c.name.starts_with("rep-")) {
        let o = run(c);
        let (socks, pkt) = records_of(&c.name);
        check(c, &o, &socks, &pkt);
        let e = o.result.expect_err("a refusal is an error");
        assert!(!e.is_frame_error());
        assert!(
            e.text()
                .starts_with(&format!("SOCKS: CONNECT refused (0x{:02x}: ", c.rep))
        );
        // nothing after the refusal is sent
        assert_eq!(o.seen.packet, None, "{}", c.name);
        if socks_reply_text(c.rep).is_some() {
            known += 1;
        } else {
            unknown += 1;
            assert!(e.text().ends_with("unknown code)"), "{}", c.name);
        }
    }
    assert_eq!((known, unknown), (16, 5));
}

#[test]
fn socks_reply_text_matches_the_reference() {
    let recs = records("socksrep");
    assert_eq!(recs.len(), 16);
    for r in &recs {
        let code = u8::try_from(r.num('a')).expect("code");
        assert_eq!(
            socks_reply_text(code),
            Some(r.req_text('b').as_str()),
            "{}",
            r.id
        );
        // the same text through socks_refused
        assert_eq!(
            socks_refused(code).text(),
            format!("SOCKS: CONNECT refused (0x{code:02x}: {})", r.req_text('b')),
            "{}",
            r.id
        );
    }
    for code in [0x00u8, 0x09, 0x0a, 0x7f, 0xef, 0xf8, 0xff] {
        assert_eq!(socks_reply_text(code), None, "code {code:#04x}");
    }
    assert_eq!(texts::SOCKS_UNKNOWN_CODE, "unknown code");
    assert_eq!(
        socks_refused(0xf0).text(),
        "SOCKS: CONNECT refused (0xf0: onion service descriptor not found)"
    );
    assert!(!socks_refused(0xf0).is_frame_error());
}

#[test]
fn breaks_and_bad_replies() {
    run_named(&[
        "hello_eof",
        "hello_badmethod",
        "hello_badver",
        "hello_partial",
        "connect_eof",
        "connect_badver",
        "bad_atyp",
        "connect_partial",
        "atyp_trunc",
        "reply_eof",
        "reply_big",
        "reply_trunc",
    ]);
}

#[test]
fn breaks_have_the_stage_texts() {
    let o = run(&case("hello_eof", "hello_eof"));
    assert_eq!(
        o.result.expect_err("break").text(),
        "SOCKS: Tor closed the connection before greeting reply"
    );
    let o = run(&case("connect_eof", "connect_eof"));
    assert_eq!(
        o.result.expect_err("break").text(),
        "SOCKS: Tor closed the connection before CONNECT reply"
    );
    let o = run(&case("reply_trunc", "reply_trunc"));
    assert_eq!(
        o.result.expect_err("break").text(),
        texts::FRAME_CONNECTION_LOST_MID_FRAME
    );
    // the peer closing without a reply frame is not an error: `None`
    let o = run(&case("reply_eof", "reply_eof"));
    assert_eq!(o.result.expect("no error"), None);
}

#[test]
fn timeouts_have_the_stage_texts_and_respect_the_deadline() {
    for (name, text) in [
        ("hello_silent", "SOCKS: timeout greeting reply"),
        ("connect_silent", "SOCKS: timeout CONNECT reply"),
        ("reply_silent", texts::FRAME_READ_TIMEOUT),
    ] {
        let c = Case {
            timeout: 1,
            ..case(
                name,
                match name {
                    "hello_silent" => "hello_silent",
                    "connect_silent" => "connect_silent",
                    _ => "reply_silent",
                },
            )
        };
        let o = run(&c);
        let (socks, pkt) = records_of(name);
        check(&c, &o, &socks, &pkt);
        let e = o.result.expect_err("timeout");
        assert_eq!(e.text(), text, "{name}");
        assert!(!e.is_frame_error());
        // one second of the sender, not the 2.5 s of the silent server
        assert!(
            o.elapsed >= Duration::from_millis(900),
            "{name}: {:?}",
            o.elapsed
        );
        assert!(
            o.elapsed < Duration::from_millis(2400),
            "{name}: {:?}",
            o.elapsed
        );
    }
}

#[test]
fn packet_is_checked_before_the_network() {
    for name in ["pre-oversized", "pre-short"] {
        let c = cases()
            .into_iter()
            .find(|c| c.name == name)
            .expect("case exists");
        let o = run(&c);
        let (socks, pkt) = records_of(name);
        check(&c, &o, &socks, &pkt);
        let e = o.result.expect_err("refused");
        assert!(e.is_frame_error(), "{name}");
        // the server never saw a connection
        assert_eq!(o.seen.greeting, None, "{name}");
    }
    let o = run(&cases().remove(0));
    assert!(o.result.is_ok());
}

#[test]
fn closed_socks_port_is_unavailable() {
    let r = record("socks-43");
    assert_eq!(r.req_text('a'), "unreachable");
    // a loopback port that was open a moment ago and is closed now
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").port()
    };
    let s = OnionSender::with_options(port, Ipv4Addr::LOCALHOST, Duration::from_secs(3))
        .expect("sender");
    let e = s.send(FAKE_ADDR, &req()).expect_err("nobody listens");
    assert_eq!(e.text(), r.req_text('f'));
    assert_eq!(e.text(), texts::SOCKS_PORT_UNAVAILABLE);
    assert_eq!(r.req_text('e'), "TransportError");
    assert!(!e.is_frame_error());
    assert_eq!(s.socks_port(), port);
}

#[test]
fn transport_trait_object_sends_through_the_fake_socks() {
    let fake = Fake::start("ok", 0);
    let mut t: Box<dyn Transport> = Box::new(OnionSender::new(fake.port));
    let got = t.send(FAKE_ADDR, &req()).expect("send");
    assert_eq!(got, Some(res()));
    let seen = fake.finish();
    assert_eq!(seen.packet, Some(req()));
    // the port 80 of the default is `VIRTUAL_PORT`: the last two bytes of the CONNECT request
    let c = seen.connect_req.expect("CONNECT seen");
    assert_eq!(c[c.len() - 2..], [0x00, 0x50], "{}", hex(&c));
}

#[test]
fn onion_host_matches_the_reference() {
    let mut checked = 0;
    for r in records("addr") {
        let Some(a) = r.text('a') else {
            // addr-08 / addr-09: None and 5 in Python ("contact address: expected a str")
            assert_eq!(
                r.req_text('b'),
                "contact address: expected a str",
                "{}",
                r.id
            );
            continue;
        };
        match (r.text('b'), r.text('c')) {
            (Some(err), None) => {
                let e = onion_host(&a).expect_err(&r.id);
                assert_eq!(e.text(), err, "{}", r.id);
                assert_eq!(e.text(), texts::CONTACT_ADDRESS_INVALID);
                assert!(!e.is_frame_error());
                assert!(!e.text().contains(&a) || a.is_empty(), "{}: leak", r.id);
            }
            (None, Some(host)) => {
                assert_eq!(onion_host(&a).expect(&r.id), host, "{}", r.id);
            }
            _ => panic!("{}: bad record", r.id),
        }
        checked += 1;
    }
    assert_eq!(checked, 15);
}

#[test]
fn sender_constructor_and_client_tor_texts() {
    let r = record("lctor-00");
    assert_eq!(r.req_text('a'), "sender-timeout-0");
    let e = OnionSender::with_options(1, Ipv4Addr::LOCALHOST, Duration::ZERO)
        .expect_err("zero timeout");
    assert_eq!(e.0, r.req_text('c'));
    assert_eq!(e.to_string(), "timeout: a positive number of seconds");
    let r = record("lctor-14");
    assert_eq!(r.req_text('a'), "sender-before-start");
    let t = SocksTor::new(true, Duration::from_secs(60), false);
    let e = t
        .sender(Duration::from_secs(10))
        .expect_err("client tor is not started");
    assert_eq!(e.to_string(), r.req_text('c'));
    assert_eq!(e.to_string(), "client tor is not running");
}
