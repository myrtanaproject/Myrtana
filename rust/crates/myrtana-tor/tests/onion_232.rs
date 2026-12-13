//! Task 232, stage 6.1: ADD_ONION: `pow_add_onion_args`, `build_add_onion_command`,
//! `parse_add_onion_response` and `control::add_onion` against the Python reference
//! (`tor_control.py` lines 236-302; the replies are parsed by the real stem `ControlMessage`).
//!
//! Two reference records are not portable by type (Python `bool` where Rust has `i64` / `u16`
//! range checks): `pow-rate-bool` and `build-virtual-bool`; they are listed and skipped by name.

mod support_232;

use myrtana_tor::control::{ControlConnection, add_onion};
use myrtana_tor::onion::{
    POW_DEFENSES_ENABLED, POW_QUEUE_BURST, POW_QUEUE_MAX, POW_QUEUE_RATE, VIRTUAL_PORT,
    build_add_onion_command, parse_add_onion_response, pow_add_onion_args,
};
use myrtana_tor::reply::parse_reply;
use myrtana_tor::texts;
use support_232::{FakeStream, records, sent_lines};

const NOT_PORTABLE: [&str; 2] = ["pow-rate-bool", "build-virtual-bool"];

fn opt_i64(s: Option<String>) -> Option<i64> {
    s.map(|s| s.parse().expect("integer"))
}

#[test]
fn pow_arguments_match_python_reference() {
    let recs = records("pow");
    assert_eq!(recs.len(), 21);
    let (mut done, mut errors) = (0, 0);
    for r in &recs {
        if NOT_PORTABLE.contains(&r.id.as_str()) {
            continue;
        }
        let enabled = r.text('a').map(|s| s == "1");
        let got = pow_add_onion_args(enabled, opt_i64(r.text('b')), opt_i64(r.text('c')));
        done += 1;
        match got {
            Ok(args) => {
                assert_eq!(r.text('e'), None, "{}", r.id);
                assert_eq!(Some(args.join(" ")), r.text('d'), "{}", r.id);
            }
            Err(e) => {
                errors += 1;
                assert_eq!(r.text('d'), None, "{}", r.id);
                assert_eq!(Some(e.to_string()), r.text('e'), "{}", r.id);
            }
        }
    }
    assert_eq!((done, errors), (20, 11));
}

#[test]
fn pow_error_texts_are_verbatim() {
    let e = pow_add_onion_args(Some(true), Some(0), None).unwrap_err();
    assert_eq!(
        e.to_string(),
        "PoW setting is not valid: PoWQueueRate must be an integer in 1..4294967295"
    );
    let e = pow_add_onion_args(Some(true), None, Some(4_294_967_296)).unwrap_err();
    assert_eq!(
        e.to_string(),
        "PoW setting is not valid: PoWQueueBurst must be an integer in 1..4294967295"
    );
    let e = pow_add_onion_args(Some(true), Some(10), Some(9)).unwrap_err();
    assert_eq!(
        e.to_string(),
        "PoW setting is not valid: PoWQueueBurst must be >= PoWQueueRate"
    );
    assert_eq!(e.text(), texts::POW_BURST_BELOW_RATE);
    // the extremes of i64 are refused, not wrapped
    for v in [i64::MIN, i64::MAX, -1, 0, POW_QUEUE_MAX + 1] {
        assert!(
            pow_add_onion_args(Some(true), Some(v), None).is_err(),
            "{v}"
        );
        assert!(
            pow_add_onion_args(Some(true), Some(1), Some(v)).is_err(),
            "{v}"
        );
    }
}

#[test]
fn pow_constants_are_the_python_ones() {
    const { assert!(POW_DEFENSES_ENABLED) };
    assert_eq!(POW_QUEUE_RATE, 250);
    assert_eq!(POW_QUEUE_BURST, 2500);
    assert_eq!(POW_QUEUE_MAX, 4_294_967_295);
    assert_eq!(VIRTUAL_PORT, 80);
}

fn parse_ports(s: &str) -> Vec<(i64, String)> {
    s.split(';')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (v, t) = p.split_once('=').expect("v=target");
            (v.parse().expect("port"), t.to_owned())
        })
        .collect()
}

#[test]
fn build_command_matches_python_reference() {
    let recs = records("build");
    assert_eq!(recs.len(), 22);
    let (mut done, mut errors) = (0, 0);
    for r in &recs {
        if NOT_PORTABLE.contains(&r.id.as_str()) {
            continue;
        }
        done += 1;
        let ports = parse_ports(&r.req_text('b'));
        let ports: Vec<(i64, &str)> = ports.iter().map(|(v, t)| (*v, t.as_str())).collect();
        let pow: Option<Vec<String>> = r.text('c').map(|s| {
            s.split(' ')
                .filter(|a| !a.is_empty())
                .map(str::to_owned)
                .collect()
        });
        let got = build_add_onion_command(&r.req_text('a'), &ports, pow.as_deref());
        match got {
            Ok(cmd) => {
                assert_eq!(r.text('e'), None, "{}", r.id);
                assert_eq!(
                    Some(cmd.expose_secret().to_owned()),
                    r.text('d'),
                    "{}",
                    r.id
                );
            }
            Err(e) => {
                errors += 1;
                assert_eq!(r.text('d'), None, "{}", r.id);
                assert_eq!(Some(e.to_string()), r.text('e'), "{}", r.id);
                // the text carries neither the key nor a port target
                assert!(!e.to_string().contains(&r.req_text('a')) || r.req_text('a').is_empty());
            }
        }
    }
    assert_eq!((done, errors), (21, 15));
}

#[test]
fn build_command_error_order_is_the_python_one() {
    // ports empty, then each virtual port, then its target, then the key
    let e = build_add_onion_command("k k", &[], None).unwrap_err();
    assert_eq!(e.to_string(), "ADD_ONION: ports must be a non-empty dict");
    let e = build_add_onion_command("k k", &[(0, "a b")], None).unwrap_err();
    assert_eq!(e.to_string(), "ADD_ONION: the virtual port is not valid");
    let e = build_add_onion_command("k k", &[(80, "a b")], None).unwrap_err();
    assert_eq!(e.to_string(), "ADD_ONION: the port target is not valid");
    let e = build_add_onion_command("k k", &[(80, "a")], None).unwrap_err();
    assert_eq!(e.to_string(), "ADD_ONION: the key is not valid");
    // a pow_args error comes first (the default is computed before the ports are looked at);
    // the default cannot fail, a list given by the caller is not checked
    assert!(build_add_onion_command("k", &[(80, "a")], Some(&["X=1".to_owned()])).is_ok());
}

#[test]
fn parse_add_onion_matches_python_reference() {
    let recs = records("addonion");
    assert_eq!(recs.len(), 19);
    let (mut ok, mut errors) = (0, 0);
    for r in &recs {
        let reply = parse_reply(r.req_bytes('a'))
            .unwrap_or_else(|e| panic!("{}: framing {e:?}", r.id))
            .unwrap_or_else(|| panic!("{}: incomplete", r.id));
        match parse_add_onion_response(&reply) {
            Ok(a) => {
                ok += 1;
                assert_eq!(r.text('d'), None, "{}", r.id);
                assert_eq!(Some(a.service_id.clone()), r.text('b'), "{}", r.id);
                let pk = a
                    .private_key
                    .as_ref()
                    .map(|(t, k)| format!("{t}:{}", k.as_str()));
                assert_eq!(pk, r.text('c'), "{}", r.id);
            }
            Err(e) => {
                errors += 1;
                assert_eq!(r.text('b'), None, "{}", r.id);
                assert_eq!(Some(e.to_string()), r.text('d'), "{}", r.id);
            }
        }
    }
    assert_eq!((ok, errors), (9, 10));
}

/// The five shapes of the task: a plain reply, a refusal (status only), a reply that is not an
/// ADD_ONION reply, an empty ServiceID, a malformed `PrivateKey`.
#[test]
fn five_reply_shapes_have_the_python_texts() {
    let parse = |t: &str| {
        let r = parse_reply(t.as_bytes()).unwrap().unwrap();
        parse_add_onion_response(&r)
    };
    assert_eq!(
        parse("250-ServiceID=abc\r\n250 OK\r\n").unwrap().service_id,
        "abc"
    );
    assert_eq!(
        parse("551 Failed to add the onion service\r\n")
            .unwrap_err()
            .to_string(),
        "tor refused ADD_ONION (status 551)"
    );
    assert_eq!(
        parse("250 OK\r\n").unwrap_err().to_string(),
        "ADD_ONION reply is not valid"
    );
    assert_eq!(
        parse("250-ServiceID=\r\n250 OK\r\n")
            .unwrap_err()
            .to_string(),
        "ADD_ONION reply has no ServiceID"
    );
    assert_eq!(
        parse("250-ServiceID=abc\r\n250-PrivateKey=nocolon\r\n250 OK\r\n")
            .unwrap_err()
            .to_string(),
        "ADD_ONION reply is not valid"
    );
    // the refusal text carries the status only, never the reply text
    let e = parse("551 secret address abc.onion here\r\n").unwrap_err();
    assert!(!e.to_string().contains("secret") && !e.to_string().contains("abc"));
}

/// `control::add_onion`: the command goes out as one CRLF line, the reply is parsed; a closed
/// port is `ADD_ONION failed on the control port`.
#[test]
fn add_onion_over_the_stream() {
    let cmd = build_add_onion_command("QUJD", &[(80, "127.0.0.1:5000")], None).unwrap();
    let (stream, wr) = FakeStream::new(b"250-ServiceID=abcdefghij\r\n250 OK\r\n");
    let mut conn = ControlConnection::from_stream(stream);
    let a = add_onion(&mut conn, &cmd).unwrap();
    assert_eq!(a.service_id, "abcdefghij");
    assert_eq!(sent_lines(&wr, 5), cmd.expose_secret());
    assert!(wr.borrow().ends_with(b"\r\n"));

    let (stream, _) = FakeStream::new(b"");
    let mut conn = ControlConnection::from_stream(stream);
    assert_eq!(
        add_onion(&mut conn, &cmd).unwrap_err().to_string(),
        "ADD_ONION failed on the control port"
    );
    // a malformed reply is a connection failure too (stem ProtocolError -> ControllerError)
    let (stream, _) = FakeStream::new(b"garbage\r\n");
    let mut conn = ControlConnection::from_stream(stream);
    assert_eq!(
        add_onion(&mut conn, &cmd).unwrap_err().to_string(),
        texts::ADD_ONION_FAILED
    );
    // tor refuses: the status only
    let (stream, _) = FakeStream::new(b"513 Invalid argument\r\n");
    let mut conn = ControlConnection::from_stream(stream);
    assert_eq!(
        add_onion(&mut conn, &cmd).unwrap_err().to_string(),
        "tor refused ADD_ONION (status 513)"
    );
}

/// A command with a line break would be two commands: it is not sent.
#[test]
fn command_with_line_break_is_not_sent() {
    let (stream, wr) = FakeStream::new(b"250 OK\r\n");
    let mut conn = ControlConnection::from_stream(stream);
    assert!(conn.send_command("GETINFO version\r\nQUIT").is_err());
    assert!(conn.send_command("GETINFO\nversion").is_err());
    assert!(wr.borrow().is_empty());
    conn.send_command("GETINFO version").unwrap();
    assert_eq!(wr.borrow().as_slice(), b"GETINFO version\r\n");
}
