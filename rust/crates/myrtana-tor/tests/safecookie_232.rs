//! Task 232, stage 6.1: the SAFECOOKIE exchange over `ControlConnection::from_stream` on an
//! in-memory control stream, against the Python reference. The reference was made with the REAL
//! stem 1.8 `Controller` and the real `tor_control.authenticate_safecookie` over a fake control
//! port (`gen_tor_232.py`, kind `cookie`): the fixed cookie, the fixed client nonce, the scripted
//! replies, the outcome text and the command lines the port received. Kind `kdf` holds the two
//! commands computed with `hmac` / `hashlib`.
//!
//! Where Python lets an exception that is not a `TorError` out of `authenticate_safecookie`
//! (`EXC:<class>` in the reference: stem's `binascii.Error`, `IndexError`, `TypeError`,
//! `UnboundLocalError`), the port answers `SAFECOOKIE authentication failed` (documented in
//! `safecookie.rs`); those records are checked for exactly that and counted.

mod support_232;

use std::time::{Duration, Instant};

use myrtana_tor::control::{ControlConnection, authenticate_safecookie};
use myrtana_tor::reply::parse_reply;
use myrtana_tor::safecookie::{
    COOKIE_FILE, COOKIE_LEN, Cookie, CookieRead, NONCE_LEN, authchallenge_command,
    authenticate_command, check_authenticate_reply, client_hash, expected_server_hash,
    parse_authchallenge, read_cookie,
};
use myrtana_tor::texts;
use support_232::{FakeStream, Tree, hex, records, sent_lines};

fn arr<const N: usize>(b: &[u8]) -> [u8; N] {
    b.try_into().expect("fixed length")
}

#[test]
fn commands_match_python_hmac() {
    let recs = records("kdf");
    assert_eq!(recs.len(), 2);
    for r in &recs {
        let cookie = Cookie::from_bytes(arr(r.req_bytes('a')));
        let cn: [u8; NONCE_LEN] = arr(r.req_bytes('b'));
        let sn: [u8; NONCE_LEN] = arr(r.req_bytes('c'));
        assert_eq!(authchallenge_command(&cn), r.req_text('f'), "{}", r.id);
        assert_eq!(
            expected_server_hash(&cookie, &cn, &sn),
            arr::<32>(r.req_bytes('d')),
            "{}",
            r.id
        );
        assert_eq!(
            client_hash(&cookie, &cn, &sn).as_ref(),
            r.req_bytes('e'),
            "{}",
            r.id
        );
        let reply_text = format!(
            "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE={}\r\n",
            hex(r.req_bytes('d')),
            hex(&sn)
        );
        let reply = parse_reply(reply_text.as_bytes()).unwrap().unwrap();
        let challenge = parse_authchallenge(&reply).unwrap();
        assert_eq!(challenge.server_nonce, sn, "{}", r.id);
        let cmd = authenticate_command(&cookie, &cn, &challenge).unwrap();
        assert_eq!(cmd.expose_secret(), r.req_text('g'), "{}", r.id);
    }
}

struct Outcome {
    result: Result<(), myrtana_tor::TorError>,
    sent: String,
    nonce_calls: u32,
}

/// One scripted run of `authenticate_safecookie`: the cookie file (or none), the fixed nonce,
/// reply 1 and reply 2 as the port would send them.
fn run(
    cookie: Option<&[u8]>,
    cn: &[u8],
    r1: Option<&[u8]>,
    r2: Option<&[u8]>,
    timeout: Duration,
) -> Outcome {
    let tree = Tree::new("");
    let path = tree.base.join(COOKIE_FILE);
    if let Some(c) = cookie {
        std::fs::write(&path, c).expect("write cookie");
    }
    let mut script = Vec::new();
    if let Some(a) = r1 {
        script.extend_from_slice(a);
        // reply 2 only follows a reply 1 (a closed port sends nothing more)
        if let Some(b) = r2 {
            script.extend_from_slice(b);
        }
    }
    let (stream, wr) = FakeStream::new(&script);
    let mut conn = ControlConnection::from_stream(stream);
    let cn: [u8; NONCE_LEN] = arr(cn);
    let mut calls = 0;
    let result = authenticate_safecookie(&mut conn, &path, timeout, &mut |n| {
        calls += 1;
        *n = cn;
    });
    Outcome {
        result,
        sent: sent_lines(&wr, 2),
        nonce_calls: calls,
    }
}

#[test]
fn authentication_matches_python_reference() {
    let recs = records("cookie");
    assert_eq!(recs.len(), 28);
    let (mut ok, mut text, mut exc) = (0, 0, 0);
    for r in &recs {
        let o = run(
            r.bytes('a'),
            r.req_bytes('b'),
            r.bytes('d'),
            r.bytes('e'),
            Duration::from_millis(100),
        );
        let expect = r.req_text('f');
        match (&o.result, expect.as_str()) {
            (Ok(()), "OK") => ok += 1,
            (Err(e), x) if x.starts_with("EXC:") => {
                exc += 1;
                assert_eq!(e.to_string(), texts::SAFECOOKIE_FAILED, "{}", r.id);
            }
            (Err(e), x) => {
                text += 1;
                assert_eq!(e.to_string(), x, "{}", r.id);
            }
            (Ok(()), x) => panic!("{}: Python gave {x}, Rust succeeded", r.id),
        }
        // the lines the port received (the first two): nothing more, nothing less than Python's
        assert_eq!(o.sent, r.req_text('g'), "{}", r.id);
        // the nonce is drawn once per exchange, and not at all when the cookie is unusable
        let drawn = u32::from(!r.id.ends_with("no-cookie") && !r.id.contains("cookie-cookie-"));
        assert_eq!(o.nonce_calls, drawn, "{}", r.id);
    }
    assert_eq!((ok, text, exc), (4, 19, 5));
}

#[test]
fn successful_exchange_sends_exactly_the_two_python_commands() {
    let kdf = &records("kdf")[0];
    let cookie = kdf.req_bytes('a');
    let cn = kdf.req_bytes('b');
    let reply = format!(
        "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE={}\r\n",
        hex(kdf.req_bytes('d')),
        hex(kdf.req_bytes('c'))
    );
    let o = run(
        Some(cookie),
        cn,
        Some(reply.as_bytes()),
        Some(b"250 OK\r\n"),
        Duration::from_secs(5),
    );
    o.result.expect("authenticated");
    assert_eq!(o.nonce_calls, 1);
    assert_eq!(
        o.sent,
        format!("{}\n{}", kdf.req_text('f'), kdf.req_text('g'))
    );
}

/// A wrong SERVERHASH: the controller must not send AUTHENTICATE (a foreign process on the port
/// does not know the cookie, and gets nothing derived from it).
#[test]
fn wrong_serverhash_sends_no_authenticate() {
    let kdf = &records("kdf")[0];
    let mut bad = kdf.req_bytes('d').to_vec();
    bad[0] ^= 1;
    let reply = format!(
        "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE={}\r\n",
        hex(&bad),
        hex(kdf.req_bytes('c'))
    );
    let o = run(
        Some(kdf.req_bytes('a')),
        kdf.req_bytes('b'),
        Some(reply.as_bytes()),
        Some(b"250 OK\r\n"),
        Duration::from_secs(5),
    );
    assert_eq!(
        o.result.unwrap_err().to_string(),
        "Tor control port: SAFECOOKIE authentication failed"
    );
    assert_eq!(o.sent, kdf.req_text('f'), "only the AUTHCHALLENGE was sent");
    assert!(!o.sent.contains("AUTHENTICATE"));
}

/// The cookie is not 32 bytes: refused at once (no wait for the deadline), nothing is sent,
/// the nonce is not drawn.
#[test]
fn cookie_of_wrong_size_is_refused_at_once() {
    let kdf = &records("kdf")[0];
    let reply = b"250 OK\r\n";
    for size in [0usize, 1, 31, 33, 64] {
        let cookie = vec![7u8; size];
        let t0 = Instant::now();
        let o = run(
            Some(&cookie),
            kdf.req_bytes('b'),
            Some(reply),
            None,
            Duration::from_secs(10),
        );
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "size {size}: it waited"
        );
        assert_eq!(
            o.result.unwrap_err().to_string(),
            texts::SAFECOOKIE_FAILED,
            "size {size}"
        );
        assert_eq!(o.sent, "", "size {size}");
        assert_eq!(o.nonce_calls, 0, "size {size}");
    }
}

/// No cookie file: it is waited for until the deadline, then the Python text.
#[test]
fn missing_cookie_waits_for_the_deadline() {
    let kdf = &records("kdf")[0];
    let t0 = Instant::now();
    let o = run(
        None,
        kdf.req_bytes('b'),
        None,
        None,
        Duration::from_millis(100),
    );
    let waited = t0.elapsed();
    assert_eq!(
        o.result.unwrap_err().to_string(),
        "Tor control port: the authentication cookie did not appear"
    );
    assert!(waited >= Duration::from_millis(100), "{waited:?}");
    assert!(waited < Duration::from_secs(5), "{waited:?}");
    assert_eq!(o.sent, "");
    assert_eq!(o.nonce_calls, 0);
}

/// The cookie appears while the controller waits: the exchange then succeeds.
#[test]
fn cookie_that_appears_late_is_used() {
    let kdf = &records("kdf")[0];
    let tree = Tree::new("");
    let path = tree.base.join(COOKIE_FILE);
    // the AUTHCHALLENGE reply, then the AUTHENTICATE reply
    let script = format!(
        "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE={}\r\n250 OK\r\n",
        hex(kdf.req_bytes('d')),
        hex(kdf.req_bytes('c'))
    );
    let (stream, wr) = FakeStream::new(script.as_bytes());
    let mut conn = ControlConnection::from_stream(stream);
    let cookie = kdf.req_bytes('a').to_vec();
    let p2 = path.clone();
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        std::fs::write(p2, cookie).expect("write");
    });
    let cn: [u8; NONCE_LEN] = arr(kdf.req_bytes('b'));
    authenticate_safecookie(&mut conn, &path, Duration::from_secs(10), &mut |n| *n = cn)
        .expect("authenticated after the cookie appeared");
    writer.join().unwrap();
    assert_eq!(
        sent_lines(&wr, 2),
        format!("{}\n{}", kdf.req_text('f'), kdf.req_text('g'))
    );
}

#[test]
fn read_cookie_outcomes() {
    let tree = Tree::new("");
    let p = tree.base.join(COOKIE_FILE);
    assert!(matches!(read_cookie(&p), CookieRead::NotYet));
    std::fs::write(&p, [1u8; COOKIE_LEN - 1]).unwrap();
    assert!(matches!(read_cookie(&p), CookieRead::WrongSize));
    std::fs::write(&p, [1u8; COOKIE_LEN]).unwrap();
    assert!(matches!(read_cookie(&p), CookieRead::Ready(_)));
    std::fs::write(&p, [1u8; COOKIE_LEN + 1]).unwrap();
    assert!(matches!(read_cookie(&p), CookieRead::WrongSize));
    // a directory is not a cookie file of any size: it cannot be read, so it is waited for
    let d = tree.base.join("dir");
    std::fs::create_dir(&d).unwrap();
    assert!(!matches!(read_cookie(&d), CookieRead::Ready(_)));
}

#[test]
fn authenticate_reply_check() {
    let ok = parse_reply(b"250 OK\r\n").unwrap().unwrap();
    assert!(check_authenticate_reply(&ok).is_ok());
    // stem `ControlMessage.is_ok`: any line with code 250 (also in a multi-line reply)
    for (bytes, ok) in [
        (&b"515 Authentication failed\r\n"[..], false),
        (&b"551 Unspecified\r\n"[..], false),
        (&b"250-x\r\n515 y\r\n"[..], true),
        (&b"515-x\r\n515 y\r\n"[..], false),
    ] {
        let r = parse_reply(bytes).unwrap().unwrap();
        assert_eq!(check_authenticate_reply(&r).is_ok(), ok);
    }
    let refused = parse_reply(b"515 no\r\n").unwrap().unwrap();
    assert_eq!(
        check_authenticate_reply(&refused).unwrap_err().to_string(),
        texts::SAFECOOKIE_FAILED
    );
}
