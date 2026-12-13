//! Task 232, stages 6.1-6.2: no secret in a `Debug` output or in an error text (the analogue of
//! `test_t165_tor_secrets.py`, where the onion key must not reach stem's TRACE log). This crate
//! has no logger: what a caller could log is the `Debug` of the values and the `Display` of the
//! errors, and `redact_control_line` for a command. The secrets here are synthetic markers: the
//! cookie, the nonces, the server hash, the AUTHENTICATE response, the ADD_ONION key, the
//! PrivateKey of a reply, the bridge lines.
//!
//! Not covered: the erasure of the memory on drop (`Zeroizing`): it cannot be observed without
//! reading freed memory (no unsafe code is allowed in the crate or its tests).

mod support_232;

use std::time::Duration;

use myrtana_tor::bridges::{BridgeConfig, parse_bridges};
use myrtana_tor::control::{ControlConnection, ControlIoError, add_onion, authenticate_safecookie};
use myrtana_tor::onion::{build_add_onion_command, parse_add_onion_response};
use myrtana_tor::redact::redact_control_line;
use myrtana_tor::reply::{ReplyFramer, parse_reply};
use myrtana_tor::safecookie::{
    COOKIE_FILE, Cookie, authenticate_command, client_hash, expected_server_hash,
    parse_authchallenge,
};
use support_232::{FakeStream, Tree, hex};

const KEY: &str = "SECRETKEYMARKERQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZn+/==";
const PRIV: &str = "ED25519-V3:PRIVATEKEYMARKERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
const COOKIE: [u8; 32] = [
    0xc3, 0x5a, 0x11, 0x9e, 0x42, 0x77, 0xd0, 0x08, 0xa1, 0x6b, 0x3c, 0xee, 0x90, 0x14, 0x5d, 0xf7,
    0x2a, 0x81, 0x66, 0xb9, 0x03, 0xcc, 0x4e, 0x1f, 0xd5, 0x70, 0x92, 0x38, 0xab, 0x0d, 0xe4, 0x57,
];
const CN: [u8; 32] = [0x21; 32];
const SN: [u8; 32] = [0x9d; 32];

/// Every textual form a byte string could be leaked in: lowercase / uppercase hex, `Vec` Debug.
fn forms(bytes: &[u8]) -> Vec<String> {
    vec![
        hex(bytes),
        hex(bytes).to_uppercase(),
        format!("{bytes:?}"),
        format!("{:?}", &bytes[..4])
            .trim_end_matches(']')
            .to_owned(),
    ]
}

fn assert_clean(label: &str, text: &str, secrets: &[String]) {
    for s in secrets {
        assert!(!text.contains(s.as_str()), "{label} leaks {s:?}: {text}");
    }
}

fn all_secrets() -> Vec<String> {
    let server_hash = expected_server_hash(&Cookie::from_bytes(COOKIE), &CN, &SN);
    let ch = client_hash(&Cookie::from_bytes(COOKIE), &CN, &SN);
    let mut v = vec![
        KEY.to_owned(),
        "SECRETKEYMARKER".to_owned(),
        PRIV.to_owned(),
        "PRIVATEKEYMARKER".to_owned(),
    ];
    for b in [&COOKIE[..], &CN[..], &SN[..], &server_hash[..], ch.as_ref()] {
        v.extend(forms(b));
    }
    v
}

fn challenge_reply() -> String {
    let server_hash = expected_server_hash(&Cookie::from_bytes(COOKIE), &CN, &SN);
    format!(
        "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE={}\r\n",
        hex(&server_hash),
        hex(&SN)
    )
}

#[test]
fn debug_of_every_secret_bearing_value_is_redacted() {
    let secrets = all_secrets();
    let mut shown = Vec::new();

    // ADD_ONION command with the key
    let cmd = build_add_onion_command(KEY, &[(80, "127.0.0.1:5000")], None).unwrap();
    assert!(
        cmd.expose_secret().contains(KEY),
        "the command does carry the key"
    );
    assert_eq!(format!("{cmd:?}"), "SecretCommand(ADD_ONION [redacted])");
    shown.push(format!("{cmd:?}"));
    shown.push(format!("{cmd:#?}"));

    // cookie, challenge, AUTHENTICATE command
    let cookie = Cookie::from_bytes(COOKIE);
    assert_eq!(format!("{cookie:?}"), "Cookie([redacted])");
    shown.push(format!("{cookie:?}"));
    shown.push(format!("{cookie:#?}"));
    let reply = parse_reply(challenge_reply().as_bytes()).unwrap().unwrap();
    let challenge = parse_authchallenge(&reply).unwrap();
    assert_eq!(format!("{challenge:?}"), "Challenge([redacted])");
    shown.push(format!("{challenge:?}"));
    shown.push(format!("{challenge:#?}"));
    let auth = authenticate_command(&cookie, &CN, &challenge).unwrap();
    assert!(auth.expose_secret().starts_with("AUTHENTICATE "));
    assert_eq!(
        format!("{auth:?}"),
        "SecretCommand(AUTHENTICATE [redacted])"
    );
    shown.push(format!("{auth:?}"));

    // replies (the challenge with the server hash, an ADD_ONION reply with the private key)
    shown.push(format!("{reply:?}"));
    assert_eq!(
        format!("{reply:?}"),
        "Reply(codes=[\"250\"], content=[redacted])"
    );
    let text = format!("250-ServiceID=abcdefgh\r\n250-PrivateKey={PRIV}\r\n250 OK\r\n");
    let add_reply = parse_reply(text.as_bytes()).unwrap().unwrap();
    shown.push(format!("{add_reply:?}"));
    shown.push(format!("{add_reply:#?}"));
    let parsed = parse_add_onion_response(&add_reply).unwrap();
    assert!(parsed.private_key.is_some(), "the key is in the value ...");
    assert_eq!(
        format!("{parsed:?}"),
        "AddOnionReply(service_id=[redacted, 8 chars], private_key=[redacted])"
    );
    shown.push(format!("{parsed:?}"));
    shown.push(format!("{parsed:#?}"));

    // the framer after a secret line, the connection
    let mut framer = ReplyFramer::new();
    assert!(
        framer
            .push_line(format!("250-PrivateKey={PRIV}\r\n").as_bytes())
            .unwrap()
            .is_none()
    );
    shown.push(format!("{framer:?}"));
    let (stream, _) = FakeStream::new(b"");
    let conn = ControlConnection::from_stream(stream);
    assert_eq!(format!("{conn:?}"), "ControlConnection");
    shown.push(format!("{conn:?}"));

    for (i, s) in shown.iter().enumerate() {
        assert_clean(&format!("Debug #{i}"), s, &secrets);
    }
}

#[test]
fn error_texts_never_carry_a_secret() {
    let secrets = all_secrets();
    let mut errors: Vec<String> = Vec::new();
    let mut push = |e: myrtana_tor::TorError| {
        errors.push(e.to_string());
        errors.push(format!("{e:?}"));
    };

    // build_add_onion_command: the key / the target are not echoed
    push(
        build_add_onion_command("SECRETKEYMARKER bad key", &[(80, "127.0.0.1:5000")], None)
            .unwrap_err(),
    );
    push(build_add_onion_command(KEY, &[(80, "SECRETKEYMARKER with space")], None).unwrap_err());
    push(build_add_onion_command(KEY, &[(70000, "127.0.0.1:1")], None).unwrap_err());
    push(build_add_onion_command(KEY, &[], None).unwrap_err());

    // the replies: a refusal and malformed replies that contain the key
    for text in [
        format!("551 {PRIV} refused\r\n"),
        "250-ServiceID=abc\r\n250-PrivateKey=SECRETKEYMARKER-no-colon\r\n250 OK\r\n".to_owned(),
        "250-ServiceID=abc\r\n250-ClientAuth=SECRETKEYMARKER\r\n250 OK\r\n".to_owned(),
        format!("250-Foo={PRIV}\r\n250 OK\r\n"),
        format!("250-ServiceID=\r\n250-PrivateKey={PRIV}\r\n250 OK\r\n"),
    ] {
        let r = parse_reply(text.as_bytes()).unwrap().unwrap();
        push(parse_add_onion_response(&r).unwrap_err());
    }

    // the SAFECOOKIE exchange over a stream that sends hostile replies
    let tree = Tree::new("");
    let path = tree.base.join(COOKIE_FILE);
    std::fs::write(&path, COOKIE).unwrap();
    let bad_hash = challenge_reply().replacen("SERVERHASH=", "SERVERHASH=00", 1);
    for script in [
        challenge_reply().replace("250 AUTHCHALLENGE", "250 AUTHCHALLENGX"),
        challenge_reply().replace("SERVERHASH=", "SERVERHASH=zz"),
        bad_hash,
        format!("{}515 Authentication failed: {PRIV}\r\n", challenge_reply()),
        format!("515 {}\r\n", hex(&COOKIE)),
        String::new(),
        "250-AUTHCHALLENGE x\r\n250 OK\r\n".to_owned(),
    ] {
        let (stream, _) = FakeStream::new(script.as_bytes());
        let mut conn = ControlConnection::from_stream(stream);
        let r = authenticate_safecookie(&mut conn, &path, Duration::from_secs(5), &mut |n| *n = CN);
        push(r.unwrap_err());
    }
    // a wrong-size cookie, a missing cookie
    std::fs::write(&path, &COOKIE[..31]).unwrap();
    let (stream, _) = FakeStream::new(challenge_reply().as_bytes());
    let mut conn = ControlConnection::from_stream(stream);
    push(
        authenticate_safecookie(&mut conn, &path, Duration::from_secs(5), &mut |n| *n = CN)
            .unwrap_err(),
    );
    std::fs::remove_file(&path).unwrap();
    let (stream, _) = FakeStream::new(b"");
    let mut conn = ControlConnection::from_stream(stream);
    push(
        authenticate_safecookie(&mut conn, &path, Duration::from_millis(50), &mut |n| {
            *n = CN
        })
        .unwrap_err(),
    );

    // add_onion on a stream that fails
    let cmd = build_add_onion_command(KEY, &[(80, "127.0.0.1:5000")], None).unwrap();
    for script in [
        format!("garbage {PRIV}\r\n"),
        String::new(),
        format!("551 {PRIV}\r\n"),
    ] {
        let (stream, _) = FakeStream::new(script.as_bytes());
        let mut conn = ControlConnection::from_stream(stream);
        push(add_onion(&mut conn, &cmd).unwrap_err());
    }

    assert!(errors.len() >= 40, "{}", errors.len());
    for (i, e) in errors.iter().enumerate() {
        assert_clean(&format!("error #{i}"), e, &secrets);
    }
}

/// The I/O error of the connection names the kind of failure, never the line.
#[test]
fn control_io_errors_carry_no_content() {
    let secrets = all_secrets();
    for script in [
        format!("XXX{PRIV}\r\n"),
        format!("250?{PRIV}\r\n"),
        format!("250-{PRIV}\n"),
        "250-a\r\n".repeat(3) + &format!("25{PRIV}"),
    ] {
        let (stream, _) = FakeStream::new(script.as_bytes());
        let mut conn = ControlConnection::from_stream(stream);
        let e = conn.recv_reply().unwrap_err();
        let shown = format!("{e} | {e:?}");
        assert_clean("ControlIoError", &shown, &secrets);
    }
    let e = ControlIoError::Closed;
    assert_eq!(e.to_string(), "control port closed");
    // an over-long line is refused without echoing it
    let long = format!("250-{}\r\n", "A".repeat(20_000));
    let (stream, _) = FakeStream::new(long.as_bytes());
    let mut conn = ControlConnection::from_stream(stream);
    let e = conn.recv_reply().unwrap_err();
    assert!(!format!("{e} {e:?}").contains("AAAA"));
}

/// The whole successful flow (challenge, authenticate, ADD_ONION with a PrivateKey in the reply):
/// everything a caller can format - the results, the commands' Debug, the replies - is clean.
#[test]
fn successful_flow_leaks_nothing_through_debug() {
    let secrets = all_secrets();
    let tree = Tree::new("");
    let path = tree.base.join(COOKIE_FILE);
    std::fs::write(&path, COOKIE).unwrap();
    let script = format!(
        "{}250 OK\r\n250-ServiceID=abcdefghijklmnop\r\n250-PrivateKey={PRIV}\r\n250 OK\r\n",
        challenge_reply()
    );
    let (stream, wr) = FakeStream::new(script.as_bytes());
    let mut conn = ControlConnection::from_stream(stream);
    let r = authenticate_safecookie(&mut conn, &path, Duration::from_secs(5), &mut |n| *n = CN);
    assert!(r.is_ok());
    let cmd = build_add_onion_command(KEY, &[(80, "127.0.0.1:5000")], None).unwrap();
    let reply = add_onion(&mut conn, &cmd).unwrap();
    assert_eq!(reply.service_id, "abcdefghijklmnop");
    let shown = format!("{r:?} {cmd:?} {reply:?} {conn:?}");
    assert_clean("flow", &shown, &secrets);
    // the bytes written do contain the secrets (the test is not vacuous), the Debug does not
    let sent = String::from_utf8(wr.borrow().clone()).unwrap();
    assert!(sent.contains(KEY));
    assert!(sent.contains("AUTHENTICATE "));
    // only the two commands and their verbs may be what a caller logs
    for line in sent.split("\r\n").filter(|l| !l.is_empty()) {
        let red = redact_control_line(line);
        assert_clean("redacted line", &red, &secrets);
        assert!(
            red.starts_with("AUTHCHALLENGE")
                || red.starts_with("AUTHENTICATE")
                || red.starts_with("ADD_ONION"),
            "{red}"
        );
    }
}

#[test]
fn redact_control_line_keeps_only_the_verb() {
    let cases = [
        (
            format!("ADD_ONION ED25519-V3:{KEY} Flags=DiscardPK Port=80,127.0.0.1:5000"),
            "ADD_ONION [redacted]",
        ),
        (
            format!("AUTHENTICATE {}", hex(&COOKIE)),
            "AUTHENTICATE [redacted]",
        ),
        (
            format!("AUTHCHALLENGE SAFECOOKIE {}", hex(&CN)),
            "AUTHCHALLENGE [redacted]",
        ),
        ("QUIT".to_owned(), "QUIT"),
        ("GETINFO version".to_owned(), "GETINFO [redacted]"),
        ("SETCONF DisableNetwork=1".to_owned(), "SETCONF [redacted]"),
        ("+LOADCONF extra".to_owned(), "+LOADCONF [redacted]"),
        ("A1_B2 x".to_owned(), "A1_B2 [redacted]"),
        // a verb that is not [A-Z0-9_+]+ is not shown at all
        (String::new(), "[command]"),
        (" ADD_ONION x".to_owned(), "[command]"),
        ("add_onion x".to_owned(), "[command]"),
        (format!("{PRIV} x"), "[command]"),
        ("250-ServiceID=abc".to_owned(), "[command]"),
        ("ADD-ONION x".to_owned(), "[command]"),
        ("\u{41f}\u{420} x".to_owned(), "[command]"),
        // a trailing space: nothing follows the verb
        ("QUIT ".to_owned(), "QUIT"),
    ];
    for (line, want) in &cases {
        assert_eq!(&redact_control_line(line), want, "{line:?}");
    }
    // whatever follows the first space never survives
    for tail in [KEY, PRIV, "SECRET", &hex(&COOKIE), "a b c", "\r\n", "x\ty"] {
        let out = redact_control_line(&format!("ADD_ONION {tail}"));
        assert_eq!(out, "ADD_ONION [redacted]", "{tail:?}");
    }
}

/// The crate prints nothing and uses no logging macro anywhere in `src`: a command or a reply can
/// only leave it through a value the caller holds (whose Debug is redacted).
#[test]
fn source_has_no_output_or_logging_macros() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut checked = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&p).unwrap();
        for banned in [
            "println!",
            "eprintln!",
            "print!(",
            "eprint!(",
            "dbg!",
            "log::",
            "tracing::",
            "std::io::stdout",
            "std::io::stderr",
        ] {
            assert!(!text.contains(banned), "{} uses {banned}", p.display());
        }
        checked += 1;
    }
    assert!(checked >= 10, "{checked} source files");
}

/// Bridges: the value of `MYRTANA_BRIDGES` is in no error text and no Debug.
#[test]
fn bridge_values_never_reach_errors_or_debug() {
    let bridge = "obfs4 192.0.2.77:4433 FEDCBA9876543210FEDCBA9876543210FEDCBA98 cert=BRIDGECERTMARKERAAAA iat-mode=0";
    let secrets = [
        "192.0.2.77",
        "FEDCBA9876543210",
        "BRIDGECERTMARKER",
        "obfs4",
    ];
    // a malformed value that contains the bridge
    for raw in [
        format!("{bridge}#"),
        format!("{bridge}\""),
        format!("{bridge}\u{444}"),
        format!("a1 b2;{bridge}\u{444}"),
        "Bridge".to_owned(),
    ] {
        let e = parse_bridges(&raw).unwrap_err();
        let shown = format!("{e} {e:?}");
        for s in secrets {
            assert!(!shown.contains(s), "{shown}");
        }
    }
    let cfg = BridgeConfig {
        text: format!("Bridge {bridge}\n"),
        cwd: None,
        bridges: vec![bridge.to_owned(), bridge.to_owned()],
    };
    let shown = format!("{cfg:?} {cfg:#?}");
    assert_eq!(format!("{cfg:?}"), "BridgeConfig(bridges=2, cwd=None)");
    for s in secrets {
        assert!(!shown.contains(s), "{shown}");
    }
}
