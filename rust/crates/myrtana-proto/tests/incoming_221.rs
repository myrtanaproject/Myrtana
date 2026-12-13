//! Task 221, step 5.2: the checks of an incoming packet (`myrtana_proto::incoming`) against the
//! Python reference (`protocol_a.py` of format 2: `check_envelope`, `check_req_bundle`,
//! `check_req_contact`, `check_created_at`, `peek`, `receive_envelope` for the epoch generation).
//!
//! `tests/data/proto_221/py_ref_221.json` (made by `gen_proto_221.py` from the real `ProtocolA`
//! over a real `KeyStore`, synthetic data only) holds 50 cases: DATA_ENVELOPE, REQ_BUNDLE and
//! REQ_CONTACT packets with real signatures, each with the Python `Action` / `Reason`, the floor
//! the Python node had for the sender and the clock. The Rust checks take the signature and the
//! store as the caller's: for a Python `BAD_SIGNATURE` the Rust checks before the signature must
//! pass, for the Python results after the signature the Rust checks after it must give the same
//! pair. Every refusal is compared by the `Action` and `Reason` codes (the Python values) and by
//! the `Display` text. Below the replay: a positive and a negative test for every check.

use std::cell::Cell;

use myrtana_proto::incoming::*;
use myrtana_wire::FLAG_EPOCH_INIT;

const REF: &str = include_str!("data/proto_221/py_ref_221.json");

// ------------------------------------------------------------------------------ minimal JSON

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) {
        self.ws();
        assert_eq!(
            self.s[self.i], c,
            "JSON: expected {:?} at {}",
            c as char, self.i
        );
        self.i += 1;
    }

    fn lit(&mut self, word: &str, v: Json) -> Json {
        assert!(
            self.s[self.i..].starts_with(word.as_bytes()),
            "JSON: literal at {}",
            self.i
        );
        self.i += word.len();
        v
    }

    fn value(&mut self) -> Json {
        self.ws();
        match self.s[self.i] {
            b'n' => self.lit("null", Json::Null),
            b't' => self.lit("true", Json::Bool(true)),
            b'f' => self.lit("false", Json::Bool(false)),
            b'"' => Json::Str(self.string()),
            b'[' => {
                self.i += 1;
                let mut v = Vec::new();
                loop {
                    self.ws();
                    if self.s[self.i] == b']' {
                        self.i += 1;
                        return Json::Arr(v);
                    }
                    if !v.is_empty() {
                        self.eat(b',');
                    }
                    v.push(self.value());
                }
            }
            b'{' => {
                self.i += 1;
                let mut m = Vec::new();
                loop {
                    self.ws();
                    if self.s[self.i] == b'}' {
                        self.i += 1;
                        return Json::Obj(m);
                    }
                    if !m.is_empty() {
                        self.eat(b',');
                        self.ws();
                    }
                    let k = self.string();
                    self.eat(b':');
                    let v = self.value();
                    m.push((k, v));
                }
            }
            _ => {
                let st = self.i;
                while self.i < self.s.len()
                    && (self.s[self.i] == b'-' || self.s[self.i].is_ascii_digit())
                {
                    self.i += 1;
                }
                Json::Num(
                    std::str::from_utf8(&self.s[st..self.i])
                        .unwrap()
                        .parse()
                        .expect("JSON: integer"),
                )
            }
        }
    }

    fn string(&mut self) -> String {
        assert_eq!(self.s[self.i], b'"');
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let c = self.s[self.i];
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).expect("JSON: utf-8"),
                b'\\' => {
                    let e = self.s[self.i];
                    self.i += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'"' | b'\\' | b'/' => out.push(e),
                        _ => panic!("JSON: unsupported escape (the reference is ASCII)"),
                    }
                }
                _ => out.push(c),
            }
        }
    }
}

impl Json {
    fn get(&self, key: &str) -> &Json {
        match self {
            Json::Obj(m) => m
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v)
                .unwrap_or_else(|| panic!("JSON: no key {key:?}")),
            other => panic!("JSON: {key:?} on {other:?}"),
        }
    }

    fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("JSON: expected a string, got {other:?}"),
        }
    }

    fn num(&self) -> i64 {
        match self {
            Json::Num(n) => *n,
            other => panic!("JSON: expected a number, got {other:?}"),
        }
    }

    fn flag(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            other => panic!("JSON: expected a bool, got {other:?}"),
        }
    }

    fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            other => panic!("JSON: expected an array, got {other:?}"),
        }
    }

    fn hex(&self) -> Vec<u8> {
        unhex(self.str())
    }
}

fn reference() -> Json {
    let mut p = Parser {
        s: REF.as_bytes(),
        i: 0,
    };
    let v = p.value();
    p.ws();
    assert_eq!(p.i, REF.len(), "JSON: trailing data");
    v
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

// ------------------------------------------------------------------------------ replay

const ST: u64 = 1_794_700_000_000;

/// The Python pair as strings: (`Action` value, `Reason` value).
fn py_pair(step: &Json) -> (String, String) {
    (
        step.get("action").str().to_string(),
        step.get("reason").str().to_string(),
    )
}

fn pair(r: &Reject) -> (String, String) {
    (r.action.code().to_string(), r.reason.code().to_string())
}

fn view(step: &Json) -> TimeView {
    TimeView::new(
        step.get("system_time").num() as u64,
        step.get("floor").num() as u64,
    )
    .unwrap()
}

#[test]
fn envelope_checks_match_python() {
    let doc = reference();
    let mut n = 0;
    for case in doc
        .get("incoming")
        .arr()
        .iter()
        .filter(|c| c.get("kind").str() == "envelope")
    {
        for (k, step) in case.get("steps").arr().iter().enumerate() {
            let name = format!("{} #{k}", case.get("name").str());
            let want = py_pair(step);
            let data = step.get("data").hex();
            let v = view(step);
            n += 1;
            let before = check_envelope_before_signature(&data, |_| v);
            let (p, window) = match before {
                Err(r) => {
                    assert_eq!(pair(&r), want, "{name}");
                    assert_eq!(r.to_string(), want.1, "{name}: Display");
                    continue;
                }
                Ok(x) => x,
            };
            if want.1 == "BAD_SIGNATURE" {
                // The signature is the caller's: the checks before it pass, nothing after runs.
                assert_eq!(window, Window::Ok, "{name}");
                continue;
            }
            let asked = Cell::new(0u32);
            let allowed = want.1 != "ERR_THROTTLED";
            let after = check_envelope_after_signature(&p, window, || {
                asked.set(asked.get() + 1);
                allowed
            });
            // `err_allowed` is consulted only for an expired window with a non-zero index.
            let expect_ask = u32::from(window == Window::Expired && p.msg_index != 0);
            assert_eq!(asked.get(), expect_ask, "{name}: err_allowed calls");
            match after {
                Ok(()) => assert_eq!(want, ("ACCEPT".to_string(), "OK".to_string()), "{name}"),
                Err(r) => {
                    assert_eq!(pair(&r), want, "{name}");
                    assert_eq!(r.to_string(), want.1, "{name}: Display");
                }
            }
        }
    }
    assert_eq!(n, 30, "27 cases, 4 steps in the throttle case");
}

#[test]
fn req_bundle_checks_match_python() {
    let doc = reference();
    let own_ik: [u8; 32] = unhex(doc.get("constants").get("own_ik").str())
        .try_into()
        .unwrap();
    let mut n = 0;
    for case in doc
        .get("incoming")
        .arr()
        .iter()
        .filter(|c| c.get("kind").str() == "req_bundle")
    {
        for (k, step) in case.get("steps").arr().iter().enumerate() {
            let name = format!("{} #{k}", case.get("name").str());
            let want = py_pair(step);
            n += 1;
            let r = (|| -> Result<Window, Reject> {
                let p = check_req_bundle_frame(&unhex(step.get("data").str()))?;
                check_recipient(&p.ik_b, &own_ik)?;
                if !step.get("known").flag() {
                    // The known-contact test is the caller's (`is_known_contact`).
                    assert_eq!(want.1, Reason::UnknownSender.code(), "{name}");
                    return Ok(Window::Ok);
                }
                let w = check_created_at(p.created_at, &view(step));
                check_not_future(w)?;
                Ok(w)
            })();
            match r {
                Err(r) => {
                    assert_eq!(pair(&r), want, "{name}");
                    assert_eq!(r.to_string(), want.1, "{name}: Display");
                }
                Ok(w) => match want.1.as_str() {
                    "OK" | "BAD_SIGNATURE" | "UNKNOWN_SENDER" => {
                        assert_eq!(w, Window::Ok, "{name}")
                    }
                    // After the signature: REPLY_STALE (`EXPIRED`) or the throttled DROP.
                    "EXPIRED" | "ERR_THROTTLED" => assert_eq!(w, Window::Expired, "{name}"),
                    other => panic!("{name}: Python {want:?} not explained ({other})"),
                },
            }
        }
    }
    assert_eq!(n, 16, "15 cases, 2 steps in the throttle case");
}

#[test]
fn req_contact_checks_match_python() {
    let doc = reference();
    let mut n = 0;
    for case in doc
        .get("incoming")
        .arr()
        .iter()
        .filter(|c| c.get("kind").str() == "req_contact")
    {
        for (k, step) in case.get("steps").arr().iter().enumerate() {
            let name = format!("{} #{k}", case.get("name").str());
            let want = py_pair(step);
            n += 1;
            let r = (|| -> Result<Window, Reject> {
                let p = check_req_contact_frame(&unhex(step.get("data").str()))?;
                let w = check_created_at(p.created_at, &view(step));
                check_not_future(w)?;
                Ok(w)
            })();
            match r {
                Err(r) => {
                    assert_eq!(pair(&r), want, "{name}");
                    assert_eq!(r.to_string(), want.1, "{name}: Display");
                }
                Ok(Window::Ok) => assert_eq!(want, ("ACCEPT".into(), "OK".into()), "{name}"),
                // Python: Silent Drop `EXPIRED` of REQ_CONTACT; the Rust crate gives the window
                // (there is no function for this DROP, see the report), the code is the Python one.
                Ok(Window::Expired) => {
                    assert_eq!(want, ("DROP".into(), "EXPIRED".into()), "{name}");
                    assert_eq!(Reason::Expired.code(), "EXPIRED");
                    assert_eq!(Action::Drop.code(), "DROP");
                }
                Ok(Window::Future) => unreachable!("check_not_future refused it"),
            }
        }
    }
    assert_eq!(n, 8);
}

#[test]
fn reason_and_action_codes_are_the_python_enums() {
    let doc = reference();
    let reasons = [
        Reason::Ok,
        Reason::Malformed,
        Reason::UnknownSender,
        Reason::Future,
        Reason::ErrThrottled,
        Reason::Expired,
        Reason::BadSignature,
        Reason::NonceReplay,
        Reason::RateLimited,
        Reason::Tombstone,
        Reason::NoPending,
        Reason::PendingExpired,
        Reason::KindMismatch,
        Reason::SignerMismatch,
        Reason::NoOutbound,
        Reason::OutboundClosed,
        Reason::StoreFailed,
        Reason::EpochIndexZero,
        Reason::EpochExceeded,
        Reason::BadMac,
        Reason::KeyLost,
        Reason::DuplicateInit,
        Reason::StaleIndex,
        Reason::InitIndex,
        Reason::DuplicateMsgId,
        Reason::HardResetUnconfirmed,
        Reason::HardResetSuperseded,
        Reason::LibraryUnavailable,
        Reason::ResContactUnconfirmed,
        Reason::NonceMismatch,
        Reason::TofuUnconfirmed,
        Reason::WrongRecipient,
    ];
    let actions = [
        Action::Accept,
        Action::Drop,
        Action::ReplyStale,
        Action::ReplyRateLimited,
        Action::ReplyExpired,
        Action::ReplyEpochExceeded,
        Action::ReplyKeyLost,
        Action::ReplyAck,
    ];
    let py = |key: &str| -> Vec<String> {
        match doc.get(key) {
            Json::Obj(m) => m.iter().map(|(_, v)| v.str().to_string()).collect(),
            other => panic!("{other:?}"),
        }
    };
    let mut got: Vec<String> = reasons.iter().map(|r| r.code().to_string()).collect();
    let mut want = py("reasons");
    got.sort();
    want.sort();
    assert_eq!(got, want, "Reason codes");
    let mut got: Vec<String> = actions.iter().map(|a| a.code().to_string()).collect();
    let mut want = py("actions");
    got.sort();
    want.sort();
    assert_eq!(got, want, "Action codes");
    let lim = doc.get("limits");
    assert_eq!(MAX_TIME_MS, lim.get("MAX_TIME_MS").num() as u64);
    assert_eq!(u64::from(EPOCH_MAX), lim.get("EPOCH_MAX").num() as u64);
    let c = doc.get("constants");
    assert_eq!(W_MS, c.get("W").num() as u64);
    assert_eq!(D_MS, c.get("D").num() as u64);
}

// ------------------------------------------------------------------------------ per check

fn drop_of(reason: &str) -> (String, String) {
    ("DROP".to_string(), reason.to_string())
}

fn envelope_bytes(len: usize, ver: u8, ptype: u8, flags: u8) -> Vec<u8> {
    let mut d = vec![0u8; len];
    d[0] = ver;
    d[1] = ptype;
    d[76] = flags;
    d
}

#[test]
fn frame_envelope_size() {
    // Positive: exactly 157 bytes (header 77 + 16 + signature 64).
    let ok = check_envelope_frame(&envelope_bytes(157, 2, 0, 0)).unwrap();
    assert_eq!(ok.payload.len(), 16);
    // Negative: 156 bytes, empty, wrong version, wrong type, reserved flags, short init payload.
    for (name, data) in [
        ("156", envelope_bytes(156, 2, 0, 0)),
        ("empty", Vec::new()),
        ("version", envelope_bytes(157, 1, 0, 0)),
        ("type", envelope_bytes(157, 2, 1, 0)),
        ("reserved flags", envelope_bytes(157, 2, 0, 2)),
        (
            "init payload 15+16-1",
            envelope_bytes(77 + 51 + 64, 2, 0, FLAG_EPOCH_INIT),
        ),
    ] {
        let r = check_envelope_frame(&data).unwrap_err();
        assert_eq!(pair(&r), drop_of("MALFORMED"), "{name}");
        assert_eq!(r, Reject::drop(Reason::Malformed), "{name}");
        assert_eq!(r.to_string(), "MALFORMED", "{name}");
    }
    // Init payload of exactly 52 bytes passes.
    let p = check_envelope_frame(&envelope_bytes(77 + 52 + 64, 2, 0, FLAG_EPOCH_INIT)).unwrap();
    assert!(is_epoch_init(p.flags));
}

#[test]
fn frame_req_bundle_and_req_contact_size() {
    let mut rb = vec![0u8; 171];
    rb[0] = 2;
    rb[1] = 1;
    assert!(check_req_bundle_frame(&rb).is_ok());
    for len in [0usize, 170, 172] {
        let mut d = vec![0u8; len];
        if len > 1 {
            d[0] = 2;
            d[1] = 1;
        }
        assert_eq!(
            check_req_bundle_frame(&d).unwrap_err(),
            Reject::drop(Reason::Malformed),
            "{len}"
        );
    }
    let mut rc = vec![0u8; 138];
    rc[0] = 2;
    rc[1] = 4;
    assert!(check_req_contact_frame(&rc).is_ok());
    for len in [0usize, 137, 139] {
        let mut d = vec![0u8; len];
        if len > 1 {
            d[0] = 2;
            d[1] = 4;
        }
        assert_eq!(
            check_req_contact_frame(&d).unwrap_err(),
            Reject::drop(Reason::Malformed),
            "{len}"
        );
    }
}

#[test]
fn recipient() {
    let own = [7u8; 32];
    check_recipient(&own, &own).unwrap();
    let mut other = own;
    other[31] ^= 1;
    let r = check_recipient(&other, &own).unwrap_err();
    assert_eq!(pair(&r), drop_of("WRONG_RECIPIENT"));
    assert_eq!(r.to_string(), "WRONG_RECIPIENT");
}

#[test]
fn created_at_window_boundaries() {
    let v = TimeView::new(ST, 0).unwrap();
    assert_eq!((v.system_time, v.max_observed, v.now()), (ST, ST, ST));
    // Positive: both bounds inclusive.
    assert_eq!(check_created_at(ST, &v), Window::Ok);
    assert_eq!(check_created_at(ST + D_MS, &v), Window::Ok);
    assert_eq!(check_created_at(ST - W_MS, &v), Window::Ok);
    // Negative: one millisecond beyond.
    assert_eq!(check_created_at(ST + D_MS + 1, &v), Window::Future);
    assert_eq!(check_created_at(ST - W_MS - 1, &v), Window::Expired);
    // The floor raises the lower bound only; the future is judged by the clock.
    let f = TimeView::new(ST, ST + 5000).unwrap();
    assert_eq!(f.max_observed, ST + 5000);
    assert_eq!(check_created_at(ST + 5000 - W_MS, &f), Window::Ok);
    assert_eq!(check_created_at(ST + 5000 - W_MS - 1, &f), Window::Expired);
    assert_eq!(check_created_at(ST + D_MS, &f), Window::Ok);
    assert_eq!(check_created_at(ST + D_MS + 1, &f), Window::Future);
    // A floor below the clock does not matter.
    assert_eq!(TimeView::new(ST, 1).unwrap().max_observed, ST);
    // Small clock: no underflow (Python: a negative bound).
    let z = TimeView::new(0, 0).unwrap();
    assert_eq!(check_created_at(0, &z), Window::Ok);
    assert_eq!(Window::Ok.code(), "OK");
    assert_eq!(Window::Expired.code(), "EXPIRED");
    assert_eq!(Window::Future.code(), "FUTURE");
}

#[test]
fn time_argument_range() {
    assert_eq!(check_time(0, "system_time"), Ok(0));
    assert_eq!(check_time(MAX_TIME_MS, "system_time"), Ok(MAX_TIME_MS));
    let e = check_time(MAX_TIME_MS + 1, "system_time").unwrap_err();
    assert_eq!(
        e.to_string(),
        "system_time: expected an integer number of milliseconds, 0..2^62"
    );
    let e = TimeView::new(MAX_TIME_MS + 1, 0).unwrap_err();
    assert_eq!(
        e.to_string(),
        "system_time: expected an integer number of milliseconds, 0..2^62"
    );
    assert!(TimeView::new(MAX_TIME_MS, 0).is_ok());
    let e = check_time(u64::MAX, "created_at").unwrap_err();
    assert_eq!(
        e.to_string(),
        "created_at: expected an integer number of milliseconds, 0..2^62"
    );
}

#[test]
fn future_is_dropped_before_the_signature() {
    check_not_future(Window::Ok).unwrap();
    check_not_future(Window::Expired).unwrap();
    let r = check_not_future(Window::Future).unwrap_err();
    assert_eq!(pair(&r), drop_of("FUTURE"));
    assert_eq!(r.to_string(), "FUTURE");
}

#[test]
fn expired_envelope_reply_and_throttle() {
    let asked = Cell::new(0u32);
    // Positive: windows OK / Future never consult err_allowed and pass.
    for w in [Window::Ok, Window::Future] {
        check_envelope_not_expired(w, || {
            asked.set(asked.get() + 1);
            false
        })
        .unwrap();
    }
    assert_eq!(asked.get(), 0);
    // Negative 1: expired, ERR allowed -> REPLY_EXPIRED / EXPIRED.
    let r = check_envelope_not_expired(Window::Expired, || {
        asked.set(asked.get() + 1);
        true
    })
    .unwrap_err();
    assert_eq!(r.action, Action::ReplyExpired);
    assert_eq!(r.reason, Reason::Expired);
    assert_eq!(
        (r.action.code(), r.reason.code()),
        ("REPLY_EXPIRED", "EXPIRED")
    );
    assert_eq!(r.to_string(), "EXPIRED");
    // Negative 2: expired, ERR throttled -> DROP / ERR_THROTTLED.
    let r = check_envelope_not_expired(Window::Expired, || {
        asked.set(asked.get() + 1);
        false
    })
    .unwrap_err();
    assert_eq!(pair(&r), drop_of("ERR_THROTTLED"));
    assert_eq!(asked.get(), 2);
}

#[test]
fn message_index_checks() {
    // Zero: DROP EPOCH_INDEX_ZERO; 1 passes.
    check_msg_index_nonzero(1).unwrap();
    check_msg_index_nonzero(65535).unwrap();
    let r = check_msg_index_nonzero(0).unwrap_err();
    assert_eq!(pair(&r), drop_of("EPOCH_INDEX_ZERO"));
    assert_eq!(r.to_string(), "EPOCH_INDEX_ZERO");
    // Above 50: REPLY_EPOCH_EXCEEDED / EPOCH_EXCEEDED; 50 passes.
    assert_eq!(EPOCH_MAX, 50);
    check_msg_index_max(0).unwrap();
    check_msg_index_max(1).unwrap();
    check_msg_index_max(50).unwrap();
    for i in [51u16, 52, 65535] {
        let r = check_msg_index_max(i).unwrap_err();
        assert_eq!(r.action, Action::ReplyEpochExceeded, "{i}");
        assert_eq!(r.reason, Reason::EpochExceeded, "{i}");
        assert_eq!(
            (r.action.code(), r.reason.code()),
            ("REPLY_EPOCH_EXCEEDED", "EPOCH_EXCEEDED")
        );
        assert_eq!(r.to_string(), "EPOCH_EXCEEDED");
    }
}

#[test]
fn order_after_signature_zero_then_expired_then_exceeded() {
    // Build a header-only envelope through the parser: index in bytes 50..52, flags byte 76.
    let mk = |idx: u16| -> myrtana_wire::Envelope {
        let mut d = envelope_bytes(157, 2, 0, 0);
        d[50..52].copy_from_slice(&idx.to_be_bytes());
        check_envelope_frame(&d).unwrap()
    };
    let allow = || true;
    // 0 and expired: zero first.
    let r = check_envelope_after_signature(&mk(0), Window::Expired, allow).unwrap_err();
    assert_eq!(r.reason, Reason::EpochIndexZero);
    // 51 and expired: expired first.
    let r = check_envelope_after_signature(&mk(51), Window::Expired, allow).unwrap_err();
    assert_eq!(r.reason, Reason::Expired);
    // 51 and in window: exceeded.
    let r = check_envelope_after_signature(&mk(51), Window::Ok, allow).unwrap_err();
    assert_eq!(r.reason, Reason::EpochExceeded);
    // 1 and 50 in window: accepted.
    check_envelope_after_signature(&mk(1), Window::Ok, allow).unwrap();
    check_envelope_after_signature(&mk(50), Window::Ok, allow).unwrap();
}

#[test]
fn epoch_generation_init() {
    // Positive: index 1 of an unknown epoch.
    check_epoch_init(1, false).unwrap();
    // Negative: init with index != 1 -> DROP INIT_INDEX (checked before the duplicate).
    for i in [0u16, 2, 50, 51] {
        let r = check_epoch_init(i, false).unwrap_err();
        assert_eq!(pair(&r), drop_of("INIT_INDEX"), "{i}");
        assert_eq!(r.to_string(), "INIT_INDEX");
    }
    let r = check_epoch_init(2, true).unwrap_err();
    assert_eq!(r.reason, Reason::InitIndex);
    // Negative: the epoch is already known -> DROP DUPLICATE_INIT.
    let r = check_epoch_init(1, true).unwrap_err();
    assert_eq!(pair(&r), drop_of("DUPLICATE_INIT"));
    assert_eq!(r.to_string(), "DUPLICATE_INIT");
    // The flag.
    assert!(is_epoch_init(FLAG_EPOCH_INIT));
    assert!(!is_epoch_init(0));
}

#[test]
fn epoch_generation_known_epoch() {
    // Positive: index above the last stored one; `last` is returned.
    assert_eq!(check_epoch_state(Some(0), 1), Ok(0));
    assert_eq!(check_epoch_state(Some(7), 8), Ok(7));
    assert_eq!(check_epoch_state(Some(1), 50), Ok(1));
    // Negative: no row -> REPLY_KEY_LOST / KEY_LOST.
    let r = check_epoch_state(None, 1).unwrap_err();
    assert_eq!(r.action, Action::ReplyKeyLost);
    assert_eq!(r.reason, Reason::KeyLost);
    assert_eq!(
        (r.action.code(), r.reason.code()),
        ("REPLY_KEY_LOST", "KEY_LOST")
    );
    assert_eq!(r.to_string(), "KEY_LOST");
    // Negative: index <= last -> DROP STALE_INDEX.
    for (last, i) in [(5u16, 5u16), (5, 3), (50, 50), (1, 1)] {
        let r = check_epoch_state(Some(last), i).unwrap_err();
        assert_eq!(pair(&r), drop_of("STALE_INDEX"), "{last} {i}");
        assert_eq!(r.to_string(), "STALE_INDEX");
    }
    // No row wins over the index comparison.
    assert_eq!(
        check_epoch_state(None, 0).unwrap_err().reason,
        Reason::KeyLost
    );
}
