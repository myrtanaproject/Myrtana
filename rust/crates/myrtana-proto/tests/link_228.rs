//! Task 228, step 5.6: the routing, the limits and the time windows of `myrtana_proto::link`
//! against the Python reference (`crypto\v2\link.py`, `transport.py` of format 2).
//!
//! `tests/data/proto_228/py_ref_228.json` (made by `gen_proto_228.py` from the real `link.py`: the
//! real `ReqContactRateLimiter`, `transport.peek_type` and `Link` with fake node / bob / pending
//! objects; synthetic data only) holds the sections `limiter`, `peek`, `route`, `envelope`,
//! `gate`, `error` and `constants`. The test replays every case on the Rust implementation and
//! compares the results as strings, the texts of the refusals verbatim.
//!
//! Boundaries covered: the per-IK refusal while `t < last + interval` (exactly at the interval —
//! allowed, one ms before — refused); the node mark counts while `t < mark + window` (at
//! `mark + window` it no longer counts); the eviction by `max_entries` (1..3 and the default
//! 4096) and `_expire`, in the order of Python (`OrderedDict`: a repeated mark moves to the end,
//! only the front is expired, a time going back).
//!
//! Not covered (not in the Rust module): the network, the TOFU thread and its timeout, the logger
//! `myrtana.link` (the events are returned as codes; the Python events are compared with them).
//! Python-only inputs (True/1 for int parameters, a non-bytes packet, a `check_req_contact`
//! ACCEPT without a packet) have no Rust form: the Rust types are strict.

use std::fmt::Write as _;

use myrtana_proto::contact::{BundleDecision, ContactDecision, RateLimited};
use myrtana_proto::incoming::{Action, Reason};
use myrtana_proto::link::{
    self, ErrorReply, LinkDrop, PendingAdmit, ReplyDecision, ReqContactOutcome,
    ReqContactRateLimiter, Route, envelope_gate, error_reply, peek_type, req_contact_gate, route,
};
use myrtana_proto::receive::Decision;
use myrtana_wire::{ReqContact, parse_envelope, parse_req_bundle};

const REF: &str = include_str!("data/proto_228/py_ref_228.json");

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

    fn bool(&self) -> bool {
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

    fn strs(&self) -> Vec<String> {
        self.arr().iter().map(|s| s.str().to_string()).collect()
    }
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

fn reference() -> Json {
    Parser {
        s: REF.as_bytes(),
        i: 0,
    }
    .value()
}

fn arr32(b: &[u8]) -> [u8; 32] {
    <[u8; 32]>::try_from(b).expect("32 bytes")
}

fn flag(b: bool) -> String {
    if b { "b:1" } else { "b:0" }.to_string()
}

// ---------------------------------------------------------------------------------- constants

#[test]
fn constants_and_codes_match_python() {
    let r = reference();
    let c = r.get("constants");
    assert_eq!(
        link::REQ_CONTACT_INTERVAL_MS as i64,
        c.get("REQ_CONTACT_INTERVAL_MS").num()
    );
    assert_eq!(
        link::REQ_CONTACT_NODE_QUOTA as i64,
        c.get("REQ_CONTACT_NODE_QUOTA").num()
    );
    assert_eq!(
        link::REQ_CONTACT_NODE_WINDOW_S as i64,
        c.get("REQ_CONTACT_NODE_WINDOW_S").num()
    );
    assert_eq!(
        link::REQ_CONTACT_RATE_MAX_ENTRIES as i64,
        c.get("REQ_CONTACT_RATE_MAX_ENTRIES").num()
    );
    assert_eq!(link::TOFU_TIMEOUT_S, c.get("TOFU_TIMEOUT_S").num() as f64);
    let codes: [(&str, &str); 10] = [
        ("DROP_TYPE", link::DROP_TYPE),
        ("DROP_UNKNOWN_IK", link::DROP_UNKNOWN_IK),
        ("DROP_CONTACT_REJECTED", link::DROP_CONTACT_REJECTED),
        ("DROP_KNOWN_CONTACT", link::DROP_KNOWN_CONTACT),
        ("DROP_RATE_LIMIT", link::DROP_RATE_LIMIT),
        ("DROP_NODE_QUOTA", link::DROP_NODE_QUOTA),
        ("PENDING_ADMIT", link::PENDING_ADMIT),
        ("TOFU_PENDING", link::TOFU_PENDING),
        ("TOFU_QUEUE_REFUSED", link::TOFU_QUEUE_REFUSED),
        ("ERR_REPLY_FAILED", link::ERR_REPLY_FAILED),
    ];
    for (name, rust) in codes {
        assert_eq!(c.get(name).str(), rust, "{name}");
    }
    // LinkDrop::code and the `Link` event of each drop
    assert_eq!(LinkDrop::Type.code(), c.get("DROP_TYPE").str());
    assert_eq!(LinkDrop::UnknownIk.code(), c.get("DROP_UNKNOWN_IK").str());
    assert_eq!(
        LinkDrop::ContactRejected.code(),
        c.get("DROP_CONTACT_REJECTED").str()
    );
    assert_eq!(
        LinkDrop::KnownContact.code(),
        c.get("DROP_KNOWN_CONTACT").str()
    );
    assert_eq!(LinkDrop::RateLimit.code(), c.get("DROP_RATE_LIMIT").str());
    assert_eq!(LinkDrop::NodeQuota.code(), c.get("DROP_NODE_QUOTA").str());
    // PendingAdmit: the Python values and the set that spends the limit
    let all = [
        PendingAdmit::Added,
        PendingAdmit::Duplicate,
        PendingAdmit::Replaced,
        PendingAdmit::Evicted,
        PendingAdmit::Dropped,
    ];
    let values = r.get("admit_values");
    let accepted = r.get("admit_accepted").strs();
    for a in all {
        assert_eq!(values.get(a.code()).str(), a.code());
        assert_eq!(
            accepted.iter().any(|s| s == a.code()),
            a.accepted(),
            "{a:?}"
        );
    }
    assert_eq!(accepted.len(), 3);
}

// ------------------------------------------------------------------------------------ limiter

fn run_limiter(ops: &[Json]) -> Vec<String> {
    let mut lim: Option<ReqContactRateLimiter> = None;
    let mut res = Vec::new();
    for op in ops {
        let op = op.arr();
        let name = op[0].str();
        let need = |lim: &Option<ReqContactRateLimiter>| {
            assert!(lim.is_some(), "op {name} before new");
        };
        let r = match name {
            "new" => {
                match ReqContactRateLimiter::new(op[1].num(), op[2].num(), op[3].num(), op[4].num())
                {
                    Ok(l) => {
                        lim = Some(l);
                        "ok".to_string()
                    }
                    Err(e) => format!("err:{e}"),
                }
            }
            "new_default" => {
                lim = Some(ReqContactRateLimiter::default());
                "ok".to_string()
            }
            "ik_allowed" | "allowed" | "allow" | "record" => {
                need(&lim);
                let l = lim.as_mut().unwrap();
                let ik = unhex(op[1].str());
                let t = op[2].num();
                match name {
                    "ik_allowed" => l.ik_allowed(&ik, t).map(flag),
                    "allowed" => l.allowed(&ik, t).map(flag),
                    "allow" => l.allow(&ik, t).map(flag),
                    _ => l.record(&ik, t).map(|()| "ok".to_string()),
                }
                .unwrap_or_else(|e| format!("err:{e}"))
            }
            "node_allowed" => {
                need(&lim);
                lim.as_ref()
                    .unwrap()
                    .node_allowed(op[1].num())
                    .map(flag)
                    .unwrap_or_else(|e| format!("err:{e}"))
            }
            "node_count" => {
                need(&lim);
                lim.as_ref()
                    .unwrap()
                    .node_count(op[1].num())
                    .map(|n| format!("i:{n}"))
                    .unwrap_or_else(|e| format!("err:{e}"))
            }
            "len" => {
                need(&lim);
                let l = lim.as_ref().unwrap();
                assert_eq!(l.len().min(1), usize::from(!l.is_empty()));
                format!("i:{}", l.len())
            }
            "clear" => {
                need(&lim);
                lim.as_mut().unwrap().clear();
                "ok".to_string()
            }
            other => panic!("unknown op {other}"),
        };
        res.push(r);
    }
    res
}

#[test]
fn limiter_scenarios_match_python() {
    let r = reference();
    let scenarios = r.get("limiter").arr();
    assert!(scenarios.len() >= 90);
    let mut ops_total = 0;
    for sc in scenarios {
        let name = sc.get("name").str();
        let ops = sc.get("ops").arr();
        let want = sc.get("res").strs();
        let got = run_limiter(ops);
        assert_eq!(got.len(), want.len(), "{name}");
        for (i, (g, w)) in got.iter().zip(&want).enumerate() {
            assert_eq!(g, w, "limiter {name}, op #{i}: {:?}", ops[i]);
        }
        ops_total += ops.len();
    }
    assert!(ops_total > 5000, "ops: {ops_total}");
}

#[test]
fn limiter_named_boundaries_are_present_and_exact() {
    // The scenarios above compare every op with Python; here the boundaries are named, so a
    // regenerated reference that lost them fails loudly.
    let r = reference();
    let find = |name: &str| {
        r.get("limiter")
            .arr()
            .iter()
            .find(|s| s.get("name").str() == name)
            .unwrap_or_else(|| panic!("no scenario {name}"))
    };
    let ik = |n: &Json| n.arr()[1].str().to_string();
    // per-IK: 3599999 after the mark — refused, 3600000 — allowed
    let sc = find("ik_boundary_hour");
    let ops = sc.get("ops").arr();
    let res = sc.get("res").strs();
    let a = ik(&ops[1]);
    let mut lim = ReqContactRateLimiter::new(3_600_000, 100, 3_600_000, 100).unwrap();
    lim.record(&unhex(&a), 10).unwrap();
    assert!(!lim.ik_allowed(&unhex(&a), 10).unwrap());
    assert!(!lim.ik_allowed(&unhex(&a), 3_600_009).unwrap());
    assert!(lim.ik_allowed(&unhex(&a), 3_600_010).unwrap());
    assert!(lim.ik_allowed(&unhex(&a), 3_600_011).unwrap());
    assert_eq!(&res[2..6], ["b:0", "b:0", "b:1", "b:1"]);
    // interval 1
    let mut lim = ReqContactRateLimiter::new(1, 100, 100, 100).unwrap();
    lim.record(&unhex(&a), 5).unwrap();
    assert!(!lim.ik_allowed(&unhex(&a), 5).unwrap());
    assert!(lim.ik_allowed(&unhex(&a), 6).unwrap());
    // the node window: the mark counts at mark + window - 1, not at mark + window
    let mut lim = ReqContactRateLimiter::new(1_000_000_000, 1, 10, 100).unwrap();
    lim.record(&unhex(&a), 100).unwrap();
    assert_eq!(lim.node_count(109).unwrap(), 1);
    assert!(!lim.node_allowed(109).unwrap());
    assert_eq!(lim.node_count(110).unwrap(), 0);
    assert!(lim.node_allowed(110).unwrap());
    find("max_entries_1");
    find("max_entries_2");
    find("max_entries_3");
    find("max_entries_move_to_end");
    find("expire_front");
    find("expire_broken_order");
    find("time_back");
    find("defaults_max_entries_4096");
    find("errors");
}

#[test]
fn limiter_refusal_texts_are_verbatim() {
    let want = [
        (0, 1, 1, 1, "interval_ms: a positive integer"),
        (-1, 1, 1, 1, "interval_ms: a positive integer"),
        (1, 0, 1, 1, "node_quota: a positive integer"),
        (1, 1, -1, 1, "node_window_ms: a positive integer"),
        (1, 1, 1, 0, "max_entries: a positive integer"),
        (
            i64::MIN,
            i64::MIN,
            i64::MIN,
            i64::MIN,
            "interval_ms: a positive integer",
        ),
        (
            1,
            i64::MIN,
            i64::MIN,
            i64::MIN,
            "node_quota: a positive integer",
        ),
    ];
    for (a, b, c, d, text) in want {
        let e = ReqContactRateLimiter::new(a, b, c, d).unwrap_err();
        assert_eq!(e.message(), text);
        assert_eq!(e.to_string(), text);
    }
    // the extreme positive values are accepted and cannot overflow at the boundaries
    let mut l = ReqContactRateLimiter::new(i64::MAX, i64::MAX, i64::MAX, i64::MAX).unwrap();
    l.record(&[7u8; 32], i64::MAX).unwrap();
    assert!(!l.ik_allowed(&[7u8; 32], i64::MAX).unwrap());
    assert_eq!(l.node_count(i64::MAX).unwrap(), 1);
    assert_eq!(l.len(), 1);
    // IK_A of 31 and 33 bytes, then the time
    let l = ReqContactRateLimiter::default();
    for n in [0usize, 31, 33] {
        let e = l.ik_allowed(&vec![1u8; n], 0).unwrap_err();
        assert_eq!(e.message(), "IK_A: expected 32 bytes");
        let e = l.ik_allowed(&vec![1u8; n], -1).unwrap_err();
        assert_eq!(e.message(), "IK_A: expected 32 bytes");
    }
    let e = l.ik_allowed(&[1u8; 32], -1).unwrap_err();
    assert_eq!(e.message(), "system_time: a non-negative integer (ms)");
    let e = l.node_count(-1).unwrap_err();
    assert_eq!(e.message(), "system_time: a non-negative integer (ms)");
}

// ------------------------------------------------------------------------------- peek / route

fn handler_name(r: &Result<Route, LinkDrop>) -> &'static str {
    match r {
        Ok(Route::ReqBundle) => "handle_req_bundle",
        Ok(Route::ResBundle) => "accept_res_bundle",
        Ok(Route::AckBundle) => "check_ack_bundle",
        Ok(Route::DataEnvelope) => "receive_envelope",
        Ok(Route::ReqContact) => "check_req_contact",
        Ok(Route::ResContact) => "check_res_contact",
        Ok(Route::Error(_)) => "check_error",
        Err(_) => "none",
    }
}

#[test]
fn peek_type_matches_python() {
    let r = reference();
    let cases = r.get("peek").arr();
    assert!(cases.len() >= 280);
    let mut some = 0;
    for c in cases {
        let data = c.arr()[0].hex();
        let want = match &c.arr()[1] {
            Json::Null => None,
            n => Some(n.num() as u8),
        };
        assert_eq!(peek_type(&data), want, "peek {}", hex(&data));
        some += usize::from(want.is_some());
    }
    // 11 types of the 256 + 4 further Some cases of the reference (a longer packet, 0x14 ...)
    assert_eq!(some, 15);
}

#[test]
fn route_matches_python() {
    let r = reference();
    let cases = r.get("route").arr();
    assert!(cases.len() >= 30);
    for c in cases {
        let data = c.get("data").hex();
        let want = c.get("handler").str();
        let events = c.get("events").strs();
        let got = route(&data);
        assert_eq!(handler_name(&got), want, "route {}", hex(&data));
        match got {
            Err(d) => {
                assert_eq!(events, vec![d.code().to_string()], "route {}", hex(&data));
                assert_eq!(d, LinkDrop::Type);
            }
            Ok(Route::Error(t)) => {
                assert_eq!(Some(t), peek_type(&data));
                assert!((0x10..=0x14).contains(&t));
                assert!(events.is_empty());
            }
            Ok(_) => assert!(!events.iter().any(|e| e == "DROP_TYPE")),
        }
    }
}

// ---------------------------------------------------------------------------- envelope gate

#[test]
fn envelope_gate_matches_python() {
    let r = reference();
    let cases = r.get("envelope").arr();
    assert!(cases.len() >= 16);
    let (mut passed, mut dropped, mut skipped_known) = (0, 0, 0);
    for c in cases {
        let name = c.get("name").str();
        let data = c.get("data").hex();
        let known = c.get("known").bool();
        let handler = c.get("handler").str();
        let want_calls = c.get("is_known_calls").strs();
        let events = c.get("events").strs();
        assert_eq!(route(&data), Ok(Route::DataEnvelope), "{name}");
        let mut calls = Vec::new();
        let got = envelope_gate(&data, |ik| {
            calls.push(hex(ik));
            known
        });
        assert_eq!(calls, want_calls, "{name}: is_known calls");
        match got {
            Ok(()) => {
                assert_eq!(handler, "receive_envelope", "{name}");
                assert!(events.is_empty(), "{name}");
                passed += 1;
                if calls.is_empty() {
                    skipped_known += 1;
                }
            }
            Err(d) => {
                assert_eq!(d, LinkDrop::UnknownIk, "{name}");
                assert_eq!(handler, "none", "{name}");
                assert_eq!(events, vec![d.code().to_string()], "{name}");
                dropped += 1;
            }
        }
    }
    assert!(passed == 12 && dropped == 4, "{passed} {dropped}");
    // an unparseable envelope reaches receive_envelope without asking is_known
    assert!(skipped_known >= 5, "{skipped_known}");
}

// ------------------------------------------------------------------------ REQ_CONTACT gate

fn admit_of(s: &str) -> PendingAdmit {
    match s {
        "ADDED" => PendingAdmit::Added,
        "DUPLICATE" => PendingAdmit::Duplicate,
        "REPLACED" => PendingAdmit::Replaced,
        "EVICTED" => PendingAdmit::Evicted,
        "DROPPED" => PendingAdmit::Dropped,
        other => panic!("admit {other}"),
    }
}

#[test]
fn req_contact_gate_matches_python() {
    let r = reference();
    let scenarios = r.get("gate").arr();
    assert!(scenarios.len() >= 12);
    let mut steps_total = 0;
    for sc in scenarios {
        let name = sc.get("name").str();
        let p = sc.get("limiter").arr();
        let mut lim =
            ReqContactRateLimiter::new(p[0].num(), p[1].num(), p[2].num(), p[3].num()).unwrap();
        let want = sc.get("res").strs();
        let steps = sc.get("steps").arr();
        assert_eq!(steps.len(), want.len());
        for (i, s) in steps.iter().enumerate() {
            let t = s.get("t").num();
            let ik = arr32(&s.get("ik_hex").hex());
            let nonce = arr32(&s.get("nonce_hex").hex());
            let created = s.get("created").num() as u64;
            let known = s.get("known").bool();
            let admit = admit_of(s.get("admit").str());
            let decision = if s.get("acc").bool() {
                ContactDecision {
                    action: Action::Accept,
                    reason: Reason::Ok,
                    packet: Some(ReqContact {
                        ik_a: ik,
                        created_at: created,
                        nonce_a: nonce,
                        sig: [0x77; 64],
                    }),
                    events: Vec::new(),
                }
            } else {
                ContactDecision {
                    action: Action::Drop,
                    reason: Reason::BadSignature,
                    packet: None,
                    events: Vec::new(),
                }
            };
            let mut admit_call: Option<(u64, u64, [u8; 4])> = None;
            let got = req_contact_gate(
                &decision,
                |k| known && *k == ik,
                &mut lim,
                t,
                |p, received_at| {
                    assert_eq!(p.ik_a, ik);
                    assert_eq!(p.nonce_a, nonce);
                    admit_call = Some((
                        received_at,
                        p.created_at,
                        [p.nonce_a[0], p.nonce_a[1], p.nonce_a[2], p.nonce_a[3]],
                    ));
                    admit
                },
            );
            let mut out = match got {
                Ok(o) => {
                    if let ReqContactOutcome::Admitted(a) = o {
                        assert_eq!(a, admit);
                    }
                    o.code().to_string()
                }
                Err(e) => format!("err:{e}"),
            };
            match admit_call {
                Some((rcv, c, n)) => write!(out, "|admit:{rcv},{c},{}", hex(&n)).unwrap(),
                None => out.push_str("|noadmit"),
            }
            let tc = t.max(0);
            write!(
                out,
                "|n={},c={},ik={}",
                lim.len(),
                lim.node_count(tc).unwrap(),
                i32::from(lim.ik_allowed(&ik, tc).unwrap())
            )
            .unwrap();
            assert_eq!(out, want[i], "gate {name}, step #{i}: {s:?}");
            steps_total += 1;
        }
    }
    assert!(steps_total == 94, "{steps_total}");
}

#[test]
fn req_contact_gate_accept_without_packet_is_rejected_not_panic() {
    // Rust-only: an ACCEPT without the request cannot come out of check_req_contact; the gate
    // answers DROP_CONTACT_REJECTED and touches nothing.
    let d = ContactDecision {
        action: Action::Accept,
        reason: Reason::Ok,
        packet: None,
        events: Vec::new(),
    };
    let mut lim = ReqContactRateLimiter::default();
    let got = req_contact_gate(
        &d,
        |_| false,
        &mut lim,
        1,
        |_, _| panic!("admit must not be called"),
    );
    assert_eq!(
        got,
        Ok(ReqContactOutcome::Dropped(LinkDrop::ContactRejected))
    );
    assert!(lim.is_empty());
}

// ---------------------------------------------------------------------------------- error_reply

/// The fake signer of the reference: `sig[i] = (msg[i mod len] + i + sum(msg)) mod 256`, 64 bytes.
fn fake_sig(msg: &[u8]) -> Vec<u8> {
    let s = msg.iter().fold(0u32, |a, &b| a + u32::from(b)) as u8;
    (0..64usize)
        .map(|i| msg[i % msg.len()].wrapping_add(i as u8).wrapping_add(s))
        .collect()
}

fn action_of(code: &str) -> Action {
    [
        Action::Accept,
        Action::Drop,
        Action::ReplyStale,
        Action::ReplyRateLimited,
        Action::ReplyExpired,
        Action::ReplyEpochExceeded,
        Action::ReplyKeyLost,
        Action::ReplyAck,
    ]
    .into_iter()
    .find(|a| a.code() == code)
    .unwrap_or_else(|| panic!("action {code}"))
}

#[test]
fn error_reply_matches_python() {
    let r = reference();
    let cases = r.get("error").arr();
    assert!(cases.len() >= 90);
    let (mut replies, mut nones, mut faileds) = (0, 0, 0);
    for c in cases {
        let name = c.get("name").str();
        let kind = c.get("kind").str();
        let action = action_of(c.get("action").str());
        let signer = c.get("signer").str();
        let own: Option<Vec<u8>> = match c.get("own") {
            Json::Null => None,
            o => Some(o.hex()),
        };
        let packet_kind = c.get("packet_kind").str();

        let bundle;
        let env;
        let decision: Option<ReplyDecision<'_>> = match kind {
            "none" => None,
            "bundle" => {
                let (packet, rate_limited) = match packet_kind {
                    "reqbundle" => (
                        Some(parse_req_bundle(&c.get("packet").hex()).unwrap()),
                        None,
                    ),
                    "ratelimited" => {
                        let rl = c.get("rl").arr();
                        (
                            None,
                            Some(RateLimited {
                                nonce_a: arr32(&rl[0].hex()),
                                retry_after_s: rl[1].num() as u64,
                                ik_a: arr32(&rl[2].hex()),
                            }),
                        )
                    }
                    "none" => (None, None),
                    other => panic!("{name}: bundle with {other}"),
                };
                bundle = BundleDecision {
                    action,
                    reason: Reason::Ok,
                    packet,
                    rate_limited,
                    issued: None,
                    events: Vec::new(),
                };
                Some(ReplyDecision::Bundle(&bundle))
            }
            "envelope" => {
                let packet = match packet_kind {
                    "envelope" => Some(parse_envelope(&c.get("packet").hex()).unwrap()),
                    "none" => None,
                    other => panic!("{name}: envelope with {other}"),
                };
                env = Decision {
                    action,
                    reason: Reason::Ok,
                    packet,
                    plaintext: None,
                    ack: None,
                    events: Vec::new(),
                };
                Some(ReplyDecision::Envelope(&env))
            }
            other => panic!("kind {other}"),
        };

        let mut signed: Vec<String> = Vec::new();
        let sign = |msg: &[u8]| -> Option<Vec<u8>> {
            signed.push(hex(msg));
            let sig = fake_sig(msg);
            match signer {
                "ok" => Some(sig),
                "short63" => Some(sig[..63].to_vec()),
                "long65" => {
                    let mut v = sig;
                    v.push(0);
                    Some(v)
                }
                // Python: None (bytes(None) fails) and an exception both end as ERR_REPLY_FAILED
                "none" | "raise" => None,
                other => panic!("signer {other}"),
            }
        };
        let got = if signer == "absent" {
            error_reply(
                decision,
                own.as_deref(),
                None::<fn(&[u8]) -> Option<Vec<u8>>>,
            )
        } else {
            error_reply(decision, own.as_deref(), Some(sign))
        };

        let want = c.get("res").str();
        let events = c.get("events").strs();
        match got {
            ErrorReply::Reply(b) => {
                assert_eq!(hex(&b), want, "{name}");
                assert!(events.is_empty(), "{name}");
                replies += 1;
            }
            ErrorReply::None => {
                assert_eq!(want, "none", "{name}");
                assert!(events.is_empty(), "{name}");
                nones += 1;
            }
            ErrorReply::Failed => {
                assert_eq!(want, "none", "{name}");
                assert_eq!(events, vec![link::ERR_REPLY_FAILED.to_string()], "{name}");
                faileds += 1;
            }
        }
        assert_eq!(signed, c.get("signed").strs(), "{name}: the signed message");
    }
    assert!(
        (replies, nones, faileds) == (19, 59, 18),
        "{replies} {nones} {faileds}"
    );
}

#[test]
fn error_reply_replies_are_exact_lengths() {
    // every reply the reference produced is 2 + 32 + ref + 64 bytes of the section 9 type
    let r = reference();
    for c in r.get("error").arr() {
        let res = c.get("res").str();
        if res == "none" {
            continue;
        }
        let b = unhex(res);
        let ref_len = match b[1] {
            0x10 => 36,
            0x11 => 32,
            0x12 => 34,
            0x13 => 36,
            0x14 => 16,
            t => panic!("type {t:#x}"),
        };
        assert_eq!(b.len(), 2 + 32 + ref_len + 64, "{}", c.get("name").str());
        assert_eq!(b[0], 2);
    }
}
