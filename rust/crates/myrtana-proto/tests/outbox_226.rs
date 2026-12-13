//! Task 226, step 5.5 part 1: the logic of the outgoing queue (`myrtana_proto::outbox`) against
//! the Python reference (`outbox.py` of format 2 and `storage.py` `send_queue_*`).
//!
//! `tests/data/proto_226/py_ref_226.json` (made by `gen_proto_226.py` from the real `outbox.py`,
//! `RetryCounters` and `SendQueue` over a real `KeyStore`, synthetic data only) holds scenarios:
//! a list of operations and the Python result of every operation as a string. The test replays
//! every operation on the Rust implementation and compares the strings. Compared: the returns,
//! the refusal texts, `pending` as `(msg_id, status, created_at_ms)`, the returns of `terminal`
//! and `restart_with_new_nonce`, and the calls of `send` (msg_id and payload, in order). The
//! `ver` and the blob of the Python row are not compared (the Rust queue is in memory).
//!
//! The error of `send` is an exception in Python and `OnKeysError::Send` in Rust; `KeyExistsError`
//! is compared by its text. The queue (task 227) lives in a real keystore: every operation of the
//! replay is its own write transaction (as every store call in Python) and `sq_new` is a fresh
//! keystore (as in the generator). The tests after the replay do not depend on the reference: the delays,
//! the period, the texts of the refusals and the codes.

use std::collections::BTreeSet;
use std::fmt::{Display, Write as _};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;

use myrtana_proto::outbox::{
    BACKOFF_CAP_MINUTES, BACKOFF_MINUTES, CryptoErrorOutcome, MAX_CONTACT_ERRORS,
    MAX_REQ_BUNDLE_RETRIES, MAX_RESET_ATTEMPTS, MAX_RETRIES, MessageErrorOutcome, MsArg,
    OnKeysError, OutboxError, QUEUE_DAYS_MS, QUEUE_DAYS_S, QueueError, QueueStatus, RetryCounters,
    SendQueue, backoff_ms, check_contact, check_ms, check_msg_id, queue_deadline_ms, queue_expired,
};
use myrtana_store::__create_keystore_with_kek;
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, with_write_transaction,
};

const REF: &str = include_str!("data/proto_226/py_ref_226.json");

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

    fn opt_num(&self) -> Option<i64> {
        match self {
            Json::Null => None,
            other => Some(other.num()),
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

// ------------------------------------------------------------------------------ the replay

fn flag(b: bool) -> String {
    if b { "b:1" } else { "b:0" }.to_string()
}

fn unit<T, E: Display>(r: Result<T, E>) -> String {
    match r {
        Ok(_) => "ok".to_string(),
        Err(e) => format!("err:{e}"),
    }
}

fn val<T, E: Display, F: FnOnce(T) -> String>(r: Result<T, E>, f: F) -> String {
    match r {
        Ok(v) => f(v),
        Err(e) => format!("err:{e}"),
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p =
            std::env::temp_dir().join(format!("myrtana-proto-t226-{}-{nanos}", std::process::id()));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn kek() -> Key32 {
    Key32::from_array([0x42; 32])
}

fn nonces() -> Box<dyn NonceSource> {
    let mut n: u64 = 0;
    Box::new(move || {
        n += 1;
        let mut out = [0xA5u8; 12];
        out[..8].copy_from_slice(&n.to_be_bytes());
        out
    })
}

/// A fresh empty keystore in its own temporary folder (removed on drop, after the store).
fn fresh_store() -> (TempDir, WriteStore) {
    let dir = TempDir::new();
    let path = dir.0.join("keys.sqlite");
    __create_keystore_with_kek(&path, &kek(), &[9; SALT_LEN]).unwrap();
    let store = __open_for_write_with_kek(&path, kek(), nonces()).unwrap();
    (dir, store)
}

/// One write transaction with a [`SendQueue`] over it.
fn in_sq<T>(store: &mut WriteStore, f: impl FnOnce(&mut SendQueue<'_, '_>) -> T) -> T {
    with_write_transaction(store, |tx| {
        let mut sq = SendQueue::new(tx);
        Ok(f(&mut sq))
    })
    .unwrap()
}

/// [`in_sq`] over a fresh keystore.
fn with_sq<T>(f: impl FnOnce(&mut SendQueue<'_, '_>) -> T) -> T {
    let (_dir, mut store) = fresh_store();
    in_sq(&mut store, f)
}

struct State {
    rc: RetryCounters,
    // the store is dropped before its folder
    store: WriteStore,
    _dir: TempDir,
}

/// The kinds of the operations that were executed (to see that none was skipped).
fn run_op(st: &mut State, op: &Json, kinds: &mut BTreeSet<String>) -> String {
    let a = op.arr();
    let name = a[0].str();
    kinds.insert(name.to_string());
    let arg = |i: usize| &a[i];
    let status = |s: QueueStatus| s.as_str();
    match name {
        "backoff" => val(backoff_ms(arg(1).num()), |v| format!("i:{v}")),
        "deadline" => val(queue_deadline_ms(arg(1).num()), |v| format!("i:{v}")),
        "expired" => val(queue_expired(arg(1).num(), arg(2).num()), flag),
        "check_ms" => {
            let which = if arg(2).str() == "created" {
                MsArg::CreatedAtMs
            } else {
                MsArg::NowMs
            };
            let r = check_ms(arg(1).num(), which);
            if let Ok(v) = r {
                assert_eq!(i64::try_from(v).unwrap(), arg(1).num());
            }
            unit(r)
        }
        "check_contact" => {
            let b = arg(1).hex();
            let r = check_contact(&b);
            if let Ok(v) = r {
                assert_eq!(v.as_slice(), b.as_slice());
            }
            unit(r)
        }
        "check_msg" => {
            let b = arg(1).hex();
            let r = check_msg_id(&b);
            if let Ok(v) = r {
                assert_eq!(v.as_slice(), b.as_slice());
            }
            unit(r)
        }
        "rc_new" => {
            st.rc = RetryCounters::new();
            "ok".to_string()
        }
        "rc_clear" => {
            st.rc.clear();
            "ok".to_string()
        }
        "crypto" => {
            let t = u8::try_from(arg(2).num()).expect("err_type is 0..255");
            val(st.rc.record_crypto_error(&arg(1).hex(), t), |o| {
                format!("s:{}", o.as_str())
            })
        }
        "success" => unit(st.rc.record_success(&arg(1).hex())),
        "begin_reset" => val(st.rc.begin_reset(&arg(1).hex()), flag),
        "reset_failed" => unit(st.rc.reset_failed(&arg(1).hex())),
        "reset_succeeded" => unit(st.rc.reset_succeeded(&arg(1).hex())),
        "is_frozen" => val(st.rc.is_frozen(&arg(1).hex()), flag),
        "automation" => val(st.rc.automation_enabled(&arg(1).hex()), flag),
        "errors" => val(st.rc.consecutive_errors(&arg(1).hex()), |v| {
            format!("i:{v}")
        }),
        "msg_error" => val(st.rc.record_message_error(&arg(1).hex()), |o| {
            format!("s:{}", o.as_str())
        }),
        "forget" => unit(st.rc.forget_message(&arg(1).hex())),
        "req_sent" => val(
            st.rc.record_req_bundle_sent(&arg(1).hex(), arg(2).num()),
            |o| o.map_or("none".to_string(), |v| format!("i:{v}")),
        ),
        "req_due" => val(st.rc.req_bundle_due(&arg(1).hex(), arg(2).num()), flag),
        "req_retries" => val(st.rc.req_bundle_retries(&arg(1).hex()), |v| {
            format!("i:{v}")
        }),
        "req_clear" => unit(st.rc.clear_req_bundle(&arg(1).hex())),
        "sq_new" => {
            let (dir, store) = fresh_store();
            st.store = store;
            st._dir = dir;
            "ok".to_string()
        }
        "enqueue" => in_sq(&mut st.store, |sq| {
            unit(sq.enqueue(&arg(1).hex(), &arg(2).hex(), arg(3).num(), &arg(4).hex()))
        }),
        "terminal" => in_sq(&mut st.store, |sq| {
            val(sq.terminal(&arg(1).hex(), arg(2).num()), flag)
        }),
        "can_send" => in_sq(&mut st.store, |sq| {
            val(sq.can_send(&arg(1).hex(), arg(2).num()), flag)
        }),
        "auto" => in_sq(&mut st.store, |sq| {
            val(
                sq.auto_req_bundle_allowed(&arg(1).hex(), arg(2).num()),
                flag,
            )
        }),
        "restart" => in_sq(&mut st.store, |sq| {
            val(sq.restart_with_new_nonce(&arg(1).hex()), |v| {
                format!("i:{v}")
            })
        }),
        "pending" => in_sq(&mut st.store, |sq| {
            val(sq.pending(&arg(1).hex()), |rows| {
                let parts: Vec<String> = rows
                    .iter()
                    .map(|(m, s, c)| format!("{},{},{c}", hex(m), status(*s)))
                    .collect();
                format!("p:{}", parts.join(";"))
            })
        }),
        "on_keys" => {
            let fail_at = arg(3).opt_num();
            let mut calls: Vec<String> = Vec::new();
            // `Ok` also for `OnKeysError::Send`: the rows sent before the error stay deleted (as
            // in Python, where every store call commits); `Err` only for a store error.
            let head = with_write_transaction(&mut st.store, |tx| {
                let mut sq = SendQueue::new(tx);
                let r = sq.on_keys_received(
                    &arg(1).hex(),
                    arg(2).num(),
                    |m: &[u8; 16], payload: &[u8]| {
                        calls.push(format!("{}={}", hex(m), hex(payload)));
                        if fail_at == Some(i64::try_from(calls.len()).unwrap() - 1) {
                            Err("send failed")
                        } else {
                            Ok(())
                        }
                    },
                );
                match r {
                    Ok(sent) => {
                        let ids: Vec<String> = sent.iter().map(|m| hex(m)).collect();
                        Ok(format!("l:{}", ids.join(",")))
                    }
                    Err(OnKeysError::Send(_)) => Ok("send_err".to_string()),
                    Err(OnKeysError::Outbox(e)) => Ok(format!("err:{e}")),
                    Err(OnKeysError::Store(e)) => Err(e),
                }
            })
            .unwrap();
            format!("{head}|c:{}", calls.join(","))
        }
        other => panic!("unknown operation {other:?}"),
    }
}

#[test]
fn replay_python_reference() {
    let doc = Parser {
        s: REF.as_bytes(),
        i: 0,
    }
    .value();
    let scenarios = doc.get("scenarios").arr();
    assert_eq!(
        scenarios.len(),
        15,
        "the number of scenarios in the reference"
    );
    assert_eq!(doc.get("constants").get("QUEUE_DAYS_MS").num(), 518_400_000);
    assert_eq!(doc.get("constants").get("I64_MAX").num(), i64::MAX);

    let mut kinds = BTreeSet::new();
    let (mut total, mut errors) = (0usize, 0usize);
    for sc in scenarios {
        let name = sc.get("name").str();
        let ops = sc.get("ops").arr();
        let res = sc.get("res").arr();
        assert_eq!(ops.len(), res.len(), "{name}: ops and results");
        assert!(!ops.is_empty(), "{name}: no operations");
        let (dir, store) = fresh_store();
        let mut st = State {
            rc: RetryCounters::new(),
            store,
            _dir: dir,
        };
        for (i, (op, want)) in ops.iter().zip(res).enumerate() {
            let got = run_op(&mut st, op, &mut kinds);
            assert_eq!(
                got,
                want.str(),
                "scenario {name}, operation {i}: {:?}",
                op.arr()
                    .iter()
                    .map(|j| match j {
                        Json::Str(s) if s.len() > 12 => format!("{}..", &s[..12]),
                        Json::Str(s) => s.clone(),
                        Json::Num(n) => n.to_string(),
                        other => format!("{other:?}"),
                    })
                    .collect::<Vec<_>>()
            );
            total += 1;
            errors += usize::from(got.starts_with("err:"));
        }
    }
    assert_eq!(total, 1401, "the number of replayed operations");
    assert!(errors > 400, "the refusals are exercised: {errors}");
    // every kind of operation of the generator was replayed (no silent skip)
    for k in [
        "backoff",
        "deadline",
        "expired",
        "check_ms",
        "check_contact",
        "check_msg",
        "rc_new",
        "rc_clear",
        "crypto",
        "success",
        "begin_reset",
        "reset_failed",
        "reset_succeeded",
        "is_frozen",
        "automation",
        "errors",
        "msg_error",
        "forget",
        "req_sent",
        "req_due",
        "req_retries",
        "req_clear",
        "sq_new",
        "enqueue",
        "terminal",
        "can_send",
        "auto",
        "restart",
        "pending",
        "on_keys",
    ] {
        assert!(kinds.contains(k), "operation {k} was not replayed");
    }
}

// ------------------------------------------------------------------------------ own checks

const A: [u8; 32] = [0xA1; 32];
const M1: [u8; 16] = [1; 16];

#[test]
fn backoff_table_in_minutes() {
    let want_min = [1u64, 5, 15, 60, 120, 240, 480, 720, 720, 720];
    for (i, m) in want_min.iter().enumerate() {
        assert_eq!(
            backoff_ms(i64::try_from(i).unwrap() + 1).unwrap(),
            m * 60_000,
            "retry {}",
            i + 1
        );
    }
    assert_eq!(BACKOFF_MINUTES, [1, 5, 15, 60, 120, 240, 480, 720]);
    assert_eq!(BACKOFF_CAP_MINUTES, 720);
    assert_eq!(backoff_ms(i64::MAX).unwrap(), 720 * 60_000);
    for bad in [0, -1, i64::MIN] {
        assert_eq!(
            backoff_ms(bad).unwrap_err().to_string(),
            "retry_number: an integer >= 1"
        );
    }
}

#[test]
fn deadline_and_boundary() {
    assert_eq!(QUEUE_DAYS_S, 518_400);
    assert_eq!(QUEUE_DAYS_MS, 518_400_000);
    let created = 1_794_700_000_000i64;
    let d = i64::try_from(QUEUE_DAYS_MS).unwrap();
    assert_eq!(
        queue_deadline_ms(created).unwrap(),
        u64::try_from(created + d).unwrap()
    );
    assert!(!queue_expired(created, created + d - 1).unwrap());
    assert!(queue_expired(created, created + d).unwrap());
    assert!(queue_expired(created, created + d + 1).unwrap());
    // the extreme created_at does not overflow
    assert_eq!(
        queue_deadline_ms(i64::MAX).unwrap(),
        u64::try_from(i64::MAX).unwrap() + QUEUE_DAYS_MS
    );
    assert!(!queue_expired(i64::MAX, i64::MAX).unwrap());
}

#[test]
fn argument_refusal_texts_and_order() {
    let e = |r: Result<bool, OutboxError>| r.unwrap_err().to_string();
    assert_eq!(
        queue_deadline_ms(-1).unwrap_err().to_string(),
        "created_at_ms: a non-negative integer (ms)"
    );
    // now first, then created_at
    assert_eq!(
        e(queue_expired(-1, -1)),
        "now_ms: a non-negative integer (ms)"
    );
    assert_eq!(
        e(queue_expired(-1, 5)),
        "created_at_ms: a non-negative integer (ms)"
    );
    assert_eq!(
        check_contact(&[0; 31]).unwrap_err().to_string(),
        "contact_id: expected 32 bytes"
    );
    assert_eq!(
        check_msg_id(&[0; 17]).unwrap_err().to_string(),
        "msg_id: expected 16 bytes"
    );
    let mut rc = RetryCounters::new();
    // err_type before the contact
    assert_eq!(
        rc.record_crypto_error(&[0; 3], 0).unwrap_err().to_string(),
        "err_type: expected ERR_KEY_LOST or ERR_EPOCH_EXCEEDED"
    );
    assert_eq!(
        rc.record_crypto_error(&[0; 3], 0x13).unwrap_err().message(),
        "contact_id: expected 32 bytes"
    );
    // now before the contact
    assert_eq!(
        rc.record_req_bundle_sent(&[0; 3], -1)
            .unwrap_err()
            .to_string(),
        "now_ms: a non-negative integer (ms)"
    );
    assert_eq!(
        rc.req_bundle_due(&[0; 3], -1).unwrap_err().to_string(),
        "now_ms: a non-negative integer (ms)"
    );
    with_sq(|sq| {
        assert_eq!(
            sq.terminal(&[0; 3], -1).unwrap_err().to_string(),
            "now_ms: a non-negative integer (ms)"
        );
        // enqueue: created_at, contact, msg_id
        assert_eq!(
            sq.enqueue(&[0; 3], &[0; 3], -1, b"x")
                .unwrap_err()
                .to_string(),
            "created_at_ms: a non-negative integer (ms)"
        );
        assert_eq!(
            sq.enqueue(&[0; 3], &[0; 3], 1, b"x")
                .unwrap_err()
                .to_string(),
            "contact_id: expected 32 bytes"
        );
        assert_eq!(
            sq.enqueue(&A, &[0; 3], 1, b"x").unwrap_err().to_string(),
            "msg_id: expected 16 bytes"
        );
        // on_keys_received: the contact before now
        let r: Result<_, OnKeysError<()>> = sq.on_keys_received(&[0; 3], -1, |_, _| Ok(()));
        let e = r.unwrap_err();
        assert!(
            matches!(
                e,
                OnKeysError::Outbox(OutboxError::Value("contact_id: expected 32 bytes"))
            ),
            "{e:?}"
        );
        let r: Result<_, OnKeysError<()>> = sq.on_keys_received(&A, -1, |_, _| Ok(()));
        let e = r.unwrap_err();
        assert!(
            matches!(
                e,
                OnKeysError::Outbox(OutboxError::Value("now_ms: a non-negative integer (ms)"))
            ),
            "{e:?}"
        );
        // a repeated pair
        sq.enqueue(&A, &M1, 1, b"x").unwrap();
        let dup = sq.enqueue(&A, &M1, 2, b"y").unwrap_err();
        assert!(
            matches!(dup, QueueError::Outbox(OutboxError::KeyExists)),
            "{dup:?}"
        );
        assert_eq!(dup.to_string(), "send queue row is already written");
    });
}

#[test]
fn counters_codes_and_limits() {
    assert_eq!(MAX_CONTACT_ERRORS, 3);
    assert_eq!(MAX_RESET_ATTEMPTS, 1);
    assert_eq!(MAX_RETRIES, 1);
    assert_eq!(MAX_REQ_BUNDLE_RETRIES, 10);
    let mut rc = RetryCounters::new();
    let code = |o: CryptoErrorOutcome| o.as_str();
    assert_eq!(
        code(rc.record_crypto_error(&A, 0x13).unwrap()),
        "ERROR_COUNTED"
    );
    assert_eq!(
        code(rc.record_crypto_error(&A, 0x12).unwrap()),
        "ERROR_COUNTED"
    );
    assert_eq!(
        code(rc.record_crypto_error(&A, 0x13).unwrap()),
        "CONTACT_FROZEN"
    );
    assert!(rc.is_frozen(&A).unwrap());
    assert!(rc.begin_reset(&A).unwrap());
    assert!(!rc.begin_reset(&A).unwrap());
    rc.reset_failed(&A).unwrap();
    assert!(!rc.automation_enabled(&A).unwrap());
    assert_eq!(
        code(rc.record_crypto_error(&A, 0x13).unwrap()),
        "AUTOMATION_OFF"
    );
    rc.reset_succeeded(&A).unwrap();
    assert!(!rc.is_frozen(&A).unwrap() && rc.automation_enabled(&A).unwrap());
    assert_eq!(rc.consecutive_errors(&A).unwrap(), 0);
    assert_eq!(
        rc.record_message_error(&M1).unwrap(),
        MessageErrorOutcome::Retry
    );
    assert_eq!(rc.record_message_error(&M1).unwrap().as_str(), "FATAL");
    assert_eq!(MessageErrorOutcome::Retry.as_str(), "RETRY");
}

#[test]
fn req_bundle_none_after_ten_repeats() {
    let mut rc = RetryCounters::new();
    let mut now = 1_000u64;
    let mut delays = Vec::new();
    for _ in 0..10 {
        let next = rc
            .record_req_bundle_sent(&A, i64::try_from(now).unwrap())
            .unwrap()
            .expect("a moment of the next repeat");
        delays.push((next - now) / 60_000);
        now = next;
    }
    // the first sending and 9 repeats gave the delays of retry 1..10
    assert_eq!(delays, [1, 5, 15, 60, 120, 240, 480, 720, 720, 720]);
    assert_eq!(rc.req_bundle_retries(&A).unwrap(), 9);
    assert_eq!(
        rc.record_req_bundle_sent(&A, i64::try_from(now).unwrap())
            .unwrap(),
        None
    );
    assert_eq!(rc.req_bundle_retries(&A).unwrap(), 10);
    assert_eq!(rc.record_req_bundle_sent(&A, 5).unwrap(), None);
    assert!(!rc.req_bundle_due(&A, i64::MAX).unwrap());
}

#[test]
fn terminal_nulls_payload_and_blocks_sending() {
    with_sq(|sq| {
        let d = i64::try_from(QUEUE_DAYS_MS).unwrap();
        let (m1, m2) = ([1u8; 16], [2u8; 16]);
        sq.enqueue(&A, &m1, 100, b"old").unwrap();
        sq.enqueue(&A, &m2, 100 + d + 50, b"young").unwrap();
        assert!(sq.can_send(&A, 100 + d - 1).unwrap());
        assert!(!sq.can_send(&A, 100 + d).unwrap());
        assert!(!sq.auto_req_bundle_allowed(&A, 100 + d).unwrap());
        let rows = sq.pending(&A).unwrap();
        assert_eq!(rows[0], (m1, QueueStatus::Expired, 100));
        assert_eq!(
            rows[1],
            (
                m2,
                QueueStatus::WaitingKeys,
                u64::try_from(100 + d + 50).unwrap()
            )
        );
        // in the terminal nothing is sent (not even the young row)
        let mut calls = 0;
        let sent = sq
            .on_keys_received::<(), _>(&A, 100 + d + 60, |_, _| {
                calls += 1;
                Ok(())
            })
            .unwrap();
        assert!(sent.is_empty());
        assert_eq!(calls, 0);
        // the exit: only the explicit restart; the expired payload is gone, the young is sent
        assert_eq!(sq.restart_with_new_nonce(&A).unwrap(), 1);
        let mut got = Vec::new();
        let sent = sq
            .on_keys_received::<(), _>(&A, 100 + d + 60, |m, p| {
                got.push((*m, p.to_vec()));
                Ok(())
            })
            .unwrap();
        assert_eq!(sent, vec![m2]);
        assert_eq!(got, vec![(m2, b"young".to_vec())]);
        assert!(sq.pending(&A).unwrap().is_empty());
    });
}

#[test]
fn send_failure_keeps_rest_and_debug_hides_rows() {
    let (_dir, mut store) = fresh_store();
    in_sq(&mut store, |sq| {
        for (i, p) in [b"p0", b"p1", b"p2"].iter().enumerate() {
            sq.enqueue(&A, &[u8::try_from(i).unwrap() + 1; 16], 10, *p)
                .unwrap();
        }
    });
    // the body returns `Ok` for `OnKeysError::Send`: the transaction commits, the row sent before
    // the error stays deleted
    let dbg = in_sq(&mut store, |sq| {
        let mut n = 0;
        let r = sq.on_keys_received(&A, 20, |_, _| {
            n += 1;
            if n == 2 { Err("boom") } else { Ok(()) }
        });
        let e = r.unwrap_err();
        assert!(matches!(e, OnKeysError::Send("boom")), "{e:?}");
        let left = sq.pending(&A).unwrap();
        assert_eq!(left.len(), 2);
        assert_eq!(left[0].0, [2u8; 16]);
        format!("{sq:?}")
    });
    assert!(!dbg.contains("p1") && !dbg.contains("161"), "{dbg}");
    // after the commit (a new transaction): the sent row is gone, the rest is in place
    in_sq(&mut store, |sq| {
        let left = sq.pending(&A).unwrap();
        assert_eq!(left.len(), 2);
        assert_eq!(left[0].0, [2u8; 16]);
        assert_eq!(left[1].0, [3u8; 16]);
    });
}
