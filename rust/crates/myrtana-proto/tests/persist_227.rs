//! Task 227, step 5.5 part 2: the persistence of the outgoing queue (`myrtana_proto::outbox::
//! SendQueue` over a real keystore file) against the Python reference (`outbox.SendQueue` over
//! `storage.KeyStore`).
//!
//! `tests/data/proto_227/py_ref_227.json` (made by `gen_proto_227.py` from the real `outbox.py` and
//! `storage.py`, synthetic data only, the AEAD nonces replaced by a fixed sequence) holds scenarios:
//! a list of operations and the Python result of every operation as a string. The test replays
//! every operation on the Rust implementation and compares the strings. `reopen` closes the
//! keystore and opens the file again; `corrupt_*` damage the file through SQL (as the generator
//! does). Compared: the returns, the texts of the refusals, `pending` as `(msg_id, status,
//! created_at_ms)`, `send_queue_get`, and the calls of `send` (msg_id and payload, in order). The
//! `ver` and the blob of a row are not compared.
//!
//! Every step with the store is its own write transaction (as every store call in Python). A
//! refusal of the store is returned out of the body (rollback); an error of `send` is `Ok` for the
//! body (the transaction commits, the rows sent before the error stay deleted).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;

use myrtana_proto::outbox::{OnKeysError, QUEUE_DAYS_MS, QueueError, QueueStatus, SendQueue};
use myrtana_store::mac::{SendQueueStatus, StatusMacKey, send_queue_row_mac, send_queue_state_mac};
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, with_write_transaction,
};
use myrtana_store::{__create_keystore_with_kek, StoreError};

const REF: &str = include_str!("data/proto_227/py_ref_227.json");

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

fn err(e: impl std::fmt::Display) -> String {
    format!("err:{e}")
}

fn flag(b: bool) -> String {
    if b { "b:1" } else { "b:0" }.to_string()
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p =
            std::env::temp_dir().join(format!("myrtana-proto-t227-{}-{nanos}", std::process::id()));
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

/// A fixed sequence of nonces, continuing after `start` (so that an opened-again store never
/// repeats a nonce under the same key).
fn nonces(start: u64) -> Box<dyn NonceSource> {
    let mut n = start;
    Box::new(move || {
        n += 1;
        let mut out = [0xA5u8; 12];
        out[..8].copy_from_slice(&n.to_be_bytes());
        out
    })
}

fn arr32(b: &[u8]) -> [u8; 32] {
    b.try_into().expect("32 bytes")
}

fn arr16(b: &[u8]) -> [u8; 16] {
    b.try_into().expect("16 bytes")
}

struct State {
    // the store is dropped before its folder; `None` after an opening that was refused
    store: Option<WriteStore>,
    path: PathBuf,
    opens: u64,
    _dir: TempDir,
}

impl State {
    fn new() -> Self {
        let dir = TempDir::new();
        let path = dir.0.join("keys.sqlite");
        __create_keystore_with_kek(&path, &kek(), &[9; SALT_LEN]).unwrap();
        let store = __open_for_write_with_kek(&path, kek(), nonces(0)).unwrap();
        Self {
            store: Some(store),
            path,
            opens: 0,
            _dir: dir,
        }
    }

    fn store(&mut self) -> &mut WriteStore {
        self.store.as_mut().expect("the store is open")
    }
}

/// One write transaction; a refusal of the store is the error of the body (rollback) and the
/// result of the step.
fn tx_res(
    store: &mut WriteStore,
    body: impl FnOnce(&mut myrtana_store::write::WriteTx<'_>) -> Result<String, StoreError>,
) -> String {
    with_write_transaction(store, body).unwrap_or_else(err)
}

/// A refusal of the queue: of the store (out of the body) or of the module (the result).
fn q<T>(r: Result<T, QueueError>, f: impl FnOnce(T) -> String) -> Result<String, StoreError> {
    match r {
        Ok(v) => Ok(f(v)),
        Err(QueueError::Store(e)) => Err(e),
        Err(QueueError::Outbox(e)) => Ok(err(e)),
    }
}

fn exec(st: &mut State, sql: &str) {
    st.store().__connection().execute_batch(sql).unwrap();
}

fn run_op(st: &mut State, op: &Json, kinds: &mut BTreeSet<String>) -> String {
    let a = op.arr();
    let name = a[0].str();
    kinds.insert(name.to_string());
    let arg = |i: usize| &a[i];
    match name {
        "sq_new" => {
            *st = State::new();
            "ok".to_string()
        }
        "reopen" => {
            // closed first (as `store.close()`), then opened again from the file
            drop(st.store.take());
            st.opens += 1;
            match __open_for_write_with_kek(&st.path, kek(), nonces(st.opens * 1000)) {
                Ok(s) => {
                    st.store = Some(s);
                    "ok".to_string()
                }
                Err(e) => err(e),
            }
        }
        "enqueue" => tx_res(st.store(), |tx| {
            let mut sq = SendQueue::new(tx);
            q(
                sq.enqueue(&arg(1).hex(), &arg(2).hex(), arg(3).num(), &arg(4).hex()),
                |()| "ok".to_string(),
            )
        }),
        "terminal" => tx_res(st.store(), |tx| {
            let mut sq = SendQueue::new(tx);
            q(sq.terminal(&arg(1).hex(), arg(2).num()), flag)
        }),
        "can_send" => tx_res(st.store(), |tx| {
            let mut sq = SendQueue::new(tx);
            q(sq.can_send(&arg(1).hex(), arg(2).num()), flag)
        }),
        "auto" => tx_res(st.store(), |tx| {
            let mut sq = SendQueue::new(tx);
            q(
                sq.auto_req_bundle_allowed(&arg(1).hex(), arg(2).num()),
                flag,
            )
        }),
        "restart" => tx_res(st.store(), |tx| {
            let mut sq = SendQueue::new(tx);
            q(sq.restart_with_new_nonce(&arg(1).hex()), |n| {
                format!("i:{n}")
            })
        }),
        "pending" => tx_res(st.store(), |tx| {
            let sq = SendQueue::new(tx);
            q(sq.pending(&arg(1).hex()), |rows| {
                let parts: Vec<String> = rows
                    .iter()
                    .map(|(m, s, c)| format!("{},{},{c}", hex(m), s.as_str()))
                    .collect();
                format!("p:{}", parts.join(";"))
            })
        }),
        "get" => tx_res(st.store(), |tx| {
            let (status, created, payload) =
                tx.send_queue_get(&arr32(&arg(1).hex()), &arr16(&arg(2).hex()))?;
            Ok(format!(
                "g:{},{created},{}",
                status.as_str(),
                payload.map_or("none".to_string(), |p| hex(&p))
            ))
        }),
        "corrupt_row_mac" => {
            exec(st, "UPDATE send_queue SET row_mac = zeroblob(32)");
            "ok".to_string()
        }
        "corrupt_state" => {
            exec(
                st,
                "UPDATE meta SET value = zeroblob(32) WHERE name = 'send_queue_state_mac'",
            );
            "ok".to_string()
        }
        "corrupt_payload" => {
            corrupt_payload(st, &arg(1).hex(), &arg(2).hex());
            "ok".to_string()
        }
        "on_keys" => {
            let fail_at = arg(3).opt_num();
            let mut calls: Vec<String> = Vec::new();
            // `Ok` also for `OnKeysError::Send`: the rows sent before the error stay deleted (as
            // in Python, where every store call commits); `Err` only for a store error, which is
            // the whole result (an exception of the store is not caught by the generator).
            let head = with_write_transaction(st.store(), |tx| {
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
                        Ok(Ok(format!("l:{}", ids.join(","))))
                    }
                    Err(OnKeysError::Send(_)) => Ok(Ok("send_err".to_string())),
                    Err(OnKeysError::Outbox(e)) => Ok(Err(err(e))),
                    Err(OnKeysError::Store(e)) => Err(e),
                }
            });
            match head {
                Ok(Ok(h)) => format!("{h}|c:{}", calls.join(",")),
                Ok(Err(e)) => e,
                Err(e) => err(e),
            }
        }
        other => panic!("unknown operation {other:?}"),
    }
}

/// As the generator: the last byte of the blob is flipped, `row_mac` and the state MAC of the
/// table are recomputed (so only the AEAD can refuse the payload).
fn corrupt_payload(st: &mut State, contact: &[u8], msg: &[u8]) {
    let key = StatusMacKey::derive(&kek());
    let (c, m) = (arr32(contact), arr16(msg));
    let conn = st.store().__connection();
    let (created, mut blob, ver): (i64, Vec<u8>, i64) = conn
        .query_row(
            &format!(
                "SELECT created_at_ms, payload, ver FROM send_queue \
                 WHERE contact_id = x'{}' AND msg_id = x'{}'",
                hex(&c),
                hex(&m)
            ),
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    *blob.last_mut().unwrap() ^= 0x01;
    let mac = send_queue_row_mac(
        &key,
        &c,
        &m,
        SendQueueStatus::WaitingKeys,
        created,
        ver,
        Some(&blob),
    )
    .unwrap();
    conn.execute_batch(&format!(
        "UPDATE send_queue SET payload = x'{}', row_mac = x'{}' \
         WHERE contact_id = x'{}' AND msg_id = x'{}'",
        hex(&blob),
        hex(&mac),
        hex(&c),
        hex(&m)
    ))
    .unwrap();
    let mut stmt = conn
        .prepare("SELECT row_mac FROM send_queue ORDER BY contact_id, msg_id")
        .unwrap();
    let macs: Vec<[u8; 32]> = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|b| arr32(&b.unwrap()))
        .collect();
    drop(stmt);
    let state = send_queue_state_mac(&key, &macs);
    conn.execute_batch(&format!(
        "UPDATE meta SET value = x'{}' WHERE name = 'send_queue_state_mac'",
        hex(&state)
    ))
    .unwrap();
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
        8,
        "the number of scenarios in the reference"
    );
    assert_eq!(doc.get("constants").get("QUEUE_DAYS_MS").num(), 518_400_000);
    assert_eq!(
        i64::try_from(QUEUE_DAYS_MS).unwrap(),
        doc.get("constants").get("QUEUE_DAYS_MS").num()
    );

    let mut kinds = BTreeSet::new();
    let (mut total, mut errors) = (0usize, 0usize);
    for sc in scenarios {
        let name = sc.get("name").str();
        let ops = sc.get("ops").arr();
        let res = sc.get("res").arr();
        assert_eq!(ops.len(), res.len(), "{name}: ops and results");
        assert!(!ops.is_empty(), "{name}: no operations");
        let mut st = State::new();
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
    assert_eq!(total, TOTAL_OPS, "the number of replayed operations");
    assert_eq!(errors, 19, "the refusals are exercised");
    // every kind of operation of the generator was replayed (no silent skip)
    for k in [
        "sq_new",
        "reopen",
        "enqueue",
        "terminal",
        "can_send",
        "auto",
        "restart",
        "pending",
        "get",
        "on_keys",
        "corrupt_row_mac",
        "corrupt_state",
        "corrupt_payload",
    ] {
        assert!(kinds.contains(k), "operation {k} was not replayed");
    }
}

const TOTAL_OPS: usize = 105;

// ------------------------------------------------------------------------------ own checks

const A: [u8; 32] = [0xA1; 32];
const M1: [u8; 16] = [1; 16];
const M2: [u8; 16] = [2; 16];

/// Not from the reference: what a restart keeps and what it does not, with the exact texts.
#[test]
fn restart_keeps_rows_and_expiry_texts() {
    let mut st = State::new();
    let d = i64::try_from(QUEUE_DAYS_MS).unwrap();
    with_write_transaction(st.store(), |tx| {
        let mut sq = SendQueue::new(tx);
        sq.enqueue(&A, &M2, 2000, b"second").unwrap();
        sq.enqueue(&A, &M1, 1000, b"first").unwrap();
        Ok(())
    })
    .unwrap();
    assert_eq!(run_op_json(&mut st, &["reopen"]), "ok");
    with_write_transaction(st.store(), |tx| {
        let (status, created, payload) = tx.send_queue_get(&A, &M1)?;
        assert_eq!(status, SendQueueStatus::WaitingKeys);
        assert_eq!(created, 1000);
        assert_eq!(payload.as_deref().map(Vec::as_slice), Some(&b"first"[..]));
        let mut sq = SendQueue::new(tx);
        assert!(!sq.terminal(&A, 1000 + d - 1).unwrap());
        assert!(sq.terminal(&A, 1000 + d).unwrap());
        assert_eq!(
            sq.pending(&A).unwrap(),
            vec![
                (M1, QueueStatus::Expired, 1000),
                (M2, QueueStatus::WaitingKeys, 2000)
            ]
        );
        Ok(())
    })
    .unwrap();
    drop(st.store.take());
    st.store = Some(__open_for_write_with_kek(&st.path, kek(), nonces(5000)).unwrap());
    with_write_transaction(st.store(), |tx| {
        let (status, _, payload) = tx.send_queue_get(&A, &M1)?;
        assert_eq!(status, SendQueueStatus::Expired);
        assert!(payload.is_none());
        let mut sq = SendQueue::new(tx);
        assert!(!sq.can_send(&A, 1000 + d + 1).unwrap());
        assert!(
            sq.on_keys_received::<(), _>(&A, 1000 + d + 1, |_, _| Ok(()))
                .unwrap()
                .is_empty()
        );
        assert_eq!(sq.restart_with_new_nonce(&A).unwrap(), 1);
        assert!(sq.can_send(&A, 1000 + d + 1).unwrap());
        Ok(())
    })
    .unwrap();
}

fn run_op_json(st: &mut State, op: &[&str]) -> String {
    let json = Json::Arr(op.iter().map(|s| Json::Str((*s).to_string())).collect());
    run_op(st, &json, &mut BTreeSet::new())
}
