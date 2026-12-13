//! Task 225b, step 5.4: the issue of RES_BUNDLE and RES_CONTACT and the Hard Reset confirmation
//! (`myrtana_proto::contact`) against the Python reference (`protocol_b1b.py` `BobIssuer`,
//! `protocol_bob_contact.py` `issue_res_contact`, `protocol_a.py` `bob_reserve`,
//! `hold_hard_reset`, `hard_reset_prepare`, `storage.py`).
//!
//! `tests/data/proto_225b/py_ref_225b.json` (made by `gen_proto_225b.py` from the real
//! `ProtocolA`, `BobIssuer` and `issue_res_contact` over a real `KeyStore`, real Ed25519 and
//! X25519, synthetic data only) holds 15 independent scenarios. A step has the input (hex), the
//! clock, the operations done on the store before the call, the random draws the Python issue
//! made (hex, in order), and the Python result: action, reason, the packet in the text form
//! (`Issued:` the response and the Key_IDs, `IssuedContact:`, `RateLimited:`, `ReqBundle:`), the
//! security events or the exception, and the state of the database for the contact.
//!
//! The random source. Python draws `secrets.token_bytes(4)` (Key_ID) and then
//! `X25519PrivateKey.generate()` (32 bytes) for every key: ONE ordered stream. The test replays the
//! recorded draws through `EpochRandom`, checks the length of every request and that all draws are
//! consumed, so the order and the number of draws of Rust are those of Python; the response and the
//! stored private keys then agree byte for byte (Ed25519 is deterministic).
//!
//! Every scenario is replayed on a fresh temporary Rust store; a `ReadOnlyStore` of the same file
//! gives the reads outside the issue transaction (as the autocommit reads of Python).

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_crypto::{Key32, ed25519, hkdf, hpke};
use myrtana_proto::contact::{
    BobIssuer, BundleDecision, ContactError, ContactIssue, ERR_ISSUER_CLOSED, ERR_SEED_MISMATCH,
    HARD_RESET_BAD_SIGNATURE, HARD_RESET_CONFIRMED, HARD_RESET_TTL_MS, HARD_RESET_UNKNOWN_SENDER,
    KNOWN_CONTACT, hard_reset_prepare, hold_hard_reset, issue_res_contact,
};
use myrtana_proto::incoming::{Action, Reason};
use myrtana_proto::receive::{STORE_INTEGRITY_PENDING_HARD_RESET, STORE_INTEGRITY_PREKEYS};
use myrtana_store::__create_keystore_with_kek;
use myrtana_store::StoreError;
use myrtana_store::mac::PrekeyStatus;
use myrtana_store::read::{__open_read_only_with_kek, ReadOnlyStore};
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, PendingHardResetRow, WriteStore, with_write_transaction,
};
use myrtana_wire::{
    CheckError, Ed25519Verifier, Ik, Sig, SignatureReason, parse_req_bundle, verify_res_bundle,
    verify_res_contact,
};

const REF: &str = include_str!("data/proto_225b/py_ref_225b.json");

const ST0: i64 = 1_794_700_000_000;
const W: i64 = 604_800_000;
const D: i64 = 300_000;
const COOLDOWN: i64 = 600_000;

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

    fn opt_hex(&self) -> Option<Vec<u8>> {
        match self {
            Json::Null => None,
            other => Some(other.hex()),
        }
    }

    fn arr32(&self) -> [u8; 32] {
        self.hex().try_into().expect("32 bytes")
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
    let mut p = Parser {
        s: REF.as_bytes(),
        i: 0,
    };
    let v = p.value();
    p.ws();
    assert_eq!(p.i, REF.len(), "JSON: trailing data");
    v
}

impl Json {
    fn find(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            other => panic!("JSON: {key:?} on {other:?}"),
        }
    }

    fn opt_str(&self) -> Option<&str> {
        match self {
            Json::Null => None,
            other => Some(other.str()),
        }
    }
}

// ------------------------------------------------------------------------------ test helpers

const SALT: [u8; SALT_LEN] = [9; SALT_LEN];

/// A temporary directory removed on drop (copied from the other tests, not imported).
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-proto-t225b-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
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

fn open_w(path: &Path) -> WriteStore {
    __open_for_write_with_kek(path, kek(), nonces()).unwrap()
}

/// The strict Ed25519 verifier over `myrtana-crypto` (the test's own: `myrtana-core` is not a
/// dependency of this crate).
#[derive(Clone, Copy)]
struct TestVerifier;

impl Ed25519Verifier for TestVerifier {
    fn check_signature(&self, pk: &Ik, message: &[u8], sig: &Sig) -> Result<(), CheckError> {
        ed25519::check_signature(pk, message, sig).map_err(|e| {
            CheckError::Rejected(
                SignatureReason::from_code(e.code()).expect("a wire reason for every code"),
            )
        })
    }
}

/// The state of the database for the contact (the same statements as `Scn.snapshot`).
#[derive(Debug, Clone, PartialEq)]
struct Snap {
    total: i64,
    active: i64,
    deprecated: i64,
    used: i64,
    dep_ms: Vec<i64>,
    fingerprint: String,
    nonce_cache: Vec<String>,
    bob_cooldown: Option<i64>,
    pending_hard_reset: Option<String>,
    alice_pool: Vec<String>,
    time_floor: Option<i64>,
    time_floor_own: Option<i64>,
    err_throttle: Option<i64>,
}

macro_rules! q_strings {
    ($store:expr, $sql:expr, |$r:ident| $body:expr $(,)?) => {{
        let conn = $store.__connection();
        let mut st = conn.prepare($sql).unwrap();
        let rows: Vec<String> = st
            .query_map([], |$r| Ok($body))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        rows
    }};
}

fn q_ints(store: &WriteStore, sql: &str) -> Vec<i64> {
    let conn = store.__connection();
    let mut st = conn.prepare(sql).unwrap();
    st.query_map([], |r| r.get::<_, i64>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn q_opt(store: &WriteStore, sql: &str) -> Option<i64> {
    q_ints(store, sql).into_iter().next()
}

fn q_count(store: &WriteStore, sql: &str) -> i64 {
    q_opt(store, sql).expect("a COUNT row")
}

fn snapshot(store: &mut WriteStore, contact: &Ik, own: &Ik) -> Snap {
    let a = format!("X'{}'", hex(contact));
    let b = format!("X'{}'", hex(own));
    // the fingerprint: key_id:status:deprecated_at:ver: and the private key of every row
    let rows: Vec<([u8; 4], String)> = {
        let conn = store.__connection();
        let mut st = conn
            .prepare(&format!(
                "SELECT key_id, status, deprecated_at_ms, ver FROM prekeys WHERE contact_id = {a} ORDER BY key_id"
            ))
            .unwrap();
        st.query_map([], |r| {
            let k: Vec<u8> = r.get(0).unwrap();
            let dep: Option<i64> = r.get(2).unwrap();
            Ok((
                <[u8; 4]>::try_from(k.as_slice()).unwrap(),
                format!(
                    "{}:{}:{}:{}:",
                    hex(&k),
                    r.get::<_, String>(1).unwrap(),
                    dep.map_or("-".to_owned(), |x| x.to_string()),
                    r.get::<_, i64>(3).unwrap()
                ),
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
    };
    let mut data = Vec::new();
    let c = *contact;
    with_write_transaction(store, |tx| {
        for (k, prefix) in &rows {
            data.extend_from_slice(prefix.as_bytes());
            data.extend_from_slice(tx.get_prekey(&c, k)?.expose_secret());
        }
        Ok(())
    })
    .unwrap();
    let fingerprint = hex(hkdf::extract(&[], &data).expose_secret());
    Snap {
        total: rows.len() as i64,
        active: q_count(
            store,
            &format!("SELECT COUNT(*) FROM prekeys WHERE contact_id = {a} AND status = 'ACTIVE'"),
        ),
        deprecated: q_count(
            store,
            &format!(
                "SELECT COUNT(*) FROM prekeys WHERE contact_id = {a} AND status = 'DEPRECATED'"
            ),
        ),
        used: q_count(
            store,
            &format!("SELECT COUNT(*) FROM prekeys WHERE contact_id = {a} AND status = 'USED'"),
        ),
        dep_ms: q_ints(
            store,
            &format!(
                "SELECT DISTINCT deprecated_at_ms FROM prekeys WHERE contact_id = {a} AND deprecated_at_ms IS NOT NULL ORDER BY deprecated_at_ms"
            ),
        ),
        fingerprint,
        nonce_cache: q_strings!(
            store,
            &format!(
                "SELECT nonce_a, created_at_ms, expires_at_ms FROM nonce_cache WHERE ik_a = {a} ORDER BY nonce_a"
            ),
            |r| {
                let n: Vec<u8> = r.get(0).unwrap();
                format!(
                    "{}:{}:{}",
                    hex(&n),
                    r.get::<_, i64>(1).unwrap(),
                    r.get::<_, i64>(2).unwrap()
                )
            },
        ),
        bob_cooldown: q_opt(
            store,
            &format!("SELECT started_at_ms FROM bob_cooldown WHERE ik_a = {a}"),
        ),
        pending_hard_reset: q_strings!(
            store,
            &format!(
                "SELECT nonce_a, created_at_ms, received_at_ms, expires_at_ms, length(request), ver FROM pending_hard_reset WHERE ik_a = {a}"
            ),
            |r| {
                let n: Vec<u8> = r.get(0).unwrap();
                format!(
                    "{}:{}:{}:{}:{}:{}",
                    hex(&n),
                    r.get::<_, i64>(1).unwrap(),
                    r.get::<_, i64>(2).unwrap(),
                    r.get::<_, i64>(3).unwrap(),
                    r.get::<_, i64>(4).unwrap(),
                    r.get::<_, i64>(5).unwrap()
                )
            },
        )
        .into_iter()
        .next(),
        alice_pool: q_strings!(
            store,
            &format!(
                "SELECT status, COUNT(*), deprecated_at_ms FROM alice_pool WHERE contact_id = {a} GROUP BY status, deprecated_at_ms ORDER BY status, deprecated_at_ms"
            ),
            |r| {
                let dep: Option<i64> = r.get(2).unwrap();
                format!(
                    "{}:{}:{}",
                    r.get::<_, String>(0).unwrap(),
                    r.get::<_, i64>(1).unwrap(),
                    dep.map_or("-".to_owned(), |x| x.to_string())
                )
            },
        ),
        time_floor: q_opt(
            store,
            &format!("SELECT max_observed_ms FROM time_floor WHERE contact_id = {a}"),
        ),
        time_floor_own: q_opt(
            store,
            &format!("SELECT max_observed_ms FROM time_floor WHERE contact_id = {b}"),
        ),
        err_throttle: q_opt(
            store,
            &format!("SELECT last_sent_ms FROM err_throttle WHERE ik = {a}"),
        ),
    }
}

fn snap_from_json(j: &Json) -> Snap {
    let p = j.get("prekeys");
    let strs =
        |k: &str| -> Vec<String> { j.get(k).arr().iter().map(|x| x.str().to_owned()).collect() };
    Snap {
        total: p.get("total").num(),
        active: p.get("active").num(),
        deprecated: p.get("deprecated").num(),
        used: p.get("used").num(),
        dep_ms: p.get("dep_ms").arr().iter().map(Json::num).collect(),
        fingerprint: p.get("fingerprint").str().to_owned(),
        nonce_cache: strs("nonce_cache"),
        bob_cooldown: j.get("bob_cooldown").opt_num(),
        pending_hard_reset: j.get("pending_hard_reset").opt_str().map(str::to_owned),
        alice_pool: strs("alice_pool"),
        time_floor: j.get("time_floor").opt_num(),
        time_floor_own: j.get("time_floor_own").opt_num(),
        err_throttle: j.get("err_throttle").opt_num(),
    }
}

/// What a step returned, in the form of the reference.
#[derive(Debug, Clone, PartialEq)]
struct Out {
    action: Option<String>,
    reason: Option<String>,
    packet: Option<String>,
    events: Vec<String>,
    /// The exception: (type name of Python, text).
    raised: Option<(String, String)>,
    seq: Option<Vec<String>>,
}

fn ids_text(ids: &[[u8; 4]]) -> String {
    ids.iter().map(|k| hex(k)).collect::<Vec<_>>().join(",")
}

impl Out {
    fn bundle(d: &BundleDecision) -> Out {
        let packet = if let Some(i) = &d.issued {
            Some(format!(
                "Issued:{}:{}",
                hex(&i.response),
                ids_text(&i.key_ids)
            ))
        } else if let Some(r) = &d.rate_limited {
            Some(format!(
                "RateLimited:{}:{}:{}",
                hex(&r.nonce_a),
                r.retry_after_s,
                hex(&r.ik_a)
            ))
        } else {
            d.packet.as_ref().map(|p| {
                format!(
                    "ReqBundle:{}:{}:{}:{}",
                    hex(&p.ik_a),
                    hex(&p.nonce_a),
                    p.created_at,
                    p.flags
                )
            })
        };
        Out {
            action: Some(d.action.code().to_owned()),
            reason: Some(d.reason.code().to_owned()),
            packet,
            events: d.events.iter().map(|e| (*e).to_owned()).collect(),
            raised: None,
            seq: None,
        }
    }

    fn contact(c: &ContactIssue) -> Out {
        let (action, reason, packet, events) = match c {
            ContactIssue::Refused(d) => (
                d.action.code().to_owned(),
                d.reason.code().to_owned(),
                None,
                d.events.iter().map(|e| (*e).to_owned()).collect(),
            ),
            ContactIssue::KnownContact => (
                Action::Drop.code().to_owned(),
                KNOWN_CONTACT.to_owned(),
                None,
                Vec::new(),
            ),
            ContactIssue::Issued(i) => (
                Action::Accept.code().to_owned(),
                Reason::Ok.code().to_owned(),
                Some(format!(
                    "IssuedContact:{}:{}",
                    hex(&i.response),
                    ids_text(&i.key_ids)
                )),
                Vec::new(),
            ),
        };
        Out {
            action: Some(action),
            reason: Some(reason),
            packet,
            events,
            raised: None,
            seq: None,
        }
    }

    /// The exception of Python by the error of Rust.
    fn error(e: &ContactError) -> Out {
        let (kind, events): (&str, Vec<String>) = match e {
            ContactError::Value(_) | ContactError::Closed | ContactError::SeedMismatch => {
                ("ValueError", Vec::new())
            }
            ContactError::HardResetNotPending => ("HardResetNotPending", Vec::new()),
            ContactError::Integrity { event, source } => (
                match source {
                    StoreError::RowMac { .. } => "RowMacError",
                    other => panic!("an integrity error of another kind: {other:?}"),
                },
                vec![(*event).to_owned()],
            ),
            other => panic!("an error with no Python counterpart in the reference: {other:?}"),
        };
        Out {
            action: None,
            reason: None,
            packet: None,
            events,
            raised: Some((kind.to_owned(), e.to_string())),
            seq: None,
        }
    }

    fn from_json(j: &Json) -> Out {
        Out {
            action: j.get("action").opt_str().map(str::to_owned),
            reason: j.get("reason").opt_str().map(str::to_owned),
            packet: j.get("packet").opt_str().map(str::to_owned),
            events: j
                .get("events")
                .arr()
                .iter()
                .map(|e| e.str().to_owned())
                .collect(),
            raised: match j.get("raised") {
                Json::Null => None,
                r => Some((
                    r.get("type").str().to_owned(),
                    r.get("msg").str().to_owned(),
                )),
            },
            seq: j
                .find("seq")
                .map(|s| s.arr().iter().map(|x| x.str().to_owned()).collect()),
        }
    }

    fn is(&self, action: Action, reason: Reason) {
        self.is_code(action, reason.code());
    }

    fn is_code(&self, action: Action, reason: &str) {
        assert_eq!(
            (self.action.as_deref(), self.reason.as_deref()),
            (Some(action.code()), Some(reason)),
            "{self:?}"
        );
    }

    fn raised_kind(&self) -> &str {
        &self.raised.as_ref().expect("an exception").0
    }

    /// The response and the Key_IDs of an `Issued:` / `IssuedContact:` packet.
    fn issued(&self) -> (Vec<u8>, Vec<[u8; 4]>) {
        let text = self.packet.as_ref().expect("an issued packet");
        let mut it = text.splitn(3, ':');
        let kind = it.next().unwrap();
        assert!(kind == "Issued" || kind == "IssuedContact", "{kind}");
        let response = unhex(it.next().unwrap());
        let ids = it
            .next()
            .unwrap()
            .split(',')
            .map(|k| unhex(k).try_into().unwrap())
            .collect();
        (response, ids)
    }

    /// `retry_after_s` of a `RateLimited:` packet.
    fn retry_after(&self) -> i64 {
        let text = self.packet.as_ref().expect("a RateLimited packet");
        let parts: Vec<&str> = text.split(':').collect();
        assert_eq!(parts[0], "RateLimited", "{text}");
        parts[2].parse().unwrap()
    }
}

fn apply_op(store: &mut WriteStore, issuer: &mut BobIssuer, op: &Json) {
    let kind = op.get("op").str();
    match kind {
        "sql" => {
            store
                .__connection()
                .execute_batch(op.get("sql").str())
                .unwrap();
            return;
        }
        "close_issuer" => {
            issuer.close();
            return;
        }
        "nonce" => {
            let inserted = with_write_transaction(store, |tx| {
                tx.nonce_cache_insert(
                    &op.get("ik").arr32(),
                    &op.get("nonce").arr32(),
                    op.get("created").num(),
                    op.get("expires").num(),
                )
            })
            .unwrap();
            assert!(inserted, "the nonce op inserts a new row");
            return;
        }
        _ => {}
    }
    with_write_transaction(store, |tx| match kind {
        "put_prekey" => tx.put_prekey(
            &op.get("contact").arr32(),
            &op.get("key_id").hex().try_into().unwrap(),
            &Key32::from_array(op.get("sk").arr32()),
            PrekeyStatus::Active,
        ),
        "deprecate" => tx.set_prekey_status(
            &op.get("contact").arr32(),
            &op.get("key_id").hex().try_into().unwrap(),
            PrekeyStatus::Deprecated,
            Some(op.get("now_ms").num()),
        ),
        "alice_pool" => {
            let entries: Vec<([u8; 4], [u8; 32])> = op
                .get("entries")
                .arr()
                .iter()
                .map(|e| {
                    let e = e.arr();
                    (e[0].hex().try_into().unwrap(), e[1].arr32())
                })
                .collect();
            tx.alice_store_pool(
                &op.get("contact").arr32(),
                &op.get("nonce_a").arr32(),
                &entries,
                op.get("received").num(),
            )
        }
        "phr_put" => tx.pending_hard_reset_put(
            &op.get("ik").arr32(),
            &op.get("nonce").arr32(),
            op.get("created").num(),
            op.get("received").num(),
            op.get("expires").num(),
            &op.get("request").hex(),
        ),
        "floor" => tx.floor_advance(&op.get("ik").arr32(), op.get("ms").num()),
        "throttle" => tx.err_throttle_put(&op.get("ik").arr32(), op.get("ms").num()),
        other => panic!("unknown op {other}"),
    })
    .unwrap();
}

fn phr_summary(r: Option<PendingHardResetRow>) -> String {
    match r {
        None => "-".to_owned(),
        Some(r) => format!(
            "{}:{}:{}:{}:{}",
            hex(&r.nonce_a),
            r.created_at_ms,
            r.received_at_ms,
            r.expires_at_ms,
            r.request.len()
        ),
    }
}

/// `Scn.phr_seq`: put, get, put (another nonce), get, delete, get, put in ONE transaction, then a
/// get after the commit.
fn phr_seq(store: &mut WriteStore, contact: &Ik, rows: [Vec<u8>; 2]) -> Vec<String> {
    let (p1, p2) = (
        parse_req_bundle(&rows[0]).unwrap(),
        parse_req_bundle(&rows[1]).unwrap(),
    );
    let mut seq = Vec::new();
    with_write_transaction(store, |tx| {
        tx.pending_hard_reset_put(
            contact,
            &p1.nonce_a,
            p1.created_at as i64,
            ST0,
            p1.created_at as i64 + W,
            &rows[0],
        )?;
        seq.push(phr_summary(tx.pending_hard_reset_get(contact)?));
        tx.pending_hard_reset_put(
            contact,
            &p2.nonce_a,
            p2.created_at as i64,
            ST0 + 1,
            p2.created_at as i64 + W,
            &rows[1],
        )?;
        seq.push(phr_summary(tx.pending_hard_reset_get(contact)?));
        seq.push(format!(
            "deleted:{}",
            tx.pending_hard_reset_delete(contact, Some(&p2.nonce_a))?
        ));
        seq.push(phr_summary(tx.pending_hard_reset_get(contact)?));
        tx.pending_hard_reset_put(
            contact,
            &p1.nonce_a,
            p1.created_at as i64,
            ST0,
            p1.created_at as i64 + W,
            &rows[0],
        )
    })
    .unwrap();
    let after = with_write_transaction(store, |tx| tx.pending_hard_reset_get(contact)).unwrap();
    seq.push(format!("after commit:{}", phr_summary(after)));
    seq
}

/// The result of the Rust replay of one scenario: for every step the output, the recorded draws
/// and the state before (after the ops) and after the call.
struct Run {
    name: String,
    scenario: Json,
    contact: Ik,
    outs: Vec<Out>,
    draws: Vec<Vec<Vec<u8>>>,
    pre: Vec<Snap>,
    post: Vec<Snap>,
    _dir: TempDir,
    store: WriteStore,
}

fn scenario_json(name: &str) -> Json {
    let doc = reference();
    doc.get("scenarios")
        .arr()
        .iter()
        .find(|s| s.get("name").str() == name)
        .unwrap_or_else(|| panic!("no scenario {name} in the reference"))
        .clone()
}

impl Run {
    fn new(name: &str) -> Run {
        let scenario = scenario_json(name);
        let dir = TempDir::new(name);
        let path = dir.path("keys.sqlite");
        __create_keystore_with_kek(&path, &kek(), &SALT).unwrap();
        let mut store = open_w(&path);
        let reads: ReadOnlyStore = __open_read_only_with_kek(&path, kek()).unwrap();
        let own_seed = scenario.get("own_seed").arr32();
        let own: Ik = scenario.get("own_ik").arr32();
        let contact: Ik = scenario.get("contact_ik").arr32();
        assert_eq!(
            ed25519::public_from_seed(&Key32::from_array(own_seed)),
            own,
            "own_ik is the public key of own_seed"
        );
        let mut issuer = BobIssuer::new(own, Key32::from_array(own_seed)).unwrap();
        let (mut outs, mut all_draws, mut pre, mut post) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for step in scenario.get("steps").arr() {
            let label = step.get("label").str();
            for op in step.get("ops").arr() {
                apply_op(&mut store, &mut issuer, op);
            }
            pre.push(snapshot(&mut store, &contact, &own));
            let draws: Vec<Vec<u8>> = step.get("draws").arr().iter().map(Json::hex).collect();
            let mut queue: VecDeque<Vec<u8>> = draws.iter().cloned().collect();
            let mut rng = |buf: &mut [u8]| {
                let d = queue
                    .pop_front()
                    .unwrap_or_else(|| panic!("{name} / {label}: Rust draws more than Python"));
                assert_eq!(
                    d.len(),
                    buf.len(),
                    "{name} / {label}: the order of the draws (Key_ID 4 B, key 32 B)"
                );
                buf.copy_from_slice(&d);
            };
            let st = u64::try_from(step.get("system_time").num()).unwrap();
            let known = step.get("known").flag();
            let data = step.get("data").opt_hex();
            let nonce = step.get("nonce_a").opt_hex();
            let nonce32 = || -> [u8; 32] { nonce.clone().expect("nonce_a").try_into().unwrap() };
            let out = match step.get("fn").str() {
                "handle" => issuer
                    .handle_req_bundle(
                        &mut store,
                        &reads,
                        &TestVerifier,
                        &mut rng,
                        &data.expect("data"),
                        st,
                        move |_: &Ik| known,
                    )
                    .map(|d| Out::bundle(&d)),
                "confirm" => issuer
                    .confirm_hard_reset(
                        &mut store,
                        &TestVerifier,
                        &mut rng,
                        &contact,
                        &nonce32(),
                        st,
                        move |_: &Ik| known,
                    )
                    .map(|d| Out::bundle(&d)),
                "prepare" => hard_reset_prepare(
                    &mut store,
                    &TestVerifier,
                    &own,
                    &contact,
                    &nonce32(),
                    st,
                    move |_: &Ik| known,
                )
                .map(|d| Out::bundle(&d)),
                "hold" => {
                    let raw = data.expect("data");
                    let p_raw = step.get("p_data").opt_hex().unwrap_or_else(|| raw.clone());
                    let p = parse_req_bundle(&p_raw).unwrap();
                    hold_hard_reset(&mut store, &own, &p, &raw, st).map(|d| Out::bundle(&d))
                }
                "contact" => {
                    let seed = Key32::from_array(step.get("seed").arr32());
                    issue_res_contact(
                        &mut store,
                        &reads,
                        &TestVerifier,
                        &mut rng,
                        &own,
                        &seed,
                        &data.expect("data"),
                        st,
                        None,
                    )
                    .map(|c| Out::contact(&c))
                }
                "phr_seq" => {
                    let rows: Vec<Vec<u8>> = step.get("rows").arr().iter().map(Json::hex).collect();
                    let [a, b]: [Vec<u8>; 2] = rows.try_into().expect("two rows");
                    Ok(Out {
                        action: None,
                        reason: None,
                        packet: None,
                        events: Vec::new(),
                        raised: None,
                        seq: Some(phr_seq(&mut store, &contact, [a, b])),
                    })
                }
                other => panic!("unknown fn {other}"),
            };
            let out = out.unwrap_or_else(|e| Out::error(&e));
            assert!(
                queue.is_empty(),
                "{name} / {label}: Rust draws fewer than Python ({} left)",
                queue.len()
            );
            outs.push(out);
            all_draws.push(draws);
            post.push(snapshot(&mut store, &contact, &own));
        }
        Run {
            name: name.to_owned(),
            scenario,
            contact,
            outs,
            draws: all_draws,
            pre,
            post,
            _dir: dir,
            store,
        }
    }

    /// The index of the step whose label is `prefix`, or else starts with it (it must be unique).
    fn i(&self, prefix: &str) -> usize {
        let labels: Vec<&str> = self
            .scenario
            .get("steps")
            .arr()
            .iter()
            .map(|s| s.get("label").str())
            .collect();
        let exact: Vec<usize> = (0..labels.len()).filter(|&i| labels[i] == prefix).collect();
        let hits = if exact.len() == 1 {
            exact
        } else {
            (0..labels.len())
                .filter(|&i| labels[i].starts_with(prefix))
                .collect()
        };
        assert_eq!(hits.len(), 1, "{}: label prefix {prefix:?}", self.name);
        hits[0]
    }

    fn out(&self, prefix: &str) -> &Out {
        &self.outs[self.i(prefix)]
    }

    fn pre(&self, prefix: &str) -> &Snap {
        &self.pre[self.i(prefix)]
    }

    fn post(&self, prefix: &str) -> &Snap {
        &self.post[self.i(prefix)]
    }

    fn draws(&self, prefix: &str) -> &[Vec<u8>] {
        &self.draws[self.i(prefix)]
    }

    /// The request of the step (hex of `data`).
    fn data(&self, prefix: &str) -> Vec<u8> {
        self.scenario.get("steps").arr()[self.i(prefix)]
            .get("data")
            .hex()
    }

    /// Every field of every step against the reference; the differences are the text lines.
    fn mismatches(&self) -> Vec<String> {
        let mut bad = Vec::new();
        for (i, step) in self.scenario.get("steps").arr().iter().enumerate() {
            let label = step.get("label").str();
            let mut want = Out::from_json(step);
            let mut want_state = snap_from_json(step.get("state"));
            known_diff(&self.name, label, &mut want, &mut want_state);
            if self.outs[i] != want {
                bad.push(format!(
                    "{} / {label}: result\n  rust   {:?}\n  python {:?}",
                    self.name, self.outs[i], want
                ));
            }
            if self.post[i] != want_state {
                bad.push(format!(
                    "{} / {label}: state\n  rust   {:?}\n  python {:?}",
                    self.name, self.post[i], want_state
                ));
            }
        }
        bad
    }
}

/// The documented differences of Rust from Python: the Python value is replaced by the value Rust
/// is pinned to.
fn known_diff(_scenario: &str, _label: &str, _out: &mut Out, _state: &mut Snap) {}

fn assert_matches_python(name: &str) {
    let run = Run::new(name);
    assert!(!run.outs.is_empty());
    let bad = run.mismatches();
    assert!(bad.is_empty(), "\n{}", bad.join("\n"));
}

macro_rules! python_scenarios {
    ($($fn_name:ident => $name:literal),* $(,)?) => {
        $(
            #[test]
            fn $fn_name() {
                assert_matches_python($name);
            }
        )*
        const SCENARIOS: &[&str] = &[$($name),*];
    };
}

python_scenarios! {
    py_res_bundle_issue => "res_bundle_issue",
    py_hard_reset_hold_confirm => "hard_reset_hold_confirm",
    py_hard_reset_replace_and_ordinary => "hard_reset_replace_and_ordinary",
    py_confirm_nonce_replay => "confirm_nonce_replay",
    py_res_contact => "res_contact",
    py_res_contact_refusals => "res_contact_refusals",
    py_res_contact_conflict => "res_contact_conflict",
    py_tamper_pending_hard_reset => "tamper_pending_hard_reset",
    py_key_id_conflict => "key_id_conflict",
    py_tamper_prekeys_issue => "tamper_prekeys_issue",
    py_tamper_prekeys_nonactive => "tamper_prekeys_nonactive",
    py_closed_issuer => "closed_issuer",
    py_hard_reset_prepare => "hard_reset_prepare",
    py_hold_arguments => "hold_arguments",
    py_phr_in_transaction => "phr_in_transaction",
}

#[test]
fn every_scenario_of_the_reference_is_replayed() {
    let doc = reference();
    let names: Vec<&str> = doc
        .get("scenarios")
        .arr()
        .iter()
        .map(|s| s.get("name").str())
        .collect();
    assert_eq!(
        names, SCENARIOS,
        "the scenarios of the reference and of the tests"
    );
    let steps: usize = doc
        .get("scenarios")
        .arr()
        .iter()
        .map(|s| s.get("steps").arr().len())
        .sum();
    assert_eq!(steps, 57);
    assert_eq!(doc.get("constants").get("W").num(), W);
    assert_eq!(doc.get("constants").get("D").num(), D);
    assert_eq!(doc.get("constants").get("COOLDOWN").num(), COOLDOWN);
    assert_eq!(doc.get("constants").get("ST0").num(), ST0);
}

// ------------------------------------------------------------------------------ explicit tests

/// `a` and `b` are the same state except the floors (they move with every authentic packet).
fn same_but_floor(a: &Snap, b: &Snap) -> bool {
    let mut x = a.clone();
    x.time_floor = b.time_floor;
    x.time_floor_own = b.time_floor_own;
    &x == b
}

/// The Key_IDs of the packet are the 4-byte draws, the stored private keys are the 32-byte draws
/// after them (skipping the draws of the refused Key_IDs), and the public key of the packet is the
/// public key of the stored private key.
fn check_keys_of_response(r: &mut Run, label: &str, response: &[u8], ids: &[[u8; 4]]) {
    let draws = r.draws(label).to_vec();
    let contact = r.contact;
    let stored: Vec<Key32> = with_write_transaction(&mut r.store, |tx| {
        ids.iter().map(|k| tx.get_prekey(&contact, k)).collect()
    })
    .unwrap();
    // RES_BUNDLE (header 68) and RES_CONTACT (header 67): the keys end 64 bytes before the end
    let keys = &response[response.len() - 64 - 3600..response.len() - 64];
    let mut at = 0;
    for (i, id) in ids.iter().enumerate() {
        // a Key_ID draw that is not taken is followed by its 32-byte key; a refused one has no key
        while draws[at].len() == 4 && draws[at] != id.to_vec() {
            at += 1;
        }
        assert_eq!(&draws[at][..], &id[..], "the Key_ID is a 4-byte draw ({i})");
        assert_eq!(draws[at + 1].len(), 32);
        assert_eq!(
            &draws[at + 1][..],
            stored[i].expose_secret(),
            "the private key is the 32-byte draw after the Key_ID"
        );
        at += 2;
        assert_eq!(&keys[36 * i..36 * i + 4], &id[..]);
        assert_eq!(
            &keys[36 * i + 4..36 * i + 36],
            &hpke::public_from_private(stored[i].expose_secret()).unwrap()[..],
            "the public key of the packet is that of the stored private key"
        );
    }
    assert_eq!(at, draws.len(), "every draw is accounted for");
}

#[test]
fn res_bundle_issue_positive() {
    let mut r = Run::new("res_bundle_issue");
    let label = "issue RES_BUNDLE";
    let o = r.out(label).clone();
    o.is(Action::Accept, Reason::Ok);
    assert!(o.events.is_empty() && o.raised.is_none());
    let (response, ids) = o.issued();
    assert_eq!(response.len(), 3732);
    assert_eq!(ids.len(), 100);
    let p = verify_res_bundle(&TestVerifier, &response, &r.contact).expect("the signature");
    assert_eq!(p.ik_b, r.scenario.get("own_ik").arr32());
    assert_eq!(p.flags, 0);
    let request = r.data(label);
    assert_eq!(&p.nonce_a[..], &request[74..106], "nonce_A is echoed");
    let mut distinct = ids.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), 100);
    // the state: 100 ACTIVE new, 3 DEPRECATED old with the mark of the issue, nonce, cooldown
    let (pre, s) = (r.pre(label).clone(), r.post(label).clone());
    assert_eq!((pre.total, pre.active, pre.deprecated), (3, 3, 0));
    assert_eq!((s.total, s.active, s.deprecated, s.used), (103, 100, 3, 0));
    assert_eq!(s.dep_ms, vec![ST0 + 1000]);
    assert_eq!(s.bob_cooldown, Some(ST0 + 1000));
    assert_eq!(s.nonce_cache.len(), 1);
    let parts: Vec<&str> = s.nonce_cache[0].split(':').collect();
    assert_eq!(parts[0], hex(&request[74..106]));
    assert_eq!(
        parts[1].parse::<i64>().unwrap(),
        ST0,
        "created_at of the request"
    );
    assert_eq!(
        parts[2].parse::<i64>().unwrap(),
        ST0 + W + D,
        "created_at + W + D"
    );
    assert_eq!(s.pending_hard_reset, None);
    assert_eq!(r.draws(label).len(), 200, "100 x (Key_ID 4 B, key 32 B)");
    check_keys_of_response(&mut r, label, &response, &ids);
    for old in 1u8..=3 {
        assert!(
            !ids.contains(&[0, 0, 0, old]),
            "the old Key_IDs are not reused"
        );
    }
}

#[test]
fn res_bundle_issue_negative_replay_cooldown_and_second_issue() {
    let r = Run::new("res_bundle_issue");
    // the same packet again: nothing changes
    let label = "the same packet again";
    r.out(label).is(Action::Drop, Reason::NonceReplay);
    assert!(r.out(label).packet.is_none() && r.draws(label).is_empty());
    assert!(
        same_but_floor(r.pre(label), r.post(label)),
        "the keys do not change"
    );
    assert_eq!(r.post(label).total, 103);
    // a new nonce in the cooldown: 598 s
    let label = "a new nonce in the cooldown";
    r.out(label)
        .is(Action::ReplyRateLimited, Reason::RateLimited);
    assert_eq!(r.out(label).retry_after(), 598);
    assert!(same_but_floor(r.pre(label), r.post(label)));
    assert_eq!(
        r.post(label).nonce_cache.len(),
        1,
        "the new nonce is not burned"
    );
    // after the cooldown: issued again, the former ACTIVE go DEPRECATED
    let label = "a new nonce after the cooldown";
    r.out(label).is(Action::Accept, Reason::Ok);
    let s = r.post(label);
    assert_eq!((s.total, s.active, s.deprecated), (203, 100, 103));
    assert_eq!(s.dep_ms, vec![ST0 + 1000, ST0 + 1000 + COOLDOWN]);
    assert_eq!(s.bob_cooldown, Some(ST0 + 1000 + COOLDOWN));
    assert_eq!(s.nonce_cache.len(), 2);
}

#[test]
fn hard_reset_hold_positive() {
    let r = Run::new("hard_reset_hold_confirm");
    let label = "hold in the cooldown";
    let o = r.out(label);
    o.is(Action::Drop, Reason::HardResetUnconfirmed);
    assert!(o.packet.as_deref().unwrap().starts_with("ReqBundle:"));
    assert!(o.events.is_empty());
    let s = r.post(label);
    let row = s.pending_hard_reset.as_deref().expect("a waiting state");
    let f: Vec<&str> = row.split(':').collect();
    let created = ST0 + 10;
    assert_eq!(f[1].parse::<i64>().unwrap(), created);
    assert_eq!(
        f[2].parse::<i64>().unwrap(),
        ST0 + 2000,
        "received_at = now"
    );
    assert_eq!(
        f[3].parse::<i64>().unwrap(),
        created + HARD_RESET_TTL_MS as i64,
        "expires = created + W"
    );
    assert_eq!(f[3].parse::<i64>().unwrap(), created + W);
    assert_eq!(f[4], "171", "the saved request is 171 bytes");
    assert_eq!(f[5], "1", "ver 1");
    assert_eq!(s.nonce_cache.len(), 1, "nonce_A of the hold is not burned");
    assert_eq!(s.total, 103, "no keys issued");
    assert_eq!(
        s.bob_cooldown,
        Some(ST0 + 1000),
        "the cooldown is not touched"
    );
    // a repeat: nothing changes
    let label = "hold again";
    r.out(label).is(Action::Drop, Reason::HardResetUnconfirmed);
    assert!(same_but_floor(r.pre(label), r.post(label)));
}

#[test]
fn hard_reset_hold_negative_older_request_is_superseded() {
    let r = Run::new("hard_reset_hold_confirm");
    let label = "an older created_at";
    r.out(label).is(Action::Drop, Reason::HardResetSuperseded);
    assert!(same_but_floor(r.pre(label), r.post(label)));
    assert_eq!(
        r.post(label).pending_hard_reset,
        r.pre(label).pending_hard_reset,
        "the row does not change"
    );
    assert_eq!(
        r.post(label).nonce_cache.len(),
        1,
        "its nonce_A is not burned"
    );
}

#[test]
fn hard_reset_replace_and_burn() {
    let r = Run::new("hard_reset_replace_and_ordinary");
    let label = "hold h2 with a newer created_at";
    r.out(label).is(Action::Drop, Reason::HardResetUnconfirmed);
    let (a, b) = (r.post("hold h1"), r.post(label));
    assert_ne!(a.pending_hard_reset, b.pending_hard_reset);
    assert!(
        b.pending_hard_reset.as_deref().unwrap().ends_with(":171:2"),
        "ver 2"
    );
    assert_eq!(b.nonce_cache.len(), 1, "the old nonce_A is burned");
    assert!(b.nonce_cache[0].ends_with(&format!(":{}:{}", ST0 + 10, ST0 + 10 + W + D)));
    let o = r.out("confirm of h1");
    assert_eq!(o.raised_kind(), "HardResetNotPending");
    assert_eq!(o.raised.as_ref().unwrap().1, "", "no message, as Python");
    r.out("hold h1 again").is(Action::Drop, Reason::NonceReplay);
    // an ordinary request deletes the waiting state and burns its nonce
    let label = "an ordinary request deletes";
    r.out(label).is(Action::Accept, Reason::Ok);
    let s = r.post(label);
    assert!(r.pre(label).pending_hard_reset.is_some());
    assert_eq!(s.pending_hard_reset, None);
    assert_eq!(s.nonce_cache.len(), 3, "h1, h2 (burned) and the new nonce");
    assert_eq!((s.total, s.active, s.deprecated), (103, 100, 3));
    assert_eq!(r.out("confirm of h2").raised_kind(), "HardResetNotPending");
    r.out("hold h2 again").is(Action::Drop, Reason::NonceReplay);
}

#[test]
fn confirm_in_the_cooldown_keeps_the_waiting_state() {
    let r = Run::new("hard_reset_hold_confirm");
    let label = "confirm in the cooldown";
    let o = r.out(label);
    o.is(Action::Drop, Reason::RateLimited);
    assert!(o.events.is_empty(), "no HARD_RESET_CONFIRMED");
    assert!(o.packet.as_deref().unwrap().starts_with("RateLimited:"));
    assert_eq!(o.retry_after(), 598);
    assert!(
        same_but_floor(r.pre(label), r.post(label)),
        "everything stays"
    );
    assert!(r.post(label).pending_hard_reset.is_some());
}

#[test]
fn confirm_after_the_cooldown_positive() {
    let mut r = Run::new("hard_reset_hold_confirm");
    let label = "confirm after the cooldown";
    let o = r.out(label).clone();
    o.is(Action::Accept, Reason::Ok);
    assert_eq!(o.events, vec![HARD_RESET_CONFIRMED.to_owned()]);
    let (response, ids) = o.issued();
    assert_eq!(response.len(), 3732);
    verify_res_bundle(&TestVerifier, &response, &r.contact).expect("the signature");
    let (pre, s) = (r.pre(label).clone(), r.post(label).clone());
    assert_eq!((pre.total, pre.active), (103, 100));
    assert_eq!((s.total, s.active, s.deprecated), (203, 100, 103));
    assert_eq!(s.pending_hard_reset, None, "the waiting state is deleted");
    assert!(pre.pending_hard_reset.is_some());
    assert_eq!(s.bob_cooldown, Some(ST0 + 1000 + COOLDOWN));
    // Alice's AVAILABLE keys of the contact are DEPRECATED with the same mark
    assert_eq!(pre.alice_pool, vec!["AVAILABLE:100:-".to_owned()]);
    assert_eq!(
        s.alice_pool,
        vec![format!("DEPRECATED:100:{}", ST0 + 1000 + COOLDOWN)]
    );
    check_keys_of_response(&mut r, label, &response, &ids);
}

#[test]
fn confirm_again_is_not_pending() {
    let r = Run::new("hard_reset_hold_confirm");
    let label = "confirm again";
    let o = r.out(label);
    assert_eq!(
        o.raised,
        Some(("HardResetNotPending".to_owned(), String::new()))
    );
    assert!(o.action.is_none());
    assert!(
        same_but_floor(r.pre(label), r.post(label)),
        "nothing written"
    );
    assert_eq!(ContactError::HardResetNotPending.to_string(), "");
}

#[test]
fn confirm_with_a_burned_nonce_deletes_the_waiting_state() {
    let r = Run::new("confirm_nonce_replay");
    let label = "confirm with nonce_A already in the cache";
    r.out(label).is(Action::Drop, Reason::NonceReplay);
    assert!(r.pre(label).pending_hard_reset.is_some());
    assert_eq!(r.post(label).pending_hard_reset, None, "the row is deleted");
    assert_eq!(r.post(label).total, 3, "no keys");
    assert_eq!(r.post(label).bob_cooldown, None);
    assert!(r.out(label).events.is_empty());
    assert_eq!(r.out("confirm again").raised_kind(), "HardResetNotPending");
}

#[test]
fn res_contact_positive_and_repeat() {
    let mut r = Run::new("res_contact");
    let label = "issue RES_CONTACT";
    let o = r.out(label).clone();
    o.is(Action::Accept, Reason::Ok);
    let (response, ids) = o.issued();
    assert_eq!(response.len(), 3731);
    let p = verify_res_contact(&TestVerifier, &response, &r.contact).expect("the signature");
    assert_eq!(p.ik_b, r.scenario.get("own_ik").arr32());
    assert_eq!(ids.len(), 100);
    let s = r.post(label).clone();
    assert_eq!((s.total, s.active, s.deprecated), (100, 100, 0));
    assert!(s.nonce_cache.is_empty(), "nonce_A is not written");
    assert_eq!(s.bob_cooldown, None, "no cooldown for RES_CONTACT");
    assert_eq!(s.pending_hard_reset, None);
    assert_eq!(
        s.time_floor,
        Some(ST0 + 100),
        "only the floor of IK_A moves"
    );
    check_keys_of_response(&mut r, label, &response, &ids);
    // the repeat: KNOWN_CONTACT, nothing written
    let label = "the same REQ_CONTACT again";
    r.out(label).is_code(Action::Drop, KNOWN_CONTACT);
    assert!(r.out(label).packet.is_none() && r.draws(label).is_empty());
    assert!(same_but_floor(r.pre(label), r.post(label)));
    assert_eq!(r.post(label).total, 100);
}

#[test]
fn res_contact_negative_refusals_and_seed() {
    let r = Run::new("res_contact_refusals");
    r.out("expired REQ_CONTACT")
        .is(Action::Drop, Reason::Expired);
    r.out("future REQ_CONTACT").is(Action::Drop, Reason::Future);
    r.out("bad signature")
        .is(Action::Drop, Reason::BadSignature);
    r.out("malformed").is(Action::Drop, Reason::Malformed);
    for label in ["expired", "future", "bad signature", "malformed"] {
        assert_eq!(r.post(label).total, 0, "{label}: nothing issued");
    }
    let o = r.out("the seed is not the node's");
    assert_eq!(
        o.raised,
        Some(("ValueError".to_owned(), ERR_SEED_MISMATCH.to_owned()))
    );
    assert_eq!(r.post("the seed is not the node's").total, 0);
    r.out("issue after the refusals")
        .is(Action::Accept, Reason::Ok);
    // a contact that has only a DEPRECATED pre-key is known (has_contact)
    let r = Run::new("res_contact_conflict");
    let o = r.out("the contact has a pre-key");
    o.is_code(Action::Drop, KNOWN_CONTACT);
    assert_eq!(r.post("the contact has a pre-key").total, 1);
}

#[test]
fn key_id_conflict_skips_taken_and_repeated_ids() {
    let mut r = Run::new("key_id_conflict");
    let label = "issue with taken Key_IDs among the draws";
    let o = r.out(label).clone();
    o.is(Action::Accept, Reason::Ok);
    let (response, ids) = o.issued();
    let draws = r.draws(label).to_vec();
    assert_eq!(draws.len(), 204, "200 + 4 refused Key_ID draws");
    // draw 0: an ACTIVE Key_ID, draw 1: a DEPRECATED one, draw 4: the repeat of draw 2, draw 5: ACTIVE
    assert_eq!(&draws[0][..], &[0, 0, 0, 1]);
    assert_eq!(&draws[1][..], &[0, 0, 0, 2]);
    assert_eq!(draws[4], draws[2], "a repeat inside the bundle");
    assert_eq!(&draws[5][..], &[0, 0, 0, 3]);
    assert_eq!(
        &ids[0][..],
        &draws[2][..],
        "the first accepted draw is draw 2"
    );
    assert_eq!(
        &ids[1][..],
        &draws[6][..],
        "the next accepted draw is draw 6"
    );
    for old in 1u8..=3 {
        assert!(!ids.contains(&[0, 0, 0, old]));
    }
    let mut d = ids.clone();
    d.sort_unstable();
    d.dedup();
    assert_eq!(d.len(), 100);
    let s = r.post(label).clone();
    assert_eq!((s.total, s.active, s.deprecated), (103, 100, 3));
    assert_eq!(
        s.dep_ms,
        vec![ST0 - 5, ST0 + 100],
        "the DEPRECATED key keeps its mark"
    );
    check_keys_of_response(&mut r, label, &response, &ids);
}

#[test]
fn tampered_pending_hard_reset_is_store_failed() {
    let r = Run::new("tamper_pending_hard_reset");
    let label = "the row changed by raw SQL, confirm";
    let o = r.out(label);
    o.is(Action::Drop, Reason::StoreFailed);
    assert_eq!(
        o.events,
        vec![STORE_INTEGRITY_PENDING_HARD_RESET.to_owned()]
    );
    assert!(o.packet.is_none() && o.raised.is_none());
    assert!(
        r.post(label).pending_hard_reset.is_some(),
        "the waiting state stays"
    );
    assert_eq!(r.post(label).total, 3, "no keys");
    assert_eq!(r.post(label).bob_cooldown, None);
    // the hold over the damaged row: the same
    let o = r.out("hold h2 over the damaged row");
    o.is(Action::Drop, Reason::StoreFailed);
    assert_eq!(
        o.events,
        vec![STORE_INTEGRITY_PENDING_HARD_RESET.to_owned()]
    );
    // an ordinary issue: an error with the event, the rollback is complete
    let label = "an ordinary request over the damaged row";
    let o = r.out(label);
    assert_eq!(o.raised_kind(), "RowMacError");
    assert_eq!(
        o.events,
        vec![STORE_INTEGRITY_PENDING_HARD_RESET.to_owned()]
    );
    assert!(same_but_floor(r.pre(label), r.post(label)));
    assert!(r.post(label).nonce_cache.is_empty());
}

#[test]
fn tampered_prekeys_roll_the_issue_back() {
    let r = Run::new("tamper_prekeys_issue");
    for label in [
        "an ACTIVE pre-key row changed by raw SQL",
        "the same request again",
    ] {
        let o = r.out(label);
        assert_eq!(o.raised_kind(), "RowMacError", "{label}");
        assert_eq!(o.events, vec![STORE_INTEGRITY_PREKEYS.to_owned()]);
        assert!(o.packet.is_none());
        let (pre, post) = (r.pre(label), r.post(label));
        assert!(
            same_but_floor(pre, post),
            "{label}: the rollback is complete"
        );
        assert_eq!(post.total, 3, "no new keys");
        assert!(post.nonce_cache.is_empty(), "nonce_A is not burned");
        assert_eq!(post.bob_cooldown, None, "no cooldown");
    }
}

#[test]
fn closed_issuer_rolls_back() {
    let r = Run::new("closed_issuer");
    for label in ["close, issue", "confirm: ValueError"] {
        let o = r.out(label);
        assert_eq!(
            o.raised,
            Some((
                "ValueError".to_owned(),
                "BobIssuer closed: seed wiped".to_owned()
            )),
            "{label}"
        );
        assert!(o.events.is_empty());
        let (pre, post) = (r.pre(label), r.post(label));
        assert!(same_but_floor(pre, post), "{label}: nothing written");
        assert_eq!(post.total, 3);
        assert!(post.nonce_cache.is_empty());
        assert_eq!(post.bob_cooldown, None);
        assert!(post.pending_hard_reset.is_some(), "the waiting state stays");
        // the 200 draws were made before the signature: the signature is the last step
        assert_eq!(r.draws(label).len(), 200);
    }
    assert_eq!(ERR_ISSUER_CLOSED, "BobIssuer closed: seed wiped");
}

#[test]
fn hard_reset_prepare_accept_and_refusals() {
    let r = Run::new("hard_reset_prepare");
    r.out("ACCEPT of a good row").is(Action::Accept, Reason::Ok);
    assert!(
        r.out("ACCEPT of a good row")
            .packet
            .as_deref()
            .unwrap()
            .starts_with("ReqBundle:")
    );
    assert!(
        r.post("ACCEPT of a good row").pending_hard_reset.is_some(),
        "the row stays"
    );
    assert_eq!(r.out("another nonce").raised_kind(), "HardResetNotPending");
    let o = r.out("the contact removed");
    o.is(Action::Drop, Reason::UnknownSender);
    assert_eq!(o.events, vec![HARD_RESET_UNKNOWN_SENDER.to_owned()]);
    assert_eq!(r.post("the contact removed").pending_hard_reset, None);
    assert_eq!(
        r.out("after the deletion").raised_kind(),
        "HardResetNotPending"
    );
    // EXPIRED: REPLY_STALE, the row deleted, err_throttle written; again: ERR_THROTTLED
    let label = "EXPIRED: REPLY_STALE";
    r.out(label).is(Action::ReplyStale, Reason::Expired);
    assert!(r.out(label).packet.is_some());
    assert_eq!(r.post(label).pending_hard_reset, None);
    assert_eq!(r.post(label).err_throttle, Some(ST0 + W + 10));
    let label = "EXPIRED again";
    r.out(label).is(Action::Drop, Reason::ErrThrottled);
    assert_eq!(r.post(label).pending_hard_reset, None);
    // FUTURE: the row stays
    let label = "FUTURE";
    r.out(label).is(Action::Drop, Reason::Future);
    assert!(r.post(label).pending_hard_reset.is_some());
    // BAD_SIGNATURE: the row deleted, the event
    for label in [
        "BAD_SIGNATURE (a damaged signature)",
        "BAD_SIGNATURE (an ordinary request",
        "BAD_SIGNATURE (created_at of the row",
        "BAD_SIGNATURE (a request for another node)",
    ] {
        let o = r.out(label);
        o.is(Action::Drop, Reason::BadSignature);
        assert_eq!(
            o.events,
            vec![HARD_RESET_BAD_SIGNATURE.to_owned()],
            "{label}"
        );
        assert_eq!(r.post(label).pending_hard_reset, None, "{label}");
    }
}

#[test]
fn hold_arguments() {
    let r = Run::new("hold_arguments");
    r.out("a good request")
        .is(Action::Drop, Reason::HardResetUnconfirmed);
    let o = r.out("the packet of another request");
    assert_eq!(
        o.raised,
        Some((
            "ValueError".to_owned(),
            "REQ_BUNDLE: the packet does not match the verified request".to_owned()
        ))
    );
    let o = r.out("170 bytes");
    assert_eq!(
        o.raised,
        Some((
            "ValueError".to_owned(),
            "REQ_BUNDLE: expected 171 bytes".to_owned()
        ))
    );
    for label in ["the packet of another request", "170 bytes"] {
        assert!(same_but_floor(r.pre(label), r.post(label)), "{label}");
    }
    // a request without the flag: the decision of the check, nothing written
    let label = "an ordinary request (no flag)";
    r.out(label).is(Action::Accept, Reason::Ok);
    assert!(same_but_floor(r.pre(label), r.post(label)));
}

#[test]
fn pending_hard_reset_get_inside_a_transaction_after_a_write() {
    let r = Run::new("phr_in_transaction");
    let o = r.out("put, get, put, get, delete, get");
    let seq = o.seq.as_ref().expect("the sequence");
    assert_eq!(seq.len(), 5);
    // inside the transaction the state MAC (stale until COMMIT) is not checked: the reads see the
    // rows written
    // created_at of the requests: ST0 and ST0 + 1; received_at ST0 and ST0 + 1; expires = created + W
    assert!(
        seq[0].ends_with(&format!(":{ST0}:{ST0}:{}:171", ST0 + W)),
        "the first row: {}",
        seq[0]
    );
    assert!(
        seq[1].ends_with(&format!(":{}:{}:{}:171", ST0 + 1, ST0 + 1, ST0 + 1 + W)),
        "the second row: {}",
        seq[1]
    );
    assert_eq!(seq[2], "deleted:1");
    assert_eq!(seq[3], "-", "the deleted row is not seen");
    assert!(
        seq[4].starts_with("after commit:"),
        "the commit recomputed the state: {}",
        seq[4]
    );
    assert_eq!(
        seq[4],
        format!("after commit:{}", seq[0]),
        "the last put of the transaction is committed"
    );
}
