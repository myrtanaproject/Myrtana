//! Task 230, step 5.7 (the tail): the waiting of a contact, TOFU, the confirmation and the refusal
//! of RES_CONTACT (`myrtana_proto::pending`) against the Python reference (`protocol_a.py`,
//! `link.py`, `core_entry.py` of format 2).
//!
//! `tests/data/proto_230/py_ref_230.json` is made by `gen_proto_230.py` from the real
//! `PendingContacts`, `TofuQueue`, `ProtocolA`, `Link` and `core_entry._tofu_answer` over a real
//! `KeyStore` (synthetic data only; the RES_CONTACT packets are real and signed). Sections:
//! `pc` (the buffer of REQ_CONTACT), `scenarios` (operations over a store; the result string of
//! every operation ends with the state: the watched `pending_requests` slots, the queue length,
//! the counts of `contacts`, `rejected_contacts`, `nonce_cache`, `pending_hard_reset`), `window`
//! and `sync` (N1, the timeout of the confirmation function).
//!
//! The decision of the owner (Python of format 2): the confirmation of a TOFU request writes NO
//! contact (a second full `check_res_contact` closes the slot and returns the packet to the
//! caller), the refusal only closes the `pending_requests` slot (`cancel_request`), no tombstone.
//! The state strings pin it: `contacts=0 rej=0 nc=0` after both.
//!
//! Differences that cannot be replayed (the Rust types make them unrepresentable): an
//! `accept` / `id` / `capacity` of a wrong Python type; a callback that raises (the `raise` case
//! of the reference is replayed as a callback that returns `false`, which is what Python makes of
//! it: DROP `TOFU_UNCONFIRMED`; the exception of the window function is `WindowReply::Raised`).
//! The boundary of the window (59999 ms in time, 60000 ms late) has no race-free Python twin: the
//! reference uses big margins and the strict `<` is pinned here from the decision of the owner.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_crypto::ed25519;
use myrtana_proto::epoch_send::EpochRandom;
use myrtana_proto::incoming::{Action, MAX_TIME_MS};
use myrtana_proto::link::{TOFU_PENDING, TOFU_QUEUE_REFUSED};
use myrtana_proto::pending::{
    BAD_ARG, ERR_CAPACITY, PENDING_CONTACTS_CAPACITY, PENDING_CONTACTS_TTL_MS, PendingContacts,
    PendingError, ResContactDecision, TOFU_PENDING_TTL_MS, TOFU_QUEUE_MAX, TOFU_TIMEOUT_MS,
    TofuQueue, WindowReply, check_res_contact, confirm_known_res_contact, confirm_res_contact,
    confirm_with_timeout, reject_res_contact, route_res_contact_queued, tofu_answer,
    tofu_confirm_sync, tofu_pending,
};
use myrtana_store::__create_keystore_with_kek;
use myrtana_store::mac::PrekeyStatus;
use myrtana_store::read::{__open_read_only_with_kek, ReadOnlyStore};
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, with_write_transaction,
};
use myrtana_wire::{CheckError, Ed25519Verifier, Ik, Nonce, Sig, SignatureReason};

const REF: &str = include_str!("data/proto_230/py_ref_230.json");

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
                        b'u' => {
                            let h = std::str::from_utf8(&self.s[self.i..self.i + 4]).unwrap();
                            self.i += 4;
                            let cp = u32::from_str_radix(h, 16).expect("JSON: \\u");
                            let ch = char::from_u32(cp).expect("JSON: no surrogates expected");
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => panic!("JSON: unsupported escape"),
                    }
                }
                _ => out.push(c),
            }
        }
    }
}

impl Json {
    fn find(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            other => panic!("JSON: {key:?} on {other:?}"),
        }
    }

    fn get(&self, key: &str) -> &Json {
        self.find(key)
            .unwrap_or_else(|| panic!("JSON: no key {key:?}"))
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

    fn opt_str(&self) -> Option<&str> {
        match self {
            Json::Null => None,
            other => Some(other.str()),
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

    fn obj(&self) -> &[(String, Json)] {
        match self {
            Json::Obj(m) => m,
            other => panic!("JSON: expected an object, got {other:?}"),
        }
    }
}

fn reference() -> Json {
    Parser {
        s: REF.as_bytes(),
        i: 0,
    }
    .value()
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

fn arr32(b: &[u8]) -> [u8; 32] {
    b.try_into().expect("32 bytes")
}

/// The Ed25519 verifier of the tests (the production one is the caller's: the library is not a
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

// ------------------------------------------------------------------------------ the reference

/// The packets, the Bobs and the nonces of the reference.
struct Env {
    packets: HashMap<String, Vec<u8>>,
    names: HashMap<Vec<u8>, String>,
    bobs: HashMap<i64, Ik>,
    nonces: HashMap<i64, Nonce>,
    own: Ik,
}

fn env(doc: &Json) -> Env {
    let mut packets = HashMap::new();
    let mut names = HashMap::new();
    let mut nonces: HashMap<i64, Nonce> = HashMap::new();
    for (name, v) in doc.get("packets").obj() {
        let raw = unhex(v.str());
        let parsed = name
            .strip_prefix('b')
            .and_then(|r| r.trim_end_matches('x').split_once('n'))
            .and_then(|(b, n)| Some((b.parse::<i64>().ok()?, n.parse::<i64>().ok()?)));
        if let Some((_, n)) = parsed {
            let nonce = arr32(&raw[34..66]);
            let old = nonces.insert(n, nonce);
            assert!(old.is_none_or(|o| o == nonce), "one nonce per index");
        }
        names.insert(raw.clone(), name.clone());
        packets.insert(name.clone(), raw);
    }
    let mut bobs = HashMap::new();
    for (k, v) in doc.get("bobs").obj() {
        bobs.insert(k.parse().expect("bob"), arr32(&unhex(v.str())));
    }
    Env {
        packets,
        names,
        bobs,
        nonces,
        own: arr32(&unhex(doc.get("constants").get("own_ik").str())),
    }
}

impl Env {
    fn pkt(&self, name: &str) -> &[u8] {
        self.packets
            .get(name)
            .unwrap_or_else(|| panic!("no packet {name}"))
    }

    fn name_of(&self, raw: &[u8]) -> &str {
        self.names.get(raw).expect("a known packet")
    }
}

// ------------------------------------------------------------------------------ constants

#[test]
fn constants_as_python() {
    let doc = reference();
    let c = doc.get("constants");
    assert_eq!(PENDING_CONTACTS_TTL_MS as i64, c.get("W").num());
    assert_eq!(TOFU_PENDING_TTL_MS, c.get("TTL").num());
    assert_eq!(TOFU_QUEUE_MAX as i64, c.get("QUEUE_MAX").num());
    assert_eq!(PENDING_CONTACTS_CAPACITY, c.get("PC_CAP").num());
    assert_eq!(TOFU_TIMEOUT_MS as i64, c.get("TOFU_TIMEOUT_MS").num());
    assert_eq!(MAX_TIME_MS as i64, c.get("MAX_TIME").num());
    assert_eq!(TOFU_TIMEOUT_MS, 60_000);
    assert_eq!(TOFU_PENDING_TTL_MS, 604_800_000);
    assert_eq!(ERR_CAPACITY, "capacity: a positive integer");
    assert_eq!(BAD_ARG, "BAD_ARG");
    assert_eq!(PendingError::BadArg.code(), Some("BAD_ARG"));
    assert_eq!(PendingError::BadArg.to_string(), "BAD_ARG");
    assert_eq!(PendingError::Value("x").code(), None);
}

// ------------------------------------------------------------------------------ PendingContacts

fn ikn(i: i64) -> Ik {
    [u8::try_from(i).unwrap(); 32]
}

fn ncn(n: i64) -> Nonce {
    [0x80 + u8::try_from(n).unwrap(); 32]
}

fn pc_case(c: &Json) -> usize {
    let name = c.get("name").str();
    let res = c.get("res").arr();
    let ops = c.get("ops").arr();
    let mut pc = match PendingContacts::new(c.get("cap").num()) {
        Ok(pc) => pc,
        Err(e) => {
            assert_eq!(res.len(), 1, "{name}: one result");
            assert!(ops.is_empty(), "{name}: no operations after the refusal");
            assert_eq!(format!("err:{e}"), res[0].str(), "{name}: the refusal");
            return 0;
        }
    };
    assert_eq!(res.len(), ops.len(), "{name}: results");
    for (i, (op, want)) in ops.iter().zip(res).enumerate() {
        let got = match op.get("op").str() {
            "admit" => {
                let r = pc.admit(
                    &ikn(op.get("ik").num()),
                    &ncn(op.get("n").num()),
                    u64::try_from(op.get("c").num()).unwrap(),
                    op.get("r").opt_num().map(|r| u64::try_from(r).unwrap()),
                );
                match r {
                    Ok(a) => a.code().to_string(),
                    Err(e) => format!("err:{e}"),
                }
            }
            "contains" => pc.contains(&ncn(op.get("n").num())).to_string(),
            "remove" => pc.remove(&ncn(op.get("n").num())).to_string(),
            "clear" => pc.clear().to_string(),
            "len" => pc.len().to_string(),
            other => panic!("unknown pc operation {other}"),
        };
        assert_eq!(&got, want.str(), "{name}: operation {i}");
    }
    ops.len()
}

#[test]
fn pending_contacts_as_python() {
    let doc = reference();
    let cases = doc.get("pc").arr();
    assert_eq!(cases.len(), 12, "the number of cases");
    let total: usize = cases.iter().map(pc_case).sum();
    assert_eq!(total, PC_OPS, "the number of replayed operations");
    // every outcome is in the reference
    let all: BTreeSet<&str> = cases
        .iter()
        .flat_map(|c| c.get("res").arr())
        .map(Json::str)
        .collect();
    for o in ["ADDED", "DUPLICATE", "REPLACED", "EVICTED", "DROPPED"] {
        assert!(all.contains(o), "outcome {o}");
    }
    assert!(all.iter().any(|s| s.starts_with("err:created_at:")));
    assert!(all.iter().any(|s| s.starts_with("err:received_at:")));
    assert!(all.contains("err:capacity: a positive integer"));
}

const PC_OPS: usize = 85;

#[test]
fn pending_contacts_default_and_empty() {
    let pc = PendingContacts::default();
    assert!(pc.is_empty());
    assert_eq!(pc.len(), 0);
    let mut pc = PendingContacts::new(PENDING_CONTACTS_CAPACITY).unwrap();
    for i in 1..=20 {
        let r = pc.admit(&ikn(i), &ncn(i), 10, Some(100 + i as u64));
        assert_eq!(r.unwrap().code(), "ADDED");
    }
    assert_eq!(pc.len(), 20);
    assert!(!pc.is_empty());
    assert_eq!(
        pc.expire(10 + PENDING_CONTACTS_TTL_MS),
        0,
        "exactly W old stays"
    );
    assert_eq!(
        pc.expire(11 + PENDING_CONTACTS_TTL_MS),
        20,
        "older than W goes"
    );
    assert!(pc.is_empty());
    assert_eq!(
        PendingContacts::new(0).unwrap_err().to_string(),
        ERR_CAPACITY
    );
    assert_eq!(
        PendingContacts::new(-1).unwrap_err().to_string(),
        ERR_CAPACITY
    );
    assert!(PendingContacts::new(i64::MAX).is_ok());
}

// ------------------------------------------------------------------------------ the store

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p =
            std::env::temp_dir().join(format!("myrtana-proto-t230-{}-{nanos}", std::process::id()));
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
    let mut n = 0u64;
    Box::new(move || {
        n += 1;
        let mut out = [0xA5u8; 12];
        out[..8].copy_from_slice(&n.to_be_bytes());
        out
    })
}

/// The draws of `secrets.token_hex(16)` of the reference, in order.
struct Draws {
    v: Vec<Vec<u8>>,
    i: usize,
}

impl EpochRandom for Draws {
    fn fill(&mut self, buf: &mut [u8]) {
        assert_eq!(buf.len(), 16, "the id is 16 bytes");
        buf.copy_from_slice(&self.v[self.i]);
        self.i += 1;
    }
}

/// What the scenarios did (checked at the end, so that nothing is skipped).
#[derive(Default)]
struct Tally {
    ops: usize,
    kinds: BTreeSet<String>,
    raise_as_false: usize,
    cb_calls: usize,
}

struct Run<'a> {
    env: &'a Env,
    close: bool,
    watch: Vec<i64>,
    t: i64,
    qnow: Option<i64>,
    queue: TofuQueue,
    draws: Draws,
    cur: Option<String>,
    // dropped before the folder
    ro: ReadOnlyStore,
    store: WriteStore,
    _dir: TempDir,
}

fn exp_str(names: &[String]) -> String {
    format!(" exp={}", names.join(","))
}

impl<'a> Run<'a> {
    fn new(env: &'a Env, sc: &Json) -> Self {
        let dir = TempDir::new();
        let path = dir.0.join("keys.sqlite");
        __create_keystore_with_kek(&path, &kek(), &[9; SALT_LEN]).unwrap();
        let store = __open_for_write_with_kek(&path, kek(), nonces()).unwrap();
        let ro = __open_read_only_with_kek(&path, kek()).unwrap();
        Run {
            env,
            close: sc.get("close").flag(),
            watch: sc.get("watch").arr().iter().map(Json::num).collect(),
            t: 1_794_700_000_000,
            qnow: Some(1_794_700_000_000),
            queue: TofuQueue::new(),
            draws: Draws {
                v: sc.get("ids").arr().iter().map(|h| unhex(h.str())).collect(),
                i: 0,
            },
            cur: None,
            ro,
            store,
            _dir: dir,
        }
    }

    fn count(&self, table: &str) -> i64 {
        self.store
            .__connection()
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    }

    fn state(&self) -> String {
        let slots: String = self
            .watch
            .iter()
            .map(|n| {
                let got = self.ro.pending_get(&self.env.nonces[n]).unwrap();
                if got.is_some() { '1' } else { '0' }
            })
            .collect();
        format!(
            "slots={slots} q={} contacts={} rej={} nc={} phr={}",
            self.queue.len(),
            self.count("contacts"),
            self.count("rejected_contacts"),
            self.count("nonce_cache"),
            self.count("pending_hard_reset")
        )
    }

    /// The decision as the reference writes it; the packet of an ACCEPT is the verified input.
    fn dec_str(d: &ResContactDecision, raw: &[u8]) -> String {
        let mut s = format!(
            "{}/{} ev={}",
            d.action.code(),
            d.reason.code(),
            d.events.join(",")
        );
        if let Some(p) = &d.packet {
            assert_eq!(d.action, Action::Accept, "a packet only on ACCEPT");
            // the whole packet comes back to the caller: the keys are those of the input
            assert_eq!(&p.keys[..], &raw[67..67 + p.keys.len()], "the keys");
            write!(
                s,
                " pkt={}:{}:{}",
                hex(&p.ik_b),
                hex(&p.nonce_a),
                hex(&p.sig)
            )
            .unwrap();
        } else {
            assert_ne!(d.action, Action::Accept, "ACCEPT carries the packet");
        }
        s
    }

    /// The names of the expired packets (the scenario that does not close their slots), or the
    /// closing of their slots as `CoreState._tofu_expired` does.
    fn expired_suffix(&mut self, expired: Vec<Vec<u8>>) -> String {
        if self.close {
            for p in &expired {
                reject_res_contact(&mut self.store, p).unwrap();
            }
            String::new()
        } else {
            exp_str(&self.names(&expired))
        }
    }

    fn names(&self, expired: &[Vec<u8>]) -> Vec<String> {
        expired
            .iter()
            .map(|p| self.env.name_of(p).to_string())
            .collect()
    }

    fn id_of(&self, op: &Json) -> String {
        match op.get("id").str() {
            "cur" => self.cur.clone().expect("an id was shown"),
            other => other.to_string(),
        }
    }

    fn step(&mut self, op: &Json, tally: &mut Tally) -> String {
        let kind = op.get("op").str();
        tally.kinds.insert(kind.to_string());
        let env = self.env;
        let sys = u64::try_from(self.t).unwrap();
        let out = match kind {
            "clock" => {
                self.t = op.get("t").num();
                self.qnow = Some(self.t);
                "ok".to_string()
            }
            "qclock" => {
                self.qnow = op.get("t").opt_num();
                "ok".to_string()
            }
            "open" => {
                let peer = op.get("peer").opt_num().map(|b| env.bobs[&b]);
                let opened = op.get("opened").num();
                let expires = op.get("expires").num();
                assert_eq!(opened, self.t, "the request is opened at the clock");
                assert_eq!(expires - opened, PENDING_CONTACTS_TTL_MS as i64, "W");
                let nonce = env.nonces[&op.get("n").num()];
                with_write_transaction(&mut self.store, |tx| {
                    if let Some(p) = &peer {
                        tx.pending_delete_peer(p)?;
                    }
                    tx.pending_insert(&nonce, 4, peer.as_ref(), opened, expires)
                })
                .unwrap();
                "ok".to_string()
            }
            "prekey" => {
                let ik = env.bobs[&op.get("bob").num()];
                with_write_transaction(&mut self.store, |tx| {
                    tx.put_prekey(
                        &ik,
                        &[0, 0, 0, 1],
                        &Key32::from_array([7; 32]),
                        PrekeyStatus::Active,
                    )
                })
                .unwrap();
                "ok".to_string()
            }
            "book" => {
                let ik = env.bobs[&op.get("bob").num()];
                let name = format!("Bob{}", op.get("bob").num());
                with_write_transaction(&mut self.store, |tx| {
                    tx.address_book_add(&ik, op.get("onion").str(), &name, op.get("t").num())
                })
                .unwrap();
                "ok".to_string()
            }
            "phr_put" => {
                let ik = env.bobs[&op.get("bob").num()];
                let nonce = env.nonces[&op.get("n").num()];
                let raw = env.pkt(op.get("pkt").str());
                with_write_transaction(&mut self.store, |tx| {
                    tx.pending_hard_reset_put(
                        &ik,
                        &nonce,
                        op.get("created").num(),
                        op.get("received").num(),
                        op.get("expires").num(),
                        raw,
                    )
                })
                .unwrap();
                "ok".to_string()
            }
            "check" => {
                let raw = env.pkt(op.get("pkt").str());
                let mut calls = 0usize;
                let cb = op.get("cb").str();
                let mut f = |ik: &Ik| {
                    calls += 1;
                    assert!(env.bobs.values().any(|b| b == ik), "the IK of the packet");
                    cb == "true" // "raise": Python turns the exception into a refusal
                };
                let confirm: Option<&mut dyn FnMut(&Ik) -> bool> = match cb {
                    "none" => None,
                    "true" | "false" => Some(&mut f),
                    "raise" => {
                        tally.raise_as_false += 1;
                        Some(&mut f)
                    }
                    other => panic!("unknown callback {other}"),
                };
                let d = check_res_contact(
                    &mut self.store,
                    &self.ro,
                    &TestVerifier,
                    &env.own,
                    raw,
                    sys,
                    confirm,
                )
                .unwrap();
                tally.cb_calls += calls;
                format!("{} cb={calls}", Self::dec_str(&d, raw))
            }
            "route" => {
                let raw = env.pkt(op.get("pkt").str());
                let d = route_res_contact_queued(
                    &mut self.store,
                    &self.ro,
                    &TestVerifier,
                    &env.own,
                    raw,
                    sys,
                    &mut self.queue,
                    &mut self.draws,
                    self.qnow,
                )
                .unwrap();
                // the expired slots are closed by the call itself; the reference scenario that
                // does not close slots expires nothing during a route
                let suffix = if self.close {
                    String::new()
                } else {
                    exp_str(&[])
                };
                Self::dec_str(&d, raw) + &suffix
            }
            "confirm" => {
                let raw = env.pkt(op.get("pkt").str());
                let ik = env.bobs[&op.get("bob").num()];
                let d = confirm_res_contact(
                    &mut self.store,
                    &self.ro,
                    &TestVerifier,
                    &env.own,
                    raw,
                    &ik,
                    sys,
                )
                .unwrap();
                match d {
                    None => "none".to_string(),
                    Some(d) => Self::dec_str(&d, raw),
                }
            }
            "reject" => reject_res_contact(&mut self.store, env.pkt(op.get("pkt").str()))
                .unwrap()
                .to_string(),
            "confirm_known" => {
                let ik = env.bobs[&op.get("bob").num()];
                let d =
                    confirm_known_res_contact(&mut self.store, &TestVerifier, &env.own, &ik, sys)
                        .unwrap();
                // the packet of the decision is the saved one: find it in the reference
                let raw = match &d.packet {
                    None => Vec::new(),
                    Some(p) => env
                        .packets
                        .values()
                        .find(|r| {
                            r.len() == 3731
                                && r[34..66] == p.nonce_a
                                && r[2..34] == p.ik_b
                                && r[r.len() - 64..] == p.sig
                        })
                        .expect("the saved packet is a packet of the reference")
                        .clone(),
                };
                Self::dec_str(&d, &raw)
            }
            "qreq" => {
                let ik = env.bobs[&op.get("bob").num()];
                let ik: &[u8] = match op.get("ik").str() {
                    "bob" => &ik,
                    "short" => &ik[..31],
                    other => panic!("unknown ik {other}"),
                };
                let raw = op.get("pkt").opt_str().map(|n| env.pkt(n));
                let (r, expired) =
                    self.queue
                        .request(&mut self.draws, ik, op.get("sn").str(), raw, self.qnow);
                format!("{r}{}", self.expired_suffix(expired))
            }
            "qpend" => {
                let (r, suffix) = if self.close {
                    (
                        tofu_pending(&mut self.queue, &mut self.store, self.qnow),
                        String::new(),
                    )
                } else {
                    let (r, expired) = self.queue.pending(self.qnow);
                    (r, exp_str(&self.names(&expired)))
                };
                match r {
                    None => format!("none{suffix}"),
                    Some(r) => {
                        let s = format!(
                            "id={} sn={} fp={}{suffix}",
                            r.id, r.safety_number, r.fingerprint
                        );
                        self.cur = Some(r.id);
                        s
                    }
                }
            }
            "qans_plain" | "qtake" => {
                let id = self.id_of(op);
                let (r, expired) = if kind == "qtake" {
                    let (r, e) = self.queue.take(&id, self.qnow);
                    let r = r.map(|(ik, p)| format!("ik={} pkt={}", hex(&ik), env.name_of(&p)));
                    (r, e)
                } else {
                    let (r, e) = self.queue.answer(&id, op.get("accept").flag(), self.qnow);
                    (r.map(|()| "ok".to_string()), e)
                };
                let body = match r {
                    Ok(s) => s,
                    Err(e) => format!("err:{}", e.code().expect("a code")),
                };
                format!("{body}{}", self.expired_suffix(expired))
            }
            "qanswer" => {
                assert!(
                    self.close,
                    "the answer closes the slots: a closing scenario"
                );
                let id = self.id_of(op);
                let r = tofu_answer(
                    &mut self.queue,
                    &mut self.store,
                    &self.ro,
                    &TestVerifier,
                    &env.own,
                    &id,
                    op.get("accept").flag(),
                    self.qnow,
                    sys,
                );
                match r {
                    Ok(a) => format!("accepted={a}"),
                    Err(e) => format!("err:{}", e.code().expect("a code")),
                }
            }
            "qcancel" => {
                self.queue.cancel_all();
                "ok".to_string()
            }
            "qrepr" => {
                let (d, s) = (format!("{:?}", self.queue), format!("{}", self.queue));
                let chars: Vec<char> = d.chars().collect();
                assert!(
                    !chars
                        .windows(64)
                        .any(|w| w.iter().all(char::is_ascii_hexdigit)),
                    "no long hex in the text of the queue"
                );
                format!("{d}|{s}")
            }
            other => panic!("unknown operation {other}"),
        };
        tally.ops += 1;
        format!("{out} | {}", self.state())
    }
}

#[test]
fn replay_python_scenarios() {
    let doc = reference();
    let env = env(&doc);
    let scenarios = doc.get("scenarios").arr();
    assert_eq!(scenarios.len(), 36, "the number of scenarios");
    let mut tally = Tally::default();
    for sc in scenarios {
        let name = sc.get("name").str();
        let ops = sc.get("ops").arr();
        let res = sc.get("res").arr();
        assert_eq!(ops.len(), res.len(), "{name}: results");
        let mut run = Run::new(&env, sc);
        for (i, (op, want)) in ops.iter().zip(res).enumerate() {
            let got = run.step(op, &mut tally);
            assert_eq!(
                &got,
                want.str(),
                "{name}: operation {i} ({})",
                op.get("op").str()
            );
        }
        assert_eq!(
            run.draws.i,
            run.draws.v.len(),
            "{name}: all id draws are used"
        );
    }
    assert_eq!(tally.ops, SC_OPS, "the number of replayed operations");
    for k in [
        "clock",
        "qclock",
        "open",
        "prekey",
        "book",
        "phr_put",
        "check",
        "route",
        "confirm",
        "reject",
        "confirm_known",
        "qreq",
        "qpend",
        "qans_plain",
        "qtake",
        "qanswer",
        "qcancel",
        "qrepr",
    ] {
        assert!(tally.kinds.contains(k), "operation {k} was not replayed");
    }
    assert_eq!(
        tally.raise_as_false, 1,
        "the callback that raises is replayed as a refusal"
    );
    assert_eq!(tally.cb_calls, 4, "the calls of the TOFU callback");
}

const SC_OPS: usize = 227;

// ------------------------------------------------------------------------------ the pins

/// The values of the decision of the owner, written here and found in the Python reference.
fn results_of<'a>(doc: &'a Json, name: &str) -> Vec<&'a str> {
    let sc = doc
        .get("scenarios")
        .arr()
        .iter()
        .find(|s| s.get("name").str() == name)
        .unwrap_or_else(|| panic!("no scenario {name}"));
    sc.get("res").arr().iter().map(Json::str).collect()
}

fn has(line: &str, want: &str) {
    assert!(line.contains(want), "{line:?} does not contain {want:?}");
}

#[test]
fn pins_accept_writes_no_contact() {
    let doc = reference();
    let r = results_of(&doc, "st01_accept");
    has(
        r[1],
        "DROP/TOFU_UNCONFIRMED ev=TOFU_PENDING | slots=1 q=1 contacts=0",
    );
    has(
        r[3],
        "accepted=true | slots=0 q=0 contacts=0 rej=0 nc=0 phr=0",
    );
    has(
        r[4],
        "DROP/NO_PENDING ev= | slots=0 q=0 contacts=0 rej=0 nc=0 phr=0",
    );
    has(r[5], "err:BAD_ARG | slots=0");
    has(r[6], "DROP/NO_PENDING ev= cb=0 | slots=0");
}

#[test]
fn pins_reject_closes_slot_only() {
    let doc = reference();
    let r = results_of(&doc, "st02_reject");
    has(
        r[3],
        "accepted=false | slots=0 q=0 contacts=0 rej=0 nc=0 phr=0",
    );
    has(
        r[4],
        "DROP/NO_PENDING ev= | slots=0 q=0 contacts=0 rej=0 nc=0 phr=0",
    );
    has(r[5], "err:BAD_ARG | slots=0");
    let r = results_of(&doc, "st10_reject_direct");
    has(r[1], "true | slots=0 q=0 contacts=0 rej=0 nc=0 phr=0");
    has(r[2], "false | slots=0");
    has(r[3], "false | slots=0");
}

#[test]
fn pins_timeout_closes_slot_at_ttl() {
    let doc = reference();
    let r = results_of(&doc, "st03_timeout_closes_slot");
    has(r[3], "| slots=1 q=1");
    has(r[5], "none | slots=0 q=0 contacts=0 rej=0 nc=0 phr=0");
    has(r[6], "DROP/NO_PENDING");
}

#[test]
fn pins_signature_pin_and_scenario_b() {
    let doc = reference();
    let r = results_of(&doc, "st04_bad_signature");
    has(r[1], "DROP/BAD_SIGNATURE ev= cb=0 | slots=1");
    has(r[2], "DROP/BAD_SIGNATURE ev= | slots=1 q=0");
    has(r[3], "ACCEPT/OK ev= pkt=");
    let r = results_of(&doc, "st05_pinned_ik");
    has(r[2], "ACCEPT/OK ev= pkt=");
    has(r[2], "cb=0 | slots=0"); // no TOFU call for a pinned IK
    let r = results_of(&doc, "st06_scenario_b");
    has(
        r[2],
        "DROP/RES_CONTACT_UNCONFIRMED ev= cb=0 | slots=0 q=0 contacts=0 rej=0 nc=0 phr=1",
    );
    has(r[3], "ACCEPT/OK ev=RES_CONTACT_CONFIRMED pkt=");
    has(
        r[4],
        "DROP/NO_PENDING ev= | slots=0 q=0 contacts=0 rej=0 nc=0 phr=0",
    );
    has(r[5], "DROP/NO_PENDING ev= cb=0");
    assert_eq!(TOFU_PENDING, "TOFU_PENDING");
    assert_eq!(TOFU_QUEUE_REFUSED, "TOFU_QUEUE_REFUSED");
    let r = results_of(&doc, "st09_queue_full_refused");
    has(
        r[17],
        "DROP/TOFU_UNCONFIRMED ev=TOFU_QUEUE_REFUSED | slots=111111111 q=8",
    );
    has(r[18], "ok | slots=111111111 q=0");
}

// ------------------------------------------------------------------------------ the window (N1)

fn reply_of(kind: &str, delay: u64) -> Option<(WindowReply, u64)> {
    match kind {
        "true" => Some((WindowReply::Returned(true), delay)),
        "false" | "int1" | "str" | "none" | "list" => Some((WindowReply::Returned(false), delay)),
        "raise" => Some((WindowReply::Raised, delay)),
        "hang" => None,
        other => panic!("unknown kind {other}"),
    }
}

#[test]
fn window_timeout_as_python() {
    let doc = reference();
    let cases = doc.get("window").arr();
    assert_eq!(cases.len(), 10);
    for c in cases {
        let kind = c.get("kind").str();
        let delay = u64::try_from(c.get("delay_ms").num()).unwrap();
        let timeout = u64::try_from(c.get("timeout_ms").num()).unwrap();
        let got = confirm_with_timeout(reply_of(kind, delay), timeout);
        assert_eq!(
            got.to_string(),
            c.get("res").str(),
            "{kind} {delay} {timeout}"
        );
    }
    // the exception of the function: a refusal (Python `except Exception`)
    assert!(!confirm_with_timeout(
        Some((WindowReply::Raised, 0)),
        TOFU_TIMEOUT_MS
    ));
}

#[test]
fn window_boundary_is_strict() {
    let at = |ms| Some((WindowReply::Returned(true), ms));
    assert!(confirm_with_timeout(at(59_999), TOFU_TIMEOUT_MS));
    assert!(
        !confirm_with_timeout(at(60_000), TOFU_TIMEOUT_MS),
        "the wait is over at the limit"
    );
    assert!(!confirm_with_timeout(at(60_001), TOFU_TIMEOUT_MS));
    assert!(confirm_with_timeout(at(0), TOFU_TIMEOUT_MS));
    assert!(!confirm_with_timeout(None, TOFU_TIMEOUT_MS));
    assert!(!confirm_with_timeout(
        Some((WindowReply::Returned(false), 0)),
        TOFU_TIMEOUT_MS
    ));
    assert!(!confirm_with_timeout(at(0), 0));
}

#[test]
fn sync_confirm_as_python() {
    let doc = reference();
    let env = env(&doc);
    let ik = env.bobs[&1];
    let cases = doc.get("sync").arr();
    assert_eq!(cases.len(), 6);
    for c in cases {
        let kind = c.get("kind").str();
        let timeout = u64::try_from(c.get("timeout_ms").num()).unwrap();
        let seen = std::cell::RefCell::new(String::new());
        let f = |_: &Ik, sn: &str| {
            seen.borrow_mut().push_str(sn);
            reply_of(kind, 0)
        };
        let own: Option<&[u8]> = c.get("own").flag().then_some(&env.own[..]);
        let got = tofu_confirm_sync(c.get("has_fn").flag().then_some(f), own, &ik, timeout);
        let got = format!("{got} sn={}", seen.borrow());
        assert_eq!(got, c.get("res").str(), "{kind}");
    }
    // an own IK that is not 32 bytes: a refusal, the function is not called (Python cannot build
    // such a Link: its constructor refuses the length)
    let called = std::cell::Cell::new(false);
    let f = |_: &Ik, _: &str| {
        called.set(true);
        Some((WindowReply::Returned(true), 0))
    };
    assert!(!tofu_confirm_sync(
        Some(f),
        Some(&env.own[..31]),
        &ik,
        TOFU_TIMEOUT_MS
    ));
    assert!(!called.get());
}
