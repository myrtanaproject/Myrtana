//! Task 222, step 5.3: the receipt of DATA_ENVELOPE (`myrtana_proto::receive`) against the Python
//! reference (`protocol_a.py` of format 2: `check_envelope`, `receive_envelope`).
//!
//! `tests/data/proto_222/py_ref_222.json` (made by `gen_proto_222.py` from the real `ProtocolA`
//! over a real `KeyStore`, real Ed25519, HPKE and epoch AEAD, synthetic data only) holds 23
//! scenarios. Every scenario is independent (its own sender, its own node IK, its own store). A
//! step has the input envelope (hex), the clock, the operations done on the store before the call
//! (the pre-key put, the DEPRECATED mark, the floor, `err_throttle`, a raw SQL statement of the
//! tamper scenarios) and the Python result: action, reason, plaintext, the ACK bytes, whether the
//! packet is returned, the security events, and the state of the database for the sender.
//!
//! The test replays every scenario on a fresh temporary Rust store with [`Receiver`] and compares
//! every field, the ACK byte for byte (Ed25519 is deterministic: the same seed, the same bytes).
//! Below the replay: a positive and a negative test for every outcome, with the values written
//! in the test itself. The state is read by SQL (the same statements as in the generator).
//!
//! There is no known difference of the Rust crate from Python in these scenarios: [`known_diff`] is
//! an empty hook (a documented difference would be listed there and pinned by its own test).

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_crypto::ed25519;
use myrtana_proto::incoming::{Action, Reason};
use myrtana_proto::receive::{
    Decision, MESSAGE_STORE_FAILED, MSG_ID_TTL_MS, ReceiveError, Receiver, STORE_INTEGRITY_EPOCH,
    STORE_INTEGRITY_PREKEYS,
};
use myrtana_store::__create_keystore_with_kek;
use myrtana_store::mac::PrekeyStatus;
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, with_write_transaction,
};
use myrtana_wire::{CheckError, Ed25519Verifier, Ik, Sig, SignatureReason, verify_ack_bundle};

const REF: &str = include_str!("data/proto_222/py_ref_222.json");

const ST0: i64 = 1_794_700_000_000;
const W: i64 = 604_800_000;
const D: i64 = 300_000;
const THR: i64 = 600_000;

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

// ------------------------------------------------------------------------------ test helpers

const SALT: [u8; SALT_LEN] = [9; SALT_LEN];

/// A temporary directory removed on drop (copied from the store tests, not imported).
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-proto-t222-{tag}-{}-{nanos}",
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

type BoxSigner = Box<dyn FnMut(&[u8]) -> Option<Sig>>;

fn signer_of(seed: [u8; 32]) -> BoxSigner {
    Box::new(move |m: &[u8]| Some(ed25519::sign(&Key32::from_array(seed), m)))
}

/// The state of the database for the sender (the same statements as `Scn.snapshot`).
#[derive(Debug, Clone, PartialEq)]
struct Snap {
    epoch_keys: Vec<String>,
    prekeys: Vec<String>,
    msg_id_cache: i64,
    time_floor: Option<i64>,
    time_floor_own: Option<i64>,
    err_throttle: Option<i64>,
    messages: i64,
}

/// Runs `sql` and maps every row with the closure `|r| -> String` (the row type is the
/// connection's own, so no `rusqlite` dependency is needed in `Cargo.toml`).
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

fn q_opt(store: &WriteStore, sql: &str) -> Option<i64> {
    let conn = store.__connection();
    let mut st = conn.prepare(sql).unwrap();
    st.query_map([], |r| r.get::<_, i64>(0))
        .unwrap()
        .map(Result::unwrap)
        .next()
}

fn q_count(store: &WriteStore, sql: &str) -> i64 {
    q_opt(store, sql).expect("a COUNT row")
}

fn snapshot(store: &WriteStore, contact: &Ik, own: &Ik) -> Snap {
    let a = format!("X'{}'", hex(contact));
    let b = format!("X'{}'", hex(own));
    Snap {
        epoch_keys: q_strings!(
            store,
            &format!(
                "SELECT epoch_id, last_msg_index, ver FROM epoch_keys WHERE contact_id = {a} ORDER BY epoch_id"
            ),
            |r| {
                let e: Vec<u8> = r.get(0).unwrap();
                format!(
                    "{}:{}:{}",
                    hex(&e),
                    r.get::<_, i64>(1).unwrap(),
                    r.get::<_, i64>(2).unwrap()
                )
            },
        ),
        prekeys: q_strings!(
            store,
            &format!(
                "SELECT key_id, status, used_at_ms, deprecated_at_ms, ver FROM prekeys WHERE contact_id = {a} ORDER BY key_id"
            ),
            |r| {
                let k: Vec<u8> = r.get(0).unwrap();
                let dash = |v: Option<i64>| v.map_or("-".to_owned(), |x| x.to_string());
                format!(
                    "{}:{}:{}:{}:{}",
                    hex(&k),
                    r.get::<_, String>(1).unwrap(),
                    dash(r.get(2).unwrap()),
                    dash(r.get(3).unwrap()),
                    r.get::<_, i64>(4).unwrap()
                )
            },
        ),
        msg_id_cache: q_count(
            store,
            &format!("SELECT COUNT(*) FROM msg_id_cache WHERE ik_s = {a}"),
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
        messages: q_count(
            store,
            &format!("SELECT COUNT(*) FROM messages WHERE contact_ik = {a}"),
        ),
    }
}

fn snap_from_json(j: &Json) -> Snap {
    Snap {
        epoch_keys: j
            .get("epoch_keys")
            .arr()
            .iter()
            .map(|x| x.str().to_owned())
            .collect(),
        prekeys: j
            .get("prekeys")
            .arr()
            .iter()
            .map(|x| x.str().to_owned())
            .collect(),
        msg_id_cache: j.get("msg_id_cache").num(),
        time_floor: j.get("time_floor").opt_num(),
        time_floor_own: j.get("time_floor_own").opt_num(),
        err_throttle: j.get("err_throttle").opt_num(),
        messages: j.get("messages").num(),
    }
}

/// What a step returned, in the form of the reference.
#[derive(Debug, Clone, PartialEq)]
struct Out {
    action: String,
    reason: String,
    plaintext: Option<Vec<u8>>,
    ack: Option<Vec<u8>>,
    packet: bool,
    events: Vec<String>,
}

impl Out {
    fn of(d: &Decision) -> Out {
        Out {
            action: d.action.code().to_owned(),
            reason: d.reason.code().to_owned(),
            plaintext: d.plaintext.as_ref().map(|p| p.to_vec()),
            ack: d.ack.clone(),
            packet: d.packet.is_some(),
            events: d.events.iter().map(|e| (*e).to_owned()).collect(),
        }
    }

    fn from_json(j: &Json) -> Out {
        Out {
            action: j.get("action").str().to_owned(),
            reason: j.get("reason").str().to_owned(),
            plaintext: j.get("plaintext").opt_hex(),
            ack: j.get("ack").opt_hex(),
            packet: j.get("packet").flag(),
            events: j
                .get("events")
                .arr()
                .iter()
                .map(|e| e.str().to_owned())
                .collect(),
        }
    }
}

fn apply_op(store: &mut WriteStore, op: &Json) {
    let kind = op.get("op").str();
    if kind == "sql" {
        store
            .__connection()
            .execute_batch(op.get("sql").str())
            .unwrap();
        return;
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
        "used" => tx
            .mark_prekey_used(
                &op.get("contact").arr32(),
                &op.get("key_id").hex().try_into().unwrap(),
                op.get("now_ms").num(),
            )
            .map(|_| ()),
        "epoch_put" => tx.epoch_put(
            &op.get("contact").arr32(),
            &op.get("epoch_id").hex().try_into().unwrap(),
            &Key32::from_array(op.get("ck").arr32()),
            op.get("last").num(),
            op.get("now_ms").num(),
        ),
        "floor" => tx.floor_advance(&op.get("ik").arr32(), op.get("ms").num()),
        "throttle" => tx.err_throttle_put(&op.get("ik").arr32(), op.get("ms").num()),
        other => panic!("unknown op {other}"),
    })
    .unwrap();
}

/// The result of the Rust replay of one scenario: for every step the output and the state
/// before (after the ops) and after the call.
struct Run {
    name: String,
    scenario: Json,
    contact: Ik,
    own: Ik,
    outs: Vec<Out>,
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
        let own_seed = scenario.get("own_seed").arr32();
        let own: Ik = scenario.get("own_ik").arr32();
        let contact: Ik = scenario.get("contact_ik").arr32();
        assert_eq!(
            ed25519::public_from_seed(&Key32::from_array(own_seed)),
            own,
            "own_ik is the public key of own_seed"
        );
        let signer = scenario.get("signer").flag().then(|| signer_of(own_seed));
        let mut rx = Receiver::new(own, TestVerifier, signer);
        let (mut outs, mut pre, mut post) = (Vec::new(), Vec::new(), Vec::new());
        for step in scenario.get("steps").arr() {
            for op in step.get("ops").arr() {
                apply_op(&mut store, op);
            }
            pre.push(snapshot(&store, &contact, &own));
            let data = step.get("data").hex();
            let st = u64::try_from(step.get("system_time").num()).unwrap();
            let d = match step.get("fn").str() {
                "receive" => rx.receive_envelope(&mut store, &data, st),
                "check" => rx.check_envelope(&mut store, &data, st),
                other => panic!("unknown fn {other}"),
            }
            .unwrap_or_else(|e| panic!("{name} / {}: {e}", step.get("label").str()));
            outs.push(Out::of(&d));
            post.push(snapshot(&store, &contact, &own));
        }
        Run {
            name: name.to_owned(),
            scenario,
            contact,
            own,
            outs,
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

    /// Every field of every step against the reference; the differences are the text lines.
    fn mismatches(&self) -> Vec<String> {
        let mut bad = Vec::new();
        for (i, step) in self.scenario.get("steps").arr().iter().enumerate() {
            let label = step.get("label").str();
            let want = Out::from_json(step);
            let want_state = snap_from_json(step.get("state"));
            let mut want = want;
            let mut want_state = want_state;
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
/// is pinned to. Empty: all 83 steps are equal to the Python result.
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
    py_accept_new_epoch_and_chain => "accept_new_epoch_and_chain",
    py_skip_forward_5_after_1 => "skip_forward_5_after_1",
    py_bad_mac_new_epoch => "bad_mac_new_epoch",
    py_bad_mac_known_epoch => "bad_mac_known_epoch",
    py_hpke_foreign_enc => "hpke_foreign_enc",
    py_init_index => "init_index",
    py_key_lost_no_prekey => "key_lost_no_prekey",
    py_key_lost_used => "key_lost_used",
    py_deprecated_in_period => "deprecated_in_period",
    py_deprecated_out_of_period => "deprecated_out_of_period",
    py_known_epoch_without_row => "known_epoch_without_row",
    py_window_and_checks => "window_and_checks",
    py_floor_and_preset_throttle => "floor_and_preset_throttle",
    py_preset_throttle => "preset_throttle",
    py_msg_id_ttl => "msg_id_ttl",
    py_message_store_refusals => "message_store_refusals",
    py_tamper_prekey_status => "tamper_prekey_status",
    py_tamper_prekey_mark => "tamper_prekey_mark",
    py_tamper_prekey_blob => "tamper_prekey_blob",
    py_tamper_epoch_row => "tamper_epoch_row",
    py_tamper_epoch_deleted => "tamper_epoch_deleted",
    py_no_ack_signer => "no_ack_signer",
    py_check_envelope => "check_envelope",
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
    assert_eq!(steps, 83);
    assert_eq!(doc.get("constants").get("W").num(), W);
    assert_eq!(doc.get("constants").get("D").num(), D);
    assert_eq!(
        doc.get("constants").get("MSG_ID_TTL").num(),
        MSG_ID_TTL_MS as i64
    );
    assert_eq!(doc.get("constants").get("ERR_THROTTLE").num(), THR);
    assert_eq!(doc.get("constants").get("ST0").num(), ST0);
}

// ------------------------------------------------------------------------------ explicit tests

/// `a` and `b` are the same state except the floor of the sender (it moves with every authentic
/// packet, also for a refused one).
fn same_but_floor(a: &Snap, b: &Snap) -> bool {
    let mut x = a.clone();
    x.time_floor = b.time_floor;
    &x == b
}

fn is(o: &Out, action: Action, reason: Reason) {
    assert_eq!(
        (o.action.as_str(), o.reason.as_str()),
        (action.code(), reason.code()),
        "{o:?}"
    );
}

/// The ACK of a decision: verified with the sender's key (the signature is the own IK's) and the
/// kind (0 NEW, 1 DUPLICATE) and msg_id read back.
fn ack_kind(run: &Run, prefix: &str) -> u8 {
    let o = run.out(prefix);
    let ack = o.ack.as_ref().expect("an ACK");
    assert_eq!(ack.len(), 116, "ACK_BUNDLE without a block is 116 bytes");
    let a = verify_ack_bundle(&TestVerifier, ack, &run.contact).expect("the ACK verifies");
    assert_eq!(a.ik_b, run.own, "the ACK is signed by the own IK");
    a.ack_kind
}

fn step_msg_id(run: &Run, prefix: &str) -> Vec<u8> {
    // The envelope header: msg_id at 2 + 32 + 16 + 2 = 52..68.
    run.scenario.get("steps").arr()[run.i(prefix)]
        .get("data")
        .hex()[52..68]
        .to_vec()
}

#[test]
fn accept_new_epoch_positive() {
    let r = Run::new("accept_new_epoch_and_chain");
    let o = r.out("init msg 1");
    is(o, Action::Accept, Reason::Ok);
    assert_eq!(o.plaintext.as_deref(), Some(&b"hello"[..]));
    assert!(o.packet && o.events.is_empty());
    assert_eq!(ack_kind(&r, "init msg 1"), 0, "ACK_KIND_NEW");
    assert_eq!(
        step_msg_id(&r, "init msg 1"),
        {
            let a = verify_ack_bundle(&TestVerifier, o.ack.as_ref().unwrap(), &r.contact).unwrap();
            a.msg_id.to_vec()
        },
        "the ACK carries the msg_id of the envelope"
    );
    let s = r.post("init msg 1");
    assert_eq!(s.epoch_keys.len(), 1);
    assert!(s.epoch_keys[0].ends_with(":1:1"), "last_msg_index 1, ver 1");
    assert_eq!(s.prekeys.len(), 1);
    assert!(
        s.prekeys[0].contains(&format!(":USED:{ST0}:-:2")),
        "the pre-key is USED at the time of receipt: {:?}",
        s.prekeys
    );
    assert_eq!((s.msg_id_cache, s.messages), (1, 1));
    assert_eq!(s.time_floor, Some(ST0));
    assert_eq!(
        s.time_floor_own,
        Some(ST0),
        "the own clock goes to the own IK"
    );
    assert_eq!(s.err_throttle, None);
}

#[test]
fn accept_reads_back_through_the_store_api() {
    let mut r = Run::new("accept_new_epoch_and_chain");
    // Steps up to "msg 50": the epoch row holds last_msg_index 50, the msg_id of the first
    // envelope is cached with the TTL base of the receipt time.
    let (c, mid) = (r.contact, step_msg_id(&r, "init msg 1"));
    let epoch_id: [u8; 16] = {
        let rows = &r.post("init msg 1").epoch_keys[0];
        unhex(rows.split(':').next().unwrap()).try_into().unwrap()
    };
    let key_id = [0u8, 0, 0, 1];
    let (last, base, meta) = with_write_transaction(&mut r.store, |tx| {
        let (_ck, last) = tx.epoch_get(&c, &epoch_id)?;
        let base = tx.msg_id_ttl_base(&c, &mid.clone().try_into().unwrap())?;
        let meta = tx.get_prekey_meta(&c, &key_id)?;
        Ok((last, base, meta))
    })
    .unwrap();
    assert_eq!(last, 50);
    assert_eq!(base, Some(ST0));
    assert_eq!(meta, (PrekeyStatus::Used, None));
}

#[test]
fn accept_negative_damaged_body_stores_nothing() {
    let r = Run::new("bad_mac_new_epoch");
    let o = r.out("init with a damaged AEAD body");
    is(o, Action::Drop, Reason::BadMac);
    assert!(o.plaintext.is_none() && o.ack.is_none() && !o.packet && o.events.is_empty());
    let s = r.post("init with a damaged AEAD body");
    assert!(s.epoch_keys.is_empty());
    assert_eq!((s.msg_id_cache, s.messages), (0, 0));
    assert!(s.prekeys[0].contains(":ACTIVE:-:-:1"), "{:?}", s.prekeys);
}

#[test]
fn duplicate_msg_id_positive_and_no_double_write() {
    let r = Run::new("accept_new_epoch_and_chain");
    let o = r.out("repeat of the same envelope");
    is(o, Action::ReplyAck, Reason::DuplicateMsgId);
    assert!(o.packet && o.plaintext.is_none() && o.events.is_empty());
    assert_eq!(
        ack_kind(&r, "repeat of the same envelope"),
        1,
        "ACK_KIND_DUPLICATE"
    );
    // Nothing written: the whole state is the state before the call, but the floor of the sender.
    let (pre, post) = (
        r.pre("repeat of the same envelope"),
        r.post("repeat of the same envelope"),
    );
    assert_eq!(pre, post);
    assert_eq!((post.msg_id_cache, post.messages), (1, 1));
    assert_eq!(post.epoch_keys.len(), 1);
    // The second repeat of the second message: the same.
    let o = r.out("msg 2 repeated");
    is(o, Action::ReplyAck, Reason::DuplicateMsgId);
    assert_eq!(ack_kind(&r, "msg 2 repeated"), 1);
    assert_eq!(r.post("msg 2 repeated").msg_id_cache, 2);
    assert_eq!(r.post("msg 2 repeated").messages, 2);
}

#[test]
fn duplicate_msg_id_negative_another_id_is_not_a_duplicate() {
    let r = Run::new("accept_new_epoch_and_chain");
    let o = r.out("msg 2 with another msg_id");
    is(o, Action::Drop, Reason::StaleIndex);
    assert!(o.ack.is_none() && o.plaintext.is_none() && !o.packet);
    assert_ne!(
        step_msg_id(&r, "msg 2 with another msg_id"),
        step_msg_id(&r, "msg 2"),
        "a different msg_id (the generator's check)"
    );
    assert!(same_but_floor(
        r.pre("msg 2 with another msg_id"),
        r.post("msg 2 with another msg_id")
    ));
}

#[test]
fn duplicate_msg_id_cache_wins_over_the_index() {
    // `msg 2 repeated` has index 2 <= last 2 (STALE_INDEX), but the msg_id cache is first (11.4).
    let r = Run::new("accept_new_epoch_and_chain");
    is(
        r.out("msg 2 repeated"),
        Action::ReplyAck,
        Reason::DuplicateMsgId,
    );
}

#[test]
fn stale_index_and_skip_forward() {
    let r = Run::new("accept_new_epoch_and_chain");
    is(r.out("msg 5 skip forward"), Action::Accept, Reason::Ok);
    assert_eq!(
        r.out("msg 5 skip forward").plaintext.as_deref(),
        Some(&b"fifth"[..])
    );
    assert!(r.post("msg 5 skip forward").epoch_keys[0].ends_with(":5:3"));
    is(r.out("msg 3 after 5"), Action::Drop, Reason::StaleIndex);
    is(r.out("msg 5 again"), Action::Drop, Reason::StaleIndex);
    assert!(same_but_floor(
        r.pre("msg 3 after 5"),
        r.post("msg 3 after 5")
    ));
    assert!(same_but_floor(r.pre("msg 5 again"), r.post("msg 5 again")));
    is(r.out("msg 50"), Action::Accept, Reason::Ok);
    let r = Run::new("skip_forward_5_after_1");
    is(r.out("msg 5"), Action::Accept, Reason::Ok);
    assert_eq!(r.out("msg 5").plaintext.as_deref(), Some(&b"five"[..]));
    assert!(r.post("msg 5").epoch_keys[0].ends_with(":5:2"));
    is(r.out("msg 6"), Action::Accept, Reason::Ok);
    assert_eq!(r.out("msg 6").plaintext.as_deref(), Some(&b"six"[..]));
}

#[test]
fn bad_mac_new_epoch_changes_only_the_own_floor() {
    let r = Run::new("bad_mac_new_epoch");
    let label = "init with a damaged AEAD body";
    is(r.out(label), Action::Drop, Reason::BadMac);
    let (pre, post) = (r.pre(label), r.post(label));
    assert_eq!(pre.time_floor_own, None);
    assert_eq!(
        post.time_floor_own,
        Some(ST0),
        "the floor of the own IK is written"
    );
    assert_eq!(
        post.time_floor,
        Some(ST0),
        "the floor of the sender after the signature"
    );
    let mut p = post.clone();
    p.time_floor_own = None;
    p.time_floor = pre.time_floor;
    assert_eq!(&p, pre, "nothing else changes");
    // The state is not burned: the good envelope after it is accepted.
    is(r.out("the good init after it"), Action::Accept, Reason::Ok);
    assert_eq!(
        r.out("the good init after it").plaintext.as_deref(),
        Some(&b"ok"[..])
    );
}

#[test]
fn bad_mac_known_epoch_changes_nothing() {
    let r = Run::new("bad_mac_known_epoch");
    let label = "msg 2 with a damaged body";
    is(r.out(label), Action::Drop, Reason::BadMac);
    let (pre, post) = (r.pre(label), r.post(label));
    let mut p = post.clone();
    p.time_floor = pre.time_floor; // the floor of the sender moves with every authentic packet
    assert_eq!(&p, pre);
    assert_eq!(post.epoch_keys, pre.epoch_keys);
    assert!(r.out(label).ack.is_none() && r.out(label).plaintext.is_none());
    is(r.out("the good msg 2"), Action::Accept, Reason::Ok);
    assert_eq!(
        r.out("the good msg 2").plaintext.as_deref(),
        Some(&b"two"[..])
    );
}

#[test]
fn hpke_foreign_enc_and_invalid_enc_are_bad_mac() {
    let r = Run::new("hpke_foreign_enc");
    for label in ["init with a foreign enc", "init with enc of 32 zero bytes"] {
        is(r.out(label), Action::Drop, Reason::BadMac);
        let post = r.post(label);
        assert!(post.epoch_keys.is_empty());
        assert!(
            post.prekeys[0].contains(":ACTIVE:-:-:1"),
            "{:?}",
            post.prekeys
        );
        assert_eq!((post.msg_id_cache, post.messages), (0, 0));
    }
    is(r.out("the good init"), Action::Accept, Reason::Ok);
}

#[test]
fn init_index_and_index_checks() {
    let r = Run::new("init_index");
    is(r.out("init with index 2"), Action::Drop, Reason::InitIndex);
    assert_eq!(
        r.post("init with index 2").time_floor_own,
        None,
        "dropped before the own clock"
    );
    is(
        r.out("init with index 0"),
        Action::Drop,
        Reason::EpochIndexZero,
    );
    is(
        r.out("init with index 51"),
        Action::ReplyEpochExceeded,
        Reason::EpochExceeded,
    );
    assert!(r.out("init with index 51").packet);
    is(
        r.out("init with index 1 after all"),
        Action::Accept,
        Reason::Ok,
    );
    // Negative: the refused ones left the pre-key ACTIVE.
    assert!(r.post("init with index 51").prekeys[0].contains(":ACTIVE:-:-:1"));
}

#[test]
fn duplicate_init_positive_and_negative() {
    let r = Run::new("accept_new_epoch_and_chain");
    let label = "init again, same epoch_id";
    is(r.out(label), Action::Drop, Reason::DuplicateInit);
    assert!(!r.out(label).packet && r.out(label).ack.is_none());
    assert_eq!(r.pre(label).epoch_keys, r.post(label).epoch_keys);
    assert_eq!(r.pre(label).prekeys, r.post(label).prekeys);
    // Negative: the first init of that epoch_id was accepted, not a duplicate.
    is(r.out("init msg 1"), Action::Accept, Reason::Ok);
}

#[test]
fn key_lost_without_a_prekey_and_the_throttle() {
    let r = Run::new("key_lost_no_prekey");
    let o = r.out("init without a pre-key");
    is(o, Action::ReplyKeyLost, Reason::KeyLost);
    assert!(o.packet && o.ack.is_none() && o.plaintext.is_none());
    assert_eq!(r.post("init without a pre-key").err_throttle, Some(ST0));
    // Within 10 minutes: dropped, the moment is not rewritten.
    is(
        r.out("repeat within 10 minutes"),
        Action::Drop,
        Reason::ErrThrottled,
    );
    assert!(!r.out("repeat within 10 minutes").packet);
    assert_eq!(r.post("repeat within 10 minutes").err_throttle, Some(ST0));
    // Exactly 10 minutes: allowed again (`now < last + 10 min` is the refusal).
    is(
        r.out("at exactly 10 minutes"),
        Action::ReplyKeyLost,
        Reason::KeyLost,
    );
    assert_eq!(
        r.post("at exactly 10 minutes").err_throttle,
        Some(ST0 + THR)
    );
    // The pre-key appears: accepted (the throttle does not block the accept).
    is(r.out("the pre-key appears"), Action::Accept, Reason::Ok);
    assert_eq!(r.post("the pre-key appears").err_throttle, Some(ST0 + THR));
}

#[test]
fn key_lost_with_a_used_prekey() {
    let r = Run::new("key_lost_used");
    is(r.out("init: ACCEPT"), Action::Accept, Reason::Ok);
    let o = r.out("a new epoch with the same pre-key");
    is(o, Action::ReplyKeyLost, Reason::KeyLost);
    let post = r.post("a new epoch with the same pre-key");
    assert_eq!(post.epoch_keys.len(), 1, "no epoch for the refused init");
    assert_eq!(post.err_throttle, Some(ST0 + 5));
    assert_eq!(post.messages, 1);
    is(r.out("again"), Action::Drop, Reason::ErrThrottled);
}

#[test]
fn key_lost_deprecated_period_is_inclusive() {
    let r = Run::new("deprecated_in_period");
    let o = r.out("init at the last ms of the period");
    is(o, Action::Accept, Reason::Ok);
    assert!(
        r.post("init at the last ms of the period").prekeys[0].contains(&format!(
            ":USED:{}:{}:3",
            ST0 + MSG_ID_TTL_MS as i64,
            ST0
        ))
    );
    let r = Run::new("deprecated_out_of_period");
    let o = r.out("init 1 ms after the period");
    is(o, Action::ReplyKeyLost, Reason::KeyLost);
    let post = r.post("init 1 ms after the period");
    assert!(
        post.prekeys[0].contains(":DEPRECATED:-:"),
        "{:?}",
        post.prekeys
    );
    assert!(post.epoch_keys.is_empty());
    assert_eq!(post.err_throttle, Some(ST0 + MSG_ID_TTL_MS as i64 + 1));
}

#[test]
fn known_epoch_without_a_row_does_not_spend_the_window() {
    let r = Run::new("known_epoch_without_row");
    for label in ["msg 2 of an unknown epoch", "again: still"] {
        let o = r.out(label);
        is(o, Action::ReplyKeyLost, Reason::KeyLost);
        assert!(o.packet);
        assert_eq!(
            r.post(label).err_throttle,
            None,
            "no err_throttle for a non-init envelope"
        );
    }
    // The init KEY_LOST does write it, and the non-init one after it is still a KEY_LOST reply.
    is(
        r.out("init without a pre-key"),
        Action::ReplyKeyLost,
        Reason::KeyLost,
    );
    assert_eq!(r.post("init without a pre-key").err_throttle, Some(ST0 + 2));
    is(
        r.out("msg 2 of the unknown epoch after it"),
        Action::ReplyKeyLost,
        Reason::KeyLost,
    );
    assert_eq!(
        r.post("msg 2 of the unknown epoch after it").err_throttle,
        Some(ST0 + 2),
        "not rewritten, not throttled"
    );
}

#[test]
fn window_and_index_outcomes() {
    let r = Run::new("window_and_checks");
    is(
        r.out("expired by 1 ms"),
        Action::ReplyExpired,
        Reason::Expired,
    );
    assert!(r.out("expired by 1 ms").packet);
    assert_eq!(r.post("expired by 1 ms").err_throttle, Some(ST0));
    is(r.out("expired again"), Action::Drop, Reason::ErrThrottled);
    is(r.out("future by 1 ms"), Action::Drop, Reason::Future);
    // Negative: the bounds are inclusive.
    is(
        r.out("future bound inclusive"),
        Action::ReplyKeyLost,
        Reason::KeyLost,
    );
    is(
        r.out("lower bound inclusive"),
        Action::ReplyKeyLost,
        Reason::KeyLost,
    );
    is(r.out("index 0:"), Action::Drop, Reason::EpochIndexZero);
    is(
        r.out("index 0 and expired"),
        Action::Drop,
        Reason::EpochIndexZero,
    );
    is(
        r.out("index 51"),
        Action::ReplyEpochExceeded,
        Reason::EpochExceeded,
    );
    assert!(r.out("index 51").packet);
    // The refusals before the signature check do not move the floor of the sender.
    assert_eq!(
        r.pre("future by 1 ms").time_floor,
        r.post("future by 1 ms").time_floor
    );
}

#[test]
fn bad_signature_and_malformed_write_nothing() {
    let r = Run::new("window_and_checks");
    for label in ["bad signature", "malformed", "signed by another key"] {
        let (pre, post) = (r.pre(label), r.post(label));
        assert_eq!(pre, post, "{label}: the state is not changed");
        assert!(!r.out(label).packet && r.out(label).events.is_empty());
    }
    is(r.out("bad signature"), Action::Drop, Reason::BadSignature);
    is(r.out("malformed"), Action::Drop, Reason::Malformed);
    is(
        r.out("signed by another key"),
        Action::Drop,
        Reason::BadSignature,
    );
}

#[test]
fn floor_makes_the_window_shorter_and_preset_throttle_blocks() {
    let r = Run::new("floor_and_preset_throttle");
    is(
        r.out("expired by the floor:"),
        Action::ReplyExpired,
        Reason::Expired,
    );
    is(
        r.out("expired by the floor again"),
        Action::Drop,
        Reason::ErrThrottled,
    );
    let r = Run::new("preset_throttle");
    is(
        r.out("init without a pre-key, throttle preset"),
        Action::Drop,
        Reason::ErrThrottled,
    );
    assert_eq!(
        r.post("init without a pre-key, throttle preset")
            .err_throttle,
        Some(ST0)
    );
    is(
        r.out("after 10 minutes"),
        Action::ReplyKeyLost,
        Reason::KeyLost,
    );
}

#[test]
fn msg_id_ttl_boundary() {
    let r = Run::new("msg_id_ttl");
    let ttl = MSG_ID_TTL_MS as i64;
    let o = r.out("msg X again at the last ms");
    is(o, Action::ReplyAck, Reason::DuplicateMsgId);
    assert_eq!(ack_kind(&r, "msg X again at the last ms"), 1);
    assert_eq!(
        r.post("msg X again at the last ms").time_floor,
        Some(ST0 + ttl)
    );
    // One ms later the record is expired: the envelope is received again; the message row of the
    // same (contact, msg_id) exists, so the chat store refuses it and the event is the only trace.
    let o = r.out("msg X again 1 ms later");
    is(o, Action::Accept, Reason::Ok);
    assert_eq!(o.plaintext.as_deref(), Some(&b"after ttl"[..]));
    assert_eq!(o.events, [MESSAGE_STORE_FAILED]);
    assert_eq!(ack_kind(&r, "msg X again 1 ms later"), 0);
    let post = r.post("msg X again 1 ms later");
    assert_eq!((post.msg_id_cache, post.messages), (1, 1));
    assert!(post.epoch_keys[0].ends_with(":2:2"));
}

#[test]
fn message_store_refusals_keep_the_receipt() {
    let r = Run::new("message_store_refusals");
    for (label, text) in [
        ("not UTF-8", &b"\xff\xfe\xfd"[..]),
        ("empty text", &b""[..]),
        ("4097 bytes", &[b'a'; 4097][..]),
    ] {
        let o = r.out(label);
        is(o, Action::Accept, Reason::Ok);
        assert_eq!(
            o.plaintext.as_deref(),
            Some(text),
            "{label}: the plaintext is returned"
        );
        assert_eq!(o.events, [MESSAGE_STORE_FAILED], "{label}");
        assert_eq!(ack_kind(&r, label), 0, "{label}: the ACK is issued");
        let (pre, post) = (r.pre(label), r.post(label));
        assert_eq!(post.messages, pre.messages, "{label}: no chat row");
        assert_eq!(
            post.msg_id_cache,
            pre.msg_id_cache + 1,
            "{label}: the receipt is recorded"
        );
    }
    // Negative: 4096 bytes and a multi-byte text are stored without an event.
    for label in ["4096 bytes", "multi-byte UTF-8"] {
        let o = r.out(label);
        is(o, Action::Accept, Reason::Ok);
        assert!(o.events.is_empty(), "{label}");
        assert_eq!(r.post(label).messages, r.pre(label).messages + 1, "{label}");
    }
    assert_eq!(
        r.out("multi-byte UTF-8").plaintext.as_deref(),
        Some("Привет, мир".as_bytes())
    );
    assert_eq!(r.post("multi-byte UTF-8").messages, 2);
}

#[test]
fn tampered_rows_give_store_failed_with_the_code_of_the_table() {
    for (name, label, code) in [
        (
            "tamper_prekey_status",
            "status ACTIVE",
            STORE_INTEGRITY_PREKEYS,
        ),
        (
            "tamper_prekey_mark",
            "deprecated_at_ms moved",
            STORE_INTEGRITY_PREKEYS,
        ),
        (
            "tamper_prekey_blob",
            "the blob damaged",
            STORE_INTEGRITY_PREKEYS,
        ),
        (
            "tamper_epoch_row",
            "last_msg_index changed",
            STORE_INTEGRITY_EPOCH,
        ),
        (
            "tamper_epoch_row",
            "init of the same epoch_id",
            STORE_INTEGRITY_EPOCH,
        ),
        (
            "tamper_epoch_deleted",
            "the epoch row deleted",
            STORE_INTEGRITY_EPOCH,
        ),
        (
            "tamper_epoch_deleted",
            "init of a new epoch after",
            STORE_INTEGRITY_EPOCH,
        ),
    ] {
        let r = Run::new(name);
        let o = r.out(label);
        is(o, Action::Drop, Reason::StoreFailed);
        assert_eq!(o.events, [code], "{name} / {label}");
        assert!(
            o.plaintext.is_none() && o.ack.is_none() && !o.packet,
            "{name} / {label}"
        );
        assert_eq!(
            r.post(label).messages,
            r.pre(label).messages,
            "{name} / {label}"
        );
        assert_eq!(
            r.post(label).msg_id_cache,
            r.pre(label).msg_id_cache,
            "{name} / {label}"
        );
    }
    // Negative: the same scenarios before the tamper are plain accepts without events.
    let r = Run::new("tamper_epoch_row");
    let o = r.out("init");
    is(o, Action::Accept, Reason::Ok);
    assert!(o.events.is_empty());
}

#[test]
fn no_ack_signer_gives_no_ack() {
    let r = Run::new("no_ack_signer");
    let o = r.out("init: ACCEPT, no ACK");
    is(o, Action::Accept, Reason::Ok);
    assert!(o.ack.is_none() && o.plaintext.is_some());
    let o = r.out("repeat: REPLY_ACK, no ACK");
    is(o, Action::ReplyAck, Reason::DuplicateMsgId);
    assert!(o.ack.is_none() && o.packet);
    // Negative: with a signer the ACK is there and verifies.
    let r = Run::new("accept_new_epoch_and_chain");
    assert!(r.out("init msg 1").ack.is_some());
}

#[test]
fn check_envelope_outcomes_and_no_key_state_touched() {
    let r = Run::new("check_envelope");
    let o = r.out("ok: ACCEPT");
    is(o, Action::Accept, Reason::Ok);
    assert!(o.packet && o.plaintext.is_none() && o.ack.is_none());
    assert_eq!(
        r.post("ok: ACCEPT").time_floor,
        Some(ST0),
        "the floor is written after the signature"
    );
    is(
        r.out("index 51"),
        Action::ReplyEpochExceeded,
        Reason::EpochExceeded,
    );
    is(r.out("index 0"), Action::Drop, Reason::EpochIndexZero);
    is(r.out("expired:"), Action::ReplyExpired, Reason::Expired);
    is(r.out("expired again"), Action::Drop, Reason::ErrThrottled);
    is(r.out("future"), Action::Drop, Reason::Future);
    is(r.out("bad signature"), Action::Drop, Reason::BadSignature);
    is(r.out("malformed"), Action::Drop, Reason::Malformed);
    // Negative: a check never writes the epoch, the msg_id cache, the messages or the pre-key.
    let last = r.post("check does not touch");
    assert!(last.epoch_keys.is_empty());
    assert_eq!((last.msg_id_cache, last.messages), (0, 0));
    assert!(last.prekeys[0].contains(":ACTIVE:-:-:1"));
}

#[test]
fn time_above_2_pow_62_is_an_error_not_a_decision() {
    let r = Run::new("accept_new_epoch_and_chain");
    let data = r.scenario.get("steps").arr()[0].get("data").hex();
    let mut r = r;
    let own_seed = r.scenario.get("own_seed").arr32();
    let mut rx = Receiver::new(r.own, TestVerifier, Some(signer_of(own_seed)));
    let st = (1u64 << 62) + 1;
    let e = rx.receive_envelope(&mut r.store, &data, st).unwrap_err();
    assert!(matches!(e, ReceiveError::Time(_)), "{e:?}");
    let e = rx.check_envelope(&mut r.store, &data, st).unwrap_err();
    assert!(matches!(e, ReceiveError::Time(_)), "{e:?}");
}

#[test]
fn failing_ack_signer_rolls_the_receipt_back() {
    // The good init of "bad_mac_new_epoch" (step 1) on a fresh store whose signer always fails.
    let sc = scenario_json("bad_mac_new_epoch");
    let dir = TempDir::new("failsign");
    let path = dir.path("keys.sqlite");
    __create_keystore_with_kek(&path, &kek(), &SALT).unwrap();
    let mut store = open_w(&path);
    let steps = sc.get("steps").arr();
    for op in steps[0].get("ops").arr() {
        apply_op(&mut store, op);
    }
    let own: Ik = sc.get("own_ik").arr32();
    let contact: Ik = sc.get("contact_ik").arr32();
    let good = steps[1].get("data").hex();
    let st = u64::try_from(steps[1].get("system_time").num()).unwrap();
    let failing: BoxSigner = Box::new(|_m: &[u8]| None);
    let mut rx = Receiver::new(own, TestVerifier, Some(failing));
    let before = snapshot(&store, &contact, &own);
    let e = rx.receive_envelope(&mut store, &good, st).unwrap_err();
    assert!(matches!(e, ReceiveError::AckSigner), "{e:?}");
    let after = snapshot(&store, &contact, &own);
    assert!(after.epoch_keys.is_empty() && after.msg_id_cache == 0 && after.messages == 0);
    assert_eq!(after.prekeys, before.prekeys, "the pre-key is still ACTIVE");
    assert!(
        after.prekeys[0].contains(":ACTIVE:-:-:1"),
        "{:?}",
        after.prekeys
    );
    assert_eq!(
        after.time_floor_own, None,
        "the own floor went back with the transaction"
    );
    // Negative: the same envelope with a working signer is accepted.
    let mut rx = Receiver::new(
        own,
        TestVerifier,
        Some(signer_of(sc.get("own_seed").arr32())),
    );
    let d = rx.receive_envelope(&mut store, &good, st).unwrap();
    assert!(d.accepted() && d.ack.is_some());
}
