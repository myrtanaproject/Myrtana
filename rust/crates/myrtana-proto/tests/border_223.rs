//! Task 223, step 5.3 (border branches of `receive_envelope`) against the Python reference
//! (`protocol_a.py` of format 2: `check_envelope`, `receive_envelope`, `get_prekey_meta`,
//! `_PrekeyRowGoneError`, `LIBRARY_UNAVAILABLE`).
//!
//! `tests/data/proto_223/py_ref_223.json` (made by `gen_proto_223.py` from the real `ProtocolA`
//! over a real `KeyStore`, synthetic data only) holds scenarios in four groups:
//!
//! 1. DEPRECATED with a mark that is not a non-negative integer (raw SQL, the CHECK of the column
//!    switched off around the UPDATE for the negative value);
//! 2. a pre-key row that disappears (`_PrekeyRowGoneError`);
//! 3. an unavailable signature library (the test's own `Ed25519Verifier` answers
//!    `CheckError::Unavailable`);
//! 4. SQLite errors that are not a `RowMacError` (triggers that `RAISE`, a renamed column, a
//!    read-only connection, a transaction already open on the connection).
//!
//! Scenarios without `python_only` are replayed on a fresh Rust store step by step and compared
//! field by field (action, reason, plaintext, ACK, packet, events, state of the database). A
//! Python exception that leaves `receive_envelope` is compared to `Err(ReceiveError::Store(_))`.
//! The Python log record `LIBRARY_UNAVAILABLE` is compared to the Rust event of the same code.
//! Scenarios with `python_only` need a replaced store method (`get_prekey_meta`,
//! `mark_prekey_used`): the Rust store cannot be made to answer that way from outside, so they are
//! pinned by their own tests against the Rust result of the matching raw-SQL scenario.

use std::cell::Cell;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_crypto::ed25519;
use myrtana_proto::incoming::{Action, Reason};
use myrtana_proto::receive::{
    Decision, ERR_PREKEY_ROW_GONE, LIBRARY_UNAVAILABLE, MESSAGE_STORE_FAILED, ReceiveError,
    Receiver, STORE_INTEGRITY_PREKEYS,
};
use myrtana_store::__create_keystore_with_kek;
use myrtana_store::mac::PrekeyStatus;
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, with_write_transaction,
};
use myrtana_wire::{CheckError, Ed25519Verifier, Ik, Sig, SignatureReason};

const REF: &str = include_str!("data/proto_223/py_ref_223.json");

const ST0: i64 = 1_794_700_000_000;
const W: i64 = 604_800_000;
const D: i64 = 300_000;
const ST1: i64 = ST0 + 10;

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
            "myrtana-proto-t223-{tag}-{}-{nanos}",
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

/// The strict Ed25519 verifier over `myrtana-crypto` with a switch: while `down` is set it
/// answers `CheckError::Unavailable` (the signature library does not load).
#[derive(Clone)]
struct SwitchVerifier {
    down: Rc<Cell<bool>>,
}

impl Ed25519Verifier for SwitchVerifier {
    fn check_signature(&self, pk: &Ik, message: &[u8], sig: &Sig) -> Result<(), CheckError> {
        if self.down.get() {
            return Err(CheckError::Unavailable);
        }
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
                "SELECT key_id, status, used_at_ms, CASE WHEN deprecated_at_ms IS NULL THEN '-' ELSE CAST(deprecated_at_ms AS TEXT) END, ver FROM prekeys WHERE contact_id = {a} ORDER BY key_id"
            ),
            |r| {
                let k: Vec<u8> = r.get(0).unwrap();
                let dash = |v: Option<i64>| v.map_or("-".to_owned(), |x| x.to_string());
                // The mark is read as text: the substituted values are REAL or TEXT.
                format!(
                    "{}:{}:{}:{}:{}",
                    hex(&k),
                    r.get::<_, String>(1).unwrap(),
                    dash(r.get(2).unwrap()),
                    r.get::<_, String>(3).unwrap(),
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

    /// The Python result. The log record `WARNING:<CODE>` of the protocol logger is the Rust event
    /// `<CODE>` (the Rust module writes no log, it returns the code in `Decision::events`).
    fn from_json(j: &Json) -> Out {
        let mut events: Vec<String> = j
            .get("events")
            .arr()
            .iter()
            .map(|e| e.str().to_owned())
            .collect();
        for rec in j.get("log").arr() {
            let code = rec
                .str()
                .strip_prefix("WARNING:")
                .expect("only WARNING records are expected");
            events.push(code.to_owned());
        }
        Out {
            action: j.get("action").str().to_owned(),
            reason: j.get("reason").str().to_owned(),
            plaintext: j.get("plaintext").opt_hex(),
            ack: j.get("ack").opt_hex(),
            packet: j.get("packet").flag(),
            events,
        }
    }
}

fn exec(store: &WriteStore, sql: &str) {
    store.__connection().execute_batch(sql).unwrap();
}

fn apply_op(store: &mut WriteStore, op: &Json) {
    let kind = op.get("op").str();
    if kind == "sql" {
        return exec(store, op.get("sql").str());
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
        other => panic!("unknown op {other}"),
    })
    .unwrap();
}

fn scenario_json(name: &str) -> Json {
    reference()
        .get("scenarios")
        .arr()
        .iter()
        .find(|s| s.get("name").str() == name)
        .unwrap_or_else(|| panic!("no scenario {name} in the reference"))
        .clone()
}

/// The Rust replay of one scenario. `outs[i]` is `None` when the call returned `Err`; the text of
/// that error is in `errs[i]`.
struct Run {
    name: String,
    scenario: Json,
    outs: Vec<Option<Out>>,
    errs: Vec<Option<ReceiveError>>,
    post: Vec<Snap>,
    _dir: TempDir,
    _store: WriteStore,
}

impl Run {
    fn new(name: &str) -> Run {
        let scenario = scenario_json(name);
        assert!(
            !scenario.get("python_only").flag(),
            "{name} is python-only: it is not replayed"
        );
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
        let down = Rc::new(Cell::new(false));
        let mut rx = Receiver::new(
            own,
            SwitchVerifier { down: down.clone() },
            Some(signer_of(own_seed)),
        );
        let (mut outs, mut errs, mut post) = (Vec::new(), Vec::new(), Vec::new());
        for step in scenario.get("steps").arr() {
            for op in step.get("ops").arr() {
                apply_op(&mut store, op);
            }
            let mocks: Vec<&str> = step.get("mocks").arr().iter().map(Json::str).collect();
            for m in &mocks {
                assert_eq!(*m, "library_unavailable", "{name}: a mock Rust cannot do");
            }
            down.set(!mocks.is_empty());
            let data = step.get("data").hex();
            let st = u64::try_from(step.get("system_time").num()).unwrap();
            let res = match step.get("fn").str() {
                "receive" => rx.receive_envelope(&mut store, &data, st),
                "check" => rx.check_envelope(&mut store, &data, st),
                other => panic!("unknown fn {other}"),
            };
            down.set(false);
            match res {
                Ok(d) => {
                    outs.push(Some(Out::of(&d)));
                    errs.push(None);
                }
                Err(e) => {
                    outs.push(None);
                    errs.push(Some(e));
                }
            }
            post.push(snapshot(&store, &contact, &own));
        }
        Run {
            name: name.to_owned(),
            scenario,
            outs,
            errs,
            post,
            _dir: dir,
            _store: store,
        }
    }

    fn i(&self, prefix: &str) -> usize {
        let labels: Vec<&str> = self
            .scenario
            .get("steps")
            .arr()
            .iter()
            .map(|s| s.get("label").str())
            .collect();
        let hits: Vec<usize> = (0..labels.len())
            .filter(|&i| labels[i].starts_with(prefix))
            .collect();
        assert_eq!(hits.len(), 1, "{}: label prefix {prefix:?}", self.name);
        hits[0]
    }

    /// The `Ok` result of the step.
    fn out(&self, prefix: &str) -> &Out {
        let i = self.i(prefix);
        self.outs[i]
            .as_ref()
            .unwrap_or_else(|| panic!("{}: {prefix:?} returned {:?}", self.name, self.errs[i]))
    }

    fn post(&self, prefix: &str) -> &Snap {
        &self.post[self.i(prefix)]
    }

    /// Every field of every step against the reference; the differences are the text lines.
    fn mismatches(&self) -> Vec<String> {
        let mut bad = Vec::new();
        for (i, step) in self.scenario.get("steps").arr().iter().enumerate() {
            let label = step.get("label").str();
            let raised = match step.get("raised") {
                Json::Null => None,
                other => Some(other.str().to_owned()),
            };
            match (&raised, &self.outs[i], &self.errs[i]) {
                (None, Some(got), None) => {
                    let mut want = Out::from_json(step);
                    known_diff(&self.name, &mut want);
                    if *got != want {
                        bad.push(format!(
                            "{} / {label}: result\n  rust   {got:?}\n  python {want:?}",
                            self.name
                        ));
                    }
                }
                (Some(_), None, Some(ReceiveError::Store(_))) => {}
                (want, got, err) => bad.push(format!(
                    "{} / {label}: python raised {want:?}, rust {got:?} / {err:?}",
                    self.name
                )),
            }
            let want_state = snap_from_json(step.get("state"));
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

/// Task 224: no known differences remain. The branch for `sqlite_layout_column_renamed` (the
/// Python event `STORE_INTEGRITY_FAILED` was erased here) is removed: Rust gives the same event.
fn known_diff(scenario: &str, out: &mut Out) {
    let _ = (scenario, out);
}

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
        const REPLAYED: &[&str] = &[$($name),*];
    };
}

python_scenarios! {
    py_deprecated_mark_float => "deprecated_mark_float",
    py_deprecated_mark_negative => "deprecated_mark_negative",
    py_deprecated_mark_text => "deprecated_mark_text",
    py_deprecated_mark_over_int64 => "deprecated_mark_over_int64",
    py_deprecated_mark_other_integer => "deprecated_mark_other_integer",
    py_deprecated_mark_null => "deprecated_mark_null",
    py_active_with_mark => "active_with_mark",
    py_deprecated_sane_control => "deprecated_sane_control",
    py_row_gone_at_mark_used => "row_gone_at_mark_used",
    py_row_missing_plain => "row_missing_plain",
    py_library_unavailable => "library_unavailable",
    py_sqlite_trigger_msg_id => "sqlite_trigger_msg_id",
    py_sqlite_trigger_epoch_put => "sqlite_trigger_epoch_put",
    py_sqlite_trigger_prekey_update => "sqlite_trigger_prekey_update",
    py_sqlite_trigger_messages => "sqlite_trigger_messages",
    py_sqlite_trigger_messages_rollback => "sqlite_trigger_messages_rollback",
    py_sqlite_trigger_known_epoch => "sqlite_trigger_known_epoch",
    py_sqlite_layout_column_renamed => "sqlite_layout_column_renamed",
    py_sqlite_layout_table_dropped => "sqlite_layout_table_dropped",
    py_sqlite_query_only => "sqlite_query_only",
}

/// Replayed, but different from Python (pinned by its own test).
const DIVERGENT: &[&str] = &["sqlite_open_transaction"];

const PYTHON_ONLY: &[&str] = &[
    "pyonly_a4_branch_float",
    "pyonly_a4_branch_negative",
    "pyonly_a4_branch_text",
    "pyonly_a4_branch_bool",
    "pyonly_a4_branch_over_int63",
    "pyonly_row_gone_after_meta",
    "pyonly_row_gone_at_mark_used",
];

#[test]
fn every_scenario_of_the_reference_is_accounted_for() {
    let doc = reference();
    let mut replayed = Vec::new();
    let mut python_only = Vec::new();
    for s in doc.get("scenarios").arr() {
        let n = s.get("name").str();
        if s.get("python_only").flag() {
            python_only.push(n);
        } else {
            replayed.push(n);
        }
    }
    let mut want: Vec<&str> = REPLAYED.iter().chain(DIVERGENT).copied().collect();
    want.sort_by_key(|n| replayed.iter().position(|r| r == n));
    assert_eq!(replayed, want, "replayed scenarios");
    assert_eq!(python_only, PYTHON_ONLY, "python-only scenarios");
    let steps: usize = doc
        .get("scenarios")
        .arr()
        .iter()
        .map(|s| s.get("steps").arr().len())
        .sum();
    assert_eq!(steps, 45);
    assert_eq!(doc.get("constants").get("W").num(), W);
    assert_eq!(doc.get("constants").get("D").num(), D);
    assert_eq!(doc.get("constants").get("ST0").num(), ST0);
}

// ------------------------------------------------------------------------------ explicit tests

fn is(o: &Out, action: Action, reason: Reason, events: &[&str]) {
    assert_eq!(
        (o.action.as_str(), o.reason.as_str()),
        (action.code(), reason.code()),
        "{o:?}"
    );
    assert_eq!(o.events, events, "{o:?}");
    assert!(
        o.plaintext.is_none() && o.ack.is_none() && !o.packet,
        "{o:?}"
    );
}

/// Item 1: A DEPRECATED row whose mark is not a non-negative integer: STORE_FAILED and the event of
/// the table, on the first call and on the repeat; the row is left as it was substituted.
#[test]
fn bad_deprecated_mark_is_store_failed_with_the_prekeys_event() {
    for (name, mark) in [
        ("deprecated_mark_float", "1.5"),
        ("deprecated_mark_negative", "-1"),
        ("deprecated_mark_text", "abc"),
        ("deprecated_mark_over_int64", "9223372036854775807"),
        ("deprecated_mark_other_integer", "1"),
        ("deprecated_mark_null", "-"),
    ] {
        let r = Run::new(name);
        for label in [
            "init, the DEPRECATED mark replaced",
            "the same envelope again",
        ] {
            is(
                r.out(label),
                Action::Drop,
                Reason::StoreFailed,
                &[STORE_INTEGRITY_PREKEYS],
            );
            let s = r.post(label);
            assert_eq!(
                s.prekeys,
                [format!("00000001:DEPRECATED:-:{mark}:2")],
                "{name}: the row is not touched"
            );
            assert_eq!((s.epoch_keys.len(), s.msg_id_cache, s.messages), (0, 0, 0));
            assert_eq!(s.err_throttle, None, "{name}: no ERR_KEY_LOST window");
        }
    }
}

#[test]
fn active_row_with_a_mark_is_store_failed() {
    let r = Run::new("active_with_mark");
    let o = r.out("init, an ACTIVE row");
    is(
        o,
        Action::Drop,
        Reason::StoreFailed,
        &[STORE_INTEGRITY_PREKEYS],
    );
    assert_eq!(r.post("init").prekeys, ["00000001:ACTIVE:-:5:1"]);
}

/// The negative: the same DEPRECATED row with the normal mark is accepted and goes USED.
#[test]
fn sane_deprecated_mark_is_accepted() {
    let r = Run::new("deprecated_sane_control");
    let o = r.out("init, DEPRECATED with the normal mark");
    is_accept(o);
    assert_eq!(
        r.post("init").prekeys,
        [format!("00000001:USED:{ST1}:{ST0}:3")]
    );
}

fn is_accept(o: &Out) {
    assert_eq!(
        (o.action.as_str(), o.reason.as_str()),
        (Action::Accept.code(), Reason::Ok.code()),
        "{o:?}"
    );
    assert!(o.events.is_empty(), "{o:?}");
    assert!(
        o.packet && o.plaintext.is_some() && o.ack.is_some(),
        "{o:?}"
    );
}

/// The A4 branch itself (a mark that passes the row MAC but is not an integer) needs a replaced
/// `get_prekey_meta`: Python only. Its decision and event are those of the raw-SQL scenarios; the
/// one known difference is the floor of the own IK (Python commits it, Rust rolls it back).
#[test]
fn a4_branch_of_python_has_the_decision_of_rust_and_one_known_difference() {
    let rust = Run::new("deprecated_mark_float");
    let rust_out = rust.out("init, the DEPRECATED mark replaced");
    for name in [
        "pyonly_a4_branch_float",
        "pyonly_a4_branch_negative",
        "pyonly_a4_branch_text",
        "pyonly_a4_branch_bool",
        "pyonly_a4_branch_over_int63",
    ] {
        let sc = scenario_json(name);
        assert!(sc.get("python_only").flag());
        let step = &sc.get("steps").arr()[0];
        assert_eq!(Out::from_json(step), *rust_out, "{name}: Python = Rust");
        assert_eq!(step.get("raised"), &Json::Null);
        assert_eq!(
            step.get("handled"),
            &Json::Null,
            "{name}: the A4 branch returns itself, no exception"
        );
        let py = snap_from_json(step.get("state"));
        assert_eq!(
            py.time_floor_own,
            Some(ST1),
            "{name}: Python commits the floor of the own IK"
        );
        assert_eq!(py.prekeys, [format!("00000001:DEPRECATED:-:{ST0}:2")]);
    }
    let r = rust.post("init, the DEPRECATED mark replaced");
    assert_eq!(r.time_floor_own, None, "Rust rolls the transaction back");
    assert_eq!(
        r.time_floor,
        Some(ST1),
        "the floor of the sender is written before"
    );
}

/// Item 2: `_PrekeyRowGoneError`. In one thread the row cannot vanish between two reads, so Python
/// raises it only with a replaced store method. Pinned here: the Python decision, event and text
/// against the Rust constant, and the Rust decision for the nearest reachable case (a trigger
/// deletes the row inside the transaction: the state MAC of the table fails first).
#[test]
fn prekey_row_gone_python_values_and_rust_nearest_case() {
    for name in ["pyonly_row_gone_after_meta", "pyonly_row_gone_at_mark_used"] {
        let sc = scenario_json(name);
        assert!(sc.get("python_only").flag());
        let step = &sc.get("steps").arr()[0];
        assert_eq!(step.get("raised"), &Json::Null);
        assert_eq!(step.get("action").str(), Action::Drop.code());
        assert_eq!(step.get("reason").str(), Reason::StoreFailed.code());
        assert_eq!(
            step.get("events").arr(),
            [Json::Str(STORE_INTEGRITY_PREKEYS.to_owned())]
        );
        assert!(step.get("log").arr().is_empty());
        let handled = step.get("handled").arr();
        assert_eq!(handled[0].str(), "_PrekeyRowGoneError");
        assert_eq!(handled[1].str(), ERR_PREKEY_ROW_GONE, "{name}: the text");
        assert_eq!(step.get("ack"), &Json::Null);
        assert_eq!(snap_from_json(step.get("state")).msg_id_cache, 0, "{name}");
    }
    let r = Run::new("row_gone_at_mark_used");
    let o = r.out("init, the row deleted by a trigger");
    is(
        o,
        Action::Drop,
        Reason::StoreFailed,
        &[STORE_INTEGRITY_PREKEYS],
    );
    let s = r.post("init, the row deleted by a trigger");
    assert_eq!(
        s.prekeys,
        ["00000001:ACTIVE:-:-:1"],
        "the delete is rolled back"
    );
    assert_eq!((s.msg_id_cache, s.epoch_keys.len(), s.messages), (0, 0, 0));
    // The positive: after the trigger is dropped the same envelope is received.
    is_accept(r.out("trigger dropped"));
    assert_eq!(
        r.post("trigger dropped").prekeys,
        [format!("00000001:USED:{}:-:2", ST1 + 1)]
    );
}

/// No row at all is KEY_LOST, not an integrity failure (the contrast for `_PrekeyRowGoneError`).
#[test]
fn missing_row_is_key_lost() {
    let r = Run::new("row_missing_plain");
    let o = r.out("no row at all");
    assert_eq!(
        (o.action.as_str(), o.reason.as_str()),
        (Action::ReplyKeyLost.code(), Reason::KeyLost.code())
    );
    assert!(o.events.is_empty() && o.packet);
    assert_eq!(r.post("no row").epoch_keys.len(), 0);
}

/// Item 3: An unavailable signature library: DROP LIBRARY_UNAVAILABLE with the code in the events,
/// no packet, nothing written; the parse and the window checks come before the library.
#[test]
fn library_unavailable_drops_with_the_code() {
    assert_eq!(LIBRARY_UNAVAILABLE, "LIBRARY_UNAVAILABLE");
    let r = Run::new("library_unavailable");
    for label in [
        "receive: DROP",
        "check_envelope alone",
        "expired: the library is asked",
        "index 0 with the library down",
    ] {
        is(
            r.out(label),
            Action::Drop,
            Reason::LibraryUnavailable,
            &[LIBRARY_UNAVAILABLE],
        );
    }
    // Nothing is written while the library is down: neither the floors nor the pre-key.
    for label in ["receive: DROP", "check_envelope alone", "index 0"] {
        let s = r.post(label);
        assert_eq!(s.prekeys, ["00000001:ACTIVE:-:-:1"], "{label}");
        assert_eq!(
            (
                s.time_floor,
                s.time_floor_own,
                s.msg_id_cache,
                s.err_throttle
            ),
            (None, None, 0, None),
            "{label}"
        );
    }
    // The packet that does not reach the library: MALFORMED / FUTURE, with no event.
    is(
        r.out("malformed first"),
        Action::Drop,
        Reason::Malformed,
        &[],
    );
    is(r.out("future first"), Action::Drop, Reason::Future, &[]);
    // The negative: the library back, the same envelope is received and the pre-key goes USED.
    is_accept(r.out("the library is back"));
    assert_eq!(r.post("the library is back").msg_id_cache, 1);
}

/// Item 4: SQLite errors that are not a `RowMacError`: STORE_FAILED without an event, the
/// transaction rolled back; the same envelope is accepted after the cause is removed.
#[test]
fn sqlite_errors_are_store_failed_without_an_event() {
    for (name, label) in [
        (
            "sqlite_trigger_msg_id",
            "init, a trigger aborts the msg_id insert",
        ),
        (
            "sqlite_trigger_epoch_put",
            "init, a trigger aborts the epoch_keys insert",
        ),
        (
            "sqlite_trigger_prekey_update",
            "init, a trigger aborts the USED update",
        ),
        (
            "sqlite_trigger_messages_rollback",
            "init, a trigger rolls the whole",
        ),
    ] {
        let r = Run::new(name);
        is(r.out(label), Action::Drop, Reason::StoreFailed, &[]);
        let s = r.post(label);
        assert_eq!(s.prekeys, ["00000001:ACTIVE:-:-:1"], "{name}");
        assert_eq!(
            (s.msg_id_cache, s.epoch_keys.len(), s.messages),
            (0, 0, 0),
            "{name}"
        );
    }
    let r = Run::new("sqlite_trigger_known_epoch");
    is(
        r.out("msg 2, a trigger aborts"),
        Action::Drop,
        Reason::StoreFailed,
        &[],
    );
    assert!(
        r.post("msg 2").epoch_keys[0].ends_with(":1:1"),
        "the chain did not move"
    );
    let r = Run::new("sqlite_trigger_msg_id");
    is_accept(r.out("trigger dropped"));
}

/// A failed insert into `messages` is not a failed receipt (the statement alone is rolled back).
#[test]
fn messages_insert_error_keeps_the_receipt() {
    let r = Run::new("sqlite_trigger_messages");
    let o = r.out("init, a trigger aborts the messages insert");
    assert_eq!(
        (o.action.as_str(), o.reason.as_str()),
        (Action::Accept.code(), Reason::Ok.code())
    );
    assert_eq!(o.events, [MESSAGE_STORE_FAILED]);
    let s = r.post("init");
    assert_eq!((s.messages, s.msg_id_cache, s.epoch_keys.len()), (0, 1, 1));
}

/// A renamed column: DROP STORE_FAILED in both, but the event differs (a known difference, see
/// `known_diff`): Python `STORE_INTEGRITY_FAILED` (`CorruptedStoreError` of the layout guard), Rust
/// no event. A table outside the receive path is not looked at by either.
#[test]
fn layout_failures() {
    let doc = scenario_json("sqlite_layout_column_renamed");
    let step = &doc.get("steps").arr()[0];
    assert_eq!(
        Out::from_json(step).events,
        ["STORE_INTEGRITY_FAILED"],
        "the Python event"
    );
    assert_eq!(step.get("handled").arr()[0].str(), "CorruptedStoreError");
    let r = Run::new("sqlite_layout_column_renamed");
    // Task 224: a layout error on the receive path gives the STORE_INTEGRITY_FAILED event, as Python.
    is(
        r.out("init, prekeys has no column row_mac"),
        Action::Drop,
        Reason::StoreFailed,
        &["STORE_INTEGRITY_FAILED"],
    );
    let r = Run::new("sqlite_layout_table_dropped");
    is_accept(r.out("init, the table pending_hard_reset is gone"));
}

/// A transaction already open on the connection (a misuse the owner of the store cannot make
/// through the API). A DIFFERENCE from Python, pinned here:
/// - Python: the floor write of `check_envelope` joins the open transaction, then the
///   `BEGIN IMMEDIATE` of the receipt fails inside the `try`: DROP STORE_FAILED, no event, no
///   exception; the floor of the sender is written (it is in the caller's transaction).
/// - Rust: the floor write of `check_envelope` opens its own transaction (`BEGIN`), which fails
///   outside the transaction block: `Err(ReceiveError::Store(_))`, nothing is written.
#[test]
fn open_transaction_differs_from_python_and_is_pinned() {
    let label = "init while the connection already has an open transaction";
    let sc = scenario_json("sqlite_open_transaction");
    let step = &sc.get("steps").arr()[0];
    assert_eq!(step.get("raised"), &Json::Null);
    let py = Out::from_json(step);
    is(&py, Action::Drop, Reason::StoreFailed, &[]);
    let py_state = snap_from_json(step.get("state"));
    assert_eq!(py_state.time_floor, Some(ST0 + 20));

    let r = Run::new("sqlite_open_transaction");
    let i = r.i(label);
    assert!(r.outs[i].is_none());
    assert!(
        matches!(&r.errs[i], Some(ReceiveError::Store(_))),
        "{:?}",
        r.errs[i]
    );
    let s = &r.post[i];
    assert_eq!(
        s.prekeys, py_state.prekeys,
        "the pre-key is not used in both"
    );
    assert_eq!(s.time_floor, None, "Rust: nothing written");
    // The negative: the transaction closed by hand, the same envelope is accepted by both.
    is_accept(r.out("rolled back by hand"));
    let next = &sc.get("steps").arr()[1];
    assert_eq!(Out::from_json(next), *r.out("rolled back by hand"));
    assert_eq!(
        snap_from_json(next.get("state")),
        *r.post("rolled back by hand")
    );
}

/// An error before the transaction of `receive_envelope` (the floor write of `check_envelope`):
/// the error leaves, as the exception of Python, and nothing is written. Nothing panics.
#[test]
fn errors_outside_the_transaction_leave_as_store_errors() {
    {
        let (name, label, next) = (
            "sqlite_query_only",
            "init with a read-only connection",
            "query_only off",
        );
        let r = Run::new(name);
        let i = r.i(label);
        assert!(r.outs[i].is_none(), "{name}");
        assert!(
            matches!(r.errs[i], Some(ReceiveError::Store(_))),
            "{name}: {:?}",
            r.errs[i]
        );
        let s = &r.post[i];
        assert_eq!(s.prekeys, ["00000001:ACTIVE:-:-:1"], "{name}");
        assert_eq!(
            (s.msg_id_cache, s.epoch_keys.len(), s.time_floor),
            (0, 0, None)
        );
        // The negative: the cause removed, the same envelope is accepted.
        is_accept(r.out(next));
    }
}
