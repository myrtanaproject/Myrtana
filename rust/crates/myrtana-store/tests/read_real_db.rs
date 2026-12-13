//! Stage 4.3-b (task 209), tests of `myrtana_store::read::open_read_only` on a REAL base made by
//! `crypto/v2/storage.py` (generator `tests/data/gen_read_db_v2.py`, reference
//! `tests/data/read_real_db_v2.json`).
//!
//! The base is a file outside the repository: its path is `MYRTANA_REAL_DB` (the full file name) or
//! `<base_db.default_dir>/<base_db.file>` of the JSON. If the file is not there, every test that
//! needs it prints `SKIPPED: reference database not found` (with a running count) to stderr and
//! returns; `zz_skipped_summary` prints the total. Set `MYRTANA_REQUIRE_REAL_DB=1` to make a missing
//! base a failure instead of a skip. (The output of a passing test is shown with `-- --nocapture`.)
//!
//! Checked: the SHA-256 of the base; the opening of the base (events, row counts, the meta rows,
//! statuses); 13 cases, each a copy of the base in a temporary directory with one raw SQL
//! statement taken from the JSON (exactly one row changed), the text, the table and the number of events against Python.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_store::StoreError;
use myrtana_store::read::{ReadOnlyStore, open_read_only};
use rusqlite::Connection;
use sha2::{Digest, Sha256};

const EXPECTED: &str = include_str!("data/read_real_db_v2.json");

/// The test password (the same constant as in `gen_read_db_v2.py`).
const PASSWORD: &str = "myrtana-209-read-real-db-test-password";

static SKIPPED: AtomicUsize = AtomicUsize::new(0);

// ---------------------------------------------------------------- minimal JSON (no serde)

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
                            let ch = char::from_u32(u32::from_str_radix(h, 16).unwrap())
                                .expect("JSON: surrogate");
                            let mut b = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut b).as_bytes());
                        }
                        _ => panic!("JSON: bad escape"),
                    }
                }
                _ => out.push(c),
            }
        }
    }
}

fn parse(s: &str) -> Json {
    let mut p = Parser {
        s: s.as_bytes(),
        i: 0,
    };
    let v = p.value();
    p.ws();
    assert_eq!(p.i, s.len(), "JSON: trailing data");
    v
}

fn field<'a>(v: &'a Json, key: &str) -> &'a Json {
    let Json::Obj(m) = v else {
        panic!("JSON: not an object")
    };
    &m.iter()
        .find(|(k, _)| k == key)
        .unwrap_or_else(|| panic!("JSON: no {key}"))
        .1
}

fn string_of(v: &Json) -> &str {
    let Json::Str(s) = v else {
        panic!("JSON: not a string")
    };
    s
}

fn array_of(v: &Json) -> &[Json] {
    let Json::Arr(a) = v else {
        panic!("JSON: not an array")
    };
    a
}

fn object_of(v: &Json) -> &[(String, Json)] {
    let Json::Obj(m) = v else {
        panic!("JSON: not an object")
    };
    m
}

fn num_of(v: &Json) -> i64 {
    let Json::Num(n) = v else {
        panic!("JSON: not a number")
    };
    *n
}

// ---------------------------------------------------------------------- files and bases

fn sha256_hex(path: &Path) -> String {
    let bytes = fs::read(path).unwrap();
    Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The base of the reference, or `None` (and a SKIPPED line) if it is not there.
fn real_db() -> Option<PathBuf> {
    let doc = parse(EXPECTED);
    let b = field(&doc, "base_db");
    let path = match std::env::var_os("MYRTANA_REAL_DB") {
        Some(p) => PathBuf::from(p),
        None => Path::new(string_of(field(b, "default_dir"))).join(string_of(field(b, "file"))),
    };
    if path.is_file() {
        return Some(path);
    }
    assert!(
        std::env::var_os("MYRTANA_REQUIRE_REAL_DB").is_none(),
        "reference database not found: {} (MYRTANA_REQUIRE_REAL_DB is set)",
        path.display()
    );
    let n = SKIPPED.fetch_add(1, Ordering::SeqCst) + 1;
    eprintln!(
        "SKIPPED: reference database not found ({}); skipped so far: {n}",
        path.display()
    );
    None
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-rd-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The text to compare with Python: the constant text of `Layout`, else Display.
fn err_text(e: &StoreError) -> String {
    match e {
        StoreError::Layout { text, .. } => (*text).to_owned(),
        other => other.to_string(),
    }
}

/// The Python class of the error.
fn class_of(e: &StoreError) -> &'static str {
    match e {
        StoreError::RowMac { .. } => "RowMacError",
        StoreError::Corrupted(_) | StoreError::Layout { .. } => "CorruptedStoreError",
        StoreError::VersionChanged => "StorageVersionError",
        StoreError::WrongPassword => "WrongPasswordError",
        StoreError::NotFound => "StorageError",
        other => panic!("unexpected error {other:?}"),
    }
}

fn count_rows(store: &ReadOnlyStore, table: &str) -> i64 {
    store
        .__connection()
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

// ------------------------------------------------------------------------------- tests

#[test]
fn base_sha256_matches_reference() {
    let Some(db) = real_db() else { return };
    let doc = parse(EXPECTED);
    let b = field(&doc, "base_db");
    assert_eq!(sha256_hex(&db), string_of(field(b, "sha256")));
    assert_eq!(
        fs::metadata(&db).unwrap().len() as i64,
        num_of(field(b, "size"))
    );
}

#[test]
fn opens_real_base_like_python() {
    let Some(db) = real_db() else { return };
    let doc = parse(EXPECTED);
    let before = sha256_hex(&db);
    let store = open_read_only(&db, PASSWORD).expect("Python opens this base");

    // events: one STORE_INTEGRITY_FAILED for the bad contacts row, none for anything else
    let open = field(&doc, "open_base");
    assert_eq!(string_of(field(open, "outcome")), "opened");
    let events = array_of(field(open, "events_at_open"));
    assert_eq!(events.len(), 1);
    assert_eq!(string_of(field(&events[0], "table")), "contacts");
    assert_eq!(
        string_of(field(&events[0], "code")),
        "STORE_INTEGRITY_FAILED"
    );
    assert_eq!(store.events().len(), events.len());
    for (got, want) in store.events().iter().zip(events) {
        assert_eq!(got.table, string_of(field(want, "table")));
        assert_eq!(got.code(), string_of(field(want, "code")));
    }
    assert_eq!(
        store.contacts_rejected_rows() as i64,
        num_of(field(open, "contacts_rejected_rows"))
    );
    assert_eq!(store.contacts_rejected_rows(), events.len());

    // the row counts of the 16 tables
    let counts = object_of(field(&doc, "table_row_counts"));
    assert_eq!(counts.len(), 16);
    for (table, n) in counts {
        assert_eq!(count_rows(&store, table), num_of(n), "rows of {table}");
    }

    // the meta rows (names and lengths)
    let mut st = store
        .__connection()
        .prepare("SELECT name, length(value) FROM meta ORDER BY name")
        .unwrap();
    let got: Vec<(String, i64)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let want: Vec<(String, i64)> = object_of(field(&doc, "meta_row_lengths"))
        .iter()
        .map(|(k, v)| (k.clone(), num_of(v)))
        .collect();
    assert_eq!(got, want);
    drop(st);

    // the statuses (Python: GROUP BY)
    for (table, col) in [
        ("prekeys", "status"),
        ("alice_pool", "status"),
        ("send_queue", "status"),
        ("messages", "direction"),
    ] {
        let mut st = store
            .__connection()
            .prepare(&format!(
                "SELECT {col}, COUNT(*) FROM {table} GROUP BY {col} ORDER BY {col}"
            ))
            .unwrap();
        let got: Vec<(String, i64)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let want: Vec<(String, i64)> = object_of(field(field(&doc, "status_counts"), table))
            .iter()
            .map(|(k, v)| (k.clone(), num_of(v)))
            .collect();
        assert_eq!(got, want, "statuses of {table}");
    }

    // the contacts: Python's address_book_list returns the one good row (the contact IK1)
    let book = array_of(field(field(&doc, "python_reads"), "address_book_list"));
    assert_eq!(book.len(), 1);
    let ik = string_of(field(&book[0], "ik"));
    let rows: i64 = store
        .__connection()
        .query_row(
            &format!("SELECT COUNT(*) FROM contacts WHERE hex(ik) = upper('{ik}')"),
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rows, 1, "the good contact is in the file");

    drop(store);
    assert_eq!(
        sha256_hex(&db),
        before,
        "open_read_only does not change the file"
    );
}

#[test]
fn wrong_password_is_refused_like_python() {
    let Some(db) = real_db() else { return };
    let e = open_read_only(&db, "not the test password").unwrap_err();
    assert!(matches!(e, StoreError::WrongPassword), "{e:?}");
    assert_eq!(
        e.to_string(),
        "password does not match or the metadata was changed"
    );
}

/// One case of the JSON: a copy of the base with one raw SQL statement.
fn run_case(name: &str) {
    let Some(db) = real_db() else { return };
    let doc = parse(EXPECTED);
    let case = array_of(field(&doc, "cases"))
        .iter()
        .find(|c| string_of(field(c, "name")) == name)
        .unwrap_or_else(|| panic!("no case {name} in the JSON"));

    let dir = TempDir::new(name);
    let copy = dir.0.join("keys.sqlite");
    fs::copy(&db, &copy).unwrap();
    {
        // The bytes of the file after the statement differ from Python's (SQLite header: change
        // counter, library version), so the check is the number of changed rows, not a hash.
        let c = Connection::open(&copy).unwrap();
        let sql = string_of(field(case, "raw sqlite3 SQL"));
        assert_eq!(c.execute(sql, []).unwrap(), 1, "{name}: one row changed");
    }

    let events = array_of(field(case, "events_at_open")).len();
    let result = open_read_only(&copy, PASSWORD);
    match string_of(field(case, "outcome")) {
        "opened" => {
            let store = result.unwrap_or_else(|e| panic!("{name}: Python opens, got {e}"));
            assert_eq!(store.contacts_rejected_rows(), events, "{name}: events");
            let want = array_of(field(case, "events_at_open"));
            assert_eq!(store.events().len(), want.len(), "{name}: events");
            for (got, w) in store.events().iter().zip(want) {
                assert_eq!(got.table, string_of(field(w, "table")));
                assert_eq!(got.code(), string_of(field(w, "code")));
            }
        }
        "refused" => {
            let e = result.expect_err(name);
            assert_eq!(
                class_of(&e),
                string_of(field(case, "class")),
                "{name}: class"
            );
            assert_eq!(err_text(&e), string_of(field(case, "text")), "{name}: text");
            match (&e, field(case, "row_mac_table")) {
                (StoreError::RowMac { table, .. }, Json::Str(t)) => {
                    assert_eq!(table, t, "{name}: table")
                }
                (e, t) => panic!("{name}: error {e:?}, table {t:?}"),
            }
            // one STORE_INTEGRITY_FAILED event at the opening, as Python
            assert_eq!(events, 1);
            assert!(e.is_integrity_failure(), "{name}");
        }
        other => panic!("{name}: outcome {other}"),
    }
    assert_ne!(
        sha256_hex(&copy),
        sha256_hex(&db),
        "{name}: the copy differs from the base (sanity)"
    );
}

macro_rules! case_tests {
    ($($test:ident => $name:literal),* $(,)?) => {
        $(#[test] fn $test() { run_case($name); })*

        /// The cases of this file are exactly the cases of the JSON.
        #[test]
        fn cases_are_those_of_the_json() {
            let doc = parse(EXPECTED);
            let got: Vec<&str> = array_of(field(&doc, "cases"))
                .iter()
                .map(|c| string_of(field(c, "name")))
                .collect();
            let want: Vec<&str> = vec![$($name),*];
            assert_eq!(got, want);
            let s = field(&doc, "summary");
            assert_eq!(num_of(field(s, "cases")) as usize, want.len());
            assert_eq!(
                num_of(field(s, "refusals")) + num_of(field(s, "opened")),
                want.len() as i64
            );
        }
    };
}

case_tests! {
    case_prekeys_row_mac => "prekeys_row_mac",
    case_alice_pool_row_mac => "alice_pool_row_mac",
    case_epoch_keys_row_mac => "epoch_keys_row_mac",
    case_send_queue_row_mac => "send_queue_row_mac",
    case_contacts_row_mac_event => "contacts_row_mac_event",
    case_prekeys_state_mac => "prekeys_state_mac",
    case_alice_pool_state_mac => "alice_pool_state_mac",
    case_epoch_keys_state_mac => "epoch_keys_state_mac",
    case_send_queue_state_mac => "send_queue_state_mac",
    case_contacts_state_mac => "contacts_state_mac",
    case_pending_hard_reset_state_mac => "pending_hard_reset_state_mac",
    case_prekeys_state_mac_absent => "prekeys_state_mac_absent",
    case_contacts_state_mac_absent => "contacts_state_mac_absent",
}

/// Runs last with `--test-threads=1` (the name); prints the number of skipped tests.
#[test]
fn zz_skipped_summary() {
    let n = SKIPPED.load(Ordering::SeqCst);
    eprintln!("read_real_db: skipped tests (reference database not found): {n}");
}
