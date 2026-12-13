//! Stage 4.3 (task 208), tests of `myrtana_store::read` (`open_read_only`): the refusals of
//! `KeyStore.open` (`storage.py:1568-1657`) against the reference texts of
//! `tests/data/read_refusals_v2.json` (31 refusals) and `tests/data/read_expected_v2.json`
//! (21 cases of the Python reference bases).
//!
//! The Python bases are not in the repository and the tests do not need them: each case is
//! rebuilt here. A valid empty base is `create_schema` plus the `meta` rows computed with
//! `myrtana_store::mac` from a fixed test KEK (`__open_read_only_with_kek`, no Argon2id), then the
//! case is made with raw SQL on the file, as the Python generator did. One test uses the real
//! password and Argon2id.
//!
//! The 31 refusals are not all reachable from a file made here (for example the row MAC refusals
//! of the tables other than `contacts` need valid encrypted rows, stage 4.3-b); the texts of the
//! ones that are reached are compared with the JSON, the case names with `read_expected_v2.json`.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id;
use myrtana_store::mac::{self, IntegrityMacKey, MetaMacKey, StatusMacKey};
use myrtana_store::read::{
    __open_read_only_with_kek, LAYOUT_MISMATCH, METADATA_CANNOT_BE_READ, METADATA_INVALID_FORM,
    METADATA_UNKNOWN_VERSION, PROTOCOL_COLUMN_MISSING, PROTOCOL_TABLE_MISSING, ReadOnlyStore,
    open_read_only,
};
use myrtana_store::{StoreError, create_schema};
use rusqlite::{Connection, params};

const REFUSALS: &str = include_str!("data/read_refusals_v2.json");
const EXPECTED: &str = include_str!("data/read_expected_v2.json");

/// The test password (only for the one test that runs Argon2id).
const PASSWORD: &str = "read-keystore test password";
const SALT: [u8; 16] = [7; 16];

/// The 21 cases of `read_expected_v2.json`, in its order.
const ALL_CASES: [&str; 21] = [
    "a_normal_after_create",
    "a2_normal_with_contact",
    "b1_contacts_display_name_byte_flipped",
    "b2_contacts_row_mac_byte_flipped",
    "b3_contacts_onion_address_byte_flipped",
    "c1_format_version_03",
    "c2_format_version_01",
    "c3_format_version_00",
    "c4_format_version_2_bytes",
    "d_meta_format_version_row_absent",
    "e1_layout_extra_column_contacts",
    "e2_layout_extra_column_prekeys",
    "e3_layout_extra_column_nonce_cache",
    "e4_layout_missing_column_nonce_cache",
    "e5_layout_missing_table_time_floor",
    "f_meta_mac_row_absent",
    "g1_contacts_state_mac_row_absent",
    "g2_prekeys_state_mac_row_absent",
    "g3_contacts_state_mac_value_changed",
    "g4_meta_mac_value_changed",
    "g5_meta_table_dropped",
];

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

/// `(case, python_result)` of `read_expected_v2.json`.
fn expected_cases() -> Vec<(String, String)> {
    let doc = parse(EXPECTED);
    array_of(field(&doc, "cases"))
        .iter()
        .map(|c| {
            (
                string_of(field(c, "case")).to_owned(),
                string_of(field(c, "python_result")).to_owned(),
            )
        })
        .collect()
}

fn expected(case: &str) -> String {
    expected_cases()
        .into_iter()
        .find(|(n, _)| n == case)
        .unwrap_or_else(|| panic!("no case {case} in read_expected_v2.json"))
        .1
}

/// The `text` of every refusal of `read_refusals_v2.json`.
fn refusal_texts() -> Vec<String> {
    let doc = parse(REFUSALS);
    array_of(field(&doc, "refusals"))
        .iter()
        .map(|r| string_of(field(r, "text")).to_owned())
        .collect()
}

/// The text to compare with Python: the constant text of `Layout`, the text of `RowMac`, else
/// Display.
fn err_text(e: &StoreError) -> String {
    match e {
        StoreError::Layout { text, .. } => (*text).to_owned(),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------- files and bases

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-rk-{tag}-{}-{nanos}",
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

fn test_kek() -> Key32 {
    Key32::from_array([0x42; 32])
}

fn put_meta(c: &Connection, name: &str, value: &[u8]) {
    c.execute(
        "INSERT OR REPLACE INTO meta (name, value) VALUES (?1, ?2)",
        params![name, value],
    )
    .unwrap();
}

/// Recomputes `meta.contacts_state_mac` over the `row_mac` values as they are in the file.
fn refresh_contacts_state(c: &Connection, status: &StatusMacKey) {
    let mut st = c
        .prepare("SELECT row_mac FROM contacts ORDER BY ik")
        .unwrap();
    let macs: Vec<[u8; 32]> = st
        .query_map([], |r| Ok(r.get::<_, Vec<u8>>(0)?.try_into().unwrap()))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    drop(st);
    put_meta(
        c,
        "contacts_state_mac",
        &mac::contacts_state_mac(status, &macs),
    );
}

/// One contact; `valid` false gives a wrong `row_mac`.
fn insert_contact(c: &Connection, status: &StatusMacKey, valid: bool) {
    let (ik, index, onion, name) = ([1u8; 32], [2u8; 32], [3u8; 90], [4u8; 40]);
    let mut row_mac = mac::contacts_row_mac(status, &ik, &index, &onion, &name, 1000, 1).unwrap();
    if !valid {
        row_mac = [0xEE; 32];
    }
    c.execute(
        "INSERT INTO contacts (ik, onion_index, onion_address, display_name, added_at_ms, ver, \
         row_mac) VALUES (?1, ?2, ?3, ?4, 1000, 1, ?5)",
        params![&ik[..], &index[..], &onion[..], &name[..], &row_mac[..]],
    )
    .unwrap();
    refresh_contacts_state(c, status);
}

/// What a base contains besides the empty tables.
#[derive(Clone, Copy, PartialEq)]
enum Contact {
    None,
    Valid,
    /// A row whose `row_mac` is wrong, with `contacts_state_mac` computed over the stored MACs.
    BadRowMac,
}

struct Base {
    _dir: TempDir,
    path: PathBuf,
}

/// A valid base for `kek` and `SALT`: `create_schema`, then the `meta` rows of stage 4.2.
fn build(tag: &str, kek: &Key32, contact: Contact) -> Base {
    let dir = TempDir::new(tag);
    let path = dir.0.join("keys.sqlite");
    create_schema(&path).unwrap();
    let c = Connection::open(&path).unwrap();
    let status = StatusMacKey::derive(kek);
    put_meta(&c, "kek_salt", &SALT);
    put_meta(
        &c,
        "meta_mac",
        &mac::meta_mac(&MetaMacKey::derive(kek), &SALT, 2),
    );
    put_meta(
        &c,
        "prekeys_state_mac",
        &mac::prekeys_state_mac(&status, &[]),
    );
    put_meta(
        &c,
        "alice_pool_state_mac",
        &mac::alice_pool_state_mac(&status, &[]),
    );
    put_meta(
        &c,
        "epoch_keys_state_mac",
        &mac::epoch_keys_state_mac(&status, &[]),
    );
    put_meta(
        &c,
        "send_queue_state_mac",
        &mac::send_queue_state_mac(&status, &[]),
    );
    put_meta(
        &c,
        "contacts_state_mac",
        &mac::contacts_state_mac(&status, &[]),
    );
    put_meta(
        &c,
        "state_mac.pending_hard_reset",
        &mac::pending_hard_reset_state_mac(&IntegrityMacKey::derive(kek), &[]),
    );
    match contact {
        Contact::None => {}
        Contact::Valid => insert_contact(&c, &status, true),
        Contact::BadRowMac => insert_contact(&c, &status, false),
    }
    drop(c);
    Base { _dir: dir, path }
}

fn open(b: &Base) -> Result<ReadOnlyStore, StoreError> {
    __open_read_only_with_kek(&b.path, test_kek())
}

/// Builds a base, applies `edit` (raw SQL, as the Python generator), opens it.
fn edited(
    tag: &str,
    contact: Contact,
    edit: impl FnOnce(&Connection),
) -> Result<ReadOnlyStore, StoreError> {
    let b = build(tag, &test_kek(), contact);
    let c = Connection::open(&b.path).unwrap();
    edit(&c);
    drop(c);
    open(&b)
}

/// Flips the lowest bit of the first byte of the value of the `meta` row `name`.
fn flip_meta(c: &Connection, name: &str) {
    let v: Vec<u8> = c
        .query_row("SELECT value FROM meta WHERE name = ?1", [name], |r| {
            r.get(0)
        })
        .unwrap();
    let mut v = v;
    v[0] ^= 1;
    put_meta(c, name, &v);
}

fn flip_column(c: &Connection, table: &str, column: &str) {
    let v: Vec<u8> = c
        .query_row(&format!("SELECT {column} FROM {table}"), [], |r| r.get(0))
        .unwrap();
    let mut v = v;
    v[0] ^= 1;
    c.execute(&format!("UPDATE {table} SET {column} = ?1"), [&v[..]])
        .unwrap();
}

/// A result against the Python result of `case` (and the refusal texts of the JSON): opens (with
/// `rejected` contacts rows) or the same text.
fn check(case: &str, r: Result<ReadOnlyStore, StoreError>, rejected: usize) {
    assert!(ALL_CASES.contains(&case));
    let want = expected(case);
    if want == "opens" {
        let s = r.unwrap_or_else(|e| panic!("{case}: refused: {e}"));
        assert_eq!(s.contacts_rejected_rows(), rejected, "{case}");
    } else {
        let e = r.expect_err(case);
        assert_eq!(err_text(&e), want, "{case}");
        assert!(
            refusal_texts().contains(&want),
            "{case}: text not in read_refusals_v2.json"
        );
    }
}

// ----------------------------------------------------------------------------- tests

#[test]
fn json_references_are_what_the_tests_expect() {
    let cases = expected_cases();
    let names: Vec<&str> = cases.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ALL_CASES);
    assert_eq!(refusal_texts().len(), 31);
    // the constants of the crate are the Python texts of the JSON
    let texts = refusal_texts();
    for t in [
        METADATA_CANNOT_BE_READ,
        METADATA_INVALID_FORM,
        METADATA_UNKNOWN_VERSION,
        PROTOCOL_TABLE_MISSING,
        PROTOCOL_COLUMN_MISSING,
        "storage file not found",
        "storage version changed, create a new node",
        "password does not match or the metadata was changed",
    ] {
        assert!(texts.iter().any(|x| x == t), "{t}");
    }
    // `table layout does not match the format` is not a refusal Python makes at open (it is
    // `_layout_guard`, `storage.py:722`): the JSON may or may not list it.
    let _ = LAYOUT_MISMATCH;
}

#[test]
fn a_missing_file_is_not_found_and_not_created() {
    let dir = TempDir::new("missing");
    let path = dir.0.join("keys.sqlite");
    let e = __open_read_only_with_kek(&path, test_kek()).unwrap_err();
    assert!(matches!(e, StoreError::NotFound));
    assert_eq!(e.to_string(), "storage file not found");
    assert!(refusal_texts().contains(&e.to_string()));
    assert!(!path.exists());
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
    // a directory is not a file either
    assert!(matches!(
        __open_read_only_with_kek(&dir.0, test_kek()).unwrap_err(),
        StoreError::NotFound
    ));
    // the password is checked before the file (`password: empty`)
    let e = open_read_only(&path, "").unwrap_err();
    assert!(matches!(e, StoreError::Crypto(_)), "{e}");
    assert!(!path.exists());
}

#[test]
fn an_empty_file_and_garbage_cannot_be_read_and_are_not_changed() {
    for (tag, content) in [
        ("empty", Vec::new()),
        (
            "garbage",
            b"this is not an sqlite database, just text".to_vec(),
        ),
        ("garbage_long", vec![0xA5u8; 8192]),
    ] {
        let dir = TempDir::new(tag);
        let path = dir.0.join("keys.sqlite");
        fs::write(&path, &content).unwrap();
        let e = __open_read_only_with_kek(&path, test_kek()).unwrap_err();
        assert!(matches!(e, StoreError::Corrupted(_)), "{tag}: {e}");
        assert_eq!(err_text(&e), "metadata cannot be read", "{tag}");
        assert!(refusal_texts().contains(&e.to_string()));
        assert!(e.is_integrity_failure());
        assert_eq!(fs::read(&path).unwrap(), content, "{tag}: the file changed");
        assert_eq!(
            fs::read_dir(&dir.0).unwrap().count(),
            1,
            "{tag}: a file appeared"
        );
    }
}

#[test]
fn positive_path_empty_base_opens() {
    // a_normal_after_create (as far as the Rust side can build it: see the report; the real
    // Python base is not used)
    let b = build("a", &test_kek(), Contact::None);
    check("a_normal_after_create", open(&b), 0);
    let s = open(&b).unwrap();
    assert_eq!(s.contacts_rejected_rows(), 0);
    let n: i64 = s
        .__connection()
        .query_row("SELECT count(*) FROM meta", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 9); // format_version, kek_salt, meta_mac and the six state MACs
    // the connection is read-only
    assert!(s.__connection().execute("DELETE FROM meta", []).is_err());
    // the file was not changed by opening it (no journal left, no new file)
    let dir = b.path.parent().unwrap();
    assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
}

#[test]
fn positive_path_with_a_valid_contact_opens() {
    let b = build("a2", &test_kek(), Contact::Valid);
    check("a2_normal_with_contact", open(&b), 0);
}

#[test]
fn real_password_opens_and_a_wrong_one_does_not() {
    // One Argon2id for the base, one for each opening (slow in a debug build).
    let kek = argon2id::derive_kek(PASSWORD, &SALT).unwrap();
    let b = build("pw", &kek, Contact::None);
    let s = open_read_only(&b.path, PASSWORD).unwrap();
    assert_eq!(s.contacts_rejected_rows(), 0);
    drop(s);
    let e = open_read_only(&b.path, "another test password").unwrap_err();
    assert!(matches!(e, StoreError::WrongPassword), "{e}");
    assert_eq!(
        e.to_string(),
        "password does not match or the metadata was changed"
    );
    assert!(refusal_texts().contains(&e.to_string()));
}

#[test]
fn format_version_1_is_version_changed() {
    let r = edited("c2", Contact::Valid, |c| {
        c.execute(
            "UPDATE meta SET value = x'01' WHERE name = 'format_version'",
            [],
        )
        .unwrap();
    });
    assert!(matches!(r, Err(StoreError::VersionChanged)));
    check("c2_format_version_01", r, 0);
}

#[test]
fn format_version_3_and_0_are_unknown() {
    for (case, v) in [
        ("c1_format_version_03", "x'03'"),
        ("c3_format_version_00", "x'00'"),
    ] {
        let r = edited(case, Contact::Valid, |c| {
            c.execute(
                &format!("UPDATE meta SET value = {v} WHERE name = 'format_version'"),
                [],
            )
            .unwrap();
        });
        assert!(matches!(
            r,
            Err(StoreError::Corrupted(METADATA_UNKNOWN_VERSION))
        ));
        check(case, r, 0);
    }
}

#[test]
fn invalid_form_of_meta() {
    // c4: format_version of 2 bytes
    let r = edited("c4", Contact::Valid, |c| {
        c.execute(
            "UPDATE meta SET value = x'0200' WHERE name = 'format_version'",
            [],
        )
        .unwrap();
    });
    assert!(matches!(
        r,
        Err(StoreError::Corrupted(METADATA_INVALID_FORM))
    ));
    check("c4_format_version_2_bytes", r, 0);
    // d: no format_version row
    let r = edited("d", Contact::Valid, |c| {
        c.execute("DELETE FROM meta WHERE name = 'format_version'", [])
            .unwrap();
    });
    check("d_meta_format_version_row_absent", r, 0);
    // f: no meta_mac row
    let r = edited("f", Contact::Valid, |c| {
        c.execute("DELETE FROM meta WHERE name = 'meta_mac'", [])
            .unwrap();
    });
    assert!(matches!(
        r,
        Err(StoreError::Corrupted(METADATA_INVALID_FORM))
    ));
    check("f_meta_mac_row_absent", r, 0);
    // no kek_salt row; kek_salt of the wrong length; meta_mac of the wrong length; a TEXT value
    for (tag, sql) in [
        ("nosalt", "DELETE FROM meta WHERE name = 'kek_salt'"),
        (
            "shortsalt",
            "UPDATE meta SET value = x'0102' WHERE name = 'kek_salt'",
        ),
        (
            "shortmac",
            "UPDATE meta SET value = x'0102' WHERE name = 'meta_mac'",
        ),
    ] {
        let r = edited(tag, Contact::None, |c| {
            c.execute(sql, []).unwrap();
        });
        let e = r.unwrap_err();
        assert!(
            matches!(e, StoreError::Corrupted(METADATA_INVALID_FORM)),
            "{tag}: {e}"
        );
        assert!(e.is_integrity_failure());
    }
}

#[test]
fn meta_table_dropped_cannot_be_read() {
    let r = edited("g5", Contact::Valid, |c| {
        c.execute("DROP TABLE meta", []).unwrap();
    });
    assert!(matches!(
        r,
        Err(StoreError::Corrupted(METADATA_CANNOT_BE_READ))
    ));
    check("g5_meta_table_dropped", r, 0);
}

#[test]
fn changed_meta_mac_is_wrong_password() {
    let r = edited("g4", Contact::Valid, |c| flip_meta(c, "meta_mac"));
    let e = r.as_ref().err().unwrap();
    assert!(matches!(e, StoreError::WrongPassword));
    assert!(!e.is_integrity_failure()); // WrongPasswordError is not a CorruptedStoreError
    check("g4_meta_mac_value_changed", r, 0);
    // a changed kek_salt is the same refusal (meta_mac covers the salt)
    let r = edited("salt", Contact::None, |c| flip_meta(c, "kek_salt"));
    assert!(matches!(r, Err(StoreError::WrongPassword)));
}

#[test]
fn missing_protocol_table_and_column() {
    let r = edited("e5", Contact::Valid, |c| {
        c.execute("DROP TABLE time_floor", []).unwrap();
    });
    match r.as_ref().err().unwrap() {
        StoreError::Layout { text, detail } => {
            assert_eq!(*text, PROTOCOL_TABLE_MISSING);
            assert!(detail.contains("time_floor"), "{detail}");
        }
        other => panic!("{other}"),
    }
    check("e5_layout_missing_table_time_floor", r, 0);

    let r = edited("e4", Contact::Valid, |c| {
        c.execute("ALTER TABLE nonce_cache DROP COLUMN expires_at_ms", [])
            .unwrap();
    });
    match r.as_ref().err().unwrap() {
        StoreError::Layout { text, detail } => {
            assert_eq!(*text, PROTOCOL_COLUMN_MISSING);
            assert!(
                detail.contains("nonce_cache") && detail.contains("expires_at_ms"),
                "{detail}"
            );
        }
        other => panic!("{other}"),
    }
    check("e4_layout_missing_column_nonce_cache", r, 0);
}

/// Python opens these bases: it checks only that the protocol tables and columns are present,
/// and extra columns, indexes and tables are allowed (`storage.py:1671`, `:3467`, `:3812`;
/// `read_expected_v2.json`, e1-e3). Decision of task 209, item 1: the Rust opening matches
/// Python (parity of the layout), so all of these open without a refusal and without events.
#[test]
fn extra_columns_indexes_and_tables_are_accepted_like_python() {
    for (case, sql) in [
        (
            "e1_layout_extra_column_contacts",
            "ALTER TABLE contacts ADD COLUMN extra INTEGER",
        ),
        (
            "e2_layout_extra_column_prekeys",
            "ALTER TABLE prekeys ADD COLUMN extra INTEGER",
        ),
        (
            "e3_layout_extra_column_nonce_cache",
            "ALTER TABLE nonce_cache ADD COLUMN extra INTEGER",
        ),
    ] {
        assert_eq!(expected(case), "opens", "Python opens {case}");
        let r = edited(case, Contact::Valid, |c| {
            c.execute(sql, []).unwrap();
        });
        let s = r.unwrap_or_else(|e| panic!("{case}: refused: {e}"));
        assert!(s.events().is_empty(), "{case}");
        assert_eq!(s.contacts_rejected_rows(), 0, "{case}");
    }
    // an extra index (Python does not look at indexes at all)
    let s = edited("index", Contact::Valid, |c| {
        c.execute("CREATE INDEX extra_ix ON contacts (added_at_ms)", [])
            .unwrap();
    })
    .unwrap();
    assert!(s.events().is_empty());
    // an extra table
    let s = edited("table", Contact::Valid, |c| {
        c.execute("CREATE TABLE extra_table (x INTEGER)", [])
            .unwrap();
    })
    .unwrap();
    assert!(s.events().is_empty());
}

/// Python opens a base without `prekeys.nonce` (or `ciphertext`): the columns it checks at
/// opening are not these (task 209, item 1; the prekeys are read later, not at opening).
#[test]
fn missing_prekeys_nonce_or_ciphertext_opens_like_python() {
    for column in ["nonce", "ciphertext"] {
        let r = edited("prekey_col", Contact::Valid, |c| {
            c.execute(&format!("ALTER TABLE prekeys DROP COLUMN {column}"), [])
                .unwrap();
        });
        let s = r.unwrap_or_else(|e| panic!("prekeys.{column} missing: refused: {e}"));
        assert!(s.events().is_empty(), "{column}");
    }
}

#[test]
fn state_macs_of_prekeys_and_contacts() {
    // g2: no prekeys_state_mac row is "does not match", not "is missing"
    let r = edited("g2", Contact::Valid, |c| {
        c.execute("DELETE FROM meta WHERE name = 'prekeys_state_mac'", [])
            .unwrap();
    });
    match r.as_ref().err().unwrap() {
        StoreError::RowMac { table, text } => {
            assert_eq!(*table, "prekeys");
            assert_eq!(text, "state MAC of the prekey table does not match");
        }
        other => panic!("{other}"),
    }
    check("g2_prekeys_state_mac_row_absent", r, 0);

    // g1: no contacts_state_mac row is "is missing"
    let r = edited("g1", Contact::Valid, |c| {
        c.execute("DELETE FROM meta WHERE name = 'contacts_state_mac'", [])
            .unwrap();
    });
    assert!(matches!(
        r,
        Err(StoreError::RowMac {
            table: "contacts",
            ..
        })
    ));
    check("g1_contacts_state_mac_row_absent", r, 0);

    // g3: a changed contacts_state_mac
    let r = edited("g3", Contact::Valid, |c| flip_meta(c, "contacts_state_mac"));
    match r.as_ref().err().unwrap() {
        StoreError::RowMac { table, text } => {
            assert_eq!(*table, "contacts");
            assert_eq!(text, "state MAC of the address book does not match");
        }
        other => panic!("{other}"),
    }
    assert!(r.as_ref().err().unwrap().is_integrity_failure());
    check("g3_contacts_state_mac_value_changed", r, 0);
}

#[test]
fn a_changed_row_mac_of_a_contact_changes_the_state() {
    // b2: the row_mac itself is changed, the state MAC is not: the state does not match
    let r = edited("b2", Contact::Valid, |c| {
        flip_column(c, "contacts", "row_mac")
    });
    assert!(matches!(
        r,
        Err(StoreError::RowMac {
            table: "contacts",
            ..
        })
    ));
    check("b2_contacts_row_mac_byte_flipped", r, 0);
}

#[test]
fn a_bad_contact_row_with_a_matching_state_is_counted_not_refused() {
    // b1, b3: a field is changed, row_mac and state are as before: the row does not pass its MAC
    let r = edited("b1", Contact::Valid, |c| {
        flip_column(c, "contacts", "display_name")
    });
    check("b1_contacts_display_name_byte_flipped", r, 1);
    let r = edited("b3", Contact::Valid, |c| {
        flip_column(c, "contacts", "onion_address")
    });
    check("b3_contacts_onion_address_byte_flipped", r, 1);
    // a row with a wrong row_mac, the state computed over the stored MACs
    let b = build("badrow", &test_kek(), Contact::BadRowMac);
    let s = open(&b).unwrap();
    assert_eq!(s.contacts_rejected_rows(), 1);
    let n: i64 = s
        .__connection()
        .query_row("SELECT count(*) FROM contacts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 1); // the row is there, it is only not accepted
}

#[test]
fn every_python_case_is_covered_by_a_test() {
    // The names used by `check` are asserted to be in `ALL_CASES`; this lists which test covers
    // which case, and fails if the JSON gets a case that is not listed here.
    let covered: [(&str, &str); 21] = [
        ("a_normal_after_create", "positive_path_empty_base_opens"),
        (
            "a2_normal_with_contact",
            "positive_path_with_a_valid_contact_opens",
        ),
        (
            "b1_contacts_display_name_byte_flipped",
            "a_bad_contact_row_with_a_matching_state_is_counted_not_refused",
        ),
        (
            "b2_contacts_row_mac_byte_flipped",
            "a_changed_row_mac_of_a_contact_changes_the_state",
        ),
        (
            "b3_contacts_onion_address_byte_flipped",
            "a_bad_contact_row_with_a_matching_state_is_counted_not_refused",
        ),
        ("c1_format_version_03", "format_version_3_and_0_are_unknown"),
        (
            "c2_format_version_01",
            "format_version_1_is_version_changed",
        ),
        ("c3_format_version_00", "format_version_3_and_0_are_unknown"),
        ("c4_format_version_2_bytes", "invalid_form_of_meta"),
        ("d_meta_format_version_row_absent", "invalid_form_of_meta"),
        (
            "e1_layout_extra_column_contacts",
            "extra_columns_indexes_and_tables_are_accepted_like_python",
        ),
        (
            "e2_layout_extra_column_prekeys",
            "extra_columns_indexes_and_tables_are_accepted_like_python",
        ),
        (
            "e3_layout_extra_column_nonce_cache",
            "extra_columns_indexes_and_tables_are_accepted_like_python",
        ),
        (
            "e4_layout_missing_column_nonce_cache",
            "missing_protocol_table_and_column",
        ),
        (
            "e5_layout_missing_table_time_floor",
            "missing_protocol_table_and_column",
        ),
        ("f_meta_mac_row_absent", "invalid_form_of_meta"),
        (
            "g1_contacts_state_mac_row_absent",
            "state_macs_of_prekeys_and_contacts",
        ),
        (
            "g2_prekeys_state_mac_row_absent",
            "state_macs_of_prekeys_and_contacts",
        ),
        (
            "g3_contacts_state_mac_value_changed",
            "state_macs_of_prekeys_and_contacts",
        ),
        (
            "g4_meta_mac_value_changed",
            "changed_meta_mac_is_wrong_password",
        ),
        ("g5_meta_table_dropped", "meta_table_dropped_cannot_be_read"),
    ];
    let names: Vec<String> = expected_cases().into_iter().map(|(n, _)| n).collect();
    let listed: Vec<&str> = covered.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, listed);
}

// ----------------------------------------------------------------------------- integrity events

#[test]
fn a_bad_contacts_row_gives_one_event_without_row_data() {
    let s = edited("ev", Contact::Valid, |c| {
        flip_column(c, "contacts", "display_name")
    })
    .unwrap();
    let ev = s.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].table, "contacts");
    assert_eq!(ev[0].code(), "STORE_INTEGRITY_FAILED");
    assert_eq!(s.contacts_rejected_rows(), ev.len());
    // storage.py:623-626: only the code is logged, no table, key or reason
    assert_eq!(ev[0].to_string(), "STORE_INTEGRITY_FAILED");
    assert!(!ev[0].to_string().contains("contacts"));
    // a base with no bad row has no events
    let s = edited("ev0", Contact::Valid, |_| {}).unwrap();
    assert!(s.events().is_empty());
    assert_eq!(s.contacts_rejected_rows(), 0);
}

#[test]
fn a_refused_opening_has_no_events_but_is_an_integrity_failure() {
    // the error carries no event list: `events()` exists only on an opened store
    let e = edited("evref", Contact::Valid, |c| {
        flip_meta(c, "contacts_state_mac")
    })
    .expect_err("refused");
    assert!(e.is_integrity_failure());
    // a wrong password is not an integrity failure
    let e = edited("evpw", Contact::None, |c| flip_meta(c, "meta_mac")).expect_err("refused");
    assert!(matches!(e, StoreError::WrongPassword), "{e}");
    assert!(!e.is_integrity_failure());
}

// ------------------------------------------- events together with a refusal (task 210b)

/// A bad `contacts` row, then the refusal at step 14 (layout): the event comes with the error.
#[test]
fn layout_refusal_after_a_bad_contacts_row_carries_the_event() {
    let e = edited("wev_a", Contact::Valid, |c| {
        flip_column(c, "contacts", "display_name");
        c.execute("DROP TABLE time_floor", []).unwrap();
    })
    .expect_err("refused");
    assert!(matches!(e, StoreError::WithEvents { .. }), "{e}");
    assert_eq!(
        e.to_string().split(':').next().unwrap(),
        PROTOCOL_TABLE_MISSING
    );
    assert!(e.to_string().starts_with("protocol table is missing"));
    assert_eq!(e.events().len(), 1);
    assert_eq!(e.events()[0].table, "contacts");
    assert_eq!(e.events()[0].code(), "STORE_INTEGRITY_FAILED");
    assert!(e.is_integrity_failure());
}

/// The same refusal without a bad row: no events, the error is not wrapped.
#[test]
fn layout_refusal_without_a_bad_row_is_not_wrapped() {
    let e = edited("wev_b", Contact::Valid, |c| {
        c.execute("DROP TABLE time_floor", []).unwrap();
    })
    .expect_err("refused");
    match &e {
        StoreError::Layout { text, .. } => assert_eq!(*text, PROTOCOL_TABLE_MISSING),
        other => panic!("{other}"),
    }
    assert!(e.events().is_empty());
}

/// Refusal by the state MAC of `contacts` (step 12) comes before the events (`storage.py:3509-3522`).
#[test]
fn contacts_state_mac_refusal_has_no_events() {
    let e = edited("wev_c", Contact::Valid, |c| {
        flip_column(c, "contacts", "display_name");
        flip_meta(c, "contacts_state_mac");
    })
    .expect_err("refused");
    assert!(!matches!(e, StoreError::WithEvents { .. }), "{e}");
    assert!(e.events().is_empty());
    assert!(e.is_integrity_failure());
}

/// Refusal of the `messages` version (step 13) after a bad `contacts` row.
#[test]
fn messages_refusal_after_a_bad_contacts_row_carries_the_event() {
    let e = edited("wev_d", Contact::Valid, |c| {
        flip_column(c, "contacts", "display_name");
        c.execute("DROP TABLE messages", []).unwrap();
    })
    .expect_err("refused");
    assert!(matches!(e, StoreError::WithEvents { .. }), "{e}");
    assert_eq!(
        e.to_string(),
        "conversation: unsupported table format version"
    );
    assert_eq!(e.events().len(), 1);
    assert_eq!(e.events()[0].table, "contacts");
}

/// A successful opening still returns the event on the store.
#[test]
fn successful_opening_still_has_its_event() {
    let s = edited("wev_e", Contact::Valid, |c| {
        flip_column(c, "contacts", "display_name")
    })
    .unwrap();
    assert_eq!(s.events().len(), 1);
    assert_eq!(s.events()[0].table, "contacts");
}
