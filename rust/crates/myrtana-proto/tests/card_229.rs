//! Task 229, step 5.7: the contact card `myrtana:` and the address book against the Python
//! reference (`card.py`, `storage.py`, `core_entry.py` of format 2).
//!
//! `tests/data/proto_229/py_ref_229.json` is made by `gen_proto_229.py` from the real modules
//! (synthetic data only). The card is not signed in format 2: the checks are the SHA3-256
//! checksum and the strict Ed25519 points.
//!
//! Sections of the reference: `vectors` (seeds -> keys -> card -> onion address), `decode`
//! (texts, as hex of UTF-8, with the exact refusal texts), `encode_err`, `verify`, `onion_addr`
//! and `scenarios`: operations over a real keystore file. Rust replays every operation on a
//! `WriteStore` (a write transaction per step) and on a `ReadOnlyStore` opened on the same file
//! (the reads must agree on both) and compares the result string and the number of
//! `STORE_INTEGRITY_FAILED` events (`ev`) with Python. The damage is made through SQL, as the
//! generator does (no recomputed `row_mac` / state MAC, or recomputed with the known key).
//!
//! No known differences with Python remain (`GAP_*` are asserted to stay 0): `pin_status` and
//! `card_conflict` log one event per damaged `contacts` row that ends in `UNKNOWN`, and `card_add`
//! returns `BAD_ARG` for an invalid name / `added_at_ms`.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_crypto::ed25519;

use myrtana_proto::card::{
    self, CARD_B32_LEN, CARD_CHECKSUM_DOMAIN, CARD_PREFIX, CardError, PinStatus,
};
use myrtana_proto::node_layer::{self, CardImportCode, own_card, parse_card_for_import};
use myrtana_store::mac::{StatusMacKey, contacts_row_mac, contacts_state_mac};
use myrtana_store::read::{self, __open_read_only_with_kek, ReadOnlyStore, TABLE_CONTACTS};
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, WriteTx, with_write_transaction,
};
use myrtana_store::{
    __create_keystore_with_kek, __create_keystore_with_kek_and_seeds, IntegrityEvent,
    STORE_INTEGRITY_FAILED, StoreError,
};

const REF: &str = include_str!("data/proto_229/py_ref_229.json");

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

fn key32(b: &[u8]) -> Key32 {
    Key32::from_array(arr32(b))
}

// ------------------------------------------------------------------------------ the card

#[test]
fn card_constants() {
    let doc = reference();
    let c = doc.get("constants");
    assert_eq!(c.get("CARD_PREFIX").str(), CARD_PREFIX);
    assert_eq!(c.get("CARD_B32_LEN").num(), CARD_B32_LEN as i64);
    assert_eq!(
        c.get("CARD_CHECKSUM_DOMAIN").str().as_bytes(),
        CARD_CHECKSUM_DOMAIN
    );
    assert_eq!(CARD_B32_LEN, 106);
    assert_eq!(CARD_PREFIX, "myrtana:");
}

/// Both directions: Rust makes the Python card from the keys of the seeds, and parses it back;
/// the keys of the seeds are those of `ed25519::public_from_seed`.
#[test]
fn vectors_python_card_both_ways() {
    let doc = reference();
    let vectors = doc.get("vectors").arr();
    assert_eq!(vectors.len(), 5);
    for v in vectors {
        let name = v.get("name").str();
        let onion_pub = v.get("onion_pub").hex();
        let ik_pub = v.get("ik_pub").hex();
        let want_card = v.get("card").str();
        assert_eq!(
            ed25519::public_from_seed(&key32(&v.get("onion_seed").hex())).as_slice(),
            onion_pub.as_slice(),
            "{name}: onion key of the seed"
        );
        assert_eq!(
            ed25519::public_from_seed(&key32(&v.get("ik_seed").hex())).as_slice(),
            ik_pub.as_slice(),
            "{name}: IK of the seed"
        );
        // Rust -> the Python card
        assert_eq!(
            card::encode_card(&onion_pub, &ik_pub).unwrap(),
            want_card,
            "{name}: encode"
        );
        assert_eq!(want_card.len(), CARD_PREFIX.len() + CARD_B32_LEN);
        // the Python card -> Rust
        let (o, i) = card::decode_card(want_card).unwrap();
        assert_eq!(o.as_slice(), onion_pub.as_slice(), "{name}: onion key");
        assert_eq!(i.as_slice(), ik_pub.as_slice(), "{name}: IK");
        assert_eq!(
            card::onion_address_from_pubkey(&o).unwrap(),
            v.get("onion_address").str(),
            "{name}: address"
        );
        // the import step of the node layer
        let (addr, ik) = parse_card_for_import(want_card).unwrap();
        assert_eq!(addr, v.get("onion_address").str());
        assert_eq!(ik.as_slice(), ik_pub.as_slice());
        // the checksum is the first 2 bytes of SHA3-256(domain || onion || ik): a card with another
        // pair of keys but this checksum does not decode (see the `decode` cases); here only that
        // the function is deterministic and 2 bytes long
        assert_eq!(
            card::checksum(&arr32(&onion_pub), &arr32(&ik_pub)),
            card::checksum(&arr32(&onion_pub), &arr32(&ik_pub))
        );
    }
}

#[test]
fn decode_texts_and_refusals() {
    let doc = reference();
    let cases = doc.get("decode").arr();
    assert_eq!(cases.len(), DECODE_CASES, "the number of decode cases");
    let (mut ok, mut format, mut ik_err) = (0, 0, 0);
    for c in cases {
        let name = c.get("name").str();
        let text = String::from_utf8(c.get("text_hex").hex()).expect("utf-8");
        let want = c.get("res").str();
        let got = match card::decode_card(&text) {
            Ok((o, i)) => format!("ok:{},{}", hex(&o), hex(&i)),
            Err(e) => format!("err:{e}"),
        };
        assert_eq!(got, want, "decode case {name}");
        // the node layer: any refusal is BAD_ARG, the text of the card is not in it
        match parse_card_for_import(&text) {
            Ok((addr, ik)) => {
                assert!(want.starts_with("ok:"), "{name}");
                let (o, i) = card::decode_card(&text).unwrap();
                assert_eq!(addr, card::onion_address_from_pubkey(&o).unwrap());
                assert_eq!(ik, i);
            }
            Err(code) => {
                assert!(want.starts_with("err:"), "{name}");
                assert_eq!(code, CardImportCode::BadArg, "{name}");
            }
        }
        match want {
            w if w.starts_with("ok:") => ok += 1,
            "err:contact card: invalid format" => format += 1,
            "err:contact card: invalid identity key" => ik_err += 1,
            other => panic!("{name}: unexpected text {other}"),
        }
    }
    // every kind of result is exercised
    assert_eq!((ok, format, ik_err), (DECODE_OK, DECODE_FORMAT, DECODE_IK));
    assert_eq!(CardError::Format.text(), "contact card: invalid format");
    assert_eq!(
        CardError::IdentityKey.text(),
        "contact card: invalid identity key"
    );
}

const DECODE_CASES: usize = 71;
const DECODE_OK: usize = 14;
const DECODE_FORMAT: usize = 51;
const DECODE_IK: usize = 6;

#[test]
fn encode_key_length_refusals() {
    let doc = reference();
    let cases = doc.get("encode_err").arr();
    assert_eq!(cases.len(), 7);
    for c in cases {
        let name = c.get("name").str();
        let got = match card::encode_card(&c.get("onion_hex").hex(), &c.get("ik_hex").hex()) {
            Ok(_) => "ok".to_string(),
            Err(e) => format!("err:{e}"),
        };
        assert_eq!(got, c.get("res").str(), "encode case {name}");
    }
}

#[test]
fn verify_against_card_python() {
    let doc = reference();
    let cases = doc.get("verify").arr();
    assert_eq!(cases.len(), 11);
    let (mut yes, mut no) = (0, 0);
    for c in cases {
        let name = c.get("name").str();
        let got = card::verify_against_card(&c.get("card_pub").hex(), &c.get("ik_b").hex());
        let want = c.get("res").str();
        assert_eq!(if got { "b:1" } else { "b:0" }, want, "verify case {name}");
        if got {
            yes += 1;
        } else {
            no += 1;
        }
    }
    assert_eq!((yes, no), (2, 9));
}

#[test]
fn onion_address_python() {
    let doc = reference();
    let cases = doc.get("onion_addr").arr();
    assert_eq!(cases.len(), 7);
    for c in cases {
        let name = c.get("name").str();
        let got = match card::onion_address_from_pubkey(&c.get("pub").hex()) {
            Ok(a) => format!("ok:{a}"),
            Err(e) => format!("err:{e}"),
        };
        assert_eq!(got, c.get("res").str(), "onion address case {name}");
    }
}

// ------------------------------------------------------------------------------ store scenarios

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p =
            std::env::temp_dir().join(format!("myrtana-proto-t229-{}-{nanos}", std::process::id()));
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

struct State {
    // dropped before the folder
    ro: ReadOnlyStore,
    store: WriteStore,
    _dir: TempDir,
}

impl State {
    fn new(seeds: Option<(Key32, Key32)>) -> Self {
        let dir = TempDir::new();
        let path = dir.0.join("keys.sqlite");
        match seeds {
            Some((ik, onion)) => __create_keystore_with_kek_and_seeds(
                &path,
                &kek(),
                &[9; SALT_LEN],
                &ik,
                &onion,
                &[7; 12],
            )
            .unwrap(),
            None => __create_keystore_with_kek(&path, &kek(), &[9; SALT_LEN]).unwrap(),
        }
        let store = __open_for_write_with_kek(&path, kek(), nonces()).unwrap();
        let ro = __open_read_only_with_kek(&path, kek()).unwrap();
        Self {
            ro,
            store,
            _dir: dir,
        }
    }
}

/// `(result, events)` of one step.
type Step = (String, usize);

fn events_ok(events: &[IntegrityEvent]) -> usize {
    for e in events {
        assert_eq!(e.table, TABLE_CONTACTS);
        assert_eq!(e.code(), STORE_INTEGRITY_FAILED);
    }
    events.len()
}

fn err_step(e: &StoreError) -> Step {
    (format!("err:{e}"), events_ok(e.events()))
}

/// The read of `ReadOnlyStore` and `WriteTx` that is not in the traits of the crate.
trait Book {
    fn by_onion(&self, addr: &str) -> Result<Option<read::Contact>, StoreError>;
}

impl Book for ReadOnlyStore {
    fn by_onion(&self, addr: &str) -> Result<Option<read::Contact>, StoreError> {
        self.address_book_get_by_onion(addr)
    }
}

impl Book for WriteTx<'_> {
    fn by_onion(&self, addr: &str) -> Result<Option<read::Contact>, StoreError> {
        self.address_book_get_by_onion(addr)
    }
}

/// The reads that both stores have. `ev` of a `RowMac` refusal of `address_book_get_by_onion` is
/// the caller's (the store returns no event with it); Python logs exactly one.
fn read_step<S>(s: &S, name: &str, a: &[Json]) -> Step
where
    S: Book + card::AddressBookByOnion + node_layer::AddressBookHas,
{
    match name {
        "has" => match s.address_book_has(&arr32(&a[1].hex())) {
            Ok(h) => (
                if h.present { "b:1" } else { "b:0" }.to_string(),
                events_ok(&h.events),
            ),
            Err(e) => err_step(&e),
        },
        "get_by_onion" => match s.by_onion(a[1].str()) {
            Ok(None) => ("none".to_string(), 0),
            Ok(Some(c)) => (
                format!("c:{},{},{}", hex(&c.ik), c.display_name, c.added_at_ms),
                0,
            ),
            Err(e) => {
                let ev = usize::from(
                    matches!(&e, StoreError::RowMac { table, .. } if *table == TABLE_CONTACTS),
                );
                (format!("err:{e}"), ev)
            }
        },
        "pin" => {
            let mut ev = Vec::new();
            let r = card::pin_status(s, a[1].str(), &a[2].hex(), &mut ev);
            (
                match r {
                    Ok(p) => p.as_str().to_string(),
                    Err(e) => format!("err:{e}"),
                },
                events_ok(&ev),
            )
        }
        "conflict" => {
            let mut ev = Vec::new();
            let r = node_layer::card_conflict(s, a[1].str(), &arr32(&a[2].hex()), &mut ev);
            (
                match r {
                    Ok(None) => "none".to_string(),
                    Ok(Some(c)) => c.as_str().to_string(),
                    Err(e) => format!("err:{e}"),
                },
                events_ok(&ev),
            )
        }
        other => panic!("not a read of both stores: {other}"),
    }
}

fn prepare_step(ro: &ReadOnlyStore, addr: &str, ik: &[u8; 32]) -> Step {
    let mut ev = Vec::new();
    let r = node_layer::card_prepare(ro, addr, ik, &mut ev);
    (
        match r {
            Ok(Ok(node_ik)) => format!("ik:{}", hex(&node_ik)),
            Ok(Err(code)) => code.as_str().to_string(),
            Err(e) => format!("err:{e}"),
        },
        events_ok(&ev),
    )
}

fn exec(st: &State, sql: &str) {
    st.store.__connection().execute_batch(sql).unwrap();
}

fn fix_state(st: &State) {
    let key = StatusMacKey::derive(&kek());
    let conn = st.store.__connection();
    let mut stmt = conn
        .prepare("SELECT row_mac FROM contacts ORDER BY ik")
        .unwrap();
    let macs: Vec<[u8; 32]> = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|b| arr32(&b.unwrap()))
        .collect();
    drop(stmt);
    let state = contacts_state_mac(&key, &macs);
    conn.execute_batch(&format!(
        "UPDATE meta SET value = x'{}' WHERE name = 'contacts_state_mac'",
        hex(&state)
    ))
    .unwrap();
}

fn corrupt(st: &State, kind: &str, ik: &[u8], fix: bool) {
    let w = format!("WHERE ik = x'{}'", hex(ik));
    let sql = match kind {
        "added_at_ms" => format!("UPDATE contacts SET added_at_ms = added_at_ms + 1 {w}"),
        "ver" => format!("UPDATE contacts SET ver = ver + 1 {w}"),
        "row_mac" => format!("UPDATE contacts SET row_mac = zeroblob(32) {w}"),
        "name_ct" => format!("UPDATE contacts SET display_name = substr(display_name, 1, 29) {w}"),
        "name_ct_flip" => {
            let mut blob: Vec<u8> = st
                .store
                .__connection()
                .query_row(&format!("SELECT display_name FROM contacts {w}"), [], |r| {
                    r.get(0)
                })
                .unwrap();
            *blob.last_mut().unwrap() ^= 0x01;
            format!("UPDATE contacts SET display_name = x'{}' {w}", hex(&blob))
        }
        other => panic!("unknown damage {other}"),
    };
    exec(st, &sql);
    if fix {
        fix_state(st);
    }
}

/// The target row gets the blind index of the source row (which is deleted); `row_mac` and the
/// state MAC are recomputed with the known key: the decrypted address is not the asked one.
fn forge_index(st: &State, target: &[u8], source: &[u8]) {
    let key = StatusMacKey::derive(&kek());
    let conn = st.store.__connection();
    let idx: Vec<u8> = conn
        .query_row(
            &format!(
                "SELECT onion_index FROM contacts WHERE ik = x'{}'",
                hex(source)
            ),
            [],
            |r| r.get(0),
        )
        .unwrap();
    conn.execute_batch(&format!(
        "DELETE FROM contacts WHERE ik = x'{}'",
        hex(source)
    ))
    .unwrap();
    let (onion_ct, name_ct, added, ver): (Vec<u8>, Vec<u8>, i64, i64) = conn
        .query_row(
            &format!(
                "SELECT onion_address, display_name, added_at_ms, ver FROM contacts \
                 WHERE ik = x'{}'",
                hex(target)
            ),
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    let onion_ct: [u8; 90] = onion_ct.as_slice().try_into().unwrap();
    let mac = contacts_row_mac(
        &key,
        &arr32(target),
        &arr32(&idx),
        &onion_ct,
        &name_ct,
        added,
        ver,
    )
    .unwrap();
    conn.execute_batch(&format!(
        "UPDATE contacts SET onion_index = x'{}', row_mac = x'{}' WHERE ik = x'{}'",
        hex(&idx),
        hex(&mac),
        hex(target)
    ))
    .unwrap();
    fix_state(st);
}

/// What the replay counted: the known differences and the coverage.
#[derive(Default)]
struct Tally {
    kinds: BTreeSet<String>,
    total: usize,
    errors: usize,
    with_events: usize,
    both_stores: usize,
    /// `UNKNOWN` / `STORAGE_ERROR` with a different number of events than Python (must stay 0).
    gap_pin_event: usize,
    /// `card_add`: `BAD_ARG` of Python but an `err:` in Rust (must stay 0).
    gap_card_add: usize,
}

fn run_op(st: &mut State, op: &Json, t: &mut Tally) -> Step {
    let a = op.arr();
    let name = a[0].str();
    t.kinds.insert(name.to_string());
    match name {
        "has" | "get_by_onion" | "pin" | "conflict" => {
            let via_tx = with_write_transaction(&mut st.store, |tx| Ok(read_step(tx, name, a)))
                .expect("a read step does not fail");
            let via_ro = read_step(&st.ro, name, a);
            assert_eq!(
                via_tx, via_ro,
                "{name}: the write transaction and the read-only store"
            );
            t.both_stores += 1;
            via_ro
        }
        "list" => match st.ro.address_book_list() {
            Ok(l) => {
                let rows: Vec<String> = l
                    .items
                    .iter()
                    .map(|c| {
                        format!(
                            "{},{},{},{}",
                            hex(&c.ik),
                            c.onion_address,
                            c.display_name,
                            c.added_at_ms
                        )
                    })
                    .collect();
                (format!("l:{}", rows.join(";")), events_ok(&l.events))
            }
            Err(e) => err_step(&e),
        },
        "store_add" => {
            let r = with_write_transaction(&mut st.store, |tx| {
                tx.address_book_add(&arr32(&a[1].hex()), a[2].str(), a[3].str(), a[4].num())
            });
            match r {
                Ok(()) => ("ok".to_string(), 0),
                Err(e) => err_step(&e),
            }
        }
        "prepare" => prepare_step(&st.ro, a[1].str(), &arr32(&a[2].hex())),
        "prepare_card" => {
            // not UTF-8: Python's `str` cannot be made (`UnicodeDecodeError` is a `ValueError`
            // there), the Rust API takes a `&str`: the same `BAD_ARG`
            match String::from_utf8(a[1].hex()) {
                Err(_) => ("BAD_ARG".to_string(), 0),
                Ok(text) => match parse_card_for_import(&text) {
                    Err(code) => (code.as_str().to_string(), 0),
                    Ok((addr, ik)) => prepare_step(&st.ro, &addr, &ik),
                },
            }
        }
        "card_add" => {
            let mut ev = Vec::new();
            let r = with_write_transaction(&mut st.store, |tx| {
                node_layer::card_add(
                    tx,
                    a[1].str(),
                    &arr32(&a[2].hex()),
                    a[3].str(),
                    a[4].num(),
                    &mut ev,
                )
            });
            let res = match r {
                Ok(None) => "ok".to_string(),
                Ok(Some(c)) => c.as_str().to_string(),
                Err(e) => format!("err:{e}"),
            };
            (res, events_ok(&ev))
        }
        "own_card" => (
            own_card(&st.ro).unwrap().unwrap_or_else(|| "none".into()),
            0,
        ),
        "corrupt" => {
            corrupt(
                st,
                a[1].str(),
                &a[2].hex(),
                matches!(a[3], Json::Bool(true)),
            );
            ("ok".to_string(), 0)
        }
        "forge_index" => {
            forge_index(st, &a[1].hex(), &a[2].hex());
            ("ok".to_string(), 0)
        }
        other => panic!("unknown operation {other:?}"),
    }
}

fn replay(sc: &Json, t: &mut Tally) {
    let name = sc.get("name").str();
    let ops = sc.get("ops").arr();
    let res = sc.get("res").arr();
    let ev = sc.get("ev").arr();
    assert_eq!(ops.len(), res.len(), "{name}: ops and results");
    assert_eq!(ops.len(), ev.len(), "{name}: ops and events");
    assert!(!ops.is_empty(), "{name}: no operations");
    let seeds = match sc.get("seeds") {
        Json::Null => None,
        s => Some((key32(&s.arr()[0].hex()), key32(&s.arr()[1].hex()))),
    };
    let mut st = State::new(seeds);
    for (i, (op, want)) in ops.iter().zip(res).enumerate() {
        let a = op.arr();
        let kind = a[0].str();
        let (got, got_ev) = run_op(&mut st, op, t);
        let want = want.str();
        let want_ev = usize::try_from(ev[i].num()).unwrap();
        let ctx = format!(
            "scenario {name}, operation {i}: {kind} {:?}",
            a[1..a.len().min(3)]
                .iter()
                .map(|j| match j {
                    Json::Str(s) if s.len() > 12 => format!("{}..", &s[..12]),
                    Json::Str(s) => s.clone(),
                    other => format!("{other:?}"),
                })
                .collect::<Vec<_>>()
        );
        // the known differences, asserted exactly
        let pin_unknown = matches!(
            kind,
            "pin" | "conflict" | "prepare" | "prepare_card" | "card_add"
        ) && (want == "UNKNOWN" || want == "STORAGE_ERROR");
        assert_eq!(got, want, "{ctx}");
        assert_eq!(got_ev, want_ev, "{ctx}: events");
        t.gap_card_add +=
            usize::from(kind == "card_add" && want == "BAD_ARG" && got.starts_with("err:"));
        t.gap_pin_event += usize::from(pin_unknown && got_ev != want_ev);
        t.total += 1;
        t.errors += usize::from(got.starts_with("err:"));
        t.with_events += usize::from(want_ev > 0);
    }
}

#[test]
fn replay_python_scenarios() {
    let doc = reference();
    let scenarios = doc.get("scenarios").arr();
    assert_eq!(scenarios.len(), 17, "the number of scenarios");
    let mut t = Tally::default();
    for sc in scenarios {
        replay(sc, &mut t);
    }
    assert_eq!(t.total, TOTAL_OPS, "the number of replayed operations");
    for k in [
        "has",
        "get_by_onion",
        "list",
        "store_add",
        "pin",
        "conflict",
        "prepare",
        "prepare_card",
        "card_add",
        "own_card",
        "corrupt",
        "forge_index",
    ] {
        assert!(t.kinds.contains(k), "operation {k} was not replayed");
    }
    assert_eq!(t.errors, ERRORS, "the refusals are exercised");
    assert_eq!(t.with_events, WITH_EVENTS, "the operations with an event");
    assert_eq!(
        t.both_stores, BOTH_STORES,
        "the reads checked on both stores"
    );
    assert_eq!(
        t.gap_pin_event, GAP_PIN_EVENT,
        "pin_status: events as in Python"
    );
    assert_eq!(
        t.gap_card_add, GAP_CARD_ADD,
        "card_add: BAD_ARG as in Python"
    );
}

const TOTAL_OPS: usize = 427;
const ERRORS: usize = 39;
const WITH_EVENTS: usize = 122;
const BOTH_STORES: usize = 246;
const GAP_PIN_EVENT: usize = 0;
const GAP_CARD_ADD: usize = 0;

// ------------------------------------------------------------------------------ own checks

/// Not from the reference: the texts of `pin_status` and of the codes of the import.
#[test]
fn texts_of_codes() {
    assert_eq!(PinStatus::None.as_str(), "NONE");
    assert_eq!(PinStatus::Match.as_str(), "MATCH");
    assert_eq!(PinStatus::Mismatch.as_str(), "MISMATCH");
    assert_eq!(PinStatus::Unknown.as_str(), "UNKNOWN");
    for (c, s) in [
        (CardImportCode::BadArg, "BAD_ARG"),
        (CardImportCode::PinMismatch, "PIN_MISMATCH"),
        (CardImportCode::ContactExists, "CONTACT_EXISTS"),
        (CardImportCode::StorageError, "STORAGE_ERROR"),
        (CardImportCode::NodeNeedsMnemonic, "NODE_NEEDS_MNEMONIC"),
        (CardImportCode::OwnCard, "OWN_CARD"),
    ] {
        assert_eq!(c.as_str(), s);
    }
}

/// No seeds - `own_card` is `None`; an empty book has nothing.
#[test]
fn own_card_needs_seeds() {
    let st = State::new(None);
    assert!(st.ro.node_seeds().unwrap().is_none());
    assert!(own_card(&st.ro).unwrap().is_none());
    let h = st.ro.address_book_has(&[1u8; 32]).unwrap();
    assert!(!h.present && h.events.is_empty());
}
