//! Task 212b, the byte comparison with Python: the blind index and the sealed blobs of the
//! contacts fields, the message body and the pool keys.
//!
//! `tests/data/gen_write_ops_ref.py` builds a base with `KeyStore` (a fixed password and salt, every
//! `os.urandom` call recorded) and runs `address_book_add` x2, `address_book_rename`, `messages_put`
//! x3, `alice_store_pool` (100 keys), `alice_set_status` (USED, DEPRECATED). This test creates the
//! base with the KEK of the same password (`derive_kek`, Argon2id), runs the same operations through
//! `WriteTx` with a `NonceSource` that returns the recorded nonces in order, and compares the
//! logical dump of every table with `tests/data/write_ops_dump_v2.txt`. The password is a constant
//! of the generator and of this test; it is not in the JSON.

use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::{SALT_LEN, derive_kek};
use myrtana_store::__create_keystore_with_kek;
use myrtana_store::mac::{AlicePoolStatus, MessageDirection, MessageStatus};
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, with_write_transaction,
};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};

const REFERENCE_JSON: &str = include_str!("data/write_ops_ref_v2.json");
const REFERENCE_DUMP: &str = include_str!("data/write_ops_dump_v2.txt");
/// The password of `tests/data/gen_write_ops_ref.py`.
const PASSWORD: &str = "myrtana-212b-write-ops-ref-test-password";

const CONTACT: [u8; 32] = [0x11; 32];
const IK_A: [u8; 32] = [0x21; 32];
const IK_B: [u8; 32] = [0x22; 32];
const ONION_A: &str = "qnoaxndcgogtgh3meln2odtki7n45p3p2hafxr3db2jfbt3trxj6idad.onion";
const ONION_B: &str = "bihv7hkesajjzaoatbx33mg3444i4dpewldgxa73idan644e4ripwiqd.onion";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-wopsref-{}-{nanos}",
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

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd hex length: {s}");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The salt and the nonces of the JSON (one `"hex"` per line in the `nonces` array).
fn reference() -> ([u8; SALT_LEN], Vec<[u8; 12]>) {
    let mut salt = None;
    let mut nonces = Vec::new();
    let mut in_nonces = false;
    for line in REFERENCE_JSON.lines() {
        let t = line.trim().trim_end_matches(',');
        if let Some(rest) = t.strip_prefix("\"salt_hex\": \"") {
            let v = unhex(rest.trim_end_matches('"'));
            salt = Some(<[u8; SALT_LEN]>::try_from(v.as_slice()).unwrap());
        } else if t.starts_with("\"nonces\"") {
            in_nonces = true;
        } else if in_nonces && t.starts_with(']') {
            in_nonces = false;
        } else if in_nonces {
            let v = unhex(t.trim_matches('"'));
            nonces.push(<[u8; 12]>::try_from(v.as_slice()).unwrap());
        }
    }
    (salt.expect("salt_hex"), nonces)
}

fn msg_id(i: u8) -> [u8; 16] {
    [i; 16]
}

fn key_id(i: u8) -> [u8; 4] {
    [i, 0, 0, 0]
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn val(v: ValueRef<'_>) -> String {
    match v {
        ValueRef::Null => "NULL".to_owned(),
        ValueRef::Integer(i) => i.to_string(),
        ValueRef::Real(f) => panic!("unexpected REAL {f}"),
        ValueRef::Text(t) => format!("'{}'", esc(std::str::from_utf8(t).unwrap())),
        ValueRef::Blob(b) => {
            let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
            format!("x'{hex}'")
        }
    }
}

/// The logical dump of `tests/data/gen_write_ops_ref.py` (the same as `write_tx.rs`).
fn logical_dump(path: &Path) -> String {
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut out = String::new();
    let mut st = c
        .prepare("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY name")
        .unwrap();
    let rows = st
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })
        .unwrap();
    for row in rows {
        let (t, n, tbl, sql) = row.unwrap();
        let sql = sql.map_or_else(|| "NULL".to_owned(), |s| esc(&s));
        out.push_str(&format!("M|{t}|{n}|{tbl}|{sql}\n"));
    }
    drop(st);
    let tables: Vec<String> = {
        let mut st = c
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    for t in tables {
        let n: i64 = c
            .query_row(
                &format!("SELECT COUNT(*) FROM pragma_table_info('{t}')"),
                [],
                |r| r.get(0),
            )
            .unwrap();
        let n = n as usize;
        let order: Vec<String> = (1..=n).map(|i| i.to_string()).collect();
        let sql = format!("SELECT * FROM \"{t}\" ORDER BY {}", order.join(","));
        let mut st = c.prepare(&sql).unwrap();
        let mut rows = st.query([]).unwrap();
        while let Some(r) = rows.next().unwrap() {
            let cells: Vec<String> = (0..n).map(|i| val(r.get_ref(i).unwrap())).collect();
            out.push_str(&format!("T|{t}|{}\n", cells.join("|")));
        }
    }
    out
}

/// The first difference: line number, the head of the line (the kind and the table) and the column.
fn first_difference(got: &str, want: &str) -> Option<String> {
    let g: Vec<&str> = got.lines().collect();
    let w: Vec<&str> = want.lines().collect();
    for i in 0..g.len().max(w.len()) {
        let (a, b) = (g.get(i).copied(), w.get(i).copied());
        if a == b {
            continue;
        }
        let (a, b) = (a.unwrap_or("<no line>"), b.unwrap_or("<no line>"));
        let (ca, cb): (Vec<&str>, Vec<&str>) = (a.split('|').collect(), b.split('|').collect());
        let col = (0..ca.len().max(cb.len()))
            .find(|&j| ca.get(j) != cb.get(j))
            .unwrap_or(0);
        return Some(format!(
            "line {} (kind/table: {}|{}), column {col}\n  rust:   {}\n  python: {}",
            i + 1,
            cb.first().unwrap_or(&""),
            cb.get(1).unwrap_or(&""),
            ca.get(col).unwrap_or(&"<none>"),
            cb.get(col).unwrap_or(&"<none>"),
        ));
    }
    None
}

#[test]
fn write_ops_dump_equals_the_python_reference() {
    let (salt, nonces) = reference();
    assert_eq!(nonces.len(), 108, "the recorded urandom calls");

    let kek = derive_kek(PASSWORD, &salt).unwrap();
    let dir = TempDir::new();
    let p = dir.0.join("keys.sqlite");
    __create_keystore_with_kek(&p, &kek, &salt).unwrap();

    let used = Rc::new(Cell::new(0usize));
    let source: Box<dyn NonceSource> = {
        let used = Rc::clone(&used);
        Box::new(move || {
            let i = used.get();
            used.set(i + 1);
            *nonces.get(i).expect("more nonces requested than recorded")
        })
    };
    let mut w: WriteStore =
        __open_for_write_with_kek(&p, Key32::from_array(*kek.expose_secret()), source).unwrap();

    with_write_transaction(&mut w, |tx| {
        tx.address_book_add(&IK_A, ONION_A, "Alice", 1234)
    })
    .unwrap();
    with_write_transaction(&mut w, |tx| {
        tx.address_book_add(&IK_B, ONION_B, "Боб 🙂", 1234)
    })
    .unwrap();
    with_write_transaction(&mut w, |tx| tx.address_book_rename(&IK_A, "Alicia")).unwrap();
    for (id, dir, st, ts, text) in [
        (
            1,
            MessageDirection::In,
            MessageStatus::Received,
            777,
            "hello",
        ),
        (2, MessageDirection::Out, MessageStatus::Sent, 778, "out"),
        (
            3,
            MessageDirection::In,
            MessageStatus::Received,
            779,
            "привет",
        ),
    ] {
        with_write_transaction(&mut w, |tx| {
            tx.messages_put(&CONTACT, &msg_id(id), dir, st, ts, text.as_bytes())
        })
        .unwrap();
    }
    let entries: Vec<([u8; 4], [u8; 32])> = (0..100u8).map(|i| (key_id(i), [i; 32])).collect();
    with_write_transaction(&mut w, |tx| {
        tx.alice_store_pool(&CONTACT, &[7; 32], &entries, 5000)
    })
    .unwrap();
    with_write_transaction(&mut w, |tx| {
        tx.alice_set_status(&CONTACT, &key_id(0), AlicePoolStatus::Used, None)
    })
    .unwrap();
    with_write_transaction(&mut w, |tx| {
        tx.alice_set_status(
            &CONTACT,
            &key_id(1),
            AlicePoolStatus::Deprecated,
            Some(4242),
        )
    })
    .unwrap();
    drop(w);

    assert_eq!(used.get(), 108, "every recorded nonce is used, none extra");
    let dump = logical_dump(&p);
    let reference = REFERENCE_DUMP.replace("\r\n", "\n");
    if let Some(d) = first_difference(&dump, &reference) {
        panic!("the dump differs from the Python reference at {d}");
    }
    assert_eq!(dump, reference);
}
