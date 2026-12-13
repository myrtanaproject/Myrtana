//! Task 212v (item 3 of the verdict), the comparison with Python of the operations that were not
//! compared before. `tests/data/gen_write_parity.py` runs four scenarios on `KeyStore` (a fixed
//! password and salt, every `os.urandom` call recorded) and writes, per group, the JSON (salt, the
//! results of the calls, the nonces in the order of the calls) and the logical dump of every table:
//!
//! - A: `create_keystore_with_seeds` (the `meta` row `node_seed_blob`, 92 bytes);
//! - B: the garbage collection (`collect_prekeys`, `collect_epoch_keys`, `collect_alice_pool`,
//!   `collect_all`) with rows expired and on the boundary;
//! - C: the tables 5-12 (`floor_advance` ... `part_a_purge`);
//! - D: `send_queue_*`, `epoch_put`, `address_book_remove`, `pending_hard_reset_put/delete`,
//!   `alice_drop_expired_conflicts`.
//!
//! Each test makes the same base, runs the same calls in the same order through `WriteTx` with a
//! `NonceSource` that returns the recorded nonces, and compares the results of the calls and the
//! logical dump with the files. The password is a constant of the generator and of this test; it is
//! not in the JSON. Python outbound rows are made with `outbound_insert`; the crate has no such
//! method, so the Rust side inserts them with the same SQL on the connection of the store.

use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::{SALT_LEN, derive_kek};
use myrtana_store::mac::{AlicePoolStatus, PrekeyStatus};
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, with_write_transaction,
};
use myrtana_store::{__create_keystore_with_kek, create_keystore_with_seeds};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};

const JSON_A: &str = include_str!("data/write_parity_A_v2.json");
const DUMP_A: &str = include_str!("data/write_parity_A_v2.txt");
const JSON_B: &str = include_str!("data/write_parity_B_v2.json");
const DUMP_B: &str = include_str!("data/write_parity_B_v2.txt");
const JSON_C: &str = include_str!("data/write_parity_C_v2.json");
const DUMP_C: &str = include_str!("data/write_parity_C_v2.txt");
const JSON_D: &str = include_str!("data/write_parity_D_v2.json");
const DUMP_D: &str = include_str!("data/write_parity_D_v2.txt");
/// The password of `tests/data/gen_write_parity.py`.
const PASSWORD: &str = "myrtana-212v-write-parity-test-password";

const C1: [u8; 32] = [0x11; 32];
const C2: [u8; 32] = [0x12; 32];
const C3: [u8; 32] = [0x13; 32];
const IK_A: [u8; 32] = [0x21; 32];
const IK_B: [u8; 32] = [0x22; 32];
const ONION_A: &str = "qnoaxndcgogtgh3meln2odtki7n45p3p2hafxr3db2jfbt3trxj6idad.onion";
const ONION_B: &str = "bihv7hkesajjzaoatbx33mg3444i4dpewldgxa73idan644e4ripwiqd.onion";
const RET: i64 = 604_800_000 + 300_000;
const NOW: i64 = 10_000_000_000;
const BND: i64 = NOW - RET;

fn na(i: u8) -> [u8; 32] {
    [0x41 + i; 32]
}

fn msg_id(i: u8) -> [u8; 16] {
    [i; 16]
}

fn key_id(i: u8) -> [u8; 4] {
    [i, 0, 0, 0]
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-wparity-{}-{nanos}",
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

/// The lines of the array `"name": [` ... `]` of the JSON (one element per line, the quotes removed).
fn array(json: &str, name: &str) -> Vec<String> {
    let head = format!("\"{name}\": [");
    let mut out = Vec::new();
    let mut inside = false;
    for line in json.lines() {
        let t = line.trim().trim_end_matches(',');
        if inside {
            if t.starts_with(']') {
                break;
            }
            if !t.is_empty() {
                out.push(t.trim_matches('"').to_owned());
            }
        } else if t == head {
            inside = true;
        }
    }
    out
}

/// The salt, the nonces and the recorded results of a group.
fn reference(json: &str) -> ([u8; SALT_LEN], Vec<[u8; 12]>, Vec<String>) {
    let salt_line = json
        .lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix("\"salt_hex\": \""))
        .expect("salt_hex");
    let salt = unhex(salt_line.trim_end_matches(&['"', ','][..]));
    let salt = <[u8; SALT_LEN]>::try_from(salt.as_slice()).unwrap();
    let nonces = array(json, "nonces")
        .iter()
        .map(|h| <[u8; 12]>::try_from(unhex(h).as_slice()).unwrap())
        .collect();
    (salt, nonces, array(json, "results"))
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

/// The logical dump of `tests/data/gen_write_parity.py` (the same as `write_ops_ref.rs`).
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

/// The comparison of the results of the calls and of the dump with the files of the generator.
fn check(path: &Path, got_results: &[String], want_results: &[String], want_dump: &str) {
    if let Some(i) = (0..got_results.len().max(want_results.len()))
        .find(|&i| got_results.get(i) != want_results.get(i))
    {
        panic!(
            "result {i} differs: rust {:?}, python {:?}",
            got_results.get(i),
            want_results.get(i)
        );
    }
    let dump = logical_dump(path);
    let want = want_dump.replace("\r\n", "\n");
    if let Some(d) = first_difference(&dump, &want) {
        panic!("the dump differs from the Python reference at {d}");
    }
    assert_eq!(dump, want);
}

/// A store made on the KEK of the password and the salt of the JSON, with the recorded nonces.
struct Base {
    _dir: TempDir,
    path: PathBuf,
    w: WriteStore,
    used: Rc<Cell<usize>>,
    total: usize,
    results: Vec<String>,
}

fn base(json: &str) -> (Base, Vec<String>) {
    let (salt, nonces, want) = reference(json);
    let kek = derive_kek(PASSWORD, &salt).unwrap();
    let dir = TempDir::new();
    let path = dir.0.join("keys.sqlite");
    __create_keystore_with_kek(&path, &kek, &salt).unwrap();
    let used = Rc::new(Cell::new(0usize));
    let total = nonces.len();
    let source: Box<dyn NonceSource> = {
        let used = Rc::clone(&used);
        Box::new(move || {
            let i = used.get();
            used.set(i + 1);
            *nonces.get(i).expect("more nonces requested than recorded")
        })
    };
    let w =
        __open_for_write_with_kek(&path, Key32::from_array(*kek.expose_secret()), source).unwrap();
    (
        Base {
            _dir: dir,
            path,
            w,
            used,
            total,
            results: Vec::new(),
        },
        want,
    )
}

impl Base {
    fn finish(self, want_results: &[String], want_dump: &str) {
        let Base {
            path,
            w,
            used,
            total,
            results,
            _dir,
        } = self;
        drop(w);
        assert_eq!(
            used.get(),
            total,
            "every recorded nonce is used, none extra"
        );
        check(&path, &results, want_results, want_dump);
    }
}

fn pool(first: u8) -> Vec<([u8; 4], [u8; 32])> {
    (0..100u8)
        .map(|i| (key_id(i), [i.wrapping_add(first); 32]))
        .collect()
}

fn py_bool(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

// ------------------------------------------------------------------------------------------ A

#[test]
fn group_a_node_seed_blob_equals_the_python_reference() {
    let (salt, nonces, want) = reference(JSON_A);
    assert_eq!(nonces.len(), 1, "the recorded urandom calls");
    let dir = TempDir::new();
    let path = dir.0.join("keys.sqlite");
    let ik_seed = Key32::from_array(std::array::from_fn(|i| 0x30 + i as u8));
    let onion_seed = Key32::from_array(std::array::from_fn(|i| 0x50 + i as u8));
    create_keystore_with_seeds(&path, PASSWORD, &salt, &ik_seed, &onion_seed, &nonces[0]).unwrap();
    let blob: Vec<u8> = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
        .query_row(
            "SELECT value FROM meta WHERE name = 'node_seed_blob'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    // The Python results: the length of the blob and that `node_seeds()` returns the seeds; the
    // second is checked on the Rust side by the byte equality of the whole blob (the dump).
    let got = vec![
        format!("node_seed_blob_len={}", blob.len()),
        "node_seeds_roundtrip=ok".to_owned(),
    ];
    check(&path, &got, &want, DUMP_A);
}

// ------------------------------------------------------------------------------------------ B

#[test]
fn group_b_garbage_collection_equals_the_python_reference() {
    let (mut b, want) = base(JSON_B);
    assert_eq!(b.total, 213, "the recorded urandom calls");
    let w = &mut b.w;
    for i in 1..=6u8 {
        with_write_transaction(w, |tx| {
            tx.put_prekey(
                &C1,
                &key_id(i),
                &Key32::from_array([i; 32]),
                PrekeyStatus::Active,
            )
        })
        .unwrap();
    }
    with_write_transaction(w, |tx| {
        tx.put_prekey(
            &C2,
            &key_id(1),
            &Key32::from_array([0x77; 32]),
            PrekeyStatus::Active,
        )
    })
    .unwrap();
    for (i, dep) in [(2u8, 1000), (3, BND), (4, BND - 1)] {
        with_write_transaction(w, |tx| {
            tx.set_prekey_status(&C1, &key_id(i), PrekeyStatus::Deprecated, Some(dep))
        })
        .unwrap();
    }
    with_write_transaction(w, |tx| {
        tx.mark_prekey_used(&C1, &key_id(5), 2000)?;
        tx.mark_prekey_used(&C1, &key_id(6), BND)?;
        Ok(())
    })
    .unwrap();
    let ck = |i: u8| Key32::from_array([i; 32]);
    let e = |i: u8| [i; 16];
    with_write_transaction(w, |tx| {
        tx.epoch_put(&C1, &e(1), &ck(0x51), 0, 1000)?;
        tx.epoch_put(&C1, &e(2), &ck(0x52), 1, 1000)?;
        tx.epoch_put(&C1, &e(2), &ck(0x52), 2, BND)?;
        tx.epoch_put(&C1, &e(3), &ck(0x53), 2, BND - 1)?;
        tx.epoch_put(&C1, &e(4), &ck(0x54), 3, 5)?;
        tx.epoch_put(&C1, &e(4), &ck(0x54), 4, NOW - 1)?;
        Ok(())
    })
    .unwrap();
    with_write_transaction(w, |tx| {
        tx.alice_store_pool(&C1, &na(0), &pool(0), 3000)?;
        tx.alice_store_pool(&C2, &na(1), &pool(1), BND)?;
        Ok(())
    })
    .unwrap();
    with_write_transaction(w, |tx| {
        tx.alice_set_status(&C1, &key_id(0), AlicePoolStatus::Used, None)
    })
    .unwrap();
    for (i, dep) in [(1u8, BND), (2, BND - 1)] {
        with_write_transaction(w, |tx| {
            tx.alice_set_status(&C1, &key_id(i), AlicePoolStatus::Deprecated, Some(dep))
        })
        .unwrap();
    }
    with_write_transaction(w, |tx| {
        tx.alice_set_status(&C2, &key_id(0), AlicePoolStatus::Used, None)
    })
    .unwrap();
    let n = with_write_transaction(w, |tx| tx.collect_prekeys(NOW)).unwrap();
    b.results.push(format!("collect_prekeys(NOW)={n}"));
    let n = with_write_transaction(&mut b.w, |tx| tx.collect_epoch_keys(NOW)).unwrap();
    b.results.push(format!("collect_epoch_keys(NOW)={n}"));
    let n = with_write_transaction(&mut b.w, |tx| tx.collect_alice_pool(NOW)).unwrap();
    b.results.push(format!("collect_alice_pool(NOW)={n}"));
    for _ in 0..2 {
        let r = with_write_transaction(&mut b.w, |tx| tx.collect_all(NOW + 1)).unwrap();
        b.results.push(format!(
            "collect_all(NOW+1)=prekeys:{},epoch_keys:{},alice_pool:{}",
            r.prekeys, r.epoch_keys, r.alice_pool
        ));
    }
    b.finish(&want, DUMP_B);
}

// ------------------------------------------------------------------------------------------ C

#[test]
fn group_c_tables_5_to_12_equal_the_python_reference() {
    let (mut b, want) = base(JSON_C);
    assert_eq!(b.total, 0, "the recorded urandom calls");
    let mut res: Vec<String> = Vec::new();
    let w = &mut b.w;
    with_write_transaction(w, |tx| {
        tx.floor_advance(&C1, 100)?;
        tx.floor_advance(&C1, 50)?;
        tx.floor_advance(&C2, 7000)?;
        tx.msg_id_insert(&C1, &msg_id(1), 100, 90, 100)?;
        tx.msg_id_insert(&C1, &msg_id(2), 10, 20, 20)?;
        tx.msg_id_insert(&C2, &msg_id(3), 6990, 6900, 6990)?;
        tx.msg_id_insert(&C3, &msg_id(4), 10, 5, 10)?;
        tx.msg_id_insert(&C1, &msg_id(1), 130, 120, 130)?;
        Ok(())
    })
    .unwrap();
    let n = with_write_transaction(w, |tx| tx.msg_id_purge_expired(50, 120)).unwrap();
    res.push(format!("msg_id_purge_expired(50,120)={n}"));
    with_write_transaction(w, |tx| {
        tx.err_throttle_put(&C1, 500)?;
        tx.err_throttle_put(&C1, 600)?;
        tx.err_throttle_put(&C2, 700)?;
        tx.bob_cooldown_put(&C1, 1000)?;
        tx.bob_cooldown_put(&C2, 2000)?;
        tx.bob_cooldown_put(&C1, 1500)?;
        Ok(())
    })
    .unwrap();
    for (ik, nonce, created, expires) in [
        (&C1, na(0), 10, 20),
        (&C1, na(0), 11, 99),
        (&C1, na(1), 10, 10000),
        (&C2, na(0), 10, 30),
    ] {
        let r = with_write_transaction(w, |tx| tx.nonce_cache_insert(ik, &nonce, created, expires))
            .unwrap();
        res.push(format!("nonce_cache_insert={}", py_bool(r)));
    }
    with_write_transaction(w, |tx| {
        tx.rejected_put(&C1, &na(0), 100)?;
        tx.rejected_put(&C1, &na(0), 50)?;
        tx.rejected_put(&C1, &na(0), 300)?;
        tx.rejected_put(&C2, &na(1), 40)?;
        tx.pending_insert(&na(0), 1, Some(&C1), 5, 60)?;
        tx.pending_insert(&na(1), 4, None, 6, 5000)?;
        tx.pending_insert(&na(2), 1, Some(&C1), 7, 70)?;
        tx.pending_insert(&na(3), 1, Some(&C2), 8, 90)?;
        tx.pending_insert(&na(4), 4, Some(&C3), 9, 150)?;
        Ok(())
    })
    .unwrap();
    let n = with_write_transaction(w, |tx| tx.pending_delete_peer(&C2)).unwrap();
    res.push(format!("pending_delete_peer(C2)={n}"));
    for _ in 0..2 {
        let n = with_write_transaction(w, |tx| tx.pending_delete_nonce(&na(2))).unwrap();
        res.push(format!("pending_delete_nonce={n}"));
    }
    // `outbound_insert` of Python: the same SQL on the connection of the store.
    for (id, peer, created) in [(1u8, C1, 5i64), (2, C2, 6)] {
        w.__connection()
            .execute(
                "INSERT INTO outbound_pending (msg_id, peer_ik, created_at_ms, status) \
                 VALUES (?, ?, ?, ?)",
                (msg_id(id).as_slice(), peer.as_slice(), created, "OPEN"),
            )
            .unwrap();
    }
    for (id, status) in [(1u8, "CLOSED"), (1, "EXPIRED_ON_RECIPIENT"), (9, "CLOSED")] {
        let n = with_write_transaction(w, |tx| {
            tx.outbound_close_if_open(&msg_id(id), status, "OPEN")
        })
        .unwrap();
        res.push(format!("outbound_close_if_open={n}"));
    }
    for system_time in [200, 100_000] {
        let r = with_write_transaction(w, |tx| tx.part_a_purge(system_time, &C1, 100)).unwrap();
        res.push(format!(
            "part_a_purge({system_time},C1,100)=nonce_cache:{},rejected_contacts:{},\
             pending_requests:{},bob_cooldown:{}",
            r.nonce_cache, r.rejected_contacts, r.pending_requests, r.bob_cooldown
        ));
    }
    b.results = res;
    b.finish(&want, DUMP_C);
}

// ------------------------------------------------------------------------------------------ D

#[test]
fn group_d_queue_epoch_contacts_phr_conflicts_equal_the_python_reference() {
    let (mut b, want) = base(JSON_D);
    assert_eq!(b.total, 213, "the recorded urandom calls");
    let req171: Vec<u8> = (0..171usize).map(|i| ((i * 7 + 1) % 256) as u8).collect();
    let req3731: Vec<u8> = (0..3731usize).map(|i| ((i * 11 + 3) % 256) as u8).collect();
    let mut res: Vec<String> = Vec::new();
    let w = &mut b.w;
    with_write_transaction(w, |tx| tx.address_book_add(&IK_A, ONION_A, "Alice", 1234)).unwrap();
    with_write_transaction(w, |tx| tx.address_book_add(&IK_B, ONION_B, "Bob", 1235)).unwrap();
    for _ in 0..2 {
        let r = with_write_transaction(w, |tx| tx.address_book_remove(&IK_A)).unwrap();
        res.push(format!("address_book_remove(A)={}", py_bool(r)));
    }
    let all_bytes: Vec<u8> = (0..=255u8).collect();
    for (c, id, created, payload) in [
        (&C1, 1u8, 100i64, b"payload one".as_slice()),
        (&C1, 2, 200, b"two".as_slice()),
        (&C1, 3, 300, b"".as_slice()),
        (&C2, 4, 400, all_bytes.as_slice()),
        (&C2, 6, 450, b"to be expired and kept".as_slice()),
    ] {
        with_write_transaction(w, |tx| {
            tx.send_queue_insert(c, &msg_id(id), created, payload)
        })
        .unwrap();
    }
    for (name, c, id) in [
        ("send_queue_expire(C1,1)", &C1, 1u8),
        ("send_queue_expire(C1,1)", &C1, 1),
        ("send_queue_expire(C1,3)", &C1, 3),
        ("send_queue_expire(C2,6)", &C2, 6),
    ] {
        let r = with_write_transaction(w, |tx| tx.send_queue_expire(c, &msg_id(id))).unwrap();
        res.push(format!("{name}={}", py_bool(r)));
    }
    for _ in 0..2 {
        let r = with_write_transaction(w, |tx| tx.send_queue_delete(&C1, &msg_id(2))).unwrap();
        res.push(format!("send_queue_delete(C1,2)={}", py_bool(r)));
    }
    with_write_transaction(w, |tx| {
        tx.send_queue_insert(&C1, &msg_id(5), 500, b"waiting stays")
    })
    .unwrap();
    let n = with_write_transaction(w, |tx| tx.send_queue_delete_expired(&C1)).unwrap();
    res.push(format!("send_queue_delete_expired(C1)={n}"));
    let n = with_write_transaction(w, |tx| tx.send_queue_delete_expired(&C3)).unwrap();
    res.push(format!("send_queue_delete_expired(C3)={n}"));
    let ck = |i: u8| Key32::from_array([i; 32]);
    with_write_transaction(w, |tx| {
        tx.epoch_put(&C1, &[1; 16], &ck(0x61), 3, 1000)?;
        tx.epoch_put(&C1, &[2; 16], &ck(0x62), 0, 3000)?;
        Ok(())
    })
    .unwrap();
    with_write_transaction(w, |tx| tx.epoch_put(&C1, &[1; 16], &ck(0x63), 5, 2000)).unwrap();
    with_write_transaction(w, |tx| {
        tx.pending_hard_reset_put(&IK_A, &na(0), 10, 20, 30, &req171)?;
        tx.pending_hard_reset_put(&IK_A, &na(1), 11, 21, 31, &req3731)?;
        tx.pending_hard_reset_put(&IK_B, &na(2), 12, 22, 32, &req171)?;
        tx.pending_hard_reset_put(&C3, &na(3), 13, 23, 33, &req171)?;
        Ok(())
    })
    .unwrap();
    for (name, ik, nonce) in [
        ("A,wrong", IK_A, Some(na(0))),
        ("B,nonce", IK_B, Some(na(2))),
        ("A,None", IK_A, None),
        ("A,None", IK_A, None),
    ] {
        let n = with_write_transaction(w, |tx| tx.pending_hard_reset_delete(&ik, nonce.as_ref()))
            .unwrap();
        res.push(format!("pending_hard_reset_delete({name})={n}"));
    }
    with_write_transaction(w, |tx| {
        tx.alice_store_pool(&C1, &na(4), &pool(0), 3000)?;
        tx.alice_store_pool(&C2, &na(5), &pool(1), 3000)?;
        Ok(())
    })
    .unwrap();
    with_write_transaction(w, |tx| {
        tx.alice_set_status(&C1, &key_id(0), AlicePoolStatus::Used, None)
    })
    .unwrap();
    for (i, dep) in [(1u8, 1000), (2, BND)] {
        with_write_transaction(w, |tx| {
            tx.alice_set_status(&C1, &key_id(i), AlicePoolStatus::Deprecated, Some(dep))
        })
        .unwrap();
    }
    with_write_transaction(w, |tx| {
        tx.alice_set_status(&C2, &key_id(0), AlicePoolStatus::Used, None)
    })
    .unwrap();
    with_write_transaction(w, |tx| {
        let a = tx.alice_drop_expired_conflicts(&C1, &[], NOW)?;
        res.push(format!("alice_drop_expired_conflicts(empty)={a}"));
        let ids = [key_id(0), key_id(1), key_id(2), key_id(3), key_id(50)];
        let a = tx.alice_drop_expired_conflicts(&C1, &ids, NOW)?;
        res.push(format!("alice_drop_expired_conflicts(C1)={a}"));
        let a = tx.alice_drop_expired_conflicts(&C2, &[key_id(5)], NOW)?;
        res.push(format!("alice_drop_expired_conflicts(C2)={a}"));
        Ok(())
    })
    .unwrap();
    b.results = res;
    b.finish(&want, DUMP_D);
}
