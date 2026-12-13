//! Task 213, tests of the reads of the tables without a MAC 5-12 (`ReadOnlyStore::time_floor_get`,
//! `err_throttle_get`, `bob_cooldown_get`, `nonce_cache_seen`, `rejected_expires`,
//! `msg_id_ttl_base`, `pending_get`, `outbound_get`), of the write `outbound_insert` (the method of
//! [`WriteTx`] and the transaction function) and of the node seeds (`node_seeds`, the reads of the
//! `meta` row `node_seed_blob`).
//!
//! The tables 5-12 have no MAC: the rows are written by raw SQL on the closed file, then read by
//! the methods under test. The node seed blob is checked against the Python reference
//! (`storage.node_seed_blob_encode`, the output in [`PY_SEED_BLOB_HEX`]): the Rust reader must open
//! the blob written by Python. Every test works on its own temporary copy (removed on drop).

use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_store::read::{__open_read_only_with_kek, ReadOnlyStore};
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, outbound_insert, with_write_transaction,
};
use myrtana_store::{__create_keystore_with_kek, __create_keystore_with_kek_and_seeds, StoreError};
use rusqlite::{Connection, OpenFlags};

const SALT: [u8; SALT_LEN] = [9; SALT_LEN];
const IK: [u8; 32] = [0x31; 32];
const IK2: [u8; 32] = [0x32; 32];
const NONCE_A: [u8; 32] = [0x41; 32];
const NONCE_B: [u8; 32] = [0x42; 32];
const MSG: [u8; 16] = [0x01; 16];
const MSG2: [u8; 16] = [0x02; 16];

/// `storage.node_seed_blob_encode(kek = [0x42]*32, ik_seed = 0x30..0x4f, onion_seed = 0x50..0x6f,
/// nonce = 0x01..0x0c)` in the project's Python (`crypto\v2\storage.py`, run 2026-12-03): 92 bytes.
const PY_SEED_BLOB_HEX: &str = "0102030405060708090a0b0c952987bca4246858d40c50c2d5971230c261ee3e86b8e6ad7c9709d53e8cb7678bd4c97617467cdf88a70e6d6cc8bb745ace2ba3bbe1cf5e08157e10d4bcdab9d293f5a4cb2804ef38ebe8af8cee88db";
const SEED_DECRYPT_TEXT: &str = "node seeds blob cannot be decrypted";
const SEED_LENGTH_TEXT: &str = "node seeds blob: invalid length";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-t213-{tag}-{}-{nanos}",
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

fn ik_seed() -> Key32 {
    Key32::from_array(std::array::from_fn(|i| 0x30 + i as u8))
}

fn onion_seed() -> Key32 {
    Key32::from_array(std::array::from_fn(|i| 0x50 + i as u8))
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

fn new_base(dir: &TempDir) -> PathBuf {
    let p = dir.path("keys.sqlite");
    __create_keystore_with_kek(&p, &kek(), &SALT).unwrap();
    p
}

fn open_w(path: &Path) -> WriteStore {
    __open_for_write_with_kek(path, kek(), nonces()).unwrap()
}

fn open_r(path: &Path) -> ReadOnlyStore {
    __open_read_only_with_kek(path, kek()).unwrap()
}

/// A read-write connection for the raw SQL of the tests (the file is closed by the caller first).
fn raw_rw(path: &Path) -> Connection {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap()
}

fn raw_ro(path: &Path) -> Connection {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
}

fn expect_invalid<T: Debug>(r: Result<T, StoreError>, text: &str) {
    match r {
        Err(StoreError::InvalidInput(t)) => assert_eq!(t, text),
        other => panic!("expected InvalidInput({text:?}), got {other:?}"),
    }
}

/// Every `meta` row as `(name, value)` with the value in its Debug form, in the order of the name.
fn meta_rows(path: &Path) -> Vec<(String, String)> {
    let c = raw_ro(path);
    let mut stmt = c
        .prepare("SELECT name, value FROM meta ORDER BY name")
        .unwrap();
    stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            format!("{:?}", r.get::<_, rusqlite::types::Value>(1)?),
        ))
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// ------------------------------------------------------------------ reads on an empty file

#[test]
fn reads_return_defaults_on_empty_tables() {
    let dir = TempDir::new("empty");
    let p = new_base(&dir);
    let s = open_r(&p);
    assert_eq!(s.time_floor_get(None).unwrap(), 0);
    assert_eq!(s.time_floor_get(Some(&IK)).unwrap(), 0);
    assert_eq!(s.err_throttle_get(&IK).unwrap(), None);
    assert_eq!(s.bob_cooldown_get(&IK).unwrap(), None);
    assert!(!s.nonce_cache_seen(&IK, &NONCE_A).unwrap());
    assert_eq!(s.rejected_expires(&IK, &NONCE_A).unwrap(), None);
    assert_eq!(s.msg_id_ttl_base(&IK, &MSG).unwrap(), None);
    assert_eq!(s.pending_get(&NONCE_A).unwrap(), None);
    assert_eq!(s.outbound_get(&MSG).unwrap(), None);
}

// ------------------------------------------------------------------ reads of written rows

#[test]
fn reads_return_the_rows_as_written() {
    let dir = TempDir::new("rows");
    let p = new_base(&dir);
    {
        let c = raw_rw(&p);
        c.execute(
            "INSERT INTO time_floor (contact_id, max_observed_ms) VALUES (?, 1234)",
            [IK.as_slice()],
        )
        .unwrap();
        c.execute(
            "INSERT INTO err_throttle (ik, last_sent_ms) VALUES (?, 555)",
            [IK.as_slice()],
        )
        .unwrap();
        c.execute(
            "INSERT INTO bob_cooldown (ik_a, started_at_ms) VALUES (?, 666)",
            [IK.as_slice()],
        )
        .unwrap();
        c.execute(
            "INSERT INTO nonce_cache (ik_a, nonce_a, created_at_ms, expires_at_ms) \
             VALUES (?, ?, 10, 20)",
            (IK.as_slice(), NONCE_A.as_slice()),
        )
        .unwrap();
        c.execute(
            "INSERT INTO rejected_contacts (ik_a, nonce_a, expires_at_ms) VALUES (?, ?, 777)",
            (IK.as_slice(), NONCE_A.as_slice()),
        )
        .unwrap();
        c.execute(
            "INSERT INTO msg_id_cache (ik_s, msg_id, received_at_ms, created_at_ms, ttl_base_ms) \
             VALUES (?, ?, 1, 2, 888)",
            (IK2.as_slice(), MSG.as_slice()),
        )
        .unwrap();
        c.execute(
            "INSERT INTO pending_requests (nonce_a, kind, peer_ik, opened_at_ms, expires_at_ms) \
             VALUES (?, 1, NULL, 100, 200)",
            [NONCE_A.as_slice()],
        )
        .unwrap();
        c.execute(
            "INSERT INTO pending_requests (nonce_a, kind, peer_ik, opened_at_ms, expires_at_ms) \
             VALUES (?, 4, ?, 300, 400)",
            (NONCE_B.as_slice(), IK.as_slice()),
        )
        .unwrap();
        c.execute(
            "INSERT INTO outbound_pending (msg_id, peer_ik, created_at_ms, status) \
             VALUES (?, ?, 999, 'CLOSED')",
            (MSG2.as_slice(), IK.as_slice()),
        )
        .unwrap();
    }
    let s = open_r(&p);
    assert_eq!(s.time_floor_get(Some(&IK)).unwrap(), 1234);
    assert_eq!(s.time_floor_get(Some(&IK2)).unwrap(), 0);
    assert_eq!(s.time_floor_get(None).unwrap(), 1234);
    assert_eq!(s.err_throttle_get(&IK).unwrap(), Some(555));
    assert_eq!(s.err_throttle_get(&IK2).unwrap(), None);
    assert_eq!(s.bob_cooldown_get(&IK).unwrap(), Some(666));
    assert!(s.nonce_cache_seen(&IK, &NONCE_A).unwrap());
    assert!(!s.nonce_cache_seen(&IK, &NONCE_B).unwrap());
    assert_eq!(s.rejected_expires(&IK, &NONCE_A).unwrap(), Some(777));
    assert_eq!(s.rejected_expires(&IK, &NONCE_B).unwrap(), None);
    assert_eq!(s.msg_id_ttl_base(&IK2, &MSG).unwrap(), Some(888));
    assert_eq!(s.msg_id_ttl_base(&IK, &MSG).unwrap(), None);

    let open = s.pending_get(&NONCE_A).unwrap().unwrap();
    assert_eq!(open.nonce_a, NONCE_A);
    assert_eq!(open.kind, 1);
    assert_eq!(open.peer_ik, None);
    assert_eq!((open.opened_at_ms, open.expires_at_ms), (100, 200));
    let to_peer = s.pending_get(&NONCE_B).unwrap().unwrap();
    assert_eq!(to_peer.kind, 4);
    assert_eq!(to_peer.peer_ik, Some(IK));

    let ob = s.outbound_get(&MSG2).unwrap().unwrap();
    assert_eq!(ob.msg_id, MSG2);
    assert_eq!(ob.peer_ik, IK);
    assert_eq!(ob.created_at_ms, 999);
    assert_eq!(ob.status, "CLOSED");
}

#[test]
fn time_floor_get_all_contacts_is_the_maximum() {
    let dir = TempDir::new("floor-max");
    let p = new_base(&dir);
    {
        let c = raw_rw(&p);
        c.execute(
            "INSERT INTO time_floor (contact_id, max_observed_ms) VALUES (?, 5)",
            [IK.as_slice()],
        )
        .unwrap();
        c.execute(
            "INSERT INTO time_floor (contact_id, max_observed_ms) VALUES (?, 9)",
            [IK2.as_slice()],
        )
        .unwrap();
    }
    let s = open_r(&p);
    assert_eq!(s.time_floor_get(None).unwrap(), 9);
    assert_eq!(s.time_floor_get(Some(&IK)).unwrap(), 5);
}

// ------------------------------------------------------------------ outbound_insert

#[test]
fn outbound_insert_in_a_transaction_writes_an_open_row() {
    let dir = TempDir::new("ob-write");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    with_write_transaction(&mut w, |tx| tx.outbound_insert(&MSG, &IK, 4242, "OPEN")).unwrap();
    drop(w);
    let s = open_r(&p);
    let row = s.outbound_get(&MSG).unwrap().unwrap();
    assert_eq!(row.peer_ik, IK);
    assert_eq!(row.created_at_ms, 4242);
    assert_eq!(row.status, "OPEN");
}

#[test]
fn outbound_insert_function_commits_the_row() {
    let dir = TempDir::new("ob-fn");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    outbound_insert(&mut w, &MSG, &IK, 7, "OPEN").unwrap();
    drop(w);
    let s = open_r(&p);
    assert_eq!(s.outbound_get(&MSG).unwrap().unwrap().created_at_ms, 7);
    assert!(s.events().is_empty());
}

#[test]
fn outbound_insert_accepts_every_status_of_the_check() {
    let dir = TempDir::new("ob-status");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    for (i, status) in ["OPEN", "CLOSED", "EXPIRED_ON_RECIPIENT"]
        .iter()
        .enumerate()
    {
        let id = [i as u8 + 1; 16];
        outbound_insert(&mut w, &id, &IK, 1, status).unwrap();
    }
    drop(w);
    let s = open_r(&p);
    for (i, status) in ["OPEN", "CLOSED", "EXPIRED_ON_RECIPIENT"]
        .iter()
        .enumerate()
    {
        let id = [i as u8 + 1; 16];
        assert_eq!(s.outbound_get(&id).unwrap().unwrap().status, *status);
    }
}

#[test]
fn outbound_insert_duplicate_msg_id_is_refused_and_the_row_is_kept() {
    let dir = TempDir::new("ob-dup");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    outbound_insert(&mut w, &MSG, &IK, 1, "OPEN").unwrap();
    expect_invalid(
        outbound_insert(&mut w, &MSG, &IK2, 2, "CLOSED"),
        "msg_id is already in outbound_pending",
    );
    drop(w);
    let s = open_r(&p);
    let row = s.outbound_get(&MSG).unwrap().unwrap();
    assert_eq!(
        (row.peer_ik, row.created_at_ms, row.status.as_str()),
        (IK, 1, "OPEN")
    );
}

#[test]
fn outbound_insert_unknown_status_is_refused_before_sql() {
    let dir = TempDir::new("ob-badstatus");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    expect_invalid(
        outbound_insert(&mut w, &MSG, &IK, 1, "BOGUS"),
        "outbound status: expected OPEN, CLOSED or EXPIRED_ON_RECIPIENT",
    );
    drop(w);
    assert_eq!(open_r(&p).outbound_get(&MSG).unwrap(), None);
}

#[test]
fn outbound_insert_refuses_a_bad_created_at() {
    let dir = TempDir::new("ob-time");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    let text = "created_at: expected an integer number of milliseconds, 0..2^62";
    expect_invalid(outbound_insert(&mut w, &MSG, &IK, -1, "OPEN"), text);
    expect_invalid(
        outbound_insert(&mut w, &MSG, &IK, 1_i64 << 62 | 1, "OPEN"),
        text,
    );
    drop(w);
    assert_eq!(open_r(&p).outbound_get(&MSG).unwrap(), None);
}

#[test]
fn outbound_insert_changes_no_meta_row() {
    // The table has no MAC (docs 1.3): no state MAC is recomputed, so the `meta` rows stay as they are.
    let dir = TempDir::new("ob-meta");
    let p = new_base(&dir);
    let before = meta_rows(&p);
    let mut w = open_w(&p);
    outbound_insert(&mut w, &MSG, &IK, 1, "OPEN").unwrap();
    drop(w);
    assert_eq!(meta_rows(&p), before);
    let s = open_r(&p);
    assert!(s.events().is_empty());
}

#[test]
fn outbound_insert_rolls_back_the_whole_transaction_on_a_refusal() {
    let dir = TempDir::new("ob-rollback");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    outbound_insert(&mut w, &MSG, &IK, 1, "OPEN").unwrap();
    let r: Result<(), StoreError> = with_write_transaction(&mut w, |tx| {
        tx.outbound_insert(&MSG2, &IK, 2, "OPEN")?;
        tx.outbound_insert(&MSG, &IK, 3, "OPEN") // duplicate: refused, the whole body is rolled back
    });
    assert!(matches!(r, Err(StoreError::InvalidInput(_))));
    drop(w);
    let s = open_r(&p);
    assert_eq!(s.outbound_get(&MSG2).unwrap(), None);
    assert_eq!(s.outbound_get(&MSG).unwrap().unwrap().created_at_ms, 1);
}

// ------------------------------------------------------------------ node seeds

#[test]
fn node_seeds_without_a_row_is_none() {
    let dir = TempDir::new("seeds-none");
    let p = new_base(&dir);
    assert!(open_r(&p).node_seeds().unwrap().is_none());
}

#[test]
fn node_seeds_roundtrip_of_a_rust_written_blob() {
    let dir = TempDir::new("seeds-rust");
    let p = dir.path("keys.sqlite");
    __create_keystore_with_kek_and_seeds(&p, &kek(), &SALT, &ik_seed(), &onion_seed(), &[7; 12])
        .unwrap();
    let (ik, onion) = open_r(&p).node_seeds().unwrap().unwrap();
    assert_eq!(ik.expose_secret(), ik_seed().expose_secret());
    assert_eq!(onion.expose_secret(), onion_seed().expose_secret());
}

#[test]
fn node_seeds_read_the_blob_written_by_python() {
    let dir = TempDir::new("seeds-py");
    let p = new_base(&dir);
    let blob = hex(PY_SEED_BLOB_HEX);
    assert_eq!(blob.len(), 92);
    raw_rw(&p)
        .execute(
            "INSERT INTO meta (name, value) VALUES ('node_seed_blob', ?)",
            [blob.as_slice()],
        )
        .unwrap();
    let (ik, onion) = open_r(&p).node_seeds().unwrap().unwrap();
    assert_eq!(ik.expose_secret(), ik_seed().expose_secret());
    assert_eq!(onion.expose_secret(), onion_seed().expose_secret());
}

#[test]
fn node_seeds_tampered_tag_is_refused() {
    let dir = TempDir::new("seeds-tag");
    let p = new_base(&dir);
    let mut blob = hex(PY_SEED_BLOB_HEX);
    blob[91] ^= 0x01; // the last byte of the tag
    raw_rw(&p)
        .execute(
            "INSERT INTO meta (name, value) VALUES ('node_seed_blob', ?)",
            [blob.as_slice()],
        )
        .unwrap();
    match open_r(&p).node_seeds() {
        Err(StoreError::Storage(t)) => assert_eq!(t, SEED_DECRYPT_TEXT),
        other => panic!("expected the decryption refusal, got {other:?}"),
    }
}

#[test]
fn node_seeds_tampered_ciphertext_is_refused() {
    let dir = TempDir::new("seeds-ct");
    let p = new_base(&dir);
    let mut blob = hex(PY_SEED_BLOB_HEX);
    blob[20] ^= 0x80; // inside the ciphertext
    raw_rw(&p)
        .execute(
            "INSERT INTO meta (name, value) VALUES ('node_seed_blob', ?)",
            [blob.as_slice()],
        )
        .unwrap();
    match open_r(&p).node_seeds() {
        Err(StoreError::Storage(t)) => assert_eq!(t, SEED_DECRYPT_TEXT),
        other => panic!("expected the decryption refusal, got {other:?}"),
    }
}

#[test]
fn node_seeds_wrong_length_is_refused() {
    let dir = TempDir::new("seeds-len");
    let p = new_base(&dir);
    raw_rw(&p)
        .execute(
            "INSERT INTO meta (name, value) VALUES ('node_seed_blob', x'0102')",
            [],
        )
        .unwrap();
    match open_r(&p).node_seeds() {
        Err(StoreError::Storage(t)) => assert_eq!(t, SEED_LENGTH_TEXT),
        other => panic!("expected the length refusal, got {other:?}"),
    }
}

#[test]
fn outbound_insert_accepts_the_time_bounds() {
    // 0 and 2^62 are inside `0..=MAX_TIME_MS` (write.rs): a shift of the bound by one is caught.
    let dir = TempDir::new("ob-bounds");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    outbound_insert(&mut w, &MSG, &IK, 0, "OPEN").unwrap();
    outbound_insert(&mut w, &MSG2, &IK, 1_i64 << 62, "OPEN").unwrap();
    drop(w);
    let s = open_r(&p);
    assert_eq!(s.outbound_get(&MSG).unwrap().unwrap().created_at_ms, 0);
    assert_eq!(
        s.outbound_get(&MSG2).unwrap().unwrap().created_at_ms,
        1_i64 << 62
    );
}

#[test]
fn node_seeds_corrupted_nonce_is_refused() {
    let dir = TempDir::new("seeds-nonce");
    let p = new_base(&dir);
    let mut blob = hex(PY_SEED_BLOB_HEX);
    blob[0] ^= 0x01; // the nonce is part of the AEAD input
    raw_rw(&p)
        .execute(
            "INSERT INTO meta (name, value) VALUES ('node_seed_blob', ?)",
            [blob.as_slice()],
        )
        .unwrap();
    match open_r(&p).node_seeds() {
        Err(StoreError::Storage(t)) => assert_eq!(t, SEED_DECRYPT_TEXT),
        other => panic!("expected the decryption refusal, got {other:?}"),
    }
}

#[test]
fn node_seeds_93_bytes_is_refused_by_length() {
    let dir = TempDir::new("seeds-93");
    let p = new_base(&dir);
    let mut blob = hex(PY_SEED_BLOB_HEX);
    blob.push(0);
    raw_rw(&p)
        .execute(
            "INSERT INTO meta (name, value) VALUES ('node_seed_blob', ?)",
            [blob.as_slice()],
        )
        .unwrap();
    match open_r(&p).node_seeds() {
        Err(StoreError::Storage(t)) => assert_eq!(t, SEED_LENGTH_TEXT),
        other => panic!("expected the length refusal, got {other:?}"),
    }
}

#[test]
fn node_seeds_text_value_is_refused_by_length() {
    let dir = TempDir::new("seeds-text");
    let p = new_base(&dir);
    raw_rw(&p)
        .execute(
            "INSERT INTO meta (name, value) VALUES ('node_seed_blob', 'not a blob')",
            [],
        )
        .unwrap();
    match open_r(&p).node_seeds() {
        Err(StoreError::Storage(t)) => assert_eq!(t, SEED_LENGTH_TEXT),
        other => panic!("expected the length refusal, got {other:?}"),
    }
}
