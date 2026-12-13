//! Task 212v, tests of the write methods of the tables without a MAC 5-12 of
//! `myrtana_store::write` (`time_floor`, `msg_id_cache`, `err_throttle`, `nonce_cache`,
//! `rejected_contacts`, `bob_cooldown`, `pending_requests`, `outbound_pending`, `part_a_purge`) and
//! of the `meta` row `node_seed_blob` (`create_keystore_with_seeds`).
//!
//! For every method: a positive test (the row is written or deleted, the rowcount is as in
//! Python), the file opens read-only afterwards; the refusals of the form. The tables have no MAC:
//! the tests read the rows by raw SQL on the closed file. `outbound_pending` has no insert method
//! in the crate (the protocol layer writes it), so the tests insert the row by raw SQL on the
//! connection of the store. Every test works on its own temporary copy (removed on drop).
//!
//! The byte values of the `node_seed_blob` ciphertext are not checked (only its length and that the
//! file opens); the comparison with Python is not done here.

use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_store::read::{__open_read_only_with_kek, open_read_only};
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, PartAPurged, WriteStore, with_write_transaction,
};
use myrtana_store::{
    __create_keystore_with_kek, __create_keystore_with_kek_and_seeds, META_NODE_SEED, StoreError,
    create_keystore_with_seeds,
};
use rusqlite::{Connection, OpenFlags};

const SALT: [u8; SALT_LEN] = [9; SALT_LEN];
const IK: [u8; 32] = [0x31; 32];
const IK2: [u8; 32] = [0x32; 32];
const NONCE_A: [u8; 32] = [0x41; 32];
const NONCE_B: [u8; 32] = [0x42; 32];
const NOW_TEXT: &str = "now_ms: an integer 0..2^63-1";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-wt5-{tag}-{}-{nanos}",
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

fn new_base(dir: &TempDir) -> PathBuf {
    let p = dir.path("keys.sqlite");
    __create_keystore_with_kek(&p, &kek(), &SALT).unwrap();
    p
}

fn open_w(path: &Path) -> WriteStore {
    __open_for_write_with_kek(path, kek(), nonces()).unwrap()
}

fn assert_opens_read_only(path: &Path) {
    let store = __open_read_only_with_kek(path, kek()).unwrap();
    assert!(store.events().is_empty());
}

fn bytes(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
}

fn raw(path: &Path) -> Connection {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
}

fn count(c: &Connection, sql: &str) -> i64 {
    c.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn expect_invalid<T: Debug>(r: Result<T, StoreError>, text: &str) {
    match r {
        Err(StoreError::InvalidInput(t)) => assert_eq!(t, text),
        other => panic!("expected InvalidInput({text:?}), got {other:?}"),
    }
}

// ------------------------------------------------------------------------ time_floor

#[test]
fn floor_advance_creates_the_row_and_never_goes_back() {
    let dir = TempDir::new("floor");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    with_write_transaction(&mut w, |tx| tx.floor_advance(&IK, 500)).unwrap();
    with_write_transaction(&mut w, |tx| tx.floor_advance(&IK, 300)).unwrap();
    with_write_transaction(&mut w, |tx| tx.floor_advance(&IK2, 0)).unwrap();
    drop(w);
    let c = raw(&p);
    assert_eq!(
        count(
            &c,
            "SELECT max_observed_ms FROM time_floor WHERE contact_id = x'3131313131313131313131313131313131313131313131313131313131313131'"
        ),
        500
    );
    assert_eq!(count(&c, "SELECT COUNT(*) FROM time_floor"), 2);
    assert_eq!(
        count(
            &c,
            "SELECT COUNT(*) FROM time_floor WHERE max_observed_ms = 0"
        ),
        1,
        "the row of the second contact is created with 0"
    );
    drop(c);
    assert_opens_read_only(&p);
}

#[test]
fn floor_advance_negative_time_is_invalid_input_and_the_file_stays() {
    let dir = TempDir::new("floorneg");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    let before = bytes(&p);
    expect_invalid(
        with_write_transaction(&mut w, |tx| tx.floor_advance(&IK, -1)),
        NOW_TEXT,
    );
    drop(w);
    assert_eq!(bytes(&p), before);
    assert_eq!(count(&raw(&p), "SELECT COUNT(*) FROM time_floor"), 0);
}

// ---------------------------------------------------------------------- msg_id_cache

#[test]
fn msg_id_insert_replaces_and_purge_returns_the_rowcount() {
    let dir = TempDir::new("msgid");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    with_write_transaction(&mut w, |tx| {
        tx.msg_id_insert(&IK, &[1; 16], 100, 200, 200)?;
        tx.msg_id_insert(&IK, &[2; 16], 900, 300, 900)?;
        // INSERT OR REPLACE: the same key, new values.
        tx.msg_id_insert(&IK, &[1; 16], 150, 120, 150)
    })
    .unwrap();
    // ttl_base 150 and 900; 150 + 100 < 400 deletes the first only.
    let n = with_write_transaction(&mut w, |tx| tx.msg_id_purge_expired(100, 400)).unwrap();
    assert_eq!(n, 1);
    // Nothing more is due.
    let n = with_write_transaction(&mut w, |tx| tx.msg_id_purge_expired(100, 400)).unwrap();
    assert_eq!(n, 0);
    drop(w);
    let c = raw(&p);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM msg_id_cache"), 1);
    assert_eq!(count(&c, "SELECT ttl_base_ms FROM msg_id_cache"), 900);
    drop(c);
    assert_opens_read_only(&p);
}

#[test]
fn msg_id_purge_uses_the_floor_of_the_contact() {
    let dir = TempDir::new("msgidfloor");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    with_write_transaction(&mut w, |tx| {
        tx.msg_id_insert(&IK, &[1; 16], 100, 100, 100)?;
        tx.msg_id_insert(&IK2, &[1; 16], 100, 100, 100)?;
        tx.floor_advance(&IK2, 10_000)
    })
    .unwrap();
    // System time 150: 100 + 100 < 150 is false for IK; for IK2 the floor 10000 is "now".
    let n = with_write_transaction(&mut w, |tx| tx.msg_id_purge_expired(100, 150)).unwrap();
    assert_eq!(n, 1);
    drop(w);
    let c = raw(&p);
    assert_eq!(
        count(
            &c,
            "SELECT COUNT(*) FROM msg_id_cache WHERE ik_s = x'3131313131313131313131313131313131313131313131313131313131313131'"
        ),
        1
    );
    drop(c);
    assert_opens_read_only(&p);
}

#[test]
fn msg_id_insert_and_purge_refuse_bad_forms() {
    let dir = TempDir::new("msgidbad");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    let before = bytes(&p);
    // ttl_base_ms must be max(received_at_ms, created_at_ms).
    let text = "ttl_base_ms: expected max(received_at_ms, created_at_ms)";
    expect_invalid(
        with_write_transaction(&mut w, |tx| tx.msg_id_insert(&IK, &[1; 16], 100, 200, 100)),
        text,
    );
    expect_invalid(
        with_write_transaction(&mut w, |tx| tx.msg_id_insert(&IK, &[1; 16], 100, 200, 201)),
        text,
    );
    expect_invalid(
        with_write_transaction(&mut w, |tx| tx.msg_id_insert(&IK, &[1; 16], 300, 200, 200)),
        text,
    );
    expect_invalid(
        with_write_transaction(&mut w, |tx| tx.msg_id_insert(&IK, &[1; 16], -1, 200, 200)),
        "received_at_ms: an integer 0..2^63-1",
    );
    expect_invalid(
        with_write_transaction(&mut w, |tx| tx.msg_id_insert(&IK, &[1; 16], 1, -1, 200)),
        "created_at_ms: an integer 0..2^63-1",
    );
    expect_invalid(
        with_write_transaction(&mut w, |tx| tx.msg_id_insert(&IK, &[1; 16], 1, 2, -1)),
        "ttl_base_ms: an integer 0..2^63-1",
    );
    expect_invalid(
        with_write_transaction(&mut w, |tx| tx.msg_id_purge_expired(0, 10)),
        "ttl_ms: an integer 1..2^63-1",
    );
    expect_invalid(
        with_write_transaction(&mut w, |tx| tx.msg_id_purge_expired(1, -1)),
        "system_time_ms: an integer 0..2^63-1",
    );
    drop(w);
    assert_eq!(bytes(&p), before, "the refusals leave the file");
}

// ------------------------------------------------- err_throttle, bob_cooldown, nonce_cache

#[test]
fn err_throttle_and_bob_cooldown_put_replace_the_row() {
    let dir = TempDir::new("throttle");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    with_write_transaction(&mut w, |tx| {
        tx.err_throttle_put(&IK, 10)?;
        tx.err_throttle_put(&IK, 20)?;
        tx.err_throttle_put(&IK2, 5)?;
        tx.bob_cooldown_put(&IK, 7)?;
        tx.bob_cooldown_put(&IK, 8)
    })
    .unwrap();
    drop(w);
    let c = raw(&p);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM err_throttle"), 2);
    assert_eq!(count(&c, "SELECT MAX(last_sent_ms) FROM err_throttle"), 20);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM bob_cooldown"), 1);
    assert_eq!(count(&c, "SELECT started_at_ms FROM bob_cooldown"), 8);
    drop(c);
    assert_opens_read_only(&p);
}

#[test]
fn a_negative_time_in_put_is_a_constraint_error_and_rolls_back() {
    let dir = TempDir::new("putneg");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    let before = bytes(&p);
    // The CHECK of the table (Python sqlite3.IntegrityError), passed unchanged.
    let r = with_write_transaction(&mut w, |tx| {
        tx.err_throttle_put(&IK, 1)?;
        tx.bob_cooldown_put(&IK, -1)
    });
    assert!(matches!(r, Err(StoreError::Sqlite(_))), "{r:?}");
    drop(w);
    assert_eq!(bytes(&p), before);
}

#[test]
fn nonce_cache_insert_reports_a_repeat() {
    let dir = TempDir::new("nonce");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    let first =
        with_write_transaction(&mut w, |tx| tx.nonce_cache_insert(&IK, &NONCE_A, 10, 100)).unwrap();
    assert!(first);
    // The same (ik_a, nonce_a): a repeat, false; the first record is kept.
    let again =
        with_write_transaction(&mut w, |tx| tx.nonce_cache_insert(&IK, &NONCE_A, 20, 999)).unwrap();
    assert!(!again);
    let other =
        with_write_transaction(&mut w, |tx| tx.nonce_cache_insert(&IK, &NONCE_B, 20, 200)).unwrap();
    assert!(other);
    drop(w);
    let c = raw(&p);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM nonce_cache"), 2);
    assert_eq!(
        count(
            &c,
            "SELECT expires_at_ms FROM nonce_cache WHERE nonce_a = x'4141414141414141414141414141414141414141414141414141414141414141'"
        ),
        100
    );
    drop(c);
    assert_opens_read_only(&p);
}

// ------------------------------------------------------------------ rejected_contacts

#[test]
fn rejected_put_never_shortens_the_period() {
    let dir = TempDir::new("rejected");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    with_write_transaction(&mut w, |tx| {
        tx.rejected_put(&IK, &NONCE_A, 500)?;
        tx.rejected_put(&IK, &NONCE_A, 100)?;
        tx.rejected_put(&IK, &NONCE_B, 50)
    })
    .unwrap();
    with_write_transaction(&mut w, |tx| tx.rejected_put(&IK, &NONCE_B, 70)).unwrap();
    drop(w);
    let c = raw(&p);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM rejected_contacts"), 2);
    assert_eq!(
        count(&c, "SELECT MAX(expires_at_ms) FROM rejected_contacts"),
        500
    );
    assert_eq!(
        count(&c, "SELECT MIN(expires_at_ms) FROM rejected_contacts"),
        70
    );
    drop(c);
    assert_opens_read_only(&p);
}

// ------------------------------------------------------------------ pending_requests

#[test]
fn pending_insert_and_deletes_return_rowcounts() {
    let dir = TempDir::new("pending");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    with_write_transaction(&mut w, |tx| {
        tx.pending_insert(&[1; 32], 1, Some(&IK), 10, 100)?;
        tx.pending_insert(&[2; 32], 4, Some(&IK), 10, 100)?;
        tx.pending_insert(&[3; 32], 1, None, 10, 100)?;
        tx.pending_insert(&[4; 32], 1, Some(&IK2), 10, 100)
    })
    .unwrap();
    // A taken nonce_A: the constraint error unchanged, the transaction is rolled back.
    let before = bytes(&p);
    let r = with_write_transaction(&mut w, |tx| tx.pending_insert(&[1; 32], 1, None, 1, 2));
    assert!(matches!(r, Err(StoreError::Sqlite(_))), "{r:?}");
    // An unknown kind: the CHECK of the table.
    let r = with_write_transaction(&mut w, |tx| tx.pending_insert(&[9; 32], 2, None, 1, 2));
    assert!(matches!(r, Err(StoreError::Sqlite(_))), "{r:?}");
    assert_eq!(bytes(&p), before);

    let n = with_write_transaction(&mut w, |tx| tx.pending_delete_peer(&IK)).unwrap();
    assert_eq!(n, 2);
    let n = with_write_transaction(&mut w, |tx| tx.pending_delete_peer(&IK)).unwrap();
    assert_eq!(n, 0);
    let n = with_write_transaction(&mut w, |tx| tx.pending_delete_nonce(&[3; 32])).unwrap();
    assert_eq!(n, 1);
    let n = with_write_transaction(&mut w, |tx| tx.pending_delete_nonce(&[3; 32])).unwrap();
    assert_eq!(n, 0);
    drop(w);
    let c = raw(&p);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM pending_requests"), 1);
    drop(c);
    assert_opens_read_only(&p);
}

// ------------------------------------------------------------------ outbound_pending

#[test]
fn outbound_close_if_open_changes_only_an_open_record() {
    let dir = TempDir::new("outbound");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    w.__connection()
        .execute(
            "INSERT INTO outbound_pending (msg_id, peer_ik, created_at_ms, status) \
             VALUES (x'01010101010101010101010101010101', ?, 5, 'OPEN')",
            [IK.as_slice()],
        )
        .unwrap();
    let n = with_write_transaction(&mut w, |tx| {
        tx.outbound_close_if_open(&[1; 16], "CLOSED", "OPEN")
    })
    .unwrap();
    assert_eq!(n, 1);
    // Already closed: 0 rows.
    let n = with_write_transaction(&mut w, |tx| {
        tx.outbound_close_if_open(&[1; 16], "EXPIRED_ON_RECIPIENT", "OPEN")
    })
    .unwrap();
    assert_eq!(n, 0);
    // No such record: 0 rows.
    let n = with_write_transaction(&mut w, |tx| {
        tx.outbound_close_if_open(&[2; 16], "CLOSED", "OPEN")
    })
    .unwrap();
    assert_eq!(n, 0);
    // An unknown status: the CHECK of the table.
    w.__connection()
        .execute(
            "INSERT INTO outbound_pending (msg_id, peer_ik, created_at_ms, status) \
             VALUES (x'03030303030303030303030303030303', ?, 5, 'OPEN')",
            [IK.as_slice()],
        )
        .unwrap();
    let before_drop = count(
        w.__connection(),
        "SELECT COUNT(*) FROM outbound_pending WHERE status = 'OPEN'",
    );
    assert_eq!(before_drop, 1);
    let r = with_write_transaction(&mut w, |tx| {
        tx.outbound_close_if_open(&[3; 16], "BOGUS", "OPEN")
    });
    assert!(matches!(r, Err(StoreError::Sqlite(_))), "{r:?}");
    drop(w);
    let c = raw(&p);
    assert_eq!(
        count(
            &c,
            "SELECT COUNT(*) FROM outbound_pending WHERE status = 'CLOSED'"
        ),
        1
    );
    assert_eq!(
        count(
            &c,
            "SELECT COUNT(*) FROM outbound_pending WHERE status = 'OPEN'"
        ),
        1
    );
    drop(c);
    assert_opens_read_only(&p);
}

// ------------------------------------------------------------------------ part_a_purge

#[test]
fn part_a_purge_deletes_the_rows_whose_period_has_passed() {
    let dir = TempDir::new("purge");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    let own = [0x77u8; 32];
    with_write_transaction(&mut w, |tx| {
        // nonce_cache: 100 is due at system time 200; 1000 is not; (IK2, 1000) is due by the floor.
        tx.nonce_cache_insert(&IK, &NONCE_A, 1, 100)?;
        tx.nonce_cache_insert(&IK, &NONCE_B, 1, 1000)?;
        tx.nonce_cache_insert(&IK2, &NONCE_A, 1, 1000)?;
        tx.floor_advance(&IK2, 5000)?;
        // rejected_contacts: 100 due, 1000 not.
        tx.rejected_put(&IK, &NONCE_A, 100)?;
        tx.rejected_put(&IK, &NONCE_B, 1000)?;
        // pending_requests: "now" is the floor of own_ik (0 here) or the system time.
        tx.pending_insert(&[1; 32], 1, None, 1, 100)?;
        tx.pending_insert(&[2; 32], 1, None, 1, 1000)?;
        // bob_cooldown: started + cooldown < now: 10 + 50 < 200 due; 190 + 50 not.
        tx.bob_cooldown_put(&IK, 10)?;
        tx.bob_cooldown_put(&IK2, 190)
    })
    .unwrap();
    let r = with_write_transaction(&mut w, |tx| tx.part_a_purge(200, &own, 50)).unwrap();
    assert_eq!(
        r,
        PartAPurged {
            nonce_cache: 2,
            rejected_contacts: 1,
            pending_requests: 1,
            // IK2 has the floor 5000: 190 + 50 < 5000 is due as well.
            bob_cooldown: 2,
        }
    );
    // A repeat deletes nothing.
    let r = with_write_transaction(&mut w, |tx| tx.part_a_purge(200, &own, 50)).unwrap();
    assert_eq!(r, PartAPurged::default());
    drop(w);
    let c = raw(&p);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM nonce_cache"), 1);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM rejected_contacts"), 1);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM pending_requests"), 1);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM bob_cooldown"), 0);
    drop(c);
    assert_opens_read_only(&p);
}

// ---------------------------------------------------------------------- node_seed_blob

fn blob_len(path: &Path) -> i64 {
    count(
        &raw(path),
        &format!("SELECT length(value) FROM meta WHERE name = '{META_NODE_SEED}'"),
    )
}

#[test]
fn node_seed_blob_is_92_bytes_and_the_file_opens() {
    let dir = TempDir::new("seed");
    let p = dir.path("keys.sqlite");
    let ik_seed = Key32::from_array([0x51; 32]);
    let onion_seed = Key32::from_array([0x52; 32]);
    __create_keystore_with_kek_and_seeds(&p, &kek(), &SALT, &ik_seed, &onion_seed, &[0x61; 12])
        .unwrap();
    assert_eq!(META_NODE_SEED, "node_seed_blob");
    assert_eq!(blob_len(&p), 92);
    assert_opens_read_only(&p);
    // The write opening passes and does not touch the row.
    let before = bytes(&p);
    let w = open_w(&p);
    assert!(w.events().is_empty());
    drop(w);
    assert_eq!(bytes(&p), before, "opening for writing changes nothing");
    assert_eq!(blob_len(&p), 92);
    // The row is outside meta_mac and the state MACs: a base without it has one row less.
    let p2 = dir.path("plain.sqlite");
    __create_keystore_with_kek(&p2, &kek(), &SALT).unwrap();
    assert_eq!(
        count(&raw(&p), "SELECT COUNT(*) FROM meta"),
        count(&raw(&p2), "SELECT COUNT(*) FROM meta") + 1
    );
}

#[test]
fn node_seed_blob_second_creation_is_already_exists() {
    let dir = TempDir::new("seed2");
    let p = dir.path("keys.sqlite");
    let ik_seed = Key32::from_array([0x51; 32]);
    let onion_seed = Key32::from_array([0x52; 32]);
    __create_keystore_with_kek_and_seeds(&p, &kek(), &SALT, &ik_seed, &onion_seed, &[0x61; 12])
        .unwrap();
    let before = bytes(&p);
    // The password variant refuses an existing path before Argon2id.
    let r = create_keystore_with_seeds(
        &p,
        "any password",
        &SALT,
        &ik_seed,
        &onion_seed,
        &[0x62; 12],
    );
    assert!(matches!(r, Err(StoreError::AlreadyExists)), "{r:?}");
    // The KEK variant too (create_file never overwrites).
    let r =
        __create_keystore_with_kek_and_seeds(&p, &kek(), &SALT, &ik_seed, &onion_seed, &[0x62; 12]);
    assert!(matches!(r, Err(StoreError::AlreadyExists)), "{r:?}");
    assert_eq!(bytes(&p), before, "the existing file is untouched");
}

#[test]
fn create_keystore_with_seeds_by_password_opens_read_only() {
    let dir = TempDir::new("seedpw");
    let p = dir.path("keys.sqlite");
    let ik_seed = Key32::from_array([0x53; 32]);
    let onion_seed = Key32::from_array([0x54; 32]);
    create_keystore_with_seeds(
        &p,
        "test password",
        &SALT,
        &ik_seed,
        &onion_seed,
        &[0x63; 12],
    )
    .unwrap();
    assert_eq!(blob_len(&p), 92);
    let store = open_read_only(&p, "test password").unwrap();
    assert!(store.events().is_empty());
    drop(store);
    assert!(open_read_only(&p, "another password").is_err());
}
