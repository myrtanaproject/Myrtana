//! Task 212b, tests of the new write operations with a MAC: `alice_set_status`,
//! `alice_drop_expired_conflicts`, `pending_hard_reset_put`, `pending_hard_reset_delete`,
//! `address_book_add`, `address_book_rename`, `address_book_remove`, `messages_put`.
//!
//! For every operation: a positive test (the row is written, the read-only and the write opening
//! pass without events), a refusal by the row MAC (a field of a row covered by `row_mac` is changed
//! by raw SQL after the opening, so that the state MAC still matches), a refusal by the state MAC
//! (at the write opening and inside an operation). A refused operation leaves the file byte
//! identical. The error texts are those of `src/write.rs` and `src/read.rs`.
//!
//! The KEK is a fixed test value (no Argon2id). Not covered: the byte comparison of the blind index
//! and of the sealed blobs with Python.

use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_store::__create_keystore_with_kek;
use myrtana_store::StoreError;
use myrtana_store::mac::{AlicePoolStatus, MessageDirection, MessageStatus};
use myrtana_store::read::__open_read_only_with_kek;
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, with_write_transaction,
};
use rusqlite::{Connection, OpenFlags};

const SALT: [u8; SALT_LEN] = [9; SALT_LEN];
const CONTACT: [u8; 32] = [0x11; 32];
const IK_A: [u8; 32] = [0x21; 32];
const IK_B: [u8; 32] = [0x22; 32];
const ONION_A: &str = "qnoaxndcgogtgh3meln2odtki7n45p3p2hafxr3db2jfbt3trxj6idad.onion";
const ONION_B: &str = "bihv7hkesajjzaoatbx33mg3444i4dpewldgxa73idan644e4ripwiqd.onion";
/// `storage.KEY_RETENTION_MS` = (W 604800 s + D 300 s) * 1000.
const RETENTION_MS: i64 = (604_800 + 300) * 1000;

const STATE_ALICE: &str = "state MAC of Alice's pool table does not match";
const STATE_PHR: &str = "state MAC of the pending_hard_reset table does not match";
const STATE_CT: &str = "state MAC of the address book does not match";

// ---------------------------------------------------------------------- files and helpers

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-wops-{tag}-{}-{nanos}",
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

/// Both openings pass, the read-only one without events.
fn assert_opens(path: &Path) {
    let store = __open_read_only_with_kek(path, kek()).unwrap();
    assert!(store.events().is_empty());
    let w = open_w(path);
    assert!(w.events().is_empty());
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

/// A raw statement on an open store (autocommit), at least one row changed.
fn corrupt(w: &WriteStore, sql: &str) {
    let n = w.__connection().execute(sql, []).unwrap();
    assert!(n >= 1, "the raw statement changed nothing: {sql}");
}

/// A raw statement on a closed file (a copy of the base).
fn corrupt_file(path: &Path, sql: &str) {
    let c = Connection::open(path).unwrap();
    let n = c.execute(sql, []).unwrap();
    assert_eq!(n, 1, "{sql}");
}

fn key_id(i: u8) -> [u8; 4] {
    [i, 0, 0, 0]
}

fn msg_id(i: u8) -> [u8; 16] {
    [i; 16]
}

fn expect_row_mac<T: Debug>(r: Result<T, StoreError>, table: &str, text: &str) {
    match r {
        Err(StoreError::RowMac { table: t, text: x }) => {
            assert_eq!(t, table);
            assert_eq!(x, text);
        }
        other => panic!("expected RowMac({table}, {text:?}), got {other:?}"),
    }
}

fn expect_invalid<T: Debug>(r: Result<T, StoreError>, text: &str) {
    match r {
        Err(StoreError::InvalidInput(t)) => assert_eq!(t, text),
        other => panic!("expected InvalidInput({text:?}), got {other:?}"),
    }
}

fn expect_exists<T: Debug>(r: Result<T, StoreError>, text: &str) {
    match r {
        Err(StoreError::KeyExists(t)) => assert_eq!(t, text),
        other => panic!("expected KeyExists({text:?}), got {other:?}"),
    }
}

/// The write opening refuses the base whose `meta` row `name` was spoiled; the file is not changed.
fn assert_open_refused_by_state(p: &Path, meta_name: &str, text: &str) {
    corrupt_file(
        p,
        &format!("UPDATE meta SET value = zeroblob(32) WHERE name = '{meta_name}'"),
    );
    let before = bytes(p);
    match __open_for_write_with_kek(p, kek(), nonces()) {
        Err(e) => {
            assert!(matches!(e, StoreError::RowMac { .. }), "{e:?}");
            assert_eq!(e.to_string(), text);
        }
        Ok(_) => panic!("the write opening must be refused"),
    }
    assert_eq!(bytes(p), before, "the file is not changed");
    let e = __open_read_only_with_kek(p, kek()).unwrap_err();
    assert_eq!(e.to_string(), text);
}

fn fill_pool(w: &mut WriteStore) {
    let entries: Vec<([u8; 4], [u8; 32])> = (0..100u8).map(|i| (key_id(i), [i; 32])).collect();
    with_write_transaction(w, |tx| {
        tx.alice_store_pool(&CONTACT, &[7; 32], &entries, 5000)
    })
    .unwrap();
}

fn alice_set(
    w: &mut WriteStore,
    kid: u8,
    st: AlicePoolStatus,
    now: Option<i64>,
) -> Result<(), StoreError> {
    with_write_transaction(w, |tx| tx.alice_set_status(&CONTACT, &key_id(kid), st, now))
}

fn phr_put(w: &mut WriteStore, nonce: u8, created: i64, req_len: usize) -> Result<(), StoreError> {
    let request = vec![0x77u8; req_len];
    with_write_transaction(w, |tx| {
        tx.pending_hard_reset_put(
            &IK_A,
            &[nonce; 32],
            created,
            created + 1,
            created + 2,
            &request,
        )
    })
}

fn ab_add(w: &mut WriteStore, ik: &[u8; 32], onion: &str, name: &str) -> Result<(), StoreError> {
    with_write_transaction(w, |tx| tx.address_book_add(ik, onion, name, 1234))
}

fn msg_put(w: &mut WriteStore, id: u8, text: &[u8]) -> Result<(), StoreError> {
    with_write_transaction(w, |tx| {
        tx.messages_put(
            &CONTACT,
            &msg_id(id),
            MessageDirection::In,
            MessageStatus::Received,
            777,
            text,
        )
    })
}

// ------------------------------------------------------------------ alice_set_status

#[test]
fn alice_set_status_positive_used_and_deprecated() {
    let dir = TempDir::new("as-pos");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    fill_pool(&mut w);
    alice_set(&mut w, 0, AlicePoolStatus::Used, Some(99)).unwrap();
    alice_set(&mut w, 1, AlicePoolStatus::Deprecated, Some(4242)).unwrap();
    drop(w);
    assert_opens(&p);
    let c = raw(&p);
    assert_eq!(
        count(
            &c,
            "SELECT COUNT(*) FROM alice_pool WHERE status = 'USED' AND ver = 2 AND deprecated_at_ms IS NULL"
        ),
        1
    );
    assert_eq!(
        count(
            &c,
            "SELECT COUNT(*) FROM alice_pool WHERE status = 'DEPRECATED' AND ver = 2 AND deprecated_at_ms = 4242"
        ),
        1
    );
    assert_eq!(
        count(
            &c,
            "SELECT COUNT(*) FROM alice_pool WHERE status = 'AVAILABLE' AND ver = 1"
        ),
        98
    );
}

#[test]
fn alice_set_status_forbidden_transitions_and_missing_now_ms() {
    let dir = TempDir::new("as-inv");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    fill_pool(&mut w);
    alice_set(&mut w, 0, AlicePoolStatus::Used, None).unwrap();
    alice_set(&mut w, 1, AlicePoolStatus::Deprecated, Some(10)).unwrap();
    let before = bytes(&p);

    expect_invalid(
        alice_set(&mut w, 0, AlicePoolStatus::Available, None),
        "pool transition USED → AVAILABLE is forbidden",
    );
    expect_invalid(
        alice_set(&mut w, 0, AlicePoolStatus::Deprecated, Some(10)),
        "pool transition USED → DEPRECATED is forbidden",
    );
    expect_invalid(
        alice_set(&mut w, 1, AlicePoolStatus::Used, None),
        "pool transition DEPRECATED → USED is forbidden",
    );
    expect_invalid(
        alice_set(&mut w, 2, AlicePoolStatus::Available, None),
        "pool transition AVAILABLE → AVAILABLE is forbidden",
    );
    // DEPRECATED without now_ms (and with a negative one): refused before the file is touched.
    let text = "transition of the pool to DEPRECATED requires now_ms (ms, >= 0)";
    expect_invalid(
        alice_set(&mut w, 2, AlicePoolStatus::Deprecated, None),
        text,
    );
    expect_invalid(
        alice_set(&mut w, 2, AlicePoolStatus::Deprecated, Some(-1)),
        text,
    );
    // A missing key.
    let r = alice_set(&mut w, 200, AlicePoolStatus::Used, None);
    assert!(
        matches!(r, Err(StoreError::KeyNotFound("pool key not found"))),
        "{r:?}"
    );
    drop(w);
    assert_eq!(
        bytes(&p),
        before,
        "refused operations leave the file as it was"
    );
    assert_opens(&p);
}

#[test]
fn alice_set_status_refuses_a_spoiled_row_mac() {
    let dir = TempDir::new("as-row");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    fill_pool(&mut w);
    // A field under row_mac changes, row_mac and the state MAC (over row_mac) stay.
    corrupt(
        &w,
        "UPDATE alice_pool SET received_at_ms = received_at_ms + 1 WHERE key_id = x'00000000'",
    );
    let before = bytes(&p);
    expect_row_mac(
        alice_set(&mut w, 0, AlicePoolStatus::Used, None),
        "alice_pool",
        "MAC of the Alice's pool row status does not match",
    );
    drop(w);
    assert_eq!(bytes(&p), before);
}

#[test]
fn alice_set_status_refuses_a_spoiled_state_mac() {
    let dir = TempDir::new("as-state");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    fill_pool(&mut w);
    // Inside an operation: the state MAC is checked before the first write.
    corrupt(
        &w,
        "UPDATE meta SET value = zeroblob(32) WHERE name = 'alice_pool_state_mac'",
    );
    let before = bytes(&p);
    expect_row_mac(
        alice_set(&mut w, 0, AlicePoolStatus::Used, None),
        "alice_pool",
        STATE_ALICE,
    );
    drop(w);
    assert_eq!(bytes(&p), before);
    // At the opening.
    let dir2 = TempDir::new("as-state2");
    let p2 = new_base(&dir2);
    assert_open_refused_by_state(&p2, "alice_pool_state_mac", STATE_ALICE);
}

// ------------------------------------------------------------------ alice_drop_expired_conflicts

fn drop_expired(w: &mut WriteStore, ids: &[[u8; 4]], now: i64) -> Result<usize, StoreError> {
    with_write_transaction(w, |tx| tx.alice_drop_expired_conflicts(&CONTACT, ids, now))
}

#[test]
fn alice_drop_expired_conflicts_positive() {
    let dir = TempDir::new("de-pos");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    fill_pool(&mut w);
    alice_set(&mut w, 0, AlicePoolStatus::Used, None).unwrap(); // received 5000
    alice_set(&mut w, 1, AlicePoolStatus::Deprecated, Some(10_000)).unwrap();
    let ids = [key_id(0), key_id(1), key_id(2)]; // key 2 stays AVAILABLE: never dropped

    expect_invalid(
        drop_expired(&mut w, &ids, -1),
        "now_ms: an integer 0..2^63-1",
    );
    assert_eq!(drop_expired(&mut w, &[], 10 * RETENTION_MS).unwrap(), 0);
    // The boundary is inclusive: nothing at exactly received + W + D.
    assert_eq!(drop_expired(&mut w, &ids, 5000 + RETENTION_MS).unwrap(), 0);
    assert_eq!(
        drop_expired(&mut w, &ids, 5000 + RETENTION_MS + 1).unwrap(),
        1
    );
    assert_eq!(
        drop_expired(&mut w, &ids, 10_000 + RETENTION_MS + 1).unwrap(),
        1
    );
    assert_eq!(drop_expired(&mut w, &ids, 100 * RETENTION_MS).unwrap(), 0);
    drop(w);
    assert_opens(&p);
    let c = raw(&p);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM alice_pool"), 98);
    assert_eq!(
        count(
            &c,
            "SELECT COUNT(*) FROM alice_pool WHERE key_id = x'02000000'"
        ),
        1
    );
}

#[test]
fn alice_drop_expired_conflicts_refuses_a_spoiled_row_mac() {
    let dir = TempDir::new("de-row");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    fill_pool(&mut w);
    alice_set(&mut w, 0, AlicePoolStatus::Used, None).unwrap();
    corrupt(
        &w,
        "UPDATE alice_pool SET received_at_ms = received_at_ms + 1 WHERE key_id = x'05000000'",
    );
    let before = bytes(&p);
    expect_row_mac(
        drop_expired(&mut w, &[key_id(0)], 100 * RETENTION_MS),
        "alice_pool",
        "MAC of an Alice's pool row does not match (rows: 1)",
    );
    drop(w);
    assert_eq!(bytes(&p), before);
}

#[test]
fn alice_drop_expired_conflicts_refuses_a_spoiled_state_mac() {
    let dir = TempDir::new("de-state");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    fill_pool(&mut w);
    corrupt(
        &w,
        "UPDATE meta SET value = zeroblob(32) WHERE name = 'alice_pool_state_mac'",
    );
    let before = bytes(&p);
    expect_row_mac(
        drop_expired(&mut w, &[key_id(0)], 100 * RETENTION_MS),
        "alice_pool",
        STATE_ALICE,
    );
    drop(w);
    assert_eq!(bytes(&p), before);
}

// ------------------------------------------------------------------ pending_hard_reset

#[test]
fn pending_hard_reset_put_insert_update_and_open() {
    let dir = TempDir::new("phr-put");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    phr_put(&mut w, 1, 1000, 171).unwrap();
    phr_put(&mut w, 2, 2000, 3731).unwrap(); // update of the same ik_a
    drop(w);
    assert_opens(&p);
    let c = raw(&p);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM pending_hard_reset"), 1);
    assert_eq!(
        count(&c, "SELECT ver FROM pending_hard_reset"),
        2,
        "the second put is an UPDATE with ver + 1"
    );
    assert_eq!(
        count(&c, "SELECT created_at_ms FROM pending_hard_reset"),
        2000
    );
    assert_eq!(
        count(&c, "SELECT length(request) FROM pending_hard_reset"),
        3731
    );
    drop(c);

    let mut w = open_w(&p);
    let before = bytes(&p);
    expect_invalid(
        phr_put(&mut w, 3, 3000, 170),
        "request: expected 171 or 3731 bytes",
    );
    drop(w);
    assert_eq!(bytes(&p), before);
}

#[test]
fn pending_hard_reset_put_refuses_a_spoiled_row_mac() {
    let dir = TempDir::new("phr-put-row");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    phr_put(&mut w, 1, 1000, 171).unwrap();
    corrupt(
        &w,
        "UPDATE pending_hard_reset SET created_at_ms = created_at_ms + 1",
    );
    let before = bytes(&p);
    expect_row_mac(
        phr_put(&mut w, 2, 2000, 171),
        "pending_hard_reset",
        "pending_hard_reset row MAC does not match (rows: 1)",
    );
    drop(w);
    assert_eq!(bytes(&p), before);
}

#[test]
fn pending_hard_reset_put_refuses_a_spoiled_state_mac() {
    let dir = TempDir::new("phr-put-state");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    phr_put(&mut w, 1, 1000, 171).unwrap();
    corrupt(
        &w,
        "UPDATE meta SET value = zeroblob(32) WHERE name = 'state_mac.pending_hard_reset'",
    );
    let before = bytes(&p);
    expect_row_mac(
        phr_put(&mut w, 2, 2000, 171),
        "pending_hard_reset",
        STATE_PHR,
    );
    drop(w);
    assert_eq!(bytes(&p), before);
    let dir2 = TempDir::new("phr-put-state2");
    let p2 = new_base(&dir2);
    assert_open_refused_by_state(&p2, "state_mac.pending_hard_reset", STATE_PHR);
}

fn phr_delete(w: &mut WriteStore, nonce: Option<[u8; 32]>) -> Result<usize, StoreError> {
    with_write_transaction(w, |tx| tx.pending_hard_reset_delete(&IK_A, nonce.as_ref()))
}

#[test]
fn pending_hard_reset_delete_positive() {
    let dir = TempDir::new("phr-del");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    assert_eq!(phr_delete(&mut w, None).unwrap(), 0, "nothing to delete");
    phr_put(&mut w, 1, 1000, 171).unwrap();
    assert_eq!(
        phr_delete(&mut w, Some([9; 32])).unwrap(),
        0,
        "other nonce_a"
    );
    assert_eq!(
        count(&raw(&p), "SELECT COUNT(*) FROM pending_hard_reset"),
        1
    );
    assert_eq!(phr_delete(&mut w, Some([1; 32])).unwrap(), 1);
    phr_put(&mut w, 1, 1000, 171).unwrap();
    assert_eq!(phr_delete(&mut w, None).unwrap(), 1);
    drop(w);
    assert_opens(&p);
    assert_eq!(
        count(&raw(&p), "SELECT COUNT(*) FROM pending_hard_reset"),
        0
    );
}

#[test]
fn pending_hard_reset_delete_refuses_a_spoiled_row_mac() {
    let dir = TempDir::new("phr-del-row");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    phr_put(&mut w, 1, 1000, 171).unwrap();
    corrupt(
        &w,
        "UPDATE pending_hard_reset SET expires_at_ms = expires_at_ms + 1",
    );
    let before = bytes(&p);
    expect_row_mac(
        phr_delete(&mut w, None),
        "pending_hard_reset",
        "pending_hard_reset row MAC does not match (rows: 1)",
    );
    drop(w);
    assert_eq!(bytes(&p), before);
    assert_eq!(
        count(&raw(&p), "SELECT COUNT(*) FROM pending_hard_reset"),
        1
    );
}

#[test]
fn pending_hard_reset_delete_refuses_a_spoiled_state_mac() {
    let dir = TempDir::new("phr-del-state");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    phr_put(&mut w, 1, 1000, 171).unwrap();
    corrupt(
        &w,
        "UPDATE meta SET value = zeroblob(32) WHERE name = 'state_mac.pending_hard_reset'",
    );
    let before = bytes(&p);
    expect_row_mac(phr_delete(&mut w, None), "pending_hard_reset", STATE_PHR);
    drop(w);
    assert_eq!(bytes(&p), before);
}

// ------------------------------------------------------------------ address book

fn ab_rename(w: &mut WriteStore, ik: &[u8; 32], name: &str) -> Result<(), StoreError> {
    with_write_transaction(w, |tx| tx.address_book_rename(ik, name))
}

fn ab_remove(w: &mut WriteStore, ik: &[u8; 32]) -> Result<bool, StoreError> {
    with_write_transaction(w, |tx| tx.address_book_remove(ik))
}

#[test]
fn address_book_add_positive_and_duplicates() {
    let dir = TempDir::new("ab-add");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    ab_add(&mut w, &IK_A, ONION_A, "Alice").unwrap();
    ab_add(&mut w, &IK_B, ONION_B, "Боб 🙂").unwrap();
    drop(w);
    assert_opens(&p);
    let c = raw(&p);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM contacts WHERE ver = 1"), 2);
    // The plaintext is not in the file.
    let file = bytes(&p);
    assert!(!file.windows(ONION_A.len()).any(|x| x == ONION_A.as_bytes()));
    assert!(!file.windows(5).any(|x| x == b"Alice"));
    drop(c);

    let mut w = open_w(&p);
    let before = bytes(&p);
    // The same IK.
    expect_exists(
        ab_add(&mut w, &IK_A, ONION_A, "Alice"),
        "address book contact is already written",
    );
    expect_exists(
        ab_add(&mut w, &IK_A, ONION_B, "Other"),
        "address book contact is already written",
    );
    // Another IK, a taken onion address.
    expect_exists(
        ab_add(&mut w, &[0x23; 32], ONION_A, "Other"),
        "onion address is already written in the address book for another contact",
    );
    drop(w);
    assert_eq!(bytes(&p), before);
}

#[test]
fn address_book_add_refuses_bad_names_onions_and_time() {
    let dir = TempDir::new("ab-inv");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    let before = bytes(&p);
    let name_text = "display_name: 1..64 characters, no control characters, UTF-8";
    expect_invalid(ab_add(&mut w, &IK_A, ONION_A, ""), name_text);
    expect_invalid(ab_add(&mut w, &IK_A, ONION_A, "Al\u{7}ice"), name_text);
    expect_invalid(ab_add(&mut w, &IK_A, ONION_A, "tab\there"), name_text);
    expect_invalid(ab_add(&mut w, &IK_A, ONION_A, &"x".repeat(65)), name_text);
    ab_add(&mut w, &IK_A, ONION_A, &"x".repeat(64)).unwrap(); // the limit is allowed
    let r = ab_add(&mut w, &IK_B, "not-an-onion.onion", "Bob");
    expect_invalid(r, "onion_address: not an onion v3 address");
    let r = with_write_transaction(&mut w, |tx| tx.address_book_add(&IK_B, ONION_B, "Bob", -1));
    expect_invalid(r, "added_at_ms: an integer 0..2^63-1");
    drop(w);
    assert_ne!(bytes(&p), before, "the 64-character name was written");
    assert_eq!(count(&raw(&p), "SELECT COUNT(*) FROM contacts"), 1);
    assert_opens(&p);
}

#[test]
fn address_book_add_refuses_a_spoiled_state_mac() {
    let dir = TempDir::new("ab-add-state");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    ab_add(&mut w, &IK_A, ONION_A, "Alice").unwrap();
    corrupt(
        &w,
        "UPDATE meta SET value = zeroblob(32) WHERE name = 'contacts_state_mac'",
    );
    let before = bytes(&p);
    expect_row_mac(ab_add(&mut w, &IK_B, ONION_B, "Bob"), "contacts", STATE_CT);
    drop(w);
    assert_eq!(bytes(&p), before);
    let dir2 = TempDir::new("ab-add-state2");
    let p2 = new_base(&dir2);
    assert_open_refused_by_state(&p2, "contacts_state_mac", STATE_CT);
}

#[test]
fn address_book_rename_positive_and_missing() {
    let dir = TempDir::new("ab-ren");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    ab_add(&mut w, &IK_A, ONION_A, "Alice").unwrap();
    let blob_before: Vec<u8> = raw(&p)
        .query_row("SELECT display_name FROM contacts", [], |r| r.get(0))
        .unwrap();
    let onion_before: Vec<u8> = raw(&p)
        .query_row("SELECT onion_address FROM contacts", [], |r| r.get(0))
        .unwrap();
    ab_rename(&mut w, &IK_A, "Alicia").unwrap();
    let before = bytes(&p);
    let r = ab_rename(&mut w, &IK_B, "Nobody");
    assert!(
        matches!(
            r,
            Err(StoreError::KeyNotFound("address book contact not found"))
        ),
        "{r:?}"
    );
    expect_invalid(
        ab_rename(&mut w, &IK_A, ""),
        "display_name: 1..64 characters, no control characters, UTF-8",
    );
    drop(w);
    assert_eq!(bytes(&p), before);
    assert_opens(&p);
    let c = raw(&p);
    assert_eq!(count(&c, "SELECT ver FROM contacts"), 2);
    let blob_after: Vec<u8> = c
        .query_row("SELECT display_name FROM contacts", [], |r| r.get(0))
        .unwrap();
    let onion_after: Vec<u8> = c
        .query_row("SELECT onion_address FROM contacts", [], |r| r.get(0))
        .unwrap();
    assert_ne!(blob_before, blob_after, "a new name blob");
    assert_eq!(onion_before, onion_after, "the onion blob is unchanged");
}

#[test]
fn address_book_rename_refuses_a_spoiled_row_mac() {
    let dir = TempDir::new("ab-ren-row");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    ab_add(&mut w, &IK_A, ONION_A, "Alice").unwrap();
    corrupt(&w, "UPDATE contacts SET added_at_ms = added_at_ms + 1");
    let before = bytes(&p);
    expect_row_mac(
        ab_rename(&mut w, &IK_A, "Alicia"),
        "contacts",
        "address book row MAC does not match",
    );
    drop(w);
    assert_eq!(bytes(&p), before);
}

#[test]
fn address_book_rename_refuses_a_spoiled_state_mac() {
    let dir = TempDir::new("ab-ren-state");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    ab_add(&mut w, &IK_A, ONION_A, "Alice").unwrap();
    corrupt(
        &w,
        "UPDATE meta SET value = zeroblob(32) WHERE name = 'contacts_state_mac'",
    );
    let before = bytes(&p);
    expect_row_mac(ab_rename(&mut w, &IK_A, "Alicia"), "contacts", STATE_CT);
    drop(w);
    assert_eq!(bytes(&p), before);
}

#[test]
fn address_book_remove_positive_and_missing_is_false() {
    let dir = TempDir::new("ab-rem");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    assert!(!ab_remove(&mut w, &IK_A).unwrap(), "empty book: false");
    ab_add(&mut w, &IK_A, ONION_A, "Alice").unwrap();
    ab_add(&mut w, &IK_B, ONION_B, "Bob").unwrap();
    assert!(ab_remove(&mut w, &IK_A).unwrap());
    assert!(!ab_remove(&mut w, &IK_A).unwrap(), "already removed: false");
    assert!(!ab_remove(&mut w, &[0x99; 32]).unwrap(), "unknown: false");
    drop(w);
    assert_opens(&p);
    assert_eq!(count(&raw(&p), "SELECT COUNT(*) FROM contacts"), 1);
    // The removed onion address can be added again.
    let mut w = open_w(&p);
    ab_add(&mut w, &IK_A, ONION_A, "Alice").unwrap();
}

#[test]
fn address_book_remove_refuses_a_spoiled_row_mac() {
    let dir = TempDir::new("ab-rem-row");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    ab_add(&mut w, &IK_A, ONION_A, "Alice").unwrap();
    corrupt(&w, "UPDATE contacts SET added_at_ms = added_at_ms + 1");
    let before = bytes(&p);
    expect_row_mac(
        ab_remove(&mut w, &IK_A),
        "contacts",
        "address book row MAC does not match",
    );
    drop(w);
    assert_eq!(bytes(&p), before);
    assert_eq!(count(&raw(&p), "SELECT COUNT(*) FROM contacts"), 1);
}

#[test]
fn address_book_remove_refuses_a_spoiled_state_mac() {
    let dir = TempDir::new("ab-rem-state");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    ab_add(&mut w, &IK_A, ONION_A, "Alice").unwrap();
    corrupt(
        &w,
        "UPDATE meta SET value = zeroblob(32) WHERE name = 'contacts_state_mac'",
    );
    let before = bytes(&p);
    expect_row_mac(ab_remove(&mut w, &IK_A), "contacts", STATE_CT);
    expect_row_mac(ab_remove(&mut w, &IK_B), "contacts", STATE_CT);
    drop(w);
    assert_eq!(bytes(&p), before);
}

// ------------------------------------------------------------------ messages_put

#[test]
fn messages_put_positive() {
    let dir = TempDir::new("msg-pos");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    msg_put(&mut w, 1, b"hello").unwrap();
    msg_put(&mut w, 2, "привет".as_bytes()).unwrap();
    msg_put(&mut w, 3, &[b'a'; 4096]).unwrap(); // the upper limit
    msg_put(&mut w, 4, b"x").unwrap(); // the lower limit
    with_write_transaction(&mut w, |tx| {
        tx.messages_put(
            &CONTACT,
            &msg_id(5),
            MessageDirection::Out,
            MessageStatus::Sent,
            778,
            b"out",
        )
    })
    .unwrap();
    drop(w);
    assert_opens(&p);
    let c = raw(&p);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM messages"), 5);
    // body = nonce (12) || ciphertext (text + 16 tag)
    assert_eq!(
        count(
            &c,
            "SELECT length(body) FROM messages WHERE msg_id = x'01010101010101010101010101010101'"
        ),
        12 + 5 + 16
    );
    assert_eq!(
        count(
            &c,
            "SELECT length(body) FROM messages WHERE msg_id = x'03030303030303030303030303030303'"
        ),
        12 + 4096 + 16
    );
}

#[test]
fn messages_put_refuses_bad_text_pair_and_duplicate() {
    let dir = TempDir::new("msg-inv");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    msg_put(&mut w, 1, b"first").unwrap();
    let before = bytes(&p);

    expect_invalid(msg_put(&mut w, 2, &[0xff, 0xfe]), "message text: not UTF-8");
    // A truncated multi-byte sequence.
    expect_invalid(msg_put(&mut w, 2, &[0xd0]), "message text: not UTF-8");
    let len_text = "message text: 1..4096 bytes of UTF-8";
    expect_invalid(msg_put(&mut w, 2, b""), len_text);
    expect_invalid(msg_put(&mut w, 2, &[b'a'; 4097]), len_text);
    expect_invalid(
        with_write_transaction(&mut w, |tx| {
            tx.messages_put(
                &CONTACT,
                &msg_id(2),
                MessageDirection::In,
                MessageStatus::Sent,
                1,
                b"x",
            )
        }),
        "status: IN — RECEIVED; OUT — SENT or DELIVERED",
    );
    expect_invalid(
        with_write_transaction(&mut w, |tx| {
            tx.messages_put(
                &CONTACT,
                &msg_id(2),
                MessageDirection::In,
                MessageStatus::Received,
                -1,
                b"x",
            )
        }),
        "ts_ms: an integer 0..2^63-1",
    );
    // The same (contact_ik, msg_id).
    expect_exists(msg_put(&mut w, 1, b"second"), "message already written");
    drop(w);
    assert_eq!(bytes(&p), before, "refused writes leave the file as it was");
    assert_eq!(count(&raw(&p), "SELECT COUNT(*) FROM messages"), 1);
    assert_opens(&p);
}

#[test]
fn messages_put_has_no_state_mac_and_does_not_check_other_rows() {
    // The table has no state MAC (12.4, rule 3) and `messages_put` does not read the other rows:
    // a spoiled row MAC of an earlier message does not stop a new one, and the meta stays as it
    // was (no state MAC is written).
    let dir = TempDir::new("msg-nomac");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    msg_put(&mut w, 1, b"first").unwrap();
    let meta_before: i64 = count(&raw(&p), "SELECT COUNT(*) FROM meta");
    corrupt(&w, "UPDATE messages SET row_mac = zeroblob(32)");
    msg_put(&mut w, 2, b"second").unwrap();
    drop(w);
    assert_eq!(count(&raw(&p), "SELECT COUNT(*) FROM messages"), 2);
    assert_eq!(count(&raw(&p), "SELECT COUNT(*) FROM meta"), meta_before);
}
