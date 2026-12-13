//! Task 212v, tests of the garbage collection of `myrtana_store::write`: `collect_prekeys`,
//! `collect_epoch_keys`, `collect_alice_pool`, `collect_all` and the collection at opening
//! (`__open_for_write_with_kek_at`, the KEK counterpart of `open_for_write_at`).
//!
//! Positive: expired rows are deleted, unexpired rows stay, the boundary is strict, the file opens
//! read-only after. `now_ms < 0` is `InvalidInput`. A spoiled row MAC (raw `UPDATE` of a field
//! under the MAC) and a spoiled state MAC refuse the collection; the refused transaction leaves
//! the file byte identical. Every test works on its own temporary copy (removed on drop); the KEK
//! is a fixed test value (no Argon2id). Not covered: `open_for_write_at` with a password (it is
//! the same code after Argon2id).

use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_store::mac::{AlicePoolStatus, PrekeyStatus};
use myrtana_store::read::__open_read_only_with_kek;
use myrtana_store::write::{
    __open_for_write_with_kek, __open_for_write_with_kek_at, Collected, NonceSource, WriteStore,
    with_write_transaction,
};
use myrtana_store::{__create_keystore_with_kek, StoreError};
use rusqlite::{Connection, OpenFlags};

const SALT: [u8; SALT_LEN] = [9; SALT_LEN];
const CONTACT: [u8; 32] = [0x11; 32];
/// `storage.KEY_RETENTION_MS` = (W 604800 s + D 300 s) * 1000.
const RET: i64 = (604_800 + 300) * 1000;
const NOW_TEXT: &str = "now_ms: an integer 0..2^63-1";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-wsw-{tag}-{}-{nanos}",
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

fn key_id(i: u8) -> [u8; 4] {
    [i, 0, 0, 0]
}

fn epoch_id(i: u8) -> [u8; 16] {
    [i; 16]
}

/// A raw statement on an open store (autocommit), at least one row changed.
fn corrupt(w: &WriteStore, sql: &str) {
    let n = w.__connection().execute(sql, []).unwrap();
    assert!(n >= 1, "the raw statement changed nothing: {sql}");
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

/// Prekeys: 1 ACTIVE, 2 DEPRECATED at 1000, 3 USED at 1000, 4 DEPRECATED at 10_000_000,
/// 5 USED at 10_000_000. Epochs: 1 at 1000, 2 at 10_000_000. Pool (received 5000): key 0 USED,
/// key 1 DEPRECATED at 20_000_000, key 2 DEPRECATED at 100, the other 97 AVAILABLE.
fn populate(w: &mut WriteStore) {
    with_write_transaction(w, |tx| {
        for i in 1..=5u8 {
            tx.put_prekey(
                &CONTACT,
                &key_id(i),
                &Key32::from_array([i; 32]),
                PrekeyStatus::Active,
            )?;
        }
        tx.set_prekey_status(&CONTACT, &key_id(2), PrekeyStatus::Deprecated, Some(1000))?;
        tx.mark_prekey_used(&CONTACT, &key_id(3), 1000)?;
        tx.set_prekey_status(
            &CONTACT,
            &key_id(4),
            PrekeyStatus::Deprecated,
            Some(10_000_000),
        )?;
        tx.mark_prekey_used(&CONTACT, &key_id(5), 10_000_000)?;
        Ok(())
    })
    .unwrap();
    with_write_transaction(w, |tx| {
        tx.epoch_put(&CONTACT, &epoch_id(1), &Key32::from_array([1; 32]), 0, 1000)?;
        tx.epoch_put(
            &CONTACT,
            &epoch_id(2),
            &Key32::from_array([2; 32]),
            3,
            10_000_000,
        )
    })
    .unwrap();
    let entries: Vec<([u8; 4], [u8; 32])> = (0..100u8).map(|i| (key_id(i), [i; 32])).collect();
    with_write_transaction(w, |tx| {
        tx.alice_store_pool(&CONTACT, &[7; 32], &entries, 5000)
    })
    .unwrap();
    with_write_transaction(w, |tx| {
        tx.alice_set_status(&CONTACT, &key_id(0), AlicePoolStatus::Used, None)?;
        tx.alice_set_status(
            &CONTACT,
            &key_id(1),
            AlicePoolStatus::Deprecated,
            Some(20_000_000),
        )?;
        tx.alice_set_status(&CONTACT, &key_id(2), AlicePoolStatus::Deprecated, Some(100))
    })
    .unwrap();
}

/// A populated base, closed.
fn populated(dir: &TempDir) -> PathBuf {
    let p = new_base(dir);
    let mut w = open_w(&p);
    populate(&mut w);
    drop(w);
    assert_opens_read_only(&p);
    p
}

fn counts(p: &Path) -> (i64, i64, i64) {
    let c = raw(p);
    (
        count(&c, "SELECT COUNT(*) FROM prekeys"),
        count(&c, "SELECT COUNT(*) FROM epoch_keys"),
        count(&c, "SELECT COUNT(*) FROM alice_pool"),
    )
}

// ------------------------------------------------------------------------ positive

#[test]
fn collect_all_deletes_expired_and_keeps_the_rest() {
    let dir = TempDir::new("all");
    let p = populated(&dir);
    assert_eq!(counts(&p), (5, 2, 100));
    let mut w = open_w(&p);
    // Strict boundary: now == mark + RET deletes nothing of the marks at 1000 / 5000 / 100 ...
    // (the earliest mark is 100 for the pool, 1000 for the prekeys and the epoch)
    let r = with_write_transaction(&mut w, |tx| tx.collect_all(100 + RET)).unwrap();
    assert_eq!(r, Collected::default());
    // ... and one millisecond more deletes the pool key with the mark 100 only.
    let r = with_write_transaction(&mut w, |tx| tx.collect_all(100 + RET + 1)).unwrap();
    assert_eq!(
        r,
        Collected {
            prekeys: 0,
            epoch_keys: 0,
            alice_pool: 1
        }
    );
    // 5001 + RET: the USED key received at 5000 goes too; the prekeys (1000) and the epoch (1000)
    // are due from 1001 + RET.
    let now = 5001 + RET;
    let r = with_write_transaction(&mut w, |tx| tx.collect_all(now)).unwrap();
    assert_eq!(
        r,
        Collected {
            prekeys: 2,
            epoch_keys: 1,
            alice_pool: 1
        }
    );
    drop(w);
    // Left: prekeys 1 ACTIVE, 4 DEPRECATED (10M), 5 USED (10M); epoch 2; pool 100 - 2 = 98 - 0:
    // key 1 (DEPRECATED at 20M) stays, the 97 AVAILABLE stay.
    assert_eq!(counts(&p), (3, 1, 98));
    let c = raw(&p);
    assert_eq!(
        count(
            &c,
            "SELECT COUNT(*) FROM prekeys WHERE key_id IN (x'01000000', x'04000000', x'05000000')"
        ),
        3
    );
    assert_eq!(
        count(
            &c,
            "SELECT COUNT(*) FROM alice_pool WHERE status = 'DEPRECATED'"
        ),
        1
    );
    assert_eq!(
        count(
            &c,
            "SELECT COUNT(*) FROM alice_pool WHERE status = 'AVAILABLE'"
        ),
        97
    );
    drop(c);
    assert_opens_read_only(&p);
    drop(open_w(&p));
}

#[test]
fn collect_each_table_separately() {
    let dir = TempDir::new("each");
    let p = populated(&dir);
    let mut w = open_w(&p);
    let now = 5001 + RET;
    assert_eq!(
        with_write_transaction(&mut w, |tx| tx.collect_prekeys(now)).unwrap(),
        2
    );
    assert_eq!(
        with_write_transaction(&mut w, |tx| tx.collect_epoch_keys(now)).unwrap(),
        1
    );
    assert_eq!(
        with_write_transaction(&mut w, |tx| tx.collect_alice_pool(now)).unwrap(),
        2
    );
    // Nothing left to collect.
    assert_eq!(
        with_write_transaction(&mut w, |tx| tx.collect_all(now)).unwrap(),
        Collected::default()
    );
    drop(w);
    assert_eq!(counts(&p), (3, 1, 98));
    assert_opens_read_only(&p);
}

#[test]
fn collect_on_an_empty_base_returns_zeros() {
    let dir = TempDir::new("empty");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    let r = with_write_transaction(&mut w, |tx| tx.collect_all(i64::MAX)).unwrap();
    assert_eq!(r, Collected::default());
    drop(w);
    assert_opens_read_only(&p);
}

// ------------------------------------------------------------------ opening with a time

#[test]
fn open_at_collects_expired_rows() {
    let dir = TempDir::new("openat");
    let p = populated(&dir);
    let w = __open_for_write_with_kek_at(&p, kek(), nonces(), 5001 + RET).unwrap();
    assert!(w.events().is_empty());
    drop(w);
    assert_eq!(counts(&p), (3, 1, 98));
    assert_opens_read_only(&p);
    // A time before every deadline: the opening deletes nothing.
    let dir2 = TempDir::new("openat0");
    let p2 = populated(&dir2);
    let w = __open_for_write_with_kek_at(&p2, kek(), nonces(), 0).unwrap();
    drop(w);
    assert_eq!(counts(&p2), (5, 2, 100));
    assert_opens_read_only(&p2);
}

#[test]
fn open_at_uses_the_time_floor_of_the_contact_for_prekeys() {
    let dir = TempDir::new("floor");
    let p = populated(&dir);
    let mut w = open_w(&p);
    with_write_transaction(&mut w, |tx| tx.floor_advance(&CONTACT, 5001 + RET)).unwrap();
    drop(w);
    // now_ms = 0, but the floor of the contact is 5001 + RET: the prekeys (the mark 1000) are
    // collected (at opening "now" is max(now_ms, floor)); the epochs and the pool use now_ms = 0.
    let w = __open_for_write_with_kek_at(&p, kek(), nonces(), 0).unwrap();
    drop(w);
    assert_eq!(counts(&p), (3, 2, 100));
    assert_opens_read_only(&p);
}

#[test]
fn open_at_negative_time_is_invalid_input_and_leaves_the_file() {
    let dir = TempDir::new("openneg");
    let p = populated(&dir);
    let before = bytes(&p);
    match __open_for_write_with_kek_at(&p, kek(), nonces(), -1) {
        Err(StoreError::InvalidInput(t)) => assert_eq!(t, NOW_TEXT),
        Err(e) => panic!("expected InvalidInput, got {e:?}"),
        Ok(_) => panic!("the opening with now_ms < 0 must be refused"),
    }
    assert_eq!(bytes(&p), before);
    assert_opens_read_only(&p);
}

#[test]
fn open_at_refuses_a_spoiled_row_and_leaves_the_file() {
    let dir = TempDir::new("openrow");
    let p = populated(&dir);
    // A field under the row MAC of a pool row, with the file closed.
    {
        let c = Connection::open(&p).unwrap();
        let n = c
            .execute(
                "UPDATE alice_pool SET received_at_ms = received_at_ms + 1 \
                 WHERE key_id = x'00000000'",
                [],
            )
            .unwrap();
        assert_eq!(n, 1);
    }
    let before = bytes(&p);
    // The opening checks (read-only checks of 4.3) may already refuse it or the collection
    // does; either way an error, and the file is untouched.
    let r = __open_for_write_with_kek_at(&p, kek(), nonces(), 5001 + RET);
    assert!(r.is_err(), "the opening must be refused");
    assert_eq!(bytes(&p), before);
}

// ------------------------------------------------------------------------ now_ms < 0

#[test]
fn negative_now_is_invalid_input_in_every_collect() {
    let dir = TempDir::new("neg");
    let p = populated(&dir);
    let before = bytes(&p);
    let mut w = open_w(&p);
    expect_invalid(
        with_write_transaction(&mut w, |tx| tx.collect_all(-1)),
        NOW_TEXT,
    );
    expect_invalid(
        with_write_transaction(&mut w, |tx| tx.collect_prekeys(-1)),
        NOW_TEXT,
    );
    expect_invalid(
        with_write_transaction(&mut w, |tx| tx.collect_epoch_keys(i64::MIN)),
        NOW_TEXT,
    );
    expect_invalid(
        with_write_transaction(&mut w, |tx| tx.collect_alice_pool(-5)),
        NOW_TEXT,
    );
    drop(w);
    assert_eq!(bytes(&p), before);
}

// --------------------------------------------------------------------- row MAC refusal

#[test]
fn collect_refuses_a_spoiled_prekey_row_mac() {
    let dir = TempDir::new("rm-pk");
    let p = populated(&dir);
    let mut w = open_w(&p);
    corrupt(
        &w,
        "UPDATE prekeys SET deprecated_at_ms = deprecated_at_ms + 1 WHERE key_id = x'02000000'",
    );
    let before = bytes(&p);
    expect_row_mac(
        with_write_transaction(&mut w, |tx| tx.collect_all(5001 + RET)),
        "prekeys",
        "row MAC does not match (rows: 1)",
    );
    drop(w);
    assert_eq!(bytes(&p), before, "the refused collection leaves the file");
}

#[test]
fn collect_refuses_a_spoiled_epoch_row_mac() {
    let dir = TempDir::new("rm-ep");
    let p = populated(&dir);
    let mut w = open_w(&p);
    corrupt(
        &w,
        "UPDATE epoch_keys SET last_active_ms = last_active_ms + 1 WHERE epoch_id = x'01010101010101010101010101010101'",
    );
    let before = bytes(&p);
    expect_row_mac(
        with_write_transaction(&mut w, |tx| tx.collect_all(5001 + RET)),
        "epoch_keys",
        "row_mac epoch_keys does not match (rows: 1)",
    );
    drop(w);
    assert_eq!(bytes(&p), before);
}

#[test]
fn collect_refuses_a_spoiled_pool_row_mac() {
    let dir = TempDir::new("rm-al");
    let p = populated(&dir);
    let mut w = open_w(&p);
    corrupt(
        &w,
        "UPDATE alice_pool SET received_at_ms = received_at_ms + 1 WHERE key_id = x'05000000'",
    );
    let before = bytes(&p);
    expect_row_mac(
        with_write_transaction(&mut w, |tx| tx.collect_all(5001 + RET)),
        "alice_pool",
        "MAC of an Alice's pool row does not match (rows: 1)",
    );
    // The same through collect_alice_pool on its own.
    expect_row_mac(
        with_write_transaction(&mut w, |tx| tx.collect_alice_pool(5001 + RET)),
        "alice_pool",
        "MAC of an Alice's pool row does not match (rows: 1)",
    );
    drop(w);
    assert_eq!(bytes(&p), before);
}

#[test]
fn a_failed_late_step_rolls_back_the_earlier_deletions() {
    let dir = TempDir::new("rm-late");
    let p = populated(&dir);
    let mut w = open_w(&p);
    // The pool is checked last: the prekeys and the epoch are already deleted in the
    // transaction when the pool refuses; everything is rolled back.
    corrupt(
        &w,
        "UPDATE alice_pool SET received_at_ms = received_at_ms + 1 WHERE key_id = x'05000000'",
    );
    let before = bytes(&p);
    let r = with_write_transaction(&mut w, |tx| tx.collect_all(5001 + RET));
    assert!(matches!(r, Err(StoreError::RowMac { .. })), "{r:?}");
    drop(w);
    assert_eq!(bytes(&p), before);
}

// ------------------------------------------------------------------- state MAC refusal

#[test]
fn collect_refuses_a_spoiled_state_mac() {
    for (name, table, text) in [
        (
            "prekeys_state_mac",
            "prekeys",
            "state MAC of the prekey table does not match",
        ),
        (
            "epoch_keys_state_mac",
            "epoch_keys",
            "state MAC of the epoch table does not match",
        ),
        (
            "alice_pool_state_mac",
            "alice_pool",
            "state MAC of Alice's pool table does not match",
        ),
    ] {
        let dir = TempDir::new("sm");
        let p = populated(&dir);
        let mut w = open_w(&p);
        corrupt(
            &w,
            &format!("UPDATE meta SET value = zeroblob(32) WHERE name = '{name}'"),
        );
        let before = bytes(&p);
        // Even with nothing due (now = 0) the state is checked.
        expect_row_mac(
            with_write_transaction(&mut w, |tx| tx.collect_all(0)),
            table,
            text,
        );
        expect_row_mac(
            with_write_transaction(&mut w, |tx| tx.collect_all(5001 + RET)),
            table,
            text,
        );
        drop(w);
        assert_eq!(bytes(&p), before, "{name}: the file is untouched");
        // The write opening itself refuses the spoiled state as well.
        let e = __open_for_write_with_kek(&p, kek(), nonces()).unwrap_err();
        assert!(e.to_string().contains("does not match"), "{e}");
        assert_eq!(e.to_string(), text);
    }
}
