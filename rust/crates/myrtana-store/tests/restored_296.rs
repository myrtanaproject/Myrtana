//! Task 296, the store part: the flag "restored from the mnemonic" and the per-contact marker
//! "first key issue after the restore used" in the table `meta` (`myrtana_store::restored`).
//!
//! Checked: the flag is set, read, cleared; it survives reopening (read-only and for writing);
//! after the writes the file passes the full opening checks (`meta_mac` and all state MACs), and
//! `meta_mac` itself is unchanged; the marker of one contact does not touch the others; a row
//! written by hand or with a foreign KEK is read in the safe direction.
//!
//! The KEK and salt are fixed test constants (not real secrets). `unwrap()` is used in the tests
//! only: a failure is a failed test.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_store::__create_keystore_with_kek;
use myrtana_store::read::__open_read_only_with_kek;
use myrtana_store::restored::{META_RESTORED_FLAG, restored_free_name};
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, with_write_transaction,
};
use rusqlite::{Connection, OpenFlags};

const SALT: [u8; SALT_LEN] = [9; SALT_LEN];
const IK_A: [u8; 32] = [0x31; 32];
const IK_B: [u8; 32] = [0x32; 32];
const IK_C: [u8; 32] = [0x33; 32];

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-r296-{tag}-{}-{nanos}",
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

fn kek() -> Key32 {
    Key32::from_array([0x42; 32])
}

fn other_kek() -> Key32 {
    Key32::from_array([0x43; 32])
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

fn new_store(dir: &TempDir, kek: &Key32) -> PathBuf {
    let p = dir.0.join("keys.sqlite");
    __create_keystore_with_kek(&p, kek, &SALT).unwrap();
    p
}

fn open_w(path: &Path) -> WriteStore {
    __open_for_write_with_kek(path, kek(), nonces()).unwrap()
}

fn meta_blob(path: &Path, name: &str) -> Option<Vec<u8>> {
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    c.query_row("SELECT value FROM meta WHERE name = ?", [name], |r| {
        r.get(0)
    })
    .ok()
}

fn meta_count(path: &Path) -> i64 {
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    c.query_row("SELECT COUNT(*) FROM meta", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn flag_is_absent_on_a_new_store() {
    let dir = TempDir::new("absent");
    let p = new_store(&dir, &kek());
    let r = __open_read_only_with_kek(&p, kek()).unwrap();
    assert!(!r.restored_flag_get().unwrap());
    assert!(!r.restored_free_used(&IK_A).unwrap());
}

#[test]
fn flag_set_read_and_survives_reopen() {
    let dir = TempDir::new("flag");
    let p = new_store(&dir, &kek());
    let mac_before = meta_blob(&p, "meta_mac").unwrap();
    let mut w = open_w(&p);
    with_write_transaction(&mut w, |tx| {
        assert!(!tx.restored_flag_get()?);
        tx.restored_flag_set(true)?;
        assert!(tx.restored_flag_get()?, "visible inside the transaction");
        Ok(())
    })
    .unwrap();
    // Idempotent.
    with_write_transaction(&mut w, |tx| tx.restored_flag_set(true)).unwrap();
    drop(w);

    // `meta_mac` is not rewritten; the row value is a 32-byte MAC, not plaintext.
    assert_eq!(meta_blob(&p, "meta_mac").unwrap(), mac_before);
    assert_eq!(meta_blob(&p, META_RESTORED_FLAG).unwrap().len(), 32);

    // The full opening checks pass (read-only and for writing), the flag is still set.
    let r = __open_read_only_with_kek(&p, kek()).unwrap();
    assert!(r.events().is_empty());
    assert!(r.restored_flag_get().unwrap());
    drop(r);
    let mut w = open_w(&p);
    assert!(with_write_transaction(&mut w, |tx| tx.restored_flag_get()).unwrap());

    // Cleared: the row is deleted, the file still opens.
    with_write_transaction(&mut w, |tx| tx.restored_flag_set(false)).unwrap();
    drop(w);
    assert_eq!(meta_blob(&p, META_RESTORED_FLAG), None);
    let r = __open_read_only_with_kek(&p, kek()).unwrap();
    assert!(!r.restored_flag_get().unwrap());
}

#[test]
fn free_mark_is_per_contact_and_survives_reopen() {
    let dir = TempDir::new("free");
    let p = new_store(&dir, &kek());
    let rows_before = meta_count(&p);
    let mut w = open_w(&p);
    with_write_transaction(&mut w, |tx| {
        tx.restored_flag_set(true)?;
        assert!(!tx.restored_free_used(&IK_A)?);
        tx.restored_free_mark(&IK_A)?;
        assert!(tx.restored_free_used(&IK_A)?);
        assert!(!tx.restored_free_used(&IK_B)?, "other contacts untouched");
        Ok(())
    })
    .unwrap();
    // Idempotent: a second mark changes nothing.
    with_write_transaction(&mut w, |tx| tx.restored_free_mark(&IK_A)).unwrap();
    drop(w);
    assert_eq!(meta_count(&p), rows_before + 2, "the flag and one marker");
    assert_eq!(meta_blob(&p, &restored_free_name(&IK_A)).unwrap().len(), 32);

    let r = __open_read_only_with_kek(&p, kek()).unwrap();
    assert!(r.events().is_empty());
    assert!(r.restored_flag_get().unwrap());
    assert!(r.restored_free_used(&IK_A).unwrap());
    assert!(!r.restored_free_used(&IK_B).unwrap());
    assert!(!r.restored_free_used(&IK_C).unwrap());
    drop(r);

    // A second contact; the first stays marked.
    let mut w = open_w(&p);
    with_write_transaction(&mut w, |tx| tx.restored_free_mark(&IK_B)).unwrap();
    drop(w);
    let r = __open_read_only_with_kek(&p, kek()).unwrap();
    assert!(r.restored_free_used(&IK_A).unwrap());
    assert!(r.restored_free_used(&IK_B).unwrap());
    assert!(!r.restored_free_used(&IK_C).unwrap());
}

#[test]
fn clearing_the_flag_keeps_the_markers() {
    let dir = TempDir::new("clear");
    let p = new_store(&dir, &kek());
    let mut w = open_w(&p);
    with_write_transaction(&mut w, |tx| {
        tx.restored_flag_set(true)?;
        tx.restored_free_mark(&IK_A)?;
        tx.restored_flag_set(false)
    })
    .unwrap();
    drop(w);
    let r = __open_read_only_with_kek(&p, kek()).unwrap();
    assert!(!r.restored_flag_get().unwrap());
    assert!(r.restored_free_used(&IK_A).unwrap());
}

#[test]
fn rolled_back_transaction_writes_nothing() {
    let dir = TempDir::new("rollback");
    let p = new_store(&dir, &kek());
    let mut w = open_w(&p);
    let res: Result<(), _> = with_write_transaction(&mut w, |tx| {
        tx.restored_flag_set(true)?;
        tx.restored_free_mark(&IK_A)?;
        Err(myrtana_store::StoreError::NotFound)
    });
    assert!(res.is_err());
    drop(w);
    let r = __open_read_only_with_kek(&p, kek()).unwrap();
    assert!(!r.restored_flag_get().unwrap());
    assert!(!r.restored_free_used(&IK_A).unwrap());
}

#[test]
fn forged_rows_are_read_in_the_safe_direction() {
    let dir = TempDir::new("forged");
    let p = new_store(&dir, &kek());
    {
        let c = Connection::open(&p).unwrap();
        // A plaintext `1` and a 32-byte value that is not the MAC.
        c.execute(
            "INSERT INTO meta (name, value) VALUES (?, ?)",
            (META_RESTORED_FLAG, 1i64),
        )
        .unwrap();
        c.execute(
            "INSERT INTO meta (name, value) VALUES (?, ?)",
            (restored_free_name(&IK_A), vec![0u8; 32]),
        )
        .unwrap();
    }
    // The opening ignores these rows (as Python's `KeyStore.open`).
    let r = __open_read_only_with_kek(&p, kek()).unwrap();
    assert!(!r.restored_flag_get().unwrap(), "a forged flag is not set");
    assert!(
        r.restored_free_used(&IK_A).unwrap(),
        "a forged marker counts as used"
    );
    assert!(!r.restored_free_used(&IK_B).unwrap());
}

#[test]
fn rows_of_another_node_do_not_match() {
    // The same rows written under another KEK, copied into this node's file.
    let dir_other = TempDir::new("other");
    let p_other = new_store(&dir_other, &other_kek());
    let mut w = __open_for_write_with_kek(&p_other, other_kek(), nonces()).unwrap();
    with_write_transaction(&mut w, |tx| tx.restored_flag_set(true)).unwrap();
    drop(w);
    let foreign = meta_blob(&p_other, META_RESTORED_FLAG).unwrap();

    let dir = TempDir::new("mine");
    let p = new_store(&dir, &kek());
    {
        let c = Connection::open(&p).unwrap();
        c.execute(
            "INSERT INTO meta (name, value) VALUES (?, ?)",
            (META_RESTORED_FLAG, foreign),
        )
        .unwrap();
    }
    let r = __open_read_only_with_kek(&p, kek()).unwrap();
    assert!(!r.restored_flag_get().unwrap());
}

#[test]
fn marker_name_is_prefix_and_lowercase_hex() {
    let mut ik = [0u8; 32];
    ik[0] = 0xAB;
    ik[31] = 0x0F;
    let name = restored_free_name(&ik);
    assert!(name.starts_with("restored_free:ab00"));
    assert!(name.ends_with("000f"));
    assert_eq!(name.len(), "restored_free:".len() + 64);
}
