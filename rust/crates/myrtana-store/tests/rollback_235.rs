#![cfg(feature = "test-hooks")]
//! Task 235, item 2: a failing `ROLLBACK` (Q14). With the hook `write::test_hooks::set_rollback_fails`
//! on, `ROLLBACK` is replaced by a statement SQLite refuses; its error is dropped and the caller
//! gets the ORIGINAL error of the body, not the text of the `ROLLBACK`. The file is unchanged
//! (SHA-256 before = after, once the store is dropped and the open transaction is rolled back by
//! the closing of the connection).
//!
//! The error of the body is produced without helpers: the body writes (`put_prekey`), then
//! returns `Err(StoreError::InvalidInput(..))`; a second case uses a refusal of the crate itself
//! (`epoch_put` with `last_msg_index` 51).
//!
//! Not covered: a failing `ROLLBACK` after a failed recomputation of the state MACs or a failed
//! `COMMIT` (no cheap way to cause them here; the code path of the guard is the same).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_store::mac::PrekeyStatus;
use myrtana_store::write::test_hooks::{rollback_fails, set_rollback_fails};
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, with_write_transaction,
};
use myrtana_store::{__create_keystore_with_kek, StoreError};
use sha2::{Digest, Sha256};

const SALT: [u8; SALT_LEN] = [9; SALT_LEN];
const CONTACT: [u8; 32] = [0x11; 32];
const BODY_ERROR: &str = "rollback_235: body failed";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the clock is after the epoch")
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-rb235-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&p).expect("create the temp directory");
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Resets the hook on drop, also when the test panics.
struct HookReset;

impl Drop for HookReset {
    fn drop(&mut self) {
        set_rollback_fails(false);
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

fn sha256_of(path: &Path) -> [u8; 32] {
    let data = fs::read(path).expect("read the database file");
    Sha256::digest(&data).into()
}

fn setup(tag: &str) -> (TempDir, PathBuf, WriteStore) {
    let dir = TempDir::new(tag);
    let p = dir.0.join("keys.sqlite");
    __create_keystore_with_kek(&p, &kek(), &SALT).expect("create the keystore");
    let w = __open_for_write_with_kek(&p, kek(), nonces()).expect("open for write");
    (dir, p, w)
}

#[test]
fn failed_rollback_returns_the_original_body_error_and_leaves_the_file() {
    let (_dir, p, mut w) = setup("body");
    let before = sha256_of(&p);

    let _reset = HookReset;
    set_rollback_fails(true);
    assert!(rollback_fails());

    let r = with_write_transaction(&mut w, |tx| {
        tx.put_prekey(
            &CONTACT,
            &[1, 0, 0, 0],
            &Key32::from_array([1; 32]),
            PrekeyStatus::Active,
        )?;
        Err::<(), _>(StoreError::InvalidInput(BODY_ERROR))
    });
    match r {
        Err(StoreError::InvalidInput(t)) => assert_eq!(t, BODY_ERROR),
        other => panic!("expected the original InvalidInput, got {other:?}"),
    }
    let text = format!("{}", StoreError::InvalidInput(BODY_ERROR));
    assert_eq!(text, BODY_ERROR);
    // The ROLLBACK really failed: the transaction is still open on the connection.
    assert!(
        !w.__connection().is_autocommit(),
        "the hook must have made ROLLBACK fail"
    );

    set_rollback_fails(false);
    drop(w); // closing the connection rolls the open transaction back
    assert_eq!(sha256_of(&p), before, "the file is unchanged");
}

#[test]
fn failed_rollback_returns_the_original_refusal_of_the_crate() {
    let (_dir, p, mut w) = setup("refusal");
    let before = sha256_of(&p);

    let _reset = HookReset;
    set_rollback_fails(true);

    let r = with_write_transaction(&mut w, |tx| {
        tx.epoch_put(&CONTACT, &[1; 16], &Key32::from_array([5; 32]), 51, 1)
    });
    match r {
        Err(StoreError::InvalidInput(t)) => assert_eq!(t, "last_msg_index: 0..50"),
        other => panic!("expected the original InvalidInput, got {other:?}"),
    }
    assert!(!w.__connection().is_autocommit());

    set_rollback_fails(false);
    drop(w);
    assert_eq!(sha256_of(&p), before, "the file is unchanged");
}
