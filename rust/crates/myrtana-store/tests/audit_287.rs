//! Task 287 (F3 of the second audit): the collection of USED prekeys at the opening.
//!
//! The core collects right after the opening (`collect_all(state.clock())` in the node thread,
//! `myrtana-core` `net::collect_store`) and then once per hour in its timer thread. The store side
//! of both paths is checked here: the collection at the opening (`__open_for_write_with_kek_at`,
//! the KEK counterpart of `open_for_write_at`) and `collect_all` right after a plain opening. An
//! expired USED prekey (`now > used_at_ms + W + D`) is deleted; an unexpired one stays; the ACTIVE
//! one is not touched. The KEK is a fixed test value (no Argon2id); synthetic data only.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_store::__create_keystore_with_kek;
use myrtana_store::mac::PrekeyStatus;
use myrtana_store::write::{
    __open_for_write_with_kek, __open_for_write_with_kek_at, NonceSource, WriteStore,
    with_write_transaction,
};

const SALT: [u8; SALT_LEN] = [9; SALT_LEN];
const CONTACT: [u8; 32] = [0x28; 32];
/// `KEY_RETENTION_MS` = (W 604800 s + D 300 s) * 1000.
const RET: i64 = (604_800 + 300) * 1000;
/// "Now" of the opening: a time of 2026.
const NOW: i64 = 1_796_000_000_000;
const EXPIRED: [u8; 4] = [1, 0, 0, 0];
const FRESH: [u8; 4] = [2, 0, 0, 0];
const ACTIVE: [u8; 4] = [3, 0, 0, 0];

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-a287-{tag}-{}-{nanos}",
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

fn nonces() -> Box<dyn NonceSource> {
    let mut n: u64 = 0;
    Box::new(move || {
        n += 1;
        let mut out = [0xA7u8; 12];
        out[..8].copy_from_slice(&n.to_be_bytes());
        out
    })
}

/// A store with three prekeys of one contact: USED long ago (expired at `NOW`), USED recently
/// (not expired at `NOW`), ACTIVE. The store is closed after the setup.
fn setup(dir: &TempDir) -> PathBuf {
    let path = dir.0.join("keys.sqlite");
    __create_keystore_with_kek(&path, &kek(), &SALT).unwrap();
    let mut w = __open_for_write_with_kek(&path, kek(), nonces()).unwrap();
    with_write_transaction(&mut w, |tx| {
        for (i, id) in [EXPIRED, FRESH, ACTIVE].iter().enumerate() {
            let b = u8::try_from(i).unwrap() + 1;
            tx.put_prekey(
                &CONTACT,
                id,
                &Key32::from_array([b; 32]),
                PrekeyStatus::Active,
            )?;
        }
        // used_at + RET < NOW: expired
        tx.mark_prekey_used(&CONTACT, &EXPIRED, NOW - RET - 1)?;
        // used an hour ago: kept for W + D
        tx.mark_prekey_used(&CONTACT, &FRESH, NOW - 3_600_000)?;
        Ok(())
    })
    .unwrap();
    drop(w);
    path
}

fn prekeys(w: &WriteStore) -> Vec<([u8; 4], String)> {
    let conn = w.__connection();
    let mut st = conn
        .prepare("SELECT key_id, status FROM prekeys WHERE contact_id = ? ORDER BY key_id")
        .unwrap();
    st.query_map([CONTACT.as_slice()], |r| {
        let id: Vec<u8> = r.get(0)?;
        let status: String = r.get(1)?;
        Ok((<[u8; 4]>::try_from(id.as_slice()).unwrap(), status))
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

fn assert_collected(w: &WriteStore) {
    let rows = prekeys(w);
    let ids: Vec<[u8; 4]> = rows.iter().map(|(id, _)| *id).collect();
    assert_eq!(
        ids,
        vec![FRESH, ACTIVE],
        "the expired USED prekey is deleted"
    );
    assert_eq!(rows[0].1, PrekeyStatus::Used.as_str());
    assert_eq!(rows[1].1, PrekeyStatus::Active.as_str());
}

fn open_plain(path: &Path) -> WriteStore {
    __open_for_write_with_kek(path, kek(), nonces()).unwrap()
}

#[test]
fn plain_opening_alone_keeps_the_expired_used_prekey() {
    // The behaviour before task 287 (`open_for_write`): no collection at the opening.
    let dir = TempDir::new("plain");
    let path = setup(&dir);
    let w = open_plain(&path);
    assert_eq!(prekeys(&w).len(), 3);
}

#[test]
fn opening_with_collection_deletes_expired_used_prekey_and_keeps_fresh_one() {
    let dir = TempDir::new("at");
    let path = setup(&dir);
    let w = __open_for_write_with_kek_at(&path, kek(), nonces(), NOW).unwrap();
    assert_collected(&w);
}

#[test]
fn collection_right_after_opening_deletes_expired_used_prekey_and_keeps_fresh_one() {
    // The path of the core: the opening, then `collect_all(clock)` in its own transaction.
    let dir = TempDir::new("after");
    let path = setup(&dir);
    let mut w = open_plain(&path);
    let c = with_write_transaction(&mut w, |tx| tx.collect_all(NOW)).unwrap();
    assert_eq!(c.prekeys, 1);
    assert_collected(&w);
    // a repeated pass (the hourly timer) deletes nothing more
    let c = with_write_transaction(&mut w, |tx| tx.collect_all(NOW + 3_600_000)).unwrap();
    assert_eq!(c.prekeys, 0);
    assert_collected(&w);
    drop(w);
    // the collected store opens again with its MACs intact
    let w = open_plain(&path);
    assert_collected(&w);
}

#[test]
fn fresh_used_prekey_is_deleted_only_after_its_retention() {
    let dir = TempDir::new("later");
    let path = setup(&dir);
    let mut w = open_plain(&path);
    // at exactly used_at + RET it stays (the boundary is strict)
    let at = NOW - 3_600_000 + RET;
    with_write_transaction(&mut w, |tx| tx.collect_all(at)).unwrap();
    assert!(prekeys(&w).iter().any(|(id, _)| *id == FRESH));
    // one ms later it goes
    with_write_transaction(&mut w, |tx| tx.collect_all(at + 1)).unwrap();
    let ids: Vec<[u8; 4]> = prekeys(&w).iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, vec![ACTIVE]);
}
