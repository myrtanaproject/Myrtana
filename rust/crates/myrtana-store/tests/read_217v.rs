//! Task 217в: the read-only reads of the address book, the chat and Alice's pool
//! (`ReadOnlyStore::address_book_list` / `address_book_get` / `messages_list` / `messages_get` /
//! `alice_get_key`) over a file written by `WriteStore`, and the refusals with the format 2 texts
//! (`myrtana_pub\crypto\v2\storage.py`, revision `b5dd3b98`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_store::mac::{AlicePoolStatus, MessageDirection, MessageStatus};
use myrtana_store::read::{__open_read_only_with_kek, ReadOnlyStore};
use myrtana_store::write::{__open_for_write_with_kek, WriteStore, with_write_transaction};
use myrtana_store::{__create_keystore_with_kek, StoreError};
use rusqlite::Connection;

const SALT: [u8; SALT_LEN] = [9; SALT_LEN];
const IK_A: [u8; 32] = [0xA1; 32];
const IK_B: [u8; 32] = [0xB2; 32];
const IK_C: [u8; 32] = [0xC3; 32];
const ONION_A: &str = "qnoaxndcgogtgh3meln2odtki7n45p3p2hafxr3db2jfbt3trxj6idad.onion";
const ONION_B: &str = "bihv7hkesajjzaoatbx33mg3444i4dpewldgxa73idan644e4ripwiqd.onion";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let n = N.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!(
            "myrtana-217v-{tag}-{}-{nanos}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&p).unwrap();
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

fn writer(path: &Path) -> WriteStore {
    let mut counter = 0u64;
    let nonces = Box::new(move || {
        counter += 1;
        let mut n = [0u8; 12];
        n[..8].copy_from_slice(&counter.to_be_bytes());
        n
    });
    __open_for_write_with_kek(path, kek(), nonces).unwrap()
}

fn new_file(tag: &str) -> (TempDir, PathBuf) {
    let dir = TempDir::new(tag);
    let path = dir.0.join("keys.sqlite");
    __create_keystore_with_kek(&path, &kek(), &SALT).unwrap();
    (dir, path)
}

fn reader(path: &Path) -> ReadOnlyStore {
    __open_read_only_with_kek(path, kek()).unwrap()
}

fn sql(path: &PathBuf, stmt: &str) {
    Connection::open(path).unwrap().execute_batch(stmt).unwrap();
}

fn expect_row_mac<T: std::fmt::Debug>(r: Result<T, StoreError>, table: &str, text: &str) {
    match r {
        Err(StoreError::RowMac { table: t, text: x }) => {
            assert_eq!(t, table);
            assert_eq!(x, text);
        }
        other => panic!("expected RowMac({table}, {text:?}), got {other:?}"),
    }
}

fn expect_not_found<T: std::fmt::Debug>(r: Result<T, StoreError>, text: &str) {
    match r {
        Err(StoreError::KeyNotFound(t)) => assert_eq!(t, text),
        other => panic!("expected KeyNotFound({text:?}), got {other:?}"),
    }
}

// ------------------------------------------------------------------------------ contacts

fn with_contacts(tag: &str) -> (TempDir, PathBuf) {
    let (dir, path) = new_file(tag);
    let mut w = writer(&path);
    // B first: the list is ordered by ik, not by insertion.
    with_write_transaction(&mut w, |tx| {
        tx.address_book_add(&IK_B, ONION_B, "Bob", 2000)
    })
    .unwrap();
    with_write_transaction(&mut w, |tx| {
        tx.address_book_add(&IK_A, ONION_A, "Алиса", 1000)
    })
    .unwrap();
    with_write_transaction(&mut w, |tx| tx.address_book_rename(&IK_B, "Боб")).unwrap();
    drop(w);
    (dir, path)
}

#[test]
fn address_book_round_trip() {
    let (_d, path) = with_contacts("ab");
    let r = reader(&path);
    let list = r.address_book_list().unwrap();
    assert!(list.events.is_empty());
    assert_eq!(list.items.len(), 2);
    let (a, b) = (&list.items[0], &list.items[1]);
    assert_eq!(
        (a.ik, a.onion_address.as_str(), a.display_name.as_str()),
        (IK_A, ONION_A, "Алиса")
    );
    assert_eq!((a.added_at_ms, a.ver), (1000, 1));
    assert_eq!(
        (b.ik, b.onion_address.as_str(), b.display_name.as_str()),
        (IK_B, ONION_B, "Боб")
    );
    assert_eq!((b.added_at_ms, b.ver), (2000, 2));
    assert_eq!(&r.address_book_get(&IK_B).unwrap(), b);
    expect_not_found(r.address_book_get(&IK_C), "address book contact not found");
    // Debug does not show the address or the name.
    let dbg = format!("{a:?}");
    assert!(!dbg.contains("onion") && !dbg.contains("Алиса"));
}

#[test]
fn address_book_bad_row_is_skipped_and_refused_by_get() {
    let (_d, path) = with_contacts("ab-bad");
    // a field under row_mac changed without the KEK: the state MAC (over row_mac) still matches
    sql(
        &path,
        "UPDATE contacts SET added_at_ms = 7 WHERE added_at_ms = 2000",
    );
    let r = reader(&path);
    assert_eq!(r.contacts_rejected_rows(), 1);
    let list = r.address_book_list().unwrap();
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].ik, IK_A);
    assert_eq!(list.events.len(), 1);
    assert_eq!(list.events[0].table, "contacts");
    expect_row_mac(
        r.address_book_get(&IK_B),
        "contacts",
        "address book row MAC does not match",
    );
    assert_eq!(r.address_book_get(&IK_A).unwrap().display_name, "Алиса");
}

#[test]
fn address_book_state_mac_is_checked_on_read() {
    let (_d, path) = with_contacts("ab-state");
    let r = reader(&path);
    // the row of B disappears after the opening (an outside writer): state mismatch
    sql(&path, "DELETE FROM contacts WHERE added_at_ms = 2000");
    expect_row_mac(
        r.address_book_list(),
        "contacts",
        "state MAC of the address book does not match",
    );
    expect_row_mac(
        r.address_book_get(&IK_B),
        "contacts",
        "state MAC of the address book does not match",
    );
    expect_row_mac(
        r.address_book_get(&IK_A),
        "contacts",
        "state MAC of the address book does not match",
    );
}

// ------------------------------------------------------------------------------ messages

fn with_messages(tag: &str) -> (TempDir, PathBuf) {
    let (dir, path) = new_file(tag);
    let mut w = writer(&path);
    let put = |w: &mut WriteStore, ik, id: u8, d, s, ts, text: &str| {
        with_write_transaction(w, |tx| {
            tx.messages_put(ik, &[id; 16], d, s, ts, text.as_bytes())
        })
        .unwrap();
    };
    use MessageDirection::{In, Out};
    use MessageStatus::{Received, Sent};
    put(&mut w, &IK_A, 1, In, Received, 100, "первое");
    put(&mut w, &IK_A, 2, Out, Sent, 200, "second");
    put(&mut w, &IK_A, 3, In, Received, 200, "third");
    put(&mut w, &IK_B, 4, Out, Sent, 300, "other contact");
    drop(w);
    (dir, path)
}

#[test]
fn messages_round_trip() {
    let (_d, path) = with_messages("msg");
    let r = reader(&path);
    let l = r.messages_list(&IK_A, 100, None).unwrap();
    assert!(l.events.is_empty());
    let ids: Vec<u8> = l.items.iter().map(|m| m.msg_id[0]).collect();
    assert_eq!(ids, [3, 2, 1]); // ts_ms DESC, msg_id DESC
    assert_eq!(l.items[1].direction, MessageDirection::Out);
    assert_eq!(l.items[1].status, MessageStatus::Sent);
    assert_eq!(l.items[2].ts_ms, 100);
    let ids: Vec<u8> = r
        .messages_list(&IK_A, 2, None)
        .unwrap()
        .items
        .iter()
        .map(|m| m.msg_id[0])
        .collect();
    assert_eq!(ids, [3, 2]);
    let ids: Vec<u8> = r
        .messages_list(&IK_A, 100, Some(200))
        .unwrap()
        .items
        .iter()
        .map(|m| m.msg_id[0])
        .collect();
    assert_eq!(ids, [1]);
    assert!(r.messages_list(&IK_C, 1, None).unwrap().items.is_empty());
    assert_eq!(
        r.messages_get(&IK_A, &[1; 16]).unwrap().as_slice(),
        "первое".as_bytes()
    );
    assert_eq!(
        r.messages_get(&IK_B, &[4; 16]).unwrap().as_slice(),
        b"other contact"
    );
    // another contact's message is not visible
    expect_not_found(
        r.messages_get(&IK_A, &[4; 16]).map(|b| b.len()),
        "message not found",
    );
}

#[test]
fn messages_list_arguments() {
    let (_d, path) = with_messages("msg-args");
    let r = reader(&path);
    for limit in [0, 101, -1] {
        match r.messages_list(&IK_A, limit, None) {
            Err(StoreError::InvalidInput(t)) => assert_eq!(t, "limit: an integer 1..100"),
            other => panic!("{other:?}"),
        }
    }
    match r.messages_list(&IK_A, 1, Some(-1)) {
        Err(StoreError::InvalidInput(t)) => {
            assert_eq!(t, "before_ts: an integer 0..2^63-1 or None");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn messages_bad_row_is_skipped_and_refused_by_get() {
    let (_d, path) = with_messages("msg-bad");
    // one byte of the body of message 2 changed (covered by row_mac)
    {
        let c = Connection::open(&path).unwrap();
        let id = [2u8; 16];
        let mut body: Vec<u8> = c
            .query_row(
                "SELECT body FROM messages WHERE msg_id = ?",
                [&id[..]],
                |r| r.get(0),
            )
            .unwrap();
        body[20] ^= 0x01;
        c.execute(
            "UPDATE messages SET body = ? WHERE msg_id = ?",
            (&body[..], &id[..]),
        )
        .unwrap();
    }
    let r = reader(&path);
    let l = r.messages_list(&IK_A, 100, None).unwrap();
    let ids: Vec<u8> = l.items.iter().map(|m| m.msg_id[0]).collect();
    assert_eq!(ids, [3, 1]);
    assert_eq!(l.events.len(), 1);
    assert_eq!(l.events[0].table, "messages");
    expect_row_mac(
        r.messages_get(&IK_A, &[2; 16]).map(|b| b.len()),
        "messages",
        "conversation row MAC does not match",
    );
}

// ------------------------------------------------------------------------------- pool

#[test]
fn alice_get_key_round_trip_and_refusals() {
    let (_d, path) = new_file("pool");
    let mut w = writer(&path);
    let pool: Vec<([u8; 4], [u8; 32])> = (0..100u32)
        .map(|i| (i.to_be_bytes(), [i as u8; 32]))
        .collect();
    with_write_transaction(&mut w, |tx| {
        tx.alice_store_pool(&IK_A, &[7; 32], &pool, 4000)
    })
    .unwrap();
    let (taken, _) = with_write_transaction(&mut w, |tx| tx.alice_take_available(&IK_A)).unwrap();
    drop(w);
    let r = reader(&path);
    assert_eq!(
        r.alice_get_key(&IK_A, &taken).unwrap(),
        ([taken[3]; 32], AlicePoolStatus::Used)
    );
    let other = 50u32.to_be_bytes();
    assert_eq!(
        r.alice_get_key(&IK_A, &other).unwrap(),
        ([50; 32], AlicePoolStatus::Available)
    );
    expect_not_found(r.alice_get_key(&IK_B, &other), "pool key not found");
    // the blob is not under row_mac: a changed nonce is a tag mismatch
    sql(
        &path,
        "UPDATE alice_pool SET nonce = zeroblob(12) WHERE key_id = x'00000032'",
    );
    assert!(matches!(
        r.alice_get_key(&IK_A, &other),
        Err(StoreError::InvalidTag)
    ));
    // a status changed without the KEK, after the opening
    sql(
        &path,
        "UPDATE alice_pool SET status = 'USED' WHERE key_id = x'00000033'",
    );
    expect_row_mac(
        r.alice_get_key(&IK_A, &51u32.to_be_bytes()),
        "alice_pool",
        "MAC of the Alice's pool row status does not match",
    );
    // a row removed after the opening: the state MAC of the table
    sql(&path, "DELETE FROM alice_pool WHERE key_id = x'00000034'");
    expect_row_mac(
        r.alice_get_key(&IK_A, &[0, 0, 0, 1]),
        "alice_pool",
        "state MAC of Alice's pool table does not match",
    );
}
