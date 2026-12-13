//! Step 4.4 (task 212), tests of the write transaction of `myrtana_store::write`: creation, rollback
//! (T1), the groups Н1-Н3, the desynchronised state MAC (Q13), the hot journal (Q15), a panic in
//! the body, and the logical dump of a fresh base against the reference of Python (Q17).
//!
//! Every test works on its own files in a unique temporary directory (removed on drop). The KEK is
//! a fixed test value (`__create_keystore_with_kek`, no Argon2id); only the dump test runs Argon2id.

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_store::mac::{self, MessageDirection, MessageStatus, PrekeyStatus, StatusMacKey};
use myrtana_store::read::{__open_read_only_with_kek, open_read_only};
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, QUEUE_DAYS_MS, WriteStore, deliver_queued_message,
    expire_due_queue_rows, take_pool_key_for_send, with_write_transaction,
};
use myrtana_store::{__create_keystore_with_kek, StoreError, create_keystore};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, params};

const SALT: [u8; SALT_LEN] = [9; SALT_LEN];
const CONTACT: [u8; 32] = [0x11; 32];

// ---------------------------------------------------------------------- files and helpers

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-wtx-{tag}-{}-{nanos}",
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

/// A fixed sequence of nonces (R11): every call returns a new value.
fn nonces() -> Box<dyn NonceSource> {
    let mut n: u64 = 0;
    Box::new(move || {
        n += 1;
        let mut out = [0xA5u8; 12];
        out[..8].copy_from_slice(&n.to_be_bytes());
        out
    })
}

fn new_base(dir: &TempDir, name: &str) -> PathBuf {
    let p = dir.path(name);
    __create_keystore_with_kek(&p, &kek(), &SALT).unwrap();
    p
}

fn open_w(path: &Path) -> WriteStore {
    __open_for_write_with_kek(path, kek(), nonces()).unwrap()
}

fn open_r_ok(path: &Path) {
    let store = __open_read_only_with_kek(path, kek()).unwrap();
    assert!(store.events().is_empty());
}

fn bytes(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
}

fn journal_of(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push("-journal");
    PathBuf::from(s)
}

/// A raw read-only connection to a file (the store is closed).
fn raw(path: &Path) -> Connection {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
}

fn count(c: &Connection, sql: &str) -> i64 {
    c.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn key_id(i: u8) -> [u8; 4] {
    [i, 0, 0, 0]
}

fn msg_id(i: u8) -> [u8; 16] {
    [i; 16]
}

/// 100 AVAILABLE keys of `CONTACT` (one transaction).
fn fill_pool(store: &mut WriteStore) {
    let entries: Vec<([u8; 4], [u8; 32])> = (0..100u8).map(|i| (key_id(i), [i; 32])).collect();
    with_write_transaction(store, |tx| {
        tx.alice_store_pool(&CONTACT, &[7; 32], &entries, 5000)
    })
    .unwrap();
}

fn put_one_prekey(store: &mut WriteStore, contact: &[u8; 32], kid: u8) -> Result<(), StoreError> {
    with_write_transaction(store, |tx| {
        tx.put_prekey(
            contact,
            &key_id(kid),
            &Key32::from_array([kid; 32]),
            PrekeyStatus::Active,
        )
    })
}

// ------------------------------------------------------------------ 1. creation

#[test]
fn create_opens_read_only_without_events_and_refuses_a_second_creation() {
    let dir = TempDir::new("create");
    let p = new_base(&dir, "keys.sqlite");
    open_r_ok(&p);
    // The write path opens it too, with no events.
    let w = open_w(&p);
    assert!(w.events().is_empty());
    drop(w);
    let before = bytes(&p);
    let again = __create_keystore_with_kek(&p, &kek(), &SALT);
    assert!(matches!(again, Err(StoreError::AlreadyExists)), "{again:?}");
    // create_keystore (the password variant) refuses an existing path before Argon2id.
    let again = create_keystore(&p, "any password", &SALT);
    assert!(matches!(again, Err(StoreError::AlreadyExists)), "{again:?}");
    assert_eq!(bytes(&p), before, "the existing file is untouched");
}

// ------------------------------------------------------------------ 2. rollback T1

#[test]
fn t1_rollback_of_a_failed_body_leaves_the_file_byte_identical() {
    let dir = TempDir::new("t1");
    let p = new_base(&dir, "keys.sqlite");
    let mut w = open_w(&p);
    put_one_prekey(&mut w, &CONTACT, 1).unwrap();
    let before = bytes(&p);

    let r = with_write_transaction(&mut w, |tx| {
        // A new pair: written inside the transaction ...
        tx.put_prekey(
            &CONTACT,
            &key_id(2),
            &Key32::from_array([2; 32]),
            PrekeyStatus::Active,
        )?;
        // ... then a taken pair: KeyExists, the whole body is rolled back.
        tx.put_prekey(
            &CONTACT,
            &key_id(1),
            &Key32::from_array([1; 32]),
            PrekeyStatus::Active,
        )
    });
    match r {
        Err(StoreError::KeyExists(t)) => assert_eq!(t, "pair (contact, Key_ID) is already written"),
        other => panic!("expected KeyExists, got {other:?}"),
    }
    drop(w);
    assert_eq!(bytes(&p), before, "the file must equal the state before");
    assert!(!journal_of(&p).exists(), "no journal is left");
    open_r_ok(&p);
    assert_eq!(count(&raw(&p), "SELECT COUNT(*) FROM prekeys"), 1);
}

// ------------------------------------------------------------------ 3. rollback Н1

#[test]
fn n1_a_failed_build_keeps_the_pool_key_available_and_writes_no_outbound() {
    let dir = TempDir::new("n1fail");
    let p = new_base(&dir, "keys.sqlite");
    let mut w = open_w(&p);
    fill_pool(&mut w);
    let before = bytes(&p);

    let r: Result<(), StoreError> =
        take_pool_key_for_send(&mut w, &CONTACT, &msg_id(1), 9000, |_, _| {
            Err(StoreError::InvalidInput("build failed"))
        });
    assert!(
        matches!(r, Err(StoreError::InvalidInput("build failed"))),
        "{r:?}"
    );
    drop(w);

    assert_eq!(bytes(&p), before, "the file must equal the state before");
    open_r_ok(&p);
    let c = raw(&p);
    assert_eq!(
        count(
            &c,
            "SELECT COUNT(*) FROM alice_pool WHERE status = 'AVAILABLE'"
        ),
        100
    );
    assert_eq!(
        count(&c, "SELECT COUNT(*) FROM alice_pool WHERE status = 'USED'"),
        0
    );
    assert_eq!(count(&c, "SELECT COUNT(*) FROM outbound_pending"), 0);
}

#[test]
fn n1_success_takes_one_key_and_opens_one_outbound_record() {
    let dir = TempDir::new("n1ok");
    let p = new_base(&dir, "keys.sqlite");
    let mut w = open_w(&p);
    fill_pool(&mut w);

    let (kid, public) = take_pool_key_for_send(&mut w, &CONTACT, &msg_id(1), 9000, |k, pubkey| {
        Ok((*k, *pubkey))
    })
    .unwrap();
    // received_at_ms is equal for all keys: the smallest key_id goes first.
    assert_eq!(kid, key_id(0));
    assert_eq!(public, [0; 32]);
    // A record of this msg_id exists: no second record, the key is still taken.
    take_pool_key_for_send(&mut w, &CONTACT, &msg_id(1), 9001, |_, _| Ok(())).unwrap();
    drop(w);

    open_r_ok(&p);
    let c = raw(&p);
    assert_eq!(
        count(&c, "SELECT COUNT(*) FROM alice_pool WHERE status = 'USED'"),
        2
    );
    assert_eq!(
        count(
            &c,
            "SELECT COUNT(*) FROM alice_pool WHERE status = 'AVAILABLE'"
        ),
        98
    );
    assert_eq!(
        count(
            &c,
            "SELECT COUNT(*) FROM outbound_pending WHERE status = 'OPEN'"
        ),
        1
    );
    assert_eq!(
        count(&c, "SELECT created_at_ms FROM outbound_pending"),
        9000
    );
}

// ------------------------------------------------------------------ 4. Н2 and Н3

/// An OUT / SENT message row (the table has no state MAC: a raw INSERT with the row MAC).
fn insert_sent_message(w: &WriteStore, contact: &[u8; 32], id: &[u8; 16]) {
    let status = StatusMacKey::derive(&kek());
    let body = [0x5Au8; 40];
    let row_mac = mac::messages_row_mac(
        &status,
        contact,
        id,
        MessageDirection::Out,
        MessageStatus::Sent,
        777,
        &body,
    )
    .unwrap();
    w.__connection()
        .execute(
            "INSERT INTO messages (contact_ik, msg_id, direction, status, ts_ms, body, row_mac) \
             VALUES (?, ?, 'OUT', 'SENT', 777, ?, ?)",
            params![
                contact.as_slice(),
                id.as_slice(),
                body.as_slice(),
                row_mac.as_slice()
            ],
        )
        .unwrap();
}

fn queue_insert(w: &mut WriteStore, id: u8, created_at_ms: i64) {
    with_write_transaction(w, |tx| {
        tx.send_queue_insert(&CONTACT, &msg_id(id), created_at_ms, &[id; 40])
    })
    .unwrap();
}

#[test]
fn n2_delivery_removes_the_queue_row_and_marks_the_message_delivered() {
    let dir = TempDir::new("n2");
    let p = new_base(&dir, "keys.sqlite");
    let mut w = open_w(&p);
    queue_insert(&mut w, 1, 1000);
    queue_insert(&mut w, 2, 2000);
    insert_sent_message(&w, &CONTACT, &msg_id(1));

    let d = deliver_queued_message(&mut w, &CONTACT, &msg_id(1)).unwrap();
    assert!(d.queue_row_removed);
    assert!(d.message_marked);
    // The second delivery: no queue row, the message is DELIVERED already (unchanged, found).
    let d2 = deliver_queued_message(&mut w, &CONTACT, &msg_id(1)).unwrap();
    assert!(!d2.queue_row_removed);
    assert!(d2.message_marked);
    // A msg_id with no message row: the queue row is removed, the message is not found.
    let d3 = deliver_queued_message(&mut w, &CONTACT, &msg_id(2)).unwrap();
    assert!(d3.queue_row_removed);
    assert!(!d3.message_marked);
    drop(w);

    open_r_ok(&p);
    let c = raw(&p);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM send_queue"), 0);
    let st: String = c
        .query_row("SELECT status FROM messages", [], |r| r.get(0))
        .unwrap();
    assert_eq!(st, "DELIVERED");
    // The write path opens it again: the state MAC of the queue matches.
    drop(open_w(&p));
}

#[test]
fn n2_a_failed_status_rolls_back_the_queue_delete() {
    let dir = TempDir::new("n2fail");
    let p = new_base(&dir, "keys.sqlite");
    let mut w = open_w(&p);
    queue_insert(&mut w, 1, 1000);
    insert_sent_message(&w, &CONTACT, &msg_id(1));
    // Break the row MAC of the message (raw SQL): messages_set_status refuses.
    w.__connection()
        .execute("UPDATE messages SET row_mac = zeroblob(32)", [])
        .unwrap();
    let before = {
        // The file as it is now (the raw UPDATE is committed: autocommit).
        bytes(&p)
    };
    let r = deliver_queued_message(&mut w, &CONTACT, &msg_id(1));
    match r {
        Err(StoreError::RowMac { table, .. }) => assert_eq!(table, "messages"),
        other => panic!("expected RowMac(messages), got {other:?}"),
    }
    drop(w);
    assert_eq!(bytes(&p), before);
    assert_eq!(count(&raw(&p), "SELECT COUNT(*) FROM send_queue"), 1);
}

#[test]
fn n3_expiry_moves_only_the_due_rows_to_expired() {
    let dir = TempDir::new("n3");
    let p = new_base(&dir, "keys.sqlite");
    let mut w = open_w(&p);
    queue_insert(&mut w, 1, 1000);
    queue_insert(&mut w, 2, 2000);
    queue_insert(&mut w, 3, 2000 + QUEUE_DAYS_MS + 5000);

    // now_ms < 0 is refused before the file is touched.
    let r = expire_due_queue_rows(&mut w, &CONTACT, -1);
    assert!(matches!(r, Err(StoreError::InvalidInput(_))), "{r:?}");
    // One millisecond before the first deadline: nothing is due.
    assert_eq!(
        expire_due_queue_rows(&mut w, &CONTACT, 1000 + QUEUE_DAYS_MS - 1).unwrap(),
        0
    );
    // Exactly at the deadline of the second row: two rows are due.
    assert_eq!(
        expire_due_queue_rows(&mut w, &CONTACT, 2000 + QUEUE_DAYS_MS).unwrap(),
        2
    );
    // Repeated: nothing more.
    assert_eq!(
        expire_due_queue_rows(&mut w, &CONTACT, 2000 + QUEUE_DAYS_MS).unwrap(),
        0
    );
    drop(w);

    open_r_ok(&p);
    let c = raw(&p);
    assert_eq!(
        count(
            &c,
            "SELECT COUNT(*) FROM send_queue WHERE status = 'EXPIRED'"
        ),
        2
    );
    assert_eq!(
        count(
            &c,
            "SELECT COUNT(*) FROM send_queue WHERE status = 'WAITING_KEYS'"
        ),
        1
    );
    assert_eq!(
        count(&c, "SELECT COUNT(*) FROM send_queue WHERE payload IS NULL"),
        2
    );
    let waiting: Vec<u8> = c
        .query_row(
            "SELECT msg_id FROM send_queue WHERE status = 'WAITING_KEYS'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(waiting, msg_id(3).to_vec());
    drop(open_w(&p));
}

// ------------------------------------------------------------------ 5. Q13

#[test]
fn q13_a_desynchronised_epoch_state_mac_refuses_the_write_opening() {
    let dir = TempDir::new("q13");
    let p = new_base(&dir, "keys.sqlite");
    {
        let c = Connection::open(&p).unwrap();
        let n = c
            .execute(
                "UPDATE meta SET value = zeroblob(32) WHERE name = 'epoch_keys_state_mac'",
                [],
            )
            .unwrap();
        assert_eq!(n, 1);
    }
    let before = bytes(&p);
    let r = __open_for_write_with_kek(&p, kek(), nonces());
    match r {
        Err(e) => assert!(
            e.to_string()
                .contains("state MAC of the epoch table does not match"),
            "{e}"
        ),
        Ok(_) => panic!("the opening must be refused"),
    }
    assert_eq!(bytes(&p), before, "the file is not changed");
    assert!(!journal_of(&p).exists());
    // The read-only opening refuses the same.
    let r = __open_read_only_with_kek(&p, kek());
    assert!(
        r.unwrap_err()
            .to_string()
            .contains("state MAC of the epoch table does not match")
    );
}

// ------------------------------------------------------------------ 6. Q15 hot journal

#[test]
fn q15_a_hot_journal_blocks_read_only_and_is_rolled_back_by_the_write_opening() {
    let dir = TempDir::new("q15");
    let p = new_base(&dir, "keys.sqlite");
    {
        let mut w = open_w(&p);
        put_one_prekey(&mut w, &CONTACT, 1).unwrap();
    }
    let before = bytes(&p);

    // An uncommitted transaction that spills its pages to the file (small page cache), so that
    // the journal is complete and the file is already changed: a crash image.
    let hot = TempDir::new("q15hot");
    let hot_db = hot.path("keys.sqlite");
    {
        let c = Connection::open(&p).unwrap();
        c.execute_batch("PRAGMA cache_size = 1; BEGIN IMMEDIATE;")
            .unwrap();
        let mut st = c
            .prepare(
                "INSERT INTO messages (contact_ik, msg_id, direction, status, ts_ms, body, row_mac) \
                 VALUES (zeroblob(32), ?, 'IN', 'RECEIVED', 0, zeroblob(4000), zeroblob(32))",
            )
            .unwrap();
        for i in 0..300u16 {
            let mut id = [0u8; 16];
            id[..2].copy_from_slice(&i.to_be_bytes());
            st.execute(params![id.as_slice()]).unwrap();
        }
        drop(st);
        assert!(
            journal_of(&p).exists(),
            "the journal exists in the open transaction"
        );
        fs::copy(&p, &hot_db).unwrap();
        fs::copy(journal_of(&p), journal_of(&hot_db)).unwrap();
        c.execute_batch("ROLLBACK;").unwrap();
    }
    assert_eq!(
        bytes(&p),
        before,
        "the source is back after its own ROLLBACK"
    );
    assert_ne!(
        bytes(&hot_db),
        before,
        "the copy is a crash image (the file is changed)"
    );

    // Read-only: refuses, the journal stays.
    let r = __open_read_only_with_kek(&hot_db, kek());
    assert!(r.is_err(), "read-only must refuse a hot journal");
    assert!(
        journal_of(&hot_db).exists(),
        "the journal is not removed by the read-only path"
    );

    // Write: rolls the journal back, the checks pass, the journal is gone.
    let w = __open_for_write_with_kek(&hot_db, kek(), nonces()).unwrap();
    assert!(w.events().is_empty());
    drop(w);
    assert!(!journal_of(&hot_db).exists(), "the journal is removed");
    assert_eq!(
        bytes(&hot_db),
        before,
        "the file equals the state before the transaction"
    );
    open_r_ok(&hot_db);
}

// ------------------------------------------------------------------ 7. panic in the body

#[test]
fn a_panic_in_the_body_rolls_back_the_transaction() {
    let dir = TempDir::new("panic");
    let p = new_base(&dir, "keys.sqlite");
    let mut w = open_w(&p);
    put_one_prekey(&mut w, &CONTACT, 1).unwrap();
    let before = bytes(&p);

    let r = catch_unwind(AssertUnwindSafe(|| {
        let _ = with_write_transaction(&mut w, |tx| {
            tx.put_prekey(
                &CONTACT,
                &key_id(2),
                &Key32::from_array([2; 32]),
                PrekeyStatus::Active,
            )?;
            if true {
                panic!("test panic in the transaction body");
            }
            Ok(())
        });
    }));
    assert!(r.is_err(), "the panic must propagate");
    // The same store is usable: the guard rolled back, a new transaction can begin.
    put_one_prekey(&mut w, &CONTACT, 3).unwrap();
    drop(w);
    assert_ne!(bytes(&p), before, "the later transaction changed the file");

    // A second round with no later transaction: byte equality.
    let dir2 = TempDir::new("panic2");
    let p2 = new_base(&dir2, "keys.sqlite");
    let mut w2 = open_w(&p2);
    put_one_prekey(&mut w2, &CONTACT, 1).unwrap();
    let before2 = bytes(&p2);
    let r = catch_unwind(AssertUnwindSafe(|| {
        let _: Result<(), StoreError> = with_write_transaction(&mut w2, |tx| {
            tx.put_prekey(
                &CONTACT,
                &key_id(2),
                &Key32::from_array([2; 32]),
                PrekeyStatus::Active,
            )?;
            panic!("test panic in the transaction body");
        });
    }));
    assert!(r.is_err());
    drop(w2);
    assert_eq!(bytes(&p2), before2, "no change of the file after the panic");
    assert!(!journal_of(&p2).exists());
    open_r_ok(&p2);
    assert_eq!(count(&raw(&p2), "SELECT COUNT(*) FROM prekeys"), 1);
    // The first base: only the pairs 1 and 3 (the pair 2 was rolled back).
    open_r_ok(&p);
    assert_eq!(count(&raw(&p), "SELECT COUNT(*) FROM prekeys"), 2);
    assert_eq!(
        count(
            &raw(&p),
            "SELECT COUNT(*) FROM prekeys WHERE key_id = x'02000000'"
        ),
        0
    );
}

// ------------------------------------------------------------------ 8. logical dump (Q17)

const REFERENCE_DUMP: &str = include_str!("data/write_dump_v2.txt");
/// The password and salt of `tests/data/gen_write_dump_v2.py`.
const DUMP_PASSWORD: &str = "myrtana-212-write-dump-test-password";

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

/// The logical dump of `tests/data/gen_write_dump_v2.py`: `sqlite_master` ORDER BY name, then every
/// row of every table ORDER BY all the columns.
fn logical_dump(path: &Path) -> String {
    let c = raw(path);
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
        let n = count(
            &c,
            &format!("SELECT COUNT(*) FROM pragma_table_info('{t}')"),
        ) as usize;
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

#[test]
fn q17_logical_dump_of_a_fresh_base_equals_the_python_reference() {
    let dir = TempDir::new("dump");
    let p = dir.path("keys.sqlite");
    let salt: [u8; SALT_LEN] = std::array::from_fn(|i| 0xC0 + i as u8);
    create_keystore(&p, DUMP_PASSWORD, &salt).unwrap();
    let dump = logical_dump(&p);
    let reference = REFERENCE_DUMP.replace("\r\n", "\n");
    assert_eq!(dump, reference);
    // The base is openable with the password.
    let s = open_read_only(&p, DUMP_PASSWORD).unwrap();
    assert!(s.events().is_empty());
}
