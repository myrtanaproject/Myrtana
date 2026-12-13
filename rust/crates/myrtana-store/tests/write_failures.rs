//! Task 212v, failure scenarios of the write transaction (`docs/keystore-format-v2.md`, 12.7: T3,
//! T5, T6, T7, T9), the collection of `prekeys` after a change in the same transaction (T13 /
//! Q13, the owner's decision: the state MAC follows the "dirty" flag),
//! and the tests of the operations of 212b that have no Python reference (`send_queue_*`,
//! `epoch_put`).
//!
//! # What is covered here and how
//!
//! * T3: a `meta` row is deleted. By raw SQL on a copy (`meta_mac`: the write opening refuses, the
//!   file is the same) and inside a transaction (a temporary trigger of the test connection
//!   deletes the `epoch_keys_state_mac` row after `epoch_put` has checked it; the recomputation
//!   before `COMMIT` then fails with `... is missing`, and the changes of `prekeys` and
//!   `alice_pool` made earlier in the same transaction are rolled back).
//! * T5: the process is killed (`Child::kill`, `TerminateProcess` on Windows). The test binary
//!   starts itself as a child (`child_entry`, selected by environment variables), the child holds
//!   a transaction open (before `COMMIT`) or has committed (after `COMMIT`), the parent kills it
//!   and opens the file. Rust only: the opening by Python is not done.
//! * T6: `SQLITE_BUSY`. (a) A second connection holds `BEGIN IMMEDIATE`: the transaction fails at
//!   its own `BEGIN IMMEDIATE`. (b) A second connection holds a read transaction (`SHARED`): the
//!   body works, `COMMIT` fails with busy; `ROLLBACK`; the file is the same. The 5 s busy timeout
//!   of the store is shortened through `rusqlite::Connection::busy_timeout` of `__connection()`.
//! * T7: two child processes (the same test binary) write to one file at once. Rust with Rust,
//!   not Python with Rust.
//! * T9: the `ver` of a row is changed by raw SQL (the row MAC refuses), and the `rowcount != 1`
//!   of the guarded `UPDATE`/`DELETE` is forced with a temporary trigger (`RAISE(IGNORE)`).
//!
//! # Not covered
//!
//! A failure of `ROLLBACK` itself (Q14): there is no injection point in the crate. T5 and T7
//! with Python as the second side: no Python here.
//!
//! The KEK is a fixed test value. Every test works on a copy in the temp directory (removed on
//! drop); a child process of T5/T7 is killed on drop of its guard.

use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_store::mac::{AlicePoolStatus, MessageDirection, MessageStatus, PrekeyStatus};
use myrtana_store::read::__open_read_only_with_kek;
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, with_write_transaction,
};
use myrtana_store::{__create_keystore_with_kek, StoreError};
use rusqlite::{Connection, ErrorCode, OpenFlags};

const SALT: [u8; SALT_LEN] = [9; SALT_LEN];
const CONTACT: [u8; 32] = [0x11; 32];
const STATE_PREKEYS: &str = "state MAC of the prekey table does not match";

const ENV_MODE: &str = "MYRTANA_WF_MODE";
const ENV_PATH: &str = "MYRTANA_WF_PATH";
const ENV_MARK: &str = "MYRTANA_WF_MARK";
const ENV_ID: &str = "MYRTANA_WF_ID";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-wf-{tag}-{}-{nanos}",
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

fn assert_opens(path: &Path) {
    let store = __open_read_only_with_kek(path, kek()).unwrap();
    assert!(store.events().is_empty());
    let w = open_w(path);
    assert!(w.events().is_empty());
}

fn bytes(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
}

fn journal_of(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push("-journal");
    PathBuf::from(s)
}

fn raw(path: &Path) -> Connection {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
}

fn count(c: &Connection, sql: &str) -> i64 {
    c.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn corrupt(w: &WriteStore, sql: &str) {
    let n = w.__connection().execute(sql, []).unwrap();
    assert!(n >= 1, "the raw statement changed nothing: {sql}");
}

fn key_id(i: u8) -> [u8; 4] {
    [i, 0, 0, 0]
}

fn put_prekey(w: &mut WriteStore, contact: &[u8; 32], kid: u8) -> Result<(), StoreError> {
    with_write_transaction(w, |tx| {
        tx.put_prekey(
            contact,
            &key_id(kid),
            &Key32::from_array([kid; 32]),
            PrekeyStatus::Active,
        )
    })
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

fn expect_row_mac_table<T: Debug>(r: Result<T, StoreError>, table: &str) -> String {
    match r {
        Err(StoreError::RowMac { table: t, text }) => {
            assert_eq!(t, table);
            text
        }
        other => panic!("expected RowMac({table}, ..), got {other:?}"),
    }
}

fn is_busy(e: &StoreError) -> bool {
    matches!(
        e,
        StoreError::Sqlite(rusqlite::Error::SqliteFailure(f, _)) if f.code == ErrorCode::DatabaseBusy
    )
}

// ------------------------------------------------------------------------------ T3

#[test]
fn t3_a_deleted_meta_mac_row_refuses_the_write_opening() {
    let dir = TempDir::new("t3a");
    let p = new_base(&dir);
    {
        let c = Connection::open(&p).unwrap();
        assert_eq!(
            c.execute("DELETE FROM meta WHERE name = 'meta_mac'", [])
                .unwrap(),
            1
        );
    }
    let before = bytes(&p);
    let r = __open_for_write_with_kek(&p, kek(), nonces());
    assert!(r.is_err(), "the write opening must be refused");
    assert_eq!(bytes(&p), before, "the file is the same");
    assert!(!journal_of(&p).exists());
    // The read-only opening refuses it as well.
    assert!(__open_read_only_with_kek(&p, kek()).is_err());
}

#[test]
fn t3_a_state_row_deleted_before_the_recomputation_rolls_everything_back() {
    let dir = TempDir::new("t3b");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    put_prekey(&mut w, &CONTACT, 1).unwrap();
    let before = bytes(&p);
    // A temporary trigger lives in the temp schema of this connection, not in the file: after
    // the first INSERT into epoch_keys (the state of the table was checked by then) the state
    // row of the epochs disappears, as in T3 for the table k = 4 of the recomputation order.
    w.__connection()
        .execute_batch(
            "CREATE TEMP TRIGGER t3_drop_state AFTER INSERT ON epoch_keys \
             BEGIN DELETE FROM meta WHERE name = 'epoch_keys_state_mac'; END;",
        )
        .unwrap();
    let entries: Vec<([u8; 4], [u8; 32])> = (0..100u8).map(|i| (key_id(i), [i; 32])).collect();
    let r = with_write_transaction(&mut w, |tx| {
        // The tables 1 and 2 of the order change first ...
        tx.put_prekey(
            &CONTACT,
            &key_id(2),
            &Key32::from_array([2; 32]),
            PrekeyStatus::Active,
        )?;
        tx.alice_store_pool(&CONTACT, &[7; 32], &entries, 5000)?;
        // ... then the table 4.
        tx.epoch_put(&CONTACT, &[1; 16], &Key32::from_array([1; 32]), 0, 1000)
    });
    expect_row_mac(r, "epoch_keys", "state MAC of the epoch table is missing");
    w.__connection()
        .execute_batch("DROP TRIGGER t3_drop_state;")
        .unwrap();
    drop(w);
    assert_eq!(
        bytes(&p),
        before,
        "the UPDATE meta of the tables 1 and 2 is rolled back"
    );
    assert!(!journal_of(&p).exists());
    let c = raw(&p);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM prekeys"), 1);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM alice_pool"), 0);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM epoch_keys"), 0);
    drop(c);
    assert_opens(&p);
}

// ------------------------------------------------------------------------------ T9

#[test]
fn t9_a_changed_ver_is_refused_by_the_row_mac() {
    let dir = TempDir::new("t9a");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    put_prekey(&mut w, &CONTACT, 1).unwrap();
    corrupt(&w, "UPDATE prekeys SET ver = ver + 1");
    let before = bytes(&p);
    let r = with_write_transaction(&mut w, |tx| {
        tx.set_prekey_status(&CONTACT, &key_id(1), PrekeyStatus::Deprecated, Some(10))
    });
    let text = expect_row_mac_table(r, "prekeys");
    assert!(text.contains("MAC"), "{text}");
    drop(w);
    assert_eq!(bytes(&p), before);
}

#[test]
fn t9_a_lost_update_is_refused_by_rowcount_and_rolled_back() {
    let dir = TempDir::new("t9b");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    put_prekey(&mut w, &CONTACT, 1).unwrap();
    let before = bytes(&p);
    // The statement matches no row for the store: the effect of a `ver` that changed between the
    // check of the row and its UPDATE (a trigger skipping the row: rowcount 0).
    w.__connection()
        .execute_batch(
            "CREATE TEMP TRIGGER t9_skip_update BEFORE UPDATE ON prekeys \
             BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
    expect_row_mac(
        with_write_transaction(&mut w, |tx| {
            tx.set_prekey_status(&CONTACT, &key_id(1), PrekeyStatus::Deprecated, Some(10))
        }),
        "prekeys",
        "prekey row not updated",
    );
    w.__connection()
        .execute_batch("DROP TRIGGER t9_skip_update;")
        .unwrap();
    drop(w);
    assert_eq!(bytes(&p), before);
    assert_opens(&p);
}

#[test]
fn t9_a_lost_delete_is_refused_by_rowcount_and_rolled_back() {
    let dir = TempDir::new("t9c");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    with_write_transaction(&mut w, |tx| {
        tx.epoch_put(&CONTACT, &[1; 16], &Key32::from_array([1; 32]), 0, 1000)
    })
    .unwrap();
    let before = bytes(&p);
    w.__connection()
        .execute_batch(
            "CREATE TEMP TRIGGER t9_skip_delete BEFORE DELETE ON epoch_keys \
             BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
    expect_row_mac(
        with_write_transaction(&mut w, |tx| tx.collect_epoch_keys(i64::MAX)),
        "epoch_keys",
        "epoch row not deleted",
    );
    w.__connection()
        .execute_batch("DROP TRIGGER t9_skip_delete;")
        .unwrap();
    drop(w);
    assert_eq!(bytes(&p), before);
    assert_opens(&p);
}

// ------------------------------------------------------------------------------ T6

/// A second connection that holds `BEGIN IMMEDIATE`; the first fails at its own `BEGIN IMMEDIATE`
/// before any write.
#[test]
fn t6_busy_at_begin_immediate_leaves_the_file() {
    let dir = TempDir::new("t6a");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    put_prekey(&mut w, &CONTACT, 1).unwrap();
    w.__connection()
        .busy_timeout(Duration::from_millis(100))
        .unwrap();
    let before = bytes(&p);
    let other = Connection::open(&p).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let t = Instant::now();
    let r = put_prekey(&mut w, &CONTACT, 2);
    assert!(
        t.elapsed() < Duration::from_secs(4),
        "the timeout was shortened"
    );
    match r {
        Err(ref e) if is_busy(e) => {}
        other => panic!("expected a busy error, got {other:?}"),
    }
    assert!(
        w.__connection().is_autocommit(),
        "no transaction is left open on the store connection"
    );
    other.execute_batch("ROLLBACK").unwrap();
    drop(other);
    assert_eq!(bytes(&p), before);
    // The store is usable once the lock is gone.
    put_prekey(&mut w, &CONTACT, 2).unwrap();
    drop(w);
    assert_opens(&p);
    assert_eq!(count(&raw(&p), "SELECT COUNT(*) FROM prekeys"), 2);
}

/// T6 of 12.7: a second connection holds `SHARED` (a read transaction): the body works, `COMMIT`
/// fails with busy, the transaction is rolled back, the error comes out, the file is the same.
#[test]
fn t6_busy_at_commit_rolls_back_and_returns_the_error() {
    let dir = TempDir::new("t6b");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    put_prekey(&mut w, &CONTACT, 1).unwrap();
    w.__connection()
        .busy_timeout(Duration::from_millis(100))
        .unwrap();
    let before = bytes(&p);
    let reader = Connection::open_with_flags(&p, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    assert_eq!(count(&reader, "SELECT COUNT(*) FROM prekeys"), 1);
    let t = Instant::now();
    let r = put_prekey(&mut w, &CONTACT, 2);
    assert!(
        t.elapsed() < Duration::from_secs(4),
        "the timeout was shortened"
    );
    match r {
        Err(ref e) if is_busy(e) => {}
        other => panic!("expected a busy error, got {other:?}"),
    }
    assert!(
        w.__connection().is_autocommit(),
        "the failed COMMIT was rolled back"
    );
    // The reader still sees its snapshot and the file is as it was.
    assert_eq!(count(&reader, "SELECT COUNT(*) FROM prekeys"), 1);
    reader.execute_batch("ROLLBACK").unwrap();
    drop(reader);
    assert_eq!(bytes(&p), before, "the file is the same");
    assert!(!journal_of(&p).exists());
    // The state MAC in the file still matches: the next transaction passes.
    put_prekey(&mut w, &CONTACT, 3).unwrap();
    drop(w);
    assert_opens(&p);
    assert_eq!(count(&raw(&p), "SELECT COUNT(*) FROM prekeys"), 2);
}

// -------------------------------------------------------------- T5, T7: child processes

/// Kills the child on drop (a failed assertion must not leave a process behind).
struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_child(mode: &str, path: &Path, mark: &Path, id: u8) -> ChildGuard {
    let exe = std::env::current_exe().unwrap();
    let child = Command::new(exe)
        .args(["--exact", "child_entry", "--test-threads=1"])
        .env(ENV_MODE, mode)
        .env(ENV_PATH, path)
        .env(ENV_MARK, mark)
        .env(ENV_ID, id.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    ChildGuard(child)
}

fn wait_for(mark: &Path, child: &mut ChildGuard) {
    let t = Instant::now();
    while !mark.exists() {
        if let Some(st) = child.0.try_wait().unwrap() {
            panic!("the child exited early: {st}");
        }
        assert!(
            t.elapsed() < Duration::from_secs(120),
            "the child did not reach its mark"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// T7: the write opening refuses with `Locked` while another process holds the write lock; the
/// writer retries (pause 20-50 ms) until the lock is free, for at most 200 s. Any other error
/// ends the process at once.
fn open_w_retrying_on_lock(path: &Path) -> WriteStore {
    let t = Instant::now();
    let mut n = 0u64;
    loop {
        match __open_for_write_with_kek(path, kek(), nonces()) {
            Ok(w) => return w,
            Err(StoreError::Locked) => {
                assert!(
                    t.elapsed() < Duration::from_secs(200),
                    "the write lock was not released within 200 s"
                );
                n += 1;
                std::thread::sleep(Duration::from_millis(20 + n % 31));
            }
            Err(e) => panic!("the write opening failed: {e}"),
        }
    }
}

/// The body of a child process. Without the environment variable (the normal run of the test
/// binary) it does nothing.
#[test]
fn child_entry() {
    let Ok(mode) = std::env::var(ENV_MODE) else {
        return;
    };
    let path = PathBuf::from(std::env::var(ENV_PATH).unwrap());
    let mark = PathBuf::from(std::env::var(ENV_MARK).unwrap());
    let id: u8 = std::env::var(ENV_ID).unwrap().parse().unwrap();
    let mut w = if mode == "writer" {
        open_w_retrying_on_lock(&path)
    } else {
        open_w(&path)
    };
    match mode.as_str() {
        // An open transaction that spills its pages to the file, then waits to be killed.
        "hang_before_commit" => {
            w.__connection()
                .execute_batch("PRAGMA cache_size = 1")
                .unwrap();
            let _ = with_write_transaction(&mut w, |tx| {
                let text = vec![b'x'; 4000];
                for i in 0..300u16 {
                    let mut mid = [0u8; 16];
                    mid[..2].copy_from_slice(&i.to_be_bytes());
                    tx.messages_put(
                        &CONTACT,
                        &mid,
                        MessageDirection::In,
                        MessageStatus::Received,
                        1,
                        &text,
                    )?;
                }
                fs::write(&mark, b"x").unwrap();
                std::thread::sleep(Duration::from_secs(600));
                Ok(())
            });
        }
        "commit_then_hang" => {
            put_prekey(&mut w, &CONTACT, 1).unwrap();
            fs::write(&mark, b"x").unwrap();
            std::thread::sleep(Duration::from_secs(600));
        }
        // T7: the writer `id` adds its own prekeys, one transaction each.
        "writer" => {
            let contact = [id; 32];
            for k in 0..20u8 {
                put_prekey(&mut w, &contact, k).unwrap();
            }
        }
        other => panic!("unknown child mode {other}"),
    }
}

#[test]
fn t5_a_process_killed_before_commit_leaves_the_old_state() {
    let dir = TempDir::new("t5a");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    put_prekey(&mut w, &CONTACT, 9).unwrap();
    drop(w);
    let before = bytes(&p);
    let mark = dir.path("mark");
    let mut child = spawn_child("hang_before_commit", &p, &mark, 0);
    wait_for(&mark, &mut child);
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    // The crash image: a hot journal, and (the pages spilled) a changed file.
    assert!(
        journal_of(&p).exists(),
        "the killed process left a hot journal"
    );
    assert_ne!(bytes(&p), before, "the file is a crash image");
    // The write opening rolls the journal back: the old state.
    let w = open_w(&p);
    assert!(w.events().is_empty());
    drop(w);
    assert!(!journal_of(&p).exists());
    assert_eq!(
        bytes(&p),
        before,
        "the file equals the state before the transaction"
    );
    let c = raw(&p);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM messages"), 0);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM prekeys"), 1);
    drop(c);
    assert_opens(&p);
}

#[test]
fn t5_a_process_killed_after_commit_keeps_the_new_state() {
    let dir = TempDir::new("t5b");
    let p = new_base(&dir);
    let before = bytes(&p);
    let mark = dir.path("mark");
    let mut child = spawn_child("commit_then_hang", &p, &mark, 0);
    wait_for(&mark, &mut child);
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    assert!(!journal_of(&p).exists());
    assert_ne!(bytes(&p), before);
    assert_eq!(count(&raw(&p), "SELECT COUNT(*) FROM prekeys"), 1);
    assert_opens(&p);
}

#[test]
fn t7_two_processes_write_one_file_and_the_writes_are_serialised() {
    let dir = TempDir::new("t7");
    let p = new_base(&dir);
    let mut a = spawn_child("writer", &p, &dir.path("ma"), 0xA1);
    let mut b = spawn_child("writer", &p, &dir.path("mb"), 0xB2);
    let t = Instant::now();
    let (mut done_a, mut done_b) = (None, None);
    while done_a.is_none() || done_b.is_none() {
        if done_a.is_none() {
            done_a = a.0.try_wait().unwrap();
        }
        if done_b.is_none() {
            done_b = b.0.try_wait().unwrap();
        }
        assert!(t.elapsed() < Duration::from_secs(240), "the writers hang");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(done_a.unwrap().success(), "writer A failed: {done_a:?}");
    assert!(done_b.unwrap().success(), "writer B failed: {done_b:?}");
    let c = raw(&p);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM prekeys"), 40);
    assert_eq!(
        count(
            &c,
            &format!(
                "SELECT COUNT(*) FROM prekeys WHERE hex(contact_id) = '{}'",
                "A1".repeat(32)
            )
        ),
        20
    );
    drop(c);
    // The open checks the state MAC against all 40 rows.
    assert_opens(&p);
}

// ----------------------------------------------------------------------- T13 / Q13

/// The owner's decision on Q13 (task 211): the state MAC of `prekeys` is checked once, before the
/// first write of the transaction, and not again by `collect_prekeys` / `collect_all` after the
/// table has changed in the same transaction; before `COMMIT` it is recomputed with the changes,
/// as for the pool and the epochs. Python checks it unconditionally (`_sweep_prekeys` ->
/// `_verify_rows` -> `_verify_state`) and refuses here: a departure from Python accepted by the
/// owner (12.6). The state MAC is still checked when the collection is the first access to
/// `prekeys` in the transaction.
#[test]
fn t13_collect_after_a_prekeys_change_in_the_same_transaction_passes() {
    let dir = TempDir::new("t13");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    put_prekey(&mut w, &CONTACT, 1).unwrap();
    put_prekey(&mut w, &CONTACT, 3).unwrap();
    // put_prekey and mark_prekey_used, then collect_all: key 1 (USED) is deleted by its term.
    let got = with_write_transaction(&mut w, |tx| {
        tx.put_prekey(
            &CONTACT,
            &key_id(2),
            &Key32::from_array([2; 32]),
            PrekeyStatus::Active,
        )?;
        assert!(tx.mark_prekey_used(&CONTACT, &key_id(1), 10)?);
        tx.collect_all(i64::MAX)
    })
    .unwrap();
    assert_eq!((got.prekeys, got.epoch_keys, got.alice_pool), (1, 0, 0));
    {
        let c = raw(&p);
        assert_eq!(count(&c, "SELECT COUNT(*) FROM prekeys"), 2);
        assert_eq!(
            count(
                &c,
                "SELECT COUNT(*) FROM prekeys WHERE key_id = x'01000000'"
            ),
            0
        );
    }
    // The same for collect_prekeys on its own: mark_prekey_used, then the collection.
    let n = with_write_transaction(&mut w, |tx| {
        assert!(tx.mark_prekey_used(&CONTACT, &key_id(2), 20)?);
        tx.collect_prekeys(i64::MAX)
    })
    .unwrap();
    assert_eq!(n, 1);
    {
        let c = raw(&p);
        assert_eq!(count(&c, "SELECT COUNT(*) FROM prekeys"), 1);
        assert_eq!(
            count(
                &c,
                "SELECT COUNT(*) FROM prekeys WHERE key_id = x'03000000'"
            ),
            1
        );
    }
    drop(w);
    // The state MAC recomputed before COMMIT matches the rows: the read-only opening passes.
    assert_opens(&p);

    // A spoiled state MAC is still refused when the collection is the first access to prekeys.
    let mut w = open_w(&p);
    corrupt(
        &w,
        "UPDATE meta SET value = zeroblob(32) WHERE name = 'prekeys_state_mac'",
    );
    let before = bytes(&p);
    expect_row_mac(
        with_write_transaction(&mut w, |tx| tx.collect_prekeys(i64::MAX)),
        "prekeys",
        STATE_PREKEYS,
    );
    expect_row_mac(
        with_write_transaction(&mut w, |tx| tx.collect_all(i64::MAX)),
        "prekeys",
        STATE_PREKEYS,
    );
    drop(w);
    assert_eq!(bytes(&p), before);
}

/// The pool and the epochs follow the "dirty" flag (Q13 as Python does for them): a collection
/// after a change of the same table in the same transaction passes.
#[test]
fn q13_pool_and_epochs_collect_after_a_change_in_the_same_transaction() {
    let dir = TempDir::new("q13ok");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    let entries: Vec<([u8; 4], [u8; 32])> = (0..100u8).map(|i| (key_id(i), [i; 32])).collect();
    let (e, a) = with_write_transaction(&mut w, |tx| {
        tx.epoch_put(&CONTACT, &[1; 16], &Key32::from_array([1; 32]), 0, 1000)?;
        let e = tx.collect_epoch_keys(i64::MAX)?;
        tx.alice_store_pool(&CONTACT, &[7; 32], &entries, 5000)?;
        tx.alice_set_status(&CONTACT, &key_id(0), AlicePoolStatus::Used, None)?;
        let a = tx.collect_alice_pool(i64::MAX)?;
        Ok((e, a))
    })
    .unwrap();
    assert_eq!((e, a), (1, 1));
    drop(w);
    let c = raw(&p);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM epoch_keys"), 0);
    assert_eq!(count(&c, "SELECT COUNT(*) FROM alice_pool"), 99);
    drop(c);
    assert_opens(&p);
}

// --------------------------------------- 212b operations without a Python reference

// Comparison with Python for the operations of this section (`send_queue_*`, `epoch_put`) has not
// been done: only the behaviour of the Rust code is fixed. `address_book_remove`,
// `pending_hard_reset_*` and `alice_drop_expired_conflicts` are covered by `write_ops_mac.rs`.

fn sq_insert(w: &mut WriteStore, id: u8, created: i64) -> Result<(), StoreError> {
    with_write_transaction(w, |tx| {
        tx.send_queue_insert(&CONTACT, &[id; 16], created, b"queued payload")
    })
}

#[test]
fn send_queue_positive_insert_expire_delete() {
    let dir = TempDir::new("sq");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    sq_insert(&mut w, 1, 100).unwrap();
    sq_insert(&mut w, 2, 200).unwrap();
    sq_insert(&mut w, 3, 300).unwrap();
    // A taken pair.
    match sq_insert(&mut w, 1, 5) {
        Err(StoreError::KeyExists(_)) => {}
        other => panic!("expected KeyExists, got {other:?}"),
    }
    assert!(with_write_transaction(&mut w, |tx| tx.send_queue_expire(&CONTACT, &[1; 16])).unwrap());
    // Already EXPIRED: false.
    assert!(
        !with_write_transaction(&mut w, |tx| tx.send_queue_expire(&CONTACT, &[1; 16])).unwrap()
    );
    assert!(with_write_transaction(&mut w, |tx| tx.send_queue_expire(&CONTACT, &[2; 16])).unwrap());
    let n = with_write_transaction(&mut w, |tx| tx.send_queue_delete_expired(&CONTACT)).unwrap();
    assert_eq!(n, 2);
    assert!(with_write_transaction(&mut w, |tx| tx.send_queue_delete(&CONTACT, &[3; 16])).unwrap());
    assert!(
        !with_write_transaction(&mut w, |tx| tx.send_queue_delete(&CONTACT, &[3; 16])).unwrap()
    );
    let n = with_write_transaction(&mut w, |tx| tx.send_queue_delete_expired(&CONTACT)).unwrap();
    assert_eq!(n, 0);
    drop(w);
    assert_eq!(count(&raw(&p), "SELECT COUNT(*) FROM send_queue"), 0);
    assert_opens(&p);
}

#[test]
fn send_queue_refuses_bad_input_a_spoiled_row_mac_and_a_spoiled_state() {
    let dir = TempDir::new("sqbad");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    sq_insert(&mut w, 1, 100).unwrap();
    let before = bytes(&p);
    match sq_insert(&mut w, 2, -1) {
        Err(StoreError::InvalidInput(t)) => assert_eq!(t, "created_at_ms: an integer 0..2^63-1"),
        other => panic!("expected InvalidInput, got {other:?}"),
    }
    assert_eq!(
        count(w.__connection(), "SELECT COUNT(*) FROM send_queue"),
        1
    );

    // A field under the row MAC.
    corrupt(
        &w,
        "UPDATE send_queue SET created_at_ms = created_at_ms + 1",
    );
    let r = with_write_transaction(&mut w, |tx| tx.send_queue_expire(&CONTACT, &[1; 16]));
    expect_row_mac_table(r, "send_queue");
    let r = with_write_transaction(&mut w, |tx| tx.send_queue_delete(&CONTACT, &[1; 16]));
    expect_row_mac_table(r, "send_queue");
    drop(w);
    // Only the raw UPDATE (autocommit) changed the file; the refused operations changed nothing.
    assert_ne!(bytes(&p), before);

    // A spoiled state MAC.
    let dir2 = TempDir::new("sqstate");
    let p2 = new_base(&dir2);
    let mut w = open_w(&p2);
    sq_insert(&mut w, 1, 100).unwrap();
    corrupt(
        &w,
        "UPDATE meta SET value = zeroblob(32) WHERE name = 'send_queue_state_mac'",
    );
    let before2 = bytes(&p2);
    expect_row_mac(
        sq_insert(&mut w, 2, 100),
        "send_queue",
        "state MAC of the send queue does not match",
    );
    expect_row_mac(
        with_write_transaction(&mut w, |tx| tx.send_queue_delete_expired(&CONTACT)),
        "send_queue",
        "state MAC of the send queue does not match",
    );
    drop(w);
    assert_eq!(bytes(&p2), before2);
}

#[test]
fn epoch_put_insert_update_and_refusals() {
    let dir = TempDir::new("epoch");
    let p = new_base(&dir);
    let mut w = open_w(&p);
    let ck = Key32::from_array([5; 32]);
    with_write_transaction(&mut w, |tx| tx.epoch_put(&CONTACT, &[1; 16], &ck, 0, 1000)).unwrap();
    with_write_transaction(&mut w, |tx| tx.epoch_put(&CONTACT, &[1; 16], &ck, 7, 2000)).unwrap();
    let before = bytes(&p);
    for (idx, now, text) in [
        (51, 1, "last_msg_index: 0..50"),
        (-1, 1, "last_msg_index: 0..50"),
        (0, -1, "now_ms: an integer 0..2^63-1"),
    ] {
        match with_write_transaction(&mut w, |tx| tx.epoch_put(&CONTACT, &[1; 16], &ck, idx, now)) {
            Err(StoreError::InvalidInput(t)) => assert_eq!(t, text),
            other => panic!("expected InvalidInput({text:?}), got {other:?}"),
        }
    }
    assert_eq!(bytes(&p), before);
    {
        let c = raw(&p);
        assert_eq!(count(&c, "SELECT COUNT(*) FROM epoch_keys"), 1);
        assert_eq!(count(&c, "SELECT ver FROM epoch_keys"), 2);
        assert_eq!(count(&c, "SELECT created_at_ms FROM epoch_keys"), 1000);
        assert_eq!(count(&c, "SELECT last_active_ms FROM epoch_keys"), 2000);
        assert_eq!(count(&c, "SELECT last_msg_index FROM epoch_keys"), 7);
    }
    // A spoiled row MAC.
    corrupt(
        &w,
        "UPDATE epoch_keys SET last_active_ms = last_active_ms + 1",
    );
    let r = with_write_transaction(&mut w, |tx| tx.epoch_put(&CONTACT, &[1; 16], &ck, 8, 3000));
    expect_row_mac_table(r, "epoch_keys");
    drop(w);

    // A spoiled state MAC.
    let dir2 = TempDir::new("epochst");
    let p2 = new_base(&dir2);
    let mut w = open_w(&p2);
    with_write_transaction(&mut w, |tx| tx.epoch_put(&CONTACT, &[1; 16], &ck, 0, 1000)).unwrap();
    corrupt(
        &w,
        "UPDATE meta SET value = zeroblob(32) WHERE name = 'epoch_keys_state_mac'",
    );
    let before2 = bytes(&p2);
    expect_row_mac(
        with_write_transaction(&mut w, |tx| tx.epoch_put(&CONTACT, &[2; 16], &ck, 0, 1000)),
        "epoch_keys",
        "state MAC of the epoch table does not match",
    );
    drop(w);
    assert_eq!(bytes(&p2), before2);
}
