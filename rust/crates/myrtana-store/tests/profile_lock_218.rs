//! Task 218 (step 4.8): one writer per profile in `myrtana-store`.
//!
//! `open_for_write` takes the profile lock (the folder of `keys.sqlite`); a second writer on the
//! same folder is `StoreError::Locked`. Reads take no lock. The cross-process test runs this test
//! binary again with environment variables (`child_entry`, as `write_failures.rs`).

use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_store::read::{__open_read_only_with_kek, ReadOnlyStore};
use myrtana_store::write::{__open_for_write_with_kek, NonceSource, WriteStore};
use myrtana_store::{__create_keystore_with_kek, StoreError};

const SALT: [u8; SALT_LEN] = [9; SALT_LEN];
const ENV_PATH: &str = "MYRTANA_T218_STORE_PATH";
const ENV_MARK: &str = "MYRTANA_T218_STORE_MARK";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-t218-{tag}-{}-{nanos}",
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

fn open_r(path: &Path) -> ReadOnlyStore {
    __open_read_only_with_kek(path, kek()).unwrap()
}

fn expect_locked<T: Debug>(r: Result<T, StoreError>) {
    match r {
        Err(StoreError::Locked) => {}
        other => panic!("expected StoreError::Locked, got {other:?}"),
    }
}

#[test]
fn second_writer_on_the_same_profile_is_locked() {
    let dir = TempDir::new("two");
    let p = new_base(&dir);
    let first = open_w(&p);
    expect_locked(__open_for_write_with_kek(&p, kek(), nonces()));
    expect_locked(__open_for_write_with_kek(&p, kek(), nonces()));
    drop(first);
}

#[test]
fn second_writer_opens_after_the_first_is_dropped() {
    let dir = TempDir::new("redo");
    let p = new_base(&dir);
    let first = open_w(&p);
    expect_locked(__open_for_write_with_kek(&p, kek(), nonces()));
    drop(first);
    let second = open_w(&p);
    expect_locked(__open_for_write_with_kek(&p, kek(), nonces()));
    drop(second);
    drop(open_w(&p));
}

#[test]
fn writers_on_different_profiles_do_not_block_each_other() {
    let da = TempDir::new("pa");
    let db = TempDir::new("pb");
    let pa = new_base(&da);
    let pb = new_base(&db);
    let a = open_w(&pa);
    let b = open_w(&pb);
    drop(a);
    drop(b);
}

#[test]
fn a_failed_open_does_not_keep_the_lock() {
    // A wrong KEK is refused after the lock was taken: the lock must be released with the error.
    let dir = TempDir::new("fail");
    let p = new_base(&dir);
    let wrong = Key32::from_array([0x43; 32]);
    assert!(__open_for_write_with_kek(&p, wrong, nonces()).is_err());
    drop(open_w(&p));
}

#[test]
fn read_only_open_works_while_the_profile_is_locked() {
    let dir = TempDir::new("read");
    let p = new_base(&dir);
    let w = open_w(&p);
    let r = __open_read_only_with_kek(&p, kek());
    assert!(r.is_ok(), "reading takes no lock: {:?}", r.err());
    drop(r);
    drop(w);
    drop(open_r(&p));
}

#[test]
fn read_only_store_does_not_hold_the_profile() {
    let dir = TempDir::new("readfirst");
    let p = new_base(&dir);
    let r = open_r(&p);
    let w = open_w(&p);
    drop(w);
    drop(r);
}

// ------------------------------------------------------------ cross-process

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The body of the child process; without the environment variable (the normal run) it does
/// nothing. It opens the store for writing, writes the mark and waits to be killed.
#[test]
fn child_entry() {
    let Ok(path) = std::env::var(ENV_PATH) else {
        return;
    };
    let mark = PathBuf::from(std::env::var(ENV_MARK).unwrap());
    let _w = open_w(Path::new(&path));
    fs::write(&mark, b"x").unwrap();
    std::thread::sleep(Duration::from_secs(600));
}

#[test]
fn second_process_gets_locked_and_opens_after_the_holder_dies() {
    let dir = TempDir::new("proc");
    let p = new_base(&dir);
    let mark = dir.path("mark");

    let exe = std::env::current_exe().unwrap();
    let child = Command::new(exe)
        .args(["--exact", "child_entry", "--test-threads=1"])
        .env(ENV_PATH, &p)
        .env(ENV_MARK, &mark)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut child = ChildGuard(child);

    let t = Instant::now();
    while !mark.exists() {
        if let Some(st) = child.0.try_wait().unwrap() {
            panic!("the child exited early: {st}");
        }
        assert!(
            t.elapsed() < Duration::from_secs(120),
            "the child did not open the store"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    expect_locked(__open_for_write_with_kek(&p, kek(), nonces()));
    // Reads work next to the writer process.
    drop(open_r(&p));

    child.0.kill().unwrap();
    child.0.wait().unwrap();
    let t = Instant::now();
    let w = loop {
        match __open_for_write_with_kek(&p, kek(), nonces()) {
            Ok(w) => break w,
            Err(StoreError::Locked) if t.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("the profile is not free after the holder died: {e:?}"),
        }
    };
    drop(w);
}
