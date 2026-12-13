//! Task 218 (step 4.8): tests of the profile lock (`myrtana_memlock::profile_lock`).
//!
//! Windows: a named kernel mutex plus an in-process registry; Unix: `flock` on the lock file in
//! the folder (a second open file description in the same process is refused too). In both cases a
//! second `acquire` of the same folder in this process is `Busy`. The cross-process test runs this
//! test binary again with an environment variable (`child_entry`, the same technique as
//! `myrtana-store/tests/write_failures.rs`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use myrtana_memlock::profile_lock::{
    MUTEX_PREFIX, ProfileLock, ProfileLockError, acquire, folder_hash, mutex_name,
};

const ENV_FOLDER: &str = "MYRTANA_T218_MEMLOCK_FOLDER";
const ENV_MARK: &str = "MYRTANA_T218_MEMLOCK_MARK";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-memlock-t218-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn expect_busy(r: Result<ProfileLock, ProfileLockError>) {
    match r {
        Err(ProfileLockError::Busy) => {}
        other => panic!("expected Busy, got {other:?}"),
    }
}

#[test]
fn first_acquire_ok_second_in_same_process_is_busy() {
    let dir = TempDir::new("busy");
    let first = acquire(dir.path()).expect("the first acquire");
    expect_busy(acquire(dir.path()));
    // Still held: a third attempt is refused as well.
    expect_busy(acquire(dir.path()));
    drop(first);
}

#[test]
fn acquire_again_after_drop() {
    let dir = TempDir::new("redo");
    let first = acquire(dir.path()).expect("the first acquire");
    drop(first);
    let second = acquire(dir.path()).expect("acquire after the drop");
    expect_busy(acquire(dir.path()));
    drop(second);
    let third = acquire(dir.path()).expect("acquire after the second drop");
    drop(third);
}

#[test]
fn different_folders_do_not_block_each_other() {
    let a = TempDir::new("da");
    let b = TempDir::new("db");
    let la = acquire(a.path()).expect("folder a");
    let lb = acquire(b.path()).expect("folder b");
    drop(la);
    drop(lb);
}

#[test]
fn mutex_name_differs_for_different_folders() {
    let a = Path::new("some").join("folder-a");
    let b = Path::new("some").join("folder-b");
    assert_ne!(mutex_name(&a).unwrap(), mutex_name(&b).unwrap());
    assert_ne!(folder_hash(&a).unwrap(), folder_hash(&b).unwrap());
}

#[test]
fn mutex_name_is_prefix_plus_hash() {
    let f = Path::new("some").join("folder");
    let name = mutex_name(&f).unwrap();
    assert_eq!(MUTEX_PREFIX, "Local\\Myrtana-folder-");
    assert_eq!(name, format!("{MUTEX_PREFIX}{}", folder_hash(&f).unwrap()));
}

#[test]
fn mutex_name_ignores_case_and_dot_segments() {
    let base = std::env::temp_dir().join("T218-Case").join("Profile");
    let want = mutex_name(&base).unwrap();

    let upper = PathBuf::from(base.to_string_lossy().to_uppercase());
    assert_eq!(mutex_name(&upper).unwrap(), want, "upper case");
    let lower = PathBuf::from(base.to_string_lossy().to_lowercase());
    assert_eq!(mutex_name(&lower).unwrap(), want, "lower case");

    let dotted = std::env::temp_dir()
        .join(".")
        .join("T218-Case")
        .join(".")
        .join("Profile");
    assert_eq!(mutex_name(&dotted).unwrap(), want, "`.` segments");

    let dotdot = std::env::temp_dir()
        .join("T218-Case")
        .join("other")
        .join("..")
        .join("Profile");
    assert_eq!(mutex_name(&dotdot).unwrap(), want, "`..` segment");

    let mut trailing = base.clone().into_os_string();
    trailing.push(std::path::MAIN_SEPARATOR_STR);
    assert_eq!(
        mutex_name(Path::new(&trailing)).unwrap(),
        want,
        "trailing separator"
    );
}

#[cfg(windows)]
#[test]
fn mutex_name_ignores_separator_kind_on_windows() {
    let backslash = Path::new(r"C:\T218-Sep\Profile");
    let slash = Path::new("C:/T218-Sep/Profile");
    let mixed = Path::new(r"c:\T218-SEP/.\profile");
    let want = mutex_name(backslash).unwrap();
    assert_eq!(mutex_name(slash).unwrap(), want);
    assert_eq!(mutex_name(mixed).unwrap(), want);
}

#[cfg(windows)]
#[test]
fn acquire_through_upper_case_path_is_busy_on_windows() {
    let dir = TempDir::new("upper");
    let held = acquire(dir.path()).expect("acquire");
    let upper = PathBuf::from(dir.path().to_string_lossy().to_uppercase());
    expect_busy(acquire(&upper));
    let dotted = dir.path().join(".");
    expect_busy(acquire(&dotted));
    drop(held);
}

#[test]
fn folder_hash_is_32_hex_chars_and_deterministic() {
    let f = Path::new("some").join("folder");
    let h = folder_hash(&f).unwrap();
    assert_eq!(h.len(), 32);
    assert!(
        h.chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
        "lower-case hex: {h}"
    );
    assert_eq!(h, folder_hash(&f).unwrap());
    assert_eq!(h, folder_hash(&f.clone()).unwrap());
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
/// nothing. It takes the lock, writes the mark and waits to be killed.
#[test]
fn child_entry() {
    let Ok(folder) = std::env::var(ENV_FOLDER) else {
        return;
    };
    let mark = PathBuf::from(std::env::var(ENV_MARK).unwrap());
    let _lock = acquire(Path::new(&folder)).expect("the child acquires the lock");
    fs::write(&mark, b"x").unwrap();
    std::thread::sleep(Duration::from_secs(600));
}

#[test]
fn second_process_is_busy_and_the_lock_is_free_after_the_holder_dies() {
    let dir = TempDir::new("proc");
    let folder = dir.path().join("profile");
    fs::create_dir(&folder).unwrap();
    let mark = dir.path().join("mark");

    let exe = std::env::current_exe().unwrap();
    let child = Command::new(exe)
        .args(["--exact", "child_entry", "--test-threads=1"])
        .env(ENV_FOLDER, &folder)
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
            t.elapsed() < Duration::from_secs(60),
            "the child did not take the lock"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    expect_busy(acquire(&folder));

    // The OS releases the lock when the holder dies (no stale lock).
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    let t = Instant::now();
    let lock = loop {
        match acquire(&folder) {
            Ok(l) => break l,
            Err(ProfileLockError::Busy) if t.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("the lock is not free after the holder died: {e:?}"),
        }
    };
    drop(lock);
}
