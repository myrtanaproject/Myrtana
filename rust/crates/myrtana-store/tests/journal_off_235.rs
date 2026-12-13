#![cfg(feature = "test-hooks")]
//! Task 235 (item 3), on top of `journal_off_215b.rs`: the state of the temporary file at the
//! only observable point after `build_schema` (the `before_link` hook of the creation), and the
//! branches of the journal check, reached with `myrtana_store::journal_hooks` (feature
//! `test-hooks`). The refusal texts are checked verbatim against `src/lib.rs`; `storage.py` has no
//! such texts, so there is no Python comparison for them.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_store::{__create_schema_with_hook, StoreError, journal_hooks};
use rusqlite::{Connection, OpenFlags};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the clock is after the epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "myrtana-store-journal235-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("the temporary directory is created");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Resets the thread-local hooks at the start and (also on panic) at the end of a test.
struct HooksGuard;

impl HooksGuard {
    fn new() -> Self {
        journal_hooks::reset();
        Self
    }
}

impl Drop for HooksGuard {
    fn drop(&mut self) {
        journal_hooks::reset();
    }
}

fn plant_journal(tmp: &Path) {
    let mut journal = tmp.as_os_str().to_owned();
    journal.push("-journal");
    fs::write(PathBuf::from(journal), b"x").expect("the journal is planted");
}

fn assert_refused(dir: &TempDir, path: &Path, r: Result<(), StoreError>, text: &str) {
    match r {
        Err(StoreError::Io(e)) => assert_eq!(e.to_string(), text),
        other => panic!("expected Io({text:?}), got {other:?}"),
    }
    assert!(!path.exists(), "no storage file after the refusal");
    assert_eq!(
        fs::read_dir(&dir.0).expect("readable").count(),
        0,
        "the temporary file and the journal are removed"
    );
}

/// The building connection ran in mode `off` (its own answer after the commit); the finished file
/// opens with the default mode `delete`.
#[test]
fn building_connection_reports_journal_mode_off() {
    let _g = HooksGuard::new();
    let dir = TempDir::new();
    let path = dir.0.join("keys.sqlite");
    __create_schema_with_hook(&path, || {}).expect("the creation succeeds");
    assert_eq!(journal_hooks::last_journal_mode().as_deref(), Some("off"));
    let conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .expect("the file opens");
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .expect("readable");
    assert_eq!(mode, "delete");
}

/// A `<tmp>-journal` found after the build refuses the creation and everything is removed.
#[test]
fn existing_journal_refuses_the_creation() {
    let _g = HooksGuard::new();
    let dir = TempDir::new();
    let path = dir.0.join("keys.sqlite");
    journal_hooks::set_before_journal_check(Some(plant_journal));
    let r = __create_schema_with_hook(&path, || panic!("must not reach the link"));
    assert_refused(
        &dir,
        &path,
        r,
        "a rollback journal exists next to the temporary storage file",
    );
}

/// SQLite not answering `off` refuses the creation and everything is removed.
#[test]
fn journal_mode_not_off_refuses_the_creation() {
    let _g = HooksGuard::new();
    let dir = TempDir::new();
    let path = dir.0.join("keys.sqlite");
    journal_hooks::set_journal_mode_override(Some("delete"));
    let r = __create_schema_with_hook(&path, || panic!("must not reach the link"));
    assert_refused(
        &dir,
        &path,
        r,
        "the temporary storage file could not disable its journal",
    );
    assert_eq!(journal_hooks::last_journal_mode(), None);
}

/// At the hook the built temporary file is complete (the transaction committed without a
/// journal): a new connection reads `format_version` and sees the default mode `delete` (OFF was
/// the mode of the building connection only), and still no `-journal` is next to it.
#[test]
fn tmp_file_is_complete_and_journal_free_at_the_hook() {
    let _g = HooksGuard::new();
    let dir = TempDir::new();
    let path = dir.0.join("keys.sqlite");
    let mut observed: Option<(Vec<u8>, String, usize)> = None;
    __create_schema_with_hook(&path, || {
        let tmp = fs::read_dir(&dir.0)
            .expect("the directory is readable")
            .map(|e| e.expect("an entry is readable").path())
            .find(|p| {
                p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("keys.sqlite.tmp-"))
            })
            .expect("the temporary file is there");
        let conn = Connection::open_with_flags(&tmp, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("the temporary file opens");
        let version: Vec<u8> = conn
            .query_row(
                "SELECT value FROM meta WHERE name = 'format_version'",
                [],
                |r| r.get(0),
            )
            .expect("format_version is written");
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .expect("the mode is readable");
        let entries = fs::read_dir(&dir.0).expect("readable").count();
        observed = Some((version, mode, entries));
    })
    .expect("the creation succeeds");
    let (version, mode, entries) = observed.expect("the hook ran");
    assert_eq!(version.len(), 1, "{version:?}");
    assert_eq!(mode, "delete");
    assert_eq!(entries, 1, "only the temporary file, no -journal");
}
