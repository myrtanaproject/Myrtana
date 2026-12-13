//! Task 215б (step 4.6): the temporary file is built with `journal_mode = OFF`; no
//! `-journal` and no temporary file remain, and OFF is not stored in the final file.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_store::{__create_keystore_with_kek, __create_schema_with_hook, create_schema};
use rusqlite::Connection;

/// A unique temporary directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "myrtana-store-journal-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn create_schema_leaves_only_the_file() {
    let dir = TempDir::new("schema");
    create_schema(&dir.0.join("keys.sqlite")).unwrap();
    assert_eq!(names(&dir.0), ["keys.sqlite"]);
}

#[test]
fn create_keystore_leaves_only_the_file() {
    let dir = TempDir::new("keystore");
    let kek = Key32::from_array([0x42; 32]);
    __create_keystore_with_kek(&dir.0.join("keys.sqlite"), &kek, &[0x11; 16]).unwrap();
    assert_eq!(names(&dir.0), ["keys.sqlite"]);
}

/// Right before the hard link (after the transaction and fsync) only the temporary file is in
/// the directory: no `-journal` next to it.
#[test]
fn no_journal_before_link() {
    let dir = TempDir::new("hook");
    let mut seen = Vec::new();
    __create_schema_with_hook(&dir.0.join("keys.sqlite"), || seen = names(&dir.0)).unwrap();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].starts_with("keys.sqlite.tmp-"), "{seen:?}");
    assert!(!seen[0].ends_with("-journal"), "{seen:?}");
}

/// OFF applies to the building connection only: a new connection to the final file sees the
/// default rollback mode `delete`.
#[test]
fn journal_off_is_not_persistent() {
    let dir = TempDir::new("persist");
    let path = dir.0.join("keys.sqlite");
    create_schema(&path).unwrap();
    let conn = Connection::open(&path).unwrap();
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
}
