//! `create_schema` never overwrites an existing file (also when it appears between the check
//! and the hard link) and leaves no temporary files behind.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_store::{__create_schema_with_hook, StoreError, create_schema};

/// A unique temporary directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "myrtana-store-race-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn existing_file_is_not_touched() {
    let dir = TempDir::new("exists");
    let path = dir.path().join("keys.sqlite");
    fs::write(&path, b"foreign").unwrap();

    let err = create_schema(&path).unwrap_err();
    assert!(matches!(err, StoreError::AlreadyExists), "{err:?}");
    assert_eq!(err.to_string(), "storage file already exists");
    assert_eq!(fs::read(&path).unwrap(), b"foreign");
    assert_eq!(dir.names(), ["keys.sqlite"]);
}

#[test]
fn file_created_before_the_link_is_not_overwritten() {
    let dir = TempDir::new("race");
    let path = dir.path().join("keys.sqlite");

    let err = __create_schema_with_hook(&path, || {
        fs::write(&path, b"other process").unwrap();
    })
    .unwrap_err();
    assert!(matches!(err, StoreError::AlreadyExists), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), b"other process");
    let names = dir.names();
    assert_eq!(names, ["keys.sqlite"], "leftover files: {names:?}");
}

#[test]
fn success_leaves_only_the_storage_file() {
    let dir = TempDir::new("clean");
    let path = dir.path().join("keys.sqlite");

    create_schema(&path).unwrap();
    let names = dir.names();
    assert_eq!(names, ["keys.sqlite"], "unexpected files: {names:?}");
    assert!(fs::metadata(&path).unwrap().len() > 0);
}

#[test]
fn missing_directory_fails_and_creates_nothing() {
    let dir = TempDir::new("nodir");
    let missing = dir.path().join("no-such-dir");
    let path = missing.join("keys.sqlite");

    assert!(create_schema(&path).is_err());
    assert!(!missing.exists());
    assert!(dir.names().is_empty(), "created: {:?}", dir.names());
}
