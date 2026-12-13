//! Task 215 (step 4.6): the access rights of a file made by `create_schema`.
//! Windows: protected DACL with one ACE for the current user; POSIX: mode 0600
//! (both through `myrtana_memlock::acl::is_restricted_to_current_user`).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_memlock::acl::is_restricted_to_current_user;
use myrtana_store::{StoreError, create_schema};

/// A unique temporary directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "myrtana-store-rights-{tag}-{}-{nanos}",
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

fn names(dir: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// The created file is restricted to the current user (Windows DACL / POSIX 0600).
#[test]
fn created_file_is_restricted_to_current_user() {
    let dir = TempDir::new("restricted");
    let path = dir.0.join("keys.sqlite");
    create_schema(&path).unwrap();
    assert!(is_restricted_to_current_user(&path).unwrap());
}

/// POSIX only: the mode bits of the created file are exactly 0600.
#[cfg(unix)]
#[test]
fn created_file_mode_is_0600() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("mode");
    let path = dir.0.join("keys.sqlite");
    create_schema(&path).unwrap();
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

/// After creation the directory holds only the final file: no `*.tmp-*`, no `*-journal`.
#[test]
fn no_temporary_or_journal_files_left() {
    let dir = TempDir::new("leftovers");
    let path = dir.0.join("keys.sqlite");
    create_schema(&path).unwrap();
    assert_eq!(names(&dir.0), vec!["keys.sqlite".to_string()]);
}

/// An existing file gives `AlreadyExists`, its bytes and the directory content stay unchanged.
#[test]
fn existing_file_is_not_touched() {
    let dir = TempDir::new("existing");
    let path = dir.0.join("keys.sqlite");
    fs::write(&path, b"not a database, must stay as is").unwrap();
    let before = fs::read(&path).unwrap();
    let listing = names(&dir.0);
    let err = create_schema(&path).unwrap_err();
    assert!(matches!(err, StoreError::AlreadyExists), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(names(&dir.0), listing);
}
