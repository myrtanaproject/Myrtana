//! Task 215 smoke test: `acl::restrict_to_current_user` is checked by reading the rights back.

use std::fs;
use std::path::PathBuf;

use myrtana_memlock::acl::{is_restricted_to_current_user, restrict_to_current_user};

fn fresh_file(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("myrtana-acl-215-{}-{tag}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("f.bin");
    let _ = fs::remove_file(&path);
    fs::write(&path, b"").unwrap();
    path
}

#[test]
fn default_file_is_not_restricted_then_restricted() {
    let path = fresh_file("a");
    // A new file in the temp directory: inherited (Windows) / umask (POSIX: 0644 with umask 022)
    // rights, not "current user only".
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    }
    assert!(!is_restricted_to_current_user(&path).unwrap());
    restrict_to_current_user(&path).unwrap();
    assert!(is_restricted_to_current_user(&path).unwrap());
    // The file stays usable by its owner.
    fs::write(&path, b"x").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"x");
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn missing_file_is_an_error() {
    let path = fresh_file("b");
    fs::remove_file(&path).unwrap();
    assert!(restrict_to_current_user(&path).is_err());
    assert!(is_restricted_to_current_user(&path).is_err());
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
