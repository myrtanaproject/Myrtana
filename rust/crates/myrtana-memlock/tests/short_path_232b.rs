//! Task 232b: `short_path` (`GetShortPathNameW`). The Windows tests run only on Windows; on other
//! OSes they are not compiled and do not run (only the `Unsupported` test runs there).

use std::io;
use std::path::{Path, PathBuf};

use myrtana_memlock::short_path;

#[cfg(windows)]
fn unique_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    std::env::temp_dir().join(format!("myrtana232b_{tag}_{}_{nanos}", std::process::id()))
}

/// Removes the directory on drop, so a failed assert does not leave it behind.
#[cfg(windows)]
struct Cleanup(PathBuf);

#[cfg(windows)]
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// Windows only: not executed on other OSes.
#[cfg(windows)]
#[test]
fn ascii_existing_path_ok() {
    let dir = unique_dir("ascii");
    std::fs::create_dir_all(&dir).expect("create dir");
    let _c = Cleanup(dir.clone());
    let got = short_path(&dir).expect("short path of an existing ASCII dir");
    assert!(!got.as_os_str().is_empty());
    assert!(got.to_string_lossy().is_ascii());
}

// Windows only: not executed on other OSes. Needs 8.3 names on the volume of %TEMP%; if the volume
// returns the long name unchanged the test reports that and does not fail.
#[cfg(windows)]
#[test]
fn cyrillic_dir_gets_ascii_short_name() {
    let dir = unique_dir("\u{43f}\u{440}\u{438}\u{432}\u{435}\u{442}");
    std::fs::create_dir_all(&dir).expect("create Cyrillic dir");
    let _c = Cleanup(dir.clone());
    // the temp dir itself may be non-ASCII; only the last component is the test's own
    assert!(!dir.file_name().expect("name").to_string_lossy().is_ascii());
    let got = short_path(&dir).expect("short path of an existing Cyrillic dir");
    let last = got
        .file_name()
        .expect("short name")
        .to_string_lossy()
        .into_owned();
    if !last.is_ascii() {
        eprintln!("8.3 names are disabled on this volume: long name returned, check skipped");
        return;
    }
    assert!(last.len() <= 12, "8.3 name is at most 12 chars: {last}");
}

// Windows only: not executed on other OSes.
#[cfg(windows)]
#[test]
fn nul_in_path_is_invalid_input() {
    let p = Path::new("C:\\a\0b");
    let e = short_path(p).expect_err("NUL must be refused");
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
}

// Windows only: not executed on other OSes.
#[cfg(windows)]
#[test]
fn missing_path_is_os_error() {
    let dir = unique_dir("missing");
    assert!(!dir.exists());
    let e = short_path(&dir).expect_err("missing path must fail");
    assert!(e.raw_os_error().is_some(), "an OS error is expected: {e:?}");
    assert_ne!(e.kind(), io::ErrorKind::InvalidInput);
}

// Not Windows only: not executed on Windows.
#[cfg(not(windows))]
#[test]
fn not_windows_is_unsupported() {
    let e = short_path(Path::new("/tmp")).expect_err("unsupported");
    assert_eq!(e.kind(), io::ErrorKind::Unsupported);
    let _: Option<PathBuf> = None;
}
