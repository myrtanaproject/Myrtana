//! Task 232b: `tor_version_with_timeout` on a hanging program and on a missing file.
//! The hanging program is a script written to a temp dir: `.cmd` with `ping` on Windows, `sh` with
//! `sleep` elsewhere (the Unix branch is not run on Windows and vice versa).

use std::path::PathBuf;
use std::time::{Duration, Instant};

use myrtana_tor::version::{
    TOR_VERSION_TIMEOUT, TorVersionError, tor_version, tor_version_with_timeout,
};

fn unique_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    std::env::temp_dir().join(format!("myrtana232b_{tag}_{}_{nanos}", std::process::id()))
}

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hanging_script(dir: &std::path::Path) -> PathBuf {
    std::fs::create_dir_all(dir).expect("create dir");
    #[cfg(windows)]
    {
        let p = dir.join("hang232b.cmd");
        // ping -n 15 waits about 14 seconds; the child is killed earlier by the timeout
        std::fs::write(&p, "@echo off\r\nping -n 15 127.0.0.1 >nul\r\n").expect("write script");
        p
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("hang232b.sh");
        std::fs::write(&p, "#!/bin/sh\nsleep 15\n").expect("write script");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        p
    }
}

fn assert_no_path(text: &str, dir: &std::path::Path, file: &std::path::Path) {
    let d = dir.to_string_lossy();
    let name = dir.file_name().expect("dir name").to_string_lossy();
    let f = file.file_name().expect("file name").to_string_lossy();
    assert!(!text.contains(d.as_ref()), "full path in: {text}");
    assert!(!text.contains(name.as_ref()), "dir name in: {text}");
    assert!(!text.contains(f.as_ref()), "file name in: {text}");
}

#[test]
fn hanging_program_times_out() {
    let dir = unique_dir("hang");
    let _c = Cleanup(dir.clone());
    let script = hanging_script(&dir);
    let t = Duration::from_millis(500);
    // Task 254: a parallel `fork` in another test thread can hold the just-written script open for
    // writing, and `exec` then fails with `ExecutableFileBusy` (ETXTBSY). That is a race of the
    // test, not of the code under test: retry the start up to 3 times with a short pause.
    let start = Instant::now();
    let mut result = tor_version_with_timeout(&script, t);
    for _ in 0..3 {
        if !matches!(
            result,
            Err(TorVersionError::Io(std::io::ErrorKind::ExecutableFileBusy))
        ) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
        result = tor_version_with_timeout(&script, t);
    }
    let e = result.expect_err("must time out");
    let took = start.elapsed();
    assert_eq!(e, TorVersionError::Timeout(t));
    assert!(
        took < Duration::from_secs(10),
        "returned too late: {took:?}"
    );
    let text = e.to_string();
    assert_eq!(text, "tor --version timed out after 0.5 seconds");
    assert_no_path(&text, &dir, &script);
}

#[test]
fn missing_file_is_io_without_path() {
    let dir = unique_dir("missing");
    let file = dir.join("no_such_tor_232b.exe");
    let e = tor_version_with_timeout(&file, Duration::from_secs(5)).expect_err("must fail");
    assert!(matches!(e, TorVersionError::Io(_)), "got {e:?}");
    if let TorVersionError::Io(k) = &e {
        assert_eq!(*k, std::io::ErrorKind::NotFound);
    }
    let text = e.to_string();
    assert!(text.starts_with("tor --version could not be run"), "{text}");
    assert_no_path(&text, &dir, &file);
}

#[test]
fn tor_version_some_missing_file_is_io() {
    let dir = unique_dir("missing2");
    let file = dir.join("no_such_tor_232b.exe");
    let e = tor_version(Some(&file)).expect_err("must fail");
    assert!(matches!(e, TorVersionError::Io(_)), "got {e:?}");
    assert_no_path(&e.to_string(), &dir, &file);
}

#[test]
fn default_timeout_is_sixty_seconds() {
    assert_eq!(TOR_VERSION_TIMEOUT, Duration::from_secs(60));
}
