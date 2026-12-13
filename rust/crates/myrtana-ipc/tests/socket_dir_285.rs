//! Task 285 (SEC-15): the Unix socket of the channel lives in a private folder of the user (mode
//! `0700`, owner checked): `$XDG_RUNTIME_DIR/myrtana` or `$HOME/.local/share/myrtana`, never the
//! shared temporary directory; `close` removes only its own socket file.
#![cfg(target_os = "linux")]

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use myrtana_ipc::LocalListener;
use myrtana_ipc::socket_unix::{
    SOCKET_DIR_MODE, UnixSocketListener, ensure_private_dir, socket_dir_with, socket_path,
};

struct Base(PathBuf);

impl Drop for Base {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A test folder standing for a home directory.
fn base(tag: &str) -> Base {
    let b = std::env::temp_dir().join(format!("myrtana_sock_285_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&b);
    fs::create_dir(&b).expect("test folder");
    Base(b)
}

fn mode(p: &Path) -> u32 {
    fs::symlink_metadata(p)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

#[test]
fn folder_choice_never_uses_tmp() {
    let os = |s: &str| Some(OsString::from(s));
    assert_eq!(
        socket_dir_with(os("/run/user/1000"), os("/home/u")).expect("xdg"),
        PathBuf::from("/run/user/1000/myrtana")
    );
    // a relative XDG_RUNTIME_DIR is ignored: the home folder
    assert_eq!(
        socket_dir_with(os("run"), os("/home/u")).expect("home"),
        PathBuf::from("/home/u/.local/share/myrtana")
    );
    assert_eq!(
        socket_dir_with(None, os("/home/u")).expect("home"),
        PathBuf::from("/home/u/.local/share/myrtana")
    );
    // neither: an error, not the temporary directory
    assert!(socket_dir_with(None, None).is_err());
    assert!(socket_dir_with(os("rel"), os("rel2")).is_err());
}

#[test]
fn private_folder_is_created_with_0700() {
    let b = base("create");
    let dir = socket_dir_with(None, Some(b.0.clone().into_os_string())).expect("dir");
    ensure_private_dir(&dir).expect("create");
    assert!(dir.is_dir());
    assert_eq!(mode(&dir), SOCKET_DIR_MODE);
    assert_eq!(SOCKET_DIR_MODE, 0o700);
    // repeated: accepted
    ensure_private_dir(&dir).expect("again");
    // a wider existing folder is narrowed
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("chmod");
    ensure_private_dir(&dir).expect("narrow");
    assert_eq!(mode(&dir), 0o700);
}

#[test]
fn link_or_file_in_place_of_the_folder_is_refused() {
    let b = base("link");
    let target = b.0.join("elsewhere");
    fs::create_dir(&target).expect("target");
    let link = b.0.join("myrtana");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    let e = ensure_private_dir(&link).expect_err("a link is refused");
    assert!(
        !e.to_string().contains("myrtana_sock_285"),
        "no path in the error"
    );
    let file = b.0.join("plain");
    fs::write(&file, b"x").expect("file");
    assert!(ensure_private_dir(&file).is_err());
}

#[test]
fn socket_of_the_process_is_in_a_0700_folder_not_in_tmp() {
    let p = socket_path("sec15-285").expect("socket path");
    assert!(!p.starts_with("/tmp"), "socket in /tmp");
    assert!(
        !p.starts_with(std::env::temp_dir()),
        "socket in the temporary directory"
    );
    let dir = p.parent().expect("folder");
    assert_eq!(mode(dir), 0o700);
    assert_eq!(
        p.file_name().and_then(|n| n.to_str()),
        Some("myrtana-sec15-285.sock")
    );
}

#[test]
fn close_removes_only_its_own_socket() {
    let b = base("close");
    let dir = b.0.join("run");
    ensure_private_dir(&dir).expect("dir");
    let path = dir.join("myrtana-own.sock");
    let l = UnixSocketListener::bind(&path, None).expect("bind");
    l.close();
    assert!(!path.exists(), "own socket removed");

    let l = UnixSocketListener::bind(&path, None).expect("bind again");
    // another file is put in place of the socket: close leaves it
    fs::remove_file(&path).expect("remove");
    fs::write(&path, b"other").expect("other file");
    l.close();
    assert!(path.exists(), "a foreign file is not removed");
}
