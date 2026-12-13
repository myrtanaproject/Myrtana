//! Task 236, step 7.4: the Unix domain socket of the local channel (no Python reference: the
//! plan of step 7.4): the same user connects, another user is refused, the socket file has mode
//! `0600`, a second bind on a live path is refused, the socket file is removed when the receiver
//! closes. Unix only (`#![cfg(unix)]`); the Windows pipe is in `channel_win_236.rs`.
//!
//! "Another user": no second OS user is available to the tests and none was started. The refusal
//! rule is checked by substituting the allowed uid (the user id of the process plus one) on the
//! listener side (the own client is then a foreign peer) and on the client side (the own server
//! is then a foreign server); the real `SO_PEERCRED` of the own process is read in both cases.
//! The tests that read peer credentials run on Linux only (`SO_PEERCRED`); on macOS the
//! credentials are unknown (`getpeereid` is postponed by the owner) and every peer is refused,
//! which these tests do not cover.
#![cfg(unix)]
mod support_236;

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use support_236::unique_name;

use myrtana_ipc::socket_unix::{SOCKET_MODE, UnixSocketListener, connect, current_uid};
use myrtana_ipc::{IpcError, LocalConnection, LocalListener, MAX_MESSAGE};

/// A socket path in the temporary directory, removed (with the file, if any) on drop.
struct TmpPath(PathBuf);

impl TmpPath {
    fn new(tag: &str) -> Self {
        TmpPath(std::env::temp_dir().join(format!("{}.sock", unique_name(tag))))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TmpPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn other_uid() -> u32 {
    current_uid().wrapping_add(1)
}

fn accept_in_thread(
    l: &Arc<UnixSocketListener>,
) -> std::thread::JoinHandle<Result<Box<dyn LocalConnection>, IpcError>> {
    let l2 = Arc::clone(l);
    std::thread::spawn(move || l2.accept())
}

#[cfg(target_os = "linux")]
#[test]
fn same_uid_connects_and_exchanges_messages() {
    let p = TmpPath::new("same");
    let l = Arc::new(UnixSocketListener::bind(p.path(), None).expect("bind"));
    let t = accept_in_thread(&l);
    let client = connect(p.path(), None).expect("same user is allowed");
    let server = t.join().expect("accept thread").expect("server end");
    let me = myrtana_memlock::current_euid();
    assert_eq!(me, current_uid());
    assert_eq!(server.peer_uid(), Some(me));
    assert_eq!(client.peer_uid(), Some(me));
    assert_eq!(client.server_pid(), Some(std::process::id()));
    assert_eq!(server.peer_sid(), None);
    client.send_bytes(b"hello").expect("send");
    assert_eq!(server.recv_bytes().expect("recv"), b"hello");
    server.send_bytes(b"world").expect("send");
    assert_eq!(client.recv_bytes().expect("recv"), b"world");
    client.close();
    server.close();
    l.close();
}

/// The listener allows only another uid (substituted): the own client is a foreign peer, it is
/// closed and `accept` returns nothing.
#[cfg(target_os = "linux")]
#[test]
fn foreign_uid_is_refused_by_the_listener() {
    let p = TmpPath::new("foreign");
    let l = Arc::new(UnixSocketListener::bind(p.path(), Some(&[other_uid()])).expect("bind"));
    let (tx, rx) = mpsc::channel();
    let l2 = Arc::clone(&l);
    let acceptor = std::thread::spawn(move || {
        let r = l2.accept();
        let _ = tx.send(r.is_ok());
        r.err()
    });
    // the server is the own user: the client side check passes, the connection exists
    let client = connect(p.path(), None).expect("socket level connect");
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(1)),
        Err(mpsc::RecvTimeoutError::Timeout),
        "accept must not return a connection"
    );
    // the server closed the foreign client: its read ends, nothing is read from it
    let e = client.recv_bytes().expect_err("server closed the client");
    assert!(e.is_channel(), "{e}");
    l.close();
    let end = acceptor.join().expect("accept thread").expect("an error");
    assert_eq!(end, IpcError::Channel("channel closed".into()));
}

/// The client allows only another uid: the own server is a foreign server.
#[cfg(target_os = "linux")]
#[test]
fn foreign_server_uid_is_refused_by_the_client() {
    let p = TmpPath::new("fsrv");
    let l = Arc::new(UnixSocketListener::bind(p.path(), None).expect("bind"));
    let t = accept_in_thread(&l);
    let e = connect(p.path(), Some(&[other_uid()])).expect_err("refused");
    assert_eq!(
        e,
        IpcError::Channel("channel server is not in the list of allowed users".into())
    );
    // a list with the own uid among others is allowed
    let ok = connect(p.path(), Some(&[other_uid(), current_uid()])).expect("own uid in the list");
    ok.close();
    l.close();
    t.join().expect("accept thread").ok();
}

#[test]
fn empty_user_lists_are_refused_and_texts_have_no_path_or_uid() {
    let p = TmpPath::new("empty");
    let e = UnixSocketListener::bind(p.path(), Some(&[])).expect_err("empty list");
    assert_eq!(
        e,
        IpcError::Channel("the list of allowed users is empty".into())
    );
    assert!(!p.path().exists(), "nothing was bound");
    let e = connect(p.path(), Some(&[])).expect_err("empty list");
    assert_eq!(
        e,
        IpcError::Channel("the list of allowed users is empty".into())
    );

    // a path nobody listens on: operation and OS code only
    let e = connect(p.path(), None).expect_err("no server");
    let text = e.message().to_owned();
    assert!(
        text.starts_with("connection to the channel (OS code "),
        "{text}"
    );
    assert!(!text.contains(p.path().to_str().expect("UTF-8 path")));
    assert!(!text.contains(&current_uid().to_string()) || text.ends_with(')'));
}

#[test]
fn socket_file_has_mode_0600() {
    assert_eq!(SOCKET_MODE, 0o600);
    let p = TmpPath::new("mode");
    let l = UnixSocketListener::bind(p.path(), None).expect("bind");
    let mode = std::fs::metadata(p.path())
        .expect("socket file")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "mode {mode:o}");
    l.close();
}

#[test]
fn second_bind_on_a_live_path_is_refused_and_the_first_keeps_working() {
    let p = TmpPath::new("twice");
    let first = Arc::new(UnixSocketListener::bind(p.path(), None).expect("first bind"));
    let e = UnixSocketListener::bind(p.path(), None).expect_err("taken");
    assert_eq!(e, IpcError::Channel("channel is already in use".into()));
    assert!(!e.message().contains(p.path().to_str().expect("UTF-8 path")));
    // the refused bind did not remove the live socket
    assert!(p.path().exists());
    let t = accept_in_thread(&first);
    let c = UnixStream::connect(p.path()).expect("the first listener still accepts");
    drop(c);
    first.close();
    t.join().expect("accept thread").ok();
    assert!(!p.path().exists());
}

#[test]
fn socket_file_is_removed_on_close_and_on_drop() {
    let p = TmpPath::new("rm");
    let l = UnixSocketListener::bind(p.path(), None).expect("bind");
    assert!(p.path().exists());
    l.close();
    assert!(!p.path().exists(), "removed by close");
    l.close(); // a second close does nothing
    assert_eq!(
        l.accept().map(|_| ()).expect_err("closed"),
        IpcError::Channel("channel closed".into())
    );
    // and by drop
    let l = UnixSocketListener::bind(p.path(), None).expect("rebind after close");
    assert!(p.path().exists());
    drop(l);
    assert!(!p.path().exists(), "removed by drop");
}

#[test]
fn close_wakes_a_waiting_accept() {
    let p = TmpPath::new("wake");
    let l = Arc::new(UnixSocketListener::bind(p.path(), None).expect("bind"));
    let t = accept_in_thread(&l);
    std::thread::sleep(Duration::from_millis(150));
    l.close();
    let e = t
        .join()
        .expect("accept thread")
        .map(|_| ())
        .expect_err("closed");
    assert_eq!(e, IpcError::Channel("channel closed".into()));
}

#[test]
fn stale_socket_is_replaced_and_a_regular_file_is_not() {
    let p = TmpPath::new("stale");
    // a stale socket: bound and dropped by the standard library, the file stays
    drop(UnixListener::bind(p.path()).expect("std bind"));
    assert!(p.path().exists());
    let l = UnixSocketListener::bind(p.path(), None).expect("a stale socket is removed");
    l.close();

    std::fs::write(p.path(), b"not a socket").expect("write a file");
    let e = UnixSocketListener::bind(p.path(), None).expect_err("a regular file");
    assert_eq!(e, IpcError::Channel("channel path is not a socket".into()));
    assert_eq!(std::fs::read(p.path()).expect("file"), b"not a socket");
}

/// Frame of the transport: 4 bytes of length (big-endian, `>I` of the reference) + the message;
/// a length over `MAX_MESSAGE` is refused on read.
#[cfg(target_os = "linux")]
#[test]
fn frame_is_a_big_endian_length_and_the_limit_is_enforced() {
    let p = TmpPath::new("frame");
    let l = Arc::new(UnixSocketListener::bind(p.path(), None).expect("bind"));
    let t = accept_in_thread(&l);
    let mut raw = UnixStream::connect(p.path()).expect("raw client");
    let server = t.join().expect("accept thread").expect("server end");

    server.send_bytes(b"abc").expect("send");
    let mut buf = [0u8; 7];
    raw.read_exact(&mut buf).expect("read the frame");
    assert_eq!(buf, [0, 0, 0, 3, b'a', b'b', b'c']);

    raw.write_all(&[0, 0, 0, 2, b'o', b'k'])
        .expect("write a frame");
    assert_eq!(server.recv_bytes().expect("recv"), b"ok");

    let too_big = u32::try_from(MAX_MESSAGE + 1).expect("fits").to_be_bytes();
    raw.write_all(&too_big).expect("write the header");
    assert_eq!(
        server.recv_bytes().expect_err("over the limit"),
        IpcError::Channel("message exceeds the limit".into())
    );
    server.close();
    l.close();
}
