//! The credentials of the peer of a Unix domain socket (task 236, step 7.4): `SO_PEERCRED`
//! (Linux, Android). The local channel of `myrtana-ipc` on POSIX checks with it that the peer
//! runs under the same user; `std` has no stable API for it (`UnixStream::peer_cred` is
//! unstable), and `myrtana-ipc` has no `unsafe`, so the `getsockopt` call lives here.
//!
//! On another Unix (macOS: `getpeereid`, postponed by the owner) [`peer_cred`] returns
//! `ErrorKind::Unsupported`: the channel then refuses every peer (closed mode).
//!
//! Errors are `io::Error` with the OS code only: no socket path, no user id in any message.

use std::io;
use std::os::fd::BorrowedFd;

/// The credentials of the process at the other end of a connected Unix domain socket, as the
/// kernel recorded them at `connect` / `listen` time.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    /// Process identifier of the peer.
    pub pid: i32,
    /// Effective user id of the peer.
    pub uid: u32,
    /// Effective group id of the peer.
    pub gid: u32,
}

impl std::fmt::Debug for PeerCred {
    /// No values: user and process ids do not go into logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PeerCred(..)")
    }
}

/// `getsockopt(SOL_SOCKET, SO_PEERCRED)` on the connected Unix domain socket `sock`.
pub fn peer_cred(sock: BorrowedFd<'_>) -> io::Result<PeerCred> {
    sys::peer_cred(sock)
}

/// The effective user id of the current process (`geteuid`).
pub fn current_euid() -> u32 {
    // SAFETY: `geteuid` takes no arguments, has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod sys {
    use std::io;
    use std::mem::size_of;
    use std::os::fd::{AsRawFd, BorrowedFd};

    use super::PeerCred;

    pub(super) fn peer_cred(sock: BorrowedFd<'_>) -> io::Result<PeerCred> {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `sock` is a live descriptor borrowed for the whole call; `cred` is a writable
        // `ucred` of exactly `len` bytes and `&mut len` a valid in/out pointer, as SO_PEERCRED
        // requires; the kernel writes at most `len` bytes and keeps no pointer.
        let rc = unsafe {
            libc::getsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        if len as usize != size_of::<libc::ucred>() {
            return Err(io::Error::other("unexpected peer credentials size"));
        }
        Ok(PeerCred {
            pid: cred.pid,
            uid: cred.uid,
            gid: cred.gid,
        })
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod sys {
    use std::io;
    use std::os::fd::BorrowedFd;

    use super::PeerCred;

    pub(super) fn peer_cred(_sock: BorrowedFd<'_>) -> io::Result<PeerCred> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "peer credentials are not supported on this platform",
        ))
    }
}
