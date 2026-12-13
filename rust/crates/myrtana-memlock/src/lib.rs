//! Pinning of secret buffers in physical memory (`memlock.py`, stage 3.9).
//!
//! [`lock`] / [`unlock`]: `VirtualLock` / `VirtualUnlock` (Windows, `windows-sys` crate) and
//! `mlock` / `munlock` (Unix, `libc` crate) for a non-empty byte buffer: the pages holding the
//! buffer are not paged out to the swap file while the process is alive and the buffer is pinned.
//! This is a best-effort protection, as in the Python reference:
//!   - a refusal (working-set quota, `RLIMIT_MEMLOCK`, missing privilege, a page that is not
//!     locked) is **not** an error of the operation: the call returns
//!     [`LockStatus::Unlocked`] / [`UnlockStatus::NotReleased`] with the [`Reason`], never panics
//!     and never returns `Err`; the caller goes on (the node keeps working);
//!   - an empty buffer is never passed to the OS ([`Reason::Empty`]);
//!   - on a platform that is neither Windows nor Unix nothing is done ([`Reason::Unsupported`]);
//!   - pinning works page by page: unlocking one buffer removes the pinning from the whole page
//!     (and from a neighbouring buffer on the same page); a process dump and hibernation are not
//!     protected.
//!
//! The caller erases the buffer first and unlocks it after (`storage.KeyStore.close`: "the page
//! is never unpinned with the key"). Erasing is not done here: see `myrtana_crypto::SecretBytes`.
//!
//! Buffer addresses and contents are neither printed nor logged; [`Reason`] carries only the OS
//! error code. No warning text is written anywhere (the Python module has none either: `lock`
//! returns `False` and the callers ignore it).
//!
//! Differences from `memlock.py`: on Unix the Python module does nothing and returns `False`;
//! here `mlock` / `munlock` are called (the owner's decision for the Rust port).

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![deny(clippy::multiple_unsafe_ops_per_block)]

// Task 215 (step 4.6): access rights of a new `keys.sqlite` (Windows ACL / POSIX 0600).
pub mod acl;
// Task 246: Ctrl+C / Ctrl+Break / closing the console as a call of a plain function
// (`SetConsoleCtrlHandler`), for the normal exit of `myrtana-server` (the Drop of the tor nodes).
pub mod console_exit;
// Task 219 (step 4.9): the logical drives and the removable volumes (the search of a node).
pub mod drives;
// Task 247: the Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE that ends the tor.exe of
// `myrtana-tor` together with this process (also when it is killed or crashes).
pub mod job;
// Task 252: the Linux child death signal (`PR_SET_PDEATHSIG`) for the tor of the node.
pub mod parent_death;
// Task 233 (step 6.3): the PIDs listening on a TCP port (`GetExtendedTcpTable`) for the port
// owner check of `myrtana-tor` (`tor_control._listener_pids`).
pub mod listener_pids;
// Task 236 (step 7.4): the credentials of the peer of a Unix domain socket (`SO_PEERCRED`) for
// the POSIX local channel of `myrtana-ipc`.
#[cfg(unix)]
pub mod peer_cred;
// Task 236 (step 7.3): the Windows named pipe of the local channel and the SID of its peer
// (`local_ipc_win.py`) for `myrtana-ipc`.
pub mod peer_sid;
// Task 218 (step 4.8): one writer per profile (named mutex on Windows, `flock` on Unix).
pub mod profile_lock;
// Task 232 (steps 6.1-6.2): the Windows 8.3 short name of a path (`GetShortPathNameW`) for the
// ASCII torrc of `myrtana-tor` (`tor_bridges._win_short_path`).
pub mod short_path;

pub use console_exit::on_console_exit;
pub use job::{JobError, JobStep, KillOnCloseJob};
pub use listener_pids::listener_pids;
#[cfg(unix)]
pub use peer_cred::{PeerCred, current_euid, peer_cred};
pub use peer_sid::{
    cancel_thread_io, connect_pipe, create_pipe, current_thread_id, current_user_sid,
    disconnect_pipe, is_sid_string, pipe_client_sid, pipe_server_pid, process_user_sid, wait_pipe,
};
pub use short_path::short_path;

/// Why a buffer was not pinned / not unpinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The buffer is empty; the OS was not called (Python: `not len(buf)` gives `False`).
    Empty,
    /// The platform is neither Windows nor Unix; the OS was not called.
    Unsupported,
    /// The OS refused: the raw error code (`GetLastError` on Windows, `errno` on Unix), for
    /// example `ERROR_WORKING_SET_QUOTA` (1453) or `ERROR_NOT_LOCKED` (158) on Windows,
    /// `ENOMEM` / `EPERM` on Unix.
    Os { code: i32 },
}

/// The result of [`lock`]. `Unlocked` is a warning, not an error: the buffer is usable as before.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockStatus {
    /// The pages of the buffer are pinned.
    Locked,
    /// The pages are not pinned (they may be paged out); the operation goes on.
    Unlocked { reason: Reason },
}

impl LockStatus {
    /// `True` / `False` of `memlock.lock`.
    pub fn is_locked(self) -> bool {
        matches!(self, LockStatus::Locked)
    }
}

/// The result of [`unlock`]. `NotReleased` is a warning, not an error.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockStatus {
    /// The pinning of the pages was removed.
    Released,
    /// The OS did not remove a pinning (for example the page was not pinned).
    NotReleased { reason: Reason },
}

impl UnlockStatus {
    /// `True` / `False` of `memlock.unlock`.
    pub fn is_released(self) -> bool {
        matches!(self, UnlockStatus::Released)
    }
}

/// Pins the pages of `buf` in memory (`memlock.lock`). Never fails: see [`LockStatus`].
pub fn lock(buf: &[u8]) -> LockStatus {
    if buf.is_empty() {
        return LockStatus::Unlocked {
            reason: Reason::Empty,
        };
    }
    match sys::lock(buf) {
        Ok(()) => LockStatus::Locked,
        Err(reason) => LockStatus::Unlocked { reason },
    }
}

/// Removes the pinning of the pages of `buf` (`memlock.unlock`); call it after erasing the
/// buffer. Never fails: see [`UnlockStatus`].
pub fn unlock(buf: &[u8]) -> UnlockStatus {
    if buf.is_empty() {
        return UnlockStatus::NotReleased {
            reason: Reason::Empty,
        };
    }
    match sys::unlock(buf) {
        Ok(()) => UnlockStatus::Released,
        Err(reason) => UnlockStatus::NotReleased { reason },
    }
}

/// The OS error code of the failed call (read right after it, on the same thread).
#[cfg(any(windows, unix))]
fn last_os_error() -> Reason {
    Reason::Os {
        code: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
    }
}

#[cfg(windows)]
mod sys {
    use super::{Reason, last_os_error};
    use windows_sys::Win32::System::Memory::{VirtualLock, VirtualUnlock};

    pub(super) fn lock(buf: &[u8]) -> Result<(), Reason> {
        // SAFETY: `buf` is a live, non-empty slice (checked by the caller), so the range
        // `buf.as_ptr() .. buf.as_ptr() + buf.len()` lies inside one allocation that stays valid
        // for the whole call (the borrow outlives it). VirtualLock only changes the residency
        // of the pages that contain this range (rounding to page boundaries itself); it does not
        // read or write the bytes and keeps no pointer after it returns. A refusal is reported
        // through the return value, not through undefined behaviour.
        let ok = unsafe { VirtualLock(buf.as_ptr().cast(), buf.len()) };
        if ok != 0 {
            Ok(())
        } else {
            Err(last_os_error())
        }
    }

    pub(super) fn unlock(buf: &[u8]) -> Result<(), Reason> {
        // SAFETY: as in `lock`: a live, non-empty slice, valid for the whole call. VirtualUnlock
        // only removes the pinning of the pages of the range; for pages that are not pinned it
        // fails with ERROR_NOT_LOCKED and changes nothing.
        let ok = unsafe { VirtualUnlock(buf.as_ptr().cast(), buf.len()) };
        if ok != 0 {
            Ok(())
        } else {
            Err(last_os_error())
        }
    }
}

#[cfg(unix)]
mod sys {
    use super::{Reason, last_os_error};

    /// The page size (`sysconf(_SC_PAGESIZE)`), or `None` if it is not a power of two.
    fn page_size() -> Option<usize> {
        // SAFETY: `sysconf` takes an integer name, has no pointer arguments and no preconditions;
        // `_SC_PAGESIZE` is a valid name on every Unix supported by `libc`.
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(ps).ok().filter(|p| p.is_power_of_two())
    }

    /// The page-aligned range `[start, start + len)` that covers `buf` (POSIX allows `mlock` to
    /// require a page-aligned address). Every page of the range holds at least one byte of `buf`,
    /// so the whole range is mapped memory of this process.
    fn page_range(buf: &[u8]) -> (*const libc::c_void, usize) {
        let addr = buf.as_ptr() as usize;
        let Some(ps) = page_size() else {
            return (buf.as_ptr().cast(), buf.len());
        };
        let start = addr & !(ps - 1);
        // `addr + len` does not overflow: the slice is one allocation inside the address space.
        let end = addr + buf.len();
        let len = match (end - start).checked_add(ps - 1) {
            Some(v) => v & !(ps - 1),
            None => end - start,
        };
        // The aligned pointer is derived from `buf`'s pointer (provenance kept); it is only passed
        // to the OS, never dereferenced.
        (buf.as_ptr().wrapping_sub(addr - start).cast(), len)
    }

    pub(super) fn lock(buf: &[u8]) -> Result<(), Reason> {
        let (start, len) = page_range(buf);
        // SAFETY: `start .. start + len` is the page-rounded range of a live, non-empty slice
        // (checked by the caller): each page in it holds at least one byte of `buf`, so the range
        // is mapped and stays mapped for the whole call (the borrow outlives it). mlock only
        // changes page residency; it does not read or write the bytes and keeps no pointer.
        // A refusal (ENOMEM, EPERM, EAGAIN) is reported through the return value.
        let rc = unsafe { libc::mlock(start, len) };
        if rc == 0 {
            Ok(())
        } else {
            Err(last_os_error())
        }
    }

    pub(super) fn unlock(buf: &[u8]) -> Result<(), Reason> {
        let (start, len) = page_range(buf);
        // SAFETY: as in `lock`: the page-rounded range of a live, non-empty slice. munlock only
        // removes the pinning of the pages; it does not touch their contents.
        let rc = unsafe { libc::munlock(start, len) };
        if rc == 0 {
            Ok(())
        } else {
            Err(last_os_error())
        }
    }
}

#[cfg(not(any(windows, unix)))]
mod sys {
    use super::Reason;

    pub(super) fn lock(_buf: &[u8]) -> Result<(), Reason> {
        Err(Reason::Unsupported)
    }

    pub(super) fn unlock(_buf: &[u8]) -> Result<(), Reason> {
        Err(Reason::Unsupported)
    }
}
