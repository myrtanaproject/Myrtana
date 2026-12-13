//! One writer per profile (task 218, step 4.8): the lock of the profile folder that holds
//! `keys.sqlite`.
//!
//! The Python reference is `node_lock.py` (`acquire_folder` / `release`). The lock never waits:
//! a profile held by another process (or already by this process) is refused at once with
//! [`ProfileLockError::Busy`].
//!
//!   - Windows: a named kernel mutex [`mutex_name`] = `Local\Myrtana-folder-<hash>`, the name of
//!     `node_lock.folder_mutex_name`; `<hash>` ([`folder_hash`]) is the first 32 hex characters of
//!     SHA-256 of the absolute, lexically normalised, lower-case folder path (`node_lock.
//!     folder_hash`: `normpath(abspath(folder)).lower()`, UTF-8). `CreateMutexW(NULL, FALSE,
//!     name)`, then `WaitForSingleObject(handle, 0)`: `WAIT_OBJECT_0` or `WAIT_ABANDONED` (the
//!     previous owner died) — held; `WAIT_TIMEOUT` (or `WAIT_FAILED`) — refused, the handle is
//!     closed. Release: `ReleaseMutex` + `CloseHandle`. Nothing is written to the folder. A Windows
//!     mutex is recursive for its owning thread, so an in-process registry of the held names
//!     refuses a second lock of the same folder in this process (as `node_lock._held`). The mutex
//!     is owned by the thread that took it: [`ProfileLock`] is `!Send`, it is released on the
//!     thread that acquired it.
//!   - Unix: `flock(LOCK_EX | LOCK_NB)` through `std::fs::File::try_lock` (stable since Rust
//!     1.89; no `unsafe`) on the file [`LOCK_FILE_NAME`] in the folder, created if missing (mode
//!     0600) and never removed (removing a lock file races with a process that has just opened
//!     it). A `flock` belongs to the open file description: a second `open` + `flock` in the same
//!     process is refused too, and the folder is identified by the inode of the lock file (another
//!     path to the same folder is the same lock). `keys.sqlite` itself is not locked: SQLite holds
//!     POSIX advisory (`fcntl`) locks on it, and closing any other descriptor of that file would
//!     drop them.
//!   - Any other platform: [`ProfileLockError::Io`] with `ErrorKind::Unsupported`.
//!
//! When the process dies the OS releases both kinds of lock (the last handle of the mutex is
//! closed — the next `WaitForSingleObject` returns `WAIT_ABANDONED`; the descriptor with the
//! `flock` is closed), so a crash never leaves a stale lock.
//!
//! No path and no hash is printed or logged; errors carry the OS code only.

use std::io;
use std::marker::PhantomData;
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

/// `node_lock.FOLDER_MUTEX_PREFIX`.
pub const MUTEX_PREFIX: &str = "Local\\Myrtana-folder-";

/// Unix: the lock file in the profile folder (`flock`). Not used on Windows.
pub const LOCK_FILE_NAME: &str = "myrtana.lock";

/// Why the profile could not be locked.
#[derive(Debug)]
pub enum ProfileLockError {
    /// The profile is held by another process or already by this process.
    Busy,
    /// A system call failed (the mutex could not be created, the lock file could not be opened,
    /// the platform has no lock); the profile is not opened.
    Io(io::Error),
}

impl std::fmt::Display for ProfileLockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => f.write_str("the profile is already open in another window or process"),
            Self::Io(e) => write!(f, "the profile lock failed: {e}"),
        }
    }
}

impl std::error::Error for ProfileLockError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Busy => None,
            Self::Io(e) => Some(e),
        }
    }
}

/// A held profile lock; released on drop (on the thread that acquired it: the type is `!Send`).
#[must_use = "the profile is unlocked as soon as the lock is dropped"]
pub struct ProfileLock {
    held: sys::Held,
    /// `!Send` / `!Sync`: a Windows mutex is released only by the thread that owns it.
    _thread_bound: PhantomData<*const ()>,
}

impl std::fmt::Debug for ProfileLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileLock").finish_non_exhaustive()
    }
}

/// `node_lock.folder_hash`: the first 32 hex characters of SHA-256 of the UTF-8 of the absolute,
/// lexically normalised (`.` and `..` resolved without touching the file system, trailing
/// separators dropped), lower-case path of `folder`. Symbolic links, junctions, `subst` drives and
/// 8.3 names are not resolved (as Python). A path that is not valid Unicode is converted lossily.
/// Python's `folder.strip()` is not applied: the folder is the one that is actually opened.
pub fn folder_hash(folder: &Path) -> io::Result<String> {
    let norm = normalize(folder)?;
    let text = norm.to_string_lossy().to_lowercase();
    let digest = Sha256::digest(text.as_bytes());
    let mut hex = String::with_capacity(32);
    for b in &digest[..16] {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

/// `node_lock.folder_mutex_name`: [`MUTEX_PREFIX`] + [`folder_hash`]. Defined on every platform
/// (the name is used only on Windows).
pub fn mutex_name(folder: &Path) -> io::Result<String> {
    Ok(format!("{MUTEX_PREFIX}{}", folder_hash(folder)?))
}

/// Locks the profile `folder` for this process (see the module documentation). Never waits.
pub fn acquire(folder: &Path) -> Result<ProfileLock, ProfileLockError> {
    let held = sys::acquire(folder)?;
    Ok(ProfileLock {
        held,
        _thread_bound: PhantomData,
    })
}

impl Drop for ProfileLock {
    fn drop(&mut self) {
        sys::release(&mut self.held);
    }
}

/// `os.path.normpath(os.path.abspath(path))`: `std::path::absolute` (Windows:
/// `GetFullPathNameW`, as Python's `abspath`), then the components are rebuilt: `.` dropped, `..`
/// removes the previous normal component (never the root), separators become the platform one.
fn normalize(path: &Path) -> io::Result<PathBuf> {
    let abs = std::path::absolute(path)?;
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    Ok(out)
}

#[cfg(windows)]
mod sys {
    use std::collections::HashSet;
    use std::io;
    use std::path::Path;
    use std::ptr::null;
    use std::sync::{Mutex, MutexGuard};

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};

    use super::ProfileLockError;

    /// The mutex names held by this process (`node_lock._held`).
    static HELD: Mutex<Option<HashSet<String>>> = Mutex::new(None);

    fn registry() -> MutexGuard<'static, Option<HashSet<String>>> {
        // A panic while the guard was held cannot leave the set half-updated (single insert /
        // remove calls): the poison is ignored.
        HELD.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(super) struct Held {
        handle: HANDLE,
        name: String,
    }

    pub(super) fn acquire(folder: &Path) -> Result<Held, ProfileLockError> {
        let name = super::mutex_name(folder).map_err(ProfileLockError::Io)?;
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut held = registry();
        let set = held.get_or_insert_with(HashSet::new);
        if set.contains(&name) {
            return Err(ProfileLockError::Busy);
        }
        // SAFETY: `wide` is a NUL-terminated UTF-16 string that lives for the whole call; the
        // security attributes are NULL (the default ones), which the API allows. The function
        // returns a new handle or NULL; it keeps no pointer to `wide`.
        let handle = unsafe { CreateMutexW(null(), 0, wide.as_ptr()) };
        if handle.is_null() {
            return Err(ProfileLockError::Io(io::Error::last_os_error()));
        }
        // SAFETY: `handle` is the valid mutex handle just returned by `CreateMutexW` and owned
        // here; a zero timeout only tests the state, it never blocks.
        let rc = unsafe { WaitForSingleObject(handle, 0) };
        if rc == WAIT_OBJECT_0 || rc == WAIT_ABANDONED {
            set.insert(name.clone());
            return Ok(Held { handle, name });
        }
        // WAIT_TIMEOUT (held elsewhere) or WAIT_FAILED.
        // SAFETY: `handle` is valid, owned only here and closed exactly once (not stored).
        unsafe { CloseHandle(handle) };
        Err(ProfileLockError::Busy)
    }

    pub(super) fn release(held: &mut Held) {
        let mut reg = registry();
        // SAFETY: `held.handle` is the mutex handle owned by this `Held` and acquired by this
        // thread (`ProfileLock` is `!Send`); a failure (not the owner) is reported through the
        // return value and changes nothing.
        unsafe { ReleaseMutex(held.handle) };
        // SAFETY: the handle is valid, owned only by `held` and closed exactly once: `release`
        // runs once, from `Drop`.
        unsafe { CloseHandle(held.handle) };
        if let Some(set) = reg.as_mut() {
            set.remove(&held.name);
        }
    }
}

#[cfg(unix)]
mod sys {
    use std::fs::{File, OpenOptions, TryLockError};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;

    use super::{LOCK_FILE_NAME, ProfileLockError};

    pub(super) struct Held {
        /// The lock file with the `flock`; closing it releases the lock.
        file: File,
    }

    pub(super) fn acquire(folder: &Path) -> Result<Held, ProfileLockError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(folder.join(LOCK_FILE_NAME))
            .map_err(ProfileLockError::Io)?;
        match file.try_lock() {
            Ok(()) => Ok(Held { file }),
            Err(TryLockError::WouldBlock) => Err(ProfileLockError::Busy),
            Err(TryLockError::Error(e)) => Err(ProfileLockError::Io(e)),
        }
    }

    pub(super) fn release(held: &mut Held) {
        // Closing the descriptor (when `Held` is dropped right after) releases it too.
        let _ = held.file.unlock();
    }
}

#[cfg(not(any(windows, unix)))]
mod sys {
    use std::io;
    use std::path::Path;

    use super::ProfileLockError;

    pub(super) struct Held;

    pub(super) fn acquire(_folder: &Path) -> Result<Held, ProfileLockError> {
        Err(ProfileLockError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "no profile lock on this platform",
        )))
    }

    pub(super) fn release(_held: &mut Held) {}
}
