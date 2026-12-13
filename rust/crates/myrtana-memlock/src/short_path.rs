//! The Windows 8.3 short name of a path (task 232, step 6.2): `tor_bridges._win_short_path`
//! (`GetShortPathNameW`).
//!
//! Tor on Windows opens files through the ANSI API, so a directory whose path has non-ASCII
//! characters (a Cyrillic user name in `%TEMP%`) is reached through the short name of the same
//! directory. The path must exist (`GetShortPathNameW` fails otherwise); a volume without 8.3 names
//! returns the long name unchanged, and the caller checks the result again.
//!
//! Not Windows: `Err(io::ErrorKind::Unsupported)` (Python returns `None` there).
//!
//! No path is printed or logged; the error carries only the OS error code.

use std::io;
use std::path::{Path, PathBuf};

/// `_win_short_path(path)`: the 8.3 short form of `p` (`GetShortPathNameW`). A path with a NUL
/// character is `InvalidInput`; a refusal of the OS (missing path, access denied) is the OS error
/// (`GetLastError`).
pub fn short_path(p: &Path) -> io::Result<PathBuf> {
    sys::short_path(p)
}

#[cfg(windows)]
mod sys {
    use std::ffi::OsString;
    use std::io;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};
    use std::ptr::null_mut;

    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;

    /// Retries when the required size grew between two calls (the path was renamed meanwhile).
    const ATTEMPTS: usize = 4;

    pub(super) fn short_path(p: &Path) -> io::Result<PathBuf> {
        let wide: Vec<u16> = p.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let mut w = wide;
        w.push(0);
        // SAFETY: `w` is a NUL-terminated UTF-16 string (interior NULs refused above) that lives
        // for the whole call; the output buffer is NULL with size 0, which the API allows: it then
        // only returns the required size (with the terminating NUL), or 0 on a failure.
        let mut need = unsafe { GetShortPathNameW(w.as_ptr(), null_mut(), 0) };
        for _ in 0..ATTEMPTS {
            if need == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut buf = vec![0u16; need as usize];
            // SAFETY: `w` as above; `buf` is a writable buffer of exactly `need` UTF-16 units that
            // lives for the whole call, and `need` is passed as its size, so the API writes at most
            // `need` units. The function keeps no pointer after it returns.
            let got = unsafe { GetShortPathNameW(w.as_ptr(), buf.as_mut_ptr(), need) };
            if got == 0 {
                return Err(io::Error::last_os_error());
            }
            if got < need {
                // success: `got` units without the terminating NUL
                buf.truncate(got as usize);
                return Ok(PathBuf::from(OsString::from_wide(&buf)));
            }
            // the buffer was too small: `got` is the new required size
            need = got;
        }
        Err(io::Error::from(io::ErrorKind::Interrupted))
    }
}

#[cfg(not(windows))]
mod sys {
    use std::io;
    use std::path::{Path, PathBuf};

    pub(super) fn short_path(_p: &Path) -> io::Result<PathBuf> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}
