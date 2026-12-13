//! The volumes of Windows for the list of nodes (task 219, step 4.9).
//!
//! The Python reference is the volume part of `node_list.py` (format 2, `myrtana_pub\crypto\v2`):
//! `logical_drive_roots` (`GetLogicalDrives`), `drive_type` (`GetDriveTypeW`), `removable_roots`
//! (the roots whose type is `DRIVE_REMOVABLE`), `volume_serial` (`GetVolumeInformationW`, the
//! serial number as `XXXX-XXXX`) and `_NoDiskPrompt` (`SetThreadErrorMode(SEM_FAILCRITICALERRORS)`:
//! no system window "insert the disk" when an empty card reader is accessed).
//!
//! Not Windows: as Python (`_kernel32()` is `None` there) nothing is enumerated —
//! [`logical_drive_roots`] and [`removable_roots`] are empty, [`drive_type`] is
//! [`DRIVE_UNKNOWN`], [`volume_serial`] is `None`, [`NoDiskPrompt`] does nothing. Python does not
//! look at POSIX mount points either.
//!
//! No root, path or serial number is printed or logged.

use std::marker::PhantomData;

/// `GetDriveTypeW`: the type cannot be determined (`node_list.DRIVE_UNKNOWN`).
pub const DRIVE_UNKNOWN: u32 = 0;
/// `GetDriveTypeW`: the root path is invalid (`node_list.DRIVE_NO_ROOT_DIR`).
pub const DRIVE_NO_ROOT_DIR: u32 = 1;
/// `GetDriveTypeW`: a removable drive — a flash drive, a card (`node_list.DRIVE_REMOVABLE`).
pub const DRIVE_REMOVABLE: u32 = 2;
/// `GetDriveTypeW`: a fixed drive (`node_list.DRIVE_FIXED`).
pub const DRIVE_FIXED: u32 = 3;
/// `node_list.SEM_FAILCRITICALERRORS`.
pub const SEM_FAILCRITICALERRORS: u32 = 0x0001;

/// `node_list.logical_drive_roots`: the roots `A:\` … `Z:\` of the drives present in the system
/// (`GetLogicalDrives`), in letter order. Not Windows or a failure (mask 0) — empty.
pub fn logical_drive_roots() -> Vec<String> {
    let mask = sys::logical_drives();
    (0..26u8)
        .filter(|i| mask & (1u32 << i) != 0)
        .map(|i| format!("{}:\\", char::from(b'A' + i)))
        .collect()
}

/// `node_list.drive_type`: `GetDriveTypeW(root)`. An empty root, a root with a NUL character, not
/// Windows — [`DRIVE_UNKNOWN`].
pub fn drive_type(root: &str) -> u32 {
    if root.is_empty() || root.contains('\0') {
        return DRIVE_UNKNOWN;
    }
    sys::drive_type(root)
}

/// `node_list.removable_roots()` with the default arguments: the roots of
/// [`logical_drive_roots`] whose [`drive_type`] is [`DRIVE_REMOVABLE`].
pub fn removable_roots() -> Vec<String> {
    logical_drive_roots()
        .into_iter()
        .filter(|r| drive_type(r) == DRIVE_REMOVABLE)
        .collect()
}

/// `node_list.volume_serial`: the serial number of the volume of `root` as `XXXX-XXXX` (upper-case
/// hex) from `GetVolumeInformationW`, called under [`NoDiskPrompt`]. A failure, an empty root, a
/// root with a NUL character, not Windows — `None`.
pub fn volume_serial(root: &str) -> Option<String> {
    if root.is_empty() || root.contains('\0') {
        return None;
    }
    let _guard = NoDiskPrompt::new();
    let v = sys::volume_serial(root)?;
    Some(format!("{:04X}-{:04X}", v >> 16, v & 0xFFFF))
}

/// `node_list._NoDiskPrompt`: while the value lives, the thread error mode has
/// [`SEM_FAILCRITICALERRORS`] (no system window "insert the disk"); the previous mode is restored
/// on drop. If `SetThreadErrorMode` fails, nothing is restored (as Python). The thread error mode
/// belongs to the thread: the type is `!Send`. Not Windows — does nothing.
#[must_use = "the previous error mode is restored as soon as the guard is dropped"]
pub struct NoDiskPrompt {
    old: Option<u32>,
    _thread_bound: PhantomData<*const ()>,
}

impl NoDiskPrompt {
    /// Sets [`SEM_FAILCRITICALERRORS`] for the current thread.
    pub fn new() -> Self {
        Self {
            old: sys::set_thread_error_mode(SEM_FAILCRITICALERRORS),
            _thread_bound: PhantomData,
        }
    }
}

impl Default for NoDiskPrompt {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for NoDiskPrompt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoDiskPrompt").finish_non_exhaustive()
    }
}

impl Drop for NoDiskPrompt {
    fn drop(&mut self) {
        if let Some(old) = self.old {
            sys::restore_thread_error_mode(old);
        }
    }
}

#[cfg(windows)]
mod sys {
    use std::ptr::null_mut;

    use windows_sys::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::SetThreadErrorMode;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(super) fn logical_drives() -> u32 {
        // SAFETY: no arguments; the function only returns a bit mask (0 on a failure).
        unsafe { GetLogicalDrives() }
    }

    pub(super) fn drive_type(root: &str) -> u32 {
        let w = wide(root);
        // SAFETY: `w` is a NUL-terminated UTF-16 string (the caller rejected interior NULs) that
        // lives for the whole call; the function keeps no pointer to it.
        unsafe { GetDriveTypeW(w.as_ptr()) }
    }

    pub(super) fn volume_serial(root: &str) -> Option<u32> {
        let w = wide(root);
        let mut serial: u32 = 0;
        // SAFETY: `w` is a NUL-terminated UTF-16 string living for the call; `serial` is a valid
        // writable `u32`; the volume name and file system name buffers are NULL with size 0 and
        // the other out-pointers are NULL, which the API allows (as the Python call).
        let ok = unsafe {
            GetVolumeInformationW(
                w.as_ptr(),
                null_mut(),
                0,
                &mut serial,
                null_mut(),
                null_mut(),
                null_mut(),
                0,
            )
        };
        if ok == 0 { None } else { Some(serial) }
    }

    pub(super) fn set_thread_error_mode(mode: u32) -> Option<u32> {
        let mut old: u32 = 0;
        // SAFETY: `old` is a valid writable `u32` for the old mode; the call changes only the
        // error mode of the current thread.
        let ok = unsafe { SetThreadErrorMode(mode, &mut old) };
        if ok == 0 { None } else { Some(old) }
    }

    pub(super) fn restore_thread_error_mode(old: u32) {
        // SAFETY: the old-mode pointer is NULL, which the API allows; only the error mode of the
        // current thread changes (the guard is `!Send`, so this is the thread that set it).
        unsafe { SetThreadErrorMode(old, null_mut()) };
    }
}

#[cfg(not(windows))]
mod sys {
    pub(super) fn logical_drives() -> u32 {
        0
    }

    pub(super) fn drive_type(_root: &str) -> u32 {
        super::DRIVE_UNKNOWN
    }

    pub(super) fn volume_serial(_root: &str) -> Option<u32> {
        None
    }

    pub(super) fn set_thread_error_mode(_mode: u32) -> Option<u32> {
        None
    }

    pub(super) fn restore_thread_error_mode(_old: u32) {}
}
