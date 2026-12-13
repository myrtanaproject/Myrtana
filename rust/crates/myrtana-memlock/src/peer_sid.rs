//! The Windows named pipe of the local channel and the SID of its peer (task 236, step 7.3):
//! the Win32 part of `local_ipc_win.py`. `myrtana-ipc` has no `unsafe`; it calls these safe
//! functions and does the rest (frames, SID lists, roles) itself.
//!
//!   - [`create_pipe`] — `CreateNamedPipeW` with a protected DACL (`D:P`) of one ACE per allowed
//!     SID (full access), `PIPE_REJECT_REMOTE_CLIENTS`, byte mode, blocking; the first instance
//!     with `FILE_FLAG_FIRST_PIPE_INSTANCE` (a taken name is an error, not a join); the handle is
//!     not inherited. The pipe end is returned as a [`File`] (reads and writes are
//!     `ReadFile` / `WriteFile` of the standard library; the handle is closed on drop).
//!   - [`connect_pipe`] / [`disconnect_pipe`] — `ConnectNamedPipe` (`ERROR_PIPE_CONNECTED` is a
//!     success) / `DisconnectNamedPipe`.
//!   - [`pipe_client_sid`] — the SID of the client of a connected server end, by impersonation
//!     (`ImpersonateNamedPipeClient`, the thread token, `RevertToSelf` always; if the revert
//!     fails the process exits with code 70 at once, as `os._exit(70)` of the reference).
//!   - [`pipe_server_pid`] / [`process_user_sid`] — the server process of a client end
//!     (`GetNamedPipeServerProcessId`) and the account of a process (its token).
//!   - [`current_user_sid`] — the account of this process.
//!   - [`wait_pipe`] — `WaitNamedPipeW`.
//!   - [`current_thread_id`] / [`cancel_thread_io`] — unblocking a `ReadFile` waiting in another
//!     thread (`CancelSynchronousIo`), the `abort` of the idle watchdog (pre-audit L9).
//!
//! SIDs are returned as strings `S-1-…` (`ConvertSidToStringSidW`). Errors are `io::Error`
//! with the OS code only: no pipe name, no path and no SID in any message.

use std::fs::File;
use std::io;

/// The SID of the account of the current process (`local_ipc_win.current_user_sid`).
pub fn current_user_sid() -> io::Result<String> {
    sys::current_user_sid()
}

/// Creates one instance of the pipe `path` (`\\.\pipe\<name>`) with a protected DACL that
/// grants full access to each SID of `sids` (at least one; each of the form `S-1-…`, digits and
/// dashes only). `first`: `FILE_FLAG_FIRST_PIPE_INSTANCE`.
pub fn create_pipe(path: &str, first: bool, sids: &[&str]) -> io::Result<File> {
    sys::create_pipe(path, first, sids)
}

/// Waits for a client on a server end (`ConnectNamedPipe`, blocking).
pub fn connect_pipe(pipe: &File) -> io::Result<()> {
    sys::connect_pipe(pipe)
}

/// Disconnects the client of a server end (`DisconnectNamedPipe`); the handle stays open.
pub fn disconnect_pipe(pipe: &File) -> io::Result<()> {
    sys::disconnect_pipe(pipe)
}

/// The SID of the client of a connected server end (impersonation; see the module docs).
pub fn pipe_client_sid(pipe: &File) -> io::Result<String> {
    sys::pipe_client_sid(pipe)
}

/// The process identifier of the server of a client end (`GetNamedPipeServerProcessId`).
pub fn pipe_server_pid(pipe: &File) -> io::Result<u32> {
    sys::pipe_server_pid(pipe)
}

/// The SID of the account that owns the process `pid` (its token, `TOKEN_QUERY`).
pub fn process_user_sid(pid: u32) -> io::Result<String> {
    sys::process_user_sid(pid)
}

/// `WaitNamedPipeW(path, timeout_ms)`: `true` if an instance became available in time.
pub fn wait_pipe(path: &str, timeout_ms: u32) -> bool {
    sys::wait_pipe(path, timeout_ms)
}

/// The identifier of the calling thread (`GetCurrentThreadId`).
pub fn current_thread_id() -> u32 {
    sys::current_thread_id()
}

/// Cancels the synchronous I/O the thread `thread_id` of this process is blocked in
/// (`OpenThread(THREAD_TERMINATE)` + `CancelSynchronousIo`). `false` if the thread could not be
/// opened or had no I/O to cancel.
pub fn cancel_thread_io(thread_id: u32) -> bool {
    sys::cancel_thread_io(thread_id)
}

/// `true` if `sid` has the form `S-1-<digits>(-<digits>)*` (the `_SID_RE` of `local_ipc.py`).
pub fn is_sid_string(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    rest.split('-')
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(windows)]
mod sys {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::mem::size_of;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
        LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, PSECURITY_DESCRIPTOR, RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::IO::CancelSynchronousIo;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeServerProcessId,
        ImpersonateNamedPipeClient, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, GetCurrentThreadId, OpenProcess, OpenProcessToken,
        OpenThread, OpenThreadToken, PROCESS_QUERY_LIMITED_INFORMATION, THREAD_TERMINATE,
    };

    use super::is_sid_string;

    /// `BUF_SIZE` of `local_ipc_win.py`: the in and out buffer sizes of an instance.
    const BUF_SIZE: u32 = 65536;
    /// The exit code of the process when `RevertToSelf` fails (`os._exit(70)`).
    const EXIT_REVERT_FAILED: i32 = 70;

    /// A NUL-terminated UTF-16 string; a NUL inside is refused.
    fn to_wide(s: &str) -> io::Result<Vec<u16>> {
        let mut wide: Vec<u16> = s.encode_utf16().collect();
        if wide.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "string contains a NUL character",
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    /// A handle closed with `CloseHandle` (tokens, processes, threads).
    struct Handle(HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid handle opened by this module and owned only by `self`;
            // it is closed exactly once (here).
            unsafe { CloseHandle(self.0) };
        }
    }

    /// Memory returned by Win32 that is freed with `LocalFree`.
    struct LocalMem(*mut c_void);

    impl Drop for LocalMem {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by ConvertSidToStringSidW /
                // ConvertStringSecurityDescriptorToSecurityDescriptorW, whose documentation
                // requires LocalFree; it is freed exactly once and nothing points into it after.
                unsafe { LocalFree(self.0) };
            }
        }
    }

    fn raw(pipe: &File) -> HANDLE {
        pipe.as_raw_handle()
    }

    /// The user SID of a token opened with `TOKEN_QUERY`, as a string.
    fn token_user_sid(token: &Handle) -> io::Result<String> {
        let mut needed: u32 = 0;
        // SAFETY: size query: a null buffer of length 0 is allowed; `&mut needed` is a valid out
        // pointer; `token.0` is a token handle opened with TOKEN_QUERY.
        let ok = unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut needed) };
        if ok == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
                return Err(e);
            }
        }
        if (needed as usize) < size_of::<TOKEN_USER>() {
            return Err(io::Error::other("unexpected token information size"));
        }
        // `u64` elements: 8-byte alignment, enough for TOKEN_USER.
        let mut buf = vec![0u64; (needed as usize).div_ceil(size_of::<u64>())];
        let len = u32::try_from(buf.len() * size_of::<u64>())
            .map_err(|_| io::Error::other("token information too large"))?;
        // SAFETY: `buf` is writable for `len` bytes (>= `needed`) and 8-byte aligned; `&mut
        // needed` is a valid out pointer; the token is valid for the call.
        let ok = unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                buf.as_mut_ptr().cast(),
                len,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `buf` holds a TOKEN_USER written by GetTokenInformation (at least
        // `size_of::<TOKEN_USER>()` bytes, checked above), 8-byte aligned.
        let tu = unsafe { buf.as_ptr().cast::<TOKEN_USER>().read() };
        let mut out: *mut u16 = null_mut();
        // SAFETY: `tu.User.Sid` points into `buf` (alive for the call) and is the valid SID
        // written by the OS; `&mut out` is a valid out pointer, freed below with LocalFree.
        let ok = unsafe { ConvertSidToStringSidW(tu.User.Sid, &mut out) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let mem = LocalMem(out.cast());
        let mut n = 0usize;
        // The string is NUL-terminated (ConvertSidToStringSidW); a SID string is short.
        loop {
            // SAFETY: `out` points to a NUL-terminated UTF-16 string owned by `mem` (alive);
            // index `n` is at most the index of its terminating NUL (the loop stops there).
            let c = unsafe { out.wrapping_add(n).read() };
            if c == 0 {
                break;
            }
            n += 1;
        }
        // SAFETY: `out .. out + n` are the `n` initialised UTF-16 units read above, inside the
        // allocation owned by `mem`, which outlives the slice (dropped at the end of scope).
        let units = unsafe { std::slice::from_raw_parts(out, n) };
        let sid = String::from_utf16(units).map_err(|_| io::Error::other("invalid SID string"))?;
        drop(mem);
        Ok(sid)
    }

    pub(super) fn current_user_sid() -> io::Result<String> {
        // SAFETY: no arguments, no preconditions; a pseudo handle that needs no closing.
        let process = unsafe { GetCurrentProcess() };
        let mut token: HANDLE = null_mut();
        // SAFETY: `process` is the current-process pseudo handle; `&mut token` is a valid out
        // pointer for the call.
        let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        token_user_sid(&Handle(token))
    }

    pub(super) fn create_pipe(path: &str, first: bool, sids: &[&str]) -> io::Result<File> {
        if sids.is_empty() || !sids.iter().all(|s| is_sid_string(s)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid list of allowed SIDs",
            ));
        }
        // Only `S-1-<digits>-…` values get into the SDDL string (checked above).
        let mut sddl = String::from("D:P");
        for s in sids {
            sddl.push_str("(A;;GA;;;");
            sddl.push_str(s);
            sddl.push(')');
        }
        let wide_sddl = to_wide(&sddl)?;
        let wide_path = to_wide(path)?;
        let mut psd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `wide_sddl` is a NUL-terminated UTF-16 string alive for the call; `&mut psd` is
        // a valid out pointer (freed with LocalFree by `sd`); the size out pointer may be null.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut psd,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let sd = LocalMem(psd);
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        let mode = PIPE_ACCESS_DUPLEX
            | if first {
                FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                0
            };
        let pipe_mode =
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        // SAFETY: `wide_path` is a NUL-terminated UTF-16 string alive for the call; `sa` is a
        // valid SECURITY_ATTRIBUTES whose descriptor (`sd`) is alive until after the call.
        let h = unsafe {
            CreateNamedPipeW(
                wide_path.as_ptr(),
                mode,
                pipe_mode,
                PIPE_UNLIMITED_INSTANCES,
                BUF_SIZE,
                BUF_SIZE,
                0,
                &sa,
            )
        };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        drop(sd);
        // SAFETY: `h` is a valid pipe handle just returned by CreateNamedPipeW and owned by
        // nobody else; the OwnedHandle (then the File) closes it exactly once.
        let owned = unsafe { OwnedHandle::from_raw_handle(h) };
        Ok(File::from(owned))
    }

    pub(super) fn connect_pipe(pipe: &File) -> io::Result<()> {
        // SAFETY: `pipe` is a live server end of a named pipe (the borrow outlives the call);
        // synchronous mode: no OVERLAPPED (null).
        let ok = unsafe { ConnectNamedPipe(raw(pipe), null_mut()) };
        if ok != 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) {
            return Ok(());
        }
        Err(e)
    }

    pub(super) fn disconnect_pipe(pipe: &File) -> io::Result<()> {
        // SAFETY: `pipe` is a live server end of a named pipe (the borrow outlives the call).
        let ok = unsafe { DisconnectNamedPipe(raw(pipe)) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Reverts the impersonation of the calling thread on drop; the process exits if it fails.
    struct Revert;

    impl Drop for Revert {
        fn drop(&mut self) {
            // SAFETY: no arguments; it ends the impersonation of the calling thread.
            let ok = unsafe { RevertToSelf() };
            if ok == 0 {
                // The thread keeps the client's rights: continuing is not allowed in any form.
                std::process::exit(EXIT_REVERT_FAILED);
            }
        }
    }

    pub(super) fn pipe_client_sid(pipe: &File) -> io::Result<String> {
        // SAFETY: `pipe` is a live, connected server end of a named pipe.
        let ok = unsafe { ImpersonateNamedPipeClient(raw(pipe)) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let _revert = Revert;
        // SAFETY: no arguments; a pseudo handle of the calling thread that needs no closing.
        let thread = unsafe { GetCurrentThread() };
        let mut token: HANDLE = null_mut();
        // SAFETY: `thread` is the current-thread pseudo handle (now impersonating); `&mut token`
        // is a valid out pointer. OpenAsSelf = FALSE, as the reference.
        let ok = unsafe { OpenThreadToken(thread, TOKEN_QUERY, 0, &mut token) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        token_user_sid(&Handle(token))
    }

    pub(super) fn pipe_server_pid(pipe: &File) -> io::Result<u32> {
        let mut pid: u32 = 0;
        // SAFETY: `pipe` is a live client end of a named pipe; `&mut pid` is a valid out pointer.
        let ok = unsafe { GetNamedPipeServerProcessId(raw(pipe), &mut pid) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(pid)
    }

    pub(super) fn process_user_sid(pid: u32) -> io::Result<String> {
        // SAFETY: plain integer arguments; the returned handle (if any) is owned by `Handle`.
        let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if proc_handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let proc_handle = Handle(proc_handle);
        let mut token: HANDLE = null_mut();
        // SAFETY: `proc_handle.0` is a valid process handle with
        // PROCESS_QUERY_LIMITED_INFORMATION; `&mut token` is a valid out pointer.
        let ok = unsafe { OpenProcessToken(proc_handle.0, TOKEN_QUERY, &mut token) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        token_user_sid(&Handle(token))
    }

    pub(super) fn wait_pipe(path: &str, timeout_ms: u32) -> bool {
        let Ok(wide) = to_wide(path) else {
            return false;
        };
        // SAFETY: `wide` is a NUL-terminated UTF-16 string alive for the call.
        let ok = unsafe { WaitNamedPipeW(wide.as_ptr(), timeout_ms) };
        ok != 0
    }

    pub(super) fn current_thread_id() -> u32 {
        // SAFETY: no arguments, no preconditions.
        unsafe { GetCurrentThreadId() }
    }

    pub(super) fn cancel_thread_io(thread_id: u32) -> bool {
        // SAFETY: plain integer arguments; the returned handle (if any) is owned by `Handle`.
        let th = unsafe { OpenThread(THREAD_TERMINATE, 0, thread_id) };
        if th.is_null() {
            return false;
        }
        let th = Handle(th);
        // SAFETY: `th.0` is a valid thread handle opened with THREAD_TERMINATE, the right
        // CancelSynchronousIo requires; it is closed by `th` after the call.
        let ok = unsafe { CancelSynchronousIo(th.0) };
        ok != 0
    }
}

#[cfg(not(windows))]
mod sys {
    use std::fs::File;
    use std::io;

    fn unsupported() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "named pipes are supported only on Windows",
        )
    }

    pub(super) fn current_user_sid() -> io::Result<String> {
        Err(unsupported())
    }

    pub(super) fn create_pipe(_path: &str, _first: bool, _sids: &[&str]) -> io::Result<File> {
        Err(unsupported())
    }

    pub(super) fn connect_pipe(_pipe: &File) -> io::Result<()> {
        Err(unsupported())
    }

    pub(super) fn disconnect_pipe(_pipe: &File) -> io::Result<()> {
        Err(unsupported())
    }

    pub(super) fn pipe_client_sid(_pipe: &File) -> io::Result<String> {
        Err(unsupported())
    }

    pub(super) fn pipe_server_pid(_pipe: &File) -> io::Result<u32> {
        Err(unsupported())
    }

    pub(super) fn process_user_sid(_pid: u32) -> io::Result<String> {
        Err(unsupported())
    }

    pub(super) fn wait_pipe(_path: &str, _timeout_ms: u32) -> bool {
        false
    }

    pub(super) fn current_thread_id() -> u32 {
        0
    }

    pub(super) fn cancel_thread_io(_thread_id: u32) -> bool {
        false
    }
}
