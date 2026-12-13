//! Access rights of a new file: only the current user (task 215, step 4.6).
//!
//! [`restrict_to_current_user`] is called by `myrtana-store` on the temporary file of a new
//! `keys.sqlite`, before any key material is written to it (owner's decision, task 215):
//!   - Windows: the DACL is replaced by one ACE "the current user (SID of the process token),
//!     `FILE_ALL_ACCESS`, no inheritance" and protected (`SE_DACL_PROTECTED`: the ACEs of the
//!     parent directory are not inherited);
//!   - Unix: mode `0600` (`std::os::unix::fs::PermissionsExt`, no `unsafe`);
//!   - any other platform: `ErrorKind::Unsupported` (the caller refuses to create the file).
//!
//! [`is_restricted_to_current_user`] reads the rights back (it does not trust the fact of the
//! call): Windows: `GetNamedSecurityInfoW`, exactly one ACE, `ACCESS_ALLOWED`, full access, its
//! SID equal to the SID of the current user, the DACL protected; Unix: `mode & 0o777 == 0o600`.
//!
//! Errors are `io::Error` with the OS code only: no path and no SID in any message.
//!
//! The Windows API calls live here because this is the only workspace crate with `unsafe`
//! (`myrtana-store` has none, `myrtana-crypto` is `forbid(unsafe_code)`).

use std::io;
use std::path::Path;

/// Restricts the access to `path` to the current user. See the module documentation.
///
/// The file must exist. On error the rights of the file are unspecified (the caller removes it).
pub fn restrict_to_current_user(path: &Path) -> io::Result<()> {
    sys::restrict(path)
}

/// `true` if the rights of `path` are exactly those set by [`restrict_to_current_user`].
pub fn is_restricted_to_current_user(path: &Path) -> io::Result<bool> {
    sys::is_restricted(path)
}

#[cfg(windows)]
mod sys {
    use std::ffi::c_void;
    use std::io;
    use std::mem::{offset_of, size_of};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE, LocalFree, WIN32_ERROR,
    };
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, SET_ACCESS,
        SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetLengthSid,
        GetSecurityDescriptorControl, GetTokenInformation, IsValidSid, NO_INHERITANCE,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
        TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// `ACCESS_ALLOWED_ACE_TYPE` (winnt.h; `Win32_System_SystemServices` in `windows-sys`, a
    /// feature not pulled in for one constant).
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

    fn win32_error(code: WIN32_ERROR) -> io::Error {
        // WIN32_ERROR codes are below 2^31 (winerror.h); a wrap would only change the number.
        io::Error::from_raw_os_error(code as i32)
    }

    /// The path as a NUL-terminated UTF-16 string.
    fn to_wide(path: &Path) -> io::Result<Vec<u16>> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains a NUL character",
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    /// Memory returned by Win32 that the caller frees with `LocalFree` (the ACL of
    /// `SetEntriesInAclW`, the security descriptor of `GetNamedSecurityInfoW`).
    struct LocalMem(*mut c_void);

    impl Drop for LocalMem {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `SetEntriesInAclW` / `GetNamedSecurityInfoW`,
                // whose documentation requires `LocalFree`; it is freed exactly once (here) and
                // no pointer into it outlives `self` (the borrows end before the drop).
                unsafe { LocalFree(self.0) };
            }
        }
    }

    /// A handle closed with `CloseHandle`.
    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid token handle opened by `OpenProcessToken` and owned
            // only by `self`; it is closed exactly once.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// The `TOKEN_USER` of the process token; the SID points into `buf`.
    struct CurrentUser {
        /// `u64` elements: the buffer is 8-byte aligned, enough for `TOKEN_USER`.
        buf: Vec<u64>,
    }

    impl CurrentUser {
        fn query() -> io::Result<Self> {
            // SAFETY: `GetCurrentProcess` has no arguments and no preconditions; it returns a
            // pseudo handle that needs no closing.
            let process = unsafe { GetCurrentProcess() };
            let mut token: HANDLE = null_mut();
            // SAFETY: `process` is the current-process pseudo handle; `&mut token` is a valid
            // out pointer for the duration of the call.
            let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            let token = OwnedHandle(token);

            let mut needed: u32 = 0;
            // SAFETY: size query: a null buffer of length 0 is allowed; `&mut needed` is a valid
            // out pointer. The call is expected to fail with ERROR_INSUFFICIENT_BUFFER.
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
            let mut buf = vec![0u64; (needed as usize).div_ceil(size_of::<u64>())];
            let len = u32::try_from(buf.len() * size_of::<u64>())
                .map_err(|_| io::Error::other("token information too large"))?;
            // SAFETY: `buf` is writable for `len` bytes (>= `needed`) and 8-byte aligned;
            // `&mut needed` is a valid out pointer; `token.0` is a token opened with TOKEN_QUERY.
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
            Ok(Self { buf })
        }

        /// The user SID; valid while `self` lives.
        fn sid(&self) -> PSID {
            // SAFETY: `buf` holds a `TOKEN_USER` written by `GetTokenInformation` (at least
            // `size_of::<TOKEN_USER>()` bytes, checked in `query`), aligned to 8 bytes.
            let tu = unsafe { self.buf.as_ptr().cast::<TOKEN_USER>().read() };
            tu.User.Sid
        }
    }

    pub(super) fn restrict(path: &Path) -> io::Result<()> {
        let wide = to_wide(path)?;
        let user = CurrentUser::query()?;
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_ALL_ACCESS,
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                // TRUSTEE_IS_SID: `ptstrName` carries the PSID (TRUSTEE_W documentation).
                ptstrName: user.sid().cast(),
            },
        };
        let mut acl: *mut ACL = null_mut();
        // SAFETY: one valid `EXPLICIT_ACCESS_W` whose SID lives in `user` (alive for the call);
        // no old ACL (null: the new ACL holds only this entry); `&mut acl` is a valid out pointer.
        let rc = unsafe { SetEntriesInAclW(1, &entry, null(), &mut acl) };
        if rc != ERROR_SUCCESS {
            return Err(win32_error(rc));
        }
        let acl = LocalMem(acl.cast());
        // SAFETY: `wide` is a NUL-terminated UTF-16 path alive for the call; owner, group and
        // SACL are not set (null, not in `securityinfo`); `acl.0` is the valid ACL built above,
        // alive until `acl` drops after the call.
        let rc = unsafe {
            SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                acl.0.cast::<ACL>(),
                null(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(win32_error(rc));
        }
        Ok(())
    }

    pub(super) fn is_restricted(path: &Path) -> io::Result<bool> {
        let wide = to_wide(path)?;
        let user = CurrentUser::query()?;
        let mut dacl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `wide` is a NUL-terminated UTF-16 path alive for the call; only the DACL is
        // requested, so owner/group/SACL out pointers may be null; `&mut dacl` and `&mut sd` are
        // valid out pointers. `dacl` points into `sd`, freed with LocalFree below.
        let rc = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(win32_error(rc));
        }
        let sd = LocalMem(sd);

        let mut control: u16 = 0;
        let mut revision: u32 = 0;
        // SAFETY: `sd.0` is the valid security descriptor returned above (alive until `sd`
        // drops); both out pointers are valid locals.
        let ok = unsafe { GetSecurityDescriptorControl(sd.0, &mut control, &mut revision) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if control & SE_DACL_PROTECTED == 0 {
            return Ok(false);
        }
        // A null DACL grants everyone full access.
        if dacl.is_null() {
            return Ok(false);
        }

        let mut info = ACL_SIZE_INFORMATION::default();
        // SAFETY: `dacl` is a valid ACL inside `sd` (alive); `info` is writable for exactly
        // `size_of::<ACL_SIZE_INFORMATION>()` bytes, the size required by AclSizeInformation.
        let ok = unsafe {
            GetAclInformation(
                dacl,
                (&raw mut info).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.AceCount != 1 {
            return Ok(false);
        }

        let mut ace: *mut c_void = null_mut();
        // SAFETY: `dacl` is a valid ACL with one ACE (index 0 exists); `&mut ace` is a valid out
        // pointer. The ACE pointer points into `sd`, alive until the end of this function.
        let ok = unsafe { GetAce(dacl, 0, &mut ace) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: every ACE starts with an ACE_HEADER (4 bytes) inside the ACL; read unaligned
        // so no alignment is assumed.
        let header = unsafe { ace.cast::<ACE_HEADER>().read_unaligned() };
        if header.AceType != ACCESS_ALLOWED_ACE_TYPE {
            return Ok(false);
        }
        let sid_offset = offset_of!(ACCESS_ALLOWED_ACE, SidStart);
        if usize::from(header.AceSize) < sid_offset + 8 {
            // Smaller than the header + mask + the minimal SID (8 bytes): malformed.
            return Ok(false);
        }
        // An ACCESS_ALLOWED ACE of `AceSize` >= offset(SidStart) + 8 bytes holds the header and
        // the 4-byte mask at `offset_of!(ACCESS_ALLOWED_ACE, Mask)`; it is read unaligned.
        let mask_ptr = ace
            .cast::<u8>()
            .wrapping_add(offset_of!(ACCESS_ALLOWED_ACE, Mask))
            .cast::<u32>();
        // SAFETY: see above: `mask_ptr` points to 4 readable bytes inside the ACE.
        let mask = unsafe { mask_ptr.read_unaligned() };
        if mask & FILE_ALL_ACCESS != FILE_ALL_ACCESS {
            return Ok(false);
        }
        // Pointer arithmetic only (no dereference): the SID starts at `SidStart`.
        let ace_sid: PSID = ace.cast::<u8>().wrapping_add(sid_offset).cast();
        // SAFETY: `ace_sid` points inside the ACE (checked above: at least 8 bytes remain);
        // IsValidSid only reads the SID header and sub-authorities of a SID written by the OS.
        let valid = unsafe { IsValidSid(ace_sid) };
        if valid == 0 {
            return Ok(false);
        }
        // SAFETY: `ace_sid` is a valid SID (checked above) inside the live `sd`.
        let sid_len = unsafe { GetLengthSid(ace_sid) } as usize;
        if sid_offset + sid_len > usize::from(header.AceSize) {
            return Ok(false);
        }
        // SAFETY: both SIDs are valid: `ace_sid` (checked, inside the ACE) and the token user SID
        // (inside `user`, alive); EqualSid only reads them.
        let equal = unsafe { EqualSid(ace_sid, user.sid()) };
        Ok(equal != 0)
    }
}

#[cfg(unix)]
mod sys {
    use std::fs;
    use std::io;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    pub(super) fn restrict(path: &Path) -> io::Result<()> {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
    }

    pub(super) fn is_restricted(path: &Path) -> io::Result<bool> {
        Ok(fs::metadata(path)?.permissions().mode() & 0o777 == 0o600)
    }
}

#[cfg(not(any(windows, unix)))]
mod sys {
    use std::io;
    use std::path::Path;

    pub(super) fn restrict(_path: &Path) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "restricting file access is not supported on this platform",
        ))
    }

    pub(super) fn is_restricted(_path: &Path) -> io::Result<bool> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "restricting file access is not supported on this platform",
        ))
    }
}
