//! Task 247: a Win32 Job Object that kills its processes when its last handle is closed
//! (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
//!
//! `myrtana-tor` puts every tor.exe it starts into a [`KillOnCloseJob`] held next to the
//! `Child`. The job handle is owned by this process only (not inheritable, no name), so it is
//! closed when the owner drops the job **or** when this process ends in any way (normal exit,
//! `abort`, `TerminateProcess`, a crash): the OS closes the handles of a dead process, the job
//! loses its last handle and the OS terminates every process still in it. Processes created by
//! a process of the job belong to the job too (breakaway is not allowed by the limits set here),
//! so a helper started by tor (a pluggable transport) is ended with it.
//!
//! Calls: `CreateJobObjectW(NULL, NULL)`, `SetInformationJobObject(JobObjectExtendedLimitInformation)`
//! with only `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `AssignProcessToJobObject`, `CloseHandle`.
//! Nested jobs (Windows 8 and later) let a process that is already in a job (started from a
//! job-limited shell) be assigned too.
//!
//! Not Windows: [`KillOnCloseJob::new`] returns [`JobError::Unsupported`]; the OS is not called.
//!
//! Errors carry the step and the OS error code only; no PID or path is printed.

use std::fmt;
use std::process::Child;

/// The step of [`KillOnCloseJob`] that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobStep {
    /// `CreateJobObjectW`.
    Create,
    /// `SetInformationJobObject` (the kill-on-close limit).
    Configure,
    /// `AssignProcessToJobObject`.
    Assign,
}

/// Why the job could not be made or a process could not be put into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobError {
    /// A Win32 call failed: the step and `GetLastError`.
    Os { step: JobStep, code: i32 },
    /// The platform has no Job Objects (not Windows).
    Unsupported,
}

impl fmt::Display for JobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Os { step, code } => {
                let what = match step {
                    JobStep::Create => "creating the job object",
                    JobStep::Configure => "setting the kill-on-close limit of the job object",
                    JobStep::Assign => "assigning the process to the job object",
                };
                write!(f, "{what} failed (os error {code})")
            }
            Self::Unsupported => f.write_str("job objects are not supported on this platform"),
        }
    }
}

impl std::error::Error for JobError {}

/// A job object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Dropping it closes the handle, and
/// the OS terminates the processes still in the job (none, after a normal stop has killed them).
#[must_use = "the processes of the job are killed as soon as the job is dropped"]
pub struct KillOnCloseJob {
    inner: sys::Job,
}

impl fmt::Debug for KillOnCloseJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KillOnCloseJob").finish_non_exhaustive()
    }
}

impl KillOnCloseJob {
    /// A new anonymous job with the kill-on-close limit. On a failure of the limit the job
    /// handle is closed before the error is returned.
    pub fn new() -> Result<Self, JobError> {
        Ok(Self {
            inner: sys::Job::new()?,
        })
    }

    /// Puts the running process `child` into the job (`AssignProcessToJobObject`). The process
    /// handle is borrowed from `child`, so it is valid for the call. A process that has already
    /// exited (but is not reaped) gives an error from the OS (`ERROR_ACCESS_DENIED`).
    pub fn assign(&self, child: &Child) -> Result<(), JobError> {
        self.inner.assign(child)
    }

    /// [`KillOnCloseJob::new`] + [`KillOnCloseJob::assign`]: the job that holds `child`.
    pub fn for_child(child: &Child) -> Result<Self, JobError> {
        let job = Self::new()?;
        job.assign(child)?;
        Ok(job)
    }
}

#[cfg(windows)]
mod sys {
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use std::ptr::null;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };

    use super::{JobError, JobStep};

    fn os_error(step: JobStep) -> JobError {
        JobError::Os {
            step,
            code: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
        }
    }

    /// The owned job handle; closed exactly once, in `Drop`.
    pub(super) struct Job {
        handle: HANDLE,
    }

    // SAFETY: a job object handle is a kernel handle, not tied to the thread that created it:
    // `AssignProcessToJobObject` and `CloseHandle` may be called on it from any thread. `Job`
    // owns the handle exclusively (no copy is given out), so moving it to another thread moves
    // the only owner.
    unsafe impl Send for Job {}
    // SAFETY: the only operation through `&Job` is `AssignProcessToJobObject`, which the kernel
    // serialises; concurrent calls on the same job handle are allowed by the API.
    unsafe impl Sync for Job {}

    impl Job {
        pub(super) fn new() -> Result<Self, JobError> {
            // SAFETY: both pointers are NULL (default security, no inheritance; no name), which
            // the API allows. It returns a new handle owned here, or NULL on failure.
            let handle = unsafe { CreateJobObjectW(null(), null()) };
            if handle.is_null() {
                return Err(os_error(JobStep::Create));
            }
            // Owned from here: an early return below closes it through `Drop`.
            let job = Job { handle };
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let size = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
                .unwrap_or(u32::MAX);
            // SAFETY: `job.handle` is the valid job handle just created; the pointer is to a
            // live, initialised `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` on the stack whose exact
            // size is passed, as `JobObjectExtendedLimitInformation` requires. The OS only reads
            // it during the call and keeps no pointer.
            let ok = unsafe {
                SetInformationJobObject(
                    job.handle,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast(),
                    size,
                )
            };
            if ok == 0 {
                return Err(os_error(JobStep::Configure));
            }
            Ok(job)
        }

        pub(super) fn assign(&self, child: &Child) -> Result<(), JobError> {
            let process = child.as_raw_handle();
            // SAFETY: `self.handle` is the valid job handle owned by this `Job`; `process` is the
            // process handle owned by `child`, which is borrowed for the whole call, so it is not
            // closed meanwhile. The call takes no pointers to memory; a refusal is reported
            // through the return value.
            let ok = unsafe { AssignProcessToJobObject(self.handle, process) };
            if ok == 0 {
                return Err(os_error(JobStep::Assign));
            }
            Ok(())
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: the handle is valid, owned only by this `Job` and closed exactly once (the
            // drop runs once). Closing the last handle of the job terminates its processes
            // (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
            unsafe { CloseHandle(self.handle) };
        }
    }
}

#[cfg(not(windows))]
mod sys {
    use std::process::Child;

    use super::JobError;

    /// No job can exist here: the type has no value.
    pub(super) enum Job {}

    impl Job {
        pub(super) fn new() -> Result<Self, JobError> {
            Err(JobError::Unsupported)
        }

        pub(super) fn assign(&self, _child: &Child) -> Result<(), JobError> {
            match *self {}
        }
    }
}
