//! Task 246: the console exit events of the process (Ctrl+C, Ctrl+Break, closing the console
//! window) as a call of a plain function, so that a server can leave `main` normally and run the
//! `Drop` of what it owns (the child tor processes of `myrtana-tor`).
//!
//! [`on_console_exit`]: Windows: `SetConsoleCtrlHandler` (kernel32) with a handler of this module;
//! for `CTRL_C_EVENT` (0), `CTRL_BREAK_EVENT` (1) and `CTRL_CLOSE_EVENT` (2) it calls the
//! registered function and reports the event as handled (the OS does not kill the process). Other
//! events (log off, shut down) go to the next handler (the default one ends the process).
//!
//! The registered function runs on a thread the OS creates for the event. It must stay light:
//! set a flag, wake a waiting thread; the heavy work is done by the woken thread.
//!
//! `CTRL_CLOSE_EVENT`: the OS ends the process as soon as the handler returns (and in any case
//! after its own timeout, about 5 s). The handler therefore waits (a sleep, no work) after the
//! call, up to [`CLOSE_GRACE`]: the woken main thread has that time to return from `main`; the
//! return of `main` ends the process, this thread included.
//!
//! Other platforms: not implemented ([`Reason::Unsupported`]); on Unix Ctrl+C sends SIGINT to the
//! whole foreground process group, the child processes included.
//!
//! A forced end of the process (`TerminateProcess`, `Stop-Process -Force`, `kill -9`) cannot be
//! intercepted by any handler.

use crate::Reason;

/// `CTRL_C_EVENT`.
pub const CTRL_C_EVENT: u32 = 0;
/// `CTRL_BREAK_EVENT`.
pub const CTRL_BREAK_EVENT: u32 = 1;
/// `CTRL_CLOSE_EVENT`.
pub const CTRL_CLOSE_EVENT: u32 = 2;

/// The wait of the handler after a `CTRL_CLOSE_EVENT` (the OS usually ends the process sooner).
pub const CLOSE_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

/// `true` for the events [`on_console_exit`] handles: Ctrl+C, Ctrl+Break, the console closed.
pub fn is_exit_event(ctrl_type: u32) -> bool {
    matches!(
        ctrl_type,
        CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT
    )
}

/// Registers `f` for the console exit events (see the module documentation). A repeated call
/// replaces the function; the OS handler is installed once. `Err`: the OS refused (the code of
/// `GetLastError`), or the platform is not Windows ([`Reason::Unsupported`]).
pub fn on_console_exit(f: fn()) -> Result<(), Reason> {
    sys::register(f)
}

#[cfg(windows)]
mod sys {
    use std::panic::catch_unwind;
    use std::sync::{Mutex, OnceLock, PoisonError};

    use super::{CLOSE_GRACE, CTRL_CLOSE_EVENT, is_exit_event};
    use crate::{Reason, last_os_error};

    /// `PHANDLER_ROUTINE`: `BOOL WINAPI HandlerRoutine(DWORD dwCtrlType)`.
    type HandlerRoutine = extern "system" fn(ctrl_type: u32) -> i32;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        /// `BOOL SetConsoleCtrlHandler(PHANDLER_ROUTINE HandlerRoutine, BOOL Add)`.
        fn SetConsoleCtrlHandler(handler: Option<HandlerRoutine>, add: i32) -> i32;
    }

    /// The registered function (`None` before [`register`]).
    static HANDLER: Mutex<Option<fn()>> = Mutex::new(None);
    /// The result of the one installation of [`routine`].
    static INSTALLED: OnceLock<Result<(), Reason>> = OnceLock::new();

    /// The handler the OS calls on its own thread. It never unwinds into the OS: a panic of the
    /// registered function is caught.
    extern "system" fn routine(ctrl_type: u32) -> i32 {
        if !is_exit_event(ctrl_type) {
            return 0; // FALSE: the next handler (the default one ends the process)
        }
        let f = *HANDLER.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(f) = f else {
            return 0;
        };
        let _ = catch_unwind(f);
        if ctrl_type == CTRL_CLOSE_EVENT {
            // The OS ends the process when this handler returns: give the main thread the time to
            // return from `main` (which ends the process and this thread with it).
            std::thread::sleep(CLOSE_GRACE);
        }
        1 // TRUE: handled, the process is not ended by the OS
    }

    pub(super) fn register(f: fn()) -> Result<(), Reason> {
        *HANDLER.lock().unwrap_or_else(PoisonError::into_inner) = Some(f);
        *INSTALLED.get_or_init(|| {
            // SAFETY: `routine` is a non-null `extern "system" fn(u32) -> i32`, the exact
            // signature of `PHANDLER_ROUTINE`, and a `fn` item lives for the whole run of the
            // process, so the pointer the OS keeps stays valid. `routine` does not unwind (the
            // panic of the registered function is caught) and touches only `HANDLER` (a
            // `Mutex`) and the sleep of the current thread. `Add = TRUE` only appends it to the
            // handler list of this process; a refusal is reported through the return value.
            let ok = unsafe { SetConsoleCtrlHandler(Some(routine), 1) };
            if ok != 0 {
                Ok(())
            } else {
                Err(last_os_error())
            }
        })
    }
}

#[cfg(not(windows))]
mod sys {
    use crate::Reason;

    pub(super) fn register(_f: fn()) -> Result<(), Reason> {
        Err(Reason::Unsupported)
    }
}
