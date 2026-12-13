//! `myrtana-server`: the core process (task 234). It serves the commands of the core on the
//! local channel `MYRTANA_PIPE` (default [`myrtana_ipc::core_client::DEFAULT_PIPE`]).
//!
//! Nothing secret is printed: no password, key, PID or profile path; on a start error only the
//! text of the channel error (which never contains the channel name).
//!
//! Task 246: Ctrl+C, Ctrl+Break and closing the console (Windows) end the serving normally: the
//! console handler only sets [`STOP`]; [`myrtana_server::serve_until`] then closes the channel and
//! `main` returns. No `process::exit`: the core state is dropped at the end of `main`, and its
//! `Drop` (`CoreState::close`) stops the node's Tor and the second Tor (`TorNode` / `SocksTor`
//! kill their tor process in `Drop` / `stop`). A forced end of the process (`Stop-Process -Force`,
//! `TerminateProcess`) cannot be intercepted.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::sync::Arc;

use myrtana_core::PasswordStores;
use myrtana_core::commands::{CoreState, dispatcher};
use myrtana_ipc::LocalListener;
use myrtana_ipc::core_client::DEFAULT_PIPE;
use myrtana_server::{OsRandom, StopSignal, serve_until};

/// `MYRTANA_PIPE`: the environment variable overriding the channel name.
const PIPE_ENV: &str = "MYRTANA_PIPE";

/// Task 246: the stop request of the console handler.
static STOP: StopSignal = StopSignal::new();

/// The console handler (an OS thread): only the flag and the wake-up, no other work.
fn request_stop() {
    STOP.request();
}

fn pipe_name() -> String {
    match std::env::var(PIPE_ENV) {
        Ok(v) if !v.trim().is_empty() => v,
        _ => DEFAULT_PIPE.to_string(),
    }
}

/// Windows: the named pipe; `allowed_sids = None` admits only the account of this process.
#[cfg(windows)]
fn open(name: &str) -> Result<Arc<dyn LocalListener>, myrtana_ipc::IpcError> {
    let listener = myrtana_ipc::pipe_win::PipeListener::new(name, None)?;
    Ok(Arc::new(listener))
}

/// Unix: the Unix socket of the platform; the peer must be the effective user of this process.
#[cfg(not(windows))]
fn open(name: &str) -> Result<Arc<dyn LocalListener>, myrtana_ipc::IpcError> {
    let listener = myrtana_ipc::open_listener(name, myrtana_ipc::ROLE_CORE)?;
    Ok(Arc::from(listener))
}

fn main() -> ExitCode {
    // Windows only; elsewhere `Unsupported` (Unix: SIGINT reaches the tor children too).
    if myrtana_memlock::on_console_exit(request_stop).is_err() && cfg!(windows) {
        eprintln!("myrtana-server: console stop handler not installed");
    }
    let name = pipe_name();
    let state = Arc::new(CoreState::with_stores_and_default_tor(
        Arc::new(PasswordStores),
        Box::new(OsRandom),
    ));
    let dispatcher = dispatcher(Arc::clone(&state));
    let result = open(&name).and_then(|listener| serve_until(listener, &dispatcher, &STOP));
    // The last owners of the core state: its Drop stops the tor processes here, before the exit
    // (also on an error).
    drop(dispatcher);
    drop(state);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("myrtana-server: {e}");
            ExitCode::FAILURE
        }
    }
}
