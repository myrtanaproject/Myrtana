//! Task 280: the window starts the core server when it opens and stops it when it closes.
//!
//! Pure logic only (no process is started here): the decision to start, the path of the server
//! next to the window, the environment passed to it, the wait for the channel and the choice of
//! the PID to stop. A server that the window did not start (started by hand or by another
//! window) is never stopped. No PID or path goes into a text of the screen.

use std::path::{Path, PathBuf};
use std::time::Duration;

/// The environment variable of the channel name (as `myrtana-server`).
pub const PIPE_ENV: &str = "MYRTANA_PIPE";

/// The variables the window passes to the server it starts, when they are set (the channel name
/// is always passed, see [`server_env`]).
pub const SERVER_PASS_ENV: [&str; 3] =
    ["MYRTANA_TOR_PATH", "MYRTANA_OBFS4_PATH", "MYRTANA_BRIDGES"];

/// How long the window waits for the channel of the server it started.
pub const SERVER_READY_TIMEOUT: Duration = Duration::from_secs(15);
/// The pause between two probes of the channel while waiting.
pub const SERVER_READY_STEP: Duration = Duration::from_millis(250);

/// The server file is not next to the window.
pub const SERVER_NOT_FOUND: &str =
    "Myrtana server not found. Put myrtana-server next to the Myrtana window.";
/// The OS refused to start the server.
pub const SERVER_START_FAILED: &str = "Could not start the Myrtana server.";
/// The channel of the started server did not answer in time (or the server ended).
pub const SERVER_NOT_READY: &str = "The Myrtana server did not start in 15 seconds.";

/// The file name of the server: `myrtana-server.exe` on Windows, `myrtana-server` elsewhere.
pub fn server_exe_name() -> String {
    format!("myrtana-server{}", std::env::consts::EXE_SUFFIX)
}

/// The server next to the window: the folder of `window_exe` (`current_exe()`, not the current
/// folder) and [`server_exe_name`]. `None` for a path without a folder.
pub fn server_path(window_exe: &Path) -> Option<PathBuf> {
    window_exe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join(server_exe_name()))
}

/// The channel name: `MYRTANA_PIPE` if set and not empty, else `default`.
pub fn pipe_name(env: impl Fn(&str) -> Option<String>, default: &str) -> String {
    env(PIPE_ENV)
        .filter(|p| !p.trim().is_empty())
        .unwrap_or_else(|| default.to_owned())
}

/// The environment of the started server: the same channel name as the window, and every
/// variable of [`SERVER_PASS_ENV`] that is set (not empty) for the window.
pub fn server_env(env: impl Fn(&str) -> Option<String>, pipe: &str) -> Vec<(String, String)> {
    let mut out = vec![(PIPE_ENV.to_owned(), pipe.to_owned())];
    for k in SERVER_PASS_ENV {
        if let Some(v) = env(k).filter(|v| !v.is_empty()) {
            out.push((k.to_owned(), v));
        }
    }
    out
}

/// What the window does with the server when it opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartDecision {
    /// The channel answers: a server runs already (by hand or another window); use it.
    UseRunning,
    /// The channel does not answer: start the server next to the window.
    Start,
}

/// The decision on opening: start the server only when the channel does not answer.
pub fn start_decision(channel_answers: bool) -> StartDecision {
    if channel_answers {
        StartDecision::UseRunning
    } else {
        StartDecision::Start
    }
}

/// Who owns the server the window talks to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServerOwner {
    /// Not decided yet, or the start failed: nothing to stop.
    #[default]
    Nobody,
    /// A server the window did not start: never stopped by the window.
    Foreign,
    /// The server this window started, by its PID.
    Own(u32),
}

/// The owner after the wait for the channel. The started process is the window's own while it
/// runs (also when it is slow to answer: it is still stopped on closing). If it has ended (for
/// example another window started its server at the same moment and took the channel), the
/// channel belongs to someone else (`ready`) or to nobody.
pub fn owner_after_start(pid: u32, ready: bool, child_exited: bool) -> ServerOwner {
    match (ready, child_exited) {
        (_, false) => ServerOwner::Own(pid),
        (true, true) => ServerOwner::Foreign,
        (false, true) => ServerOwner::Nobody,
    }
}

/// The PID to stop on closing: only the PID of the window's own server.
pub fn pid_to_stop(owner: ServerOwner) -> Option<u32> {
    match owner {
        ServerOwner::Own(pid) => Some(pid),
        ServerOwner::Foreign | ServerOwner::Nobody => None,
    }
}

/// The number of probes of the channel within `timeout`, one every `step` (at least one).
pub fn ready_attempts(timeout: Duration, step: Duration) -> u32 {
    if step.is_zero() {
        return 1;
    }
    u32::try_from(timeout.as_millis() / step.as_millis().max(1))
        .unwrap_or(u32::MAX)
        .max(1)
}

/// Waits for the channel: `probe` is asked up to [`ready_attempts`] times, `pause` between two
/// probes; `gone` says that the started process has ended (no use waiting). `true` when the
/// channel answered.
pub fn wait_ready(
    mut probe: impl FnMut() -> bool,
    mut gone: impl FnMut() -> bool,
    mut pause: impl FnMut(Duration),
    timeout: Duration,
    step: Duration,
) -> bool {
    let n = ready_attempts(timeout, step);
    for i in 0..n {
        if probe() {
            return true;
        }
        if gone() {
            // One last probe: the channel may be served by another server.
            return probe();
        }
        if i + 1 < n {
            pause(step);
        }
    }
    false
}
