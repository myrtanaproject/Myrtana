//! Task 280: the window starts the server when the channel does not answer, uses a running one
//! otherwise, and stops on closing only the server it started (by its PID). Pure logic only: no
//! process is started here.

use std::cell::Cell;
use std::path::Path;
use std::time::Duration;

use myrtana_window::{
    PIPE_ENV, SERVER_READY_STEP, SERVER_READY_TIMEOUT, ServerOwner, StartDecision,
    owner_after_start, pid_to_stop, pipe_name, ready_attempts, server_env, server_exe_name,
    server_path, start_decision, wait_ready,
};

// (a) No server: the window decides to start one.
#[test]
fn no_server_starts() {
    assert_eq!(start_decision(false), StartDecision::Start);
}

// (a) The started server is the window's own (by PID) while it runs, ready or still slow.
#[test]
fn started_server_is_own() {
    assert_eq!(owner_after_start(4242, true, false), ServerOwner::Own(4242));
    assert_eq!(
        owner_after_start(4242, false, false),
        ServerOwner::Own(4242)
    );
    assert_eq!(
        pid_to_stop(owner_after_start(4242, true, false)),
        Some(4242)
    );
}

// (b) The channel answers: no second server, and nothing to stop.
#[test]
fn running_server_is_used_not_stopped() {
    assert_eq!(start_decision(true), StartDecision::UseRunning);
    assert_eq!(pid_to_stop(ServerOwner::Foreign), None);
}

// (b) The started process ended but the channel answers (another window won the race): the
// server is someone else's and is not stopped.
#[test]
fn ended_start_with_answering_channel_is_foreign() {
    assert_eq!(owner_after_start(7, true, true), ServerOwner::Foreign);
    assert_eq!(pid_to_stop(owner_after_start(7, true, true)), None);
    assert_eq!(owner_after_start(7, false, true), ServerOwner::Nobody);
    assert_eq!(pid_to_stop(ServerOwner::Nobody), None);
}

// (c) On closing only the own PID is stopped.
#[test]
fn close_stops_only_own_pid() {
    let owners = [
        ServerOwner::Nobody,
        ServerOwner::Foreign,
        ServerOwner::Own(100),
    ];
    let stopped: Vec<u32> = owners.iter().filter_map(|o| pid_to_stop(*o)).collect();
    assert_eq!(stopped, vec![100]);
    assert_eq!(ServerOwner::default(), ServerOwner::Nobody);
}

#[test]
fn server_lies_next_to_the_window() {
    let name = server_exe_name();
    assert!(name.starts_with("myrtana-server"));
    #[cfg(windows)]
    assert_eq!(name, "myrtana-server.exe");
    let exe = Path::new("dist").join("myrtana-window.exe");
    assert_eq!(server_path(&exe), Some(Path::new("dist").join(&name)));
    assert_eq!(server_path(Path::new("myrtana-window.exe")), None);
}

#[test]
fn server_gets_the_pipe_and_tor_variables() {
    let env = |k: &str| match k {
        "MYRTANA_TOR_PATH" => Some("tor-path".to_owned()),
        "MYRTANA_BRIDGES" => Some(String::new()),
        "MYRTANA_PIPE" => Some("other".to_owned()),
        _ => None,
    };
    let pipe = pipe_name(env, "colony");
    assert_eq!(pipe, "other");
    let vars = server_env(env, &pipe);
    assert_eq!(
        vars,
        vec![
            (PIPE_ENV.to_owned(), "other".to_owned()),
            ("MYRTANA_TOR_PATH".to_owned(), "tor-path".to_owned()),
        ]
    );
    assert_eq!(pipe_name(|_| None, "colony"), "colony");
    assert_eq!(pipe_name(|_| Some("  ".to_owned()), "colony"), "colony");
}

#[test]
fn wait_is_bounded_by_15_seconds() {
    assert_eq!(SERVER_READY_TIMEOUT, Duration::from_secs(15));
    let n = ready_attempts(SERVER_READY_TIMEOUT, SERVER_READY_STEP);
    assert_eq!(n, 60);
    let probes = Cell::new(0u32);
    let slept = Cell::new(Duration::ZERO);
    let ok = wait_ready(
        || {
            probes.set(probes.get() + 1);
            false
        },
        || false,
        |d| slept.set(slept.get() + d),
        SERVER_READY_TIMEOUT,
        SERVER_READY_STEP,
    );
    assert!(!ok);
    assert_eq!(probes.get(), n);
    assert!(slept.get() <= SERVER_READY_TIMEOUT);
}

#[test]
fn wait_ends_when_ready_or_gone() {
    let probes = Cell::new(0u32);
    let ok = wait_ready(
        || {
            probes.set(probes.get() + 1);
            probes.get() == 3
        },
        || false,
        |_| {},
        SERVER_READY_TIMEOUT,
        SERVER_READY_STEP,
    );
    assert!(ok);
    assert_eq!(probes.get(), 3);
    let probes = Cell::new(0u32);
    let ok = wait_ready(
        || {
            probes.set(probes.get() + 1);
            false
        },
        || true,
        |_| {},
        SERVER_READY_TIMEOUT,
        SERVER_READY_STEP,
    );
    assert!(!ok);
    assert_eq!(probes.get(), 2);
}
