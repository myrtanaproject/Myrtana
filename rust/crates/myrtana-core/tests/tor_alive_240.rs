//! Task 240: `is_alive` (the tor process has not exited) of `myrtana_tor::node::TorNode` and
//! `SocksTor` (the wrappers `TorNodeHandle` / `SocksTorHandle` of `tor_factory.rs` only forward
//! to them and are private: they are checked through these two types).
//!
//! By the code: `TorNode::is_alive` = a held process that has not exited, else "a control
//! connection is held"; `SocksTor::is_alive` = the SOCKS port is known AND (no process held, or
//! the process has not exited). Without a started tor both are `false`.
//!
//! The live tests are `#[ignore]` (they start the real tor, `MYRTANA_TOR_PATH`):
//!   MYRTANA_TOR_PATH=... cargo test -p myrtana-core --test tor_alive_240 -- --ignored --test-threads=1
//! Without the variable they FAIL with a clear text (never a silent pass).
//!
//! Not covered: an external kill of the process of `TorNode` (its pid and control port are
//! private, no API returns them; the kill is checked on `SocksTor`, whose SOCKS port gives the
//! pid through `listener_pids`); the private wrappers of `tor_factory.rs` themselves; the
//! `TorNode` case "control connection without process" (`attach_control` needs a fake control
//! port, a test of `myrtana-tor`).

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use myrtana_tor::node::{NodeSeed, SocksTor, TorNode, listener_pids};

const TOR_PATH_ENV: &str = "MYRTANA_TOR_PATH";

/// The tor executable of the environment; a failure of the test (never a skip).
fn tor_exe() -> PathBuf {
    let raw = std::env::var(TOR_PATH_ENV).unwrap_or_else(|_| {
        panic!("{TOR_PATH_ENV} is not set: this live test needs the real tor executable (it is NOT skipped)")
    });
    let path = PathBuf::from(raw.trim());
    assert!(
        path.is_file(),
        "{TOR_PATH_ENV} does not point to a file: the live test cannot run"
    );
    path
}

fn wait_until(limit: Duration, mut f: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + limit;
    while Instant::now() < end {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    f()
}

fn kill_pid(pid: u32) {
    let status = if cfg!(windows) {
        Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .output()
    } else {
        Command::new("kill").args(["-9", &pid.to_string()]).output()
    };
    assert!(
        status.is_ok_and(|o| o.status.success()),
        "the kill of the tor process"
    );
}

fn socks_started() -> SocksTor {
    let mut socks = SocksTor::new(true, Duration::from_secs(60), false);
    socks.set_tor_path(Some(tor_exe()));
    let mut nonce = |n: &mut [u8; myrtana_tor::safecookie::NONCE_LEN]| n.fill(7);
    socks.start(&mut nonce).expect("start the SOCKS tor");
    socks
}

// ------------------------------------------------------------------------------ no tor

#[test]
fn tor_node_never_started_is_not_alive() {
    let mut node = TorNode::new(NodeSeed::Onion(&[9u8; 32])).expect("a node from a synthetic seed");
    assert!(!node.is_alive(), "no process, no control connection");
    assert!(!node.is_running());
}

#[test]
fn tor_node_stopped_is_not_alive_and_stop_is_repeatable() {
    let mut node = TorNode::new(NodeSeed::Onion(&[9u8; 32])).expect("a node from a synthetic seed");
    node.stop();
    assert!(!node.is_alive());
    node.stop();
    assert!(!node.is_alive());
}

#[test]
fn socks_tor_never_started_is_not_alive() {
    let mut socks = SocksTor::new(true, Duration::from_secs(5), false);
    assert_eq!(socks.socks_port(), None);
    assert!(!socks.is_alive(), "no SOCKS port");
}

#[test]
fn socks_tor_stopped_is_not_alive() {
    let mut socks = SocksTor::new(true, Duration::from_secs(5), false);
    socks.stop();
    assert!(!socks.is_alive());
}

#[test]
fn a_missing_tor_executable_leaves_both_not_alive() {
    let missing = std::env::temp_dir().join("myrtana-240-no-such-tor.exe");
    let mut socks = SocksTor::new(true, Duration::from_secs(5), false);
    socks.set_tor_path(Some(missing.clone()));
    let mut nonce = |n: &mut [u8; myrtana_tor::safecookie::NONCE_LEN]| n.fill(7);
    assert!(socks.start(&mut nonce).is_err());
    assert!(!socks.is_alive());
    let mut node = TorNode::new(NodeSeed::Onion(&[9u8; 32])).expect("a node");
    node.set_tor_path(Some(missing));
    let mut nonce = |n: &mut [u8; myrtana_tor::safecookie::NONCE_LEN]| n.fill(7);
    assert!(node.start(None, &mut nonce).is_err());
    assert!(!node.is_alive());
}

// ------------------------------------------------------------------------------ live

#[test]
#[ignore = "needs the real tor: MYRTANA_TOR_PATH=... cargo test -p myrtana-core --test tor_alive_240 -- --ignored --test-threads=1"]
fn live_socks_tor_alive_then_false_after_stop() {
    let mut socks = socks_started();
    assert!(socks.socks_port().is_some_and(|p| p > 0));
    assert!(socks.is_alive(), "a running tor");
    socks.stop();
    assert!(!socks.is_alive(), "after stop");
}

#[test]
#[ignore = "needs the real tor: MYRTANA_TOR_PATH=... cargo test -p myrtana-core --test tor_alive_240 -- --ignored --test-threads=1"]
fn live_socks_tor_killed_from_outside_is_not_alive() {
    let mut socks = socks_started();
    let port = socks.socks_port().expect("the SOCKS port");
    assert!(socks.is_alive());
    let pids = listener_pids(port).expect("the listener of the SOCKS port is known");
    assert_eq!(pids.len(), 1, "one process listens on the SOCKS port");
    kill_pid(*pids.iter().next().expect("one pid"));
    assert!(
        wait_until(Duration::from_secs(15), || !socks.is_alive()),
        "the killed process is not alive"
    );
    socks.stop();
    assert!(!socks.is_alive());
}

#[test]
#[ignore = "needs the real tor: MYRTANA_TOR_PATH=... cargo test -p myrtana-core --test tor_alive_240 -- --ignored --test-threads=1"]
fn live_tor_node_alive_then_false_after_stop() {
    let mut node =
        TorNode::with_options(NodeSeed::Onion(&[9u8; 32]), false, Duration::from_secs(60))
            .expect("a node");
    node.set_tor_path(Some(tor_exe()));
    let mut nonce = |n: &mut [u8; myrtana_tor::safecookie::NONCE_LEN]| n.fill(7);
    node.start(None, &mut nonce).expect("start the node tor");
    assert!(node.is_alive(), "a running tor");
    node.stop();
    assert!(!node.is_alive(), "after stop");
}
