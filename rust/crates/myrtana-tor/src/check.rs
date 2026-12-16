//! Task 304: the check of the Tor connection for the window's "Check Tor connection" button.
//!
//! A temporary tor process is started WITHOUT bridges, with the same startup timeout as a node.
//! It is connected when the tor log shows `Bootstrapped 100%` in time. The check does not open a
//! node and creates no keys; the process is stopped at the end.

use std::path::PathBuf;
use std::time::Duration;

use crate::node::{STARTUP_TIMEOUT, SocksTor};
use crate::safecookie::NONCE_LEN;

/// `true` when tor bootstraps to 100% without bridges within `STARTUP_TIMEOUT`. A tor that cannot
/// be started gives `false` as well (the window shows the same text: "Tor did not connect").
pub fn check_tor_connection(tor_path: Option<PathBuf>) -> bool {
    check_tor_with(tor_path, false)
}

/// Task 307: the same check with the saved bridges when `use_bridges` is set (`bridges.txt` or
/// `MYRTANA_BRIDGES`, the obfs4 client next to the program).
pub fn check_tor_with(tor_path: Option<PathBuf>, use_bridges: bool) -> bool {
    check_tor_timed(tor_path, use_bridges, STARTUP_TIMEOUT)
}

/// Task 307 (speed): the first attempt of «Connect to Tor» without bridges waits this long when
/// bridges are saved, so the bridged attempt starts sooner (a full node start still waits 60 s).
pub const DIRECT_TRY_TIMEOUT: Duration = Duration::from_secs(25);

/// The same check with its own timeout for the bootstrap.
pub fn check_tor_timed(tor_path: Option<PathBuf>, use_bridges: bool, timeout: Duration) -> bool {
    let mut tor = SocksTor::new(true, timeout, false);
    tor.set_use_bridges(use_bridges);
    tor.set_tor_path(tor_path);
    let mut nonce = |_: &mut [u8; NONCE_LEN]| {};
    let connected = match tor.start(&mut nonce) {
        Ok(_) => tor.wait_bootstrapped(timeout),
        Err(_) => false,
    };
    tor.stop();
    connected
}
