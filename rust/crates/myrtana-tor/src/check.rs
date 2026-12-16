//! Task 304: the check of the Tor connection for the window's "Check Tor connection" button.
//!
//! A temporary tor process is started WITHOUT bridges, with the same startup timeout as a node.
//! It is connected when the tor log shows `Bootstrapped 100%` in time. The check does not open a
//! node and creates no keys; the process is stopped at the end.

use std::path::PathBuf;

use crate::node::{STARTUP_TIMEOUT, SocksTor};
use crate::safecookie::NONCE_LEN;

/// `true` when tor bootstraps to 100% without bridges within `STARTUP_TIMEOUT`. A tor that cannot
/// be started gives `false` as well (the window shows the same text: "Tor did not connect").
pub fn check_tor_connection(tor_path: Option<PathBuf>) -> bool {
    let mut tor = SocksTor::new(true, STARTUP_TIMEOUT, false);
    tor.set_use_bridges(false);
    tor.set_tor_path(tor_path);
    let mut nonce = |_: &mut [u8; NONCE_LEN]| {};
    let connected = match tor.start(&mut nonce) {
        Ok(_) => tor.wait_bootstrapped(STARTUP_TIMEOUT),
        Err(_) => false,
    };
    tor.stop();
    connected
}
