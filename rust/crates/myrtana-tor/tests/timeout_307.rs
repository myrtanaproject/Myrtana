//! Task 307 (speed): the first attempt of «Connect to Tor» with saved bridges is shorter than a
//! full start, and a tor that cannot start gives "not connected" at once (no network is used).

use std::time::{Duration, Instant};

use myrtana_tor::check::{DIRECT_TRY_TIMEOUT, check_tor_timed};
use myrtana_tor::node::STARTUP_TIMEOUT;

#[test]
fn the_first_attempt_is_shorter_than_a_full_start() {
    assert_eq!(DIRECT_TRY_TIMEOUT, Duration::from_secs(25));
    assert!(DIRECT_TRY_TIMEOUT < STARTUP_TIMEOUT);
}

#[test]
fn a_tor_that_cannot_start_is_not_connected_at_once() {
    let base = std::env::temp_dir().join(format!("myrtana-307-{}", std::process::id()));
    let started = Instant::now();
    let connected = check_tor_timed(Some(base.join("no-such-tor")), false, DIRECT_TRY_TIMEOUT);
    assert!(!connected);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "no wait for the timeout"
    );
}
