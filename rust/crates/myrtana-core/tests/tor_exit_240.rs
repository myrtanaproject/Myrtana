//! Task 240 (addition): the exit of the node's Tor process.
//!
//! `CoreState::net_status().tor` and `CoreState::tor_running()` say `false` when the node still
//! holds the Tor handle but its process has exited (`TorHandle::is_alive`). The node must also
//! close cleanly in that state.
//!
//! Fake Tor only (`support_240`): no real tor.exe, no network. Synthetic data only.
//! The live test (a real tor killed from outside) is `#[ignore]`: it needs the real tor.exe.
mod support_238;
mod support_240;

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use support_238::code_of;
use support_240::Harness;

#[test]
fn tor_running_is_true_while_the_tor_process_lives() {
    let h = Harness::new();
    h.open_ok();
    assert!(h.state.tor_running(), "tor_running with a live process");
    assert!(
        h.state.net_status().tor,
        "net_status.tor with a live process"
    );
    assert_eq!(code_of(&h.close()), "ok");
}

#[test]
fn tor_running_is_false_after_the_tor_process_exits() {
    let h = Harness::new();
    h.open_ok();
    h.shared.tor_alive.store(false, Ordering::SeqCst);
    assert!(
        !h.state.tor_running(),
        "tor_running after the process exited"
    );
    assert!(
        !h.state.net_status().tor,
        "net_status.tor after the process exited"
    );
    assert_eq!(code_of(&h.close()), "ok");
}

#[test]
fn closing_a_node_whose_tor_exited_does_not_hang() {
    let h = Harness::new();
    h.open_ok();
    h.shared.tor_alive.store(false, Ordering::SeqCst);
    let t = Instant::now();
    let reply = h.close();
    let took = t.elapsed();
    assert_eq!(code_of(&reply), "ok", "close_node after the Tor exit");
    assert!(!h.state.node_open(), "the node is closed");
    assert!(
        took < Duration::from_secs(10),
        "close_node took {took:?} after the Tor exit"
    );
}

/// The code of `send_payload` (`net.rs`, lines 1559-1560 and 1576-1578): the node queues the
/// row, and when Tor is not available (`tor_available` checks `is_alive` of the handle) the
/// status is `NETWORK_FAILURE` with the row left in the queue. No error, no panic. This is the
/// behaviour of Python `_send`, and it is what the code does now (not an invented error).
#[test]
fn send_after_the_tor_exit_is_refused_or_queued_as_the_code_does_now() {
    let h = Harness::new();
    h.open_ok();
    h.add_bob();
    h.shared.tor_alive.store(false, Ordering::SeqCst);

    let out = h
        .state
        .send(&h.bob, "hello")
        .expect("send answers with a status, not an error");
    assert_eq!(out.status, "NETWORK_FAILURE", "status with Tor exited");

    let d = h.state.delivery(&h.bob).expect("delivery counts");
    assert_eq!(d.queued, 1, "the row stays in the queue");
    assert_eq!(d.delivered, 0, "nothing was delivered");
    assert_eq!(h.sender.count(), 0, "nothing went to the network");
    assert_eq!(code_of(&h.close()), "ok");
}
