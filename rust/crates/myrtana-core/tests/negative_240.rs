//! Task 240 (negative cases, owner's list of 2026-12-09 and Milten's acceptance of 2026-12-10):
//!   - the TOFU commands are NOT blocked while the node's Tor starts (`lock_000` of the Python
//!     reference `proto_240/py_msg_240.json`: `tofu_during_tor_start`);
//!   - the TOFU commands are NOT blocked while the Tor publishes the onion service (`lock_001`:
//!     `tofu_during_publish`);
//!   - the IK seed of the open node is pinned at the opening and released at the closing
//!     (`seed_000`: the memlock calls of Python are not observable here, only the state:
//!     `CoreState::ik_seed_pinned`).
//!
//! Not covered here: "tor stopped while working". The node does not watch the exit of its Tor
//! process (open decision of 240, not repaired in this task, R47 path); `tor_alive_240.rs`
//! checks the liveness wrappers of `myrtana-tor` on real and missing processes.
//!
//! Fake Tor only (`support_240`): no real tor.exe, no network. Synthetic data only.
mod support_238;
mod support_240;

use std::sync::Arc;
use std::time::{Duration, Instant};

use myrtana_core::commands::dispatcher;
use myrtana_ipc::Json;
use support_238::{code_of, s};
use support_240::{Harness, PASSWORD, call_on};

/// The start (or the publication) of the node's Tor is held; the TOFU commands must answer at
/// once, not after the Tor is up. The reference records answer `ok` for `tofu_pending` and
/// `BAD_ARG` for a non-boolean `accept` (no state changes).
fn tofu_answers_while_held(h: &Harness, gate: &support_240::Gate, held: &str) {
    let state = Arc::clone(&h.state);
    let opener = std::thread::spawn(move || {
        let disp = dispatcher(state);
        call_on(&disp, "open_node", &[("password", s(PASSWORD))])
    });
    assert!(
        gate.wait_entered(Duration::from_secs(10)),
        "the {held} is held at the gate"
    );

    let t = Instant::now();
    let pending = h.call("tofu_pending", &[]);
    let answer = h.call(
        "tofu_answer",
        &[
            ("id", s("no-such-id")),
            ("accept", Json::Str("x".to_owned())),
        ],
    );
    let waited = t.elapsed();

    // release before any assert: a failed assert must not leave the opener thread held
    gate.release();
    let opened = opener.join().expect("the opener thread finished");

    assert!(
        waited < Duration::from_secs(5),
        "the TOFU commands waited {waited:?} during the {held} (the node lock is held)"
    );
    assert_eq!(code_of(&pending), "ok", "tofu_pending during the {held}");
    assert_eq!(
        code_of(&answer),
        "BAD_ARG",
        "tofu_answer with a text accept"
    );
    assert_eq!(code_of(&opened), "ok", "open_node after the {held}");
}

#[test]
fn tofu_commands_are_not_blocked_while_the_tor_starts() {
    let h = Harness::new();
    h.shared.start_gate.arm();
    tofu_answers_while_held(&h, &h.shared.start_gate, "Tor start");
    assert!(h.state.node_open(), "the node is open after the start");
    assert_eq!(code_of(&h.close()), "ok");
}

#[test]
fn tofu_commands_are_not_blocked_while_the_tor_publishes() {
    let h = Harness::new();
    h.shared.publish_gate.arm();
    tofu_answers_while_held(&h, &h.shared.publish_gate, "Tor publication");
    assert!(
        h.state.node_open(),
        "the node is open after the publication"
    );
    assert_eq!(code_of(&h.close()), "ok");
}

#[test]
fn the_ik_seed_is_pinned_on_open_and_released_on_close() {
    let h = Harness::new();
    assert_eq!(
        h.state.ik_seed_pinned(),
        None,
        "no seed in memory before the node is open"
    );
    h.open_ok();
    let pinned = h.state.ik_seed_pinned();
    assert!(
        pinned.is_some(),
        "the IK seed is held in memory while the node is open (pinned: {pinned:?})"
    );
    assert_eq!(code_of(&h.close()), "ok");
    assert_eq!(
        h.state.ik_seed_pinned(),
        None,
        "the IK seed is released after close"
    );
}

#[test]
fn the_ik_seed_is_pinned_again_after_a_reopen() {
    let h = Harness::new();
    h.open_ok();
    assert!(
        h.state.ik_seed_pinned().is_some(),
        "first open pins the seed"
    );
    assert_eq!(code_of(&h.close()), "ok");
    h.open_ok();
    assert!(
        h.state.ik_seed_pinned().is_some(),
        "reopen pins the seed again"
    );
    assert_eq!(code_of(&h.close()), "ok");
    assert_eq!(
        h.state.ik_seed_pinned(),
        None,
        "released after the second close"
    );
}
