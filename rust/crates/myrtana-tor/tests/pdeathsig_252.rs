//! Task 252: a child armed with `arm_parent_death` dies when the thread that spawned it exits
//! (Linux, `PR_SET_PDEATHSIG`). The control child without the flag must stay alive.

#![cfg(unix)]

use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use myrtana_memlock::parent_death::arm_parent_death;

/// Starts `sleep 60` from a thread that then exits; returns the child (kept by the test).
fn spawn_from_short_lived_thread(armed: bool) -> std::process::Child {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut cmd = Command::new("sleep");
        cmd.arg("60");
        if armed {
            arm_parent_death(&mut cmd);
        }
        let child = cmd.spawn().expect("sleep starts");
        tx.send(child).expect("the test receives the child");
    });
    rx.recv().expect("the child is sent back")
}

#[test]
fn armed_child_dies_when_its_spawning_thread_exits() {
    let mut child = spawn_from_short_lived_thread(true);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            assert!(!status.success(), "the child was ended by a signal");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the armed child is still alive after its spawning thread ended"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn control_child_without_the_flag_stays_alive() {
    let mut child = spawn_from_short_lived_thread(false);
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "a child without the flag is not ended by its thread's exit"
    );
    child.kill().expect("the test stops its own control child");
    let _ = child.wait();
}
