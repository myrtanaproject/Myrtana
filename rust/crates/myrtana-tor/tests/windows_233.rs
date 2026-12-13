//! Task 233, step 6.3: the owner of a listening port (`tor_control._listener_pids`,
//! `check_port_owner`) on the REAL Windows TCP table. WINDOWS ONLY (`#![cfg(windows)]`): on other
//! systems this file compiles to nothing and the Python behaviour "the owner is not checked"
//! is tested in `node_233.rs` (`listener_pids_is_unknown_outside_windows`). Not part of the
//! reference JSON (the reference was produced on Windows but holds no port records); the
//! expectations are the Python semantics: `check_port_owner` passes only when the port is held by
//! the given pid alone. No Tor: the "tor" port is a TcpListener of this test process.
#![cfg(windows)]

use std::net::TcpListener;

use myrtana_tor::node::{check_port_owner, listener_pids};
use myrtana_tor::texts;

fn own_pid() -> u32 {
    std::process::id()
}

#[test]
fn own_loopback_listener_is_held_by_this_process_alone() {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    let pids = listener_pids(port).expect("the Windows table is readable");
    assert_eq!(pids.len(), 1, "{pids:?}");
    assert!(pids.contains(&own_pid()));
    assert_eq!(check_port_owner(port, own_pid()), Ok(()));
}

#[test]
fn another_pid_is_refused_with_the_foreign_port_text() {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    let e = check_port_owner(port, own_pid().wrapping_add(4)).expect_err("not the owner");
    assert_eq!(e.text(), "the tor port is held by another process");
    assert_eq!(e.text(), texts::TOR_PORT_FOREIGN);
}

#[test]
fn wildcard_listener_is_found_too() {
    let l = TcpListener::bind("0.0.0.0:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    let pids = listener_pids(port).expect("table");
    assert!(pids.contains(&own_pid()), "{pids:?}");
    assert_eq!(check_port_owner(port, own_pid()), Ok(()));
}

#[test]
fn closed_port_has_no_owner() {
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").port()
    };
    let pids = listener_pids(port).expect("table");
    assert!(pids.is_empty(), "{pids:?}");
    // nobody holds the port: it is not "held by tor alone"
    assert!(check_port_owner(port, own_pid()).is_err());
}
