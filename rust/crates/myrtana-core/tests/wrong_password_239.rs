//! Task 239: the refusals of `open_node` before the network is raised: a wrong password, a store
//! without node seeds, no store file. The network (the fake of `support_239`) must not be asked
//! for anything; the node stays closed. Checked against `py_node_239.json` (`open_013` ..
//! `open_016`, `open_027`, `reopen_002`).
//!
//! Not covered (the reason in each line):
//! - RES_BUNDLE / ACK_BUNDLE / ERR_* are not handled by the route of the listener (step 8.3);
//! - the timer of the outgoing side does not process the send queue (8.3);
//! - the exit of the tor process is visible in the status (`tor` = false, task 240), but there is no
//!   restart;
//! - the IK seed is not pinned in memory (no mlock);
//! - the integrity events of the opening go only to the journal (`integrity_239.rs`);
//! - no live Rust <-> Rust exchange through onion services: the messages (8.3) are not built.
mod support_238;
mod support_239;

use support_238::code_of;
use support_239::{Net, PASSWORD, Shared, Store, WRONG, case};

fn nothing_started(net: &Net) {
    assert_eq!(Shared::count(&net.shared.tor_starts), 0, "no Tor start");
    assert_eq!(
        Shared::count(&net.shared.socks_starts),
        0,
        "no second Tor start"
    );
    assert_eq!(
        Shared::count(&net.shared.tor_publishes),
        0,
        "no publication"
    );
    assert!(net.events().is_empty(), "the fake network was not called");
    assert_eq!(net.flags5(), "0,0,0,0,0");
    assert_eq!(net.state.socks_port(), None);
    assert_eq!(net.state.net_status(), myrtana_core::NetStatus::default());
}

#[test]
fn wrong_password_is_refused_before_the_network() {
    let r = case("open_wrong_password_before_network");
    let net = Net::new();
    let rep = net.open_with(WRONG);
    assert_eq!(rep, r.req_text('b'));
    assert_eq!(code_of(&rep), "WRONG_PASSWORD");
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(
        format!(
            "{},{}",
            Shared::count(&net.shared.tor_starts),
            Shared::count(&net.shared.socks_starts)
        ),
        r.req_text('e')
    );
    nothing_started(&net);
    // the reply carries neither password, nor the path (e..h of the reference are 0)
    assert!(!rep.contains(WRONG), "no wrong password in the reply");
    assert!(!rep.contains(PASSWORD), "no password in the reply");
    assert!(
        !rep.contains(&net.path.display().to_string()),
        "no path in the reply"
    );
    assert_eq!(
        (r.req_text('f'), r.req_text('g'), r.req_text('h')),
        ("0".to_owned(), "0".to_owned(), "0".to_owned())
    );
    assert!(!net.state.node_open());
    assert!(
        net.state.journal().records().is_empty(),
        "no journal record"
    );
}

#[test]
fn node_is_closed_after_a_wrong_password() {
    let r = case("open_wrong_password_node_closed");
    let net = Net::new();
    net.open_with(WRONG);
    assert_eq!(net.probe_code(), code_of(&r.req_text('b')));
    assert_eq!(net.probe_code(), "NODE_NOT_OPEN");
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(net.close(), r.req_text('b'), "close_node of a closed node");
}

#[test]
fn reopen_with_the_right_password_after_a_wrong_one() {
    let r = case("reopen_after_wrong_password");
    let net = Net::new();
    assert_eq!(net.open_with(WRONG), r.req_text('b'));
    assert_eq!(net.open(), r.req_text('f'));
    assert_eq!(net.events(), r.net_events('c'));
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(Shared::count(&net.shared.tor_starts), r.num('e'));
    assert_eq!(Shared::count(&net.shared.socks_made), r.num('g'));
    assert!(net.state.net_status().listener, "the address is published");
}

#[test]
fn a_store_without_node_seeds_needs_the_mnemonic_and_raises_no_network() {
    let r = case("open_no_seeds");
    let net = Net::with_store(Store::Seedless);
    let rep = net.open();
    assert_eq!(rep, r.req_text('b'));
    assert_eq!(code_of(&rep), "NODE_NEEDS_MNEMONIC");
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(Shared::count(&net.shared.tor_starts), r.num('e'));
    assert_eq!(Shared::count(&net.shared.socks_starts), r.num('f'));
    nothing_started(&net);
    assert!(
        !net.state.node_open(),
        "the node is closed after the refusal"
    );
    assert!(!net.state.node().is_open(), "the store is closed");
    assert!(
        net.state.journal().records().is_empty(),
        "no journal record"
    );
}

#[test]
fn no_store_file_raises_no_network() {
    let r = case("open_no_store_file");
    let net = Net::with_store(Store::Missing);
    let rep = net.open();
    assert_eq!(rep, r.req_text('b'));
    assert_eq!(code_of(&rep), "NO_STORE_FILE");
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(Shared::count(&net.shared.tor_starts), r.num('e'));
    nothing_started(&net);
    assert!(
        !rep.contains(&net.path.display().to_string()),
        "no path in the reply"
    );
    assert_eq!(r.req_text('f'), "0");
    assert!(!net.path.exists(), "the refusal does not create the file");
    assert!(
        net.state.journal().records().is_empty(),
        "no journal record"
    );
}

#[test]
fn every_refusal_leaves_the_node_openable() {
    // after each refusal the next right open works and raises the network once
    let net = Net::new();
    assert_eq!(code_of(&net.open_with(WRONG)), "WRONG_PASSWORD");
    nothing_started(&net);
    assert_eq!(code_of(&net.open()), "ok");
    assert_eq!(Shared::count(&net.shared.tor_starts), 1);
    assert_eq!(code_of(&net.close()), "ok");
}
