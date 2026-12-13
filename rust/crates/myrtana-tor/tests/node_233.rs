//! Task 233, steps 6.3 / 6.5: `TorNode` / `NodeSeed` secrets that do not need a running Tor
//! (`test_t165_tor_secrets.py`), and `check_port_owner_with`.
//!
//! Compared with the Python reference `tests/data/proto_233/py_onion_233.json`, record tor_keys-00:
//!   a  SHA-256 of the offline synthetic node address (seed = SHA-512("myrtana-233-synthetic-seed"));
//!   b  a second node of the same seed has the same address;
//!   d  the keys are gone after `stop()` (`has_keys()` is false);
//!   f  `start()` without a seed after `stop()`: the KEYS_ERASED text;
//!   g  `start()` with a foreign seed: the SEED_DOES_NOT_MATCH text;
//!   h  restart with the same seed restores the keys and the same address (the part up to the
//!      launch of tor; the launch itself and the ADD_ONION answer are in `real_tor_233`).
//! Not observable in Rust and so not compared: e (every secret byte is zero after stop): the
//! buffers are `SecretBytes` / `Key32`, zeroed on drop, with no accessor; c (publish returned the
//! address) needs Tor: `real_tor_233`.
//! Also: `ValueError` texts of an empty master seed and a wrong onion_seed length, the redacted
//! `Debug`, `NODE_NOT_STARTED`, `check_port_owner_with`. No Tor is started: the tor path of the
//! nodes is a file that does not exist.

mod support_233;

use std::collections::BTreeSet;
use std::path::PathBuf;

#[cfg(not(windows))]
use myrtana_tor::node::listener_pids;
use myrtana_tor::node::{
    MASTER_SEED_EMPTY_TEXT, NodeSeed, ONION_SEED_LEN_TEXT, TorNode, check_port_owner_with,
};
use myrtana_tor::safecookie::NONCE_LEN;
use myrtana_tor::{OnionError, texts};
use sha2::{Digest, Sha512};
use support_233::{record, sha256_hex};

fn seed() -> Vec<u8> {
    Sha512::digest(b"myrtana-233-synthetic-seed").to_vec()
}

fn other_seed() -> Vec<u8> {
    Sha512::digest(b"myrtana-233-other-seed").to_vec()
}

fn node(seed: &[u8]) -> TorNode {
    let mut n = TorNode::new(NodeSeed::Master(seed)).expect("node");
    n.set_tor_path(Some(PathBuf::from("this-tor-does-not-exist.exe")));
    n
}

fn fill(n: &mut [u8; NONCE_LEN]) {
    n.fill(0x42); // never reached: no tor is started in this file
}

#[test]
fn address_of_the_synthetic_seed_matches_the_reference_hash() {
    let r = record("tor_keys-00");
    let n = node(&seed());
    assert_eq!(sha256_hex(n.onion_address().as_bytes()), r.req_text('a'));
    // a second node of the same seed: the same address (field b = "1")
    assert_eq!(r.req_text('b'), "1");
    assert_eq!(node(&seed()).onion_address(), n.onion_address());
    // another seed: another address
    assert_ne!(node(&other_seed()).onion_address(), n.onion_address());
    // form: 56 base32 characters and ".onion"
    let a = n.onion_address();
    let body = a.strip_suffix(".onion").expect("suffix");
    assert_eq!(body.len(), 56);
    assert!(
        body.bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    );
}

#[test]
fn keys_are_erased_after_stop_and_the_address_stays() {
    let r = record("tor_keys-00");
    assert_eq!(r.req_text('d'), "1");
    let mut n = node(&seed());
    let addr = n.onion_address().to_owned();
    assert!(n.has_keys());
    assert!(!n.is_running());
    assert!(format!("{n:?}").contains("keys=present"));
    n.stop();
    assert!(!n.has_keys(), "the keys are gone after stop()");
    assert_eq!(n.onion_address(), addr);
    assert!(format!("{n:?}").contains("keys=erased"));
    n.stop(); // harmless the second time
    assert!(!n.has_keys());
    assert_eq!(n.onion_address(), addr);
}

#[test]
fn start_after_stop_without_a_seed_says_keys_erased() {
    let r = record("tor_keys-00");
    let mut n = node(&seed());
    n.stop();
    let e = n.start(None, &mut fill).expect_err("keys are erased");
    assert_eq!(e.to_string(), r.req_text('f'));
    assert_eq!(
        e.to_string(),
        "node was stopped and its keys were erased: pass master_seed= or onion_seed= to start() to start it again"
    );
    assert_eq!(texts::KEYS_ERASED, e.to_string());
    assert!(matches!(e, OnionError::Tor(_)));
    assert!(!n.has_keys());
}

#[test]
fn start_with_a_foreign_seed_is_refused() {
    let r = record("tor_keys-00");
    let mut n = node(&seed());
    n.stop();
    let foreign = other_seed();
    let e = n
        .start(Some(NodeSeed::Master(&foreign)), &mut fill)
        .expect_err("foreign seed");
    assert_eq!(e.to_string(), r.req_text('g'));
    assert_eq!(
        e.to_string(),
        "the given seed does not match the address of this node"
    );
    assert_eq!(texts::SEED_DOES_NOT_MATCH, e.to_string());
    assert!(!n.has_keys(), "a refused seed does not bring the keys back");
    // the same on a node that was never stopped: refused, the keys stay
    let mut m = node(&seed());
    let e = m
        .start(Some(NodeSeed::Master(&foreign)), &mut fill)
        .expect_err("foreign seed");
    assert_eq!(e.to_string(), texts::SEED_DOES_NOT_MATCH);
    assert!(m.has_keys());
    // an onion seed of another address is refused with the same text
    let e = m
        .start(Some(NodeSeed::Onion(&[9u8; 32])), &mut fill)
        .expect_err("foreign onion seed");
    assert_eq!(e.to_string(), texts::SEED_DOES_NOT_MATCH);
}

#[test]
fn restart_with_the_same_seed_brings_the_keys_and_the_address_back() {
    let r = record("tor_keys-00");
    assert_eq!(r.req_text('h'), "1");
    let s = seed();
    let mut n = node(&s);
    let addr = n.onion_address().to_owned();
    n.stop();
    assert!(!n.has_keys());
    // the right seed is accepted; the launch then fails on the missing tor file, not on the seed
    let e = n
        .start(Some(NodeSeed::Master(&s)), &mut fill)
        .expect_err("no tor at that path");
    assert_ne!(e.to_string(), texts::SEED_DOES_NOT_MATCH);
    assert_ne!(e.to_string(), texts::KEYS_ERASED);
    assert!(n.has_keys(), "the keys are back");
    assert_eq!(n.onion_address(), addr);
    assert_eq!(sha256_hex(n.onion_address().as_bytes()), r.req_text('a'));
    assert!(!n.is_running());
    n.stop();
    assert!(!n.has_keys());
}

#[test]
fn master_and_onion_seed_give_the_same_node_through_the_derivation() {
    // the onion seed derived from a master seed is the one a stored `onion_seed` carries, but
    // this crate takes it only through NodeSeed: two nodes of one master seed agree, an onion
    // seed of 32 bytes gives its own stable address
    let o = [5u8; 32];
    let a = TorNode::new(NodeSeed::Onion(&o)).expect("onion node");
    let b = TorNode::new(NodeSeed::Onion(&o)).expect("onion node");
    assert_eq!(a.onion_address(), b.onion_address());
    assert_ne!(
        a.onion_address(),
        TorNode::new(NodeSeed::Onion(&[6u8; 32]))
            .expect("n")
            .onion_address()
    );
    let mut a = a;
    a.stop();
    // restart of an onion-seed node with the same onion seed
    a.set_tor_path(Some(PathBuf::from("this-tor-does-not-exist.exe")));
    let e = a
        .start(Some(NodeSeed::Onion(&o)), &mut fill)
        .expect_err("no tor");
    assert_ne!(e.to_string(), texts::SEED_DOES_NOT_MATCH);
    assert!(a.has_keys());
}

#[test]
fn value_errors_of_the_seeds() {
    let e = TorNode::new(NodeSeed::Master(&[])).expect_err("empty master seed");
    assert_eq!(e.0, "master seed: non-empty bytes");
    assert_eq!(e.0, MASTER_SEED_EMPTY_TEXT);
    for len in [0usize, 1, 31, 33, 64] {
        let v = vec![1u8; len];
        let e = TorNode::new(NodeSeed::Onion(&v)).expect_err("bad onion seed length");
        assert_eq!(e.0, "onion_seed: exactly 32 bytes", "len {len}");
        assert_eq!(e.0, ONION_SEED_LEN_TEXT);
    }
    // 32 bytes are accepted; a master seed of one byte too
    assert!(TorNode::new(NodeSeed::Onion(&[1u8; 32])).is_ok());
    assert!(TorNode::new(NodeSeed::Master(&[1u8])).is_ok());
    // the same errors through start(seed)
    let mut n = node(&seed());
    let e = n
        .start(Some(NodeSeed::Onion(&[1u8; 31])), &mut fill)
        .expect_err("bad length");
    assert!(matches!(e, OnionError::Value(_)));
    assert_eq!(e.to_string(), "onion_seed: exactly 32 bytes");
    let e = n
        .start(Some(NodeSeed::Master(&[])), &mut fill)
        .expect_err("empty");
    assert_eq!(e.to_string(), "master seed: non-empty bytes");
    assert!(n.has_keys(), "a bad seed does not touch the keys");
}

#[test]
fn debug_output_hides_seeds_and_addresses() {
    let s = seed();
    let d = format!("{:?}", NodeSeed::Master(&s));
    assert_eq!(d, "NodeSeed::Master(redacted)");
    assert_eq!(
        format!("{:?}", NodeSeed::Onion(&[7u8; 32])),
        "NodeSeed::Onion(redacted)"
    );
    let n = node(&s);
    let d = format!("{n:?}");
    assert_eq!(d, "TorNode(running=false, keys=present, services=0)");
    assert!(!d.contains(n.onion_address().trim_end_matches(".onion")));
}

#[test]
fn publish_before_start_says_node_not_started() {
    let mut n = node(&seed());
    let e = n.publish(None).expect_err("not started");
    assert_eq!(e.text(), "node not started");
    assert_eq!(e.text(), texts::NODE_NOT_STARTED);
    n.stop();
    let e = n
        .publish(Some(&[(80, "127.0.0.1:1")]))
        .expect_err("stopped");
    assert_eq!(e.text(), texts::NODE_NOT_STARTED);
    assert_eq!(n.log_text(), "", "no tor, no log");
}

#[test]
fn port_owner_is_checked_against_the_pid() {
    let one = |p: u32| -> BTreeSet<u32> { [p].into_iter().collect() };
    // no table: no check (the behaviour outside Windows)
    assert_eq!(check_port_owner_with(None, 100), Ok(()));
    // held by the tor process alone
    assert_eq!(check_port_owner_with(Some(&one(100)), 100), Ok(()));
    // held by another process
    let e = check_port_owner_with(Some(&one(200)), 100).expect_err("foreign");
    assert_eq!(e.text(), "the tor port is held by another process");
    assert_eq!(e.text(), texts::TOR_PORT_FOREIGN);
    // held by tor and another process: foreign
    let two: BTreeSet<u32> = [100, 200].into_iter().collect();
    assert!(check_port_owner_with(Some(&two), 100).is_err());
    // nobody holds it: not "tor alone"
    assert!(check_port_owner_with(Some(&BTreeSet::new()), 100).is_err());
}

#[cfg(not(windows))]
#[test]
fn listener_pids_is_unknown_outside_windows() {
    // As the Python reference: no table outside Windows, so the owner of the port is not checked.
    // The Windows table is tested in `windows_233.rs`.
    assert_eq!(listener_pids(1), None);
    assert_eq!(myrtana_tor::node::check_port_owner(1, 1), Ok(()));
}
