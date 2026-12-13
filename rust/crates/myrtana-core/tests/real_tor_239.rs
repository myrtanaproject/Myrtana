//! Task 239: the working network over the REAL `tor.exe` (`CoreState::with_stores_and_default_tor`,
//! `TorNodeFactory` over `myrtana-tor`): open the node, the address is published, close, open
//! again; the node seed gives the same address. Checked against `py_node_239.json`
//! (`real_tor_open`, `real_tor_close`, `real_tor_reopen`, `real_tor_address_same_after_reopen`).
//!
//! The live test is `#[ignore]`: it needs the tor executable and takes a minute. Run:
//!   MYRTANA_TOR_PATH=... cargo test -p myrtana-core --test real_tor_239 -- --ignored --test-threads=1
//! Without `MYRTANA_TOR_PATH` (or with a path that is not a file) it FAILS with a clear text; it
//! is never skipped silently. The store access is `FastStores` (no Argon2id); the node seeds are
//! random for each run (as the reference), only flags and counts are checked.
//!
//! Not covered (the reason in each line):
//! - NO live Rust <-> Rust exchange through onion services: the messages (step 8.3) are not
//!   built, so there is nothing to send; this file checks the assembly and the publication only;
//! - the published address itself: `TorHandle::publish` does not return it; the same-address
//!   check is the derivation from the onion seed (`TorNode::onion_address` of the same seed is
//!   compared with the derivation of the node), the service is not reached through the network;
//! - RES_BUNDLE / ACK_BUNDLE / ERR_* are not handled by the route (8.3);
//! - the timer of the outgoing side does not process the send queue (8.3);
//! - the exit of the tor process is visible in the status (`tor` = false, task 240), but there is no
//!   restart;
//! - the IK seed is not pinned in memory (no mlock);
//! - the integrity events of the opening go only to the journal (`integrity_239.rs`).
mod support_238;
mod support_239;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use myrtana_core::NetStatus;
use myrtana_core::commands::{CoreState, dispatcher};
use myrtana_core::node::{SharedRandom, StoreAccess};
use myrtana_core::tor_factory::TorNodeFactory;
use myrtana_crypto::Key32;
use myrtana_ipc::{Json, Map};
use myrtana_tor::node::{NodeSeed, TorNode};
use support_238::{FastStores, TempDir, code_of, s, sha256, test_rng, window};
use support_239::{PASSWORD, case, onion_address_of};

const TOR_PATH_ENV: &str = "MYRTANA_TOR_PATH";

/// The tor executable of the environment; a failure of the test (never a skip).
fn tor_exe() -> PathBuf {
    let raw = std::env::var(TOR_PATH_ENV).unwrap_or_else(|_| {
        panic!(
            "{TOR_PATH_ENV} is not set: this live test needs the real tor executable, e.g. \
             {TOR_PATH_ENV}=\"C:/Program Files/Myrtana/tor/tor.exe\" (it is NOT skipped)"
        )
    });
    let path = PathBuf::from(raw.trim());
    assert!(
        path.is_file(),
        "{TOR_PATH_ENV} does not point to a file: the live test cannot run"
    );
    path
}

/// A random 32-byte seed of this run (SHA-256 of the clock, the process id and a tag): synthetic
/// and never written to a file of the repository.
fn random_seed(tag: &str) -> [u8; 32] {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is after 1970")
        .as_nanos();
    sha256(format!("real-tor-239-{tag}-{}-{nanos}", std::process::id()).as_bytes())
}

fn call(disp: &myrtana_ipc::Dispatcher, cmd: &str, args: &[(&str, Json)]) -> String {
    let mut m = Map::new();
    for (k, v) in args {
        m.insert(*k, v.clone());
    }
    m.insert("cmd", Json::Str(cmd.to_owned()));
    let data = Json::Obj(m).write().into_bytes();
    String::from_utf8(disp.handle(&data, Some(&window()))).expect("reply is UTF-8")
}

fn is_up(st: NetStatus) -> bool {
    st.tor && st.listener && st.socks && st.outgoing && st.publish_failures == 0
}

#[test]
#[ignore = "needs the real tor.exe, about a minute; run: MYRTANA_TOR_PATH=... cargo test -p myrtana-core --test real_tor_239 -- --ignored --test-threads=1"]
fn real_tor_open_publish_close_reopen_same_address() {
    let exe = tor_exe();
    let dir = TempDir::new();
    let path = dir.0.join("real.db");
    let onion = random_seed("onion");
    FastStores
        .create(
            &path,
            PASSWORD,
            &Key32::from_array(random_seed("ik")),
            &Key32::from_array(onion),
            &[3u8; 16],
            &[4u8; myrtana_crypto::aead::NONCE_LEN],
        )
        .expect("create the store with random node seeds");

    // the state of the product: the working network over the tor of MYRTANA_TOR_PATH
    let state = Arc::new(CoreState::with_stores_and_default_tor(
        Arc::new(FastStores),
        test_rng(2391),
    ));
    state.set_store_path(Some(path.clone()));
    state.journal().set_sink(None);
    let disp = dispatcher(Arc::clone(&state));

    // the address of the node: the derivation of the node (the same derivation as the Tor node's)
    let expected_addr = onion_address_of(&onion);
    let node_addr = TorNode::new(NodeSeed::Onion(&onion))
        .expect("a TorNode from the onion seed")
        .onion_address()
        .to_owned();
    assert_eq!(expected_addr, node_addr, "one derivation of the address");
    assert_eq!(expected_addr.len(), 62);
    assert!(expected_addr.ends_with(".onion"));

    let r_open = case("real_tor_open");
    let t = Instant::now();
    let rep = call(&disp, "open_node", &[("password", s(PASSWORD))]);
    let open_time = t.elapsed();
    assert_eq!(
        rep,
        r_open.req_text('b'),
        "open_node reply (exe {})",
        exe.display()
    );
    let st = state.net_status();
    assert!(is_up(st), "the network is up after open_node: {st:?}");
    assert_eq!(r_open.flags5('d'), "1,1,1,1,1");
    assert!(state.node_open());
    let port = state.socks_port().expect("the second Tor has a SOCKS port");
    assert!(port > 0, "SOCKS port is positive");
    println!("open_node took {open_time:?}");

    // close: everything stopped
    let r_close = case("real_tor_close");
    let rep = call(&disp, "close_node", &[]);
    assert_eq!(code_of(&rep), "ok");
    assert_eq!(state.net_status(), NetStatus::default());
    assert_eq!(state.socks_port(), None);
    assert!(!state.node_open());
    assert_eq!(r_close.flags5('b'), "0,0,0,0,0");
    assert_eq!(code_of(&call(&disp, "own_card", &[])), "NODE_NOT_OPEN");

    // reopen: the same seed, the network again, the same address
    let r_reopen = case("real_tor_reopen");
    let rep = call(&disp, "open_node", &[("password", s(PASSWORD))]);
    assert_eq!(rep, r_reopen.req_text('b'), "the reopening");
    let st = state.net_status();
    assert!(is_up(st), "the network is up after the reopening: {st:?}");
    assert_eq!(r_reopen.flags5('d'), "1,1,1,1,1");
    assert!(state.socks_port().is_some_and(|p| p > 0));
    let again = TorNode::new(NodeSeed::Onion(&onion))
        .expect("a TorNode from the same seed")
        .onion_address()
        .to_owned();
    assert_eq!(again, expected_addr, "the same address after the reopening");
    let r_addr = case("real_tor_address_same_after_reopen");
    assert_eq!(
        (
            r_addr.req_text('b'),
            r_addr.req_text('c'),
            r_addr.req_text('d')
        ),
        ("1".to_owned(), "1".to_owned(), "1".to_owned())
    );

    let rep = call(&disp, "close_node", &[]);
    assert_eq!(code_of(&rep), "ok");
    assert_eq!(state.net_status(), NetStatus::default());
}

/// The factory over a tor path that does not exist: the refusal is `TOR_START_FAILED`, the node
/// is closed, no second Tor is started (not live: no process is started).
#[test]
fn a_missing_tor_executable_is_tor_start_failed_and_closes_the_node() {
    let dir = TempDir::new();
    let path = dir.0.join("n.db");
    FastStores
        .create(
            &path,
            PASSWORD,
            &Key32::from_array(support_239::ik_seed()),
            &Key32::from_array(support_239::onion_seed()),
            &[1u8; 16],
            &[2u8; myrtana_crypto::aead::NONCE_LEN],
        )
        .expect("create the store");
    let rng: SharedRandom = Arc::new(Mutex::new(test_rng(77)));
    let missing = dir.0.join("no-such-tor.exe");
    let factory = TorNodeFactory::new(Arc::clone(&rng))
        .with_tor_path(Some(missing.clone()))
        .with_startup_timeout(Duration::from_secs(5));
    let state = Arc::new(CoreState::with_stores(
        Arc::new(FastStores),
        Box::new(factory),
        test_rng(78),
    ));
    state.set_store_path(Some(path));
    state.journal().set_sink(None);
    let disp = dispatcher(Arc::clone(&state));
    let rep = call(&disp, "open_node", &[("password", s(PASSWORD))]);
    assert_eq!(code_of(&rep), "TOR_START_FAILED");
    assert!(
        !rep.contains(&missing.display().to_string()),
        "no tor path in the reply"
    );
    assert!(!rep.contains(PASSWORD), "no password in the reply");
    assert_eq!(state.net_status(), NetStatus::default());
    assert!(!state.node_open(), "the node is closed");
    assert_eq!(code_of(&call(&disp, "own_card", &[])), "NODE_NOT_OPEN");
}

/// Without `MYRTANA_TOR_PATH` the live test panics with the explicit text (checked in-process
/// through the helper's contract: the variable name and the word "NOT skipped" are in the text).
#[test]
fn tor_exe_helper_names_the_variable_when_it_is_missing() {
    if std::env::var(TOR_PATH_ENV).is_ok() {
        // the variable is set (a live run): the helper must accept a real file or name the problem
        let result = std::panic::catch_unwind(tor_exe);
        if let Err(p) = result {
            let msg = p
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .expect("a text panic");
            assert!(
                msg.contains(TOR_PATH_ENV),
                "the text names the variable: {msg}"
            );
        }
        return;
    }
    let p = std::panic::catch_unwind(tor_exe).expect_err("an unset variable must fail");
    let msg = p
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .expect("a text panic");
    assert!(
        msg.contains(TOR_PATH_ENV) && msg.contains("NOT skipped"),
        "{msg}"
    );
}
