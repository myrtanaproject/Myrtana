//! Task 242c (step 8.4): the emergency wipe — the window commands `emergency_wipe` and `shutdown`
//! (`core_entry.py:2434-2620`, the tests `test_emergency_wipe.py`, `test_t135_emergency.py`,
//! `test_emergency_wipe_steps.py`). As the reference: the secrets in memory are wiped and the node
//! is closed, the store files are neither deleted nor changed (so the same password opens the
//! node again), a repeat is `NODE_NOT_OPEN`, both commands are only for the window.
//! Synthetic data only: the stores are created by the core in the test's own temporary folder,
//! the network is fake; the replies are never printed.
mod support_238;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use myrtana_core::commands::{
    CoreState, EMERGENCY_COMMANDS, EMERGENCY_STEP_FAILED_LOG, EMERGENCY_WIPE_LOG, EXIT_OK,
    LOGGER_CORE, SHUTDOWN_EXIT_DELAY, SHUTDOWN_LOG, TorFactory, TorHandle, TorStartError,
    WINDOW_ONLY_COMMANDS, dispatcher, handlers, shutdown,
};
use myrtana_crypto::Key32;
use myrtana_ipc::{Json, Map};
use support_238::{FastStores, Node, PASSWORD, TempDir, code_of, obj, s, sha256, test_rng};

const OK: &str = r#"{"ok":true}"#;
/// Task 242d: `shutdown` is not registered in [`dispatcher`] (the owner's decision of
/// 2026-12-10); the channel answers as for any unknown command.
const UNKNOWN_CMD: &str = r#"{"ok":false,"code":"UNKNOWN_CMD"}"#;

fn pw() -> (&'static str, Json) {
    ("password", s(PASSWORD))
}

/// `create_node` in the node's own temporary folder; the mnemonic of the reply is returned
/// (kept only to check that no later reply carries it).
fn create(n: &Node) -> String {
    assert_test_path(&n.path);
    let rep = n.call("create_node", &[pw()]);
    assert_eq!(code_of(&rep), "ok", "create_node");
    assert!(n.is_open());
    obj(&rep)
        .get("mnemonic")
        .and_then(Json::as_str)
        .expect("the mnemonic of create_node")
        .to_owned()
}

/// The store of a test lies under the temporary folder of the process, never in a real profile.
fn assert_test_path(path: &Path) {
    let tmp = std::env::temp_dir();
    assert!(
        path.starts_with(&tmp),
        "the store is in the temporary folder"
    );
    let text = path.to_string_lossy().to_lowercase();
    for real in [
        "\\myrtana\\keys.sqlite",
        "documents\\myrtana",
        "myrtana_n3",
        "share\\node",
    ] {
        assert!(!text.contains(real), "not a real profile");
    }
}

fn folder(n: &Node) -> PathBuf {
    n.path.parent().expect("the store folder").to_path_buf()
}

/// The names of the files in the store folder.
fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .expect("read the store folder")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// The SHA-256 of every file of the store folder.
fn digests(dir: &Path) -> BTreeMap<String, [u8; 32]> {
    names(dir)
        .into_iter()
        .map(|name| {
            let data = std::fs::read(dir.join(&name)).expect("read a store file");
            (name, sha256(&data))
        })
        .collect()
}

fn core_messages(state: &CoreState) -> Vec<&'static str> {
    state
        .journal()
        .records()
        .into_iter()
        .filter(|r| r.logger == LOGGER_CORE)
        .map(|r| r.message)
        .collect()
}

/// An `exit_fn` that records its codes instead of exiting.
fn exit_recorder(state: &CoreState) -> mpsc::Receiver<i32> {
    let (tx, rx) = mpsc::channel();
    let tx = std::sync::Mutex::new(tx);
    state.set_exit_fn(Some(Arc::new(move |code| {
        let _ = tx.lock().expect("exit channel").send(code);
    })));
    rx
}

/// Nothing secret in a text: the password, the mnemonic, its words of 4+ letters as a phrase,
/// the paths of the store, the address.
fn assert_clean(text: &str, mnemonic: &str, n: &Node) {
    assert!(!text.contains(PASSWORD), "no password");
    assert!(!text.contains(mnemonic), "no mnemonic");
    let words: Vec<&str> = mnemonic.split(' ').collect();
    for pair in words.windows(2) {
        assert!(!text.contains(&pair.join(" ")), "no part of the mnemonic");
    }
    let dir = folder(n);
    for p in [n.path.to_string_lossy(), dir.to_string_lossy()] {
        assert!(!text.contains(p.as_ref()), "no path");
        assert!(
            !text.contains(&p.replace('\\', "\\\\")),
            "no path (escaped)"
        );
    }
    assert!(!text.contains("onion"), "no address");
}

#[test]
fn the_emergency_commands_are_not_in_the_table_of_8_1_8_2() {
    let n = Node::new();
    let names: Vec<String> = handlers(Arc::clone(&n.state))
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    for cmd in EMERGENCY_COMMANDS {
        assert!(!names.iter().any(|x| x == cmd), "{cmd}: its own table");
        assert!(!WINDOW_ONLY_COMMANDS.contains(&cmd));
    }
    assert_eq!(EMERGENCY_COMMANDS, ["emergency_wipe", "shutdown"]);
}

#[test]
fn emergency_wipe_of_an_open_node_closes_it_and_keeps_the_store_files() {
    let n = Node::new();
    let mnemonic = create(&n);
    let dir = folder(&n);
    let names_before = names(&dir);
    assert!(n.path.is_file());
    assert!(n.state.tor_running());
    assert_eq!(n.tor.stops.load(Ordering::SeqCst), 0);

    let rep = n.call("emergency_wipe", &[]);
    assert_eq!(rep, OK, "the reply is {{}}");
    assert!(!n.is_open(), "the node is closed");
    assert!(!n.state.tor_running(), "Tor is stopped");
    assert_eq!(
        n.tor.stops.load(Ordering::SeqCst),
        1,
        "the node's Tor stopped once"
    );
    assert_eq!(n.state.ik_seed_pinned(), None, "the pinned IK seed is gone");
    assert_eq!(n.state.tofu_len(), 0);
    assert_eq!(n.state.card_imports_pending(), 0);
    let st = n.state.net_status();
    assert!(!st.tor && !st.outgoing, "the network is down");

    // As the reference (test_06_storage_files_kept): the files stay, none added or removed.
    assert!(n.path.is_file(), "the store file is kept");
    assert!(std::fs::metadata(&n.path).expect("meta").len() > 0);
    assert_eq!(names(&dir), names_before, "no file added or removed");

    // The journal: only the fact of the wipe.
    assert_eq!(core_messages(&n.state), [EMERGENCY_WIPE_LOG]);
    assert_clean(&rep, &mnemonic, &n);
}

#[test]
fn a_repeated_emergency_wipe_is_node_not_open_and_changes_nothing() {
    let n = Node::new();
    let mnemonic = create(&n);
    assert_eq!(n.call("emergency_wipe", &[]), OK);
    let dir = folder(&n);
    let before = digests(&dir);

    let rep = n.call("emergency_wipe", &[]);
    assert_eq!(code_of(&rep), "NODE_NOT_OPEN");
    assert_eq!(rep, r#"{"ok":false,"code":"NODE_NOT_OPEN"}"#);
    assert!(!n.is_open());
    assert_eq!(digests(&dir), before, "the store files are untouched");
    assert_eq!(n.tor.stops.load(Ordering::SeqCst), 1, "no second stop");
    assert_eq!(
        core_messages(&n.state),
        [EMERGENCY_WIPE_LOG],
        "no second wipe"
    );
    assert_clean(&rep, &mnemonic, &n);

    // A node that was never opened: NODE_NOT_OPEN as well.
    let fresh = Node::new();
    let rep = fresh.call("emergency_wipe", &[]);
    assert_eq!(code_of(&rep), "NODE_NOT_OPEN");
    assert!(!fresh.file_exists(), "nothing created");
}

#[test]
fn both_commands_without_the_window_role_are_forbidden_and_touch_nothing() {
    let n = Node::new();
    let mnemonic = create(&n);
    let exits = exit_recorder(&n.state);
    let dir = folder(&n);
    let before = digests(&dir);
    for label in ["none", "core", "other", "empty", "bare"] {
        let peer = support_238::peer_of_label(label);
        for cmd in EMERGENCY_COMMANDS {
            // Task 242d: `shutdown` is not in the dispatcher at all.
            let code = if cmd == "shutdown" {
                "UNKNOWN_CMD"
            } else {
                "FORBIDDEN_ROLE"
            };
            let rep = n.call_as(peer.as_ref(), cmd, &[]);
            assert_eq!(
                rep,
                format!(r#"{{"ok":false,"code":"{code}"}}"#),
                "{label} {cmd}"
            );
            assert_clean(&rep, &mnemonic, &n);
            // The role comes before the arguments.
            let rep = n.call_as(peer.as_ref(), cmd, &[("x", Json::Int(1))]);
            assert_eq!(code_of(&rep), code, "{label} {cmd} with an argument");
        }
    }
    assert!(n.is_open(), "the node is still open");
    assert!(n.state.tor_running(), "Tor still runs");
    assert_eq!(n.tor.stops.load(Ordering::SeqCst), 0);
    assert!(core_messages(&n.state).is_empty(), "no wipe happened");
    assert_eq!(digests(&dir), before, "the store files: the same SHA-256");
    std::thread::sleep(Duration::from_millis(500));
    assert!(exits.try_recv().is_err(), "no exit");
}

#[test]
fn an_extra_argument_from_the_window_is_bad_arg_and_wipes_nothing() {
    let n = Node::new();
    create(&n);
    let exits = exit_recorder(&n.state);
    for cmd in EMERGENCY_COMMANDS {
        let rep = n.call(cmd, &[("x", Json::Int(1))]);
        // Task 242d: `shutdown` is not in the dispatcher at all.
        let code = if cmd == "shutdown" {
            "UNKNOWN_CMD"
        } else {
            "BAD_ARG"
        };
        assert_eq!(code_of(&rep), code, "{cmd}");
    }
    assert!(n.is_open());
    std::thread::sleep(Duration::from_millis(500));
    assert!(exits.try_recv().is_err(), "no exit");
}

#[test]
fn after_the_wipe_the_same_password_opens_the_kept_store() {
    // The reference keeps the store (core_entry.py:2454 "The store files are not deleted or
    // changed"): the wipe is of the memory, the encrypted store stays for the owner.
    let n = Node::new();
    let mnemonic = create(&n);
    let card = n.own_card();
    assert_eq!(n.call("emergency_wipe", &[]), OK);
    assert!(!n.is_open());

    let rep = n.call("open_node", &[pw()]);
    assert_eq!(rep, OK, "open_node after the wipe");
    assert!(n.is_open());
    assert_eq!(n.own_card(), card, "the same node");
    assert_clean(&rep, &mnemonic, &n);

    // A wrong password is still refused.
    assert_eq!(n.call("close_node", &[]), OK);
    let rep = n.call("open_node", &[("password", s("wrong-password-242c"))]);
    assert_eq!(code_of(&rep), "WRONG_PASSWORD");
    assert!(!n.is_open());
}

#[test]
fn shutdown_wipes_and_exits_with_code_zero_after_the_reply() {
    let n = Node::new();
    let mnemonic = create(&n);
    let exits = exit_recorder(&n.state);
    let dir = folder(&n);
    let names_before = names(&dir);

    // Task 242d: through the channel `shutdown` is an unknown command and does nothing.
    assert_eq!(n.call("shutdown", &[]), UNKNOWN_CMD);
    assert!(n.is_open(), "no wipe through the dispatcher");
    assert!(core_messages(&n.state).is_empty());

    // The function itself (a direct call).
    let fields = shutdown(&n.state, SHUTDOWN_EXIT_DELAY).expect("shutdown");
    let rep = Json::Obj(fields).write();
    assert_eq!(rep, "{}", "the reply is {{}}");
    assert!(!n.is_open(), "the wipe is done before the reply");
    assert!(!n.state.tor_running());
    assert!(exits.try_recv().is_err(), "the exit comes after the reply");
    let code = exits
        .recv_timeout(Duration::from_secs(5))
        .expect("the exit is called");
    assert_eq!(code, EXIT_OK);
    assert!(
        exits.recv_timeout(Duration::from_millis(500)).is_err(),
        "one exit"
    );

    assert_eq!(core_messages(&n.state), [EMERGENCY_WIPE_LOG, SHUTDOWN_LOG]);
    assert!(n.path.is_file(), "the store file is kept");
    assert_eq!(names(&dir), names_before);
    assert_clean(&rep, &mnemonic, &n);
}

#[test]
fn shutdown_without_an_open_node_is_not_node_not_open() {
    let n = Node::new();
    let exits = exit_recorder(&n.state);
    // Task 242d: through the channel — an unknown command; the function — `{}`.
    assert_eq!(n.call("shutdown", &[]), UNKNOWN_CMD);
    let fields = shutdown(&n.state, SHUTDOWN_EXIT_DELAY).expect("shutdown");
    assert_eq!(Json::Obj(fields).write(), "{}");
    let code = exits
        .recv_timeout(Duration::from_secs(5))
        .expect("the exit is called");
    assert_eq!(code, EXIT_OK);
    assert!(!n.file_exists(), "nothing created");
    assert_eq!(core_messages(&n.state), [EMERGENCY_WIPE_LOG, SHUTDOWN_LOG]);
}

#[test]
fn the_wipe_of_a_fresh_state_is_true_and_logs_only_the_fact() {
    let n = Node::new();
    assert!(n.state.emergency_wipe());
    assert!(n.state.emergency_wipe(), "a repeat is safe");
    assert_eq!(
        core_messages(&n.state),
        [EMERGENCY_WIPE_LOG, EMERGENCY_WIPE_LOG]
    );
    assert!(
        !core_messages(&n.state)
            .iter()
            .any(|m| m.starts_with(EMERGENCY_STEP_FAILED_LOG)),
        "no step failed"
    );
}

// ------------------------------------------------------------------------------ a hanging Tor

struct HangingTor {
    stops: Arc<AtomicUsize>,
}

struct HangingHandle {
    stops: Arc<AtomicUsize>,
}

impl TorHandle for HangingHandle {
    fn stop(&mut self) {
        std::thread::sleep(Duration::from_secs(3));
        self.stops.fetch_add(1, Ordering::SeqCst);
    }
}

impl TorFactory for HangingTor {
    fn start(&self, _onion_seed: &Key32) -> Result<Box<dyn TorHandle>, TorStartError> {
        Ok(Box::new(HangingHandle {
            stops: Arc::clone(&self.stops),
        }))
    }
}

fn request(cmd: &str, args: &[(&str, Json)]) -> Vec<u8> {
    let mut m = Map::new();
    for (k, v) in args {
        m.insert(*k, v.clone());
    }
    m.insert("cmd", Json::Str(cmd.to_owned()));
    Json::Obj(m).write().into_bytes()
}

#[test]
fn a_hanging_tor_does_not_delay_the_wipe_and_the_secrets_go_first() {
    let dir = TempDir::new();
    let path = dir.0.join("n.db");
    assert_test_path(&path);
    let stops = Arc::new(AtomicUsize::new(0));
    let state = Arc::new(CoreState::with_stores(
        Arc::new(FastStores),
        Box::new(HangingTor {
            stops: Arc::clone(&stops),
        }),
        test_rng(0x242c),
    ));
    state.set_store_path(Some(path.clone()));
    let disp = dispatcher(Arc::clone(&state));
    let rep = String::from_utf8(disp.handle(&request("create_node", &[pw()]), None)).expect("utf8");
    assert_eq!(code_of(&rep), "ok");
    assert!(state.node_open());

    let started = Instant::now();
    let ok = state.emergency_wipe_with(Duration::from_secs(2), Duration::from_millis(300));
    let took = started.elapsed();
    assert!(!ok, "phase 2 did not finish in time");
    assert!(
        took < Duration::from_millis(2500),
        "bounded by the timeouts"
    );
    assert!(!state.node_open(), "the node (the keys) closed before Tor");
    assert_eq!(state.ik_seed_pinned(), None);
    assert_eq!(stops.load(Ordering::SeqCst), 0, "Tor is still stopping");
    assert_eq!(
        core_messages(&state),
        [EMERGENCY_WIPE_LOG],
        "phase 1 finished"
    );
    assert!(path.is_file(), "the store file is kept");
    drop(disp);
    drop(state);
    drop(dir);
}
