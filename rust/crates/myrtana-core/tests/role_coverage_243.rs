//! Task 243, steps 8.5-8.6: the roles of every command of the core dispatcher, self-contained.
//!
//! The dispatcher ([`dispatcher`]) joins three tables: [`handlers`] (steps 8.1-8.2),
//! [`contacts_file_handlers`] (task 242b) and [`emergency_handlers`] (task 242c). The reference is
//! Python's `handlers()` (`crypto/v2/core_entry.py:2388-2445`): a command wrapped in
//! `_window_only` answers `FORBIDDEN_ROLE` to any connection that is not the window role, before
//! the arguments; `open_node`, `create_node`, `close_node` are not role-checked.
//!
//! Every test here is without side effects: the node is never opened, the store path of the
//! state is a folder that does not exist and is never created, the Tor factory refuses, and the
//! path arguments of the contacts file point into that missing folder.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use myrtana_core::commands::{
    CONTACTS_FILE_COMMANDS, CoreState, OPEN_COMMANDS, TorFactory, TorHandle, TorStartError,
    WINDOW_ONLY_COMMANDS, contacts_file_handlers, dispatcher, emergency_handlers, handlers,
};
use myrtana_crypto::Key32;
use myrtana_ipc::{Dispatcher, Json, Map, Peer, ROLE_WINDOW};

const FORBIDDEN: &str = r#"{"ok":false,"code":"FORBIDDEN_ROLE"}"#;
const UNKNOWN: &str = r#"{"ok":false,"code":"UNKNOWN_CMD"}"#;

/// The emergency table (task 242c); `shutdown` is deliberately not registered (task 242d).
const EMERGENCY_COMMANDS: [&str; 1] = ["emergency_wipe"];

/// The Python commands wrapped in `_window_only` that the Rust dispatcher does not have yet
/// (`core_entry.py:2424`, `2438`, `2440-2441`).
const REFERENCE_WINDOW_ONLY_NOT_PORTED: [&str; 4] =
    ["delivery", "shutdown", "messages_list", "message_get"];

/// A Tor factory that is never expected to run (the node is never opened here).
struct RefusingTor;

impl TorFactory for RefusingTor {
    fn start(&self, _onion_seed: &Key32) -> Result<Box<dyn TorHandle>, TorStartError> {
        Err(TorStartError)
    }
}

/// A state over a store folder that does not exist; the folder is returned for the checks.
fn fresh() -> (Arc<CoreState>, PathBuf) {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "myrtana-role-243-{}-{}-missing",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    assert!(!dir.exists(), "the test folder must not exist");
    let rng = Box::new(|buf: &mut [u8]| buf.fill(0x5a));
    let state = Arc::new(CoreState::new(Box::new(RefusingTor), rng));
    state.set_store_path(Some(dir.join("keys.sqlite")));
    (state, dir)
}

fn role(r: &str) -> Option<Peer> {
    Some(Peer {
        role: Some(r.to_owned()),
        ..Peer::default()
    })
}

/// Every peer that is not the window: no peer, a peer without role and identity, the other
/// roles, look-alikes of the window role, and a role-less peer with a foreign identity.
fn non_window_peers() -> Vec<(&'static str, Option<Peer>)> {
    vec![
        ("none", None),
        ("bare", Some(Peer::default())),
        ("core", role("core")),
        ("channel", role("channel")),
        ("other", role("other")),
        ("empty", role("")),
        ("upper", role("WINDOW")),
        ("title", role("Window")),
        ("space", role(" window")),
        ("trail", role("window ")),
        ("nul", role("window\0")),
        (
            "core+sid",
            Some(Peer {
                role: Some("core".to_owned()),
                peer_sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
                peer_uid: Some(u32::MAX),
            }),
        ),
        (
            "foreign-id",
            Some(Peer {
                role: None,
                peer_sid: Some("S-1-0-0".to_owned()),
                peer_uid: Some(u32::MAX),
            }),
        ),
    ]
}

fn window() -> Option<Peer> {
    role(ROLE_WINDOW)
}

fn s(text: &str) -> Json {
    Json::Str(text.to_owned())
}

fn call(d: &Dispatcher, peer: Option<&Peer>, cmd: &str, args: &[(&str, Json)]) -> String {
    let mut m = Map::new();
    for (k, v) in args {
        m.insert(*k, v.clone());
    }
    m.insert("cmd", s(cmd));
    let out = d.handle(Json::Obj(m).write().as_bytes(), peer);
    String::from_utf8(out).expect("utf-8 reply")
}

fn code_of(reply: &str) -> String {
    let Some(Json::Obj(m)) = Json::parse(reply) else {
        panic!("reply is not an object: {reply}");
    };
    match m.get("ok") {
        Some(Json::Bool(true)) => "ok".to_owned(),
        _ => m
            .get("code")
            .and_then(Json::as_str)
            .expect("code of a refusal")
            .to_owned(),
    }
}

fn registered(state: &Arc<CoreState>) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    for (n, _) in handlers(Arc::clone(state)) {
        out.push(("handlers", n));
    }
    for (n, _) in contacts_file_handlers(Arc::clone(state)) {
        out.push(("contacts_file_handlers", n));
    }
    for (n, _) in emergency_handlers(Arc::clone(state)) {
        out.push(("emergency_handlers", n));
    }
    out
}

/// Arguments shaped as the command expects (placeholders, no secrets); the path arguments point
/// into the missing folder.
fn plausible_args(cmd: &str, dir: &std::path::Path) -> Vec<(&'static str, Json)> {
    let zeros = "0".repeat(32);
    let file = dir.join("contacts.myrc").to_string_lossy().into_owned();
    match cmd {
        "own_card" | "contacts_list" | "tofu_pending" | "emergency_wipe" => vec![],
        "restore_node" => vec![
            ("password", s("placeholder")),
            ("mnemonic", s("placeholder")),
        ],
        "card_import_prepare" => vec![("card", s("placeholder"))],
        "card_import_confirm" => vec![("token", s(&zeros)), ("display_name", s("X"))],
        "tofu_answer" => vec![("id", s(&zeros)), ("accept", Json::Bool(false))],
        "export_contacts" | "import_contacts" => {
            vec![("password", s("placeholder")), ("path", s(&file))]
        }
        other => panic!("no arguments for {other}"),
    }
}

/// The refusal of a window-only command to every non-window peer: with the expected
/// arguments, with none, and with an unknown one (the role comes before the arguments).
/// Nothing is created and the node stays closed.
fn assert_window_only(cmd: &str) {
    let (state, dir) = fresh();
    let d = dispatcher(Arc::clone(&state));
    let arg_sets = [
        plausible_args(cmd, &dir),
        vec![],
        vec![("zz", Json::Int(1))],
        vec![("peer", s(ROLE_WINDOW))],
    ];
    for (label, peer) in non_window_peers() {
        for args in &arg_sets {
            let rep = call(&d, peer.as_ref(), cmd, args);
            assert_eq!(rep, FORBIDDEN, "{cmd} as {label} with {} args", args.len());
        }
    }
    // The window passes the role gate: an unknown argument is the command's own BAD_ARG.
    let rep = call(&d, window().as_ref(), cmd, &[("zz", Json::Int(1))]);
    assert_eq!(
        code_of(&rep),
        "BAD_ARG",
        "{cmd} as window with an unknown argument"
    );
    assert!(!state.node_open(), "{cmd}: the node stays closed");
    assert!(!dir.exists(), "{cmd}: nothing was created");
}

// ------------------------------------------------------------------ the inventory

#[test]
fn the_dispatcher_has_exactly_the_known_commands() {
    let (state, _dir) = fresh();
    let names = registered(&state);
    let mut expected: Vec<&str> = Vec::new();
    expected.extend(OPEN_COMMANDS);
    expected.extend(WINDOW_ONLY_COMMANDS);
    expected.extend(CONTACTS_FILE_COMMANDS);
    expected.extend(EMERGENCY_COMMANDS);
    let mut got: Vec<&str> = names.iter().map(|(_, n)| n.as_str()).collect();
    got.sort_unstable();
    let before = got.len();
    got.dedup();
    assert_eq!(got.len(), before, "a command is in two tables");
    expected.sort_unstable();
    assert_eq!(got, expected);
    assert_eq!(got.len(), 13);
    // Each of them is reachable through the dispatcher (never UNKNOWN_CMD from the window).
    let d = dispatcher(Arc::clone(&state));
    for name in got {
        let rep = call(&d, window().as_ref(), name, &[("zz", Json::Int(1))]);
        assert_ne!(rep, UNKNOWN, "{name} is registered");
    }
}

#[test]
fn every_registered_command_is_open_or_refuses_every_non_window_peer() {
    // A command added later without `window_only` and not listed as open fails here.
    let (state, dir) = fresh();
    let d = dispatcher(Arc::clone(&state));
    for (table, name) in registered(&state) {
        if OPEN_COMMANDS.contains(&name.as_str()) {
            continue;
        }
        for (label, peer) in non_window_peers() {
            for args in [vec![], vec![("zz", Json::Int(1))]] {
                let rep = call(&d, peer.as_ref(), &name, &args);
                assert_eq!(rep, FORBIDDEN, "{table}::{name} as {label}");
            }
        }
    }
    assert!(!state.node_open());
    assert!(!dir.exists());
}

// ------------------------------------------------------------------ window-only, one by one

#[test]
fn restore_node_is_window_only() {
    assert_window_only("restore_node");
}

#[test]
fn own_card_is_window_only() {
    assert_window_only("own_card");
}

#[test]
fn card_import_prepare_is_window_only() {
    assert_window_only("card_import_prepare");
}

#[test]
fn card_import_confirm_is_window_only() {
    assert_window_only("card_import_confirm");
}

#[test]
fn contacts_list_is_window_only() {
    assert_window_only("contacts_list");
}

#[test]
fn tofu_pending_is_window_only() {
    assert_window_only("tofu_pending");
}

#[test]
fn tofu_answer_is_window_only() {
    assert_window_only("tofu_answer");
}

#[test]
fn export_contacts_is_window_only() {
    assert_window_only("export_contacts");
}

#[test]
fn import_contacts_is_window_only() {
    assert_window_only("import_contacts");
}

#[test]
fn emergency_wipe_is_window_only() {
    assert_window_only("emergency_wipe");
}

#[test]
fn the_window_only_constants_cover_the_one_by_one_tests() {
    let tested = [
        "restore_node",
        "own_card",
        "card_import_prepare",
        "card_import_confirm",
        "contacts_list",
        "tofu_pending",
        "tofu_answer",
        "export_contacts",
        "import_contacts",
        "emergency_wipe",
    ];
    let mut all: Vec<&str> = Vec::new();
    all.extend(WINDOW_ONLY_COMMANDS);
    all.extend(CONTACTS_FILE_COMMANDS);
    all.extend(EMERGENCY_COMMANDS);
    all.sort_unstable();
    let mut tested = tested.to_vec();
    tested.sort_unstable();
    assert_eq!(all, tested);
}

// ------------------------------------------------------------------ open commands

#[test]
fn open_commands_answer_a_non_window_peer_with_their_own_code() {
    // Reference: `open_node`, `create_node`, `close_node` have no `_window_only`
    // (`core_entry.py:2410-2412`): never FORBIDDEN_ROLE without the `store_path` argument.
    for (label, peer) in non_window_peers() {
        let (state, dir) = fresh();
        let d = dispatcher(Arc::clone(&state));
        assert_eq!(
            code_of(&call(&d, peer.as_ref(), "close_node", &[])),
            "NODE_NOT_OPEN",
            "close_node as {label}"
        );
        assert_eq!(
            code_of(&call(
                &d,
                peer.as_ref(),
                "open_node",
                &[("password", s("placeholder"))]
            )),
            "NO_STORE_FILE",
            "open_node as {label}"
        );
        assert_eq!(
            code_of(&call(
                &d,
                peer.as_ref(),
                "create_node",
                &[("password", s("short"))]
            )),
            "PASSWORD_POLICY",
            "create_node as {label}"
        );
        // An extra argument is the command's BAD_ARG, not a role refusal.
        assert_eq!(
            code_of(&call(
                &d,
                peer.as_ref(),
                "close_node",
                &[("zz", Json::Int(1))]
            )),
            "BAD_ARG",
            "close_node with an argument as {label}"
        );
        assert!(!state.node_open());
        assert!(!dir.exists(), "{label}: nothing was created");
    }
}

#[test]
fn store_path_of_open_and_create_is_window_only() {
    // Task 234e (not in the reference): the `store_path` argument only from the window,
    // FORBIDDEN_ROLE before its value is looked at.
    for (label, peer) in non_window_peers() {
        let (state, dir) = fresh();
        let d = dispatcher(Arc::clone(&state));
        let folder = s(&dir.to_string_lossy());
        for cmd in ["open_node", "create_node"] {
            for value in [folder.clone(), Json::Int(1), s("relative"), s("")] {
                let rep = call(
                    &d,
                    peer.as_ref(),
                    cmd,
                    &[("password", s("placeholder")), ("store_path", value)],
                );
                assert_eq!(rep, FORBIDDEN, "{cmd} store_path as {label}");
            }
        }
        assert!(!state.node_open());
        assert!(!dir.exists(), "{label}: nothing was created");
    }
}

// ------------------------------------------------------------------ the reference gaps

#[test]
fn reference_window_only_commands_not_ported_are_never_open_to_a_non_window_peer() {
    // `delivery`, `shutdown`, `messages_list`, `message_get` are `_window_only` in Python. Today
    // they are not registered (UNKNOWN_CMD); once ported they must refuse a non-window peer.
    let (state, dir) = fresh();
    let d = dispatcher(Arc::clone(&state));
    for cmd in REFERENCE_WINDOW_ONLY_NOT_PORTED {
        for (label, peer) in non_window_peers() {
            let rep = call(&d, peer.as_ref(), cmd, &[]);
            assert!(
                rep == UNKNOWN || rep == FORBIDDEN,
                "{cmd} as {label}: {rep}"
            );
        }
    }
    assert!(!state.node_open());
    assert!(!dir.exists());
}

#[test]
fn shutdown_is_not_reachable_through_the_dispatcher() {
    // Task 242d (the owner's decision): not registered, so even the window gets UNKNOWN_CMD
    // and no exit can be requested over the channel.
    let (state, _dir) = fresh();
    let d = dispatcher(Arc::clone(&state));
    let mut peers = non_window_peers();
    peers.push(("window", window()));
    for (label, peer) in peers {
        assert_eq!(call(&d, peer.as_ref(), "shutdown", &[]), UNKNOWN, "{label}");
    }
}
