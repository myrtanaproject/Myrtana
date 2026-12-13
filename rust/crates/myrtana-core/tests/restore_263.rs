//! Task 263 (R56): the optional `store_path` argument of `restore_node` (the folder of the
//! restored node, as for `create_node`). Synthetic mnemonic and password only; no real Tor, no
//! Argon2id (`FastStores`); the replies, the mnemonic and the password are never printed.
mod support_238;

use std::path::Path;

use myrtana_ipc::Json;
use support_238::{Node, PASSWORD, TempDir, code_of, fixed_mnemonic, peer_of_label, s, sha256};

const OK: &str = r#"{"ok":true}"#;
const STORE_FILE: &str = "keys.sqlite";

fn base_args() -> Vec<(&'static str, Json)> {
    vec![
        ("password", s(PASSWORD)),
        ("mnemonic", s(&fixed_mnemonic())),
    ]
}

fn restore_at(n: &Node, folder: &Path) -> String {
    let mut args = base_args();
    args.push(("store_path", s(folder.to_str().expect("UTF-8 path"))));
    n.call("restore_node", &args)
}

fn entries(dir: &Path) -> usize {
    std::fs::read_dir(dir).map_or(0, Iterator::count)
}

/// No secret and no path in a reply.
fn assert_clean(rep: &str, folder: &Path) {
    assert!(!rep.contains(&fixed_mnemonic()), "a reply has the mnemonic");
    assert!(!rep.contains(PASSWORD), "a reply has the password");
    assert!(
        !rep.contains(folder.to_str().expect("UTF-8 path")),
        "a reply has the folder"
    );
}

#[test]
fn restore_into_an_empty_folder_creates_the_store_there_and_opens_it() {
    let n = Node::new();
    let tmp = TempDir::new();
    let folder = tmp.0.join("restored_263");
    assert!(!folder.exists());
    let rep = restore_at(&n, &folder);
    assert_eq!(rep, OK, "restore_node into an empty folder");
    assert!(
        folder.join(STORE_FILE).is_file(),
        "the store is in the folder"
    );
    assert!(
        !n.file_exists(),
        "the store of the core path was not touched"
    );
    assert!(n.is_open());
    let card = n.own_card();

    // The node of the folder opens again from the same folder with the same password.
    assert_eq!(code_of(&n.call("close_node", &[])), "ok");
    let rep = n.call(
        "open_node",
        &[
            ("password", s(PASSWORD)),
            ("store_path", s(folder.to_str().expect("UTF-8 path"))),
        ],
    );
    assert_eq!(code_of(&rep), "ok");
    assert_eq!(n.own_card(), card, "the same node after reopening");

    // The same identity as the restoration into the path of the core.
    let other = Node::restored();
    assert_eq!(
        other.own_card(),
        card,
        "the folder does not change the identity"
    );
}

#[test]
fn restore_into_an_existing_folder_without_a_store_is_accepted() {
    let n = Node::new();
    let tmp = TempDir::new();
    std::fs::write(tmp.0.join("other.txt"), b"other").expect("write");
    assert_eq!(restore_at(&n, &tmp.0), OK);
    assert!(tmp.0.join(STORE_FILE).is_file());
    assert_eq!(
        std::fs::read(tmp.0.join("other.txt")).expect("read"),
        b"other"
    );
}

#[test]
fn restore_into_a_folder_with_a_store_is_refused_and_the_store_kept() {
    let n = Node::new();
    let tmp = TempDir::new();
    let existing = tmp.0.join(STORE_FILE);
    std::fs::write(&existing, b"existing store 263").expect("write");
    let before = sha256(&std::fs::read(&existing).expect("read"));
    let rep = restore_at(&n, &tmp.0);
    assert_eq!(code_of(&rep), "STORE_EXISTS");
    assert_clean(&rep, &tmp.0);
    assert!(!n.is_open());
    assert_eq!(
        sha256(&std::fs::read(&existing).expect("read")),
        before,
        "the existing store is not overwritten"
    );
    assert_eq!(entries(&tmp.0), 1, "no other file was created");
    assert!(
        !n.file_exists(),
        "the store of the core path was not touched"
    );
}

#[test]
fn restore_into_a_folder_with_a_real_node_is_refused() {
    let n = Node::new();
    let tmp = TempDir::new();
    let folder = tmp.0.join("node_263");
    assert_eq!(restore_at(&n, &folder), OK);
    assert_eq!(code_of(&n.call("close_node", &[])), "ok");
    let store = folder.join(STORE_FILE);
    let before = sha256(&std::fs::read(&store).expect("read"));
    let rep = restore_at(&n, &folder);
    assert_eq!(code_of(&rep), "STORE_EXISTS");
    assert!(!n.is_open());
    assert_eq!(sha256(&std::fs::read(&store).expect("read")), before);
}

#[test]
fn restore_without_the_folder_keeps_the_core_path() {
    let n = Node::new();
    assert!(!n.file_exists());
    let rep = n.call("restore_node", &base_args());
    assert_eq!(rep, OK);
    assert!(n.file_exists(), "the store is at the path of the core");
    assert!(n.is_open());
    // And the core path with a store refuses as before.
    assert_eq!(code_of(&n.call("close_node", &[])), "ok");
    let rep = n.call("restore_node", &base_args());
    assert_eq!(code_of(&rep), "STORE_EXISTS");
}

#[test]
fn restore_with_a_bad_folder_is_refused_before_anything_is_written() {
    let n = Node::new();
    let tmp = TempDir::new();
    let tricky = tmp.0.join("a").join("..").join("b");
    let rep = restore_at(&n, &tricky);
    assert_eq!(code_of(&rep), "STORAGE_ERROR");
    let mut args = base_args();
    args.push(("store_path", s("relative_263")));
    assert_eq!(code_of(&n.call("restore_node", &args)), "STORAGE_ERROR");
    assert!(!Path::new("relative_263").exists());
    let mut args = base_args();
    args.push(("store_path", Json::Int(5)));
    assert_eq!(code_of(&n.call("restore_node", &args)), "BAD_ARG");
    assert_eq!(entries(&tmp.0), 0, "nothing was created");
    assert!(!n.file_exists());
    assert!(!n.is_open());
}

#[test]
fn restore_with_a_folder_is_only_for_the_window() {
    let n = Node::new();
    let tmp = TempDir::new();
    let folder = tmp.0.join("x_263");
    let mut args = base_args();
    args.push(("store_path", s(folder.to_str().expect("UTF-8 path"))));
    for label in ["core", "other", "empty", "bare", "none"] {
        let peer = peer_of_label(label);
        let rep = n.call_as(peer.as_ref(), "restore_node", &args);
        assert_eq!(code_of(&rep), "FORBIDDEN_ROLE", "peer {label}");
    }
    assert!(!folder.exists());
    assert!(!n.file_exists());
}
