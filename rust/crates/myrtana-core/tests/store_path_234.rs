//! Task 234 (addition): the optional `store_path` argument of `create_node` / `open_node`.
//! Synthetic data only; no real Tor, no Argon2id (`FastStores`); the replies are never printed.
mod support_238;

use std::path::Path;

use myrtana_ipc::Json;
use support_238::{Node, PASSWORD, TempDir, code_of, s, sha256};

const STORE_FILE: &str = "keys.sqlite";

fn pw() -> (&'static str, Json) {
    ("password", s(PASSWORD))
}

fn with_path(path: &Path) -> Vec<(&'static str, Json)> {
    vec![pw(), ("store_path", s(path.to_str().expect("UTF-8 path")))]
}

fn create_at(n: &Node, path: &Path) -> String {
    n.call("create_node", &with_path(path))
}

fn open_at(n: &Node, path: &Path) -> String {
    n.call("open_node", &with_path(path))
}

fn digest(path: &Path) -> (u64, [u8; 32]) {
    let data = std::fs::read(path).expect("read the store file");
    (data.len() as u64, sha256(&data))
}

fn entries(dir: &Path) -> usize {
    std::fs::read_dir(dir).map_or(0, Iterator::count)
}

#[test]
fn store_path_absent_uses_the_default_store() {
    let n = Node::new();
    assert!(!n.file_exists());
    assert_eq!(code_of(&n.call("create_node", &[pw()])), "ok");
    assert!(n.file_exists(), "the default store file was created");
    assert_eq!(code_of(&n.call("close_node", &[])), "ok");
    assert_eq!(code_of(&n.call("open_node", &[pw()])), "ok");
}

#[test]
fn store_path_given_to_create_node_creates_the_store_there() {
    let n = Node::new();
    let tmp = TempDir::new();
    let folder = tmp.0.join("new_profile_234");
    assert!(!folder.exists());
    assert_eq!(code_of(&create_at(&n, &folder)), "ok");
    assert!(folder.join(STORE_FILE).is_file());
    assert!(!n.file_exists(), "the default store was not touched");
}

#[test]
fn store_path_relative_is_refused() {
    let n = Node::new();
    let rel = "relative_profile_234";
    let rep = n.call("create_node", &[pw(), ("store_path", s(rel))]);
    assert_eq!(code_of(&rep), "STORAGE_ERROR");
    assert!(!Path::new(rel).exists());
    assert!(!n.file_exists());
}

#[test]
fn store_path_with_parent_components_is_refused() {
    let n = Node::new();
    let tmp = TempDir::new();
    let tricky = tmp.0.join("a").join("..").join("b");
    assert_eq!(code_of(&create_at(&n, &tricky)), "STORAGE_ERROR");
    assert_eq!(code_of(&open_at(&n, &tricky)), "STORAGE_ERROR");
    assert_eq!(entries(&tmp.0), 0, "nothing was created");
}

#[test]
fn store_path_not_a_string_is_bad_arg() {
    let n = Node::new();
    let rep = n.call("create_node", &[pw(), ("store_path", Json::Int(5))]);
    assert_eq!(code_of(&rep), "BAD_ARG");
    let rep = n.call("open_node", &[pw(), ("store_path", Json::Int(5))]);
    assert_eq!(code_of(&rep), "BAD_ARG");
    assert!(!n.file_exists());
}

#[test]
fn store_path_from_a_non_window_role_is_forbidden() {
    let n = Node::new();
    let tmp = TempDir::new();
    let folder = tmp.0.join("forbidden_234");
    let args = with_path(&folder);
    for label in ["none", "core", "other", "empty", "bare"] {
        let peer = support_238::peer_of_label(label);
        for cmd in ["create_node", "open_node"] {
            let rep = n.call_as(peer.as_ref(), cmd, &args);
            assert_eq!(code_of(&rep), "FORBIDDEN_ROLE", "{label} {cmd}");
        }
    }
    assert!(!folder.exists(), "nothing was created");
    assert!(!n.file_exists());
}

#[test]
fn create_node_refuses_to_overwrite_an_existing_store() {
    let n = Node::new();
    let tmp = TempDir::new();
    let folder = tmp.0.join("profile_234");
    assert_eq!(code_of(&create_at(&n, &folder)), "ok");
    assert_eq!(code_of(&n.call("close_node", &[])), "ok");
    let file = folder.join(STORE_FILE);
    let before = digest(&file);
    assert_eq!(code_of(&create_at(&n, &folder)), "STORE_EXISTS");
    assert_eq!(digest(&file), before, "the store file is unchanged");
}

#[test]
fn open_node_with_store_path_to_a_folder_without_store_is_an_error_and_creates_nothing() {
    let n = Node::new();
    let tmp = TempDir::new();
    let missing = tmp.0.join("missing_234");
    assert_eq!(code_of(&open_at(&n, &missing)), "STORAGE_ERROR");
    assert!(!missing.exists(), "the folder was not created");

    let empty = tmp.0.join("empty_234");
    std::fs::create_dir(&empty).expect("create an empty folder");
    assert_eq!(code_of(&open_at(&n, &empty)), "STORAGE_ERROR");
    assert_eq!(entries(&empty), 0, "no files were created");
    assert!(!n.state.node_open());
}

#[test]
fn store_path_argument_is_the_folder_used_for_the_store() {
    let n = Node::new();
    let tmp = TempDir::new();
    let neighbour = TempDir::new();
    let folder = tmp.0.join("used_234");
    assert_eq!(code_of(&create_at(&n, &folder)), "ok");
    assert!(
        folder.join(STORE_FILE).is_file(),
        "the store is in the given folder"
    );
    assert_eq!(
        entries(&neighbour.0),
        0,
        "the neighbour folder is untouched"
    );
    assert!(!n.file_exists(), "the default store was not touched");
}

#[test]
fn empty_store_path_is_refused() {
    let n = Node::new();
    let tmp = TempDir::new();
    let rep = n.call("create_node", &[pw(), ("store_path", s(""))]);
    assert_eq!(code_of(&rep), "STORAGE_ERROR");
    let rep = n.call("open_node", &[pw(), ("store_path", s(""))]);
    assert_eq!(code_of(&rep), "STORAGE_ERROR");
    assert_eq!(entries(&tmp.0), 0, "nothing was created");
    assert!(!n.file_exists());
}

#[test]
fn error_replies_never_contain_the_path() {
    let n = Node::new();
    let tmp = TempDir::new();
    let base = tmp.0.to_str().expect("UTF-8 path").to_owned();
    let tricky = tmp.0.join("x").join("..").join("y");
    let missing = tmp.0.join("missing_234");
    let rel = "relative_marker_234";
    let replies = [
        n.call("create_node", &[pw(), ("store_path", s(rel))]),
        create_at(&n, &tricky),
        open_at(&n, &tricky),
        open_at(&n, &missing),
    ];
    let needles = [
        rel.to_owned(),
        tricky.to_str().expect("UTF-8").to_owned(),
        missing.to_str().expect("UTF-8").to_owned(),
        base,
        "missing_234".to_owned(),
    ];
    for (i, rep) in replies.iter().enumerate() {
        assert_ne!(code_of(rep), "ok", "reply {i}");
        for needle in &needles {
            assert!(!rep.contains(needle.as_str()), "reply {i} has a path");
        }
    }
}

#[test]
fn open_node_with_store_path_opens_the_profile_from_that_folder() {
    let n = Node::new();
    let tmp = TempDir::new();
    let folder = tmp.0.join("profile_a_234");
    assert_eq!(code_of(&create_at(&n, &folder)), "ok");
    assert_eq!(code_of(&n.call("close_node", &[])), "ok");
    assert!(!n.state.node_open());
    assert_eq!(code_of(&open_at(&n, &folder)), "ok");
    assert!(n.state.node_open());
}
