//! Task 234f (Milten's decision, item 3): `open_node` with the `store_path` argument to a folder
//! without the store (the folder missing or empty) is `STORAGE_ERROR`, nothing is created and the
//! reply has no path; without the argument the default store keeps `NO_STORE_FILE`.
//! Synthetic data only; no real Tor, no Argon2id (`FastStores`); the replies are never printed.
mod support_238;

use std::path::Path;

use support_238::{Node, PASSWORD, TempDir, code_of, s};

fn open_at(n: &Node, path: &Path) -> String {
    n.call(
        "open_node",
        &[
            ("password", s(PASSWORD)),
            ("store_path", s(path.to_str().expect("UTF-8 path"))),
        ],
    )
}

fn entries(dir: &Path) -> usize {
    std::fs::read_dir(dir).map_or(0, Iterator::count)
}

#[test]
fn open_with_store_path_to_a_missing_folder_is_storage_error_and_creates_nothing() {
    let n = Node::new();
    let tmp = TempDir::new();
    let missing = tmp.0.join("missing_234f");
    assert_eq!(code_of(&open_at(&n, &missing)), "STORAGE_ERROR");
    assert!(!missing.exists(), "the folder was not created");
    assert_eq!(entries(&tmp.0), 0, "nothing was created next to it");
    assert!(!n.state.node_open());
    assert!(!n.file_exists(), "the default store was not touched");
}

#[test]
fn open_with_store_path_to_an_empty_folder_is_storage_error_and_creates_no_files() {
    let n = Node::new();
    let tmp = TempDir::new();
    let empty = tmp.0.join("empty_234f");
    std::fs::create_dir(&empty).expect("create an empty folder");
    assert_eq!(code_of(&open_at(&n, &empty)), "STORAGE_ERROR");
    assert_eq!(entries(&empty), 0, "no files were created");
    assert!(!n.state.node_open());
    assert!(!n.file_exists(), "the default store was not touched");
}

#[test]
fn storage_error_reply_has_no_path() {
    let n = Node::new();
    let tmp = TempDir::new();
    let missing = tmp.0.join("missing_234f");
    let empty = tmp.0.join("empty_234f");
    std::fs::create_dir(&empty).expect("create an empty folder");
    let needles = [
        tmp.0.to_str().expect("UTF-8").to_owned(),
        missing.to_str().expect("UTF-8").to_owned(),
        empty.to_str().expect("UTF-8").to_owned(),
        "missing_234f".to_owned(),
        "empty_234f".to_owned(),
        "keys.sqlite".to_owned(),
    ];
    for (i, rep) in [open_at(&n, &missing), open_at(&n, &empty)]
        .iter()
        .enumerate()
    {
        assert_eq!(code_of(rep), "STORAGE_ERROR", "reply {i}");
        for needle in &needles {
            assert!(!rep.contains(needle.as_str()), "reply {i} has a path");
        }
        assert_eq!(rep, r#"{"ok":false,"code":"STORAGE_ERROR"}"#, "reply {i}");
    }
}

#[test]
fn open_without_store_path_to_a_missing_default_store_is_still_no_store_file() {
    let n = Node::new();
    assert!(!n.file_exists());
    let rep = n.call("open_node", &[("password", s(PASSWORD))]);
    assert_eq!(code_of(&rep), "NO_STORE_FILE");
    assert!(!n.file_exists(), "the default store was not created");
    assert!(!n.state.node_open());
}
