//! Task 234y: "Remove from list" on a temporary `nodes.json` only; node files are never touched.

use std::path::{Path, PathBuf};

use myrtana_store::node_list::{load_nodes, make_entry, save_nodes};
use myrtana_window::{
    LIST_SAVE_FAILED, can_remove, folder_of_store_file, forget_node, node_rows, remove_prompt,
};

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("myrtana_234y_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// Two nodes with real (small) files in the temp dir and a list of both.
fn setup(tag: &str) -> (PathBuf, String, PathBuf, PathBuf) {
    let d = temp_dir(tag);
    let a = d.join("alpha");
    let b = d.join("beta");
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    std::fs::write(a.join("keys.sqlite"), b"alpha store bytes").unwrap();
    std::fs::write(b.join("keys.sqlite"), b"beta store bytes").unwrap();
    let list = s(&d.join("nodes.json"));
    let entries = vec![
        make_entry(&s(&a.join("keys.sqlite")), None, None, false, None),
        make_entry(&s(&b.join("keys.sqlite")), None, None, false, None),
    ];
    save_nodes(&list, &entries).unwrap();
    (d, list, a, b)
}

#[test]
fn removing_one_keeps_the_others_and_the_files() {
    let (d, list, a, b) = setup("one");
    let before = std::fs::read(a.join("keys.sqlite")).unwrap();
    assert_eq!(forget_node(&list, &s(&a)), Ok(()));
    let (rows, warn) = node_rows(&list);
    assert_eq!(warn, None);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "beta");
    assert_eq!(
        folder_of_store_file(&s(&b.join("keys.sqlite"))),
        rows[0].folder
    );
    // the node file and the folder are still there, byte for byte
    assert_eq!(std::fs::read(a.join("keys.sqlite")).unwrap(), before);
    assert_eq!(
        std::fs::read(b.join("keys.sqlite")).unwrap(),
        b"beta store bytes"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn unknown_path_changes_nothing() {
    let (d, list, _a, _b) = setup("unknown");
    let before = std::fs::read(&list).unwrap();
    assert_eq!(forget_node(&list, &s(&d.join("nope"))), Ok(()));
    assert_eq!(std::fs::read(&list).unwrap(), before);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn repeated_removal_is_safe() {
    let (d, list, a, _b) = setup("twice");
    assert_eq!(forget_node(&list, &s(&a)), Ok(()));
    let after_first = std::fs::read(&list).unwrap();
    assert_eq!(forget_node(&list, &s(&a)), Ok(()));
    assert_eq!(std::fs::read(&list).unwrap(), after_first);
    assert_eq!(load_nodes(&list).0.len(), 1);
    assert!(a.join("keys.sqlite").is_file());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn damaged_list_is_not_overwritten() {
    let d = temp_dir("damaged");
    let list = d.join("nodes.json");
    std::fs::write(&list, b"{ not json").unwrap();
    assert_eq!(forget_node(&s(&list), &s(&d)), Err(LIST_SAVE_FAILED));
    assert_eq!(std::fs::read(&list).unwrap(), b"{ not json");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn rule_and_texts_match_python() {
    // can_remove (ui_node_select.py:250): not for the open row, not while busy
    assert!(can_remove(false, false));
    assert!(!can_remove(true, false));
    assert!(!can_remove(false, true));
    // Task 250: the store path is built with the platform separator, so the folder name is
    // taken the same way on Windows and on Linux (a backslash path is one name on Linux).
    let store = std::path::Path::new("x")
        .join("alpha")
        .join("keys.sqlite")
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        remove_prompt("alpha", &store),
        "Remove node \"alpha\" from the list? Its files are not deleted."
    );
    assert_eq!(
        remove_prompt("", &store),
        "Remove node \"alpha\" from the list? Its files are not deleted."
    );
}
