//! Task 234f: the node flow of the window (pure parts). Only temporary folders are used.

use std::path::PathBuf;

use myrtana_ipc::{ClientError, Json, Map};
use myrtana_window::{
    CLOSE_BUTTON, LIST_DAMAGED, NodeRow, default_store_folder, folder_of_store_file, node_rows,
    parse_close_reply, parse_own_card, remember_node,
};

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("myrtana_234f_{}_{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn s(p: &std::path::Path) -> String {
    p.to_string_lossy().into_owned()
}

#[test]
fn missing_list_is_empty_without_message() {
    let d = temp_dir("missing");
    let (rows, warn) = node_rows(&s(&d.join("nodes.json")));
    assert!(rows.is_empty());
    assert_eq!(warn, None);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn damaged_list_is_empty_with_python_text() {
    let d = temp_dir("damaged");
    let list = d.join("nodes.json");
    std::fs::write(&list, "not json").unwrap();
    let (rows, warn) = node_rows(&s(&list));
    assert!(rows.is_empty());
    assert_eq!(warn, Some(LIST_DAMAGED));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn nodes_json_gives_rows_with_folder_and_name() {
    let d = temp_dir("rows");
    let list = d.join("nodes.json");
    let store = d.join("alpha").join("keys.sqlite");
    let json = format!(
        "{{\"version\": 1, \"nodes\": [{{\"path\": {:?}, \"volume_serial\": null, \"node_id\": null, \"name\": \"alpha\", \"removable\": false}}, {{\"bad\": 1}}]}}",
        s(&store)
    );
    std::fs::write(&list, json).unwrap();
    let (rows, warn) = node_rows(&s(&list));
    assert_eq!(warn, None);
    assert_eq!(
        rows,
        vec![NodeRow {
            name: "alpha".to_owned(),
            folder: s(&d.join("alpha")),
        }]
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn stop_reply_ok_returns_to_choice() {
    assert_eq!(CLOSE_BUTTON, "Close");
    let mut m = Map::new();
    m.insert("ok", Json::Bool(true));
    assert_eq!(parse_close_reply(&Ok(m)), Ok(()));
    assert_eq!(
        parse_close_reply(&Err(ClientError::Busy)),
        Err("No connection to the core.".to_owned())
    );
}

#[test]
fn own_card_is_taken_as_is() {
    let mut m = Map::new();
    m.insert("card", Json::from("card text 1".to_owned()));
    assert_eq!(parse_own_card(&m), Some("card text 1".to_owned()));
    assert_eq!(parse_own_card(&Map::new()), None);
    let mut e = Map::new();
    e.insert("card", Json::from(String::new()));
    assert_eq!(parse_own_card(&e), None);
    let mut n = Map::new();
    n.insert("card", Json::Bool(true));
    assert_eq!(parse_own_card(&n), None);
}

#[test]
fn remember_node_writes_and_updates_list() {
    let d = temp_dir("remember");
    let list = s(&d.join("sub").join("nodes.json"));
    let folder = d.join("node1");
    std::fs::create_dir_all(&folder).unwrap();
    let none_serial = |_: &str| None;
    let fixed = |_: &str| 3u32;
    remember_node(&list, &s(&folder), none_serial, fixed).unwrap();
    remember_node(&list, &s(&folder), none_serial, fixed).unwrap();
    let other = d.join("node2");
    remember_node(&list, &s(&other), none_serial, fixed).unwrap();
    let (rows, warn) = node_rows(&list);
    assert_eq!(warn, None);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].name, "node1");
    assert_eq!(rows[0].folder, s(&folder));
    assert_eq!(rows[1].name, "node2");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn default_folder_follows_store_path_or_profile() {
    let f = default_store_folder(|k| (k == "LOCALAPPDATA").then(|| "BASE".to_owned()));
    assert_eq!(f, s(&PathBuf::from("BASE").join("Myrtana")));
    let f = default_store_folder(|k| match k {
        "MYRTANA_STORE_PATH" => Some(s(&PathBuf::from("X").join("Y").join("keys.sqlite"))),
        _ => None,
    });
    assert_eq!(f, s(&PathBuf::from("X").join("Y")));
    assert_eq!(folder_of_store_file("keys.sqlite"), "");
}
