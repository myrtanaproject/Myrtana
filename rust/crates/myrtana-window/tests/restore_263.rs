//! Task 263 (R56): the folder of the restored node on the restore screen — the arguments of
//! `restore_node` and the refusal of a folder that already holds `keys.sqlite`. The phrase and
//! the password here are fictitious and are never printed.

use std::path::PathBuf;

use myrtana_ipc::Json;
use myrtana_window::{
    RESTORE_ERR_FOLDER_HAS_NODE, STORE_FILE_NAME, restore_args, restore_folder_check,
};

const FAKE: &str = "aa bb cc dd ee ff gg hh ii jj kk ll";
const PW: &str = "fictitious-password-263";

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("myrt263-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create the temporary folder");
        Self(p)
    }
    fn text(&self) -> String {
        self.0.to_str().expect("UTF-8 path").to_owned()
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn keys(m: &myrtana_ipc::Map) -> Vec<String> {
    let mut k: Vec<String> = m.keys().map(str::to_owned).collect();
    k.sort_unstable();
    k
}

#[test]
fn the_refusal_text_is_ui_node_err_folder_has_node() {
    // ui_node.py:83-84 (`ERR_FOLDER_HAS_NODE`).
    assert_eq!(
        RESTORE_ERR_FOLDER_HAS_NODE,
        "This folder already contains a node store. Choose another folder or open that node."
    );
}

#[test]
fn args_with_a_folder_carry_store_path() {
    let m = restore_args(PW.to_owned(), FAKE.to_owned(), Some("C:\\node".to_owned()));
    assert_eq!(keys(&m), ["mnemonic", "password", "store_path"]);
    assert_eq!(m.get("store_path").and_then(Json::as_str), Some("C:\\node"));
    assert_eq!(m.get("password").and_then(Json::as_str), Some(PW));
    assert_eq!(m.get("mnemonic").and_then(Json::as_str), Some(FAKE));
}

#[test]
fn args_without_a_folder_are_the_old_ones() {
    let m = restore_args(PW.to_owned(), FAKE.to_owned(), None);
    assert_eq!(keys(&m), ["mnemonic", "password"]);
}

#[test]
fn a_folder_with_a_store_is_refused() {
    let t = Tmp::new("has");
    std::fs::write(t.0.join(STORE_FILE_NAME), b"existing").expect("write");
    let r = restore_folder_check(&t.text());
    assert_eq!(r, Err(RESTORE_ERR_FOLDER_HAS_NODE));
    // The text carries no path; the file is untouched.
    assert!(!RESTORE_ERR_FOLDER_HAS_NODE.contains(&t.text()));
    assert_eq!(
        std::fs::read(t.0.join(STORE_FILE_NAME)).expect("read"),
        b"existing"
    );
}

#[test]
fn an_empty_or_missing_folder_is_accepted() {
    let t = Tmp::new("empty");
    assert_eq!(restore_folder_check(&t.text()), Ok(()));
    assert_eq!(restore_folder_check(&format!("{}  ", t.text())), Ok(()));
    let missing = t.0.join("not_yet");
    assert_eq!(
        restore_folder_check(missing.to_str().expect("UTF-8 path")),
        Ok(())
    );
    // No folder: the core path (the old behaviour), no refusal here.
    assert_eq!(restore_folder_check(""), Ok(()));
    assert_eq!(restore_folder_check("   "), Ok(()));
}
