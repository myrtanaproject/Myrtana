//! Task 219 (step 4.9): the marker of a node, the check of the file of a node and the search by
//! the marker (`src/node_marker.rs`), compared with `node_marker.py` of format 2.
//!
//! The reference is `tests/data/node_219/node_219_ref.json` (made by `gen_node_219_ref.py` from the
//! Python modules; synthetic data only). The scenario tree below is the same as `TREE` of the
//! generator. The roots of the search are temporary folders: no Windows API is needed.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_store::node_marker::{
    CheckCode, FIND_MAX_DEPTH, FIND_MAX_DIRS, MARKER_FILE_NAME, MarkerError, MarkerState,
    NodeCheck, check_node_file, find_node, find_node_with_limits, has_sqlite_header,
    is_valid_node_id, looks_like_store, marker_path, node_id_from_bytes, read_marker,
    relative_folder, write_marker,
};
use rusqlite::Connection;

const REF: &str = include_str!("data/node_219/node_219_ref.json");

const A: &str = "00112233445566778899aabbccddeeff";
const B: &str = "ffeeddccbbaa99887766554433221100";
const C: &str = "0123456789abcdef0123456789abcdef";
const E: &str = "e0e1e2e3e4e5e6e7e8e9eaebecedeeef";
const F: &str = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
const G: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
const H: &str = "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
const I: &str = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf";
const J: &str = "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf";
const K: &str = "1a1b1c1d1e1f10111213141516171819";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-t219m-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }

    fn s(&self) -> String {
        self.0.to_str().unwrap().to_owned()
    }

    fn p(&self, rel: &str) -> String {
        let mut p = self.0.clone();
        for part in rel.split('/') {
            p.push(part);
        }
        p.to_str().unwrap().to_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn reference() -> HashMap<String, String> {
    let mut m = HashMap::new();
    for line in REF.lines() {
        let line = line.trim().trim_end_matches(',');
        if line == "{" || line == "}" || line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once("\": \"").expect("reference line");
        let k = k.trim_start_matches('"');
        let v = v.strip_suffix('"').expect("reference value");
        m.insert(k.to_owned(), v.replace("\\\\", "\\"));
    }
    m
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn pyb(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

fn hdr() -> Vec<u8> {
    let mut v = b"SQLite format 3\x00".to_vec();
    v.extend_from_slice(&[0u8; 84]);
    v
}

fn line(id: &str) -> Vec<u8> {
    format!("{id}\n").into_bytes()
}

/// The same tree as `TREE` of `gen_node_219_ref.py`.
fn tree() -> Vec<(String, Vec<u8>)> {
    let t = |p: &str, d: Vec<u8>| (p.to_owned(), d);
    let mut crlf = b"  ".to_vec();
    crlf.extend_from_slice(I.as_bytes());
    crlf.extend_from_slice(b"\r\n");
    let mut nonascii = vec![0xd0, 0x90];
    nonascii.extend_from_slice(&A.as_bytes()[2..]);
    nonascii.push(b'\n');
    vec![
        t("n1/keys.sqlite", hdr()),
        t("n1/myrtana.id", line(A)),
        t("n2/sub/keys.sqlite", hdr()),
        t("n2/sub/myrtana.id", line(B)),
        t("dup1/keys.sqlite", hdr()),
        t("dup1/myrtana.id", line(C)),
        t("dup2/keys.sqlite", hdr()),
        t("dup2/myrtana.id", line(C)),
        t("bad/keys.sqlite", hdr()),
        t("bad/myrtana.id", b"ZZ\n".to_vec()),
        t("d1/d2/d3/d4/keys.sqlite", hdr()),
        t("d1/d2/d3/d4/myrtana.id", line(E)),
        t("$hid/keys.sqlite", hdr()),
        t("$hid/myrtana.id", line(F)),
        t("System Volume Information/keys.sqlite", hdr()),
        t("System Volume Information/myrtana.id", line(G)),
        t("aaa/keys.sqlite", hdr()),
        t("aaa/myrtana.id", line(H)),
        t("zrel/keys.sqlite", hdr()),
        t("zrel/myrtana.id", line(H)),
        t("crlf/keys.sqlite", hdr()),
        t("crlf/myrtana.id", crlf),
        t("nohdr/keys.sqlite", b"hello".to_vec()),
        t("nohdr/myrtana.id", line(J)),
        t("up/keys.sqlite", hdr()),
        t("up/myrtana.id", line(&K.to_uppercase())),
        t("big/keys.sqlite", hdr()),
        t("big/myrtana.id", vec![b'a'; 257]),
        t("nonascii/keys.sqlite", hdr()),
        t("nonascii/myrtana.id", nonascii),
        t("emptymark/keys.sqlite", hdr()),
        t("emptymark/myrtana.id", Vec::new()),
        t("nomark/keys.sqlite", hdr()),
    ]
}

fn make_store(path: &str, rows: &[&str]) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "CREATE TABLE meta (name TEXT PRIMARY KEY, value BLOB);
         CREATE TABLE prekeys (id INTEGER PRIMARY KEY);",
    )
    .unwrap();
    for r in rows {
        conn.execute("INSERT INTO meta VALUES (?, x'00')", [r])
            .unwrap();
    }
    conn.close().unwrap();
}

fn scenario(tag: &str) -> TempDir {
    let d = TempDir::new(tag);
    for (rel, data) in tree() {
        let full = d.p(&rel);
        fs::create_dir_all(PathBuf::from(&full).parent().unwrap()).unwrap();
        fs::write(&full, data).unwrap();
    }
    fs::create_dir_all(d.p("store")).unwrap();
    make_store(
        &d.p("store/keys.sqlite"),
        &["format_version", "kek_salt", "meta_mac"],
    );
    fs::create_dir_all(d.p("store2")).unwrap();
    make_store(&d.p("store2/keys.sqlite"), &["format_version", "kek_salt"]);
    fs::create_dir_all(d.p("folder_only")).unwrap();
    d
}

fn rel_of(root: &TempDir, found: Option<String>) -> String {
    match found {
        None => "None".to_owned(),
        Some(p) => {
            let r = p
                .strip_prefix(&root.s())
                .unwrap_or_else(|| panic!("result outside the root"));
            r.trim_start_matches(['\\', '/']).replace('\\', "/")
        }
    }
}

fn check_str(c: &NodeCheck) -> String {
    format!(
        "{}|{}|{}|{}",
        pyb(c.ok),
        c.code.as_str(),
        c.node_id.as_deref().unwrap_or("-"),
        pyb(c.has_marker)
    )
}

fn state_str(s: &MarkerState) -> String {
    match s {
        MarkerState::Ok(id) => format!("ok:{id}"),
        MarkerState::Missing => "missing:-".to_owned(),
        MarkerState::Bad => "bad:-".to_owned(),
    }
}

// ------------------------------------------------------------------ number and marker

#[test]
fn node_id_from_bytes_is_32_lower_hex() {
    let bytes: [u8; 16] = std::array::from_fn(|i| (i as u8) * 0x11);
    assert_eq!(node_id_from_bytes(&bytes), A);
    assert_eq!(node_id_from_bytes(&[0xAB; 16]), "ab".repeat(16));
    assert!(is_valid_node_id(&node_id_from_bytes(&[0xFF; 16])));
}

#[test]
fn is_valid_node_id_as_python() {
    let r = reference();
    assert_eq!(pyb(is_valid_node_id(A)), r["marker_valid_A"]);
    assert_eq!(
        pyb(is_valid_node_id(&A.to_uppercase())),
        r["marker_valid_upper"]
    );
    assert_eq!(pyb(is_valid_node_id(&A[..31])), r["marker_valid_short"]);
    assert_eq!(
        pyb(is_valid_node_id(&"g".repeat(32))),
        r["marker_valid_nonhex"]
    );
    assert!(!is_valid_node_id(""));
    assert!(!is_valid_node_id(&format!("{A}0")));
    assert!(!is_valid_node_id(&format!("{}\u{0661}", &A[..31])));
}

#[test]
fn write_then_read_marker_matches_python_bytes() {
    let r = reference();
    let d = TempDir::new("write");
    assert_eq!(write_marker(&d.s(), A, false), Ok(A.to_owned()));
    let bytes = fs::read(marker_path(&d.s())).unwrap();
    assert_eq!(hexs(&bytes), r["marker_written_hex"]);
    assert_eq!(hexs(&bytes), r["marker_text_hex"]);
    assert_eq!(bytes, format!("{A}\n").into_bytes());
    assert_eq!(read_marker(&d.s()), MarkerState::Ok(A.to_owned()));
    assert!(marker_path(&d.s()).ends_with(MARKER_FILE_NAME));
}

#[test]
fn write_marker_refusals_have_python_texts() {
    let r = reference();
    let d = TempDir::new("refuse");
    write_marker(&d.s(), A, false).unwrap();
    let again = write_marker(&d.s(), B, false).unwrap_err();
    assert_eq!(again, MarkerError::AlreadyExists);
    assert_eq!(again.message(), "marker already exists");
    assert_eq!(again.message(), r["write_err_again"]);
    // The refused write left the old marker.
    assert_eq!(read_marker(&d.s()), MarkerState::Ok(A.to_owned()));

    let bad = write_marker(&d.s(), &B.to_uppercase(), true).unwrap_err();
    assert_eq!(bad, MarkerError::InvalidNodeId);
    assert_eq!(bad.to_string(), "invalid node number");
    assert_eq!(bad.message(), r["write_err_bad_id"]);

    let missing = write_marker(&d.p("nonexistent"), B, false).unwrap_err();
    assert_eq!(missing, MarkerError::FolderMissing);
    assert_eq!(missing.message(), "folder does not exist");
    assert_eq!(missing.message(), r["write_err_no_folder"]);

    // The number is checked before the folder (as Python).
    assert_eq!(
        write_marker(&d.p("nonexistent"), "xx", false),
        Err(MarkerError::InvalidNodeId)
    );
    // A file instead of a folder is "folder does not exist".
    fs::write(d.p("plain"), b"x").unwrap();
    assert_eq!(
        write_marker(&d.p("plain"), B, false),
        Err(MarkerError::FolderMissing)
    );
}

#[test]
fn write_marker_overwrite_replaces_and_leaves_no_temp_files() {
    let r = reference();
    let d = TempDir::new("overwrite");
    write_marker(&d.s(), A, false).unwrap();
    assert_eq!(write_marker(&d.s(), B, true), Ok(B.to_owned()));
    assert_eq!(state_str(&read_marker(&d.s())), r["write_overwrite_read"]);
    let names: Vec<String> = fs::read_dir(&d.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, vec![MARKER_FILE_NAME.to_owned()]);
}

#[test]
fn read_marker_states_match_python() {
    let r = reference();
    let d = scenario("read");
    for name in [
        "n1",
        "nomark",
        "bad",
        "up",
        "crlf",
        "big",
        "nonascii",
        "emptymark",
    ] {
        assert_eq!(
            state_str(&read_marker(&d.p(name))),
            r[&format!("read_{name}")],
            "{name}"
        );
    }
    // The cases of the task, explicitly.
    assert_eq!(read_marker(&d.p("n1")), MarkerState::Ok(A.to_owned()));
    assert_eq!(read_marker(&d.p("bad")), MarkerState::Bad);
    assert_eq!(read_marker(&d.p("up")), MarkerState::Bad);
    assert_eq!(read_marker(&d.p("nomark")), MarkerState::Missing);
    assert_eq!(read_marker(&d.p("crlf")), MarkerState::Ok(I.to_owned()));
    // A folder that does not exist: no marker file.
    assert_eq!(read_marker(&d.p("no_such_folder")), MarkerState::Missing);
    // A directory named myrtana.id is not a regular file.
    fs::create_dir_all(d.p("dirmark/myrtana.id")).unwrap();
    assert_eq!(read_marker(&d.p("dirmark")), MarkerState::Missing);
    // Exactly 256 bytes of spaces around a number is still a number.
    let mut padded = vec![b' '; 256 - 32];
    padded.extend_from_slice(A.as_bytes());
    fs::create_dir_all(d.p("pad256")).unwrap();
    fs::write(d.p("pad256/myrtana.id"), &padded).unwrap();
    assert_eq!(read_marker(&d.p("pad256")), MarkerState::Ok(A.to_owned()));
    padded.insert(0, b' ');
    fs::write(d.p("pad256/myrtana.id"), &padded).unwrap();
    assert_eq!(read_marker(&d.p("pad256")), MarkerState::Bad);
}

// ------------------------------------------------------------------ the check of the file

#[test]
fn check_node_file_matches_python() {
    let r = reference();
    let d = scenario("check");
    let cases: Vec<(&str, String, Option<&str>)> = vec![
        ("empty", String::new(), None),
        ("blank", "   ".to_owned(), None),
        ("nofile", d.p("none/keys.sqlite"), None),
        ("isdir", d.p("n1"), None),
        ("badmarker", d.p("bad/keys.sqlite"), None),
        ("badmarker_expected", d.p("bad/keys.sqlite"), Some(A)),
        ("ok", d.p("n1/keys.sqlite"), None),
        ("ok_expected", d.p("n1/keys.sqlite"), Some(A)),
        ("mismatch", d.p("n1/keys.sqlite"), Some(B)),
        ("nomark_plain", d.p("nomark/keys.sqlite"), None),
        ("nomark_expected", d.p("nomark/keys.sqlite"), Some(A)),
        ("nohdr_marker", d.p("nohdr/keys.sqlite"), None),
        ("store_nomarker", d.p("store/keys.sqlite"), None),
        ("store_incomplete", d.p("store2/keys.sqlite"), None),
        ("upper_marker", d.p("up/keys.sqlite"), None),
        ("crlf_marker", d.p("crlf/keys.sqlite"), None),
        (
            "padded_path",
            format!("  {}  ", d.p("n1/keys.sqlite")),
            None,
        ),
    ];
    for (label, path, expected) in cases {
        assert_eq!(
            check_str(&check_node_file(&path, expected)),
            r[&format!("check_{label}")],
            "{label}"
        );
    }
}

#[test]
fn check_node_file_codes_explicit() {
    let d = scenario("codes");
    let c = check_node_file(&d.p("n1/keys.sqlite"), None);
    assert!(c.ok && c.code == CheckCode::Ok && c.has_marker);
    assert_eq!(c.node_id.as_deref(), Some(A));
    let c = check_node_file(&d.p("bad/keys.sqlite"), None);
    assert!(!c.ok && c.code == CheckCode::BadMarker && c.has_marker && c.node_id.is_none());
    let c = check_node_file(&d.p("none/keys.sqlite"), None);
    assert!(!c.ok && c.code == CheckCode::NotFound);
    let c = check_node_file(&d.p("n1"), None);
    assert!(!c.ok && c.code == CheckCode::IsDir);
    let c = check_node_file(&d.p("nomark/keys.sqlite"), None);
    assert!(!c.ok && c.code == CheckCode::NotNode && !c.has_marker);
    let c = check_node_file(&d.p("nomark/keys.sqlite"), Some(A));
    assert!(!c.ok && c.code == CheckCode::MarkerMissing);
    let c = check_node_file(&d.p("n1/keys.sqlite"), Some(B));
    assert!(!c.ok && c.code == CheckCode::MarkerMismatch);
    assert_eq!(c.node_id.as_deref(), Some(A));
    let c = check_node_file(&d.p("store/keys.sqlite"), None);
    assert!(c.ok && c.code == CheckCode::Ok && !c.has_marker && c.node_id.is_none());
    // The code strings are those of Python.
    let all = [
        (CheckCode::Ok, "OK"),
        (CheckCode::NotFound, "NOT_FOUND"),
        (CheckCode::IsDir, "IS_DIR"),
        (CheckCode::NotNode, "NOT_NODE"),
        (CheckCode::BadMarker, "BAD_MARKER"),
        (CheckCode::MarkerMissing, "MARKER_MISSING"),
        (CheckCode::MarkerMismatch, "MARKER_MISMATCH"),
    ];
    for (code, text) in all {
        assert_eq!(code.as_str(), text);
    }
}

#[test]
fn sqlite_header_and_store_structure() {
    let d = scenario("store");
    assert!(has_sqlite_header(&d.p("n1/keys.sqlite")));
    assert!(!has_sqlite_header(&d.p("nohdr/keys.sqlite")));
    assert!(!has_sqlite_header(&d.p("none/keys.sqlite")));
    assert!(looks_like_store(&d.p("store/keys.sqlite")));
    assert!(!looks_like_store(&d.p("store2/keys.sqlite")));
    // The header alone is not a store; a folder and a missing file are not either.
    assert!(!looks_like_store(&d.p("n1/keys.sqlite")));
    assert!(!looks_like_store(&d.p("store")));
    assert!(!looks_like_store(&d.p("none/keys.sqlite")));
    // The check is read-only: no journal or other file appears next to the database.
    let names: Vec<String> = fs::read_dir(d.p("store"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, vec!["keys.sqlite".to_owned()]);
}

// ------------------------------------------------------------------ the search by the marker

#[test]
fn find_node_matches_python() {
    let r = reference();
    let d = scenario("find");
    let root = d.s();
    let rs = [root.clone()];
    let f = |label: &str, got: Option<String>| {
        assert_eq!(rel_of(&d, got), r[&format!("find_{label}")], "{label}");
    };
    f("n1", find_node(A, &rs, None));
    f("n2", find_node(B, &rs, None));
    f("dup_first", find_node(C, &rs, None));
    f("crlf", find_node(I, &rs, None));
    f("bad_marker_skipped", find_node(K, &rs, None));
    f("deep_default", find_node(E, &rs, None));
    f(
        "deep_depth4",
        find_node_with_limits(E, &rs, None, 4, FIND_MAX_DIRS),
    );
    f("hidden", find_node(F, &rs, None));
    f("svi", find_node(G, &rs, None));
    f("rel_none", find_node(H, &rs, None));
    f("rel_zrel", find_node(H, &rs, Some("zrel")));
    f("rel_wrong", find_node(H, &rs, Some("nothing")));
    f(
        "maxdirs_3",
        find_node_with_limits(B, &rs, None, FIND_MAX_DEPTH, 3),
    );
    f(
        "maxdirs_1000",
        find_node_with_limits(B, &rs, None, FIND_MAX_DEPTH, 1000),
    );
    f("invalid_id", find_node("XYZ", &rs, None));
    f("upper_id", find_node(&A.to_uppercase(), &rs, None));
    let multi = [d.p("missing"), d.p("nomark"), String::new(), root.clone()];
    f("roots_skip", find_node(B, &multi, None));
    f("no_roots", find_node::<String>(A, &[], None));
    let none = [d.p("missing"), String::new()];
    f("only_missing", find_node(A, &none, None));
    let file_root = [d.p("n1/keys.sqlite")];
    f("root_is_file", find_node(A, &file_root, None));
    f(
        "depth0_root_only",
        find_node_with_limits(A, &rs, None, 0, FIND_MAX_DIRS),
    );
    f(
        "depth1",
        find_node_with_limits(A, &rs, None, 1, FIND_MAX_DIRS),
    );
    f(
        "depth1_n2",
        find_node_with_limits(B, &rs, None, 1, FIND_MAX_DIRS),
    );
}

#[test]
fn find_node_explicit_cases() {
    let d = scenario("find2");
    let rs = [d.s()];
    // Found: the path of keys.sqlite of that folder.
    assert_eq!(find_node(A, &rs, None), Some(d.p("n1/keys.sqlite")));
    // The marker is damaged: the folder is skipped.
    assert_eq!(find_node(K, &rs, None), None);
    // Several copies: the first in the sorted order.
    assert_eq!(find_node(C, &rs, None), Some(d.p("dup1/keys.sqlite")));
    // The depth limit.
    assert_eq!(find_node(E, &rs, None), None);
    assert_eq!(
        find_node_with_limits(E, &rs, None, FIND_MAX_DEPTH + 1, FIND_MAX_DIRS),
        Some(d.p("d1/d2/d3/d4/keys.sqlite"))
    );
    // The limit of folders.
    assert_eq!(find_node_with_limits(B, &rs, None, 3, 3), None);
    assert!(find_node_with_limits(B, &rs, None, 3, 1000).is_some());
    // rel_folder is tried before the traversal.
    assert_eq!(
        find_node(H, &rs, Some("zrel")),
        Some(d.p("zrel/keys.sqlite"))
    );
    assert_eq!(find_node(H, &rs, None), Some(d.p("aaa/keys.sqlite")));
    // Hidden service folders are not entered.
    assert_eq!(find_node(F, &rs, None), None);
    assert_eq!(find_node(G, &rs, None), None);
    // The first root wins even if the second one has the node too.
    let d2 = TempDir::new("find2b");
    fs::create_dir_all(d2.p("x")).unwrap();
    fs::write(d2.p("x/keys.sqlite"), hdr()).unwrap();
    write_marker(&d2.p("x"), A, false).unwrap();
    let two = [d2.s(), d.s()];
    assert_eq!(find_node(A, &two, None), Some(d2.p("x/keys.sqlite")));
    let two = [d.s(), d2.s()];
    assert_eq!(find_node(A, &two, None), Some(d.p("n1/keys.sqlite")));
    // A node written by write_marker is found.
    let nid = node_id_from_bytes(&[0x5A; 16]);
    fs::create_dir_all(d.p("fresh")).unwrap();
    fs::write(d.p("fresh/keys.sqlite"), hdr()).unwrap();
    write_marker(&d.p("fresh"), &nid, false).unwrap();
    assert_eq!(find_node(&nid, &rs, None), Some(d.p("fresh/keys.sqlite")));
}

#[test]
fn relative_folder_as_python() {
    let r = reference();
    assert_eq!(relative_folder("  "), None);
    assert_eq!(relative_folder(""), None);
    assert_eq!(r["relative_folder_blank"], "None");
    if cfg!(windows) {
        assert_eq!(
            relative_folder("E:\\M\\keys.sqlite").map(|s| format!("'{s}'")),
            Some(r["relative_folder_1"].clone())
        );
        assert_eq!(
            relative_folder("E:\\keys.sqlite").map(|s| format!("'{s}'")),
            Some(r["relative_folder_root"].clone())
        );
        assert_eq!(
            relative_folder("  E:\\a\\b\\keys.sqlite ").as_deref(),
            Some("a\\b")
        );
    } else {
        assert_eq!(relative_folder("/m/keys.sqlite").as_deref(), Some("m"));
        assert_eq!(relative_folder("/keys.sqlite").as_deref(), Some(""));
    }
}
