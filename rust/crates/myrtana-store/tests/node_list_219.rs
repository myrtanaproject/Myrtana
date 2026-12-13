//! Task 219 (step 4.9): the list of nodes (`src/node_list.rs`), compared with `node_list.py` of
//! format 2. The reference is `tests/data/node_219/node_219_ref.json` (made by
//! `gen_node_219_ref.py`; synthetic data only). The bytes of `nodes.json` are compared with the
//! file that Python writes for the same entries.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_store::node_list::{
    LIST_DAMAGED, LIST_FILE_NAME, LIST_MAX_BYTES, NodeEntry, NodeListError, backfill_node_id,
    default_list_path_with, find_by_path, has_identity_duplicates, has_same_identity, load_nodes,
    remove_entry, save_nodes, upsert,
};
use myrtana_store::node_marker::write_marker;

const REF: &str = include_str!("data/node_219/node_219_ref.json");

const A: &str = "00112233445566778899aabbccddeeff";
const B: &str = "ffeeddccbbaa99887766554433221100";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-t219l-{tag}-{}-{nanos}",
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

fn entry(path: &str, serial: Option<&str>, id: Option<&str>, name: &str, rem: bool) -> NodeEntry {
    NodeEntry {
        path: path.to_owned(),
        volume_serial: serial.map(str::to_owned),
        node_id: id.map(str::to_owned),
        name: name.to_owned(),
        removable: rem,
    }
}

/// E1, E2, E3 and two invalid ones of the generator.
fn input_entries() -> Vec<NodeEntry> {
    vec![
        entry(
            "E:\\Nodes\\Alice\\keys.sqlite",
            Some("ABCD-1234"),
            Some(A),
            "Alice",
            true,
        ),
        entry(
            "D:\\\u{423}\u{437}\u{435}\u{43b} \u{fc}\\keys.sqlite",
            None,
            None,
            "\u{423}\u{437}\u{435}\u{43b} \"q\" \\ \u{fc}\t\n\u{1} \u{1F600}",
            false,
        ),
        entry("  F:\\x\\keys.sqlite  ", None, Some(B), "  spaced  ", true),
        entry("   ", None, None, "n", false),
        entry("G:\\keys.sqlite", None, Some("BAD"), "n", false),
    ]
}

fn summary(entries: &[NodeEntry]) -> String {
    entries
        .iter()
        .map(|e| {
            format!(
                "{}|{}|{}|{}|{}",
                e.path,
                e.volume_serial.as_deref().unwrap_or("None"),
                e.node_id.as_deref().unwrap_or("None"),
                e.name,
                e.removable
            )
        })
        .collect::<Vec<_>>()
        .join(";")
}

fn names_in(dir: &str) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

fn load_summary(raw: &[u8]) -> String {
    let d = TempDir::new("load");
    let p = d.p("t.json");
    fs::write(&p, raw).unwrap();
    let (ents, msg) = load_nodes(&p);
    format!(
        "{}|{}|{}",
        ents.len(),
        if msg.is_some() { "DAMAGED" } else { "None" },
        hexs(summary(&ents).as_bytes())
    )
}

// ------------------------------------------------------------------ the file of the list

#[test]
fn save_nodes_bytes_match_python() {
    let r = reference();
    let d = TempDir::new("save");
    let p = d.p("sub/nodes.json");
    save_nodes(&p, &input_entries()).unwrap();
    let bytes = fs::read(&p).unwrap();
    assert_eq!(hexs(&bytes), r["list_three_hex"]);
    // Python ensure_ascii=False: the non-ASCII text is written as UTF-8, not as \u escapes.
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains("\u{423}\u{437}\u{435}\u{43b}"));
    assert!(text.contains('\u{1F600}'));
    assert!(text.contains("\\u0001"));
    assert!(!text.ends_with('\n'));

    save_nodes(&p, &[]).unwrap();
    assert_eq!(hexs(&fs::read(&p).unwrap()), r["list_empty_hex"]);
    assert_eq!(
        fs::read_to_string(&p).unwrap(),
        "{\n  \"version\": 1,\n  \"nodes\": []\n}"
    );
}

#[test]
fn save_then_load_round_trip_matches_python() {
    let r = reference();
    let d = TempDir::new("roundtrip");
    let p = d.p("nodes.json");
    save_nodes(&p, &input_entries()).unwrap();
    let (ents, msg) = load_nodes(&p);
    assert_eq!(msg, None);
    assert_eq!(ents.len(), 3);
    assert_eq!(hexs(summary(&ents).as_bytes()), r["list_three_roundtrip"]);
    assert_eq!(r["list_three_msg"], "None");
    // Cleaned: the path and the name are stripped, the invalid entries are gone.
    assert_eq!(ents[2].path, "F:\\x\\keys.sqlite");
    assert_eq!(ents[2].name, "spaced");
    assert_eq!(ents[2].volume_serial, None);
    // Saving what was loaded gives the same bytes.
    let before = fs::read(&p).unwrap();
    save_nodes(&p, &ents).unwrap();
    assert_eq!(fs::read(&p).unwrap(), before);
}

#[test]
fn save_nodes_is_atomic_no_tmp_left() {
    let r = reference();
    let d = TempDir::new("atomic");
    let p = d.p("a/b/nodes.json");
    save_nodes(&p, &input_entries()).unwrap();
    save_nodes(&p, &input_entries()[..1]).unwrap();
    save_nodes(&p, &[]).unwrap();
    let names = names_in(&d.p("a/b"));
    assert_eq!(names, vec![LIST_FILE_NAME.to_owned()]);
    assert_eq!(names.join(","), r["list_dir_after"]);
    assert!(!names.iter().any(|n| n.starts_with(".nodes-")));
}

#[test]
fn save_nodes_failure_is_node_list_error_and_old_file_is_kept() {
    let d = TempDir::new("fail");
    let p = d.p("nodes.json");
    save_nodes(&p, &input_entries()[..1]).unwrap();
    let before = fs::read(&p).unwrap();
    // The target is a directory: the rename fails, the temporary file is removed.
    fs::create_dir(d.p("dir.json")).unwrap();
    let err = save_nodes(&d.p("dir.json"), &input_entries()).unwrap_err();
    assert_eq!(err, NodeListError);
    assert_eq!(err.to_string(), "list not written");
    assert_eq!(NodeListError::MESSAGE, "list not written");
    assert!(
        !names_in(&d.s()).iter().any(|n| n.starts_with(".nodes-")),
        "a temporary file was left"
    );
    // A folder that cannot be created (a file is in the way).
    fs::write(d.p("blocker"), b"x").unwrap();
    assert_eq!(
        save_nodes(&d.p("blocker/sub/nodes.json"), &[]),
        Err(NodeListError)
    );
    assert_eq!(fs::read(&p).unwrap(), before);
}

#[test]
fn load_nodes_damaged_and_tolerant_cases_match_python() {
    let r = reference();
    let d = TempDir::new("loadmissing");
    // No file: an empty list without a message.
    assert_eq!(load_nodes(&d.p("none.json")), (Vec::new(), None));
    // A folder is not a file either.
    assert_eq!(load_nodes(&d.s()), (Vec::new(), None));

    let mut big = br#"{"nodes": [], "pad": ""#.to_vec();
    big.extend(std::iter::repeat_n(b'a', LIST_MAX_BYTES));
    big.extend_from_slice(b"\"}");
    let mut exact = br#"{"nodes": [], "pad": ""#.to_vec();
    exact.extend(std::iter::repeat_n(b'a', LIST_MAX_BYTES - 24));
    exact.extend_from_slice(b"\"}");
    assert_eq!(exact.len(), LIST_MAX_BYTES);
    let mut over = exact.clone();
    over.insert(30, b'a');

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("notjson", b"{".to_vec()),
        ("array", b"[]".to_vec()),
        ("nonodes", br#"{"nodes": {}}"#.to_vec()),
        ("empty", Vec::new()),
        ("badutf8", b"{\"nodes\": [], \"x\": \"\xff\"}".to_vec()),
        (
            "skip",
            br#"{"nodes":[1,"s",{"path":"p","name":"n"},{"path":" "},{"path":"q","name":"n","node_id":"BAD"}]}"#
                .to_vec(),
        ),
        ("nan", br#"{"nodes": [], "x": NaN, "y": -Infinity}"#.to_vec()),
        (
            "dupkeys",
            br#"{"nodes": [], "nodes": [{"path":"p","name":"n"}]}"#.to_vec(),
        ),
        ("bom", b"\xef\xbb\xbf{\"nodes\": []}".to_vec()),
        (
            "flags",
            br#"{"nodes":[{"path":"p","name":"n","removable":"yes"},{"path":"p2","name":"n","removable":0},{"path":"p3","name":"n","volume_serial":5}]}"#
                .to_vec(),
        ),
        ("trailing", br#"{"nodes": []} x"#.to_vec()),
        ("ws", b"  \n{\"nodes\": []}\n ".to_vec()),
        (
            "escapes",
            br#"{"nodes":[{"path":"p\u00e9\ud83d\ude00","name":"n\/\b"}]}"#.to_vec(),
        ),
        ("toobig", big),
        ("exact_max", exact),
        ("over_by_one", over),
    ];
    for (label, raw) in cases {
        assert_eq!(load_summary(&raw), r[&format!("load_{label}")], "{label}");
    }
}

#[test]
fn load_nodes_damaged_json_gives_list_damaged_text() {
    let d = TempDir::new("damaged");
    let p = d.p("nodes.json");
    fs::write(&p, b"{ not json").unwrap();
    let (ents, msg) = load_nodes(&p);
    assert!(ents.is_empty());
    assert_eq!(msg, Some(LIST_DAMAGED));
    assert_eq!(
        LIST_DAMAGED,
        "The saved list of nodes is damaged and was ignored. Use \"Browse\u{2026}\" to choose your node again."
    );
    // The damaged file is not touched by the load.
    assert_eq!(fs::read(&p).unwrap(), b"{ not json");
}

#[test]
fn default_list_path_with_substituted_env() {
    let r = reference();
    let env = |k: &str| (k == "LOCALAPPDATA").then(|| "X:\\L".to_owned());
    let got = default_list_path_with(env);
    if cfg!(windows) {
        assert_eq!(got, r["list_path_localapp"]);
        assert_eq!(got, "X:\\L\\Myrtana\\nodes.json");
    } else {
        assert_eq!(got, "X:\\L/Myrtana/nodes.json");
    }
    // An empty LOCALAPPDATA falls back to the home variable.
    let home_var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    let env = |k: &str| match k {
        "LOCALAPPDATA" => Some(String::new()),
        v if v == home_var => Some("H:\\home".to_owned()),
        _ => None,
    };
    let got = default_list_path_with(env);
    assert!(got.starts_with("H:\\home"), "{got}");
    assert!(got.contains("Myrtana"));
    assert!(got.ends_with(LIST_FILE_NAME));
    // No variable at all: `~` (as `os.path.expanduser` leaves it).
    let got = default_list_path_with(|_| None);
    assert!(got.starts_with('~'), "{got}");
    assert!(got.ends_with(LIST_FILE_NAME));
}

// ------------------------------------------------------------------ entries

#[test]
fn upsert_replaces_by_path_and_appends_new() {
    let a = entry("E:\\A\\keys.sqlite", None, Some(A), "A", false);
    let b = entry("E:\\B\\keys.sqlite", None, Some(B), "B", false);
    let list = vec![a.clone(), b.clone()];
    // Positive: the same path is replaced in place, the number of entries is the same.
    let a2 = entry("E:\\A\\keys.sqlite", Some("1111-2222"), Some(A), "A2", true);
    let out = upsert(&list, &a2, None);
    assert_eq!(out, vec![a2.clone(), b.clone()]);
    // Negative: another path with the SAME number is a separate entry.
    let copy = entry("F:\\Copy\\keys.sqlite", None, Some(A), "Copy", false);
    let out = upsert(&list, &copy, None);
    assert_eq!(out.len(), 3);
    assert_eq!(out[2], copy);
    // replace_path: the node moved to a new path.
    let moved = entry("G:\\A\\keys.sqlite", None, Some(A), "A", false);
    let out = upsert(&list, &moved, Some("E:\\A\\keys.sqlite"));
    assert_eq!(out, vec![moved, b]);
    // The input is not changed.
    assert_eq!(list.len(), 2);
}

#[test]
fn remove_entry_removes_only_the_path() {
    let a = entry("E:\\A\\keys.sqlite", None, Some(A), "A", false);
    let b = entry("E:\\B\\keys.sqlite", None, Some(B), "B", false);
    let list = vec![a.clone(), b.clone()];
    assert_eq!(remove_entry(&list, "E:\\A\\keys.sqlite"), vec![b.clone()]);
    // Negative: an unknown path removes nothing.
    assert_eq!(remove_entry(&list, "E:\\Z\\keys.sqlite"), list);
    // A real file at the path is never touched.
    let d = TempDir::new("remove");
    fs::write(d.p("keys.sqlite"), b"x").unwrap();
    let e = entry(&d.p("keys.sqlite"), None, None, "n", false);
    assert!(remove_entry(&[e], &d.p("keys.sqlite")).is_empty());
    assert!(fs::metadata(d.p("keys.sqlite")).is_ok());
}

#[test]
fn find_by_path_positive_and_negative() {
    let r = reference();
    let a = entry(
        "E:\\Nodes\\Alice\\keys.sqlite",
        None,
        Some(A),
        "Alice",
        false,
    );
    let list = vec![a.clone()];
    assert_eq!(
        find_by_path(&list, "E:\\Nodes\\Alice\\keys.sqlite"),
        Some(&a)
    );
    assert_eq!(find_by_path(&list, "E:\\Nodes\\Bob\\keys.sqlite"), None);
    let case = find_by_path(&list, "e:\\nodes\\ALICE\\keys.sqlite").is_some();
    if cfg!(windows) {
        // ntpath.normcase: case-insensitive, `/` equals `\`.
        assert_eq!(pyb(case), r["find_by_path_case"]);
        assert!(find_by_path(&list, "e:/nodes/./alice/keys.sqlite").is_some());
    } else {
        assert!(!case);
    }
}

#[test]
fn has_identity_duplicates_positive_and_negative() {
    let r = reference();
    let a = entry(
        "E:\\Nodes\\Alice\\keys.sqlite",
        None,
        Some(A),
        "Alice",
        false,
    );
    let bob = entry("E:\\Nodes\\Bob\\keys.sqlite", None, Some(B), "Bob", false);
    let copy = entry("D:\\Copy\\keys.sqlite", None, Some(A), "Copy", false);
    let no_id = entry("D:\\Old\\keys.sqlite", None, None, "Old", false);
    let ok = vec![a.clone(), bob.clone(), no_id.clone()];
    assert!(!has_identity_duplicates(&ok));
    assert_eq!(pyb(has_identity_duplicates(&ok[..2])), r["has_dup_no"]);
    let dup = vec![a.clone(), bob, copy.clone()];
    assert!(has_identity_duplicates(&dup));
    assert_eq!(pyb(has_identity_duplicates(&dup)), r["has_dup_yes"]);
    // Entries without a number never match; the same path is not a duplicate of itself.
    assert!(!has_same_identity(std::slice::from_ref(&no_id), &no_id));
    assert!(!has_same_identity(std::slice::from_ref(&a), &a));
    assert!(has_same_identity(std::slice::from_ref(&a), &copy));
}

#[test]
fn backfill_node_id_takes_the_number_from_the_marker() {
    let d = TempDir::new("backfill");
    fs::create_dir_all(d.p("n")).unwrap();
    let mut hdr = b"SQLite format 3\x00".to_vec();
    hdr.extend_from_slice(&[0u8; 84]);
    fs::write(d.p("n/keys.sqlite"), &hdr).unwrap();
    write_marker(&d.p("n"), A, false).unwrap();
    let e = entry(&d.p("n/keys.sqlite"), None, None, "n", false);
    // Positive: a new entry with the number, the rest is kept.
    let filled = backfill_node_id(&e, None).expect("filled");
    assert_eq!(filled.node_id.as_deref(), Some(A));
    assert_eq!(filled.path, e.path);
    assert_eq!(filled.name, e.name);
    // Negative: an entry that has a number is kept as is.
    let has = entry(&d.p("n/keys.sqlite"), None, Some(B), "n", false);
    assert_eq!(backfill_node_id(&has, None), None);
    // Negative: no marker, nothing to fill.
    fs::create_dir_all(d.p("m")).unwrap();
    fs::write(d.p("m/keys.sqlite"), &hdr).unwrap();
    let nm = entry(&d.p("m/keys.sqlite"), None, None, "m", false);
    assert_eq!(backfill_node_id(&nm, None), None);
    // store_path overrides the path of the entry.
    assert_eq!(
        backfill_node_id(&nm, Some(&d.p("n/keys.sqlite")))
            .and_then(|x| x.node_id)
            .as_deref(),
        Some(A)
    );
}
