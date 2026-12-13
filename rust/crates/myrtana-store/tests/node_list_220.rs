//! Task 220: leftovers of step 4.
//!
//! * R21 / R22 (Rust side): the behaviour of `load_nodes` for a lone surrogate and for very deep
//!   JSON. Python (`node_list.load_nodes`, checked by running it on the same inputs) differs:
//!   - R21: `"a\ud800b"` in `name` is ACCEPTED by Python (the entry is kept); Rust: damaged.
//!   - R22: `{"nodes": [[...600 levels...]]}` is parsed by Python (the entry is invalid and
//!     skipped, result `([], None)`); Rust refuses more than 512 levels: damaged. With 100000
//!     levels Python raises `RecursionError` (not caught by `load_nodes`); Rust: damaged, no panic.
//! * `entry_for_path` and `resolve_entry` without Win32: the volume functions are parameters.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_store::node_list::{
    LIST_DAMAGED, NodeEntry, Resolved, Status, entry_for_path, load_nodes, resolve_entry,
    status_text,
};
use myrtana_store::node_marker::write_marker;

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
            "myrtana-store-t220-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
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

fn load_bytes(tag: &str, raw: &[u8]) -> (Vec<NodeEntry>, Option<&'static str>) {
    let d = TempDir::new(tag);
    let p = d.p("nodes.json");
    fs::write(&p, raw).unwrap();
    load_nodes(&p)
}

// ------------------------------------------------------------------ R21 / R22

#[test]
fn r21_lone_surrogate_in_name_is_damaged_in_rust() {
    // Control: the same text without the surrogate loads.
    let ok = br#"{"nodes":[{"path":"C:/x/keys.sqlite","volume_serial":null,"node_id":null,"name":"ab","removable":false}]}"#;
    let (entries, err) = load_bytes("r21ok", ok);
    assert_eq!((entries.len(), err), (1, None));
    // R21: Python accepts `a\ud800b` (name == 'a\ud800b'); Rust treats the file as damaged.
    let bad = br#"{"nodes":[{"path":"C:/x/keys.sqlite","volume_serial":null,"node_id":null,"name":"a\ud800b","removable":false}]}"#;
    let (entries, err) = load_bytes("r21", bad);
    assert!(entries.is_empty());
    assert_eq!(err, Some(LIST_DAMAGED));
    // A valid pair is not a lone surrogate (Python and Rust agree: loaded).
    let pair = br#"{"nodes":[{"path":"C:/x/keys.sqlite","volume_serial":null,"node_id":null,"name":"a\ud83d\ude00b","removable":false}]}"#;
    let (entries, err) = load_bytes("r21pair", pair);
    assert_eq!((entries.len(), err), (1, None));
    assert_eq!(entries[0].name, "a\u{1F600}b");
}

#[test]
fn r22_deep_json_is_damaged_without_panic() {
    // 600 levels, wrapped in the "nodes" object (Python: ([], None); Rust: damaged).
    for n in [600usize, 100_000] {
        let mut raw = br#"{"nodes":"#.to_vec();
        raw.extend(std::iter::repeat_n(b'[', n));
        raw.extend(std::iter::repeat_n(b']', n));
        raw.push(b'}');
        let (entries, err) = load_bytes(&format!("r22w{n}"), &raw);
        assert!(entries.is_empty(), "depth {n}");
        assert_eq!(err, Some(LIST_DAMAGED), "depth {n}");
    }
    // Plain array of 600 levels: damaged in Python too (not an object).
    let mut raw = vec![b'['; 600];
    raw.extend(vec![b']'; 600]);
    let (entries, err) = load_bytes("r22p", &raw);
    assert!(entries.is_empty());
    assert_eq!(err, Some(LIST_DAMAGED));
    // Unclosed deep input: damaged, no stack overflow.
    let (entries, err) = load_bytes("r22u", &vec![b'['; 100_000]);
    assert!(entries.is_empty());
    assert_eq!(err, Some(LIST_DAMAGED));
}

// ------------------------------------------------------------------ entry_for_path

#[cfg(windows)]
#[test]
fn entry_for_path_uses_serial_and_type_functions() {
    let serial = |r: &str| (r == "E:\\").then(|| "ABCD-1234".to_owned());
    let e = entry_for_path("E:\\M\\keys.sqlite", Some(A), serial, |r| {
        if r == "E:\\" { 2 } else { 3 }
    });
    assert_eq!(e.path, "E:\\M\\keys.sqlite");
    assert_eq!(e.volume_serial.as_deref(), Some("ABCD-1234"));
    assert_eq!(e.node_id.as_deref(), Some(A));
    assert_eq!(e.name, "M");
    assert!(e.removable);
    // Not removable (fixed drive), no serial.
    let e = entry_for_path("C:\\M\\keys.sqlite", None, serial, |_| 3);
    assert_eq!(e.volume_serial, None);
    assert_eq!(e.node_id, None);
    assert!(!e.removable);
}

#[test]
fn entry_for_path_without_drive_root_has_no_volume_data() {
    // No drive letter (UNC path on Windows, any path on POSIX): the functions are not asked.
    let path = if cfg!(windows) {
        "\\\\srv\\share\\M\\keys.sqlite"
    } else {
        "/srv/share/M/keys.sqlite"
    };
    let e = entry_for_path(
        path,
        Some(B),
        |_| panic!("serial_fn must not be called"),
        |_| panic!("type_fn must not be called"),
    );
    assert_eq!(e.volume_serial, None);
    assert!(!e.removable);
    assert_eq!(e.node_id.as_deref(), Some(B));
    assert_eq!(e.name, "M");
}

// ------------------------------------------------------------------ resolve_entry

fn hdr() -> Vec<u8> {
    let mut v = b"SQLite format 3\x00".to_vec();
    v.extend_from_slice(&[0u8; 84]);
    v
}

fn make_node(d: &TempDir, rel_folder: &str, id: Option<&str>) -> String {
    fs::create_dir_all(d.p(rel_folder)).unwrap();
    let store = d.p(&format!("{rel_folder}/keys.sqlite"));
    fs::write(&store, hdr()).unwrap();
    if let Some(id) = id {
        write_marker(&d.p(rel_folder), id, false).unwrap();
    }
    store
}

fn entry(path: &str, id: Option<&str>) -> NodeEntry {
    NodeEntry {
        path: path.to_owned(),
        volume_serial: None,
        node_id: id.map(str::to_owned),
        name: "M".to_owned(),
        removable: true,
    }
}

fn no_serial(_: &str) -> Option<String> {
    None
}

#[test]
fn status_texts_are_verbatim() {
    assert_eq!(status_text(Status::Ready), "ready");
    assert_eq!(status_text(Status::Moved), "ready (drive letter changed)");
    assert_eq!(status_text(Status::Missing), "not found — insert the drive");
    assert_eq!(
        status_text(Status::Mismatch),
        "a different node is at this place"
    );
    assert_eq!(status_text(Status::Bad), "not a Myrtana node");
}

#[test]
fn resolve_entry_ready_when_node_is_at_the_path() {
    let d = TempDir::new("ready");
    let store = make_node(&d, "a/M", Some(A));
    let roots: [&str; 0] = [];
    let r = resolve_entry(&entry(&store, Some(A)), &roots, no_serial);
    assert_eq!(
        r,
        Resolved {
            status: Status::Ready,
            path: Some(store)
        }
    );
    assert_eq!(status_text(r.status), "ready");
}

#[test]
fn resolve_entry_moved_when_found_on_another_root() {
    let d = TempDir::new("moved");
    // The entry points to a place that is gone; the node (same marker, same folder) is on
    // another "root".
    let old = d.p("gone/M/keys.sqlite");
    let new = make_node(&d, "other/M", Some(A));
    let roots = [d.p("other")];
    let r = resolve_entry(&entry(&old, Some(A)), &roots, no_serial);
    assert_eq!(r.status, Status::Moved);
    assert_eq!(r.path.as_deref(), Some(new.as_str()));
    assert_eq!(status_text(r.status), "ready (drive letter changed)");
    // The volumes with the same serial number are searched first.
    let other_vol = make_node(&d, "vol2/M", Some(A));
    let roots = [d.p("vol2"), d.p("other")];
    let mut e = entry(&old, Some(A));
    e.volume_serial = Some("1111-2222".to_owned());
    let serial = |r: &str| r.ends_with("other").then(|| "1111-2222".to_owned());
    let r = resolve_entry(&e, &roots, serial);
    assert_eq!(r.path.as_deref(), Some(new.as_str()));
    let r = resolve_entry(&e, &roots, no_serial);
    assert_eq!(r.path.as_deref(), Some(other_vol.as_str()));
}

#[test]
fn resolve_entry_missing_when_no_file_and_not_found() {
    let d = TempDir::new("missing");
    fs::create_dir(d.p("root")).unwrap();
    let roots = [d.p("root")];
    let r = resolve_entry(
        &entry(&d.p("gone/M/keys.sqlite"), Some(A)),
        &roots,
        no_serial,
    );
    assert_eq!(
        r,
        Resolved {
            status: Status::Missing,
            path: None
        }
    );
    assert_eq!(status_text(r.status), "not found — insert the drive");
    // No number, no file: also missing (no search).
    let none: [&str; 0] = [];
    let r = resolve_entry(&entry(&d.p("gone/M/keys.sqlite"), None), &none, no_serial);
    assert_eq!(r.status, Status::Missing);
}

#[test]
fn resolve_entry_mismatch_when_another_node_is_at_the_place() {
    let d = TempDir::new("mismatch");
    let store = make_node(&d, "a/M", Some(B));
    let none: [&str; 0] = [];
    let r = resolve_entry(&entry(&store, Some(A)), &none, no_serial);
    assert_eq!(
        r,
        Resolved {
            status: Status::Mismatch,
            path: None
        }
    );
    assert_eq!(status_text(r.status), "a different node is at this place");
    // A file without a marker, while the entry has a number: also a mismatch.
    let store2 = make_node(&d, "b/M", None);
    let r = resolve_entry(&entry(&store2, Some(A)), &none, no_serial);
    assert_eq!(r.status, Status::Mismatch);
}

#[test]
fn resolve_entry_bad_when_not_a_node() {
    let d = TempDir::new("bad");
    let none: [&str; 0] = [];
    // A file that is not SQLite, no marker, the entry has no number.
    fs::create_dir_all(d.p("a/M")).unwrap();
    let junk = d.p("a/M/keys.sqlite");
    fs::write(&junk, b"hello").unwrap();
    let r = resolve_entry(&entry(&junk, None), &none, no_serial);
    assert_eq!(
        r,
        Resolved {
            status: Status::Bad,
            path: None
        }
    );
    assert_eq!(status_text(r.status), "not a Myrtana node");
    // A folder at the path.
    let r = resolve_entry(&entry(&d.p("a/M"), None), &none, no_serial);
    assert_eq!(r.status, Status::Bad);
    // A damaged marker.
    fs::write(d.p("a/M/myrtana.id"), b"ZZ\n").unwrap();
    let r = resolve_entry(&entry(&junk, Some(A)), &none, no_serial);
    assert_eq!(r.status, Status::Bad);
}
