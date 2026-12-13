//! The list of nodes in the Windows profile: `%LOCALAPPDATA%\Myrtana\nodes.json` (task 219,
//! step 4.9).
//!
//! The Python reference is `node_list.py` of format 2 (`myrtana_pub\crypto\v2`). The file is
//! `{"version": 1, "nodes": [...]}` written as `json.dumps(..., ensure_ascii=False, indent=2)`,
//! atomically (a temporary file `.nodes-*.tmp` in the same folder, `fsync`, rename as
//! `os.replace`). It is read tolerantly: no file — an empty list without a message; not JSON, too
//! large or another structure — an empty list and [`LIST_DAMAGED`]; invalid entries are skipped.
//!
//! The volume functions of Python (`drive_type`, `volume_serial`, `removable_roots`, …) are in
//! `myrtana_memlock::drives`; here they are passed as arguments ([`entry_for_path`],
//! [`resolve_entry`]), so this module calls no Windows API itself. Only the safe guard
//! `myrtana_memlock::drives::NoDiskPrompt` is used by [`resolve_entry`], as Python.
//!
//! The crate has no JSON library: a small parser of the JSON that Python's `json.loads` accepts
//! (with `NaN`, `Infinity`, `-Infinity`; duplicate keys — the last wins) is at the end of the
//! file. Nothing here prints or logs a path, a node number or a folder name.

use crate::node_marker::{
    self, CheckCode, SEP, atomic_write, is_file, is_sep, py_abspath, py_dirname, py_split,
    py_splitdrive, py_strip,
};

/// `node_list.LIST_FILE_NAME`.
pub const LIST_FILE_NAME: &str = "nodes.json";
/// `node_list.LIST_DIR_NAME`.
pub const LIST_DIR_NAME: &str = "Myrtana";
/// `node_list.LIST_VERSION`.
pub const LIST_VERSION: u32 = 1;
/// `node_list.LIST_MAX_BYTES`: a larger file is damaged.
pub const LIST_MAX_BYTES: usize = 1024 * 1024;

/// `node_list.LIST_DAMAGED` (verbatim).
pub const LIST_DAMAGED: &str = "The saved list of nodes is damaged and was ignored. Use \"Browse…\" to choose your node again.";
/// `node_list.LIST_SAVE_FAILED` (verbatim).
pub const LIST_SAVE_FAILED: &str = "Could not save the list of nodes.";

/// `node_list.NodeListError("list not written")`: the list is not written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeListError;

impl NodeListError {
    /// The text of Python, verbatim.
    pub const MESSAGE: &'static str = "list not written";
}

impl std::fmt::Display for NodeListError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(Self::MESSAGE)
    }
}

impl std::error::Error for NodeListError {}

/// An entry of the list (the Python dictionary with the same keys, in this order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeEntry {
    /// The absolute path of `keys.sqlite`.
    pub path: String,
    /// `XXXX-XXXX` or `None`.
    pub volume_serial: Option<String>,
    /// The number of the node from `myrtana.id` or `None`.
    pub node_id: Option<String>,
    /// The display name (the name of the folder of the node).
    pub name: String,
    /// The volume was removable at the last write.
    pub removable: bool,
}

/// The status of an entry (`STATUS_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// `ready`
    Ready,
    /// `moved`: found by the marker under another path (a drive letter).
    Moved,
    /// `missing`
    Missing,
    /// `mismatch`
    Mismatch,
    /// `bad`
    Bad,
}

impl Status {
    /// The Python code string.
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Ready => "ready",
            Status::Moved => "moved",
            Status::Missing => "missing",
            Status::Mismatch => "mismatch",
            Status::Bad => "bad",
        }
    }
}

/// `status_text(status)`: `STATUS_TEXTS` (verbatim).
pub fn status_text(status: Status) -> &'static str {
    match status {
        Status::Ready => "ready",
        Status::Moved => "ready (drive letter changed)",
        Status::Missing => "not found — insert the drive",
        Status::Mismatch => "a different node is at this place",
        Status::Bad => "not a Myrtana node",
    }
}

/// `node_list.Resolved(status, path)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub status: Status,
    pub path: Option<String>,
}

// ------------------------------------------------------------------ the file of the list

/// `default_list_path()`: `<LOCALAPPDATA or ~>\Myrtana\nodes.json`.
pub fn default_list_path() -> String {
    default_list_path_with(|k| std::env::var(k).ok())
}

/// `default_list_path(environ)`: `env` returns the variable (`LOCALAPPDATA`; for `~`:
/// `USERPROFILE` on Windows, `HOME` elsewhere, as `os.path.expanduser`).
pub fn default_list_path_with(env: impl Fn(&str) -> Option<String>) -> String {
    let nonempty = |k: &str| env(k).filter(|v| !v.is_empty());
    let home_var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    let base = nonempty("LOCALAPPDATA")
        .or_else(|| nonempty(home_var))
        .unwrap_or_else(|| "~".to_owned());
    node_marker::py_join(&node_marker::py_join(&base, LIST_DIR_NAME), LIST_FILE_NAME)
}

/// `_clean_entry` for a parsed JSON value.
fn clean_json_entry(raw: &Json) -> Option<NodeEntry> {
    let Json::Obj(_) = raw else {
        return None;
    };
    let Some(Json::Str(path)) = raw.get("path") else {
        return None;
    };
    let node_id = match raw.get("node_id") {
        None | Some(Json::Null) => None,
        Some(Json::Str(s)) if node_marker::is_valid_node_id(s) => Some(s.clone()),
        Some(_) => return None,
    };
    let volume_serial = match raw.get("volume_serial") {
        Some(Json::Str(s)) => Some(s.clone()),
        _ => None,
    };
    let name = match raw.get("name") {
        Some(Json::Str(s)) => Some(s.as_str()),
        _ => None,
    };
    let removable = raw.get("removable").is_some_and(Json::truthy);
    finish_entry(path, volume_serial, node_id, name, removable)
}

/// `_clean_entry` for an entry of the caller (as `save_nodes` re-checks its dictionaries).
fn clean_entry(e: &NodeEntry) -> Option<NodeEntry> {
    if e.node_id
        .as_deref()
        .is_some_and(|n| !node_marker::is_valid_node_id(n))
    {
        return None;
    }
    finish_entry(
        &e.path,
        e.volume_serial.clone(),
        e.node_id.clone(),
        Some(&e.name),
        e.removable,
    )
}

fn finish_entry(
    path: &str,
    volume_serial: Option<String>,
    node_id: Option<String>,
    name: Option<&str>,
    removable: bool,
) -> Option<NodeEntry> {
    if py_strip(path).is_empty() {
        return None;
    }
    let name = match name {
        Some(n) if !py_strip(n).is_empty() => n.to_owned(),
        // Python: `folder_name(path)` of the path before `strip`.
        _ => folder_name(path),
    };
    Some(NodeEntry {
        path: py_strip(path).to_owned(),
        volume_serial,
        node_id,
        name: py_strip(&name).to_owned(),
        removable,
    })
}

/// `load_nodes(path)`: `(entries, None)` or `([], Some(LIST_DAMAGED))`; no file — `([], None)`.
/// Never fails.
pub fn load_nodes(path: &str) -> (Vec<NodeEntry>, Option<&'static str>) {
    use std::io::Read;
    if !is_file(path) {
        return (Vec::new(), None);
    }
    let mut raw = Vec::new();
    let read = std::fs::File::open(path)
        .and_then(|f| f.take(LIST_MAX_BYTES as u64 + 1).read_to_end(&mut raw));
    if read.is_err() || raw.len() > LIST_MAX_BYTES {
        return (Vec::new(), Some(LIST_DAMAGED));
    }
    let Ok(text) = std::str::from_utf8(&raw) else {
        return (Vec::new(), Some(LIST_DAMAGED));
    };
    let Some(data) = parse_json(text) else {
        return (Vec::new(), Some(LIST_DAMAGED));
    };
    let Some(Json::Arr(items)) = (match &data {
        Json::Obj(_) => data.get("nodes"),
        _ => None,
    }) else {
        return (Vec::new(), Some(LIST_DAMAGED));
    };
    // Invalid entries are skipped (Python logs only their count).
    (items.iter().filter_map(clean_json_entry).collect(), None)
}

/// `save_nodes(path, entries)`: the entries are re-checked (invalid ones are dropped), the folder
/// is created, the file is written atomically. A failure — [`NodeListError`] (the temporary file
/// is removed).
pub fn save_nodes(path: &str, entries: &[NodeEntry]) -> Result<(), NodeListError> {
    let clean: Vec<NodeEntry> = entries.iter().filter_map(clean_entry).collect();
    let data = dump_list(&clean);
    let folder = py_dirname(&py_abspath(path).ok_or(NodeListError)?);
    std::fs::create_dir_all(&folder).map_err(|_| NodeListError)?;
    atomic_write(&folder, ".nodes-", path, data.as_bytes()).map_err(|_| NodeListError)
}

/// `json.dumps({"version": 1, "nodes": entries}, ensure_ascii=False, indent=2)`.
fn dump_list(entries: &[NodeEntry]) -> String {
    let mut s = format!("{{\n  \"version\": {LIST_VERSION},\n  \"nodes\": ");
    if entries.is_empty() {
        s.push_str("[]");
    } else {
        s.push_str("[\n");
        for (i, e) in entries.iter().enumerate() {
            let opt = |v: &Option<String>| v.as_deref().map_or("null".to_owned(), json_str);
            s.push_str("    {\n");
            s.push_str(&format!("      \"path\": {},\n", json_str(&e.path)));
            s.push_str(&format!(
                "      \"volume_serial\": {},\n",
                opt(&e.volume_serial)
            ));
            s.push_str(&format!("      \"node_id\": {},\n", opt(&e.node_id)));
            s.push_str(&format!("      \"name\": {},\n", json_str(&e.name)));
            s.push_str(&format!("      \"removable\": {}\n", e.removable));
            s.push_str(if i + 1 < entries.len() {
                "    },\n"
            } else {
                "    }\n"
            });
        }
        s.push_str("  ]");
    }
    s.push_str("\n}");
    s
}

/// A JSON string as `json.dumps(ensure_ascii=False)`.
fn json_str(v: &str) -> String {
    let mut s = String::with_capacity(v.len() + 2);
    s.push('"');
    for c in v.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            '\x08' => s.push_str("\\b"),
            '\x0c' => s.push_str("\\f"),
            c if (c as u32) < 0x20 => s.push_str(&format!("\\u{:04x}", c as u32)),
            c => s.push(c),
        }
    }
    s.push('"');
    s
}

// ------------------------------------------------------------------ entries

/// `folder_name(store_path)`: the name of the folder of the node; the root of a drive — `E:`.
pub fn folder_name(store_path: &str) -> String {
    let abs = py_abspath(store_path).unwrap_or_else(|| store_path.to_owned());
    let folder = py_dirname(&abs);
    let (_, name) = py_split(folder.trim_end_matches(is_sep));
    if !name.is_empty() {
        return name;
    }
    let (drive, _) = py_splitdrive(&folder);
    if drive.is_empty() {
        folder
    } else {
        drive.to_owned()
    }
}

/// `_same_path`: `normcase(normpath(abspath(a))) == ...(b)`.
fn same_path(a: &str, b: &str) -> bool {
    match (py_abspath(a), py_abspath(b)) {
        (Some(a), Some(b)) => normcase(&a) == normcase(&b),
        _ => false,
    }
}

#[cfg(windows)]
fn normcase(p: &str) -> String {
    p.replace('/', "\\").to_lowercase()
}
#[cfg(not(windows))]
fn normcase(p: &str) -> String {
    p.to_owned()
}

/// `make_entry(store_path, node_id, volume_serial, removable, name)`: the path is made absolute;
/// no `name` (or an empty one) — [`folder_name`].
pub fn make_entry(
    store_path: &str,
    node_id: Option<&str>,
    volume_serial: Option<&str>,
    removable: bool,
    name: Option<&str>,
) -> NodeEntry {
    let path = py_abspath(store_path).unwrap_or_else(|| store_path.to_owned());
    let name = match name {
        Some(n) if !n.is_empty() => n.to_owned(),
        _ => folder_name(&path),
    };
    NodeEntry {
        path,
        volume_serial: volume_serial.map(str::to_owned),
        node_id: node_id.map(str::to_owned),
        name,
        removable,
    }
}

/// `entry_for_path(store_path, node_id, serial_fn=, type_fn=)`: an entry with the data of the
/// volume. The caller passes `myrtana_memlock::drives::volume_serial` and `drive_type`.
pub fn entry_for_path(
    store_path: &str,
    node_id: Option<&str>,
    serial_fn: impl Fn(&str) -> Option<String>,
    type_fn: impl Fn(&str) -> u32,
) -> NodeEntry {
    let root = drive_root(store_path);
    let serial = root.as_deref().and_then(&serial_fn);
    let removable = root
        .as_deref()
        .is_some_and(|r| type_fn(r) == myrtana_memlock::drives::DRIVE_REMOVABLE);
    make_entry(store_path, node_id, serial.as_deref(), removable, None)
}

/// `find_by_path(entries, path)`.
pub fn find_by_path<'a>(entries: &'a [NodeEntry], path: &str) -> Option<&'a NodeEntry> {
    entries.iter().find(|e| same_path(&e.path, path))
}

/// `upsert(entries, entry, replace_path)`: a new list. Entries are matched by PATH only: the
/// first entry with the same path (or at `replace_path`) is replaced in place, the other ones with
/// that path are removed; otherwise the entry is appended (even if another entry has the same
/// `node_id`).
pub fn upsert(
    entries: &[NodeEntry],
    entry: &NodeEntry,
    replace_path: Option<&str>,
) -> Vec<NodeEntry> {
    let mut out = Vec::with_capacity(entries.len() + 1);
    let mut placed = false;
    for e in entries {
        let same =
            same_path(&e.path, &entry.path) || replace_path.is_some_and(|r| same_path(&e.path, r));
        if same {
            if !placed {
                out.push(entry.clone());
                placed = true;
            }
            continue;
        }
        out.push(e.clone());
    }
    if !placed {
        out.push(entry.clone());
    }
    out
}

/// `remove_entry(entries, path)`: a new list without the entries at this path. No file of the
/// node is touched; the caller saves the list.
pub fn remove_entry(entries: &[NodeEntry], path: &str) -> Vec<NodeEntry> {
    entries
        .iter()
        .filter(|e| !same_path(&e.path, path))
        .cloned()
        .collect()
}

/// `backfill_node_id(entry, store_path)`: an entry without a number gets the number of the marker
/// next to the store file (`store_path`, by default `entry.path`). `Some(new entry)` if filled;
/// `None` if the entry is kept as is (it has a number, or the check fails, or there is no valid
/// marker). Never fails.
pub fn backfill_node_id(entry: &NodeEntry, store_path: Option<&str>) -> Option<NodeEntry> {
    if entry.node_id.is_some() {
        return None;
    }
    let chk = node_marker::check_node_file(store_path.unwrap_or(&entry.path), None);
    let id = chk
        .node_id
        .filter(|n| chk.ok && node_marker::is_valid_node_id(n))?;
    let mut out = entry.clone();
    out.node_id = Some(id);
    Some(out)
}

/// `has_same_identity(entries, entry)`: another entry (a different path) has the same `node_id`.
pub fn has_same_identity(entries: &[NodeEntry], entry: &NodeEntry) -> bool {
    let Some(id) = entry.node_id.as_deref() else {
        return false;
    };
    entries
        .iter()
        .any(|e| e.node_id.as_deref() == Some(id) && !same_path(&e.path, &entry.path))
}

/// `has_identity_duplicates(entries)`.
pub fn has_identity_duplicates(entries: &[NodeEntry]) -> bool {
    entries.iter().any(|e| has_same_identity(entries, e))
}

// ------------------------------------------------------------------ volumes (pure parts)

/// `drive_root(path)`: `E:\` or `None` (a network path, no letter).
pub fn drive_root(path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    let abs = py_abspath(path)?;
    let (drive, _) = py_splitdrive(&abs);
    let mut cs = drive.chars();
    match (cs.next(), cs.next(), cs.next()) {
        (Some(l), Some(':'), None) if l.is_alphabetic() => {
            Some(format!("{}{SEP}", drive.to_uppercase()))
        }
        _ => None,
    }
}

/// `is_removable_path(path, type_fn)`; the caller passes `myrtana_memlock::drives::drive_type`.
pub fn is_removable_path(path: &str, type_fn: impl Fn(&str) -> u32) -> bool {
    drive_root(path).is_some_and(|r| type_fn(&r) == myrtana_memlock::drives::DRIVE_REMOVABLE)
}

// ------------------------------------------------------------------ the status of an entry

/// `_order_roots`: the roots with the same serial number of the volume first.
fn order_roots<S: AsRef<str>>(
    roots: &[S],
    serial: Option<&str>,
    serial_fn: &impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    let all = roots.iter().map(|r| r.as_ref().to_owned());
    let Some(serial) = serial.filter(|s| !s.is_empty()) else {
        return all.collect();
    };
    let (first, rest): (Vec<String>, Vec<String>) =
        all.partition(|r| serial_fn(r).as_deref() == Some(serial));
    first.into_iter().chain(rest).collect()
}

/// `resolve_entry(entry, roots, serial_fn=)`: where the node of the entry is now. `roots` are the
/// roots for the search by the marker (Python's default: `removable_roots()` — the caller passes
/// `myrtana_memlock::drives::removable_roots()`), `serial_fn` is
/// `myrtana_memlock::drives::volume_serial`.
///
/// The file at the path is the node (the marker matches) — `Ready` and this path; otherwise, if
/// the entry has a number — the search ([`node_marker::find_node`], the same folder on another
/// letter first, volumes with the same serial first): found elsewhere — `Moved` and the new
/// path; not found: another / no marker — `Mismatch`; not a node, damaged marker, a folder —
/// `Bad`; no file — `Missing` (the entry is not deleted). Never fails.
pub fn resolve_entry<S: AsRef<str>>(
    entry: &NodeEntry,
    roots: &[S],
    serial_fn: impl Fn(&str) -> Option<String>,
) -> Resolved {
    let _guard = myrtana_memlock::drives::NoDiskPrompt::new();
    let path = entry.path.as_str();
    let node_id = entry.node_id.as_deref();
    let chk = node_marker::check_node_file(path, node_id);
    if chk.ok {
        return Resolved {
            status: Status::Ready,
            path: Some(path.to_owned()),
        };
    }
    if let Some(id) = node_id {
        let ordered = order_roots(roots, entry.volume_serial.as_deref(), &serial_fn);
        let rel = node_marker::relative_folder(path);
        if let Some(found) = node_marker::find_node(id, &ordered, rel.as_deref())
            && !same_path(&found, path)
        {
            return Resolved {
                status: Status::Moved,
                path: Some(found),
            };
        }
    }
    let status = match chk.code {
        CheckCode::MarkerMismatch | CheckCode::MarkerMissing => Status::Mismatch,
        CheckCode::NotNode | CheckCode::BadMarker | CheckCode::IsDir => Status::Bad,
        _ => Status::Missing,
    };
    Resolved { status, path: None }
}

/// `display_row(entry, status)`: `<name> (E:) — <status text>`.
pub fn display_row(entry: &NodeEntry, status: Status) -> String {
    let where_ = drive_root(&entry.path)
        .map(|r| format!(" ({})", r.trim_end_matches('\\')))
        .unwrap_or_default();
    let name = if entry.name.is_empty() {
        "?"
    } else {
        &entry.name
    };
    format!("{name}{where_} — {}", status_text(status))
}

// ------------------------------------------------------------------ JSON (as `json.loads`)

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    /// Only the truth value of the number is kept (`bool(x)`).
    Num(bool),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    /// `dict.get`: the last value of a duplicate key wins (as Python).
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// `bool(value)`.
    fn truthy(&self) -> bool {
        match self {
            Json::Null => false,
            Json::Bool(b) | Json::Num(b) => *b,
            Json::Str(s) => !s.is_empty(),
            Json::Arr(a) => !a.is_empty(),
            Json::Obj(o) => !o.is_empty(),
        }
    }
}

/// The nesting limit (Python would raise `RecursionError`; here the file is damaged).
const JSON_MAX_DEPTH: usize = 512;

fn parse_json(text: &str) -> Option<Json> {
    let mut p = JsonParser {
        s: text.as_bytes(),
        i: 0,
    };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    (p.i == p.s.len()).then_some(v)
}

struct JsonParser<'a> {
    s: &'a [u8],
    i: usize,
}

impl JsonParser<'_> {
    fn ws(&mut self) {
        while matches!(self.s.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, lit: &str) -> bool {
        if self.s[self.i..].starts_with(lit.as_bytes()) {
            self.i += lit.len();
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Option<Json> {
        if depth > JSON_MAX_DEPTH {
            return None;
        }
        match *self.s.get(self.i)? {
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' => self.string().map(Json::Str),
            b'n' if self.eat("null") => Some(Json::Null),
            b't' if self.eat("true") => Some(Json::Bool(true)),
            b'f' if self.eat("false") => Some(Json::Bool(false)),
            b'N' if self.eat("NaN") => Some(Json::Num(true)),
            b'I' if self.eat("Infinity") => Some(Json::Num(true)),
            b'-' if self.eat("-Infinity") => Some(Json::Num(true)),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    fn object(&mut self, depth: usize) -> Option<Json> {
        self.i += 1;
        let mut m = Vec::new();
        self.ws();
        if self.eat("}") {
            return Some(Json::Obj(m));
        }
        loop {
            self.ws();
            if self.s.get(self.i) != Some(&b'"') {
                return None;
            }
            let k = self.string()?;
            self.ws();
            if !self.eat(":") {
                return None;
            }
            self.ws();
            let v = self.value(depth + 1)?;
            m.push((k, v));
            self.ws();
            if self.eat("}") {
                return Some(Json::Obj(m));
            }
            if !self.eat(",") {
                return None;
            }
        }
    }

    fn array(&mut self, depth: usize) -> Option<Json> {
        self.i += 1;
        let mut a = Vec::new();
        self.ws();
        if self.eat("]") {
            return Some(Json::Arr(a));
        }
        loop {
            self.ws();
            a.push(self.value(depth + 1)?);
            self.ws();
            if self.eat("]") {
                return Some(Json::Arr(a));
            }
            if !self.eat(",") {
                return None;
            }
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.i;
        while matches!(self.s.get(self.i), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        self.i - start
    }

    /// `-?(0|[1-9]\d*)(\.\d+)?([eE][-+]?\d+)?`; the truth value is that of the parsed number.
    fn number(&mut self) -> Option<Json> {
        let start = self.i;
        self.eat("-");
        if self.eat("0") {
        } else if matches!(self.s.get(self.i), Some(b'1'..=b'9')) {
            self.digits();
        } else {
            return None;
        }
        let save = self.i;
        if self.eat(".") && self.digits() == 0 {
            self.i = save; // Python: "1." is the number 1 followed by extra data.
        }
        let save = self.i;
        if matches!(self.s.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.s.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if self.digits() == 0 {
                self.i = save;
            }
        }
        let text = std::str::from_utf8(&self.s[start..self.i]).ok()?;
        let v: f64 = text.parse().ok()?;
        Some(Json::Num(v != 0.0))
    }

    fn hex4(&mut self) -> Option<u32> {
        let h = self.s.get(self.i..self.i + 4)?;
        if !h.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        self.i += 4;
        u32::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()
    }

    /// A string (strict: no raw control characters). A lone surrogate escape is refused (Python
    /// keeps it in the `str`; Rust cannot).
    fn string(&mut self) -> Option<String> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let start = self.i;
            while let Some(&c) = self.s.get(self.i) {
                if c == b'"' || c == b'\\' || c < 0x20 {
                    break;
                }
                self.i += 1;
            }
            out.push_str(std::str::from_utf8(&self.s[start..self.i]).ok()?);
            match *self.s.get(self.i)? {
                b'"' => {
                    self.i += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.i += 1;
                    let e = *self.s.get(self.i)?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let u = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&u) && self.eat("\\u") {
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return None;
                                }
                                0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00)
                            } else {
                                u
                            };
                            out.push(char::from_u32(cp)?);
                        }
                        _ => return None,
                    }
                }
                _ => return None, // a raw control character
            }
        }
    }
}
