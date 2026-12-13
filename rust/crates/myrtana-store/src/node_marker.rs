//! The marker of a node and the check of the file of a node (task 219, step 4.9).
//!
//! The Python reference is `node_marker.py` of format 2 (`myrtana_pub\crypto\v2`). The marker is
//! the file `myrtana.id` in the folder of the node next to `keys.sqlite`: one line, the random
//! number of the node (16 bytes of a CSPRNG, 32 lower-case hex digits) and `\n`. No keys, names,
//! paths or passwords are in the marker.
//!
//! This crate has no random source (see `write.rs`): `new_node_id` of Python is
//! [`node_id_from_bytes`], the caller passes 16 bytes of its CSPRNG.
//!
//! The search by the marker ([`find_node`]) takes the roots as an argument: the caller gets them
//! from `myrtana_memlock::drives::removable_roots()`; no Windows API is called here.
//!
//! Paths are handled as Python strings (`ntpath` on Windows, `posixpath` elsewhere) so that the
//! paths written to `nodes.json` and compared there are those of Python. Nothing here prints or
//! logs a path or a node number.

use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags};

/// `node_marker.MARKER_FILE_NAME`.
pub const MARKER_FILE_NAME: &str = "myrtana.id";
/// `node_marker.STORE_FILE_NAME` (as `ui_node.STORE_FILE_NAME`).
pub const STORE_FILE_NAME: &str = "keys.sqlite";
/// `node_marker.NODE_ID_BYTES`.
pub const NODE_ID_BYTES: usize = 16;
/// `node_marker.NODE_ID_HEX_LEN`.
pub const NODE_ID_HEX_LEN: usize = NODE_ID_BYTES * 2;
/// `node_marker.MARKER_MAX_BYTES`: a larger marker is damaged (no more is read).
pub const MARKER_MAX_BYTES: usize = 256;
/// `node_marker.SQLITE_HEADER`.
pub const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\x00";
/// `node_marker.STORE_TABLES`.
pub const STORE_TABLES: [&str; 2] = ["meta", "prekeys"];
/// `node_marker.STORE_META_ROWS`.
pub const STORE_META_ROWS: [&str; 3] = ["format_version", "kek_salt", "meta_mac"];
/// `node_marker.FIND_MAX_DEPTH`: the depth of the traversal of folders in the search.
pub const FIND_MAX_DEPTH: usize = 3;
/// `node_marker.FIND_MAX_DIRS`: the limit of viewed folders per root.
pub const FIND_MAX_DIRS: usize = 2000;

/// `node_marker.MarkerError`: the marker is not written. The texts are those of Python (no paths).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkerError {
    /// `invalid node number`
    InvalidNodeId,
    /// `folder does not exist`
    FolderMissing,
    /// `marker already exists`
    AlreadyExists,
    /// `marker not written`
    NotWritten,
}

impl MarkerError {
    /// The text of Python, verbatim.
    pub fn message(self) -> &'static str {
        match self {
            MarkerError::InvalidNodeId => "invalid node number",
            MarkerError::FolderMissing => "folder does not exist",
            MarkerError::AlreadyExists => "marker already exists",
            MarkerError::NotWritten => "marker not written",
        }
    }
}

impl std::fmt::Display for MarkerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for MarkerError {}

/// The result of [`read_marker`] (`MARKER_OK` / `MARKER_MISSING` / `MARKER_BAD`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkerState {
    /// `MARKER_OK` with the number of the node.
    Ok(String),
    /// `MARKER_MISSING`: the file does not exist (or is not a regular file).
    Missing,
    /// `MARKER_BAD`: it cannot be read, is too large, is not ASCII or is not a number.
    Bad,
}

/// The codes of [`check_node_file`] (`CHECK_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckCode {
    /// `OK`
    Ok,
    /// `NOT_FOUND`: the file does not exist.
    NotFound,
    /// `IS_DIR`: a folder was chosen.
    IsDir,
    /// `NOT_NODE`: not a database of the Myrtana store.
    NotNode,
    /// `BAD_MARKER`: the marker is damaged.
    BadMarker,
    /// `MARKER_MISSING`: the list has the number, but there is no marker.
    MarkerMissing,
    /// `MARKER_MISMATCH`: the marker of another node.
    MarkerMismatch,
}

impl CheckCode {
    /// The Python code string.
    pub fn as_str(self) -> &'static str {
        match self {
            CheckCode::Ok => "OK",
            CheckCode::NotFound => "NOT_FOUND",
            CheckCode::IsDir => "IS_DIR",
            CheckCode::NotNode => "NOT_NODE",
            CheckCode::BadMarker => "BAD_MARKER",
            CheckCode::MarkerMissing => "MARKER_MISSING",
            CheckCode::MarkerMismatch => "MARKER_MISMATCH",
        }
    }
}

/// `node_marker.NodeCheck(ok, code, node_id, has_marker)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeCheck {
    pub ok: bool,
    pub code: CheckCode,
    pub node_id: Option<String>,
    pub has_marker: bool,
}

impl NodeCheck {
    fn new(ok: bool, code: CheckCode, node_id: Option<String>, has_marker: bool) -> Self {
        Self {
            ok,
            code,
            node_id,
            has_marker,
        }
    }
}

// ------------------------------------------------------------------ number and marker

/// `new_node_id` without the random source: the 16 bytes of the caller's CSPRNG as 32 lower-case
/// hex digits (`secrets.token_hex(16)`).
pub fn node_id_from_bytes(bytes: &[u8; NODE_ID_BYTES]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `is_valid_node_id`: a string of exactly 32 lower-case hex digits.
pub fn is_valid_node_id(value: &str) -> bool {
    value.len() == NODE_ID_HEX_LEN
        && value
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// `marker_path(folder)`: `<folder>\myrtana.id` (`os.path.join`).
pub fn marker_path(folder: &str) -> String {
    py_join(folder, MARKER_FILE_NAME)
}

/// `read_marker(folder)`. Never fails: an unreadable, too large (more than
/// [`MARKER_MAX_BYTES`]), non-ASCII or non-number marker is [`MarkerState::Bad`]; the content is
/// stripped of whitespace (`str.strip`) before the check.
pub fn read_marker(folder: &str) -> MarkerState {
    let path = marker_path(folder);
    if !is_file(&path) {
        return MarkerState::Missing;
    }
    let mut raw = Vec::new();
    let read = fs::File::open(&path)
        .and_then(|f| f.take(MARKER_MAX_BYTES as u64 + 1).read_to_end(&mut raw));
    if read.is_err() || raw.len() > MARKER_MAX_BYTES || !raw.is_ascii() {
        return MarkerState::Bad;
    }
    // ASCII, so valid UTF-8.
    let text = py_strip(std::str::from_utf8(&raw).unwrap_or(""));
    if !is_valid_node_id(text) {
        return MarkerState::Bad;
    }
    MarkerState::Ok(text.to_owned())
}

/// `write_marker(folder, node_id, overwrite)`: writes `<node_id>\n` atomically (a temporary file
/// `.myrtana-id-*.tmp` in the same folder, `fsync`, rename over the target as `os.replace`).
/// Python's `node_id=None` (a new number) is the caller's [`node_id_from_bytes`]. Returns the
/// written number.
pub fn write_marker(folder: &str, node_id: &str, overwrite: bool) -> Result<String, MarkerError> {
    if !is_valid_node_id(node_id) {
        return Err(MarkerError::InvalidNodeId);
    }
    if !is_dir(folder) {
        return Err(MarkerError::FolderMissing);
    }
    let target = marker_path(folder);
    if Path::new(&target).exists() && !overwrite {
        return Err(MarkerError::AlreadyExists);
    }
    atomic_write(
        folder,
        ".myrtana-id-",
        &target,
        format!("{node_id}\n").as_bytes(),
    )
    .map_err(|_| MarkerError::NotWritten)?;
    Ok(node_id.to_owned())
}

// ------------------------------------------------------------------ the check of the file of the node

/// `has_sqlite_header(path)`. Never fails.
pub fn has_sqlite_header(path: &str) -> bool {
    let mut buf = [0u8; 16];
    match fs::File::open(path) {
        Ok(mut f) => f.read_exact(&mut buf).is_ok() && &buf == SQLITE_HEADER,
        Err(_) => false,
    }
}

/// `looks_like_store(path)`: the SQLite header, the tables [`STORE_TABLES`] and the `meta` rows
/// [`STORE_META_ROWS`]. The database is opened read-only; the values of `meta` are not read.
pub fn looks_like_store(path: &str) -> bool {
    if !is_file(path) || !has_sqlite_header(path) {
        return false;
    }
    let Ok(abs) = std::path::absolute(path) else {
        return false;
    };
    let Ok(conn) = Connection::open_with_flags(
        abs,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return false;
    };
    let check = || -> rusqlite::Result<bool> {
        let mut st = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?;
        let tables = st
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if !STORE_TABLES.iter().all(|t| tables.iter().any(|x| x == t)) {
            return Ok(false);
        }
        let mut st = conn.prepare("SELECT name FROM meta WHERE name IN (?, ?, ?)")?;
        let names = st
            .query_map(STORE_META_ROWS, |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(STORE_META_ROWS.iter().all(|n| names.iter().any(|x| x == n)))
    };
    let ok = check().unwrap_or(false);
    let _ = conn.close();
    ok
}

/// `check_node_file(path, expected_id)`: is `path` the file of a node?
///
/// No file — `NOT_FOUND`; a folder — `IS_DIR`; the marker next to it is damaged — `BAD_MARKER`;
/// `expected_id` set: the marker must exist (`MARKER_MISSING`) and match (`MARKER_MISMATCH`);
/// a valid marker: the SQLite header is enough (otherwise `NOT_NODE`); no marker: the structure
/// of the database ([`looks_like_store`]), otherwise `NOT_NODE`.
pub fn check_node_file(path: &str, expected_id: Option<&str>) -> NodeCheck {
    let path = py_strip(path);
    if path.is_empty() {
        return NodeCheck::new(false, CheckCode::NotFound, None, false);
    }
    if is_dir(path) {
        return NodeCheck::new(false, CheckCode::IsDir, None, false);
    }
    if !is_file(path) {
        return NodeCheck::new(false, CheckCode::NotFound, None, false);
    }
    let Some(abs) = py_abspath(path) else {
        return NodeCheck::new(false, CheckCode::NotFound, None, false);
    };
    let folder = py_dirname(&abs);
    match read_marker(&folder) {
        MarkerState::Bad => NodeCheck::new(false, CheckCode::BadMarker, None, true),
        MarkerState::Ok(node_id) => {
            if expected_id.is_some_and(|e| e != node_id) {
                return NodeCheck::new(false, CheckCode::MarkerMismatch, Some(node_id), true);
            }
            if !has_sqlite_header(path) {
                return NodeCheck::new(false, CheckCode::NotNode, Some(node_id), true);
            }
            NodeCheck::new(true, CheckCode::Ok, Some(node_id), true)
        }
        MarkerState::Missing => {
            if expected_id.is_some() {
                return NodeCheck::new(false, CheckCode::MarkerMissing, None, false);
            }
            if !looks_like_store(path) {
                return NodeCheck::new(false, CheckCode::NotNode, None, false);
            }
            NodeCheck::new(true, CheckCode::Ok, None, false)
        }
    }
}

// ------------------------------------------------------------------ the search by the marker

/// `_folder_has_node`: the folder has `keys.sqlite` and a marker with this number.
fn folder_has_node(folder: &str, node_id: &str) -> bool {
    if !is_file(&py_join(folder, STORE_FILE_NAME)) {
        return false;
    }
    matches!(read_marker(folder), MarkerState::Ok(found) if found == node_id)
}

/// `relative_folder(store_path)`: the folder of the node without the drive (`E:\M\keys.sqlite`
/// -> `M`; the root of a drive -> ``). An empty or blank string — `None`.
pub fn relative_folder(store_path: &str) -> Option<String> {
    let p = py_strip(store_path);
    if p.is_empty() {
        return None;
    }
    let folder = py_dirname(p);
    let (_drive, rest) = py_splitdrive(&folder);
    Some(rest.trim_matches(is_sep).to_owned())
}

/// `find_node(node_id, roots, rel_folder)` with the default limits ([`FIND_MAX_DEPTH`],
/// [`FIND_MAX_DIRS`]). See [`find_node_with_limits`].
pub fn find_node<S: AsRef<str>>(
    node_id: &str,
    roots: &[S],
    rel_folder: Option<&str>,
) -> Option<String> {
    find_node_with_limits(node_id, roots, rel_folder, FIND_MAX_DEPTH, FIND_MAX_DIRS)
}

/// `find_node(node_id, roots, rel_folder, max_depth=, max_dirs=)`: finds the node with this number
/// on the roots (for example `E:\`, from `myrtana_memlock::drives::removable_roots()`). For each
/// root: first `<root>\<rel_folder>` (the same folder on another letter), then a breadth-first
/// traversal up to `max_depth` levels (at most `max_dirs` folders per root; folders `$...` and
/// `System Volume Information` are skipped, links are not followed, subfolders in sorted order).
/// Returns the path of `keys.sqlite` of the FIRST match (other copies of the node with the same
/// marker are not looked for) or `None`. Invalid number — `None`. A root that is empty or not a
/// folder is skipped; an unreadable marker or folder is skipped. Never fails.
pub fn find_node_with_limits<S: AsRef<str>>(
    node_id: &str,
    roots: &[S],
    rel_folder: Option<&str>,
    max_depth: usize,
    max_dirs: usize,
) -> Option<String> {
    if !is_valid_node_id(node_id) {
        return None;
    }
    for root in roots {
        let root = root.as_ref();
        if root.is_empty() || !is_dir(root) {
            continue;
        }
        if let Some(rel) = rel_folder {
            let cand = if rel.is_empty() {
                root.to_owned()
            } else {
                py_join(root, rel)
            };
            if folder_has_node(&cand, node_id) {
                return Some(py_join(&cand, STORE_FILE_NAME));
            }
        }
        if let Some(found) = walk_find(root, node_id, max_depth, max_dirs) {
            return Some(found);
        }
    }
    None
}

fn walk_find(root: &str, node_id: &str, max_depth: usize, max_dirs: usize) -> Option<String> {
    let mut queue = std::collections::VecDeque::from([(root.to_owned(), 0usize)]);
    let mut seen = 0usize;
    while let Some((folder, depth)) = queue.pop_front() {
        seen += 1;
        if seen > max_dirs {
            // Python logs "node search: the limit on the number of folders was reached".
            return None;
        }
        if folder_has_node(&folder, node_id) {
            return Some(py_join(&folder, STORE_FILE_NAME));
        }
        if depth >= max_depth {
            continue;
        }
        // As Python: an error while listing the folder skips the whole folder.
        let Ok(subdirs) = list_subdirs(&folder) else {
            continue;
        };
        queue.extend(subdirs.into_iter().map(|d| (d, depth + 1)));
    }
    None
}

/// The subfolders (not links) of `folder` as `os.path.join(folder, name)`, sorted as Python
/// sorts strings (code points). A name that is not valid Unicode is skipped.
fn list_subdirs(folder: &str) -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    for e in fs::read_dir(folder)? {
        let e = e?;
        if !e.file_type()?.is_dir() {
            continue;
        }
        let Ok(name) = e.file_name().into_string() else {
            continue;
        };
        if skip_dir(&name) {
            continue;
        }
        out.push(py_join(folder, &name));
    }
    out.sort();
    Ok(out)
}

/// `_skip_dir`.
fn skip_dir(name: &str) -> bool {
    name.starts_with('$') || name.to_lowercase() == "system volume information"
}

// ------------------------------------------------------------------ file-system helpers

pub(crate) fn is_file(path: &str) -> bool {
    fs::metadata(path).map(|m| m.is_file()).unwrap_or(false)
}

pub(crate) fn is_dir(path: &str) -> bool {
    fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false)
}

/// `tempfile.mkstemp(prefix=prefix, suffix=".tmp", dir=folder)` + write + `fsync` +
/// `os.replace(tmp, target)`; the temporary file is removed on a failure.
pub(crate) fn atomic_write(
    folder: &str,
    prefix: &str,
    target: &str,
    data: &[u8],
) -> io::Result<()> {
    let (tmp, mut f) = create_temp(folder, prefix)?;
    let res = (|| {
        f.write_all(data)?;
        f.flush()?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, target)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn create_temp(folder: &str, prefix: &str) -> io::Result<(String, fs::File)> {
    const ATTEMPTS: u32 = 100;
    for attempt in 0..ATTEMPTS {
        let mut h = RandomState::new().build_hasher();
        h.write_u32(std::process::id());
        h.write_u32(attempt);
        if let Ok(d) = SystemTime::now().duration_since(UNIX_EPOCH) {
            h.write_u128(d.as_nanos());
        }
        let path = py_join(folder, &format!("{prefix}{:016x}.tmp", h.finish()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600); // as mkstemp
        }
        match opts.open(&path) {
            Ok(f) => return Ok((path, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free temporary file name",
    ))
}

// ------------------------------------------------------------------ Python path semantics

#[cfg(windows)]
pub(crate) const SEP: char = '\\';
#[cfg(not(windows))]
pub(crate) const SEP: char = '/';

#[cfg(windows)]
pub(crate) fn is_sep(c: char) -> bool {
    c == '\\' || c == '/'
}
#[cfg(not(windows))]
pub(crate) fn is_sep(c: char) -> bool {
    c == '/'
}

/// `str.strip()` without arguments: Unicode whitespace plus `\x1c`-`\x1f` (Python `isspace`).
pub(crate) fn py_strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c))
}

/// `os.path.splitdrive` (`ntpath.splitroot` of Python 3.12 on Windows; no drive elsewhere).
#[cfg(windows)]
pub(crate) fn py_splitdrive(p: &str) -> (&str, &str) {
    let norm: Vec<char> = p.chars().map(|c| if c == '/' { '\\' } else { c }).collect();
    let byte_at = |ci: usize| p.char_indices().nth(ci).map_or(p.len(), |(b, _)| b);
    if norm.first() == Some(&'\\') {
        if norm.get(1) == Some(&'\\') {
            let head: String = norm.iter().take(8).collect::<String>().to_uppercase();
            let start = if head == "\\\\?\\UNC\\" { 8 } else { 2 };
            let find = |from: usize| (from..norm.len()).find(|&i| norm[i] == '\\');
            let Some(i1) = find(start) else {
                return (p, "");
            };
            let Some(i2) = find(i1 + 1) else {
                return (p, "");
            };
            let b = byte_at(i2);
            return (&p[..b], &p[b..]);
        }
        return ("", p);
    }
    if norm.get(1) == Some(&':') {
        let b = byte_at(2);
        return (&p[..b], &p[b..]);
    }
    ("", p)
}
#[cfg(not(windows))]
pub(crate) fn py_splitdrive(p: &str) -> (&str, &str) {
    ("", p)
}

/// `os.path.split(p)` -> (head, tail).
pub(crate) fn py_split(p: &str) -> (String, String) {
    // Python 3.12: `d, r, p = splitroot(p)`; `head.rstrip(seps)`; `d + r + head`.
    let (drive, rest) = py_splitdrive(p);
    let root_len = rest
        .chars()
        .next()
        .filter(|&c| is_sep(c))
        .map_or(0, char::len_utf8);
    let (root, body) = rest.split_at(root_len);
    let i = body.rfind(is_sep).map_or(0, |i| i + 1);
    let (head, tail) = body.split_at(i);
    (
        format!("{drive}{root}{}", head.trim_end_matches(is_sep)),
        tail.to_owned(),
    )
}

/// `os.path.dirname`.
pub(crate) fn py_dirname(p: &str) -> String {
    py_split(p).0
}

/// `os.path.join(a, b)` for a relative `b` without a drive.
pub(crate) fn py_join(a: &str, b: &str) -> String {
    if a.is_empty() || a.ends_with(is_sep) {
        return format!("{a}{b}");
    }
    #[cfg(windows)]
    if py_splitdrive(a).1.is_empty() && a.ends_with(':') {
        return format!("{a}{b}");
    }
    format!("{a}{SEP}{b}")
}

/// `os.path.abspath` (absolute and normalized). `None` if the path cannot be made absolute or is
/// not valid Unicode.
pub(crate) fn py_abspath(p: &str) -> Option<String> {
    let abs = std::path::absolute(p).ok()?;
    abs.into_os_string().into_string().ok()
}
