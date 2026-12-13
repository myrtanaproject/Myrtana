//! Shared helpers of the task-232 tests (stages 6.1-6.2): the strict reader of the Python
//! reference `tests/data/proto_232/py_ref_232.json`, a temporary file tree, an in-memory control
//! stream and an injected environment. Synthetic data only.
#![allow(dead_code)] // each test binary uses a subset

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};

pub const FIELDS: [&str; 10] = ["id", "kind", "a", "b", "c", "d", "e", "f", "g", "h"];

/// One record of the reference: `a`..`h` are `None` (JSON null) or bytes (hex in the file).
pub struct Rec {
    pub id: String,
    pub kind: String,
    f: [Option<Vec<u8>>; 8],
}

impl Rec {
    fn slot(&self, c: char) -> &Option<Vec<u8>> {
        &self.f[usize::from(c as u8 - b'a')]
    }

    pub fn bytes(&self, c: char) -> Option<&[u8]> {
        self.slot(c).as_deref()
    }

    pub fn text(&self, c: char) -> Option<String> {
        self.bytes(c)
            .map(|b| String::from_utf8(b.to_vec()).expect("UTF-8"))
    }

    pub fn req_text(&self, c: char) -> String {
        self.text(c)
            .unwrap_or_else(|| panic!("{}: field {c} is null", self.id))
    }

    pub fn req_bytes(&self, c: char) -> &[u8] {
        self.bytes(c)
            .unwrap_or_else(|| panic!("{}: field {c} is null", self.id))
    }
}

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn data_path(name: &str) -> PathBuf {
    [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "data",
        "proto_232",
        name,
    ]
    .iter()
    .collect()
}

/// All records of the reference of the given kind, in file order (the file is checked as a whole:
/// every object has exactly the ten fields, ids are unique).
pub fn records(kind: &str) -> Vec<Rec> {
    let all = read_all();
    let out: Vec<Rec> = all.into_iter().filter(|r| r.kind == kind).collect();
    assert!(!out.is_empty(), "no records of kind {kind}");
    out
}

fn read_all() -> Vec<Rec> {
    let path = data_path("py_ref_232.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut out = Vec::new();
    let mut cur: Option<BTreeMap<String, Option<String>>> = None;
    for (n, raw) in text.lines().enumerate() {
        match raw.trim() {
            "[" | "]" => {}
            "{" => {
                assert!(cur.is_none(), "line {}: nested object", n + 1);
                cur = Some(BTreeMap::new());
            }
            "}" | "}," => {
                let m = cur.take().expect("stray }");
                assert_eq!(m.len(), FIELDS.len(), "line {}", n + 1);
                out.push(make_rec(m));
            }
            line => {
                let m = cur.as_mut().expect("field outside an object");
                let (k, v) = line
                    .split_once("\": ")
                    .unwrap_or_else(|| panic!("line {}: {line}", n + 1));
                let k = k.strip_prefix('"').expect("quoted key");
                assert!(FIELDS.contains(&k), "line {}: field {k}", n + 1);
                let v = v.strip_suffix(',').unwrap_or(v);
                let v = if v == "null" {
                    None
                } else {
                    let s = v
                        .strip_prefix('"')
                        .and_then(|v| v.strip_suffix('"'))
                        .unwrap_or_else(|| panic!("line {}: not a string", n + 1));
                    assert!(
                        s.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                        "line {}: bad characters",
                        n + 1
                    );
                    Some(s.to_string())
                };
                assert!(m.insert(k.to_string(), v).is_none(), "dup {k}");
            }
        }
    }
    assert!(cur.is_none(), "unterminated object");
    let mut ids = std::collections::BTreeSet::new();
    for r in &out {
        assert!(ids.insert(r.id.clone()), "duplicate id {}", r.id);
    }
    out
}

fn make_rec(m: BTreeMap<String, Option<String>>) -> Rec {
    let plain = |k: &str| m[k].clone().expect("id and kind are plain text");
    let mut f: [Option<Vec<u8>>; 8] = Default::default();
    for (i, slot) in f.iter_mut().enumerate() {
        let key = char::from(b'a' + i as u8).to_string();
        *slot = m[&key].as_deref().map(unhex);
    }
    Rec {
        id: plain("id"),
        kind: plain("kind"),
        f,
    }
}

/// `"A,B,C,D"` -> `[A, B, C, D]`.
pub fn parse_tuple(s: &str) -> [u64; 4] {
    let v: Vec<u64> = s.split(',').map(|x| x.parse().expect("number")).collect();
    v.try_into().expect("four numbers")
}

// ------------------------------------------------------------------------------ temporary tree

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A temporary base directory under `target/tmp` (ASCII, no space) with `cwd/` and the given files
/// (`,`-separated; a trailing `/` makes a directory). Removed on drop.
pub struct Tree {
    pub base: PathBuf,
}

impl Tree {
    pub fn new(files: &str) -> Tree {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        // Task 247: `CARGO_TARGET_TMPDIR` keeps the spelling of `CARGO_TARGET_DIR` (e.g.
        // `C:/mt246\tmp` for `CARGO_TARGET_DIR=C:/mt246`), while the bridge code returns paths
        // through `std::path::absolute` (Windows: `GetFullPathNameW`, '/' -> '\'). The base takes
        // the same form, so that `{B}` substitution does not depend on how the target dir is spelled.
        let tmp = std::path::absolute(env!("CARGO_TARGET_TMPDIR")).expect("absolute target tmp");
        let base = tmp.join(format!(
            "t232-{}-{}-{n}",
            std::process::id(),
            std::thread::current()
                .name()
                .unwrap_or("t")
                .replace(|c: char| !c.is_ascii_alphanumeric(), "")
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("cwd")).expect("create base");
        let t = Tree { base };
        for rel in files.split(',').filter(|f| !f.is_empty()) {
            let p = t.base.join(rel.trim_end_matches('/'));
            if rel.ends_with('/') {
                std::fs::create_dir_all(&p).expect("create dir");
            } else {
                std::fs::create_dir_all(p.parent().expect("parent")).expect("create parent");
                std::fs::write(&p, b"not a real tor").expect("create file");
                // On Unix an executable needs the execute bit (`os.access(X_OK)` in Python);
                // the test tree is made executable there. Windows has no mode bits.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755))
                        .expect("make the test file executable");
                }
            }
        }
        t
    }

    pub fn base_str(&self) -> &str {
        self.base.to_str().expect("ASCII base")
    }

    /// `{B}` the base, `{R}` the base without the drive, `|` the PATH separator.
    pub fn sub(&self, tpl: &str) -> String {
        let b = self.base_str();
        tpl.replace("{B}", b)
            .replace("{R}", &b[2..])
            .replace('|', if cfg!(windows) { ";" } else { ":" })
    }

    /// `os.path.normcase(normpath(p))` relative to the base, with '/' (as the generator).
    pub fn rel(&self, p: &Path) -> String {
        let norm = |s: &str| s.replace('/', "\\").to_lowercase();
        let full = norm(&p.to_string_lossy());
        let base = norm(self.base_str());
        let rest = full
            .strip_prefix(&format!("{base}\\"))
            .unwrap_or_else(|| panic!("{full} is not under {base}"));
        rest.replace('\\', "/")
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

/// An injected environment: `env(key)` answers from the pairs.
pub fn env_of(pairs: Vec<(&str, String)>) -> impl Fn(&str) -> Option<OsString> {
    let map: BTreeMap<String, String> = pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
    move |k| map.get(k).map(OsString::from)
}

// ------------------------------------------------------------------------------ control stream

/// An in-memory control stream: reads the scripted bytes, then end of stream; every write is
/// kept in a handle the test holds.
pub struct FakeStream {
    rd: Cursor<Vec<u8>>,
    wr: Rc<RefCell<Vec<u8>>>,
}

impl FakeStream {
    pub fn new(replies: &[u8]) -> (FakeStream, Rc<RefCell<Vec<u8>>>) {
        let wr = Rc::new(RefCell::new(Vec::new()));
        (
            FakeStream {
                rd: Cursor::new(replies.to_vec()),
                wr: Rc::clone(&wr),
            },
            wr,
        )
    }
}

impl Read for FakeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.rd.read(buf)
    }
}

impl Write for FakeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.wr.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The command lines written on the stream, without CRLF (at most `limit`).
pub fn sent_lines(wr: &Rc<RefCell<Vec<u8>>>, limit: usize) -> String {
    let w = wr.borrow();
    let text = String::from_utf8_lossy(&w).into_owned();
    text.split("\r\n")
        .filter(|l| !l.is_empty())
        .take(limit)
        .collect::<Vec<_>>()
        .join("\n")
}
