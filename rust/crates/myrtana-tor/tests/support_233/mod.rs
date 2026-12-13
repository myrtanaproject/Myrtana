//! Shared helpers of the task-233 tests (stages 6.3-6.5): the strict reader of the Python
//! reference `tests/data/proto_233/py_onion_233.json` (the same format and the same checks as
//! `support_232`), the synthetic REQ / RES packets of `nettest_b2_onion`, SHA-256, a loopback TCP
//! pair and the frame-log row text of the generator. Synthetic data only.
#![allow(dead_code)] // each test binary uses a subset

use std::collections::BTreeMap;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

use myrtana_tor::listener::FrameRecord;
use sha2::{Digest, Sha256};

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

    /// A decimal text field as a number.
    pub fn num(&self, c: char) -> u64 {
        self.req_text(c)
            .parse()
            .unwrap_or_else(|_| panic!("{}: field {c} is not a number", self.id))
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

/// SHA-256 as lowercase hex.
pub fn sha256_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

fn data_path(name: &str) -> PathBuf {
    [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "data",
        "proto_233",
        name,
    ]
    .iter()
    .collect()
}

/// All records of the reference of the given kind, in file order (the file is checked as a whole:
/// every object has exactly the ten fields, ids are unique).
pub fn records(kind: &str) -> Vec<Rec> {
    let out: Vec<Rec> = read_all().into_iter().filter(|r| r.kind == kind).collect();
    assert!(!out.is_empty(), "no records of kind {kind}");
    out
}

/// The record of the given id.
pub fn record(id: &str) -> Rec {
    read_all()
        .into_iter()
        .find(|r| r.id == id)
        .unwrap_or_else(|| panic!("no record {id}"))
}

fn read_all() -> Vec<Rec> {
    let path = data_path("py_onion_233.json");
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
                    // id and kind are plain ASCII (letters, digits, '-', '_'); a..h are lowercase hex
                    let plain = k == "id" || k == "kind";
                    assert!(
                        s.bytes().all(|b| if plain {
                            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
                        } else {
                            b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                        }),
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

// ------------------------------------------------------------------------------ packets

/// `nettest_b2_onion.REQ`: REQ_CONTACT (version 2, type 4), the rest 0x11, 138 bytes.
pub fn req() -> Vec<u8> {
    let mut p = vec![0x02, 0x04];
    p.resize(138, 0x11);
    p
}

/// `nettest_b2_onion.RES`: RES_CONTACT (version 2, type 5), the rest 0x22, 3731 bytes.
pub fn res() -> Vec<u8> {
    let mut p = vec![0x02, 0x05];
    p.resize(3731, 0x22);
    p
}

/// A packet of `len` bytes: the two head bytes, then `fill`.
pub fn packet(head: [u8; 2], len: usize, fill: u8) -> Vec<u8> {
    let mut p = head.to_vec();
    p.resize(len, fill);
    p
}

/// The log row of the generator: `seq type action reason replied reply_len` (Python `%s` of
/// `None` / `True` / `False`).
pub fn row(r: &FrameRecord) -> String {
    format!(
        "{} {} {} {} {} {}",
        r.seq,
        r.ptype,
        r.action.as_deref().unwrap_or("None"),
        r.reason.as_deref().unwrap_or("None"),
        if r.replied { "True" } else { "False" },
        r.reply_len
    )
}

pub fn rows(log: &[FrameRecord]) -> String {
    log.iter().map(row).collect::<Vec<_>>().join("\n")
}

// ------------------------------------------------------------------------------ sockets

/// A connected loopback pair `(client, server)`.
pub fn tcp_pair() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = l.local_addr().expect("local addr");
    let c = TcpStream::connect(addr).expect("connect loopback");
    let (s, _) = l.accept().expect("accept loopback");
    (c, s)
}
