//! Readers of the Ed25519 references (stage 3.6): `vectors\ed25519_negative_vectors.json`,
//! `vectors\ed25519_vectors.inc`, `tests\data\ed25519_parity.txt`, and the RFC 8032 section 7.1
//! vectors (`vectors\ed25519-rfc8032.json`, from the literals of `test_ed25519_strict.RFC8032`).
#![allow(dead_code)] // each test binary uses a subset

use crate::common::{unhex, vector_file};
use std::collections::BTreeMap;

/// One record of `ed25519_negative_vectors.json`.
pub struct Negative {
    pub name: String,
    pub class: String,
    pub public: Vec<u8>,
    pub message: Vec<u8>,
    pub signature: Vec<u8>,
    pub reason: String,
    pub lenient_accepts: bool,
}

const FIELDS: [&str; 7] = [
    "name",
    "class",
    "public",
    "message",
    "signature",
    "reason",
    "lenient_accepts",
];

/// A strict reader of the fixed layout written by `gen_negative_vectors.render()` (one field per
/// line). Any other line is an error, so a format change cannot be skipped silently.
pub fn negative_vectors() -> Vec<Negative> {
    let text = vector_file("ed25519_negative_vectors.json");
    let mut out = Vec::new();
    let mut cur: Option<BTreeMap<String, String>> = None;
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        match line {
            "[" | "]" | "" => continue,
            "{" => {
                assert!(cur.is_none(), "line {}: nested object", n + 1);
                cur = Some(BTreeMap::new());
            }
            "}" | "}," => {
                let m = cur
                    .take()
                    .unwrap_or_else(|| panic!("line {}: stray }}", n + 1));
                assert_eq!(
                    m.len(),
                    FIELDS.len(),
                    "line {}: fields {:?}",
                    n + 1,
                    m.keys()
                );
                let lenient = match m["lenient_accepts"].as_str() {
                    "true" => true,
                    "false" => false,
                    other => panic!("lenient_accepts: {other}"),
                };
                out.push(Negative {
                    name: m["name"].clone(),
                    class: m["class"].clone(),
                    public: unhex(&m["public"]),
                    message: unhex(&m["message"]),
                    signature: unhex(&m["signature"]),
                    reason: m["reason"].clone(),
                    lenient_accepts: lenient,
                });
            }
            _ => {
                let m = cur
                    .as_mut()
                    .unwrap_or_else(|| panic!("line {}: field outside an object", n + 1));
                let (k, v) = line
                    .split_once(": ")
                    .unwrap_or_else(|| panic!("line {}: {line}", n + 1));
                let k = k
                    .strip_prefix('"')
                    .and_then(|k| k.strip_suffix('"'))
                    .expect("quoted key");
                assert!(FIELDS.contains(&k), "line {}: unknown field {k}", n + 1);
                let v = v.strip_suffix(',').unwrap_or(v);
                let v = v
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .unwrap_or(v);
                assert!(
                    !v.contains('\\'),
                    "line {}: escapes are not expected",
                    n + 1
                );
                assert!(
                    m.insert(k.to_string(), v.to_string()).is_none(),
                    "line {}: duplicate {k}",
                    n + 1
                );
            }
        }
    }
    assert!(cur.is_none(), "unterminated object");
    out
}

/// The elements of `static const char *NAME[] = { "..", ".." "..", };` of
/// `ed25519_vectors.inc` (adjacent literals are concatenated, as in C; as `test_vectors_tor.py`).
pub fn inc_array(name: &str) -> Vec<Vec<u8>> {
    let text = vector_file("ed25519_vectors.inc");
    let head = format!("*{name}[] = {{");
    let start = text
        .find(&head)
        .unwrap_or_else(|| panic!("no array {name}"))
        + head.len();
    let body = &text[start..start + text[start..].find("};").expect("};")];
    body.split(',')
        .filter_map(|chunk| {
            let hexs: String = chunk.split('"').skip(1).step_by(2).collect();
            (!hexs.is_empty()).then(|| unhex(&hexs))
        })
        .collect()
}

/// One record of `vectors\ed25519-rfc8032.json` (hex strings; the message may be empty).
pub struct Rfc {
    pub id: String,
    pub secret_key: String,
    pub public_key: String,
    pub message: String,
    pub signature: String,
}

/// RFC 8032 section 7.1 (`test_ed25519_strict.RFC8032`), read from `vectors\ed25519-rfc8032.json`:
/// a strict reader of its fixed layout (one field per line; any other line is an error).
pub fn rfc8032() -> Vec<Rfc> {
    let text = vector_file("ed25519-rfc8032.json");
    let mut out = Vec::new();
    let mut cur: Option<BTreeMap<String, String>> = None;
    for (n, raw) in text.lines().enumerate() {
        match raw.trim() {
            "[" | "]" | "" => continue,
            "{" => {
                assert!(cur.is_none(), "line {}: nested object", n + 1);
                cur = Some(BTreeMap::new());
            }
            "}" | "}," => {
                let mut m = cur.take().expect("stray }");
                assert_eq!(m.len(), 6, "line {}: fields {:?}", n + 1, m.keys());
                let mut get = |k: &str| m.remove(k).unwrap_or_else(|| panic!("no field {k}"));
                out.push(Rfc {
                    id: get("id"),
                    secret_key: get("secret_key"),
                    public_key: get("public_key"),
                    message: get("message"),
                    signature: get("signature"),
                });
            }
            line => {
                let m = cur.as_mut().expect("field outside an object");
                let (k, v) = line
                    .split_once(": ")
                    .unwrap_or_else(|| panic!("line {}: {line}", n + 1));
                let k = k.trim_matches('"');
                let v = v.strip_suffix(',').unwrap_or(v).trim_matches('"');
                assert!(
                    !v.contains('\\'),
                    "line {}: escapes are not expected",
                    n + 1
                );
                assert!(
                    m.insert(k.to_string(), v.to_string()).is_none(),
                    "line {}: duplicate {k}",
                    n + 1
                );
            }
        }
    }
    assert!(cur.is_none(), "unterminated object");
    assert_eq!(out.len(), 4, "ed25519-rfc8032.json: 4 vectors expected");
    out
}

/// The canonical encodings of the eight small-order points with their orders
/// (`test_ed25519_strict.SMALL_ORDER`).
pub const SMALL_ORDER: [(&str, u32); 8] = [
    (
        "0100000000000000000000000000000000000000000000000000000000000000",
        1,
    ),
    (
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        2,
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000000",
        4,
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000080",
        4,
    ),
    (
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        8,
    ),
    (
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        8,
    ),
    (
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        8,
    ),
    (
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        8,
    ),
];

/// A record of `tests\data\ed25519_parity.txt`.
pub enum Parity {
    /// The Python verdict (`ok` or the reason code) of oracle and wrapper, which agree.
    Check {
        name: String,
        public: Vec<u8>,
        message: Vec<u8>,
        signature: Vec<u8>,
        verdict: String,
    },
    Pub {
        name: String,
        seed: Vec<u8>,
        public: Vec<u8>,
    },
    Sign {
        name: String,
        seed: Vec<u8>,
        message: Vec<u8>,
        signature: Vec<u8>,
    },
}

fn hx(s: &str) -> Vec<u8> {
    if s == "-" { Vec::new() } else { unhex(s) }
}

pub fn parity() -> Vec<Parity> {
    let path: std::path::PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "data",
        "ed25519_parity.txt",
    ]
    .iter()
    .collect();
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            match (f[0], f.len()) {
                ("check", 6) => Parity::Check {
                    name: f[1].into(),
                    public: hx(f[2]),
                    message: hx(f[3]),
                    signature: hx(f[4]),
                    verdict: f[5].into(),
                },
                ("pub", 4) => Parity::Pub {
                    name: f[1].into(),
                    seed: hx(f[2]),
                    public: hx(f[3]),
                },
                ("sign", 5) => Parity::Sign {
                    name: f[1].into(),
                    seed: hx(f[2]),
                    message: hx(f[3]),
                    signature: hx(f[4]),
                },
                _ => panic!("ed25519_parity.txt: bad line {l}"),
            }
        })
        .collect()
}
