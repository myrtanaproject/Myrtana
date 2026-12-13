//! A strict reader of the flat JSON layout written by the stage-3.8 generators
//! (`tests\data\gen_*_vectors.py`, `render()`): an array of objects, one `"field": value` per
//! line, every object with exactly the listed fields; values are `null`, integers or ASCII strings
//! without escapes.
#![allow(dead_code)] // each test binary uses a subset

use std::collections::BTreeMap;

/// One record: field -> value (`None` = JSON null; integers kept as their text).
pub struct Rec(pub BTreeMap<String, Option<String>>);

impl Rec {
    pub fn get(&self, k: &str) -> Option<&str> {
        self.0
            .get(k)
            .unwrap_or_else(|| panic!("no field {k}"))
            .as_deref()
    }
    pub fn id(&self) -> &str {
        self.get("id").expect("id")
    }
    pub fn req(&self, k: &str) -> &str {
        self.get(k)
            .unwrap_or_else(|| panic!("{}: {k} is null", self.id()))
    }
    pub fn int(&self, k: &str) -> usize {
        self.req(k).parse().expect("integer")
    }
    /// A field holding hex of UTF-8 bytes, decoded to text.
    pub fn text(&self, k: &str) -> String {
        String::from_utf8(unhex(self.req(k))).expect("UTF-8")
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

pub fn read_vector(name: &str) -> String {
    let path: std::path::PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", "..", "vectors", name]
        .iter()
        .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn records(name: &str, fields: &[&str]) -> Vec<Rec> {
    let text = read_vector(name);
    let mut out = Vec::new();
    let mut cur: Option<BTreeMap<String, Option<String>>> = None;
    for (n, raw) in text.lines().enumerate() {
        match raw.trim() {
            "[" | "]" => {}
            "{" => {
                assert!(cur.is_none(), "{name} line {}: nested object", n + 1);
                cur = Some(BTreeMap::new());
            }
            "}" | "}," => {
                let m = cur.take().expect("stray }");
                assert_eq!(m.len(), fields.len(), "{name} line {}", n + 1);
                out.push(Rec(m));
            }
            line => {
                let m = cur.as_mut().expect("field outside an object");
                let (k, v) = line
                    .split_once("\": ")
                    .unwrap_or_else(|| panic!("{name} line {}: {line}", n + 1));
                let k = k.strip_prefix('"').expect("quoted key");
                assert!(fields.contains(&k), "{name} line {}: field {k}", n + 1);
                let v = v.strip_suffix(',').unwrap_or(v);
                let v = if v == "null" {
                    None
                } else if let Some(s) = v.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
                    assert!(!s.contains(['"', '\\']), "{name} line {}: escapes", n + 1);
                    Some(s.to_string())
                } else {
                    assert!(
                        v.bytes().all(|b| b.is_ascii_digit()),
                        "{name} line {}",
                        n + 1
                    );
                    Some(v.to_string())
                };
                assert!(m.insert(k.to_string(), v).is_none(), "dup {k}");
            }
        }
    }
    assert!(cur.is_none(), "{name}: unterminated object");
    let mut ids = std::collections::BTreeSet::new();
    for r in &out {
        assert!(
            ids.insert(r.id().to_string()),
            "{name}: duplicate id {}",
            r.id()
        );
    }
    out
}

/// Every code point that is a Unicode scalar value.
pub fn all_chars() -> impl Iterator<Item = char> {
    (0..=0x10FFFFu32).filter_map(char::from_u32)
}
