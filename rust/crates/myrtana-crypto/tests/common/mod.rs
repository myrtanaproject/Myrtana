//! Shared helpers of the crypto integration tests: hex and the readers of `vectors\`.
#![allow(dead_code)] // each test binary uses a subset

use std::collections::BTreeMap;
use std::path::PathBuf;

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

pub fn unhex_n<const N: usize>(s: &str) -> [u8; N] {
    unhex(s).try_into().expect("hex length")
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn vector_file(name: &str) -> String {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", "..", "vectors", name]
        .iter()
        .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// `vectors\crypto_kat.txt`: `name = value` per line, `#` comments.
pub struct Kat(BTreeMap<String, String>);

impl Kat {
    pub fn load() -> Self {
        let mut map = BTreeMap::new();
        for line in vector_file("crypto_kat.txt").lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (k, v) = line.split_once(" =").expect("`name = value`");
            let prev = map.insert(k.to_string(), v.trim_start().to_string());
            assert!(prev.is_none(), "duplicate key {k}");
        }
        Kat(map)
    }

    pub fn text(&self, key: &str) -> &str {
        self.0
            .get(key)
            .unwrap_or_else(|| panic!("crypto_kat.txt: no {key}"))
    }

    pub fn bytes(&self, key: &str) -> Vec<u8> {
        unhex(self.text(key))
    }

    pub fn arr<const N: usize>(&self, key: &str) -> [u8; N] {
        unhex_n(self.text(key))
    }

    /// Number of indexed groups `prefix.<n>.<field>` (n = 0, 1, ...).
    pub fn count(&self, prefix: &str, field: &str) -> usize {
        (0..)
            .take_while(|n| self.0.contains_key(&format!("{prefix}.{n}.{field}")))
            .count()
    }
}

/// The `- name: value` lines of the section of `vectors-rfc.md` whose heading starts with
/// `heading`.
pub fn rfc_section(heading: &str) -> BTreeMap<String, String> {
    let text = vector_file("vectors-rfc.md");
    let mut in_section = false;
    let mut out = BTreeMap::new();
    for line in text.lines() {
        if let Some(h) = line.strip_prefix("## ") {
            in_section = h.starts_with(heading);
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some(rest) = line.strip_prefix("- ")
            && let Some((k, v)) = rest.split_once(':')
        {
            out.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    assert!(!out.is_empty(), "vectors-rfc.md: no section {heading}");
    out
}
