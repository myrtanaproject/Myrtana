//! Loader of the reference vectors (stage 2.2).
//!
//! The directory `vectors\` holds the reference files and `MANIFEST.sha256` in `sha256sum` format
//! (`<64 hex>  <name>`). The loader checks that every listed file exists and matches its SHA-256,
//! and that no unlisted file is present (except the manifest itself and `README.md`).

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::Path;

pub const MANIFEST_NAME: &str = "MANIFEST.sha256";
const OPTIONAL_EXTRA: &[&str] = &["README.md"];

#[derive(Debug, PartialEq, Eq)]
pub enum VectorError {
    Io(String),
    BadManifestLine(usize),
    BadHash(String),
    Missing(String),
    HashMismatch(String),
    Unlisted(String),
}

impl fmt::Display for VectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VectorError::Io(m) => write!(f, "io error: {m}"),
            VectorError::BadManifestLine(n) => write!(f, "manifest line {n} is malformed"),
            VectorError::BadHash(name) => {
                write!(f, "manifest hash for {name} is not 64 hex digits")
            }
            VectorError::Missing(name) => write!(f, "listed file is missing: {name}"),
            VectorError::HashMismatch(name) => write!(f, "SHA-256 mismatch: {name}"),
            VectorError::Unlisted(name) => write!(f, "file is not in the manifest: {name}"),
        }
    }
}

impl std::error::Error for VectorError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub sha256: [u8; 32],
}

/// Parses the manifest text. Empty lines are ignored.
pub fn parse_manifest(text: &str) -> Result<Vec<Entry>, VectorError> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let (hash, name) = line
            .split_once("  ")
            .ok_or(VectorError::BadManifestLine(i + 1))?;
        if name.is_empty() || name.contains(['/', '\\']) {
            return Err(VectorError::BadManifestLine(i + 1));
        }
        let sha256 = decode_hex32(hash).ok_or_else(|| VectorError::BadHash(name.to_string()))?;
        out.push(Entry {
            name: name.to_string(),
            sha256,
        });
    }
    Ok(out)
}

fn decode_hex32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

/// The loaded vectors: name and contents, sorted by name.
#[derive(Debug)]
pub struct Loaded {
    pub files: Vec<(String, Vec<u8>)>,
}

/// Loads and verifies the vectors directory.
pub fn load_dir(dir: &Path) -> Result<Loaded, VectorError> {
    let manifest_path = dir.join(MANIFEST_NAME);
    let text = fs::read_to_string(&manifest_path)
        .map_err(|e| VectorError::Io(format!("{MANIFEST_NAME}: {}", e.kind())))?;
    let entries = parse_manifest(&text)?;

    let mut listed = BTreeSet::new();
    let mut files = Vec::with_capacity(entries.len());
    for entry in &entries {
        listed.insert(entry.name.clone());
        let path = dir.join(&entry.name);
        let data = fs::read(&path).map_err(|_| VectorError::Missing(entry.name.clone()))?;
        let digest: [u8; 32] = Sha256::digest(&data).into();
        if digest != entry.sha256 {
            return Err(VectorError::HashMismatch(entry.name.clone()));
        }
        files.push((entry.name.clone(), data));
    }

    let dir_entries =
        fs::read_dir(dir).map_err(|e| VectorError::Io(format!("read_dir: {}", e.kind())))?;
    for item in dir_entries {
        let item = item.map_err(|e| VectorError::Io(format!("read_dir entry: {}", e.kind())))?;
        let name = item.file_name().to_string_lossy().into_owned();
        if name == MANIFEST_NAME
            || OPTIONAL_EXTRA.contains(&name.as_str())
            || listed.contains(&name)
        {
            continue;
        }
        return Err(VectorError::Unlisted(name));
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Loaded { files })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn repo_vectors() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("vectors")
    }

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("myrtana-vectors-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn all_reference_files_load() {
        let loaded = load_dir(&repo_vectors()).expect("vectors must verify");
        assert_eq!(loaded.files.len(), 18);
        assert!(
            loaded
                .files
                .iter()
                .any(|(n, _)| n == "ed25519_negative_vectors.json")
        );
    }

    #[test]
    fn tampered_file_is_refused() {
        let dir = scratch("tamper");
        for item in fs::read_dir(repo_vectors()).unwrap() {
            let item = item.unwrap();
            fs::copy(item.path(), dir.join(item.file_name())).unwrap();
        }
        let target = dir.join("bip39_vectors.json");
        let mut data = fs::read(&target).unwrap();
        data[0] ^= 0x01;
        fs::write(&target, data).unwrap();
        assert_eq!(
            load_dir(&dir).unwrap_err(),
            VectorError::HashMismatch("bip39_vectors.json".into())
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unlisted_file_is_refused() {
        let dir = scratch("unlisted");
        for item in fs::read_dir(repo_vectors()).unwrap() {
            let item = item.unwrap();
            fs::copy(item.path(), dir.join(item.file_name())).unwrap();
        }
        fs::write(dir.join("extra.bin"), b"x").unwrap();
        assert_eq!(
            load_dir(&dir).unwrap_err(),
            VectorError::Unlisted("extra.bin".into())
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_parser_rejects_bad_lines() {
        assert!(matches!(
            parse_manifest("nothash name"),
            Err(VectorError::BadManifestLine(1))
        ));
        let short = format!("{}  x.json", "ab");
        assert!(matches!(
            parse_manifest(&short),
            Err(VectorError::BadHash(_))
        ));
        let path_name = format!("{}  sub/x.json", "a".repeat(64));
        assert!(matches!(
            parse_manifest(&path_name),
            Err(VectorError::BadManifestLine(1))
        ));
    }

    #[test]
    fn missing_file_is_refused() {
        let dir = scratch("missing");
        fs::write(
            dir.join(MANIFEST_NAME),
            format!("{}  gone.json\n", "a".repeat(64)),
        )
        .unwrap();
        assert_eq!(
            load_dir(&dir).unwrap_err(),
            VectorError::Missing("gone.json".into())
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
