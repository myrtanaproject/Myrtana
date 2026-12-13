//! Password normalization inside the KEK derivation (`storage.normalize_password` /
//! `storage.derive_kek`): NFC, UTF-8, non-empty.
//!
//! Reference values: `vectors\password_nfc_kek.txt`, generated from a copy of `crypto\v2`
//! (`storage.py`, Python 3.14, argon2-cffi 25.1.0). Strings are built from code points so that
//! the composed and decomposed forms stay visible in the source.
//!
//! Not covered here: an unpaired surrogate ("password: cannot be encoded as UTF-8") and a
//! non-string argument ("password: expected a str, not bytes") cannot be expressed in Rust:
//! `derive_kek` / `normalize_password` take `&str`, which is always valid UTF-8 (a lone
//! surrogate is not a `char`); `unpaired_surrogate_cannot_become_a_str` only shows that.

mod common;

use common::{hex, unhex, unhex_n, vector_file};
use myrtana_crypto::CryptoError;
use myrtana_crypto::argon2id::{SALT_LEN, derive_kek, normalize_password};
use std::collections::BTreeMap;
use unicode_normalization::UnicodeNormalization;

/// A string from code points.
fn s(cps: &[u32]) -> String {
    cps.iter()
        .map(|&c| char::from_u32(c).expect("Unicode scalar value"))
        .collect()
}

const SALT: [u8; SALT_LEN] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

struct Case {
    input: String,
    group: String,
    nfc_utf8: Vec<u8>,
    kek: String,
}

/// `vectors\password_nfc_kek.txt`: `name = value` per line, `#` comments.
fn load() -> ([u8; SALT_LEN], Vec<Case>) {
    let mut map = BTreeMap::new();
    for line in vector_file("password_nfc_kek.txt").lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once(" = ").expect("`name = value`");
        assert!(
            map.insert(k.to_string(), v.to_string()).is_none(),
            "dup {k}"
        );
    }
    let get = |k: &str| map.get(k).unwrap_or_else(|| panic!("no {k}")).clone();
    let salt = unhex_n(&get("salt"));
    let mut cases = Vec::new();
    for n in 0.. {
        if !map.contains_key(&format!("case.{n}.input")) {
            break;
        }
        let cps: Vec<u32> = get(&format!("case.{n}.input"))
            .split(' ')
            .map(|u| u32::from_str_radix(u.strip_prefix("U+").expect("U+XXXX"), 16).unwrap())
            .collect();
        cases.push(Case {
            input: s(&cps),
            group: get(&format!("case.{n}.group")),
            nfc_utf8: unhex(&get(&format!("case.{n}.nfc_utf8"))),
            kek: get(&format!("case.{n}.kek")),
        });
    }
    (salt, cases)
}

/// Every case of the vector file, byte for byte against Python: the normalized bytes and the
/// KEK (one 64 MiB Argon2id run per case). NFC-equivalent inputs (one group) share the KEK.
#[test]
fn kek_matches_python_reference() {
    let (salt, cases) = load();
    assert_eq!(salt, SALT);
    assert_eq!(cases.len(), 8);
    let mut by_group: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
    for (n, c) in cases.iter().enumerate() {
        let norm = normalize_password(&c.input).unwrap();
        assert_eq!(norm.as_slice(), c.nfc_utf8.as_slice(), "case {n}: nfc_utf8");
        let kek = derive_kek(&c.input, &salt).unwrap();
        assert_eq!(hex(kek.expose_secret()), c.kek, "case {n}: kek");
        let (first_input, first_kek) = *by_group
            .entry(c.group.as_str())
            .or_insert((c.input.as_str(), c.kek.as_str()));
        assert_eq!(first_kek, c.kek, "case {n}: group KEK");
        if first_input != c.input {
            // a real NFC-equivalent pair, not the same string twice
            assert_ne!(first_input.as_bytes(), c.input.as_bytes());
        }
    }
    let distinct: std::collections::BTreeSet<&str> = by_group.values().map(|v| v.1).collect();
    assert_eq!(by_group.len(), 4);
    assert_eq!(distinct.len(), 4, "groups must give different KEKs");
}

/// "e-acute" as U+00E9 and as U+0065 U+0301: the same KEK (two Argon2id runs).
#[test]
fn e_acute_composed_and_decomposed_give_the_same_kek() {
    let nfc = s(&[0x63, 0x61, 0x66, 0xE9]);
    let nfd = s(&[0x63, 0x61, 0x66, 0x65, 0x301]);
    assert_ne!(nfc, nfd);
    let a = derive_kek(&nfc, &SALT).unwrap();
    let b = derive_kek(&nfd, &SALT).unwrap();
    assert_eq!(a.expose_secret(), b.expose_secret());
}

/// The full NFD and NFC forms of a string normalize to the same bytes (= its NFC UTF-8).
#[test]
fn nfd_and_nfc_forms_normalize_identically() {
    let samples = [
        // "Tiếng Việt": stacked marks (circumflex + acute, dot below)
        s(&[
            0x54, 0x69, 0x1EBF, 0x6E, 0x67, 0x20, 0x56, 0x69, 0x1EC7, 0x74,
        ]),
        // Hangul syllable U+D55C and its conjoining jamo
        s(&[0xD55C]),
        s(&[0x1112, 0x1161, 0x11AB]),
        // Cyrillic short i and yo, composed
        s(&[0x439, 0x451]),
        // ANGSTROM SIGN (singleton decomposition to U+00C5)
        s(&[0x212B]),
    ];
    for x in &samples {
        let nfc: String = x.nfc().collect();
        let nfd: String = x.nfd().collect();
        let want = nfc.as_bytes();
        assert_eq!(normalize_password(x).unwrap().as_slice(), want);
        assert_eq!(normalize_password(&nfc).unwrap().as_slice(), want);
        assert_eq!(normalize_password(&nfd).unwrap().as_slice(), want);
    }
    assert_eq!(
        normalize_password(&s(&[0x1112, 0x1161, 0x11AB]))
            .unwrap()
            .as_slice(),
        s(&[0xD55C]).as_bytes()
    );
}

/// "password: empty" for the empty string, from both functions (no Argon2id run).
#[test]
fn empty_password_is_rejected() {
    assert_eq!(normalize_password(""), Err(CryptoError::Password("empty")));
    assert_eq!(
        derive_kek("", &SALT).err(),
        Some(CryptoError::Password("empty"))
    );
    assert_eq!(
        CryptoError::Password("empty").to_string(),
        "password: empty"
    );
}

/// Strings of combining marks only are not empty after NFC: kept (and canonically reordered).
#[test]
fn combining_marks_alone_are_kept() {
    // a lone COMBINING ACUTE ACCENT stays as is
    assert_eq!(
        normalize_password(&s(&[0x301])).unwrap().as_slice(),
        &[0xCC, 0x81]
    );
    // cedilla (ccc 202) and acute (ccc 230): both orders give the canonical one
    let a = normalize_password(&s(&[0x301, 0x327])).unwrap();
    let b = normalize_password(&s(&[0x327, 0x301])).unwrap();
    assert_eq!(a.as_slice(), b.as_slice());
    assert_eq!(a.as_slice(), s(&[0x327, 0x301]).as_bytes());
    // two marks of the same class keep their order (not equivalent)
    let c = normalize_password(&s(&[0x301, 0x300])).unwrap();
    let d = normalize_password(&s(&[0x300, 0x301])).unwrap();
    assert_ne!(c.as_slice(), d.as_slice());
    // whitespace and NUL are ordinary characters, not "empty"
    assert_eq!(normalize_password(" ").unwrap().as_slice(), b" ");
    assert_eq!(normalize_password("\0").unwrap().as_slice(), b"\0");
}

/// ASCII and already-NFC text pass through unchanged.
#[test]
fn nfc_text_is_unchanged() {
    for x in ["pw", "kat-password-116-", "P@ss w0rd!"] {
        assert_eq!(normalize_password(x).unwrap().as_slice(), x.as_bytes());
    }
    let cyr = s(&[0x43F, 0x430, 0x440, 0x43E, 0x43B, 0x44C]);
    assert_eq!(normalize_password(&cyr).unwrap().as_slice(), cyr.as_bytes());
}

/// The Python check for unpaired surrogates has no Rust counterpart: such input cannot become
/// a `str` at all, so it can never reach `normalize_password`.
#[test]
fn unpaired_surrogate_cannot_become_a_str() {
    assert!(String::from_utf16(&[0x0070, 0xD800]).is_err());
    assert!(char::from_u32(0xD800).is_none());
    // U+D800 in the generalized UTF-8 encoding (as WTF-8 / CESU would carry it)
    let encoded_surrogate = std::hint::black_box([0xED, 0xA0, 0x80]);
    assert!(std::str::from_utf8(&encoded_surrogate).is_err());
}
