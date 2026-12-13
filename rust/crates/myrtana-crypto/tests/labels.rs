//! Stage 3.5: every label of `docs\key-domains.md` (copy: `vectors\key-domains.md`) is present
//! in `myrtana_crypto::labels` with the same bytes, and the label table has no duplicates.

mod common;

use common::vector_file;
use myrtana_crypto::labels;
use std::collections::BTreeSet;

/// Decodes the body of a Python `b"..."` literal (only the escapes the document uses).
fn py_bytes(body: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut it = body.bytes();
    while let Some(c) = it.next() {
        if c != b'\\' {
            out.push(c);
            continue;
        }
        match it.next().expect("escape") {
            b'x' => {
                let h = [it.next().unwrap(), it.next().unwrap()];
                out.push(u8::from_str_radix(std::str::from_utf8(&h).unwrap(), 16).unwrap());
            }
            b'\\' => out.push(b'\\'),
            b'"' => out.push(b'"'),
            other => panic!("unsupported escape \\{}", other as char),
        }
    }
    out
}

/// All `b"..."` literals of the document with the section (`## ...`) they appear in.
fn doc_literals() -> Vec<(String, Vec<u8>)> {
    let doc = vector_file("key-domains.md");
    let mut section = String::new();
    let mut out = Vec::new();
    for line in doc.lines() {
        if let Some(h) = line.strip_prefix("## ") {
            section = h.to_string();
        }
        let mut rest = line;
        while let Some(start) = rest.find("b\"") {
            let after = &rest[start + 2..];
            let end = after.find('"').expect("closing quote");
            out.push((section.clone(), py_bytes(&after[..end])));
            rest = &after[end + 1..];
        }
    }
    out
}

/// Literals of the document that are deliberately not in `labels` (with the reason).
fn excluded(section: &str, value: &[u8]) -> bool {
    // Section 7: HPKE (RFC 9180) internal labels; they arrive with the HPKE port.
    section.starts_with("7. HPKE")
        // `KEM_SUITE_ID = b"KEM" ‖ 0x0020`, `SUITE_ID = b"HPKE" ‖ ...` appear in section 7 only.
        // Section 8: the signature domain is owned by `myrtana_wire::DOMAIN`.
        || value == b"MYRTANA-v2"
}

#[test]
fn every_document_label_is_in_the_code() {
    let ours: BTreeSet<&[u8]> = labels::ALL.iter().map(|(_, v)| *v).collect();
    let literals = doc_literals();
    assert!(
        literals.len() > 50,
        "parsed only {} literals",
        literals.len()
    );
    let mut missing = Vec::new();
    let mut checked = BTreeSet::new();
    for (section, value) in &literals {
        if excluded(section, value) {
            continue;
        }
        checked.insert(value.clone());
        if !ours.contains(value.as_slice()) {
            missing.push(format!("{section}: {}", String::from_utf8_lossy(value)));
        }
    }
    assert!(
        missing.is_empty(),
        "labels missing from the code: {missing:#?}"
    );
    // Every label of the code that is a b"..." literal in the document was matched; the only
    // label of the code without a b"..." literal in it is the BIP-39 salt prefix, written
    // there as `"mnemonic" + passphrase`.
    let unmatched: Vec<&str> = labels::ALL
        .iter()
        .filter(|(_, v)| !checked.contains(*v))
        .map(|(n, _)| *n)
        .collect();
    assert_eq!(unmatched, ["BIP39_SALT_PREFIX"]);
    assert!(vector_file("key-domains.md").contains("`\"mnemonic\" + passphrase`"));
}

#[test]
fn excluded_literals_are_only_hpke_and_the_wire_domain() {
    let ex: BTreeSet<String> = doc_literals()
        .into_iter()
        .filter(|(s, v)| excluded(s, v))
        .map(|(_, v)| String::from_utf8(v).unwrap())
        .collect();
    let expected: BTreeSet<String> = [
        "HPKE-v1",
        "KEM",
        "HPKE",
        "eae_prk",
        "shared_secret",
        "psk_id_hash",
        "info_hash",
        "secret",
        "exp",
        "sec",
        "key",
        "base_nonce",
        "MYRTANA-v2",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(ex, expected);
}

#[test]
fn labels_are_unique_and_names_unique() {
    let values: BTreeSet<&[u8]> = labels::ALL.iter().map(|(_, v)| *v).collect();
    assert_eq!(
        values.len(),
        labels::ALL.len(),
        "two constants share a value"
    );
    let names: BTreeSet<&str> = labels::ALL.iter().map(|(n, _)| *n).collect();
    assert_eq!(names.len(), labels::ALL.len());
}

/// The eleven STATUS_MAC_KEY prefixes form a prefix-free set (`key-domains.md`, section 3).
#[test]
fn status_mac_prefixes_are_prefix_free() {
    let set = [
        labels::ROW_MAC_PREFIX,
        labels::STATE_MAC_PREFIX,
        labels::ALICE_ROW_MAC_PREFIX,
        labels::ALICE_STATE_MAC_PREFIX,
        labels::EPOCH_ROW_MAC_PREFIX,
        labels::EPOCH_STATE_MAC_PREFIX,
        labels::SEND_QUEUE_ROW_MAC_PREFIX,
        labels::SEND_QUEUE_STATE_MAC_PREFIX,
        labels::CONTACTS_ROW_MAC_PREFIX,
        labels::CONTACTS_STATE_MAC_PREFIX,
        labels::MESSAGES_ROW_MAC_PREFIX,
    ];
    for (i, a) in set.iter().enumerate() {
        for (j, b) in set.iter().enumerate() {
            if i != j {
                assert!(!b.starts_with(a), "{:?} is a prefix of {:?}", a, b);
            }
        }
    }
}

#[test]
fn integrity_row_prefix_is_14_bytes() {
    assert_eq!(labels::INTEGRITY_ROW_PREFIX.len(), 14);
    assert_eq!(labels::CONTACTS_FILE_MAGIC.len(), 16);
}
