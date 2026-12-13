//! Stage 3.6: accept/reject parity with Python (`test_ed25519_lib.py` `Library`,
//! `test_verify_oracle.py` `NegativeVectors` / `PositiveVectors`).
//!
//! `tests\data\ed25519_parity.txt` holds the verdicts of `ed25519_strict.check_signature` (the
//! oracle) and `ed25519_lib.check_signature` (cryptography), which the generator
//! `tests\data\gen_ed25519_parity.py` requires to agree. The Rust verdict, including the reason
//! code, must equal it on every line. The 57 negative vectors are checked straight from
//! `vectors\ed25519_negative_vectors.json` (their reasons are the Python ones).

mod common;
mod ed25519_common;

use ed25519_common::{Parity, negative_vectors, parity, rfc8032};
use myrtana_crypto::Key32;
use myrtana_crypto::ed25519::{self, Ed25519Error};

fn verdict(pk: &[u8], msg: &[u8], sig: &[u8]) -> &'static str {
    match ed25519::check_signature(pk, msg, sig) {
        Ok(()) => "ok",
        Err(e) => e.code(),
    }
}

fn seed(b: &[u8]) -> Key32 {
    Key32::from_slice(b).expect("32-byte seed")
}

#[test]
fn parity_corpus_verdicts_match_python() {
    let mut checked = 0;
    let mut accepted = 0;
    let mut mismatches = Vec::new();
    for rec in parity() {
        if let Parity::Check {
            name,
            public,
            message,
            signature,
            verdict: want,
        } = rec
        {
            let got = verdict(&public, &message, &signature);
            if got != want {
                mismatches.push(format!("{name}: python={want} rust={got}"));
            }
            assert_eq!(
                ed25519::verify_strict(&public, &message, &signature),
                want == "ok",
                "{name}"
            );
            checked += 1;
            accepted += usize::from(want == "ok");
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:#?}");
    // 4 RFC 8032 + 10 Tor self-signatures + 32 differential signatures + seed [7; 32]
    assert_eq!(accepted, 47, "accepted");
    assert_eq!(checked, 994, "check lines");
}

#[test]
fn parity_public_keys_and_signatures_match_python() {
    let (mut pubs, mut sigs) = (0, 0);
    for rec in parity() {
        match rec {
            Parity::Pub {
                name,
                seed: s,
                public,
            } => {
                assert_eq!(
                    ed25519::public_from_seed(&seed(&s)).to_vec(),
                    public,
                    "{name}"
                );
                pubs += 1;
            }
            Parity::Sign {
                name,
                seed: s,
                message,
                signature,
            } => {
                assert_eq!(
                    ed25519::sign(&seed(&s), &message).to_vec(),
                    signature,
                    "{name}"
                );
                sigs += 1;
            }
            Parity::Check { .. } => {}
        }
    }
    assert_eq!((pubs, sigs), (47, 47));
}

#[test]
fn negative_vectors_agree_with_python_reason() {
    let v = negative_vectors();
    assert_eq!(v.len(), 57);
    for x in v {
        assert_eq!(
            verdict(&x.public, &x.message, &x.signature),
            x.reason,
            "{}",
            x.name
        );
    }
}

#[test]
fn rfc8032_accepted_and_altered_message_rejected() {
    for v in rfc8032() {
        let name = &v.id;
        let (pk, msg, sig) = (
            common::unhex(&v.public_key),
            common::unhex(&v.message),
            common::unhex(&v.signature),
        );
        assert_eq!(verdict(&pk, &msg, &sig), "ok", "{name}");
        assert!(ed25519::library_verify_raw(&pk, &msg, &sig), "{name}");
        let longer = [msg.as_slice(), &[0]].concat();
        assert_eq!(
            ed25519::check_signature(&pk, &longer, &sig),
            Err(Ed25519Error::BadSignature),
            "{name}"
        );
    }
}
