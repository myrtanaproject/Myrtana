//! Task 201: the negative side of the invariant of the fuzz harness `wire_verify`.
//!
//! The harness (`crates\myrtana-wire\fuzz\fuzz_targets\wire_verify.rs`) allows `CryptoVerifier` to
//! return `Ok` only for the five known KAT packets, and only in the one `verify_*` function bound
//! to each packet, with the peer key bound to it (`KNOWN_KAT`, tasks 199/200). Any other `Ok` is a
//! finding. This test checks on the five seeds of `crates\myrtana-wire\fuzz\seeds\wire_verify\`
//! that the code under test really behaves that way, so that the exception in the harness does not
//! hide a real acceptance:
//!
//! a) the own function of the seed, with the own peer key, returns `Ok` (control: the seed is
//!    valid);
//! b) each of the six other `verify_*` functions on the same packet (with the same peer key where
//!    the function takes one) returns `Err`;
//! c) where the own function takes a peer key (`verify_req_bundle`), the own function with a peer
//!    key that differs in one byte returns `Err`, and the reason is `WRONG_RECIPIENT` (the
//!    recipient binding, pre-audit item M1, is checked before the signature);
//! d) the own function with the own peer key on the packet with one changed byte (in the
//!    signature, and for `verify_req_bundle` also in the signed body) returns `Err`.
//!
//! The input split is the same as in the harness: byte 0 is the selector; if it is odd and at least
//! 32 bytes follow it, the next 32 bytes are the peer key and the rest is the packet; otherwise the
//! peer key is `FIXED_PEER` and the packet is everything after byte 0.
//!
//! The table of allowed `Ok` (`SEEDS`) is kept here on purpose and not shared with the harness
//! (`is_known_kat`): the test is self-contained.
//!
//! Run: `cargo test -p myrtana-core --test wire_verify_negative -- --nocapture`.

use std::path::PathBuf;

use myrtana_core::CryptoVerifier;
use myrtana_wire::verify::{
    SignatureReason, VerifyError, verify_ack_bundle, verify_envelope, verify_error,
    verify_req_bundle, verify_req_contact, verify_res_bundle, verify_res_contact,
};

const FIXED_PEER: [u8; 32] = [0xB2; 32];

/// The seven `verify_*` functions, by name.
const FUNCS: [&str; 7] = [
    "verify_req_bundle",
    "verify_res_bundle",
    "verify_ack_bundle",
    "verify_req_contact",
    "verify_res_contact",
    "verify_error",
    "verify_envelope",
];

/// Seed file -> expected selector byte -> its own function -> whether the own function takes the
/// peer key (then the peer key is the one from the seed, i.e. IK_B / B34_PEER).
const SEEDS: [(&str, u8, &str, bool); 5] = [
    ("seed_kat_req_bundle_1", 0x01, "verify_req_bundle", true),
    ("seed_oracle_base34_1", 0x01, "verify_req_bundle", true),
    ("seed_kat_req_contact_1", 0x00, "verify_req_contact", false),
    ("seed_kat_env_init_1", 0x00, "verify_envelope", false),
    ("seed_kat_env_plain_1", 0x00, "verify_envelope", false),
];

fn seeds_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("myrtana-wire")
        .join("fuzz")
        .join("seeds")
        .join("wire_verify")
}

/// The same input split as in the harness `fuzz_targets/wire_verify.rs`.
fn split(data: &[u8]) -> (&[u8], &[u8]) {
    match data.split_first() {
        Some((sel, rest)) if sel & 1 == 1 && rest.len() >= 32 => (&rest[..32], &rest[32..]),
        Some((_, rest)) => (&FIXED_PEER, rest),
        None => (&FIXED_PEER, data),
    }
}

/// Calls the `verify_*` function `func` with `CryptoVerifier`; the parsed structure is dropped.
/// `peer` is ignored by the functions that take no peer key.
fn call(func: &str, pkt: &[u8], peer: &[u8]) -> Result<(), VerifyError> {
    let v = &CryptoVerifier;
    match func {
        "verify_req_bundle" => verify_req_bundle(v, pkt, peer).map(drop),
        "verify_res_bundle" => verify_res_bundle(v, pkt, peer).map(drop),
        "verify_ack_bundle" => verify_ack_bundle(v, pkt, peer).map(drop),
        "verify_req_contact" => verify_req_contact(v, pkt).map(drop),
        "verify_res_contact" => verify_res_contact(v, pkt, peer).map(drop),
        "verify_error" => verify_error(v, pkt, peer).map(drop),
        "verify_envelope" => verify_envelope(v, pkt).map(drop),
        other => panic!("unknown function {other}"),
    }
}

fn flip(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[at] ^= 0x01;
    out
}

#[test]
fn only_own_function_with_own_peer_accepts_seed() {
    let mut err_asserts = 0usize;
    for (name, sel, own, takes_peer) in SEEDS {
        let data = std::fs::read(seeds_dir().join(name))
            .unwrap_or_else(|e| panic!("{name}: cannot read the seed: {e}"));
        assert_eq!(data.first(), Some(&sel), "{name}: unexpected selector byte");
        let (peer, pkt) = split(&data);
        if sel & 1 == 1 {
            assert_eq!(
                peer,
                &data[1..33],
                "{name}: the peer key must come from the seed"
            );
        } else {
            assert_eq!(peer, &FIXED_PEER, "{name}: the peer key must be FIXED_PEER");
        }

        // a) control: the own function accepts the seed.
        let r = call(own, pkt, peer);
        assert!(
            r.is_ok(),
            "{name}: {own} (own function, own peer) must be Ok, got {r:?}"
        );
        println!("{name}: {own} -> Ok (control)");

        // b) every other function rejects it.
        for func in FUNCS.iter().copied().filter(|f| *f != own) {
            let r = call(func, pkt, peer);
            assert!(
                r.is_err(),
                "{name}: {func} (not the own function {own}) must be Err, got {r:?}"
            );
            err_asserts += 1;
            println!("{name}: {func} -> {r:?}");
        }

        // c) the own function with a wrong peer key (only where it takes one).
        if takes_peer {
            for at in [0usize, 31] {
                let wrong = flip(peer, at);
                let r = call(own, pkt, &wrong);
                assert!(
                    r.is_err(),
                    "{name}: {own} with a wrong peer key (byte {at} changed) must be Err, got {r:?}"
                );
                err_asserts += 1;
                assert_eq!(
                    r,
                    Err(VerifyError::Signature(SignatureReason::WrongRecipient)),
                    "{name}: {own} with a wrong peer key (byte {at} changed) must be rejected \
                     as WRONG_RECIPIENT before the signature check"
                );
                println!("{name}: {own} wrong peer (byte {at}) -> {r:?}");
            }
        }

        // d) the own function with the own peer key on a packet with one changed byte.
        let mut positions = vec![
            ("signature R", pkt.len() - 64),
            ("signature S", pkt.len() - 1),
        ];
        if takes_peer {
            // REQ_BUNDLE: byte 66 is the first byte of created_at (after version, type, IK_A, IK_B).
            positions.push(("created_at", 66));
        }
        for (what, at) in positions {
            let bad = flip(pkt, at);
            let r = call(own, &bad, peer);
            assert!(
                r.is_err(),
                "{name}: {own} on the packet with a changed byte at {at} ({what}) must be Err, \
                 got {r:?}"
            );
            err_asserts += 1;
            println!("{name}: {own} changed byte {at} ({what}) -> {r:?}");
        }
    }
    println!("Err asserts: {err_asserts}");
}
