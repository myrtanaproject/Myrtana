//! Task 199: how many of the `seed_*` files of the `wire_verify` seeds `CryptoVerifier` accepts.
//!
//! The seeds are read only from `crates\myrtana-wire\fuzz\seeds\wire_verify\` (task 200). They are
//! copies of the KAT packets (`ed25519_adapter.rs`, `myrtana-wire\tests\data`), made by the step
//! of task 199. The first byte of a seed selects the peer key exactly as the harness `wire_verify`
//! does (odd: the next 32 bytes; even: a fixed key). Every `verify_*` function is run on every
//! seed with `CryptoVerifier`; a seed counts as accepted if one of them returns `Ok`.
//!
//! Run: `cargo test -p myrtana-core --test seed_accept_count -- --nocapture`.
//! The test prints `accepted=<n> rejected=<m> total=<k>` and the names of the accepting functions.
//! It asserts that each KAT seed is accepted by exactly the function expected for it (task 200,
//! `EXPECTED`), so that a broken seed file or a wrong acceptance is noticed.

use std::path::PathBuf;

use myrtana_core::CryptoVerifier;
use myrtana_wire::verify as vr;

const FIXED_PEER: [u8; 32] = [0xB2; 32];

/// The KAT seeds and the one `verify_*` function expected to accept each of them.
const EXPECTED: [(&str, &str); 5] = [
    ("seed_kat_env_init_1", "verify_envelope"),
    ("seed_kat_env_plain_1", "verify_envelope"),
    ("seed_kat_req_bundle_1", "verify_req_bundle"),
    ("seed_kat_req_contact_1", "verify_req_contact"),
    ("seed_oracle_base34_1", "verify_req_bundle"),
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

/// Names of the functions that return `Ok` on this packet.
fn accepting(pkt: &[u8], peer: &[u8]) -> Vec<&'static str> {
    let v = &CryptoVerifier;
    let mut out = Vec::new();
    if vr::verify_req_bundle(v, pkt, peer).is_ok() {
        out.push("verify_req_bundle");
    }
    if vr::verify_res_bundle(v, pkt, peer).is_ok() {
        out.push("verify_res_bundle");
    }
    if vr::verify_ack_bundle(v, pkt, peer).is_ok() {
        out.push("verify_ack_bundle");
    }
    if vr::verify_req_contact(v, pkt).is_ok() {
        out.push("verify_req_contact");
    }
    if vr::verify_res_contact(v, pkt, peer).is_ok() {
        out.push("verify_res_contact");
    }
    if vr::verify_error(v, pkt, peer).is_ok() {
        out.push("verify_error");
    }
    if vr::verify_envelope(v, pkt).is_ok() {
        out.push("verify_envelope");
    }
    out
}

#[test]
fn seed_files_accept_count() {
    let dir = seeds_dir();
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{dir:?}: {e}"))
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("seed_"))
        .collect();
    names.sort();
    assert!(!names.is_empty(), "no seed_* files in {dir:?}");
    for (seed, _) in EXPECTED {
        assert!(
            names.iter().any(|n| n == seed),
            "KAT seed {seed} is missing in {dir:?}"
        );
    }

    let (mut accepted, mut rejected) = (0usize, 0usize);
    for name in &names {
        let data = std::fs::read(dir.join(name)).unwrap();
        let (peer, pkt) = split(&data);
        let ok = accepting(pkt, peer);
        if ok.is_empty() {
            rejected += 1;
            println!("{name}: rejected");
        } else {
            accepted += 1;
            println!("{name}: accepted by {}", ok.join(", "));
        }
        if name.starts_with("seed_kat_") || name.starts_with("seed_oracle_") {
            let want = EXPECTED
                .iter()
                .find(|(seed, _)| seed == name)
                .map(|&(_, func)| func)
                .unwrap_or_else(|| panic!("KAT seed {name} has no expected function"));
            assert_eq!(
                ok,
                [want],
                "KAT seed {name}: expected only {want} to accept, got {ok:?}"
            );
        }
    }
    println!(
        "accepted={accepted} rejected={rejected} total={}",
        names.len()
    );
}
