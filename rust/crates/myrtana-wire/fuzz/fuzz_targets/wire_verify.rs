//! Fuzz target `wire_verify`: every `verify_*` with a fail-closed verifier, with a verifier that
//! rejects with a reason code derived from the input, and with `CryptoVerifier` (task 198).
//! Input layout: the peer key is taken from the input only if byte 0 is odd and at least 32 bytes
//! follow it (`sel & 1 == 1 && rest.len() >= 32`): then the next 32 bytes are the peer key and the
//! remainder is the packet. Otherwise (even byte 0, an odd one with fewer than 32 bytes after it, or
//! empty input) a fixed key is used and the packet is everything after byte 0 (the whole input if
//! it is empty). The peer key is always 32 bytes, so `VerifyError::PeerKeyLength` is a finding;
//! every other error is expected. An `Ok` is a finding too, with one exception (task 199, owner's
//! decision variant A; narrowed by task 200): `CryptoVerifier` may return `Ok` only when all three
//! match an entry of `KNOWN_KAT` (the five known KAT packets): the SHA-256 of the packet, the name
//! of the `verify_*` function, and, where that function takes a peer key, the peer key. Any other
//! `Ok` (another packet, another function, another peer key), and an `Ok` from the two other
//! verifiers, is a finding. A panic or a hang is a finding.
#![no_main]

use libfuzzer_sys::fuzz_target;
use myrtana_core::CryptoVerifier;
use myrtana_wire::verify::{
    self as vr, CheckError, Ed25519Verifier, SignatureReason, UnavailableVerifier, VerifyError,
};
use myrtana_wire::wire::{Ik, Sig};
use sha2::{Digest, Sha256};

struct RejectingVerifier;

impl Ed25519Verifier for RejectingVerifier {
    fn check_signature(&self, pk: &Ik, msg: &[u8], sig: &Sig) -> Result<(), CheckError> {
        let h = pk[0] ^ sig[0] ^ sig[63] ^ (msg.len() as u8);
        Err(CheckError::Rejected(SignatureReason::ALL[h as usize % 9]))
    }
}

const FIXED_PEER: [u8; 32] = [0xB2; 32];

/// The five KAT packets of task 199 that `CryptoVerifier` may accept: SHA-256 (hex) of the packet
/// bytes as the harness passes them to `verify_*` (the input without the selector byte and, when the
/// peer key is taken from the input, without the 32-byte peer key that follows it), the `verify_*` function that may
/// accept the packet, and the peer key (hex) it must be called with (`None`: the function takes
/// no peer key). For `verify_req_bundle` the peer key is the IK_B field of the packet,
/// `pkt[34..66]` (`wire::parse_req_bundle`).
const KNOWN_KAT: [(&str, &str, Option<&str>); 5] = [
    // req_bundle (171 B), IK_B = KAT_IK_B
    (
        "9ba9c19e73fd55b4ccaabde4f1dfdcee83381035b5a3019aeeceb75919a60667",
        "verify_req_bundle",
        Some("c452434c4e60a4a528de10c9c1d07db4231a2f6eab24ec10182f7796fbcad938"),
    ),
    // base 34 (171 B), IK_B = B34_PEER
    (
        "1871a6c7a06c82dd8dd05272ecea1a61e8f67da358eb9dffd4e6f28e163e8ac6",
        "verify_req_bundle",
        Some("aaf947c4238498c8b2f7ccf00efb0f54b6f864bdf02faff32373520de185c96b"),
    ),
    // req_contact (138 B)
    (
        "403e0e0afc546b2b1b0920b24de744a4f0679ba90586ed2f16c94f10058b5df1",
        "verify_req_contact",
        None,
    ),
    // env_init (213 B)
    (
        "e429784b031317a985aa70ce45e93b058c89447dbacc1be707862cac275a462b",
        "verify_envelope",
        None,
    ),
    // env_plain (177 B)
    (
        "243211682745b557fc67df8cf69f1a8c2c1fe58db8e7475a2daff1fabbaacde5",
        "verify_envelope",
        None,
    ),
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether an `Ok` of `func` called with `peer` (`None`: `func` takes no peer key) on the packet
/// whose SHA-256 is `pkt_sha` (`None`: not `CryptoVerifier`) is expected.
fn is_known_kat(pkt_sha: Option<&str>, func: &str, peer: Option<&[u8]>) -> bool {
    let Some(pkt_sha) = pkt_sha else {
        return false;
    };
    KNOWN_KAT.iter().any(|&(sha, f, want_peer)| {
        sha == pkt_sha
            && f == func
            && match (want_peer, peer) {
                (None, None) => true,
                (Some(want), Some(got)) => want == hex(got),
                _ => false,
            }
    })
}

/// `known`: `Ok` is expected (only for `CryptoVerifier` on a known KAT packet, in the function
/// and with the peer key bound to it).
fn check<T>(r: Result<T, VerifyError>, known: bool) {
    match r {
        Ok(_) => assert!(known, "a signature was accepted"),
        Err(_) => assert_ne!(r.err(), Some(VerifyError::PeerKeyLength)),
    }
}

fn run<V: Ed25519Verifier>(v: &V, pkt: &[u8], peer: &[u8], real: bool) {
    let sha = real.then(|| hex(Sha256::digest(pkt).as_slice()));
    let sha = sha.as_deref();
    let p = Some(peer);
    check(
        vr::verify_req_bundle(v, pkt, peer),
        is_known_kat(sha, "verify_req_bundle", p),
    );
    check(
        vr::verify_res_bundle(v, pkt, peer),
        is_known_kat(sha, "verify_res_bundle", p),
    );
    check(
        vr::verify_ack_bundle(v, pkt, peer),
        is_known_kat(sha, "verify_ack_bundle", p),
    );
    check(
        vr::verify_req_contact(v, pkt),
        is_known_kat(sha, "verify_req_contact", None),
    );
    check(
        vr::verify_res_contact(v, pkt, peer),
        is_known_kat(sha, "verify_res_contact", p),
    );
    check(
        vr::verify_error(v, pkt, peer),
        is_known_kat(sha, "verify_error", p),
    );
    check(
        vr::verify_envelope(v, pkt),
        is_known_kat(sha, "verify_envelope", None),
    );
}

fuzz_target!(|data: &[u8]| {
    let (peer, pkt): (&[u8], &[u8]) = match data.split_first() {
        Some((sel, rest)) if sel & 1 == 1 && rest.len() >= 32 => (&rest[..32], &rest[32..]),
        Some((_, rest)) => (&FIXED_PEER, rest),
        None => (&FIXED_PEER, data),
    };
    run(&UnavailableVerifier, pkt, peer, false);
    run(&RejectingVerifier, pkt, peer, false);
    run(&CryptoVerifier, pkt, peer, true);
});
