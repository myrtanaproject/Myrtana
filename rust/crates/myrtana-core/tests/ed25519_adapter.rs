//! Task 192: `myrtana_core::CryptoVerifier` (the `myrtana-crypto` Ed25519 behind
//! `myrtana_wire::Ed25519Verifier`) with the `verify_*` functions of `myrtana-wire`.
//!
//! The packets are not made up here:
//! - `KAT_REQ_BUNDLE`, `KAT_REQ_CONTACT`, `KAT_ENV_INIT`, `KAT_ENV_PLAIN` are copied byte for byte
//!   from `crates\myrtana-wire\tests\kat.rs` (signatures recorded from the Python reference);
//! - base 34 of `crates\myrtana-wire\tests\data\bases.txt` and its cases of
//!   `crates\myrtana-wire\tests\data\cases.txt` (the Python oracle: `ok`, and `S_not_canonical`
//!   with the byte patches of that case).

use myrtana_core::CryptoVerifier;
use myrtana_wire::{
    self as w, CheckError, Ed25519Verifier, SignatureReason, UnavailableVerifier, VerifyError,
};

const KAT_REQ_BUNDLE: &str = concat!(
    "0201283bd0506700e09fed207896e6ec02fd82c7411a7089b76159162d69cd592fd9",
    "c452434c4e60a4a528de10c9c1d07db4231a2f6eab24ec10182f7796fbcad938",
    "0000018bcfe5687b",
    "6393dcf1353bf168b5314893651b0d97078af0cce02aa7923b340db0a43f9c1b",
    "01",
    "c41782fef8c390ccba09565d0c75090405f72f7b821814650a2091fe2cc2dc561be90dd96cb5d5fba352a2f334dcd481863d384cafe94b41a016d3325b98180b"
);

const KAT_REQ_CONTACT: &str = concat!(
    "0204283bd0506700e09fed207896e6ec02fd82c7411a7089b76159162d69cd592fd9",
    "0000018bcfe5687b",
    "6393dcf1353bf168b5314893651b0d97078af0cce02aa7923b340db0a43f9c1b",
    "9e3938eff6d023a6982e9bcb112c80d396aa1b9d27e6e5e258857d024631685491e04e537effa5e8bcbb7dc10bc99201aa1cde582c298c668286dca277d40d08"
);

const KAT_ENV_INIT: &str = concat!(
    "0200283bd0506700e09fed207896e6ec02fd82c7411a7089b76159162d69cd592fd9",
    "b2867f67d292fb53ed9f68d862fe53a2",
    "0001",
    "8eaed60e09afefe2d12ede277a0ffcaa",
    "0000018bcfe5687b",
    "01",
    "0a0b0c0d",
    "97496a5ab792a643cf93d164836c83f2fd6c8c2f8309a799098dbb2ec0c7c7db",
    "78b1961514b5e9b5f27dcd32ec033f31f6076f89",
    "7c17b35a648d5403a02048d701357b1c",
    "9588edaba377b54f780b07c46944955c5c45210aee9a7cbf53f20e87b4bfb72e2ab7a8ed02415310570de2aa1c62c0f7171f5fd3be0e29e34d8a7cd8fc7f530b"
);

const KAT_ENV_PLAIN: &str = concat!(
    "0200283bd0506700e09fed207896e6ec02fd82c7411a7089b76159162d69cd592fd9",
    "b2867f67d292fb53ed9f68d862fe53a2",
    "0002",
    "8eaed60e09afefe2d12ede277a0ffcaa",
    "0000018bcfe5687b",
    "00",
    "78b1961514b5e9b5f27dcd32ec033f31f6076f89",
    "7c17b35a648d5403a02048d701357b1c",
    "7156257648a28a4dc8c06fa9ec534b2e2130900a0ff0c70939fe6e28a99dc8a14e4571f1c909bbbbc238bec41676a6606d1fa23dad83a9efb5530be19c1ab908"
);

/// IK_A / IK_B of the KAT packets (`kat.rs`).
const KAT_IK_A: &str = "283bd0506700e09fed207896e6ec02fd82c7411a7089b76159162d69cd592fd9";
const KAT_IK_B: &str = "c452434c4e60a4a528de10c9c1d07db4231a2f6eab24ec10182f7796fbcad938";

/// The recipient of base 34 (`cases.txt`, `verify_req_bundle ... b:34:171:: ok`).
const B34_PEER: &str = "aaf947c4238498c8b2f7ccf00efb0f54b6f864bdf02faff32373520de185c96b";
/// The expected fields of that `ok` case.
const B34_IK_A: &str = "e96e5a363c035e90034468c299c8ef7dc14c97f6769ec2dea38b98ccc194f7aa";
const B34_SIG: &str = "dfc44723b342eca29f0517a3c05bba3bfa9e56b570cb236a8eb37b28d23026ed9e49128c5189af34e5b592eeefe8b3a74cf880fe48e6570be0bcb645e966b90b";
/// The patches of the `S_not_canonical` case of base 34 (`cases.txt`).
const B34_S_PATCH: &str = "139=8b,140=1d,141=08,142=e9,143=6b,144=ec,145=c1,146=8c,147=bb,148=52,149=8a,150=91,151=ce,152=e2,153=92,154=bc,170=1b";

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Line `n` (from 0) of `myrtana-wire`'s `bases.txt`.
fn base(n: usize) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("myrtana-wire")
        .join("tests")
        .join("data")
        .join("bases.txt");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let line = text.lines().nth(n).unwrap_or_else(|| panic!("no base {n}"));
    unhex(line.trim())
}

fn apply_patch(pkt: &mut [u8], patch: &str) {
    for kv in patch.split(',') {
        let (k, v) = kv.split_once('=').unwrap();
        pkt[k.parse::<usize>().unwrap()] = u8::from_str_radix(v, 16).unwrap();
    }
}

fn rejected(r: SignatureReason) -> Result<(), VerifyError> {
    Err(VerifyError::Signature(r))
}

// ------------------------------------------------------------------- (a) valid signatures

#[test]
fn kat_req_bundle_verifies() {
    let pkt = unhex(KAT_REQ_BUNDLE);
    let p = w::verify_req_bundle(&CryptoVerifier, &pkt, &unhex(KAT_IK_B)).unwrap();
    assert_eq!(p, w::parse_req_bundle(&pkt).unwrap());
    assert_eq!(p.ik_a.to_vec(), unhex(KAT_IK_A));
    assert_eq!(p.flags, 0x01);
}

#[test]
fn kat_req_contact_verifies() {
    let pkt = unhex(KAT_REQ_CONTACT);
    let p = w::verify_req_contact(&CryptoVerifier, &pkt).unwrap();
    assert_eq!(p, w::parse_req_contact(&pkt).unwrap());
}

#[test]
fn kat_envelopes_verify() {
    for kat in [KAT_ENV_INIT, KAT_ENV_PLAIN] {
        let pkt = unhex(kat);
        let p = w::verify_envelope(&CryptoVerifier, &pkt).unwrap();
        assert_eq!(p, w::parse_envelope(&pkt).unwrap());
        assert_eq!(p.ik_s.to_vec(), unhex(KAT_IK_A));
    }
}

#[test]
fn oracle_base34_verifies() {
    let pkt = base(34);
    assert_eq!(pkt.len(), 171);
    let p = w::verify_req_bundle(&CryptoVerifier, &pkt, &unhex(B34_PEER)).unwrap();
    assert_eq!(p.ik_a.to_vec(), unhex(B34_IK_A));
    assert_eq!(p.ik_b.to_vec(), unhex(B34_PEER));
    assert_eq!(p.created_at, 1794700000);
    assert_eq!(p.flags, 0);
    assert_eq!(p.sig.to_vec(), unhex(B34_SIG));
}

// ------------------------------------------------------------------- (b) bad_signature

#[test]
fn flipped_signature_bit_is_bad_signature() {
    let good = unhex(KAT_REQ_BUNDLE);
    let ik_b = unhex(KAT_IK_B);
    let sig_at = good.len() - 64;
    // bit 0 of the lowest byte of S: S stays below L (its top byte is 0x0b), so only the
    // equation can refuse it
    let mut pkt = good.clone();
    pkt[sig_at + 32] ^= 0x01;
    assert_eq!(
        w::verify_req_bundle(&CryptoVerifier, &pkt, &ik_b).map(|_| ()),
        rejected(SignatureReason::BadSignature)
    );
    assert_eq!(
        VerifyError::Signature(SignatureReason::BadSignature).to_string(),
        "bad_signature"
    );
    // bit 0 of the top byte of S (0x0b -> 0x0a): S stays below L
    let mut pkt = good.clone();
    pkt[good.len() - 1] ^= 0x01;
    assert_eq!(
        w::verify_req_bundle(&CryptoVerifier, &pkt, &ik_b).map(|_| ()),
        rejected(SignatureReason::BadSignature)
    );
}

#[test]
fn flipped_message_bit_is_bad_signature() {
    // created_at of the REQ_BUNDLE and a payload byte of the envelope
    let mut pkt = unhex(KAT_REQ_BUNDLE);
    pkt[66 + 7] ^= 0x01;
    assert_eq!(
        w::verify_req_bundle(&CryptoVerifier, &pkt, &unhex(KAT_IK_B)).map(|_| ()),
        rejected(SignatureReason::BadSignature)
    );
    let mut env = unhex(KAT_ENV_PLAIN);
    let at = env.len() - 64 - 1;
    env[at] ^= 0x80;
    assert_eq!(
        w::verify_envelope(&CryptoVerifier, &env).map(|_| ()),
        rejected(SignatureReason::BadSignature)
    );
}

#[test]
fn adapter_alone_bad_signature() {
    let pkt = unhex(KAT_REQ_CONTACT);
    let p = w::parse_req_contact(&pkt).unwrap();
    let signed = w::signed_req_contact(&p.ik_a, p.created_at, &p.nonce_a);
    assert_eq!(
        CryptoVerifier.check_signature(&p.ik_a, &signed, &p.sig),
        Ok(())
    );
    let mut sig = p.sig;
    sig[0] ^= 0x01;
    // R changed: either the point checks or the equation refuse it; never Unavailable, never Ok
    let e = CryptoVerifier
        .check_signature(&p.ik_a, &signed, &sig)
        .unwrap_err();
    assert!(matches!(e, CheckError::Rejected(_)), "{e:?}");
    let mut sig = p.sig;
    sig[32] ^= 0x01;
    assert_eq!(
        CryptoVerifier.check_signature(&p.ik_a, &signed, &sig),
        Err(CheckError::Rejected(SignatureReason::BadSignature))
    );
}

// ------------------------------------------------------------------- (c) S >= L

#[test]
fn oracle_s_not_canonical() {
    let mut pkt = base(34);
    apply_patch(&mut pkt, B34_S_PATCH);
    assert_eq!(
        w::verify_req_bundle(&CryptoVerifier, &pkt, &unhex(B34_PEER)).map(|_| ()),
        rejected(SignatureReason::SNotCanonical)
    );
    assert_eq!(
        VerifyError::Signature(SignatureReason::SNotCanonical).to_string(),
        "S_not_canonical"
    );
}

#[test]
fn s_equal_to_l_is_not_canonical() {
    // S = L = 2^252 + 27742317777372353535851937790883648493 (RFC 8032), little-endian
    const L_LE: &str = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";
    let mut pkt = unhex(KAT_REQ_BUNDLE);
    let s_at = pkt.len() - 32;
    pkt[s_at..].copy_from_slice(&unhex(L_LE));
    assert_eq!(
        w::verify_req_bundle(&CryptoVerifier, &pkt, &unhex(KAT_IK_B)).map(|_| ()),
        rejected(SignatureReason::SNotCanonical)
    );
}

// ------------------------------------------------------------------- (d) the default still refuses

#[test]
fn unavailable_verifier_still_refuses_a_valid_packet() {
    let pkt = unhex(KAT_REQ_BUNDLE);
    let ik_b = unhex(KAT_IK_B);
    assert!(w::verify_req_bundle(&CryptoVerifier, &pkt, &ik_b).is_ok());
    assert_eq!(
        w::verify_req_bundle(&UnavailableVerifier, &pkt, &ik_b).map(|_| ()),
        Err(VerifyError::LibraryUnavailable)
    );
}

#[test]
fn wrong_recipient_comes_before_the_signature() {
    let pkt = unhex(KAT_REQ_BUNDLE);
    assert_eq!(
        w::verify_req_bundle(&CryptoVerifier, &pkt, &unhex(KAT_IK_A)).map(|_| ()),
        rejected(SignatureReason::WrongRecipient)
    );
}
