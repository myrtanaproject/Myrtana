//! Strict verification of packet signatures on top of the parser (port of `crypto\v2\wire_verify.py`).
//!
//! Each function first parses the packet (exact length, version, type), then checks the length of
//! the caller-supplied counterparty key, then (REQ_BUNDLE only) the recipient binding, then the
//! signature, and only after that returns the parsed structure — the same order as in Python.
//!
//! The Ed25519 check itself (items 1.7 of the specification: strict pre-checks + cofactorless
//! verification) is behind the [`Ed25519Verifier`] trait; the implementation arrives in stage 3.6.
//! Until then [`UnavailableVerifier`] fails closed: no signature is accepted.
//!
//! There is no business logic here: time windows, nonce/msg_id caches, cooldowns, checking `IK`
//! against the contact database are the job of the calling code.

use crate::wire::{self, Ik, ParseError, Sig};
use std::fmt;

/// The reason code of a rejected signature (Python `SignatureError.reason`). The strings returned
/// by [`SignatureReason::code`] are exactly the codes of `ed25519_strict` / `ed25519_lib`, plus
/// `WRONG_RECIPIENT` of `wire_verify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureReason {
    /// `bad_length` (`R_BAD_LENGTH`). Cannot come from the functions here: the parser fixes the
    /// key and signature lengths.
    BadLength,
    /// `S_not_canonical` (`R_S_RANGE`).
    SNotCanonical,
    /// `A_noncanonical`.
    ANoncanonical,
    /// `A_not_on_curve`.
    ANotOnCurve,
    /// `A_small_order`.
    ASmallOrder,
    /// `R_noncanonical`.
    RNoncanonical,
    /// `R_not_on_curve`.
    RNotOnCurve,
    /// `R_small_order`.
    RSmallOrder,
    /// `bad_signature`.
    BadSignature,
    /// `WRONG_RECIPIENT` (`wire_verify.R_WRONG_RECIPIENT`, pre-audit item M1). Not an Ed25519
    /// code: the signature is not checked in that case.
    WrongRecipient,
}

impl SignatureReason {
    pub const ALL: [SignatureReason; 10] = [
        SignatureReason::BadLength,
        SignatureReason::SNotCanonical,
        SignatureReason::ANoncanonical,
        SignatureReason::ANotOnCurve,
        SignatureReason::ASmallOrder,
        SignatureReason::RNoncanonical,
        SignatureReason::RNotOnCurve,
        SignatureReason::RSmallOrder,
        SignatureReason::BadSignature,
        SignatureReason::WrongRecipient,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            SignatureReason::BadLength => "bad_length",
            SignatureReason::SNotCanonical => "S_not_canonical",
            SignatureReason::ANoncanonical => "A_noncanonical",
            SignatureReason::ANotOnCurve => "A_not_on_curve",
            SignatureReason::ASmallOrder => "A_small_order",
            SignatureReason::RNoncanonical => "R_noncanonical",
            SignatureReason::RNotOnCurve => "R_not_on_curve",
            SignatureReason::RSmallOrder => "R_small_order",
            SignatureReason::BadSignature => "bad_signature",
            SignatureReason::WrongRecipient => "WRONG_RECIPIENT",
        }
    }

    pub fn from_code(code: &str) -> Option<SignatureReason> {
        Self::ALL.into_iter().find(|r| r.code() == code)
    }
}

impl fmt::Display for SignatureReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// The outcome of a failed Ed25519 check (Python `ed25519_lib.Ed25519Error` /
/// `Ed25519LibraryUnavailable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckError {
    /// The signature or the key was rejected by the strict check.
    Rejected(SignatureReason),
    /// The verifying implementation is not available. An environment failure, not a refusal of
    /// the signature; the signature is not accepted in that case.
    Unavailable,
}

/// The strict Ed25519 check (Python `ed25519_lib.check_signature`): `Ok(())` only for a signature
/// that passed every strict pre-check and the verification. Stage 3.6 provides the real one.
pub trait Ed25519Verifier {
    fn check_signature(
        &self,
        public_key: &Ik,
        message: &[u8],
        signature: &Sig,
    ) -> Result<(), CheckError>;
}

/// A verifier that accepts nothing: every call is [`CheckError::Unavailable`]. The placeholder
/// until the Ed25519 implementation (stage 3.6); it fails closed.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnavailableVerifier;

impl Ed25519Verifier for UnavailableVerifier {
    fn check_signature(&self, _: &Ik, _: &[u8], _: &Sig) -> Result<(), CheckError> {
        Err(CheckError::Unavailable)
    }
}

/// Errors of the `verify_*` functions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// Layout (Python `wire.ParseError`).
    Parse(ParseError),
    /// Signature or key (Python `wire_verify.SignatureError`, `reason`).
    Signature(SignatureReason),
    /// The counterparty key given by the caller is not 32 bytes (Python `ValueError("counterparty
    /// key: 32 bytes")`).
    PeerKeyLength,
    /// The Ed25519 implementation is unavailable (Python `Ed25519LibraryUnavailable`).
    LibraryUnavailable,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::Parse(e) => e.fmt(f),
            VerifyError::Signature(r) => r.fmt(f),
            VerifyError::PeerKeyLength => f.write_str("counterparty key: 32 bytes"),
            VerifyError::LibraryUnavailable => f.write_str("Ed25519 implementation unavailable"),
        }
    }
}

impl std::error::Error for VerifyError {}

impl From<ParseError> for VerifyError {
    fn from(e: ParseError) -> Self {
        VerifyError::Parse(e)
    }
}

fn check<V: Ed25519Verifier + ?Sized>(
    v: &V,
    signer: &Ik,
    signed: &[u8],
    sig: &Sig,
) -> Result<(), VerifyError> {
    v.check_signature(signer, signed, sig).map_err(|e| match e {
        CheckError::Rejected(r) => VerifyError::Signature(r),
        CheckError::Unavailable => VerifyError::LibraryUnavailable,
    })
}

fn peer(key: &[u8]) -> Result<Ik, VerifyError> {
    key.try_into().map_err(|_| VerifyError::PeerKeyLength)
}

/// 0x01. The signer is IK_A from the packet; `ik_b` is the verifier's own key (the recipient).
///
/// Pre-audit item M1: the IK_B field of the packet must equal `ik_b` (otherwise
/// `WRONG_RECIPIENT`, before the signature check), and the signed data are built with the
/// verifier's own `ik_b`.
pub fn verify_req_bundle<V: Ed25519Verifier + ?Sized>(
    v: &V,
    data: &[u8],
    ik_b: &[u8],
) -> Result<wire::ReqBundle, VerifyError> {
    let p = wire::parse_req_bundle(data)?;
    let ik_b = peer(ik_b)?;
    if p.ik_b != ik_b {
        return Err(VerifyError::Signature(SignatureReason::WrongRecipient));
    }
    let signed = wire::signed_req_bundle(&p.ik_a, &ik_b, p.created_at, &p.nonce_a, p.flags);
    check(v, &p.ik_a, &signed, &p.sig)?;
    Ok(p)
}

/// 0x02. The signer is IK_B from the packet; `ik_a` is the requester's own key.
pub fn verify_res_bundle<V: Ed25519Verifier + ?Sized>(
    v: &V,
    data: &[u8],
    ik_a: &[u8],
) -> Result<wire::ResBundle, VerifyError> {
    let p = wire::parse_res_bundle(data)?;
    let ik_a = peer(ik_a)?;
    let signed = wire::signed_res_bundle(&ik_a, &p.ik_b, &p.nonce_a, p.flags, &p.keys);
    check(v, &p.ik_b, &signed, &p.sig)?;
    Ok(p)
}

/// 0x03. The signer is IK_B from the packet; the signature covers the pool block, if there is one.
pub fn verify_ack_bundle<V: Ed25519Verifier + ?Sized>(
    v: &V,
    data: &[u8],
    ik_a: &[u8],
) -> Result<wire::AckBundle, VerifyError> {
    let p = wire::parse_ack_bundle(data)?;
    let ik_a = peer(ik_a)?;
    let signed = wire::signed_ack_bundle(&ik_a, &p.ik_b, &p.msg_id, p.ack_kind, p.flags, &p.block);
    check(v, &p.ik_b, &signed, &p.sig)?;
    Ok(p)
}

/// 0x04. The signer is IK_A from the packet.
pub fn verify_req_contact<V: Ed25519Verifier + ?Sized>(
    v: &V,
    data: &[u8],
) -> Result<wire::ReqContact, VerifyError> {
    let p = wire::parse_req_contact(data)?;
    let signed = wire::signed_req_contact(&p.ik_a, p.created_at, &p.nonce_a);
    check(v, &p.ik_a, &signed, &p.sig)?;
    Ok(p)
}

/// 0x05. The signer is IK_B from the packet; `ik_a` is the requester's own key.
pub fn verify_res_contact<V: Ed25519Verifier + ?Sized>(
    v: &V,
    data: &[u8],
    ik_a: &[u8],
) -> Result<wire::ResContact, VerifyError> {
    let p = wire::parse_res_contact(data)?;
    let ik_a = peer(ik_a)?;
    let signed = wire::signed_res_contact(&ik_a, &p.ik_b, &p.nonce_a, &p.keys);
    check(v, &p.ik_b, &signed, &p.sig)?;
    Ok(p)
}

/// 0x10–0x14. The signer is the key from the packet (offset 2); `addressee` is the addressee's
/// key. The order of keys in the signed data is set by [`wire::signed_error`].
pub fn verify_error<V: Ed25519Verifier + ?Sized>(
    v: &V,
    data: &[u8],
    addressee: &[u8],
) -> Result<wire::SignedError, VerifyError> {
    let p = wire::parse_error(data)?;
    let addressee = peer(addressee)?;
    let signed = wire::signed_error(&p.ref_, &p.signer, &addressee);
    check(v, &p.signer, &signed, &p.sig)?;
    Ok(p)
}

/// 0x00. The signer is IK_S from the header; the signature covers the header 0..76 and the payload.
pub fn verify_envelope<V: Ed25519Verifier + ?Sized>(
    v: &V,
    data: &[u8],
) -> Result<wire::Envelope, VerifyError> {
    let p = wire::parse_envelope(data)?;
    let signed = wire::signed_envelope(&p.header, &p.payload);
    check(v, &p.ik_s, &signed, &p.sig)?;
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_codes_round_trip() {
        for r in SignatureReason::ALL {
            assert_eq!(SignatureReason::from_code(r.code()), Some(r));
        }
        assert_eq!(SignatureReason::from_code("nope"), None);
    }

    #[test]
    fn unavailable_verifier_fails_closed() {
        let pkt = wire::build_req_contact(&[7; 32], 1, &[1; 32], &[2; 64]);
        assert_eq!(
            verify_req_contact(&UnavailableVerifier, &pkt),
            Err(VerifyError::LibraryUnavailable)
        );
    }

    #[test]
    fn peer_key_length_after_parse() {
        let pkt = wire::build_req_bundle(&[1; 32], &[2; 32], 0, &[3; 32], 0, &[4; 64]).unwrap();
        assert_eq!(
            verify_req_bundle(&UnavailableVerifier, &pkt, &[2; 31]),
            Err(VerifyError::PeerKeyLength)
        );
        // the parser comes first: a broken packet with a broken key is a ParseError
        assert!(matches!(
            verify_req_bundle(&UnavailableVerifier, &pkt[1..], &[2; 31]),
            Err(VerifyError::Parse(_))
        ));
    }
}
