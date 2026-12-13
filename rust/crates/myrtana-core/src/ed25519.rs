//! The adapter between `myrtana-wire` and `myrtana-crypto` (task 192): the real implementation of
//! [`myrtana_wire::Ed25519Verifier`].
//!
//! The adapter checks nothing itself: it delegates to [`myrtana_crypto::ed25519::check_signature`]
//! (strict pre-checks + `verify_strict`, spec items 1.7, 17.4) and translates the reason code with
//! [`SignatureReason::from_code`]. `myrtana-wire` stays independent of `myrtana-crypto`; its
//! default [`myrtana_wire::UnavailableVerifier`] still fails closed.

use myrtana_crypto::ed25519::{self, Ed25519Error};
use myrtana_wire::{CheckError, Ed25519Verifier, Ik, Sig, SignatureReason};

/// The strict Ed25519 verifier backed by `myrtana-crypto`.
#[derive(Debug, Clone, Copy, Default)]
pub struct CryptoVerifier;

/// The reason of `myrtana-crypto` as the reason of `myrtana-wire` (the codes are the same strings).
///
/// Every [`Ed25519Error`] must have a [`SignatureReason`] with the same code (checked by the
/// tests, including `tests/reason_codes.rs`, task 202). Should a code ever be missing, the result
/// is `Err` with the original [`Ed25519Error`]: a mismatch of the two crates is a defect and is
/// returned as such, not turned into [`CheckError::Unavailable`] or a guessed reason.
pub fn reason_of(e: Ed25519Error) -> Result<SignatureReason, Ed25519Error> {
    SignatureReason::from_code(e.code()).ok_or(e)
}

impl Ed25519Verifier for CryptoVerifier {
    /// Delegates to [`ed25519::check_signature`] and translates the reason with [`reason_of`].
    ///
    /// # Panics
    ///
    /// If [`reason_of`] finds no [`SignatureReason`] for the code of `myrtana-crypto` (the two
    /// crates disagree on the reason codes). [`CheckError`] has no variant for that defect, and
    /// reporting it as [`CheckError::Unavailable`] would hide it from the tests and the fuzzer.
    fn check_signature(
        &self,
        public_key: &Ik,
        message: &[u8],
        signature: &Sig,
    ) -> Result<(), CheckError> {
        ed25519::check_signature(public_key, message, signature).map_err(|e| match reason_of(e) {
            Ok(r) => CheckError::Rejected(r),
            Err(e) => panic!(
                "reason code mismatch: myrtana-crypto code `{}` ({e:?}) has no \
                 myrtana-wire SignatureReason",
                e.code()
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_crypto_code_has_a_wire_reason() {
        for e in Ed25519Error::ALL {
            let r = reason_of(e).unwrap();
            assert_eq!(r.code(), e.code());
        }
    }
}
