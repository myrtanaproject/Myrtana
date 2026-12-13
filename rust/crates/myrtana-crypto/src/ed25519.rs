//! Strict Ed25519 (RFC 8032, PureEdDSA) — port of `crypto\v2\ed25519_lib.py` (stage 3.6).
//!
//! Specification: `docs\protocol-v2.md`, items 1.7 and 17.4. Before the library is called the
//! wrapper rejects, in this fixed order (the order and the reason codes of
//! `ed25519_strict.check_signature`):
//!
//! 1. a key that is not 32 bytes or a signature that is not 64 bytes — `bad_length`;
//! 2. `S` outside `0 <= S < L` — `S_not_canonical`;
//! 3. `A`: a non-canonical encoding (`y >= 2^255 - 19`, checked before the curve; or `x = 0`
//!    with the sign bit set, "-0") — `A_noncanonical`; not on the curve — `A_not_on_curve`;
//!    small order (`[8]A` is the neutral element) — `A_small_order`;
//! 4. `R`: the same checks — `R_noncanonical`, `R_not_on_curve`, `R_small_order`;
//! 5. the equation, by `ed25519-dalek`'s [`VerifyingKey::verify_strict`] (cofactorless:
//!    `[S]B = R + [k]A`); any refusal there — `bad_signature`.
//!
//! Keys of mixed order are not rejected (item 1.7): only `[8]P = O` is "small order".
//!
//! Unlike Python there is no "library unavailable" state: the library is linked statically.
//!
//! The pre-checks work only on public data (keys, signatures). The functions that take a seed
//! ([`public_from_seed`], [`sign`]) go through `ed25519-dalek` / `curve25519-dalek`
//! (constant-time scalar multiplication); their secret copies are erased on drop.

use crate::secret::{Key32, SecretBytes};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::fmt;
use zeroize::Zeroize;

pub const PUBLIC_KEY_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;
pub const SEED_LEN: usize = 32;

/// The reason a signature or a key was rejected (Python `Ed25519Error.reason`). The strings of
/// [`Ed25519Error::code`] are exactly the `R_*` constants of `ed25519_strict.py`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ed25519Error {
    /// `bad_length` (`R_BAD_LENGTH`).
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
}

impl Ed25519Error {
    pub const ALL: [Ed25519Error; 9] = [
        Ed25519Error::BadLength,
        Ed25519Error::SNotCanonical,
        Ed25519Error::ANoncanonical,
        Ed25519Error::ANotOnCurve,
        Ed25519Error::ASmallOrder,
        Ed25519Error::RNoncanonical,
        Ed25519Error::RNotOnCurve,
        Ed25519Error::RSmallOrder,
        Ed25519Error::BadSignature,
    ];

    /// The reason code, byte for byte as in Python.
    pub const fn code(self) -> &'static str {
        match self {
            Ed25519Error::BadLength => "bad_length",
            Ed25519Error::SNotCanonical => "S_not_canonical",
            Ed25519Error::ANoncanonical => "A_noncanonical",
            Ed25519Error::ANotOnCurve => "A_not_on_curve",
            Ed25519Error::ASmallOrder => "A_small_order",
            Ed25519Error::RNoncanonical => "R_noncanonical",
            Ed25519Error::RNotOnCurve => "R_not_on_curve",
            Ed25519Error::RSmallOrder => "R_small_order",
            Ed25519Error::BadSignature => "bad_signature",
        }
    }

    pub fn from_code(code: &str) -> Option<Ed25519Error> {
        Self::ALL.into_iter().find(|r| r.code() == code)
    }
}

impl fmt::Display for Ed25519Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Ed25519Error {}

/// The refusal of the strict point parser alone (Python `ed25519_strict.decode_point`, whose
/// `Ed25519Error` text is `point_noncanonical` / `point_not_on_curve`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PointError {
    /// `point_noncanonical`: `y >= p`, "-0", or not 32 bytes.
    Noncanonical,
    /// `point_not_on_curve`.
    NotOnCurve,
}

impl PointError {
    pub const fn code(self) -> &'static str {
        match self {
            PointError::Noncanonical => "point_noncanonical",
            PointError::NotOnCurve => "point_not_on_curve",
        }
    }
}

impl fmt::Display for PointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for PointError {}

/// p = 2^255 - 19, little-endian.
const P_LE: [u8; 32] = {
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

/// `y >= p` for the low 255 bits of the encoding (the sign bit is ignored). Public data only.
fn y_not_canonical(enc: &[u8; 32]) -> bool {
    let mut y = *enc;
    y[31] &= 0x7f;
    for i in (0..32).rev() {
        if y[i] != P_LE[i] {
            return y[i] > P_LE[i];
        }
    }
    true // y == p
}

/// `ed25519_strict._decode(data, strict=True)`: the order is the length, `y < p`, the curve,
/// then "-0" (`x = 0` with the sign bit set).
fn decode_strict(data: &[u8]) -> Result<EdwardsPoint, PointError> {
    let enc: &[u8; 32] = data.try_into().map_err(|_| PointError::Noncanonical)?;
    if y_not_canonical(enc) {
        return Err(PointError::Noncanonical);
    }
    let point = CompressedEdwardsY(*enc)
        .decompress()
        .ok_or(PointError::NotOnCurve)?;
    // With y < p the only encoding that does not survive a round trip is "-0": the decoder
    // ignores the sign bit at x = 0, the encoder writes 0.
    if point.compress().as_bytes() != enc {
        return Err(PointError::Noncanonical);
    }
    Ok(point)
}

/// `ed25519_strict.decode_point` without the point itself: `Ok(())` for a canonical encoding
/// of a curve point (of any order).
pub fn check_point_encoding(data: &[u8]) -> Result<(), PointError> {
    decode_strict(data).map(|_| ())
}

fn check_a(public_key: &[u8]) -> Result<(), Ed25519Error> {
    let a = decode_strict(public_key).map_err(|e| match e {
        PointError::Noncanonical => Ed25519Error::ANoncanonical,
        PointError::NotOnCurve => Ed25519Error::ANotOnCurve,
    })?;
    if a.is_small_order() {
        return Err(Ed25519Error::ASmallOrder);
    }
    Ok(())
}

/// `ed25519_lib.check_public_key`: length, canonicity, the curve, small order.
pub fn check_public_key(public_key: &[u8]) -> Result<(), Ed25519Error> {
    if public_key.len() != PUBLIC_KEY_LEN {
        return Err(Ed25519Error::BadLength);
    }
    check_a(public_key)
}

/// `ed25519_lib.precheck`: every check that runs before the library.
pub fn precheck(public_key: &[u8], signature: &[u8]) -> Result<(), Ed25519Error> {
    if public_key.len() != PUBLIC_KEY_LEN || signature.len() != SIGNATURE_LEN {
        return Err(Ed25519Error::BadLength);
    }
    let s: [u8; 32] = signature[32..].try_into().expect("64-byte signature");
    if bool::from(Scalar::from_canonical_bytes(s).is_none()) {
        return Err(Ed25519Error::SNotCanonical);
    }
    check_a(public_key)?;
    let r = decode_strict(&signature[..32]).map_err(|e| match e {
        PointError::Noncanonical => Ed25519Error::RNoncanonical,
        PointError::NotOnCurve => Ed25519Error::RNotOnCurve,
    })?;
    if r.is_small_order() {
        return Err(Ed25519Error::RSmallOrder);
    }
    Ok(())
}

/// The library alone, without [`precheck`]: `ed25519-dalek`'s `verify_strict`. For the tests and
/// the reports only (what the library itself accepts); not to be called in the protocol.
pub fn library_verify_raw(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        <&[u8; PUBLIC_KEY_LEN]>::try_from(public_key),
        <&[u8; SIGNATURE_LEN]>::try_from(signature),
    ) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(pk) else {
        return false;
    };
    vk.verify_strict(message, &Signature::from_bytes(sig))
        .is_ok()
}

/// `ed25519_lib.check_signature`: `Ok(())` only for a signature that passed [`precheck`] and
/// the library's `verify_strict`.
pub fn check_signature(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Ed25519Error> {
    precheck(public_key, signature)?;
    if library_verify_raw(public_key, message, signature) {
        Ok(())
    } else {
        Err(Ed25519Error::BadSignature)
    }
}

/// `ed25519_lib.verify_strict`: `true` only for a signature that passed [`check_signature`].
pub fn verify_strict(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    check_signature(public_key, message, signature).is_ok()
}

/// `ed25519_lib.public_from_seed`: the public key of the 32-byte seed (RFC 8032, 5.1.5).
pub fn public_from_seed(seed: &Key32) -> [u8; PUBLIC_KEY_LEN] {
    // SigningKey keeps its own copy of the seed and erases it on drop (feature `zeroize`).
    SigningKey::from_bytes(seed.expose_secret())
        .verifying_key()
        .to_bytes()
}

/// `ed25519_strict.public_from_scalar`: `[scalar]B` for a 32-byte little-endian scalar that is
/// already clamped (for example the first half of `derive::onion_expanded_secret`). The scalar
/// is reduced modulo L, which does not change `[scalar]B`.
pub fn public_from_scalar(scalar: &SecretBytes<32>) -> [u8; PUBLIC_KEY_LEN] {
    let mut s = Scalar::from_bytes_mod_order(*scalar.expose_secret());
    let public = EdwardsPoint::mul_base(&s).compress().to_bytes();
    s.zeroize();
    public
}

/// `ed25519_lib.sign`: the RFC 8032 signature by the seed.
pub fn sign(seed: &Key32, message: &[u8]) -> [u8; SIGNATURE_LEN] {
    SigningKey::from_bytes(seed.expose_secret())
        .sign(message)
        .to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip() {
        for r in Ed25519Error::ALL {
            assert_eq!(Ed25519Error::from_code(r.code()), Some(r));
            assert_eq!(r.to_string(), r.code());
        }
        assert_eq!(Ed25519Error::from_code("nope"), None);
    }

    #[test]
    fn y_canonical_boundary() {
        let mut p = P_LE;
        assert!(y_not_canonical(&p));
        p[0] = 0xec; // p - 1
        assert!(!y_not_canonical(&p));
        p[31] |= 0x80; // the sign bit is not part of y
        assert!(!y_not_canonical(&p));
        assert!(y_not_canonical(&[0xff; 32]));
        assert!(!y_not_canonical(&[0; 32]));
    }
}
