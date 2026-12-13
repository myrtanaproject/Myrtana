//! Safety Number for out-of-band verification (`safety_number.py`, protocol v2 section 10).
//!
//! The two 32-byte Identity Keys are sorted byte by byte (min, max);
//! DK = PBKDF2-HMAC-SHA512(password = IK_1 || IK_2, salt = "MyrtanaFingerprint", 5200, 60 bytes);
//! every 5 bytes of DK are a big-endian uint40, mod 100000, five digits with leading zeros;
//! 12 blocks give 60 digits.
//!
//! The comparison is manual: the user compares the strings over another channel;
//! [`confirm_manually`] only checks the typed text. Error texts are the Python texts.

use crate::error::CryptoError;
use crate::pbkdf2::pbkdf2_hmac_sha512;
use crate::py_unicode::is_digit;

pub const IK_LEN: usize = 32;
pub const SALT: &[u8] = b"MyrtanaFingerprint";
pub const ITERATIONS: u32 = 5200;
pub const DK_LEN: usize = 60;
pub const BLOCKS: usize = 12;
pub const DIGITS_LEN: usize = 60;

/// `_check_ik`: `ValueError("Identity Key must be exactly %d bytes" % IK_LEN)`.
pub const ERR_IK_LEN: &str = "Identity Key must be exactly 32 bytes";
/// `format_for_display`: `ValueError("60 digits expected")`.
pub const ERR_DIGITS: &str = "60 digits expected";
/// `confirm_manually`: the `TypeError` of `hmac.compare_digest` when `expected_digits` holds a
/// non-ASCII character (raised only after the typed text passed its own checks).
pub const ERR_COMPARE_NON_ASCII: &str =
    "comparing strings with non-ASCII characters is not supported";

fn check_ik(ik: &[u8]) -> Result<&[u8], CryptoError> {
    if ik.len() != IK_LEN {
        return Err(CryptoError::SafetyNumber(ERR_IK_LEN));
    }
    Ok(ik)
}

/// `safety_number_digits`: 60 decimal digits; symmetric in its arguments.
pub fn safety_number_digits(ik_a: &[u8], ik_b: &[u8]) -> Result<String, CryptoError> {
    let (a, b) = (check_ik(ik_a)?, check_ik(ik_b)?);
    let (ik1, ik2) = if a <= b { (a, b) } else { (b, a) };
    let mut password = [0u8; 2 * IK_LEN];
    password[..IK_LEN].copy_from_slice(ik1);
    password[IK_LEN..].copy_from_slice(ik2);
    let mut dk = [0u8; DK_LEN];
    pbkdf2_hmac_sha512(&password, SALT, ITERATIONS, &mut dk);
    let mut out = String::with_capacity(DIGITS_LEN);
    let (blocks, rest) = dk.as_chunks::<5>();
    debug_assert!(blocks.len() == BLOCKS && rest.is_empty());
    for block in blocks {
        let val = block.iter().fold(0u64, |acc, &x| (acc << 8) | u64::from(x));
        out.push_str(&format!("{:05}", val % 100_000));
    }
    debug_assert_eq!(out.len(), DIGITS_LEN);
    Ok(out)
}

/// `format_for_display`: groups of five characters separated by spaces. Accepts exactly what
/// Python accepts: 60 code points, all `str.isdigit` (so also non-ASCII digits such as U+0660).
pub fn format_for_display(digits: &str) -> Result<String, CryptoError> {
    let chars: Vec<char> = digits.chars().collect();
    if chars.len() != DIGITS_LEN || !chars.iter().all(|&c| is_digit(c)) {
        return Err(CryptoError::SafetyNumber(ERR_DIGITS));
    }
    let groups: Vec<String> = chars.chunks(5).map(|g| g.iter().collect()).collect();
    Ok(groups.join(" "))
}

/// `confirm_manually`: the typed text matches the fingerprint. Only U+0020 spaces are removed;
/// the rest must be 60 ASCII digits, compared in constant time with `expected_digits`.
///
/// `Ok(false)` wherever Python returns `False`; `Err(ERR_COMPARE_NON_ASCII)` where Python's
/// `hmac.compare_digest` raises `TypeError` (the typed text is valid and `expected_digits`
/// holds a non-ASCII character).
pub fn confirm_manually(expected_digits: &str, typed: &str) -> Result<bool, CryptoError> {
    let norm: String = typed.chars().filter(|&c| c != ' ').collect();
    // len(norm) counts code points; the ASCII check makes it equal to the byte length.
    if !norm.is_ascii() || norm.len() != DIGITS_LEN || !norm.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(false);
    }
    if !expected_digits.is_ascii() {
        return Err(CryptoError::SafetyNumber(ERR_COMPARE_NON_ASCII));
    }
    Ok(constant_time_eq(
        norm.as_bytes(),
        expected_digits.as_bytes(),
    ))
}

/// `hmac.compare_digest` on ASCII strings: false on a length mismatch, otherwise the time does
/// not depend on where the strings differ.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
