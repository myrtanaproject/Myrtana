//! Node password policy (`password_policy.py`).
//!
//! One rule: at least [`MIN_CHARS`] Unicode characters (code points) after NFC normalization.
//! There are no other requirements and one rejection text, [`REJECT_TEXT`]
//! (`CryptoError::PasswordPolicy`). The Python check of a non-`str` argument has no Rust
//! counterpart: the function takes `&str`.

use crate::error::CryptoError;
use unicode_normalization::UnicodeNormalization;

pub const MIN_CHARS: usize = 12;

/// `password_policy.REJECT_TEXT` (English only).
pub const REJECT_TEXT: &str = "The password must be at least 12 characters long.";

/// `password_policy.check_password`: `Err(CryptoError::PasswordPolicy)` if the password does
/// not pass the policy, `Ok(())` otherwise.
pub fn check_password(password: &str) -> Result<(), CryptoError> {
    // Counting stops at MIN_CHARS: the normalized characters are not stored anywhere.
    if password.nfc().take(MIN_CHARS).count() < MIN_CHARS {
        return Err(CryptoError::PasswordPolicy);
    }
    Ok(())
}
