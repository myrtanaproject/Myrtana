//! Errors of the crypto crate. Every text is a constant: no key, password, plaintext or other
//! input value is ever part of an error.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// An input has the wrong length or is empty; the payload names the input.
    BadInput(&'static str),
    /// HKDF-Expand: output length outside 1..=255*32.
    HkdfLength,
    /// AEAD: authentication failed (wrong key, nonce, AAD, or modified ciphertext).
    AeadOpen,
    /// AEAD: the plaintext is too long for ChaCha20-Poly1305.
    AeadSeal,
    /// Argon2id rejected the input (for example a password longer than 2^32-1 bytes).
    Argon2,
    /// Epoch chain: message index outside 1..=50.
    MsgIndex,
    /// Onion address parsing failed; the payload names the check.
    OnionAddress(&'static str),
    /// The password was rejected by `argon2id::normalize_password`; the payload names the check
    /// (the texts of `storage.normalize_password`). Never contains any part of the password.
    Password(&'static str),
    /// HPKE rejected a key (`hpke.HpkeError` of the Python reference); the payload is the Python
    /// text (`X25519 public key: 32 bytes`, `X25519 private key: 32 bytes`, `DH: invalid point`).
    Hpke(&'static str),
    /// BIP-39 rejected the input or the wordlist (`bip39.py` / `derive.mnemonic_to_master_seed`);
    /// the payload is the Python `ValueError` text. Never contains a word, the mnemonic or entropy.
    Bip39(&'static str),
    /// Safety Number rejected the input (`safety_number.py`); the payload is the Python text
    /// (`ValueError`, or the `TypeError` of `hmac.compare_digest`).
    SafetyNumber(&'static str),
    /// The password does not pass the node password policy (`password_policy.PasswordPolicyError`);
    /// the text is only `password_policy::REJECT_TEXT`.
    PasswordPolicy,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::BadInput(what) => write!(f, "invalid input: {what}"),
            CryptoError::HkdfLength => f.write_str("HKDF: invalid output length"),
            CryptoError::AeadOpen => f.write_str("AEAD: authentication failed"),
            CryptoError::AeadSeal => f.write_str("AEAD: plaintext too long"),
            CryptoError::Argon2 => f.write_str("Argon2id: input rejected"),
            CryptoError::MsgIndex => f.write_str("msg_index: 1..50"),
            CryptoError::OnionAddress(what) => write!(f, "address: {what}"),
            CryptoError::Password(what) => write!(f, "password: {what}"),
            CryptoError::Hpke(what) => f.write_str(what),
            CryptoError::Bip39(what) => f.write_str(what),
            CryptoError::SafetyNumber(what) => f.write_str(what),
            CryptoError::PasswordPolicy => f.write_str(crate::password_policy::REJECT_TEXT),
        }
    }
}

impl std::error::Error for CryptoError {}
