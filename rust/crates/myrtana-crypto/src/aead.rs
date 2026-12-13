//! ChaCha20-Poly1305 (RFC 8439) on the RustCrypto `chacha20poly1305` crate. Output layout as in
//! `cryptography`'s `ChaCha20Poly1305.encrypt`: ciphertext || tag (16 B); the nonce is not
//! included.

use crate::error::CryptoError;
use crate::secret::Key32;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

fn cipher(key: &Key32) -> ChaCha20Poly1305 {
    // The cipher keeps its own copy of the key and erases it on drop (chacha20poly1305 0.10).
    ChaCha20Poly1305::new(Key::from_slice(key.expose_secret()))
}

/// Encrypts `plaintext`: returns ciphertext || tag.
pub fn seal(
    key: &Key32,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    cipher(key)
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadSeal)
}

/// Decrypts ciphertext || tag. The plaintext is returned in a buffer that is erased on drop.
/// The tag is checked before any plaintext is produced.
pub fn open(
    key: &Key32,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ciphertext_and_tag.len() < TAG_LEN {
        return Err(CryptoError::AeadOpen);
    }
    cipher(key)
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext_and_tag,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::AeadOpen)
}
