//! Argon2id KEK (RFC 9106) on the RustCrypto `argon2` crate, with the parameters of section 17.1
//! of the specification (`storage.ARGON2_*`): m = 65536 KiB (64 MiB), t = 3, p = 4,
//! version 0x13, salt 16 B, output 32 B.
//!
//! [`derive_kek`] is `storage.derive_kek`: Argon2id over `storage.normalize_password(password)`,
//! that is `argon2.low_level.hash_secret_raw(secret=UTF-8(NFC(password)), salt=salt,
//! time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, type=Type.ID, version=0x13)`.
//!
//! The password is taken only as `&str` and normalized inside [`derive_kek`] by
//! [`normalize_password`] (NFC, UTF-8, non-empty; section 13.7 item 6). Argon2id over raw bytes
//! is private to this module, so there is no way to derive a KEK that skips the normalization:
//! NFC-equivalent passwords (for example U+00E9 and U+0065 U+0301) always give the same KEK.
//! The two other checks of the Python function are enforced by the type: a `&str` is never
//! bytes ("password: expected a str, not bytes") and never holds an unpaired surrogate
//! ("password: cannot be encoded as UTF-8").
//!
//! The normalized bytes are held in an erased-on-drop buffer that never reallocates without
//! erasing the old copy; the internal buffers of the `unicode-normalization` iterator (a few
//! code points of the password at a time) are not erased (a residual risk, as with the
//! immutable `str` objects of the Python reference). The Argon2 working memory (64 MiB) is
//! allocated here and erased after hashing.

use crate::error::CryptoError;
use crate::secret::Key32;
use argon2::{Algorithm, Argon2, Block, Params, Version};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

pub const M_KIB: u32 = 65_536;
pub const T_COST: u32 = 3;
pub const P_LANES: u32 = 4;
/// Argon2 version 0x13 (1.3).
pub const VERSION: u32 = 0x13;
pub const SALT_LEN: usize = 16;
pub const KEK_LEN: usize = 32;

/// `storage.normalize_password`: password -> UTF-8(NFC(password)).
///
/// Errors: `CryptoError::Password("empty")` ("password: empty") if the string is empty after
/// normalization. The error never contains any part of the password.
pub fn normalize_password(password: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    // NFC grows a UTF-8 string at most 3x (UAX #15, expansion factors): reserving that means
    // the buffer is not reallocated; `push_secret` still erases the old copy if it ever is.
    let reserve = password.len().checked_mul(3).unwrap_or(password.len());
    let mut out = Zeroizing::new(Vec::with_capacity(reserve));
    let mut utf8 = [0u8; 4];
    for c in password.nfc() {
        push_secret(&mut out, c.encode_utf8(&mut utf8).as_bytes());
    }
    utf8.zeroize();
    if out.is_empty() {
        return Err(CryptoError::Password("empty"));
    }
    Ok(out)
}

/// Appends `bytes` to the secret buffer; on growth the old allocation is erased (dropped as
/// `Zeroizing`), never left behind by a plain `Vec` reallocation.
fn push_secret(buf: &mut Zeroizing<Vec<u8>>, bytes: &[u8]) {
    if buf.capacity() - buf.len() < bytes.len() {
        let want = buf
            .len()
            .saturating_add(bytes.len())
            .max(buf.capacity().saturating_mul(2));
        let mut grown = Zeroizing::new(Vec::with_capacity(want));
        grown.extend_from_slice(buf);
        *buf = grown;
    }
    buf.extend_from_slice(bytes);
}

/// KEK = Argon2id(UTF-8(NFC(password)), salt) with the fixed parameters above
/// (`storage.derive_kek`). Errors: those of [`normalize_password`]; `CryptoError::Argon2` if
/// Argon2id rejects the input (a normalized password longer than 2^32-1 bytes).
pub fn derive_kek(password: &str, salt: &[u8; SALT_LEN]) -> Result<Key32, CryptoError> {
    let secret = normalize_password(password)?;
    argon2id_kek(&secret, salt)
}

/// Argon2id over already normalized bytes. Private on purpose: the only way in is
/// [`derive_kek`], which normalizes first.
fn argon2id_kek(secret: &[u8], salt: &[u8; SALT_LEN]) -> Result<Key32, CryptoError> {
    let params =
        Params::new(M_KIB, T_COST, P_LANES, Some(KEK_LEN)).map_err(|_| CryptoError::Argon2)?;
    // Own working memory: `Argon2::hash_password_into` (argon2 0.5.3) drops its block vector
    // without erasing it; this one is zeroed on drop, on success and on error.
    let mut memory = Zeroizing::new(vec![Block::default(); params.block_count()]);
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Key32::zero();
    argon
        .hash_password_into_with_memory(secret, salt, kek.as_mut(), memory.as_mut_slice())
        .map_err(|_| CryptoError::Argon2)?;
    Ok(kek)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_constant_matches_the_crate() {
        assert_eq!(Version::V0x13 as u32, VERSION);
    }

    #[test]
    fn push_secret_grows_past_the_reservation() {
        let mut buf = Zeroizing::new(Vec::with_capacity(1));
        push_secret(&mut buf, b"ab");
        push_secret(&mut buf, b"cde");
        assert_eq!(buf.as_slice(), b"abcde");
    }
}
