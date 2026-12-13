//! HKDF-SHA256 (RFC 5869) on the RustCrypto `hkdf` crate; byte-compatible with
//! `derive.hkdf_extract` / `derive.hkdf_expand` of the Python reference.

use crate::error::CryptoError;
use crate::secret::{Key32, SecretBytes};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroize;

/// SHA-256 output length; also the PRK length.
pub const HASH_LEN: usize = 32;
/// Largest HKDF-Expand output: 255 blocks.
pub const MAX_OKM_LEN: usize = 255 * HASH_LEN;

/// A pseudorandom key (HKDF-Extract output, or a chain key used as a PRK). Erased on drop.
#[derive(Debug)]
pub struct Prk(Key32);

impl Prk {
    /// Uses a 32-byte key as the PRK of HKDF-Expand (the epoch chain expands from CK and MK).
    pub fn from_key(key: &Key32) -> Self {
        Prk(SecretBytes::from_slice(key.expose_secret()).expect("32 bytes"))
    }

    pub fn expose_secret(&self) -> &[u8; HASH_LEN] {
        self.0.expose_secret()
    }

    /// HKDF-Expand(PRK, info_1 || info_2 || ..., out.len()). The info parts are concatenated
    /// without separators, exactly as the Python code concatenates `bytes`.
    pub fn expand_into(&self, info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        if out.is_empty() || out.len() > MAX_OKM_LEN {
            return Err(CryptoError::HkdfLength);
        }
        let hk = Hkdf::<Sha256>::from_prk(self.0.expose_secret())
            .map_err(|_| CryptoError::HkdfLength)?;
        hk.expand_multi_info(info, out)
            .map_err(|_| CryptoError::HkdfLength)
    }

    /// HKDF-Expand to a 32-byte key.
    pub fn expand_key(&self, info: &[&[u8]]) -> Key32 {
        let mut key = Key32::zero();
        // 32 is within 1..=MAX_OKM_LEN and the PRK is exactly HASH_LEN: cannot fail.
        self.expand_into(info, key.as_mut())
            .expect("HKDF-Expand of 32 bytes from a 32-byte PRK");
        key
    }
}

/// HKDF-Extract(salt, IKM). An empty salt is the RFC 5869 default (32 zero bytes), as in
/// `derive.hkdf_extract`.
pub fn extract(salt: &[u8], ikm: &[u8]) -> Prk {
    let salt = if salt.is_empty() { None } else { Some(salt) };
    let (mut prk, _hk) = Hkdf::<Sha256>::extract(salt, ikm);
    let out = SecretBytes::from_slice(&prk).expect("SHA-256 output is 32 bytes");
    prk.as_mut_slice().zeroize();
    Prk(out)
}

/// HKDF-SHA256 in one call: Expand(Extract(salt, IKM), info, out.len()).
pub fn hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    extract(salt, ikm).expand_into(&[info], out)
}
