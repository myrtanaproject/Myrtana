//! Identity and onion key derivation from the master seed (`derive.py`, section 13).
//!
//! ```text
//! PRK        = HKDF-Extract(salt = "myrtana-v2-mnemonic-root", IKM = master_seed)
//! ik_seed    = HKDF-Expand(PRK, "myrtana-v2-identity-key-v1", 32)
//! onion_seed = HKDF-Expand(PRK, "myrtana-v2-tor-onion-v3-v1", 32)
//! ```
//!
//! ED25519-V3 (Tor): h = SHA-512(onion_seed) with the RFC 8032 clamping of h[0..32].
//! The address: base32(PUBKEY || CHECKSUM[0..2] || 0x03) + ".onion",
//! CHECKSUM = SHA3-256(".onion checksum" || PUBKEY || 0x03).
//!
//! Not ported here: `mnemonic_to_master_seed` (BIP-39). The public keys `ik_public` /
//! `onion_public` from the seeds (`ed25519_lib.public_from_seed`) are computed by
//! `crate::ed25519::public_from_seed` and checked in the tests of stage 3.6
//! (`tests\ed25519_keys.rs`, `tests\ed25519_strict.rs`).

use crate::error::CryptoError;
use crate::hkdf;
use crate::labels::{INFO_IDENTITY_KEY, INFO_TOR_ONION, ONION_CHECKSUM_PREFIX, SALT_MNEMONIC_ROOT};
use crate::secret::{Key32, SecretBytes};
use sha2::{Digest, Sha512};
use sha3::Sha3_256;
use std::fmt;
use zeroize::Zeroize;

pub const ONION_VERSION: u8 = 0x03;
pub const ONION_SUFFIX: &str = ".onion";
/// 56 base32 characters + ".onion".
pub const ONION_ADDRESS_LEN: usize = 62;

/// The two seeds derived from the master seed. Both are erased on drop.
pub struct Seeds {
    pub ik_seed: Key32,
    pub onion_seed: Key32,
}

impl fmt::Debug for Seeds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Seeds(redacted)")
    }
}

/// `derive.derive_seeds`: (ik_seed, onion_seed). The master seed must be non-empty.
pub fn derive_seeds(master_seed: &[u8]) -> Result<Seeds, CryptoError> {
    if master_seed.is_empty() {
        return Err(CryptoError::BadInput("master seed: non-empty bytes"));
    }
    let prk = hkdf::extract(SALT_MNEMONIC_ROOT, master_seed);
    Ok(Seeds {
        ik_seed: prk.expand_key(&[INFO_IDENTITY_KEY]),
        onion_seed: prk.expand_key(&[INFO_TOR_ONION]),
    })
}

/// `derive.onion_expanded_secret` (= `ed25519_strict.expand_seed`): the 64-byte ED25519-V3
/// secret key, SHA-512(seed) with h[0] &= 248, h[31] &= 127, h[31] |= 64.
pub fn onion_expanded_secret(onion_seed: &Key32) -> SecretBytes<64> {
    let mut hasher = Sha512::new();
    hasher.update(onion_seed.expose_secret());
    let mut h = hasher.finalize();
    let mut out = SecretBytes::<64>::from_slice(&h).expect("SHA-512 output is 64 bytes");
    h.as_mut_slice().zeroize();
    let e = out.as_mut();
    e[0] &= 248;
    e[31] &= 127;
    e[31] |= 64;
    out
}

/// `derive.onion_checksum`: SHA3-256(".onion checksum" || PUBKEY || 0x03)[0..2].
pub fn onion_checksum(pubkey: &[u8; 32]) -> [u8; 2] {
    let mut h = Sha3_256::new();
    h.update(ONION_CHECKSUM_PREFIX);
    h.update(pubkey);
    h.update([ONION_VERSION]);
    let d = h.finalize();
    [d[0], d[1]]
}

const B32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// `derive.onion_address`: 56 lowercase base32 characters (no padding) + ".onion".
pub fn onion_address(pubkey: &[u8; 32]) -> String {
    let mut raw = [0u8; 35];
    raw[..32].copy_from_slice(pubkey);
    raw[32..34].copy_from_slice(&onion_checksum(pubkey));
    raw[34] = ONION_VERSION;
    let mut out = String::with_capacity(ONION_ADDRESS_LEN);
    // 35 bytes = 280 bits = exactly 56 groups of 5 bits: no padding, no leftover bits.
    for chunk in raw.chunks(5) {
        let mut acc = 0u64;
        for &b in chunk {
            acc = (acc << 8) | u64::from(b);
        }
        for i in (0..8).rev() {
            out.push(char::from(B32_ALPHABET[((acc >> (5 * i)) & 31) as usize]));
        }
    }
    out.push_str(ONION_SUFFIX);
    out
}

/// `derive.onion_pubkey_from_address`: parses only the canonical form (lowercase, 56
/// characters, ".onion"), checks the version byte and the checksum.
pub fn onion_pubkey_from_address(address: &str) -> Result<[u8; 32], CryptoError> {
    let body = address
        .strip_suffix(ONION_SUFFIX)
        .ok_or(CryptoError::OnionAddress("no .onion suffix"))?;
    let bad_body = CryptoError::OnionAddress("expected 56 lowercase base32 characters");
    if body.len() != 56 {
        return Err(bad_body);
    }
    let mut raw = [0u8; 35];
    for (n, chunk) in body.as_bytes().chunks(8).enumerate() {
        let mut acc = 0u64;
        for &c in chunk {
            let v = B32_ALPHABET.iter().position(|&a| a == c).ok_or(bad_body)?;
            acc = (acc << 5) | v as u64;
        }
        for i in 0..5 {
            raw[n * 5 + i] = (acc >> (8 * (4 - i))) as u8;
        }
    }
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&raw[..32]);
    if raw[34] != ONION_VERSION {
        return Err(CryptoError::OnionAddress("version is not 0x03"));
    }
    // The checksum is public data: a plain comparison is enough.
    if raw[32..34] != onion_checksum(&pubkey) {
        return Err(CryptoError::OnionAddress("checksum"));
    }
    Ok(pubkey)
}
