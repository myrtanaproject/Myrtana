//! PBKDF2-HMAC-SHA512 (RFC 8018, section 5.2) = Python `hashlib.pbkdf2_hmac("sha512", ...)`.
//!
//! Used by `bip39::mnemonic_to_master_seed` (2048 iterations, 64 bytes) and
//! `safety_number::safety_number_digits` (5200 iterations, 60 bytes). Checked against the
//! official BIP-39 vectors (`vectors\bip39_vectors.json`) and the OpenSSL-computed Safety Number
//! strings (`vectors\vectors-safety-number.md`).
//!
//! The intermediate blocks are erased; the keyed HMAC state (`Hmac<Sha512>`, the padded
//! password) of the `hmac` 0.12 crate is not erased on drop (a residual risk, as with the
//! intermediate `bytes` of the Python reference).

use hmac::{Hmac, Mac};
use sha2::Sha512;
use zeroize::Zeroize;

const H_LEN: usize = 64;

/// Fills `out` with PBKDF2-HMAC-SHA512(password, salt, iterations). `iterations` >= 1.
pub(crate) fn pbkdf2_hmac_sha512(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    assert!(iterations >= 1, "PBKDF2: iterations >= 1");
    let prf = Hmac::<Sha512>::new_from_slice(password).expect("HMAC takes a key of any length");
    for (i, chunk) in out.chunks_mut(H_LEN).enumerate() {
        let block_index = u32::try_from(i + 1).expect("PBKDF2: block index fits in u32");
        let mut mac = prf.clone();
        mac.update(salt);
        mac.update(&block_index.to_be_bytes());
        let mut u = [0u8; H_LEN];
        u.copy_from_slice(&mac.finalize().into_bytes());
        let mut t = u;
        for _ in 1..iterations {
            let mut mac = prf.clone();
            mac.update(&u);
            u.copy_from_slice(&mac.finalize().into_bytes());
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= b;
            }
        }
        chunk.copy_from_slice(&t[..chunk.len()]);
        u.zeroize();
        t.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6070-style check for SHA-512 (the widely published value for
    /// P = "password", S = "salt", c = 1, dkLen = 64).
    #[test]
    fn one_iteration() {
        let mut out = [0u8; 64];
        pbkdf2_hmac_sha512(b"password", b"salt", 1, &mut out);
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252\
             c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce"
        );
    }
}
