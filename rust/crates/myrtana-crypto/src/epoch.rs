//! Epoch chain key derivation (`epoch.py`, section 17.3).
//!
//! ```text
//! CK_0    = HKDF-Extract(salt = epoch_id, IKM = epoch_root)
//! MK_i    = HKDF-Expand(CK_{i-1}, "myrtana-v2-msg-key" || BE16(i), 32)
//! CK_i    = HKDF-Expand(CK_{i-1}, "myrtana-v2-msg-chain-next" || BE16(i), 32)
//! nonce_i = HKDF-Expand(MK_i, "myrtana-v2-msg-nonce", 12)
//! ```
//!
//! Only the derivation is here; sealing / forward-skip opening (`epoch.seal`, `epoch.open_at`)
//! belong to the protocol stage and use [`crate::aead`] with these keys.

use crate::error::CryptoError;
use crate::hkdf::{self, Prk};
use crate::labels::{LABEL_CHAIN_NEXT, LABEL_MSG_KEY, LABEL_NONCE};
use crate::secret::Key32;

/// Largest message index of an epoch (12.1).
pub const MAX_MSG_INDEX: u16 = 50;
pub const EPOCH_ID_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;

fn check_index(i: u16) -> Result<[u8; 2], CryptoError> {
    if !(1..=MAX_MSG_INDEX).contains(&i) {
        return Err(CryptoError::MsgIndex);
    }
    Ok(i.to_be_bytes())
}

/// `epoch.chain_init`: CK_0.
pub fn chain_init(epoch_id: &[u8; EPOCH_ID_LEN], epoch_root: &Key32) -> Key32 {
    let prk = hkdf::extract(epoch_id, epoch_root.expose_secret());
    Key32::from_slice(prk.expose_secret()).expect("32 bytes")
}

/// `epoch.chain_next`: CK_i from CK_{i-1}; i in 1..=50.
pub fn chain_next(ck_prev: &Key32, i: u16) -> Result<Key32, CryptoError> {
    let be = check_index(i)?;
    Ok(Prk::from_key(ck_prev).expand_key(&[LABEL_CHAIN_NEXT, &be]))
}

/// `epoch.message_key`: MK_i from CK_{i-1}; i in 1..=50.
pub fn message_key(ck_prev: &Key32, i: u16) -> Result<Key32, CryptoError> {
    let be = check_index(i)?;
    Ok(Prk::from_key(ck_prev).expand_key(&[LABEL_MSG_KEY, &be]))
}

/// `epoch.message_nonce`: nonce_i from MK_i (12 B; derived from the key, not secret by itself).
pub fn message_nonce(mk: &Key32) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    Prk::from_key(mk)
        .expand_into(&[LABEL_NONCE], &mut nonce)
        .expect("HKDF-Expand of 12 bytes");
    nonce
}
