//! Epoch messages (`epoch.py` of format 2, section 17.3): `seal` and forward-skip `open_at`.
//!
//! ```text
//! epoch_root = HPKE export("myrtana-v2-epoch-root", 32)
//! CK_0       = HKDF-Extract(salt = epoch_id, IKM = epoch_root)
//! MK_i       = HKDF-Expand(CK_{i-1}, "myrtana-v2-msg-key" || BE16(i), 32)
//! CK_i       = HKDF-Expand(CK_{i-1}, "myrtana-v2-msg-chain-next" || BE16(i), 32)
//! nonce_i    = HKDF-Expand(MK_i, "myrtana-v2-msg-nonce", 12)
//! body       = ChaCha20-Poly1305.Seal(MK_i, nonce_i, aad = header[0..76], plaintext)
//! ```
//!
//! The derivations are `myrtana_crypto::epoch` (re-exported here), the AEAD is
//! `myrtana_crypto::aead`, the export of the root is `myrtana_crypto::hpke::Context::export`.
//! Stateless: values in, values out. Every CK / MK is a [`Key32`] (erased on drop), including the
//! intermediate CK of a forward-skip and on every error path; the plaintext of `open_at` is in a
//! buffer erased on drop.

use std::fmt;

use myrtana_crypto::hpke::Context;
use myrtana_crypto::labels::{EPOCH_INIT_INFO, LABEL_EPOCH_ROOT};
use myrtana_crypto::{CryptoError, Key32, aead};
use zeroize::Zeroizing;

pub use myrtana_crypto::epoch::{
    EPOCH_ID_LEN, MAX_MSG_INDEX, NONCE_LEN, chain_init, chain_next, message_key, message_nonce,
};

/// `epoch.MAX_SKIP_STEPS` (17.3): no more than 49 intermediate chain steps.
pub const MAX_SKIP_STEPS: u16 = 49;
/// `epoch.CK_LEN`, `epoch.MK_LEN`.
pub const CK_LEN: usize = 32;
pub const MK_LEN: usize = 32;
/// `epoch.TAG_LEN`.
pub const TAG_LEN: usize = aead::TAG_LEN;
/// `wire` KEY_ID length in the IS_EPOCH_INIT payload.
pub const KEY_ID_LEN: usize = 4;
/// IK length (Ed25519 public key).
pub const IK_LEN: usize = 32;

/// `epoch.py:57-58` (`_check_index`).
pub const ERR_MSG_INDEX: &str = "msg_index: 1..50";
/// `epoch.py:115-116` (`open_at`).
pub const ERR_LAST_INDEX: &str = "last_msg_index: 0 <= last < j";
/// `epoch.py:117-118` (`open_at`).
pub const ERR_SKIP: &str = "forward-skip: more than 49 intermediate steps";
/// `epoch.py:119-120` (`open_at`, `AeadError`).
pub const ERR_AEAD_SHORT: &str = "AEAD: body shorter than MAC";
/// `epoch.py:135-136` (`open_at`, `AeadError`).
pub const ERR_AEAD_OPEN: &str = "AEAD: message does not open";
/// No Python counterpart (Python `ChaCha20Poly1305.encrypt` has no limit at this place): the text
/// of `myrtana_crypto::CryptoError::AeadSeal`.
pub const ERR_AEAD_SEAL: &str = "AEAD: plaintext too long";

/// `epoch.EpochError` (input violation) and `epoch.AeadError` (the message does not open).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochError {
    /// `EpochError(text)`: index outside 1..50, `last` not below `j`, too many skip steps.
    Input(&'static str),
    /// `AeadError(text)`: body shorter than the tag, or the tag does not match.
    Aead(&'static str),
    /// The plaintext is too long for ChaCha20-Poly1305 (no Python counterpart).
    Seal,
    /// The HPKE export of the epoch root failed (`hpke.HpkeError`; not reachable for L = 32).
    Hpke(CryptoError),
}

impl fmt::Display for EpochError {
    /// The text, verbatim as in `epoch.py` (`Hpke`: the text of `myrtana_crypto`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EpochError::Input(t) | EpochError::Aead(t) => f.write_str(t),
            EpochError::Seal => f.write_str(ERR_AEAD_SEAL),
            EpochError::Hpke(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for EpochError {}

fn map_index(e: CryptoError) -> EpochError {
    match e {
        CryptoError::MsgIndex => EpochError::Input(ERR_MSG_INDEX),
        other => EpochError::Hpke(other),
    }
}

/// `epoch.py:56-58` (`_check_index`).
fn check_index(i: u16) -> Result<(), EpochError> {
    if !(1..=MAX_MSG_INDEX).contains(&i) {
        return Err(EpochError::Input(ERR_MSG_INDEX));
    }
    Ok(())
}

/// `epoch_send.py:267` / `protocol_a.py` (receive_envelope): the HPKE `info` of an epoch,
/// `"myrtana-v2-epoch-init" || IK_S || IK_R || epoch_id || KEY_ID`.
pub fn epoch_init_info(
    ik_s: &[u8; IK_LEN],
    ik_r: &[u8; IK_LEN],
    epoch_id: &[u8; EPOCH_ID_LEN],
    key_id: &[u8; KEY_ID_LEN],
) -> Vec<u8> {
    let mut v = Vec::with_capacity(EPOCH_INIT_INFO.len() + 2 * IK_LEN + EPOCH_ID_LEN + KEY_ID_LEN);
    v.extend_from_slice(EPOCH_INIT_INFO);
    v.extend_from_slice(ik_s);
    v.extend_from_slice(ik_r);
    v.extend_from_slice(epoch_id);
    v.extend_from_slice(key_id);
    v
}

/// `ctx.export(epoch.LABEL_EPOCH_ROOT, 32)` (`epoch_send.py:270`): the epoch root.
pub fn epoch_root(ctx: &Context) -> Result<Key32, EpochError> {
    let out = ctx
        .export(LABEL_EPOCH_ROOT, CK_LEN)
        .map_err(EpochError::Hpke)?;
    Key32::from_slice(&out).ok_or(EpochError::Hpke(CryptoError::HkdfLength))
}

/// `epoch.seal` (`epoch.py:90-100`): encryption of message `i` from CK_{i-1}; returns
/// ciphertext || MAC (16). MK_i is erased on return.
pub fn seal(ck_prev: &Key32, i: u16, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, EpochError> {
    check_index(i)?;
    let mk = message_key(ck_prev, i).map_err(map_index)?;
    let nonce = Zeroizing::new(message_nonce(&mk));
    aead::seal(&mk, &nonce, aad, plaintext).map_err(|_| EpochError::Seal)
}

/// `epoch.open_at` (`epoch.py:103-145`): forward-skip, open message `j` with the state
/// (CK_last, `last`), `last < j`. Returns (plaintext, CK_j). Intermediate keys are not stored; on
/// an error the caller does not change its state. `ck_last` is not touched.
pub fn open_at(
    ck_last: &Key32,
    last: u16,
    j: u16,
    aad: &[u8],
    body: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, Key32), EpochError> {
    check_index(j)?;
    if last >= j {
        return Err(EpochError::Input(ERR_LAST_INDEX));
    }
    if j - last - 1 > MAX_SKIP_STEPS {
        return Err(EpochError::Input(ERR_SKIP));
    }
    if body.len() < TAG_LEN {
        return Err(EpochError::Aead(ERR_AEAD_SHORT));
    }
    // The working copy of CK_last; each intermediate CK_{i-1} is dropped (erased) once CK_i exists.
    let mut cur =
        Key32::from_slice(ck_last.expose_secret()).ok_or(EpochError::Input(ERR_LAST_INDEX))?;
    for i in (last + 1)..j {
        cur = chain_next(&cur, i).map_err(map_index)?;
    }
    let mk = message_key(&cur, j).map_err(map_index)?;
    let nonce = Zeroizing::new(message_nonce(&mk));
    let plaintext =
        aead::open(&mk, &nonce, aad, body).map_err(|_| EpochError::Aead(ERR_AEAD_OPEN))?;
    let ck_j = chain_next(&cur, j).map_err(map_index)?;
    Ok((plaintext, ck_j))
}
