//! Stage 4.2: the row MACs, state MACs, `meta_mac` and the blob wrappers of `keys.sqlite` format 2
//! (`docs/keystore-format-v2.md`, sections 2.1-2.4; `storage.py` revision `b5dd3b9865a96a2a`).
//!
//! Only computations: no SQLite, no files. Every byte layout below is the one of the named
//! `storage.py` function; the labels are the constants of `myrtana_crypto::labels` (checked
//! against `key-domains.md` by `myrtana-crypto/tests/labels.rs`). The key derivations are those of
//! `myrtana_crypto::keystore` (not duplicated here).
//!
//! - Keys: [`StatusMacKey`] (`status-mac-v1`, the six tables `prekeys`, `alice_pool`,
//!   `epoch_keys`, `send_queue`, `contacts`, `messages`), [`MetaMacKey`] (`meta-mac-v1`),
//!   [`IntegrityMacKey`] (`integrity-mac-v2`, `pending_hard_reset`). Separate types, so a MAC
//!   cannot be computed under the key of another domain.
//! - All MACs are HMAC-SHA256 (32 B). The HMAC body is fed in parts; HMAC of the parts is HMAC of
//!   their concatenation, as `storage.py` builds it.
//! - Comparison of a stored MAC: [`mac_eq`] (constant time, `subtle`).
//! - Wrappers and AADs: [`prekey_wrapper`] / [`prekey_aad`], [`alice_pool_wrapper`] /
//!   [`alice_pool_aad`] (the same key and AAD as the prekeys, see the note there),
//!   [`epoch_wrapper`] / [`epoch_aad`], [`send_queue_wrapper`] / [`send_queue_aad`].
//!
//! The input checks are those of `storage.py` (`ValueError` there, [`MacInputError`] here, the same
//! text, the same order). Integers are SQLite `INTEGER` (`i64`); "0..2^63-1" is `>= 0`.
//!
//! Visibility: `pub` (module `myrtana_store::mac`), because the vector tests
//! (`tests/mac_wrap.rs`) are integration tests and see only the public API.

use std::fmt;

use hmac::{Hmac, Mac};
use myrtana_crypto::Key32;
use myrtana_crypto::argon2id;
use myrtana_crypto::keystore;
use myrtana_crypto::labels::{
    AAD_PREFIX, ALICE_ROW_MAC_PREFIX, ALICE_STATE_MAC_PREFIX, CONTACTS_ROW_MAC_PREFIX,
    CONTACTS_STATE_MAC_PREFIX, EPOCH_ROW_MAC_PREFIX, EPOCH_STATE_MAC_PREFIX, INTEGRITY_ROW_PREFIX,
    INTEGRITY_STATE_PREFIX, MESSAGES_ROW_MAC_PREFIX, META_MAC_PREFIX, PHR_TAG, ROW_MAC_PREFIX,
    SEND_QUEUE_ROW_MAC_PREFIX, SEND_QUEUE_STATE_MAC_PREFIX, STATE_MAC_PREFIX,
};
use sha2::Sha256;
use subtle::ConstantTimeEq;

pub use myrtana_crypto::keystore::{epoch_wrapper, prekey_wrapper, send_queue_wrapper};

type HmacSha256 = Hmac<Sha256>;

/// Length of every MAC of the store (`storage.MAC_LEN`).
pub const MAC_LEN: usize = 32;
/// `storage.CONTACT_ID_LEN`: the IK of a contact.
pub const CONTACT_ID_LEN: usize = 32;
/// `storage.KEY_ID_LEN`.
pub const KEY_ID_LEN: usize = 4;
/// `storage.MSG_ID_LEN`.
pub const MSG_ID_LEN: usize = 16;
/// epoch_id of `epoch_keys` (16 B).
pub const EPOCH_ID_LEN: usize = 16;
/// `storage.NONCE_LEN`: the AEAD nonce.
pub const NONCE_LEN: usize = 12;
/// `storage.EPOCH_CK_BLOB_LEN`: CK (32) + tag (16).
pub const EPOCH_CK_BLOB_LEN: usize = 48;
/// `storage.BLOB_AAD_VERSION`: the version byte inside the AAD of the prekey, pool and queue
/// blobs; unchanged by format 2.
pub const BLOB_AAD_VERSION: u8 = 1;
/// `storage.INTEGRITY_FORMAT_VERSION`: the version byte of the integrity layer (row/state MACs of
/// `pending_hard_reset`).
pub const INTEGRITY_FORMAT_VERSION: u8 = 2;
/// `storage.SQ_BLOB_MIN_LEN`: nonce (12) + tag (16).
pub const SQ_BLOB_MIN_LEN: usize = 28;
/// `storage.CONTACT_INDEX_LEN`.
pub const CONTACT_INDEX_LEN: usize = 32;
/// `storage.CONTACT_ONION_CT_LEN`: nonce (12) + address (62) + tag (16).
pub const CONTACT_ONION_CT_LEN: usize = 90;
/// `storage.CONTACT_NAME_CT_MIN` / `CONTACT_NAME_CT_MAX`.
pub const CONTACT_NAME_CT_MIN: usize = 29;
pub const CONTACT_NAME_CT_MAX: usize = 284;
/// `storage.MESSAGE_BODY_MIN` / `MESSAGE_BODY_MAX`.
pub const MESSAGE_BODY_MIN: usize = 29;
pub const MESSAGE_BODY_MAX: usize = 4124;
/// `storage.PHR_NONCE_A_LEN`.
pub const PHR_NONCE_A_LEN: usize = 32;
/// `storage.PHR_REQUEST_LENS`: REQ_BUNDLE (171) or RES_CONTACT (3731).
pub const PHR_REQUEST_LENS: [usize; 2] = [171, 3731];
/// `storage.AAD_PREFIX` (24) ‖ version (1) ‖ Key_ID (4).
pub const PREKEY_AAD_LEN: usize = 29;
/// `storage.AAD_PREFIX` (24) ‖ version (1) ‖ msg_id (16).
pub const SEND_QUEUE_AAD_LEN: usize = 41;
/// contact (32) ‖ epoch_id (16) ‖ BE16 ‖ BE64 ‖ BE64.
pub const EPOCH_AAD_LEN: usize = 66;

// ------------------------------------------------------------------------------------ errors

/// An input that `storage.py` refuses with `ValueError` before computing a MAC or an AAD. The text
/// is the Python text, a constant: no input value is part of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacInputError(&'static str);

impl MacInputError {
    /// An error with the constant Python text (task 217v: the AAD checks of [`crate::wrap`]).
    pub(crate) const fn new(text: &'static str) -> Self {
        Self(text)
    }

    /// The Python `ValueError` text.
    pub fn text(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for MacInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for MacInputError {}

/// `storage._sql_int(value, 0)`.
fn non_negative(value: i64, text: &'static str) -> Result<(), MacInputError> {
    if value >= 0 {
        Ok(())
    } else {
        Err(MacInputError(text))
    }
}

/// `storage._sql_int(ver, 1)`.
fn check_ver(ver: i64) -> Result<(), MacInputError> {
    if ver >= 1 {
        Ok(())
    } else {
        Err(MacInputError("ver: an integer 1..2^63-1"))
    }
}

/// A value already checked to be `>= 0`, as 8 bytes BE (`int.to_bytes(8, "big")`).
fn be64(value: i64) -> [u8; 8] {
    value.to_be_bytes()
}

/// The 9-byte mark of `storage.row_mac`: `00` ‖ 8 zero bytes for `None`, else `01` ‖ BE64.
fn mark9(value: Option<i64>) -> [u8; 9] {
    let mut out = [0u8; 9];
    if let Some(v) = value {
        out[0] = 1;
        out[1..].copy_from_slice(&be64(v));
    }
    out
}

// -------------------------------------------------------------------------------------- keys

/// STATUS_MAC_KEY = HKDF-Expand(PRK_mac, `"status-mac-v1"`, 32), PRK_mac =
/// HKDF-Extract(`"myrtana-v2-keystore-mac-v1"`, KEK) (`storage.derive_mac_keys`, `:813-818`).
/// The row and state MACs of `prekeys`, `alice_pool`, `epoch_keys`, `send_queue`, `contacts`,
/// `messages`. Erased on drop.
#[derive(Debug)]
pub struct StatusMacKey(Key32);

/// META_MAC_KEY = HKDF-Expand(PRK_mac, `"meta-mac-v1"`, 32) (`storage.derive_mac_keys`). Only
/// [`meta_mac`]. Erased on drop.
#[derive(Debug)]
pub struct MetaMacKey(Key32);

/// INTEGRITY_MAC_KEY = HKDF-Expand(PRK_mac, `"integrity-mac-v2"`, 32)
/// (`storage.derive_integrity_mac_key`, `:959-963`). Only `pending_hard_reset`. Erased on drop.
#[derive(Debug)]
pub struct IntegrityMacKey(Key32);

impl StatusMacKey {
    /// Derives the key from the KEK (`myrtana_crypto::keystore::mac_keys`).
    pub fn derive(kek: &Key32) -> Self {
        Self(keystore::mac_keys(kek).status)
    }

    /// The raw key (for the vector tests). Must not be copied into a buffer that is not erased.
    pub fn expose_secret(&self) -> &[u8; 32] {
        self.0.expose_secret()
    }
}

impl MetaMacKey {
    /// Derives the key from the KEK (`myrtana_crypto::keystore::mac_keys`).
    pub fn derive(kek: &Key32) -> Self {
        Self(keystore::mac_keys(kek).meta)
    }

    /// The raw key (for the vector tests). Must not be copied into a buffer that is not erased.
    pub fn expose_secret(&self) -> &[u8; 32] {
        self.0.expose_secret()
    }
}

impl IntegrityMacKey {
    /// Derives the key from the KEK (`myrtana_crypto::keystore::integrity_mac_key`).
    pub fn derive(kek: &Key32) -> Self {
        Self(keystore::integrity_mac_key(kek))
    }

    /// The raw key (for the vector tests). Must not be copied into a buffer that is not erased.
    pub fn expose_secret(&self) -> &[u8; 32] {
        self.0.expose_secret()
    }
}

fn hmac_parts(key: &Key32, parts: &[&[u8]]) -> [u8; MAC_LEN] {
    let mut h = HmacSha256::new_from_slice(key.expose_secret()).expect("HMAC accepts any key");
    for p in parts {
        h.update(p);
    }
    h.finalize().into_bytes().into()
}

/// Compares a stored MAC with a computed one in constant time (`subtle::ConstantTimeEq`; the
/// Python reference uses `hmac.compare_digest`). A stored value of another length is not equal
/// (the length itself is not secret: the column is `CHECK (length(row_mac) = 32)`).
pub fn mac_eq(stored: &[u8], computed: &[u8; MAC_LEN]) -> bool {
    stored.ct_eq(computed.as_slice()).into()
}

// ---------------------------------------------------------------------------------- statuses

/// `prekeys.status` (`storage.STATUSES`); in `row_mac` as ASCII.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrekeyStatus {
    Active,
    Deprecated,
    Used,
}

impl PrekeyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Deprecated => "DEPRECATED",
            Self::Used => "USED",
        }
    }
}

/// `alice_pool.status` (`storage.ALICE_STATUSES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlicePoolStatus {
    Available,
    Used,
    Deprecated,
}

impl AlicePoolStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Available => "AVAILABLE",
            Self::Used => "USED",
            Self::Deprecated => "DEPRECATED",
        }
    }
}

/// `send_queue.status` (`storage.SQ_STATUSES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendQueueStatus {
    WaitingKeys,
    Expired,
}

impl SendQueueStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WaitingKeys => "WAITING_KEYS",
            Self::Expired => "EXPIRED",
        }
    }
}

/// `messages.direction` (`storage.MSG_DIRECTIONS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageDirection {
    In,
    Out,
}

impl MessageDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::In => "IN",
            Self::Out => "OUT",
        }
    }
}

/// `messages.status` (`storage.MSG_STATUSES`): IN — RECEIVED; OUT — SENT or DELIVERED.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageStatus {
    Received,
    Sent,
    Delivered,
}

impl MessageStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Received => "RECEIVED",
            Self::Sent => "SENT",
            Self::Delivered => "DELIVERED",
        }
    }
}

// ------------------------------------------------------------------------------- state MACs

/// `storage.state_mac`: HMAC-SHA256(STATUS_MAC_KEY, prefix ‖ BE64(n) ‖ row_mac_1 ‖ … ‖ row_mac_n).
/// The row MACs are taken in the given order (the caller's `ORDER BY`).
fn state_mac(key: &StatusMacKey, prefix: &[u8], row_macs: &[[u8; MAC_LEN]]) -> [u8; MAC_LEN] {
    let mut h = HmacSha256::new_from_slice(key.0.expose_secret()).expect("HMAC accepts any key");
    h.update(prefix);
    h.update(&(row_macs.len() as u64).to_be_bytes());
    for m in row_macs {
        h.update(m);
    }
    h.finalize().into_bytes().into()
}

/// `meta.prekeys_state_mac` (`storage.state_mac`, `:853-867`), prefix
/// `"myrtana-v2-keystore-prekeys-state"`; `row_macs` in the order `ORDER BY contact_id, key_id`.
pub fn prekeys_state_mac(key: &StatusMacKey, row_macs: &[[u8; MAC_LEN]]) -> [u8; MAC_LEN] {
    state_mac(key, STATE_MAC_PREFIX, row_macs)
}

/// `meta.alice_pool_state_mac` (`storage.alice_state_mac`, `:942-945`), prefix
/// `"myrtana-v2-alice-pool-state"`; order `contact_id, key_id`.
pub fn alice_pool_state_mac(key: &StatusMacKey, row_macs: &[[u8; MAC_LEN]]) -> [u8; MAC_LEN] {
    state_mac(key, ALICE_STATE_MAC_PREFIX, row_macs)
}

/// `meta.epoch_keys_state_mac` (`storage.epoch_state_mac`, `:908-911`), prefix
/// `"myrtana-v2-epoch-state"`; order `contact_id, epoch_id`.
pub fn epoch_keys_state_mac(key: &StatusMacKey, row_macs: &[[u8; MAC_LEN]]) -> [u8; MAC_LEN] {
    state_mac(key, EPOCH_STATE_MAC_PREFIX, row_macs)
}

/// `meta.send_queue_state_mac` (`storage.send_queue_state_mac`, `:1093-1098`), prefix
/// `"myrtana-v2-send-queue-state"`; order `contact_id, msg_id`.
pub fn send_queue_state_mac(key: &StatusMacKey, row_macs: &[[u8; MAC_LEN]]) -> [u8; MAC_LEN] {
    state_mac(key, SEND_QUEUE_STATE_MAC_PREFIX, row_macs)
}

/// `meta.contacts_state_mac` (`storage.contacts_state_mac`, `:1270-1274`), prefix
/// `"myrtana-v2-contacts-state"`; order `ik`.
pub fn contacts_state_mac(key: &StatusMacKey, row_macs: &[[u8; MAC_LEN]]) -> [u8; MAC_LEN] {
    state_mac(key, CONTACTS_STATE_MAC_PREFIX, row_macs)
}

// --------------------------------------------------------------------------------- row MACs

/// `prekeys.row_mac` (`storage.row_mac`, `:825-850`):
/// HMAC(STATUS, `"myrtana-v2-keystore-row"` ‖ contact (32) ‖ Key_ID (4) ‖ ASCII(status)
/// ‖ dep (9) ‖ BE64(ver) ‖ used (9)); dep/used = `00`+8×`00` for `None`, else `01` ‖ BE64.
///
/// As in Python, the rule "USED ⇔ used_at_ms" is not checked here (it is a row check of the
/// reader, `_prekey_row_ok`).
pub fn prekey_row_mac(
    key: &StatusMacKey,
    contact_id: &[u8; CONTACT_ID_LEN],
    key_id: &[u8; KEY_ID_LEN],
    status: PrekeyStatus,
    deprecated_at_ms: Option<i64>,
    ver: i64,
    used_at_ms: Option<i64>,
) -> Result<[u8; MAC_LEN], MacInputError> {
    if let Some(v) = deprecated_at_ms {
        non_negative(v, "deprecated_at_ms: None or an integer 0..2^63-1")?;
    }
    if let Some(v) = used_at_ms {
        non_negative(v, "used_at_ms: None or an integer 0..2^63-1")?;
    }
    check_ver(ver)?;
    Ok(hmac_parts(
        &key.0,
        &[
            ROW_MAC_PREFIX,
            contact_id,
            key_id,
            status.as_str().as_bytes(),
            &mark9(deprecated_at_ms),
            &be64(ver),
            &mark9(used_at_ms),
        ],
    ))
}

/// `alice_pool.row_mac` (`storage.alice_row_mac`, `:914-939`):
/// HMAC(STATUS, `"myrtana-v2-alice-pool-row"` ‖ contact (32) ‖ Key_ID (4) ‖ ASCII(status)
/// ‖ BE64(ver) ‖ BE64(received_at_ms) ‖ mark (9)); mark = `01` ‖ BE64(deprecated_at_ms) for
/// DEPRECATED, else 9 zero bytes. "DEPRECATED ⇔ deprecated_at_ms" is checked here, as in Python.
pub fn alice_pool_row_mac(
    key: &StatusMacKey,
    contact_id: &[u8; CONTACT_ID_LEN],
    key_id: &[u8; KEY_ID_LEN],
    status: AlicePoolStatus,
    ver: i64,
    received_at_ms: i64,
    deprecated_at_ms: Option<i64>,
) -> Result<[u8; MAC_LEN], MacInputError> {
    check_ver(ver)?;
    non_negative(received_at_ms, "received_at_ms: an integer 0..2^63-1")?;
    match (status, deprecated_at_ms) {
        (AlicePoolStatus::Deprecated, None) => {
            return Err(MacInputError(
                "DEPRECATED in the pool requires deprecated_at_ms",
            ));
        }
        (AlicePoolStatus::Deprecated, Some(v)) => {
            non_negative(v, "deprecated_at_ms: an integer 0..2^63-1")?;
        }
        (_, Some(_)) => {
            return Err(MacInputError("deprecated_at_ms is set only for DEPRECATED"));
        }
        (_, None) => {}
    }
    Ok(hmac_parts(
        &key.0,
        &[
            ALICE_ROW_MAC_PREFIX,
            contact_id,
            key_id,
            status.as_str().as_bytes(),
            &be64(ver),
            &be64(received_at_ms),
            &mark9(deprecated_at_ms),
        ],
    ))
}

/// `storage.epoch_row_mac` / `epoch_put` checks of `last_msg_index`, `last_active_ms`,
/// `created_at_ms` (the order of `epoch_row_mac`).
fn check_epoch_fields(
    last_msg_index: i64,
    last_active_ms: i64,
    created_at_ms: i64,
) -> Result<(), MacInputError> {
    if !(0..=50).contains(&last_msg_index) {
        return Err(MacInputError("last_msg_index: 0..50"));
    }
    non_negative(last_active_ms, "last_active_ms: an integer 0..2^63-1")?;
    non_negative(created_at_ms, "created_at_ms: an integer 0..2^63-1")
}

/// `epoch_keys.row_mac` (`storage.epoch_row_mac`, `:880-905`):
/// HMAC(STATUS, `"myrtana-v2-epoch-row"` ‖ contact (32) ‖ epoch_id (16) ‖ BE16(last_msg_index)
/// ‖ BE64(last_active_ms) ‖ BE64(created_at_ms) ‖ BE64(ver) ‖ nonce (12) ‖ ciphertext (48)).
#[allow(clippy::too_many_arguments)] // the columns of the row, as in Python
pub fn epoch_row_mac(
    key: &StatusMacKey,
    contact_id: &[u8; CONTACT_ID_LEN],
    epoch_id: &[u8; EPOCH_ID_LEN],
    last_msg_index: i64,
    last_active_ms: i64,
    created_at_ms: i64,
    ver: i64,
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8; EPOCH_CK_BLOB_LEN],
) -> Result<[u8; MAC_LEN], MacInputError> {
    check_epoch_fields(last_msg_index, last_active_ms, created_at_ms)?;
    check_ver(ver)?;
    // 0..=50 checked above: the cast is exact.
    let last = (last_msg_index as u16).to_be_bytes();
    Ok(hmac_parts(
        &key.0,
        &[
            EPOCH_ROW_MAC_PREFIX,
            contact_id,
            epoch_id,
            &last,
            &be64(last_active_ms),
            &be64(created_at_ms),
            &be64(ver),
            nonce,
            ciphertext,
        ],
    ))
}

/// `send_queue.row_mac` (`storage.send_queue_row_mac`, `:1053-1090`):
/// HMAC(STATUS, `"myrtana-v2-send-queue-row"` ‖ contact (32) ‖ msg_id (16) ‖ ASCII(status)
/// ‖ BE64(created_at_ms) ‖ BE64(ver) ‖ (`00` for no payload | `01` ‖ payload)). The payload is
/// the stored blob as a whole (nonce ‖ ciphertext ‖ tag, at least 28 B). "WAITING_KEYS ⇔ payload"
/// is checked here, as in Python.
pub fn send_queue_row_mac(
    key: &StatusMacKey,
    contact_id: &[u8; CONTACT_ID_LEN],
    msg_id: &[u8; MSG_ID_LEN],
    status: SendQueueStatus,
    created_at_ms: i64,
    ver: i64,
    payload: Option<&[u8]>,
) -> Result<[u8; MAC_LEN], MacInputError> {
    non_negative(created_at_ms, "created_at_ms: an integer 0..2^63-1")?;
    check_ver(ver)?;
    let (mark, blob): (&[u8], &[u8]) = match (status, payload) {
        (SendQueueStatus::WaitingKeys, None) => {
            return Err(MacInputError("WAITING_KEYS requires payload"));
        }
        (SendQueueStatus::Expired, None) => (&[0x00], &[]),
        (SendQueueStatus::Expired, Some(_)) => {
            return Err(MacInputError("payload is set only for WAITING_KEYS"));
        }
        (SendQueueStatus::WaitingKeys, Some(p)) => {
            if p.len() < SQ_BLOB_MIN_LEN {
                return Err(MacInputError("payload: blob shorter than 28 bytes"));
            }
            (&[0x01], p)
        }
    };
    Ok(hmac_parts(
        &key.0,
        &[
            SEND_QUEUE_ROW_MAC_PREFIX,
            contact_id,
            msg_id,
            status.as_str().as_bytes(),
            &be64(created_at_ms),
            &be64(ver),
            mark,
            blob,
        ],
    ))
}

/// `contacts.row_mac` (`storage.contacts_row_mac`, `:1244-1267`):
/// HMAC(STATUS, `"myrtana-v2-contacts-row"` ‖ ik (32) ‖ onion_index (32) ‖ onion blob (90)
/// ‖ BE32(len(name blob)) ‖ name blob (29..284) ‖ BE64(added_at_ms) ‖ BE64(ver)).
pub fn contacts_row_mac(
    key: &StatusMacKey,
    ik: &[u8; CONTACT_ID_LEN],
    onion_index: &[u8; CONTACT_INDEX_LEN],
    onion_ct: &[u8; CONTACT_ONION_CT_LEN],
    name_ct: &[u8],
    added_at_ms: i64,
    ver: i64,
) -> Result<[u8; MAC_LEN], MacInputError> {
    if !(CONTACT_NAME_CT_MIN..=CONTACT_NAME_CT_MAX).contains(&name_ct.len()) {
        return Err(MacInputError("address book fields: invalid form"));
    }
    non_negative(added_at_ms, "added_at_ms: an integer 0..2^63-1")?;
    check_ver(ver)?;
    // <= 284 checked above: the cast is exact.
    let name_len = (name_ct.len() as u32).to_be_bytes();
    Ok(hmac_parts(
        &key.0,
        &[
            CONTACTS_ROW_MAC_PREFIX,
            ik,
            onion_index,
            onion_ct,
            &name_len,
            name_ct,
            &be64(added_at_ms),
            &be64(ver),
        ],
    ))
}

/// `messages.row_mac` (`storage.messages_row_mac`, `:1369-1393`):
/// HMAC(STATUS, `"myrtana-v2-messages-row"` ‖ contact_ik (32) ‖ msg_id (16) ‖ len(dir) (1 B)
/// ‖ ASCII(dir) ‖ len(status) (1 B) ‖ ASCII(status) ‖ BE64(ts_ms) ‖ BE32(len(body)) ‖ body).
/// The table has no state MAC.
pub fn messages_row_mac(
    key: &StatusMacKey,
    contact_ik: &[u8; CONTACT_ID_LEN],
    msg_id: &[u8; MSG_ID_LEN],
    direction: MessageDirection,
    status: MessageStatus,
    ts_ms: i64,
    body: &[u8],
) -> Result<[u8; MAC_LEN], MacInputError> {
    let pair_ok = matches!(
        (direction, status),
        (MessageDirection::In, MessageStatus::Received)
            | (
                MessageDirection::Out,
                MessageStatus::Sent | MessageStatus::Delivered
            )
    );
    if !pair_ok {
        return Err(MacInputError(
            "status: IN — RECEIVED; OUT — SENT or DELIVERED",
        ));
    }
    non_negative(ts_ms, "ts_ms: an integer 0..2^63-1")?;
    if !(MESSAGE_BODY_MIN..=MESSAGE_BODY_MAX).contains(&body.len()) {
        return Err(MacInputError("body: invalid length"));
    }
    let d = direction.as_str().as_bytes();
    let s = status.as_str().as_bytes();
    // The direction and status texts are at most 9 bytes, the body at most 4124: exact casts.
    Ok(hmac_parts(
        &key.0,
        &[
            MESSAGES_ROW_MAC_PREFIX,
            contact_ik,
            msg_id,
            &[d.len() as u8],
            d,
            &[s.len() as u8],
            s,
            &be64(ts_ms),
            &(body.len() as u32).to_be_bytes(),
            body,
        ],
    ))
}

/// `pending_hard_reset.row_mac` (`storage.pending_hard_reset_row_mac` over
/// `integrity_row_mac`, `:979-1019`), integrity layer format 2:
/// HMAC(INTEGRITY, `"myrtana-v2-row"` ‖ `0x02` ‖ `0x12` ‖ `"pending_hard_reset"` ‖ BE64(ver)
/// ‖ ik_a (32) ‖ nonce_a (32) ‖ I64(created_at_ms) ‖ I64(received_at_ms) ‖ I64(expires_at_ms)
/// ‖ request (171 or 3731)). I64 is 8 B BE two's complement: any `i64` is valid.
/// As in Python, the request length is checked before `ver`.
#[allow(clippy::too_many_arguments)] // the columns of the row, as in Python
pub fn pending_hard_reset_row_mac(
    key: &IntegrityMacKey,
    ver: i64,
    ik_a: &[u8; CONTACT_ID_LEN],
    nonce_a: &[u8; PHR_NONCE_A_LEN],
    created_at_ms: i64,
    received_at_ms: i64,
    expires_at_ms: i64,
    request: &[u8],
) -> Result<[u8; MAC_LEN], MacInputError> {
    if !PHR_REQUEST_LENS.contains(&request.len()) {
        return Err(MacInputError("request: expected 171 or 3731 bytes"));
    }
    check_ver(ver)?;
    Ok(hmac_parts(
        &key.0,
        &[
            INTEGRITY_ROW_PREFIX,
            &[INTEGRITY_FORMAT_VERSION],
            &[phr_tag_len()],
            PHR_TAG,
            &be64(ver),
            ik_a,
            nonce_a,
            &created_at_ms.to_be_bytes(),
            &received_at_ms.to_be_bytes(),
            &expires_at_ms.to_be_bytes(),
            request,
        ],
    ))
}

/// `storage._tag_bytes`: the length byte of the table label (18 = 0x12).
const fn phr_tag_len() -> u8 {
    assert!(!PHR_TAG.is_empty() && PHR_TAG.len() <= 255);
    PHR_TAG.len() as u8
}

/// `meta."state_mac.pending_hard_reset"` (`storage.pending_hard_reset_state_mac` over
/// `integrity_state_mac`, `:990-1024`):
/// HMAC(INTEGRITY, `"myrtana-v2-state"` ‖ `0x02` ‖ `0x12` ‖ `"pending_hard_reset"` ‖ BE64(n)
/// ‖ row_mac_1 ‖ … ‖ row_mac_n). `rows` are pairs (ik_a, row_mac) in any order: they are sorted
/// here by ik_a byte by byte, as in Python (`sorted(rows, key=lambda r: r[0])`).
pub fn pending_hard_reset_state_mac(
    key: &IntegrityMacKey,
    rows: &[([u8; CONTACT_ID_LEN], [u8; MAC_LEN])],
) -> [u8; MAC_LEN] {
    let mut sorted: Vec<&([u8; CONTACT_ID_LEN], [u8; MAC_LEN])> = rows.iter().collect();
    // Stable, as Python's `sorted`: equal ik_a (not possible under the primary key) keep order.
    sorted.sort_by_key(|a| a.0);
    let mut h = HmacSha256::new_from_slice(key.0.expose_secret()).expect("HMAC accepts any key");
    h.update(INTEGRITY_STATE_PREFIX);
    h.update(&[INTEGRITY_FORMAT_VERSION]);
    h.update(&[phr_tag_len()]);
    h.update(PHR_TAG);
    h.update(&(sorted.len() as u64).to_be_bytes());
    for (_, m) in sorted {
        h.update(m);
    }
    h.finalize().into_bytes().into()
}

// ------------------------------------------------------------------------------------ meta

/// `meta.meta_mac` (`storage.meta_mac`, `:948-954`):
/// HMAC(META, `"myrtana-v2-keystore-meta"` ‖ format_version (1) ‖ BE32(65536) ‖ BE32(3)
/// ‖ BE32(4) ‖ BE32(0x13) ‖ BE32(32) ‖ kek_salt (16)). The Argon2id parameters are the constants
/// of `myrtana_crypto::argon2id` (the same as `storage.ARGON2_*`, `KEK_LEN`).
pub fn meta_mac(
    key: &MetaMacKey,
    kek_salt: &[u8; argon2id::SALT_LEN],
    format_version: u8,
) -> [u8; MAC_LEN] {
    const KEK_LEN_U32: u32 = argon2id::KEK_LEN as u32;
    hmac_parts(
        &key.0,
        &[
            META_MAC_PREFIX,
            &[format_version],
            &argon2id::M_KIB.to_be_bytes(),
            &argon2id::T_COST.to_be_bytes(),
            &argon2id::P_LANES.to_be_bytes(),
            &argon2id::VERSION.to_be_bytes(),
            &KEK_LEN_U32.to_be_bytes(),
            kek_salt,
        ],
    )
}

// -------------------------------------------------------------------------- wrappers and AAD
//
// The wrapper keys are `myrtana_crypto::keystore` (re-exported above):
// - `prekey_wrapper`:     HKDF-Expand(PRK_wrap, contact (32) ‖ Key_ID (4), 32)
//                         (`storage.derive_wrapper`, `:802-810`; info 36 B);
// - `epoch_wrapper`:      HKDF-Expand(PRK_wrap, "epoch-wrap\x00" ‖ IK_S (32) ‖ epoch_id (16), 32)
//                         (`storage.epoch_wrapper`, `:870-877`; info 59 B);
// - `send_queue_wrapper`: HKDF-Expand(PRK_wrap, "queue-wrap\x00" ‖ contact (32) ‖ msg_id (16), 32)
//                         (`storage.derive_send_queue_wrapper`, `:1033-1043`; info 59 B);
// PRK_wrap = HKDF-Extract("myrtana-v2-keystore-wrap-v1", KEK).

/// `storage._aad` (`:1027-1028`): `"myrtana-v2-keystore-blob"` (24) ‖ `0x01` ‖ Key_ID (4) = 29 B.
/// The AAD of the `prekeys` blob (`put_prekey`, `get_prekey`).
pub fn prekey_aad(key_id: &[u8; KEY_ID_LEN]) -> [u8; PREKEY_AAD_LEN] {
    let mut out = [0u8; PREKEY_AAD_LEN];
    let p = AAD_PREFIX.len();
    out[..p].copy_from_slice(AAD_PREFIX);
    out[p] = BLOB_AAD_VERSION;
    out[p + 1..].copy_from_slice(key_id);
    out
}

/// The wrapper of the `alice_pool` blob: **the prekey wrapper**, the same key for the same
/// (contact, Key_ID) (`storage.py:2280-2283`, `:2415-2417` call `derive_wrapper`).
///
/// Finding (task 203, owner's decision 1 of 2026-12-03: carried over as is, format parity; a fix
/// is a separate decision of the owner): `prekeys` and `alice_pool` share the wrapper and the AAD
/// ([`alice_pool_aad`] = [`prekey_aad`]), and `nonce`/`ciphertext` of both tables are not covered
/// by `row_mac`. A blob of `prekeys` decrypts in the `alice_pool` row with the same
/// (contact_id, key_id) and vice versa. Recorded in `docs/keystore-format-v2.md`, section 2.2.
pub fn alice_pool_wrapper(
    kek: &Key32,
    contact_id: &[u8; CONTACT_ID_LEN],
    key_id: &[u8; KEY_ID_LEN],
) -> Key32 {
    prekey_wrapper(kek, contact_id, key_id)
}

/// The AAD of the `alice_pool` blob: **the prekey AAD** `storage._aad(key_id)` (see the finding at
/// [`alice_pool_wrapper`]).
pub fn alice_pool_aad(key_id: &[u8; KEY_ID_LEN]) -> [u8; PREKEY_AAD_LEN] {
    prekey_aad(key_id)
}

/// `storage._send_queue_aad` (`:1046-1050`): `"myrtana-v2-keystore-blob"` (24) ‖ `0x01`
/// ‖ msg_id (16) = 41 B. The AAD of the `send_queue.payload` blob under [`send_queue_wrapper`].
pub fn send_queue_aad(msg_id: &[u8; MSG_ID_LEN]) -> [u8; SEND_QUEUE_AAD_LEN] {
    let mut out = [0u8; SEND_QUEUE_AAD_LEN];
    let p = AAD_PREFIX.len();
    out[..p].copy_from_slice(AAD_PREFIX);
    out[p] = BLOB_AAD_VERSION;
    out[p + 1..].copy_from_slice(msg_id);
    out
}

/// The AAD of the `epoch_keys` blob under [`epoch_wrapper`] (`storage.py:2687-2689` `_epoch_open`,
/// `:2738-2740` `epoch_put`): contact (32) ‖ epoch_id (16) ‖ BE16(last_msg_index)
/// ‖ BE64(last_active_ms) ‖ BE64(created_at_ms) = 66 B, no label (`key-domains.md` F2).
/// The checks are those of `epoch_put` / `epoch_row_mac` (`last_msg_index` 0..50, times >= 0).
pub fn epoch_aad(
    contact_id: &[u8; CONTACT_ID_LEN],
    epoch_id: &[u8; EPOCH_ID_LEN],
    last_msg_index: i64,
    last_active_ms: i64,
    created_at_ms: i64,
) -> Result<[u8; EPOCH_AAD_LEN], MacInputError> {
    check_epoch_fields(last_msg_index, last_active_ms, created_at_ms)?;
    let mut out = [0u8; EPOCH_AAD_LEN];
    out[..32].copy_from_slice(contact_id);
    out[32..48].copy_from_slice(epoch_id);
    // 0..=50 checked above: the cast is exact.
    out[48..50].copy_from_slice(&(last_msg_index as u16).to_be_bytes());
    out[50..58].copy_from_slice(&be64(last_active_ms));
    out[58..66].copy_from_slice(&be64(created_at_ms));
    Ok(out)
}
