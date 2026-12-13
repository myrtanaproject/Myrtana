//! Task 207b: the AEAD blobs of `epoch_keys` and `send_queue` (ChaCha20-Poly1305,
//! `myrtana_crypto::aead`) under the wrappers and AADs of [`crate::mac`].
//!
//! Only computations: no SQLite, no random numbers. The nonce is a parameter: the caller takes 12
//! fresh bytes from the OS CSPRNG for every write (`storage.py` does `os.urandom(NONCE_LEN)` at
//! `:2738` in `epoch_put` and at `:3302` in `send_queue_insert`); a test passes a fixed one.
//! A nonce must never be reused under the same wrapper: the wrapper depends only on
//! (contact, epoch_id) or (contact, msg_id), and `epoch_put` rewrites the same row many times.
//!
//! Byte layouts (`storage.py` revision `b5dd3b9865a96a2a`):
//! - `epoch_keys`: `nonce` (12) and `ciphertext` (CK 32 + tag 16 = 48) are separate columns;
//!   key [`epoch_wrapper`], AAD [`epoch_aad`] (66 B) (`epoch_put` `:2738-2742`, `_epoch_open`
//!   `:2686-2693`).
//! - `send_queue.payload`: one blob nonce (12) ‖ ciphertext ‖ tag (16), at least 28 B; key
//!   [`send_queue_wrapper`], AAD [`send_queue_aad`] (41 B) (`send_queue_insert` `:3302-3305`,
//!   `send_queue_get` `:3336-3342`).
//!
//! A tag mismatch is [`WrapError::Open`] with the text and table of the Python `RowMacError`.

use std::fmt;
use std::ops::Deref;

use myrtana_crypto::Key32;
use myrtana_crypto::aead;

use myrtana_crypto::labels::CONTACTS_AAD_PREFIX;

use crate::mac::{
    CONTACT_ID_LEN, EPOCH_CK_BLOB_LEN, EPOCH_ID_LEN, MESSAGE_BODY_MAX, MESSAGE_BODY_MIN,
    MSG_ID_LEN, MacInputError, MessageDirection, NONCE_LEN, epoch_aad, epoch_wrapper,
    send_queue_aad, send_queue_wrapper,
};
use crate::read::{TABLE_CONTACTS, TABLE_EPOCH_KEYS, TABLE_SEND_QUEUE};
use crate::write::TABLE_MESSAGES;

/// `storage.py:2693`: the `RowMacError` text of `_epoch_open`.
const EPOCH_OPEN_TEXT: &str = "epoch blob cannot be decrypted (AAD or wrapper)";
/// `storage.py:3341`: the `RowMacError` text of `send_queue_get`.
const SEND_QUEUE_OPEN_TEXT: &str = "send queue payload cannot be decrypted";

/// An error of sealing or opening a blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WrapError {
    /// An input that `storage.py` refuses with `ValueError` (the checks of [`epoch_aad`]).
    Input(MacInputError),
    /// ChaCha20-Poly1305 refused to seal (plaintext longer than the RustCrypto limit, about
    /// 256 GiB). Python has no such case at this place.
    Seal,
    /// The tag does not match (wrong KEK, contact, id, AAD field, nonce or blob), or a
    /// `send_queue` blob is shorter than nonce + tag. Python: `RowMacError(text, table=table)`.
    Open {
        table: &'static str,
        text: &'static str,
    },
}

impl fmt::Display for WrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(e) => fmt::Display::fmt(e, f),
            Self::Seal => f.write_str("AEAD: plaintext too long"),
            Self::Open { text, .. } => f.write_str(text),
        }
    }
}

impl std::error::Error for WrapError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Input(e) => Some(e),
            Self::Seal | Self::Open { .. } => None,
        }
    }
}

impl From<MacInputError> for WrapError {
    fn from(e: MacInputError) -> Self {
        Self::Input(e)
    }
}

/// Seals the CK of an epoch as `epoch_put` does (`storage.py:2738-2742`): ChaCha20-Poly1305 under
/// [`epoch_wrapper`]`(kek, contact_id, epoch_id)` with AAD [`epoch_aad`]`(contact_id, epoch_id,
/// last_msg_index, last_active_ms, created_at_ms)`. Returns the `ciphertext` column (CK ‖ tag,
/// 48 B); the `nonce` column is `nonce` itself. In `epoch_put` `last_active_ms` is `now_ms`.
/// `nonce`: 12 fresh bytes from the CSPRNG in production.
#[allow(clippy::too_many_arguments)] // the AAD fields of the row, as in Python
pub fn seal_epoch_ck(
    kek: &Key32,
    contact_id: &[u8; CONTACT_ID_LEN],
    epoch_id: &[u8; EPOCH_ID_LEN],
    last_msg_index: i64,
    last_active_ms: i64,
    created_at_ms: i64,
    nonce: &[u8; NONCE_LEN],
    ck: &Key32,
) -> Result<[u8; EPOCH_CK_BLOB_LEN], WrapError> {
    let aad = epoch_aad(
        contact_id,
        epoch_id,
        last_msg_index,
        last_active_ms,
        created_at_ms,
    )?;
    let wrapper = epoch_wrapper(kek, contact_id, epoch_id);
    let sealed =
        aead::seal(&wrapper, nonce, &aad, ck.expose_secret()).map_err(|_| WrapError::Seal)?;
    // 32 B of plaintext + 16 B of tag.
    sealed.try_into().map_err(|_| WrapError::Seal)
}

/// Opens the `ciphertext` column of `epoch_keys` as `_epoch_open` does (`storage.py:2686-2693`):
/// the same key and AAD as [`seal_epoch_ck`]. Returns the CK. A mismatch is
/// [`WrapError::Open`] (`"epoch blob cannot be decrypted (AAD or wrapper)"`, table `epoch_keys`).
///
/// The row MAC is not checked here; Python checks it before the AEAD (`_epoch_row`).
#[allow(clippy::too_many_arguments)] // the AAD fields of the row, as in Python
pub fn open_epoch_ck(
    kek: &Key32,
    contact_id: &[u8; CONTACT_ID_LEN],
    epoch_id: &[u8; EPOCH_ID_LEN],
    last_msg_index: i64,
    last_active_ms: i64,
    created_at_ms: i64,
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8; EPOCH_CK_BLOB_LEN],
) -> Result<Key32, WrapError> {
    let aad = epoch_aad(
        contact_id,
        epoch_id,
        last_msg_index,
        last_active_ms,
        created_at_ms,
    )?;
    let wrapper = epoch_wrapper(kek, contact_id, epoch_id);
    let open_err = WrapError::Open {
        table: TABLE_EPOCH_KEYS,
        text: EPOCH_OPEN_TEXT,
    };
    let ck = aead::open(&wrapper, nonce, &aad, ciphertext).map_err(|_| open_err)?;
    // A 48-byte blob that passed the tag check has exactly 32 bytes of plaintext.
    Key32::from_slice(&ck).ok_or(open_err)
}

/// Seals a `send_queue` payload as `send_queue_insert` does (`storage.py:3302-3305`):
/// ChaCha20-Poly1305 under [`send_queue_wrapper`]`(kek, contact_id, msg_id)` with AAD
/// [`send_queue_aad`]`(msg_id)`. Returns the `payload` column: nonce ‖ ciphertext ‖ tag
/// (`payload.len() + 28` bytes), the value that `send_queue_row_mac` covers.
/// `nonce`: 12 fresh bytes from the CSPRNG in production.
pub fn seal_send_queue_payload(
    kek: &Key32,
    contact_id: &[u8; CONTACT_ID_LEN],
    msg_id: &[u8; MSG_ID_LEN],
    nonce: &[u8; NONCE_LEN],
    payload: &[u8],
) -> Result<Vec<u8>, WrapError> {
    let wrapper = send_queue_wrapper(kek, contact_id, msg_id);
    let sealed = aead::seal(&wrapper, nonce, &send_queue_aad(msg_id), payload)
        .map_err(|_| WrapError::Seal)?;
    let mut blob = Vec::with_capacity(NONCE_LEN + sealed.len());
    blob.extend_from_slice(nonce);
    blob.extend_from_slice(&sealed);
    Ok(blob)
}

/// Opens the `payload` column of `send_queue` as `send_queue_get` does (`storage.py:3336-3342`):
/// `blob[..12]` is the nonce, the rest ciphertext ‖ tag; the same key and AAD as
/// [`seal_send_queue_payload`]. Returns the plaintext in a buffer erased on drop
/// (`zeroize::Zeroizing<Vec<u8>>`). A mismatch, or a blob shorter than 28 B, is
/// [`WrapError::Open`] (`"send queue payload cannot be decrypted"`, table `send_queue`).
/// Python does not reach this function with a short blob (`send_queue_row_mac` refuses fewer than
/// 28 B first); with fewer than 12 B its `decrypt` would raise `ValueError`, not `InvalidTag`.
///
/// The row MAC and the state MAC are not checked here; Python checks them before the AEAD.
pub fn open_send_queue_payload(
    kek: &Key32,
    contact_id: &[u8; CONTACT_ID_LEN],
    msg_id: &[u8; MSG_ID_LEN],
    blob: &[u8],
) -> Result<impl Deref<Target = Vec<u8>> + use<>, WrapError> {
    let open_err = WrapError::Open {
        table: TABLE_SEND_QUEUE,
        text: SEND_QUEUE_OPEN_TEXT,
    };
    let (nonce, sealed) = blob.split_first_chunk::<NONCE_LEN>().ok_or(open_err)?;
    let wrapper = send_queue_wrapper(kek, contact_id, msg_id);
    // `aead::open` refuses fewer than 16 bytes after the nonce (InvalidTag in Python).
    aead::open(&wrapper, nonce, &send_queue_aad(msg_id), sealed).map_err(|_| open_err)
}

// ------------------------------------------------------------- contacts and messages (217v)
//
// Format 2, `myrtana_pub\crypto\v2\storage.py` revision `b5dd3b98`. The texts are verbatim.

/// `storage.CT_FIELD_ONION`: the field label of `contacts.onion_address` in the AAD.
pub const CT_FIELD_ONION: u8 = 0x01;
/// `storage.CT_FIELD_NAME`: the field label of `contacts.display_name` in the AAD.
pub const CT_FIELD_NAME: u8 = 0x02;
/// `storage.py:1196` (`contacts_field_aad`, `ValueError`).
const CT_FIELD_LABEL_TEXT: &str = "contacts field: 1 (onion) or 2 (name)";
/// `storage.py:1222`, `:1494` (`RowMacError`, table `contacts`).
pub(crate) const CT_FIELD_INVALID_FORM: &str = "address book field: invalid form";
/// `storage.py:1230-1231` (`RowMacError`, table `contacts`).
const CT_FIELD_DECRYPT: &str = "address book field cannot be decrypted";
/// `storage.py:1354` (`RowMacError`, table `messages`).
const MSG_INVALID_FORM: &str = "message: invalid form";
/// `storage.py:1362` (`RowMacError`, table `messages`).
const MSG_DECRYPT: &str = "message cannot be decrypted";

/// `storage.contacts_field_aad` (`storage.py:1191-1197`): `"myrtana-v2-contacts-field"` ‖ field
/// label (`0x01` onion, `0x02` name) ‖ ik (32). Another label — the Python `ValueError`.
pub fn contacts_field_aad(ik: &[u8; CONTACT_ID_LEN], field: u8) -> Result<Vec<u8>, MacInputError> {
    if field != CT_FIELD_ONION && field != CT_FIELD_NAME {
        return Err(MacInputError::new(CT_FIELD_LABEL_TEXT));
    }
    let mut aad = Vec::with_capacity(CONTACTS_AAD_PREFIX.len() + 1 + CONTACT_ID_LEN);
    aad.extend_from_slice(CONTACTS_AAD_PREFIX);
    aad.push(field);
    aad.extend_from_slice(ik);
    Ok(aad)
}

/// `storage.contacts_field_decrypt` (`storage.py:1215-1233`): the blob nonce (12) ‖ ciphertext ‖
/// tag (16) of a `contacts` field opened under K_field (`keystore::contacts_keys(kek).field`) with
/// [`contacts_field_aad`]. A blob shorter than 29 B — [`WrapError::Open`] `"address book field:
/// invalid form"`; a tag or UTF-8 mismatch — `"address book field cannot be decrypted"` (table
/// `contacts`). The decrypted buffer is erased; the returned `String` is the value itself (Python
/// returns a `str`). The form of the value (`_contact_onion_shape_ok`, `_contact_name_shape_ok`)
/// is the caller's, as in Python (`_ct_decrypt`).
pub fn open_contacts_field(
    field_key: &Key32,
    ik: &[u8; CONTACT_ID_LEN],
    field: u8,
    blob: &[u8],
) -> Result<String, WrapError> {
    let aad = contacts_field_aad(ik, field)?;
    if blob.len() < NONCE_LEN + aead::TAG_LEN + 1 {
        return Err(WrapError::Open {
            table: TABLE_CONTACTS,
            text: CT_FIELD_INVALID_FORM,
        });
    }
    let open_err = WrapError::Open {
        table: TABLE_CONTACTS,
        text: CT_FIELD_DECRYPT,
    };
    let (nonce, sealed) = blob.split_first_chunk::<NONCE_LEN>().ok_or(open_err)?;
    let plain = aead::open(field_key, nonce, &aad, sealed).map_err(|_| open_err)?;
    std::str::from_utf8(&plain)
        .map(str::to_owned)
        .map_err(|_| open_err)
}

/// `storage.messages_body_aad` (`storage.py:1298-1304`): contact_ik (32) ‖ msg_id (16) ‖
/// ASCII(direction) (`"IN"` | `"OUT"`).
pub fn messages_body_aad(
    contact_ik: &[u8; CONTACT_ID_LEN],
    msg_id: &[u8; MSG_ID_LEN],
    direction: MessageDirection,
) -> Vec<u8> {
    let d = direction.as_str().as_bytes();
    let mut aad = Vec::with_capacity(CONTACT_ID_LEN + MSG_ID_LEN + d.len());
    aad.extend_from_slice(contact_ik);
    aad.extend_from_slice(msg_id);
    aad.extend_from_slice(d);
    aad
}

/// `storage.messages_body_decrypt` (`storage.py:1346-1366`): `messages.body` = nonce (12) ‖
/// ciphertext ‖ tag (16) opened under K_body (`keystore::messages_key(kek)`) with
/// [`messages_body_aad`]. A body outside 29..4124 B — [`WrapError::Open`] `"message: invalid
/// form"`; a tag or UTF-8 mismatch — `"message cannot be decrypted"` (table `messages`). Returns
/// the UTF-8 text in a buffer erased on drop (Python: a `bytearray` the caller erases).
pub fn open_messages_body(
    body_key: &Key32,
    contact_ik: &[u8; CONTACT_ID_LEN],
    msg_id: &[u8; MSG_ID_LEN],
    direction: MessageDirection,
    blob: &[u8],
) -> Result<impl Deref<Target = Vec<u8>> + use<>, WrapError> {
    let aad = messages_body_aad(contact_ik, msg_id, direction);
    if !(MESSAGE_BODY_MIN..=MESSAGE_BODY_MAX).contains(&blob.len()) {
        return Err(WrapError::Open {
            table: TABLE_MESSAGES,
            text: MSG_INVALID_FORM,
        });
    }
    let open_err = WrapError::Open {
        table: TABLE_MESSAGES,
        text: MSG_DECRYPT,
    };
    let (nonce, sealed) = blob.split_first_chunk::<NONCE_LEN>().ok_or(open_err)?;
    let plain = aead::open(body_key, nonce, &aad, sealed).map_err(|_| open_err)?;
    if std::str::from_utf8(&plain).is_err() {
        return Err(open_err); // `plain` is erased on drop
    }
    Ok(plain)
}
