//! Key store and contacts file subkeys (`storage.py`, `contacts_file.py`; sections 13.7, 17).
//!
//! Every key is `HKDF-Expand(HKDF-Extract(label, KEK), info, 32)`. Under `LABEL_WRAP` the three
//! `info` layouts are injective across types (store format 2):
//!
//! | wrapper | info | length |
//! |---|---|---|
//! | prekey | contact (32) ‖ Key_ID (4) | 36 |
//! | epoch | `"epoch-wrap" 0x00` ‖ contact (32) ‖ epoch_id (16) | 59 |
//! | queue | `"queue-wrap" 0x00` ‖ contact (32) ‖ msg_id (16) | 59 |

use crate::hkdf;
use crate::labels::{
    CONTACTS_FILE_DOMAIN, CONTACTS_FILE_INFO_CHECK, CONTACTS_FILE_INFO_ENC,
    INFO_CONTACTS_BLIND_ONION, INFO_CONTACTS_FIELD, INFO_INTEGRITY_MAC, INFO_MESSAGES_BODY,
    INFO_META_MAC, INFO_SEED_WRAP, INFO_STATUS_MAC, LABEL_CONTACTS, LABEL_MAC, LABEL_MESSAGES,
    LABEL_SEED_WRAP, LABEL_WRAP, WRAP_INFO_EPOCH, WRAP_INFO_QUEUE,
};
use crate::secret::Key32;
use std::fmt;

/// The store format whose wrapper `info` layout this module implements (`storage.FORMAT_VERSION`).
pub const FORMAT_VERSION: u8 = 2;
pub const CONTACT_ID_LEN: usize = 32;
pub const KEY_ID_LEN: usize = 4;
pub const MSG_ID_LEN: usize = 16;
pub const EPOCH_ID_LEN: usize = 16;

fn subkey(label: &[u8], kek: &Key32, info: &[&[u8]]) -> Key32 {
    hkdf::extract(label, kek.expose_secret()).expand_key(info)
}

/// `storage.derive_wrapper`: the prekey blob wrapper, info = contact ‖ Key_ID (36 B).
pub fn prekey_wrapper(
    kek: &Key32,
    contact_id: &[u8; CONTACT_ID_LEN],
    key_id: &[u8; KEY_ID_LEN],
) -> Key32 {
    subkey(LABEL_WRAP, kek, &[contact_id, key_id])
}

/// `storage.epoch_wrapper` (format 2): info = "epoch-wrap" 0x00 ‖ contact ‖ epoch_id (59 B).
pub fn epoch_wrapper(
    kek: &Key32,
    contact_id: &[u8; CONTACT_ID_LEN],
    epoch_id: &[u8; EPOCH_ID_LEN],
) -> Key32 {
    subkey(LABEL_WRAP, kek, &[WRAP_INFO_EPOCH, contact_id, epoch_id])
}

/// `storage.derive_send_queue_wrapper` (format 2): info = "queue-wrap" 0x00 ‖ contact ‖ msg_id
/// (59 B).
pub fn send_queue_wrapper(
    kek: &Key32,
    contact_id: &[u8; CONTACT_ID_LEN],
    msg_id: &[u8; MSG_ID_LEN],
) -> Key32 {
    subkey(LABEL_WRAP, kek, &[WRAP_INFO_QUEUE, contact_id, msg_id])
}

/// (STATUS_MAC_KEY, META_MAC_KEY) of `storage.derive_mac_keys`.
pub struct MacKeys {
    pub status: Key32,
    pub meta: Key32,
}

impl fmt::Debug for MacKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacKeys(redacted)")
    }
}

/// `storage.derive_mac_keys`.
pub fn mac_keys(kek: &Key32) -> MacKeys {
    let prk = hkdf::extract(LABEL_MAC, kek.expose_secret());
    MacKeys {
        status: prk.expand_key(&[INFO_STATUS_MAC]),
        meta: prk.expand_key(&[INFO_META_MAC]),
    }
}

/// `storage.derive_integrity_mac_key`: INTEGRITY_MAC_KEY (integrity layer format 2), same PRK as
/// [`mac_keys`].
pub fn integrity_mac_key(kek: &Key32) -> Key32 {
    subkey(LABEL_MAC, kek, &[INFO_INTEGRITY_MAC])
}

/// (K_field, K_blind) of `storage.derive_contacts_keys`.
pub struct ContactsKeys {
    pub field: Key32,
    pub blind: Key32,
}

impl fmt::Debug for ContactsKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ContactsKeys(redacted)")
    }
}

/// `storage.derive_contacts_keys`.
pub fn contacts_keys(kek: &Key32) -> ContactsKeys {
    let prk = hkdf::extract(LABEL_CONTACTS, kek.expose_secret());
    ContactsKeys {
        field: prk.expand_key(&[INFO_CONTACTS_FIELD]),
        blind: prk.expand_key(&[INFO_CONTACTS_BLIND_ONION]),
    }
}

/// `storage.derive_messages_key`: K_body of the chat table.
pub fn messages_key(kek: &Key32) -> Key32 {
    subkey(LABEL_MESSAGES, kek, &[INFO_MESSAGES_BODY])
}

/// `storage.seed_wrapper`: K_seed of the node seed blob.
pub fn seed_wrapper(kek: &Key32) -> Key32 {
    subkey(LABEL_SEED_WRAP, kek, &[INFO_SEED_WRAP])
}

/// (K_enc, K_check) of `contacts_file._subkeys`, from the file KEK.
pub struct ContactsFileKeys {
    pub enc: Key32,
    pub check: Key32,
}

impl fmt::Debug for ContactsFileKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ContactsFileKeys(redacted)")
    }
}

/// `contacts_file._subkeys`.
pub fn contacts_file_keys(file_kek: &Key32) -> ContactsFileKeys {
    let prk = hkdf::extract(CONTACTS_FILE_DOMAIN, file_kek.expose_secret());
    ContactsFileKeys {
        enc: prk.expand_key(&[CONTACTS_FILE_INFO_ENC]),
        check: prk.expand_key(&[CONTACTS_FILE_INFO_CHECK]),
    }
}
