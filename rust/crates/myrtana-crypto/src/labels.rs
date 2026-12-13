//! Every key-derivation label, MAC prefix, AAD prefix and domain string of the v2 code, byte for
//! byte as in the Python reference (`docs\key-domains.md`; the defining module is named on each
//! constant). The test `tests\labels.rs` checks this table against a copy of `key-domains.md`.
//!
//! Not here: the signature domain `b"MYRTANA-v2"` (owned by `myrtana_wire::DOMAIN`) and the
//! HPKE (RFC 9180) internal labels (section 7 of the document; they arrive with HPKE).

// ---- 1. Identity and onion keys (derive.py)
/// HKDF-Extract salt over the BIP-39 master seed (`derive.SALT_MNEMONIC_ROOT`).
pub const SALT_MNEMONIC_ROOT: &[u8] = b"myrtana-v2-mnemonic-root";
/// HKDF-Expand info of `ik_seed` (`derive.INFO_IDENTITY_KEY`).
pub const INFO_IDENTITY_KEY: &[u8] = b"myrtana-v2-identity-key-v1";
/// HKDF-Expand info of `onion_seed` (`derive.INFO_TOR_ONION`).
pub const INFO_TOR_ONION: &[u8] = b"myrtana-v2-tor-onion-v3-v1";
/// Tor rend-spec-v3 checksum prefix (`derive.ONION_CHECKSUM_PREFIX`; external).
pub const ONION_CHECKSUM_PREFIX: &[u8] = b".onion checksum";
/// BIP-39 PBKDF2 salt prefix (`derive.mnemonic_to_master_seed`; external).
pub const BIP39_SALT_PREFIX: &[u8] = b"mnemonic";

// ---- 2. Key store subkeys (storage.py)
/// HKDF-Extract salt of the prekey, epoch and queue wrappers (`storage.LABEL_WRAP`).
pub const LABEL_WRAP: &[u8] = b"myrtana-v2-keystore-wrap-v1";
/// Format 2 type tag of the epoch wrapper info (`storage.WRAP_INFO_EPOCH`), 11 B.
pub const WRAP_INFO_EPOCH: &[u8; 11] = b"epoch-wrap\x00";
/// Format 2 type tag of the send queue wrapper info (`storage.WRAP_INFO_QUEUE`), 11 B.
pub const WRAP_INFO_QUEUE: &[u8; 11] = b"queue-wrap\x00";
/// HKDF-Extract salt of the store MAC keys (`storage.LABEL_MAC`).
pub const LABEL_MAC: &[u8] = b"myrtana-v2-keystore-mac-v1";
pub const INFO_STATUS_MAC: &[u8] = b"status-mac-v1";
pub const INFO_META_MAC: &[u8] = b"meta-mac-v1";
pub const INFO_INTEGRITY_MAC: &[u8] = b"integrity-mac-v2";
/// HKDF-Extract salt of the contact field keys (`storage.LABEL_CONTACTS`).
pub const LABEL_CONTACTS: &[u8] = b"myrtana-v2-contacts-v1";
pub const INFO_CONTACTS_FIELD: &[u8] = b"contacts-field";
pub const INFO_CONTACTS_BLIND_ONION: &[u8] = b"contacts-blind-onion";
/// HKDF-Extract salt of the chat body key (`storage.LABEL_MESSAGES`).
pub const LABEL_MESSAGES: &[u8] = b"myrtana-v2-messages-v1";
pub const INFO_MESSAGES_BODY: &[u8] = b"messages-body";
/// HKDF-Extract salt of the node seed wrapper (`storage.LABEL_SEED_WRAP`).
pub const LABEL_SEED_WRAP: &[u8] = b"myrtana-v2-node-seed-wrap-v1";
pub const INFO_SEED_WRAP: &[u8] = b"node-seeds";

// ---- 3. Key store MAC prefixes (storage.py)
pub const ROW_MAC_PREFIX: &[u8] = b"myrtana-v2-keystore-row";
pub const STATE_MAC_PREFIX: &[u8] = b"myrtana-v2-keystore-prekeys-state";
pub const ALICE_ROW_MAC_PREFIX: &[u8] = b"myrtana-v2-alice-pool-row";
pub const ALICE_STATE_MAC_PREFIX: &[u8] = b"myrtana-v2-alice-pool-state";
pub const EPOCH_ROW_MAC_PREFIX: &[u8] = b"myrtana-v2-epoch-row";
pub const EPOCH_STATE_MAC_PREFIX: &[u8] = b"myrtana-v2-epoch-state";
pub const SEND_QUEUE_ROW_MAC_PREFIX: &[u8] = b"myrtana-v2-send-queue-row";
pub const SEND_QUEUE_STATE_MAC_PREFIX: &[u8] = b"myrtana-v2-send-queue-state";
pub const CONTACTS_ROW_MAC_PREFIX: &[u8] = b"myrtana-v2-contacts-row";
pub const CONTACTS_STATE_MAC_PREFIX: &[u8] = b"myrtana-v2-contacts-state";
pub const MESSAGES_ROW_MAC_PREFIX: &[u8] = b"myrtana-v2-messages-row";
pub const META_MAC_PREFIX: &[u8] = b"myrtana-v2-keystore-meta";
/// Integrity layer format 2 row prefix (14 B, no terminator).
pub const INTEGRITY_ROW_PREFIX: &[u8] = b"myrtana-v2-row";
pub const INTEGRITY_STATE_PREFIX: &[u8] = b"myrtana-v2-state";
/// Table tag No. 12 of the integrity layer (`storage.PHR_TAG`).
pub const PHR_TAG: &[u8] = b"pending_hard_reset";
pub const CONTACTS_BLIND_PREFIX: &[u8] = b"myrtana-v2-contacts-blind-onion";

// ---- 4. Key store AEAD associated data prefixes (storage.py)
pub const AAD_PREFIX: &[u8] = b"myrtana-v2-keystore-blob";
pub const CONTACTS_AAD_PREFIX: &[u8] = b"myrtana-v2-contacts-field";
pub const SEED_AAD_PREFIX: &[u8] = b"myrtana-v2-node-seed";

// ---- 5. Contacts export file (contacts_file.py)
pub const CONTACTS_FILE_MAGIC: &[u8; 16] = b"MYRTANA-CONTACTS";
pub const CONTACTS_FILE_DOMAIN: &[u8] = b"myrtana-v2-contacts-file-v1";
pub const CONTACTS_FILE_INFO_ENC: &[u8] = b"contacts-enc";
pub const CONTACTS_FILE_INFO_CHECK: &[u8] = b"contacts-check";

// ---- 6. Message epochs (epoch_send.py, protocol_a.py, epoch.py)
/// HPKE `info` prefix (`epoch_send.INFO_LABEL`; also literal in `protocol_a.py`, finding F3).
pub const EPOCH_INIT_INFO: &[u8] = b"myrtana-v2-epoch-init";
/// HPKE exporter context of `epoch_root` (`epoch.LABEL_EPOCH_ROOT`).
pub const LABEL_EPOCH_ROOT: &[u8] = b"myrtana-v2-epoch-root";
pub const LABEL_MSG_KEY: &[u8] = b"myrtana-v2-msg-key";
pub const LABEL_CHAIN_NEXT: &[u8] = b"myrtana-v2-msg-chain-next";
pub const LABEL_NONCE: &[u8] = b"myrtana-v2-msg-nonce";

// ---- 9. Other public labels
/// SHA3-256 domain of the contact card checksum (`card.CARD_CHECKSUM_DOMAIN`).
pub const CARD_CHECKSUM_DOMAIN: &[u8] = b"myrtana-card-v1";
/// PBKDF2 salt of the safety number (`safety_number.SALT`).
pub const SAFETY_NUMBER_SALT: &[u8] = b"MyrtanaFingerprint";

/// All labels above with their constant names (for the document cross-check and the
/// uniqueness test).
pub const ALL: &[(&str, &[u8])] = &[
    ("SALT_MNEMONIC_ROOT", SALT_MNEMONIC_ROOT),
    ("INFO_IDENTITY_KEY", INFO_IDENTITY_KEY),
    ("INFO_TOR_ONION", INFO_TOR_ONION),
    ("ONION_CHECKSUM_PREFIX", ONION_CHECKSUM_PREFIX),
    ("BIP39_SALT_PREFIX", BIP39_SALT_PREFIX),
    ("LABEL_WRAP", LABEL_WRAP),
    ("WRAP_INFO_EPOCH", WRAP_INFO_EPOCH),
    ("WRAP_INFO_QUEUE", WRAP_INFO_QUEUE),
    ("LABEL_MAC", LABEL_MAC),
    ("INFO_STATUS_MAC", INFO_STATUS_MAC),
    ("INFO_META_MAC", INFO_META_MAC),
    ("INFO_INTEGRITY_MAC", INFO_INTEGRITY_MAC),
    ("LABEL_CONTACTS", LABEL_CONTACTS),
    ("INFO_CONTACTS_FIELD", INFO_CONTACTS_FIELD),
    ("INFO_CONTACTS_BLIND_ONION", INFO_CONTACTS_BLIND_ONION),
    ("LABEL_MESSAGES", LABEL_MESSAGES),
    ("INFO_MESSAGES_BODY", INFO_MESSAGES_BODY),
    ("LABEL_SEED_WRAP", LABEL_SEED_WRAP),
    ("INFO_SEED_WRAP", INFO_SEED_WRAP),
    ("ROW_MAC_PREFIX", ROW_MAC_PREFIX),
    ("STATE_MAC_PREFIX", STATE_MAC_PREFIX),
    ("ALICE_ROW_MAC_PREFIX", ALICE_ROW_MAC_PREFIX),
    ("ALICE_STATE_MAC_PREFIX", ALICE_STATE_MAC_PREFIX),
    ("EPOCH_ROW_MAC_PREFIX", EPOCH_ROW_MAC_PREFIX),
    ("EPOCH_STATE_MAC_PREFIX", EPOCH_STATE_MAC_PREFIX),
    ("SEND_QUEUE_ROW_MAC_PREFIX", SEND_QUEUE_ROW_MAC_PREFIX),
    ("SEND_QUEUE_STATE_MAC_PREFIX", SEND_QUEUE_STATE_MAC_PREFIX),
    ("CONTACTS_ROW_MAC_PREFIX", CONTACTS_ROW_MAC_PREFIX),
    ("CONTACTS_STATE_MAC_PREFIX", CONTACTS_STATE_MAC_PREFIX),
    ("MESSAGES_ROW_MAC_PREFIX", MESSAGES_ROW_MAC_PREFIX),
    ("META_MAC_PREFIX", META_MAC_PREFIX),
    ("INTEGRITY_ROW_PREFIX", INTEGRITY_ROW_PREFIX),
    ("INTEGRITY_STATE_PREFIX", INTEGRITY_STATE_PREFIX),
    ("PHR_TAG", PHR_TAG),
    ("CONTACTS_BLIND_PREFIX", CONTACTS_BLIND_PREFIX),
    ("AAD_PREFIX", AAD_PREFIX),
    ("CONTACTS_AAD_PREFIX", CONTACTS_AAD_PREFIX),
    ("SEED_AAD_PREFIX", SEED_AAD_PREFIX),
    ("CONTACTS_FILE_MAGIC", CONTACTS_FILE_MAGIC),
    ("CONTACTS_FILE_DOMAIN", CONTACTS_FILE_DOMAIN),
    ("CONTACTS_FILE_INFO_ENC", CONTACTS_FILE_INFO_ENC),
    ("CONTACTS_FILE_INFO_CHECK", CONTACTS_FILE_INFO_CHECK),
    ("EPOCH_INIT_INFO", EPOCH_INIT_INFO),
    ("LABEL_EPOCH_ROOT", LABEL_EPOCH_ROOT),
    ("LABEL_MSG_KEY", LABEL_MSG_KEY),
    ("LABEL_CHAIN_NEXT", LABEL_CHAIN_NEXT),
    ("LABEL_NONCE", LABEL_NONCE),
    ("CARD_CHECKSUM_DOMAIN", CARD_CHECKSUM_DOMAIN),
    ("SAFETY_NUMBER_SALT", SAFETY_NUMBER_SALT),
];
