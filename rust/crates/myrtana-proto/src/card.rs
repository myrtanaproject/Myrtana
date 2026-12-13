//! The contact card `myrtana:` (task 229, step 5.7): `card.py` of format 2
//! (`myrtana_pub\crypto\v2\card.py`).
//!
//! ```text
//! payload  = onion_pubkey (32) || ik_pub (32) || checksum (2)        — 66 bytes
//! checksum = SHA3-256(b"myrtana-card-v1" || onion_pubkey || ik_pub)[:2]
//! card     = "myrtana:" || Base32(payload)   — RFC 4648, upper case, no "=", 106 characters
//! ```
//!
//! The card carries no signature: its integrity is the 2-byte checksum, the keys are checked as
//! strict Ed25519 points (`myrtana_crypto::ed25519::check_point_encoding` =
//! `ed25519_strict.decode_point`; `check_public_key` = `ed25519_strict.check_public_key`: the
//! canonical form, the curve, not of small order). SHA3-256 is the `sha3` crate (the one of
//! `myrtana_crypto::derive::onion_checksum`).
//!
//! [`decode_card`] accepts the prefix and the Base32 in any case (Python `str.lower` /
//! `str.upper`, full Unicode case mapping, as `char::to_lowercase` / `char::to_uppercase`), strips
//! the Python `str.isspace` characters at both ends (`py_unicode::is_space`). Every refusal is
//! one of two constant texts; the card, the keys and the address never get into an error.
//!
//! Also here: [`verify_against_card`] (IK_B of RES_CONTACT against the card) and [`pin_status`]
//! (the pin of the address book by the onion address). The store method that `pin_status` reads
//! (`KeyStore.address_book_get_by_onion`) is reached through the trait [`AddressBookByOnion`],
//! implemented for `ReadOnlyStore` and `WriteTx` by their `address_book_get_by_onion`.

use myrtana_crypto::derive;
use myrtana_crypto::ed25519;
use myrtana_crypto::py_unicode;
use myrtana_store::read::{ReadOnlyStore, TABLE_CONTACTS};
use myrtana_store::write::WriteTx;
use myrtana_store::{IntegrityEvent, StoreError};
use sha3::{Digest, Sha3_256};
use std::fmt;

/// `card.CARD_PREFIX`.
pub const CARD_PREFIX: &str = "myrtana:";
/// `card.CARD_B32_LEN`: the Base32 characters after the prefix.
pub const CARD_B32_LEN: usize = 106;
/// `card.CARD_CHECKSUM_DOMAIN`.
pub const CARD_CHECKSUM_DOMAIN: &[u8] = b"myrtana-card-v1";

const KEY_LEN: usize = 32;
const CHECKSUM_LEN: usize = 2;
/// 66 bytes -> 106 Base32 characters.
const PAYLOAD_LEN: usize = 2 * KEY_LEN + CHECKSUM_LEN;
const B32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// `card._ERR_CARD`.
pub const ERR_CARD: &str = "contact card: invalid format";
/// `card._ERR_CARD_IK` (I2: an IK of small order).
pub const ERR_CARD_IK: &str = "contact card: invalid identity key";
/// `pin_status`: the address is not a canonical onion v3 address.
pub const ERR_ONION_ADDRESS: &str = "onion_address: not an onion v3 address";

/// The refusal of the card functions (Python `ValueError` with a constant text, [`Self::text`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CardError {
    /// `contact card: invalid format`.
    Format,
    /// `contact card: invalid identity key`.
    IdentityKey,
    /// `card._key`: a key that is not 32 bytes. The text is `"{name}: expected 32 bytes"`
    /// (`onion_pubkey`, `ik_pub`).
    KeyLength(&'static str),
}

impl CardError {
    /// The Python text verbatim.
    pub const fn text(self) -> &'static str {
        match self {
            CardError::Format => ERR_CARD,
            CardError::IdentityKey => ERR_CARD_IK,
            CardError::KeyLength(text) => text,
        }
    }
}

impl fmt::Display for CardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text())
    }
}

impl std::error::Error for CardError {}

/// The result of [`pin_status`] (`card.PIN_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PinStatus {
    /// `NONE`: no record for the address — the first introduction.
    None,
    /// `MATCH`: a record exists, the IK matches.
    Match,
    /// `MISMATCH`: a record exists, the IK is different — a refusal.
    Mismatch,
    /// `UNKNOWN`: the address book cannot be read (integrity) — a refusal.
    Unknown,
}

impl PinStatus {
    /// The Python string (`PIN_NONE` = `"NONE"`, ...).
    pub const fn as_str(self) -> &'static str {
        match self {
            PinStatus::None => "NONE",
            PinStatus::Match => "MATCH",
            PinStatus::Mismatch => "MISMATCH",
            PinStatus::Unknown => "UNKNOWN",
        }
    }
}

impl fmt::Display for PinStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The refusal of [`pin_status`]: a wrong argument (Python `ValueError`) or a store error that
/// Python does not turn into `PIN_UNKNOWN` (it propagates).
#[derive(Debug)]
pub enum PinError {
    /// `onion_address: not an onion v3 address`.
    BadAddress,
    /// `IK_B: expected 32 bytes`.
    BadIk,
    /// Any other store error, as it is.
    Store(StoreError),
}

impl fmt::Display for PinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PinError::BadAddress => f.write_str(ERR_ONION_ADDRESS),
            PinError::BadIk => f.write_str("IK_B: expected 32 bytes"),
            PinError::Store(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for PinError {}

/// `KeyStore.address_book_get_by_onion` (`storage.py:3720-3749`), only the `ik` of the row: one row
/// by the blind index of the canonical address; no row — `Ok(None)`; a row whose `row_mac`, form
/// or decrypted address does not match — [`StoreError::RowMac`] (table `contacts`) and the event
/// `STORE_INTEGRITY_FAILED` recorded by the implementation (as the Python store writes it); a
/// refused address — [`StoreError::InvalidInput`]. The state MAC of the table is not checked.
///
/// Implemented for `ReadOnlyStore` and `WriteTx` (their `address_book_get_by_onion`, the `ik` of
/// the returned contact); the event of a `RowMac` refusal is the caller's ([`pin_status`] appends
/// it to its `events`).
pub trait AddressBookByOnion {
    fn address_book_get_by_onion(
        &self,
        onion_address: &str,
    ) -> Result<Option<[u8; KEY_LEN]>, StoreError>;
}

impl AddressBookByOnion for ReadOnlyStore {
    fn address_book_get_by_onion(
        &self,
        onion_address: &str,
    ) -> Result<Option<[u8; KEY_LEN]>, StoreError> {
        Ok(ReadOnlyStore::address_book_get_by_onion(self, onion_address)?.map(|c| c.ik))
    }
}

impl AddressBookByOnion for WriteTx<'_> {
    fn address_book_get_by_onion(
        &self,
        onion_address: &str,
    ) -> Result<Option<[u8; KEY_LEN]>, StoreError> {
        Ok(WriteTx::address_book_get_by_onion(self, onion_address)?.map(|c| c.ik))
    }
}

/// Equality of two byte strings without an early exit (`hmac.compare_digest`; the values here
/// are public keys and a public checksum).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `card._checksum`: SHA3-256(`myrtana-card-v1` || onion_pubkey || ik_pub)[:2].
pub fn checksum(onion_pubkey: &[u8; KEY_LEN], ik_pub: &[u8; KEY_LEN]) -> [u8; CHECKSUM_LEN] {
    let mut h = Sha3_256::new();
    h.update(CARD_CHECKSUM_DOMAIN);
    h.update(onion_pubkey);
    h.update(ik_pub);
    let d = h.finalize();
    [d[0], d[1]]
}

/// `card._key`: exactly 32 bytes, else `"{name}: expected 32 bytes"`.
fn key(value: &[u8], text: &'static str) -> Result<[u8; KEY_LEN], CardError> {
    value.try_into().map_err(|_| CardError::KeyLength(text))
}

/// `card._point_ok`: a canonical encoding of a curve point (`ed25519_strict.decode_point`).
pub fn point_ok(data: &[u8]) -> bool {
    ed25519::check_point_encoding(data).is_ok()
}

/// `card._ik_ok` (I2): a strict Ed25519 public key (`ed25519_strict.check_public_key`: canonical,
/// on the curve, not of small order).
pub fn ik_ok(ik_pub: &[u8]) -> bool {
    ed25519::check_public_key(ik_pub).is_ok()
}

/// RFC 4648 Base32, upper case, without "=".
fn b32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(B32_ALPHABET[((acc >> bits) & 31) as usize]));
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(
            B32_ALPHABET[((acc << (5 - bits)) & 31) as usize],
        ));
    }
    out
}

/// The inverse of [`b32_encode`] for a body of the alphabet only: the whole bytes, the trailing
/// bits are dropped (as `base64.b32decode` of the padded body; the canonical form is checked by
/// the caller with a round trip).
fn b32_decode(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &c in body {
        let v = B32_ALPHABET.iter().position(|&a| a == c)? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    Some(out)
}

/// `card.encode_card`: the card of `onion_pubkey` and `ik_pub` (32 bytes each; otherwise
/// [`CardError::KeyLength`]). The points are not checked here: [`decode_card`] does that.
pub fn encode_card(onion_pubkey: &[u8], ik_pub: &[u8]) -> Result<String, CardError> {
    let onion_pubkey = key(onion_pubkey, "onion_pubkey: expected 32 bytes")?;
    let ik_pub = key(ik_pub, "ik_pub: expected 32 bytes")?;
    let mut payload = [0u8; PAYLOAD_LEN];
    payload[..KEY_LEN].copy_from_slice(&onion_pubkey);
    payload[KEY_LEN..2 * KEY_LEN].copy_from_slice(&ik_pub);
    payload[2 * KEY_LEN..].copy_from_slice(&checksum(&onion_pubkey, &ik_pub));
    let body = b32_encode(&payload);
    if body.len() != CARD_B32_LEN {
        // the format invariant
        return Err(CardError::Format);
    }
    Ok(format!("{CARD_PREFIX}{body}"))
}

/// `card.decode_card`: `(onion_pubkey, ik_pub)` of the card. The order of the checks is Python's:
/// strip, prefix, length and alphabet, Base32, canonical form, checksum, the two points
/// ([`CardError::Format`]), then the IK as a strict public key ([`CardError::IdentityKey`]).
pub fn decode_card(text: &str) -> Result<([u8; KEY_LEN], [u8; KEY_LEN]), CardError> {
    let text = text.trim_matches(py_unicode::is_space);
    // text[:len(CARD_PREFIX)].lower() != CARD_PREFIX (the slice is by code points)
    let prefix_chars = CARD_PREFIX.chars().count();
    let split = text
        .char_indices()
        .nth(prefix_chars)
        .map_or(text.len(), |(i, _)| i);
    let (head, rest) = text.split_at(split);
    let head_lower: String = head.chars().flat_map(char::to_lowercase).collect();
    if head_lower != CARD_PREFIX {
        return Err(CardError::Format);
    }
    let body: String = rest.chars().flat_map(char::to_uppercase).collect();
    if body.chars().count() != CARD_B32_LEN || !body.bytes().all(|c| B32_ALPHABET.contains(&c)) {
        return Err(CardError::Format);
    }
    let payload = b32_decode(body.as_bytes()).ok_or(CardError::Format)?;
    if payload.len() != PAYLOAD_LEN {
        return Err(CardError::Format);
    }
    // Canonical form: the trailing bits of the last character must be zero.
    if b32_encode(&payload) != body {
        return Err(CardError::Format);
    }
    let mut onion_pubkey = [0u8; KEY_LEN];
    let mut ik_pub = [0u8; KEY_LEN];
    onion_pubkey.copy_from_slice(&payload[..KEY_LEN]);
    ik_pub.copy_from_slice(&payload[KEY_LEN..2 * KEY_LEN]);
    if !ct_eq(&payload[2 * KEY_LEN..], &checksum(&onion_pubkey, &ik_pub)) {
        return Err(CardError::Format);
    }
    if !point_ok(&onion_pubkey) || !point_ok(&ik_pub) {
        return Err(CardError::Format);
    }
    if !ik_ok(&ik_pub) {
        return Err(CardError::IdentityKey);
    }
    Ok((onion_pubkey, ik_pub))
}

/// `card.onion_address_from_pubkey`: the canonical onion v3 address (`derive.onion_address`).
pub fn onion_address_from_pubkey(onion_pubkey: &[u8]) -> Result<String, CardError> {
    let pk = key(onion_pubkey, "onion_pubkey: expected 32 bytes")?;
    Ok(derive::onion_address(&pk))
}

/// `card.verify_against_card`: IK_B of RES_CONTACT equals the `ik_pub` of the card (without an
/// early exit). `false` is a refusal (the caller burns the nonce_A of the request); a value that
/// is not 32 bytes is `false`.
pub fn verify_against_card(card_pub: &[u8], ik_b: &[u8]) -> bool {
    card_pub.len() == KEY_LEN && ik_b.len() == KEY_LEN && ct_eq(card_pub, ik_b)
}

/// Python `except (storage.RowMacError, storage.CorruptedStoreError)` over [`StoreError`]
/// (`CorruptedStoreError` and its subclass `StorageVersionError`, the layout refusal).
fn is_unknown(e: &StoreError) -> bool {
    match e {
        StoreError::RowMac { .. }
        | StoreError::Corrupted(_)
        | StoreError::VersionChanged
        | StoreError::Layout { .. } => true,
        StoreError::WithEvents { source, .. } => is_unknown(source),
        _ => false,
    }
}

/// A `RowMacError(table="contacts")` of `address_book_get_by_onion`: Python writes one
/// `STORE_INTEGRITY_FAILED` for it inside the store method (`storage.py:3737`, `:3743`, `:3747`);
/// a `CorruptedStoreError` (layout, unreadable book) has no event.
fn is_contacts_row_mac(e: &StoreError) -> bool {
    match e {
        StoreError::RowMac { table, .. } => *table == TABLE_CONTACTS,
        StoreError::WithEvents { source, .. } => is_contacts_row_mac(source),
        _ => false,
    }
}

pub(crate) fn is_value_error(e: &StoreError) -> bool {
    match e {
        StoreError::InvalidInput(_) => true,
        StoreError::WithEvents { source, .. } => is_value_error(source),
        _ => false,
    }
}

/// `card.pin_status`: the pin of the address book by the onion address. The address is parsed
/// first (`derive.onion_pubkey_from_address`, else [`PinError::BadAddress`]), then IK_B
/// ([`PinError::BadIk`]), then one row is read. No row — [`PinStatus::None`]; the IK of the row
/// equals IK_B — [`PinStatus::Match`], else [`PinStatus::Mismatch`]; a damaged row or an
/// unreadable book (`RowMacError`, `CorruptedStoreError`) — [`PinStatus::Unknown`] (a damaged row
/// is never `None`); the address refused by the store — [`PinError::BadAddress`]; any other store
/// error — [`PinError::Store`].
///
/// A damaged row (`RowMacError`, table `contacts`) appends exactly one `STORE_INTEGRITY_FAILED`
/// to `events`: the event Python writes inside `address_book_get_by_onion`
/// (`storage.py:3720-3749`) before `pin_status` turns the refusal into `PIN_UNKNOWN`
/// (`card.py:158-161`). Nothing else appends an event.
pub fn pin_status<S: AddressBookByOnion + ?Sized>(
    store: &S,
    onion_address: &str,
    ik_b: &[u8],
    events: &mut Vec<IntegrityEvent>,
) -> Result<PinStatus, PinError> {
    if derive::onion_pubkey_from_address(onion_address).is_err() {
        return Err(PinError::BadAddress);
    }
    if ik_b.len() != KEY_LEN {
        return Err(PinError::BadIk);
    }
    match store.address_book_get_by_onion(onion_address) {
        Ok(None) => Ok(PinStatus::None),
        Ok(Some(ik)) => Ok(if ct_eq(&ik, ik_b) {
            PinStatus::Match
        } else {
            PinStatus::Mismatch
        }),
        Err(e) if is_unknown(&e) => {
            if is_contacts_row_mac(&e) {
                events.push(IntegrityEvent::row_rejected(TABLE_CONTACTS));
            }
            Ok(PinStatus::Unknown)
        }
        Err(e) if is_value_error(&e) => Err(PinError::BadAddress),
        Err(e) => Err(PinError::Store(e)),
    }
}
