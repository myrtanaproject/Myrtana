//! The node layer of the contact card (task 229, step 5.7): the card against the store, without
//! the network.
//!
//! Format 2: the node-thread functions of `core_entry.py` that `node_layer.NodeLayer.run`
//! executes over the open store — `_own_card_in_node`, `_card_conflict`, `_card_prepare_in_node`,
//! `_card_add_in_node` — and the parsing step of `_card_import_prepare`; the error codes of
//! `node_layer.NodeError`.
//!
//! # What is not here
//!
//! The owner thread of `node_layer.py` (`ThreadPoolExecutor(max_workers=1)`, the queue of the
//! calls): in Rust the store is owned (`&mut WriteStore`, `with_write_transaction`), and the
//! caller runs these functions where it holds the store. The Safety Number and the token of
//! `_card_import_prepare` are the core's (`myrtana_crypto::safety_number`).
//!
//! The store is reached through small traits over the methods of `myrtana-store`: [`NodeSeeds`]
//! (`ReadOnlyStore::node_seeds`), [`AddressBookAdd`] (`WriteTx::address_book_add`),
//! [`AddressBookByOnion`] and [`AddressBookHas`] (`address_book_get_by_onion` /
//! `address_book_has` of `ReadOnlyStore` and `WriteTx`).

use crate::card::{self, AddressBookByOnion, PinError, PinStatus};
use myrtana_crypto::Key32;
use myrtana_crypto::ed25519;
use myrtana_store::read::{self, ReadOnlyStore};
use myrtana_store::write::WriteTx;
use myrtana_store::{IntegrityEvent, StoreError};
use std::fmt;

const KEY_LEN: usize = 32;

/// `node_layer.NodeError.code`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeErrorCode {
    WrongPassword,
    NoStoreFile,
    BadPassword,
    StorageError,
    NodeAlreadyOpen,
    NodeNotOpen,
    NodeBusy,
    Internal,
}

impl NodeErrorCode {
    /// The Python code verbatim.
    pub const fn as_str(self) -> &'static str {
        match self {
            NodeErrorCode::WrongPassword => "WRONG_PASSWORD",
            NodeErrorCode::NoStoreFile => "NO_STORE_FILE",
            NodeErrorCode::BadPassword => "BAD_PASSWORD",
            NodeErrorCode::StorageError => "STORAGE_ERROR",
            NodeErrorCode::NodeAlreadyOpen => "NODE_ALREADY_OPEN",
            NodeErrorCode::NodeNotOpen => "NODE_NOT_OPEN",
            NodeErrorCode::NodeBusy => "NODE_BUSY",
            NodeErrorCode::Internal => "INTERNAL",
        }
    }

    /// `NodeLayer.open`: the refusal of the opening as the code (`node_layer.py:97-114`):
    /// the missing file — `NO_STORE_FILE`; `WrongPasswordError` — `WRONG_PASSWORD`; the password
    /// refused before the file (`ValueError`) — `BAD_PASSWORD`; any other store error —
    /// `STORAGE_ERROR`.
    pub fn of_open_error(e: &StoreError) -> NodeErrorCode {
        match e {
            StoreError::NotFound => NodeErrorCode::NoStoreFile,
            StoreError::WrongPassword => NodeErrorCode::WrongPassword,
            StoreError::Crypto(_) => NodeErrorCode::BadPassword,
            StoreError::WithEvents { source, .. } => Self::of_open_error(source),
            _ => NodeErrorCode::StorageError,
        }
    }
}

impl fmt::Display for NodeErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The refusal codes of the card import (`core_entry.py`, `CoreError` codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CardImportCode {
    /// `BAD_ARG`: the card does not parse, or `pin_status` refused the arguments.
    BadArg,
    /// `PIN_MISMATCH`: another IK is recorded for the address.
    PinMismatch,
    /// `CONTACT_EXISTS`: the same pair exists, or the IK is in the book under another address.
    ContactExists,
    /// `STORAGE_ERROR`: the row is damaged or the book cannot be read (`PIN_UNKNOWN`).
    StorageError,
    /// `NODE_NEEDS_MNEMONIC`: the store has no node seeds.
    NodeNeedsMnemonic,
    /// `OWN_CARD`: the card of the node itself.
    OwnCard,
}

impl CardImportCode {
    /// The Python code verbatim.
    pub const fn as_str(self) -> &'static str {
        match self {
            CardImportCode::BadArg => "BAD_ARG",
            CardImportCode::PinMismatch => "PIN_MISMATCH",
            CardImportCode::ContactExists => "CONTACT_EXISTS",
            CardImportCode::StorageError => "STORAGE_ERROR",
            CardImportCode::NodeNeedsMnemonic => "NODE_NEEDS_MNEMONIC",
            CardImportCode::OwnCard => "OWN_CARD",
        }
    }
}

impl fmt::Display for CardImportCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `KeyStore.node_seeds`: `(ik_seed, onion_seed)` or `None`.
pub trait NodeSeeds {
    fn node_seeds(&self) -> Result<Option<(Key32, Key32)>, StoreError>;
}

impl NodeSeeds for ReadOnlyStore {
    fn node_seeds(&self) -> Result<Option<(Key32, Key32)>, StoreError> {
        ReadOnlyStore::node_seeds(self)
    }
}

/// `KeyStore.address_book_has` (`storage.py:3701-3717`): a row of the IK with a valid `row_mac`
/// (`present`). No row — `present: false`, no event; a damaged row — `present: false` and one
/// `STORE_INTEGRITY_FAILED` event (table `contacts`) that Python writes to its log
/// (`storage.py:3716`) and the store returns. Implemented for `ReadOnlyStore` and `WriteTx`.
pub trait AddressBookHas {
    fn address_book_has(&self, ik: &[u8; KEY_LEN]) -> Result<read::AddressBookHas, StoreError>;
}

impl AddressBookHas for ReadOnlyStore {
    fn address_book_has(&self, ik: &[u8; KEY_LEN]) -> Result<read::AddressBookHas, StoreError> {
        ReadOnlyStore::address_book_has(self, ik)
    }
}

impl AddressBookHas for WriteTx<'_> {
    fn address_book_has(&self, ik: &[u8; KEY_LEN]) -> Result<read::AddressBookHas, StoreError> {
        WriteTx::address_book_has(self, ik)
    }
}

/// `KeyStore.address_book_add` (`storage.py:3617-3650`).
pub trait AddressBookAdd {
    fn address_book_add(
        &mut self,
        ik: &[u8; KEY_LEN],
        onion_address: &str,
        display_name: &str,
        added_at_ms: i64,
    ) -> Result<(), StoreError>;
}

impl AddressBookAdd for WriteTx<'_> {
    fn address_book_add(
        &mut self,
        ik: &[u8; KEY_LEN],
        onion_address: &str,
        display_name: &str,
        added_at_ms: i64,
    ) -> Result<(), StoreError> {
        WriteTx::address_book_add(self, ik, onion_address, display_name, added_at_ms)
    }
}

/// `core_entry._own_card_in_node`: the card of the node itself from its seeds (the IK and the
/// onion public key, both `ed25519::public_from_seed` = B * clamp(SHA-512(seed)[:32])), or `None`
/// when the store has no seeds. The seeds are erased on drop.
pub fn own_card<S: NodeSeeds + ?Sized>(store: &S) -> Result<Option<String>, StoreError> {
    let Some((ik_seed, onion_seed)) = store.node_seeds()? else {
        return Ok(None);
    };
    let ik_pub = ed25519::public_from_seed(&ik_seed);
    let onion_pub = ed25519::public_from_seed(&onion_seed);
    drop((ik_seed, onion_seed));
    // Both keys are 32 bytes: `encode_card` cannot refuse.
    Ok(card::encode_card(&onion_pub, &ik_pub).ok())
}

/// `_card_import_prepare`, the parsing step: `decode_card`, then the onion address of the card.
/// Any refusal is `BAD_ARG` (the text of the card does not get into the error).
pub fn parse_card_for_import(card_text: &str) -> Result<(String, [u8; KEY_LEN]), CardImportCode> {
    let (onion_pub, ik_pub) = card::decode_card(card_text).map_err(|_| CardImportCode::BadArg)?;
    let onion = card::onion_address_from_pubkey(&onion_pub).map_err(|_| CardImportCode::BadArg)?;
    Ok((onion, ik_pub))
}

/// `core_entry._card_conflict`: the refusal code of the import, or `None` (it can be added).
/// `pin_status` refused the arguments — `BAD_ARG`; `MISMATCH` — `PIN_MISMATCH`; `MATCH` —
/// `CONTACT_EXISTS`; `UNKNOWN` — `STORAGE_ERROR`; then the IK already in the book —
/// `CONTACT_EXISTS`. A store error that `pin_status` / `address_book_has` propagate is returned
/// as it is (`NodeLayer.run` makes it `STORAGE_ERROR`).
///
/// A damaged row of `ik_pub` is not in the book for `address_book_has` (`None` here, as in
/// Python); its `STORE_INTEGRITY_FAILED`, which the Python store writes to the log inside
/// `address_book_has` (`storage.py:3716`, called at `core_entry.py:525`), is appended to
/// `events` for the caller to record. A damaged row of `onion_address` is `PIN_UNKNOWN` →
/// `STORAGE_ERROR`; its one `STORE_INTEGRITY_FAILED` (written by Python inside
/// `address_book_get_by_onion`, `storage.py:3720-3749`, called from `card.pin_status` at
/// `core_entry.py:516`) is appended to `events` by [`card::pin_status`].
pub fn card_conflict<S: AddressBookByOnion + AddressBookHas + ?Sized>(
    store: &S,
    onion_address: &str,
    ik_pub: &[u8; KEY_LEN],
    events: &mut Vec<IntegrityEvent>,
) -> Result<Option<CardImportCode>, StoreError> {
    let status = match card::pin_status(store, onion_address, ik_pub, events) {
        Ok(s) => s,
        Err(PinError::BadAddress | PinError::BadIk) => return Ok(Some(CardImportCode::BadArg)),
        Err(PinError::Store(e)) => return Err(e),
    };
    match status {
        PinStatus::Mismatch => return Ok(Some(CardImportCode::PinMismatch)),
        PinStatus::Match => return Ok(Some(CardImportCode::ContactExists)),
        PinStatus::Unknown => return Ok(Some(CardImportCode::StorageError)),
        PinStatus::None => {}
    }
    let has = store.address_book_has(ik_pub)?;
    events.extend(has.events);
    if has.present {
        return Ok(Some(CardImportCode::ContactExists));
    }
    Ok(None)
}

/// `core_entry._card_prepare_in_node`: `Err(code)` or `Ok(IK of the node)`. No seeds —
/// `NODE_NEEDS_MNEMONIC`; the card of the node itself (`ik_pub` = IK of the node, compared
/// without an early exit) — `OWN_CARD`, before the conflicts of the book; then
/// [`card_conflict`] (its events are appended to `events`).
pub fn card_prepare<S: NodeSeeds + AddressBookByOnion + AddressBookHas + ?Sized>(
    store: &S,
    onion_address: &str,
    ik_pub: &[u8; KEY_LEN],
    events: &mut Vec<IntegrityEvent>,
) -> Result<Result<[u8; KEY_LEN], CardImportCode>, StoreError> {
    let Some((ik_seed, _onion_seed)) = store.node_seeds()? else {
        return Ok(Err(CardImportCode::NodeNeedsMnemonic));
    };
    let ik_node = ed25519::public_from_seed(&ik_seed);
    drop(ik_seed);
    if card::ct_eq(&ik_node, ik_pub) {
        return Ok(Err(CardImportCode::OwnCard));
    }
    if let Some(code) = card_conflict(store, onion_address, ik_pub, events)? {
        return Ok(Err(code));
    }
    Ok(Ok(ik_node))
}

/// `core_entry._card_add_in_node`: a repeated [`card_conflict`] and the write
/// (`address_book_add`). `None` — written; `KeyExistsError` of the write — `CONTACT_EXISTS`;
/// `ValueError` of the write ([`StoreError::InvalidInput`]: `display_name` empty, over 64
/// characters or with a control character, `added_at_ms` negative) — `BAD_ARG`
/// (`core_entry.py:550-562`), refused before the store is touched; any other store error is
/// returned as it is. The events of [`card_conflict`] are appended to
/// `events` (a damaged row of `ik_pub`: the event, then the write refused by the PK —
/// `CONTACT_EXISTS`, as in Python).
pub fn card_add<S: AddressBookByOnion + AddressBookHas + AddressBookAdd + ?Sized>(
    store: &mut S,
    onion_address: &str,
    ik_pub: &[u8; KEY_LEN],
    display_name: &str,
    added_at_ms: i64,
    events: &mut Vec<IntegrityEvent>,
) -> Result<Option<CardImportCode>, StoreError> {
    if let Some(code) = card_conflict(store, onion_address, ik_pub, events)? {
        return Ok(Some(code));
    }
    match store.address_book_add(ik_pub, onion_address, display_name, added_at_ms) {
        Ok(()) => Ok(None),
        Err(StoreError::KeyExists(_)) => Ok(Some(CardImportCode::ContactExists)),
        Err(e) if card::is_value_error(&e) => Ok(Some(CardImportCode::BadArg)),
        Err(e) => Err(e),
    }
}
