//! Step 4.4 (task 212): the core of writing `keys.sqlite` format 2 (`docs/keystore-format-v2.md`,
//! section 12; `storage.py` revision `b5dd3b9865a96a2a`).
//!
//! # Transaction model (12.1, owner's decisions Q12, Q14)
//!
//! Every write goes through one function, [`with_write_transaction`], the counterpart of
//! `KeyStore.transaction()` (`storage.py:1827-1882`):
//!
//! 1. `BEGIN IMMEDIATE` (an `SQLITE_BUSY` after the 5 s busy timeout leaves before any write);
//! 2. the body: the operations of [`WriteTx`]. Before the first write to a table with a state MAC
//!    the state MAC of that table is compared with the file (as the wrappers `_prekeys_write`,
//!    `_alice_write`, `_epoch_write`, `_sq_tx`, `_ct_tx`; `_phr_write` also checks every row MAC),
//!    and the table is marked as changed;
//! 3. before `COMMIT`: the state MAC of every changed table is recomputed from the `row_mac` read
//!    from the file in the same transaction and written to `meta`, in the order of
//!    `storage.py:1847-1858`: `prekeys`, `alice_pool`, `pending_hard_reset`, `epoch_keys`,
//!    `send_queue`, `contacts` (12.4). `meta_mac` is never rewritten (it depends only on
//!    `format_version` and `kek_salt`);
//! 4. `COMMIT`;
//! 5. an error of the body, of the recomputation or of `COMMIT` — `ROLLBACK` of the whole
//!    transaction (the `UPDATE meta` of other tables included), and the ORIGINAL error is returned:
//!    a failure of `ROLLBACK` itself is swallowed (Q14; Python lets it replace the original error
//!    at `:1860`, R5 in 12.6). A panic in the body also rolls back (drop guard).
//!
//! Writing in a foreign transaction (Python mode B/C, 12.1) does not exist (Q12, R2): every write
//! operation is a method of [`WriteTx`], which exists only inside [`with_write_transaction`], and
//! a nested transaction is impossible by borrowing (the closure gets `&mut WriteTx`, not the
//! store). The Python checks "`... is written only inside transaction()`" (R8, R9) therefore hold
//! by type.
//!
//! Q13 (owner's decision, task 211): the state MAC of a table is checked once, before its first
//! write in the transaction, and not again after it changed in the same transaction (the "dirty"
//! flag); reads inside the transaction follow the same rule, and the state MAC of a changed table
//! is recomputed before `COMMIT` with the changes. This is what the pool and the epochs do in
//! Python, and what [`WriteTx::collect_alice_pool`], [`WriteTx::collect_epoch_keys`] and
//! [`WriteTx::collect_prekeys`] do here. For `prekeys` this departs from Python on purpose:
//! Python's `_sweep_prekeys` checks the state MAC unconditionally (`storage.py:4137` →
//! `_verify_rows` → `_verify_state`, R6), so there a collection after a change of `prekeys` in the
//! same transaction fails with `state MAC of the prekey table does not match`; in Rust it
//! succeeds (12.6). The row MACs of `prekeys` are checked by the collection as before.
//!
//! # Operations and guards (12.2)
//!
//! Every `UPDATE`/`DELETE` of a row with a `row_mac` is preceded by the check of that row
//! (`row_mac` and the form of the fields) and carries a guard in its `WHERE` (`ver`, and the old
//! status where Python has it); `rowcount != 1` is `RowMacError` with the Python text. The new
//! `row_mac` and `ver + 1` are written in the same statement as the data.
//!
//! # Opening for writing and the hot journal (Q15)
//!
//! [`open_for_write`] opens the file read-write (never creates it), with `secure_delete = ON`
//! (`storage.py:1506`), `synchronous = FULL` (Q17) and a 5 s busy timeout, then runs the checks
//! of the read-only opening ([`crate::read`]) in one read transaction. If a crash left a hot
//! journal (`keys.sqlite-journal`), SQLite rolls it back at the first read of this read-write
//! connection (before the checks): the file is back in the state before the interrupted
//! transaction, which was consistent (its state MACs match its rows), and the checks run on it as
//! usual; the next writes recompute the state MACs as usual. The read-only path ([`crate::read`])
//! cannot roll a journal back and refuses (SQLite error); the rollback is the write path's.
//!
//! # Random numbers
//!
//! The crate has no random source (no `getrandom` in the lock file). The 12-byte AEAD nonces come
//! from the [`NonceSource`] given to [`open_for_write`]: the OS CSPRNG in production (Python
//! `os.urandom(NONCE_LEN)`), a fixed sequence in tests (R11).
//!
//! # Field keys (task 212b)
//!
//! The address book fields and the chat body are sealed under keys derived from the KEK at
//! opening, as Python does in `KeyStore.open` (`storage.py:1485-1488`): K_field and K_blind
//! (`derive_contacts_keys`), K_body (`derive_messages_key`). They are not parameters of the
//! operations: a key given by the caller could write a row that the store cannot decrypt.
//!
//! # Task 212v
//!
//! The garbage collection (`collect_*`, `storage.py:2484-2522`, `:4117-4228`) and the collection
//! at opening with `now_ms` ([`open_for_write_at`], `storage.py:1650-1656`); the write methods of
//! the tables without MAC 5-12 (`time_floor`, `err_throttle`, `nonce_cache`, `rejected_contacts`,
//! `bob_cooldown`, `msg_id_cache`, `pending_requests`, `outbound_pending`;
//! `storage.py:2820-3037`). These tables have no `row_mac` and no state MAC (12.4): nothing is
//! recomputed, and their methods return the `rowcount` as Python does instead of refusing
//! `rowcount != 1`.
//!
//! # Not here
//!
//! `check_ack_bundle` (protocol layer: parsing, signature, `outbound_pending`, the pool refill;
//! not a part of the group H2, see [`deliver_queued_message`]); the reads of the tables 5-12;
//! access rights (4.5).
//!
//! # The writer lock (task 218, step 4.8)
//!
//! [`open_for_write`] / [`open_for_write_at`] lock the profile folder (the parent of `path`)
//! before the file is opened read-write and keep the lock in the [`WriteStore`] until it is
//! dropped (after the connection is closed). A second opening for writing of the same profile —
//! from another process or from this one — is refused at once with [`StoreError::Locked`]; it
//! does not wait and does not touch the file. The read-only path ([`crate::read`]) does not lock.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use hmac::{Hmac, Mac};
use myrtana_crypto::labels::{CONTACTS_AAD_PREFIX, CONTACTS_BLIND_PREFIX};
use myrtana_crypto::{Key32, aead, keystore};
use myrtana_memlock::profile_lock::{self, ProfileLock, ProfileLockError};
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, ToSql};
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::mac::{
    self, AlicePoolStatus, CONTACT_ID_LEN, CONTACT_INDEX_LEN, CONTACT_NAME_CT_MAX,
    CONTACT_NAME_CT_MIN, CONTACT_ONION_CT_LEN, EPOCH_ID_LEN, IntegrityMacKey, KEY_ID_LEN, MAC_LEN,
    MESSAGE_BODY_MAX, MESSAGE_BODY_MIN, MSG_ID_LEN, MacInputError, MessageDirection, MessageStatus,
    NONCE_LEN, PHR_NONCE_A_LEN, PHR_REQUEST_LENS, PrekeyStatus, SendQueueStatus, StatusMacKey,
};
use crate::read::{
    self, KekSource, LAYOUT_MISMATCH, TABLE_ALICE_POOL, TABLE_CONTACTS, TABLE_EPOCH_KEYS,
    TABLE_PENDING_HARD_RESET, TABLE_PREKEYS, TABLE_SEND_QUEUE, Val,
};
use crate::wrap::{self, WrapError};
use crate::{IntegrityEvent, StoreError};

// --------------------------------------------------------------------------- constants

/// `storage.TABLE_MESSAGES`: `RowMacError.table` of a `messages` row.
pub const TABLE_MESSAGES: &str = "messages";
/// `storage.ALICE_POOL_SIZE`: the keys of one bundle, and the most AVAILABLE keys of a contact.
pub const ALICE_POOL_SIZE: usize = 100;
/// `storage.ALICE_NONCE_A_LEN`.
pub const ALICE_NONCE_A_LEN: usize = 32;
/// `outbox.QUEUE_DAYS_MS`: the delivery period of a queued message, 518400 s.
pub const QUEUE_DAYS_MS: i64 = 518_400 * 1000;
/// `storage.MAX_SQL_INT`.
const MAX_SQL_INT: i64 = i64::MAX;
/// `protocol_a._MAX_TIME_MS` (the check of `add_outbound`).
const MAX_TIME_MS: i64 = 1 << 62;
/// `storage._LAYOUT_MARKERS` (`:697-698`).
const LAYOUT_MARKERS: [&str; 4] = [
    "no such table",
    "no such column",
    "has no column named",
    "values were supplied",
];
/// `protocol_a.STATUS_OPEN` of `outbound_pending`.
const OUTBOUND_OPEN: &str = "OPEN";
/// The values of `outbound_pending.status` (the `CHECK` of the table, `schema.rs`).
const OUTBOUND_STATUSES: [&str; 3] = ["OPEN", "CLOSED", "EXPIRED_ON_RECIPIENT"];
/// `storage.KEY_RETENTION_MS` = `KEY_W_MS + KEY_D_MS` (`:1454-1456`): W 604800 s + D 300 s.
const KEY_RETENTION_MS: i64 = (604_800 + 300) * 1000;
/// `storage.CONTACT_ONION_LEN`: 56 base32 characters + ".onion".
const CONTACT_ONION_LEN: usize = 62;
/// `storage.ONION_SUFFIX`.
const ONION_SUFFIX: &str = ".onion";
/// `storage.CONTACT_NAME_MAX`: `display_name` 1..64 code points.
const CONTACT_NAME_MAX: usize = 64;
/// `storage.CT_FIELD_ONION` / `CT_FIELD_NAME`: the field label in the AAD of `contacts`.
const CT_FIELD_ONION: u8 = 0x01;
const CT_FIELD_NAME: u8 = 0x02;
/// `storage.MESSAGE_TEXT_MIN` / `MESSAGE_TEXT_MAX`: bytes of UTF-8.
const MESSAGE_TEXT_MIN: usize = 1;
const MESSAGE_TEXT_MAX: usize = 4096;
/// `storage._NONCE_A_LEN`: nonce_A of the protocol (`wire.NONCE_LEN`), not the AEAD nonce.
const NONCE_A_LEN: usize = 32;
/// `storage._sql_int(now_ms, 0)` refusal of the collection and of `floor_advance`.
const NOW_MS_TEXT: &str = "now_ms: an integer 0..2^63-1";

/// Task 225b: a `pending_hard_reset` row of `pending_hard_reset_get` (`storage.py:2020-2027`):
/// Python's tuple `(ik_a, nonce_a, created_at_ms, received_at_ms, expires_at_ms, request)` after
/// the check of the row MAC (and the state MAC unless the table has changed in the transaction).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingHardResetRow {
    pub ik_a: [u8; CONTACT_ID_LEN],
    pub nonce_a: [u8; PHR_NONCE_A_LEN],
    pub created_at_ms: i64,
    pub received_at_ms: i64,
    pub expires_at_ms: i64,
    /// 171 bytes (REQ_BUNDLE, scenario A) or 3731 (RES_CONTACT, scenario B).
    pub request: Vec<u8>,
}

// ------------------------------------------------------------------------------ nonces

/// The source of the 12-byte AEAD nonces of the writes. Every call must return a fresh value: the
/// OS CSPRNG in production. A closure `FnMut() -> [u8; 12]` is a source.
pub trait NonceSource {
    /// A fresh nonce.
    fn nonce(&mut self) -> [u8; NONCE_LEN];
}

impl<F: FnMut() -> [u8; NONCE_LEN]> NonceSource for F {
    fn nonce(&mut self) -> [u8; NONCE_LEN] {
        self()
    }
}

// ------------------------------------------------------------------------------ errors

fn row_mac_err(table: &'static str, text: impl Into<String>) -> StoreError {
    StoreError::RowMac {
        table,
        text: text.into(),
    }
}

fn input(e: MacInputError) -> StoreError {
    StoreError::InvalidInput(e.text())
}

fn wrap_err(e: WrapError) -> StoreError {
    match e {
        WrapError::Input(e) => input(e),
        WrapError::Open { table, text } => row_mac_err(table, text),
        WrapError::Seal => StoreError::Crypto(myrtana_crypto::CryptoError::AeadSeal),
    }
}

/// `storage._layout_guard` / `_is_layout_error` (`:701-724`): an SQLite error caused by the layout
/// of the tables is `CorruptedStoreError("table layout does not match the format")`; a constraint
/// violation and the other errors ("database is locked", I/O) stay as they are.
///
/// Task 224: an error of `sqlite3_prepare` with an offset in the SQL ("no such column: row_mac",
/// "no such table", "has no column named") comes from rusqlite as [`rusqlite::Error::SqlInputError`],
/// not as `SqliteFailure` (Python: `sqlite3.OperationalError`); both are looked at.
pub(crate) fn layout_guard(e: rusqlite::Error) -> StoreError {
    let (code, msg) = match &e {
        rusqlite::Error::SqliteFailure(f, msg) => (f.code, msg.as_deref()),
        rusqlite::Error::SqlInputError { error, msg, .. } => (error.code, Some(msg.as_str())),
        _ => return StoreError::Sqlite(e),
    };
    match code {
        ErrorCode::ConstraintViolation => {}
        ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt => {
            return StoreError::Corrupted(LAYOUT_MISMATCH);
        }
        _ => {
            if let Some(m) = msg {
                let m = m.to_lowercase();
                if LAYOUT_MARKERS.iter().any(|k| m.contains(k)) {
                    return StoreError::Corrupted(LAYOUT_MISMATCH);
                }
            }
        }
    }
    StoreError::Sqlite(e)
}

/// `sqlite3.IntegrityError`: any constraint violation (primary key, `CHECK`, `NOT NULL`).
fn is_constraint(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(f, _) if f.code == ErrorCode::ConstraintViolation)
}

/// A checked `alice_pool` row: (key_id, status, ver, received_at_ms, deprecated_at_ms).
type AliceRow = ([u8; KEY_ID_LEN], AlicePoolStatus, i64, i64, Option<i64>);
/// A checked `send_queue` row: (msg_id, status, created_at_ms, ver).
type SqRow = ([u8; MSG_ID_LEN], SendQueueStatus, i64, i64);
/// A checked `send_queue` row with its payload blob: (status, created_at_ms, blob, ver).
type SqRowBlob = (SendQueueStatus, i64, Option<Vec<u8>>, i64);

/// `ver >= MAX_SQL_INT` of Python (`ver` is at most `i64::MAX` here).
fn exhausted(ver: i64) -> Result<(), StoreError> {
    if ver == MAX_SQL_INT {
        Err(StoreError::Storage("row version counter exhausted"))
    } else {
        Ok(())
    }
}

/// `(old, new) not in ALICE_TRANSITIONS` (`storage.py:357-358`, `:2445-2446`): the Python text
/// `f"pool transition {old} → {new_status} is forbidden"` of a forbidden pair, `None` for
/// AVAILABLE → USED and AVAILABLE → DEPRECATED.
fn alice_forbidden_transition(old: AlicePoolStatus, new: AlicePoolStatus) -> Option<&'static str> {
    use AlicePoolStatus::{Available as A, Deprecated as D, Used as U};
    Some(match (old, new) {
        (A, U) | (A, D) => return None,
        (A, A) => "pool transition AVAILABLE → AVAILABLE is forbidden",
        (U, A) => "pool transition USED → AVAILABLE is forbidden",
        (U, U) => "pool transition USED → USED is forbidden",
        (U, D) => "pool transition USED → DEPRECATED is forbidden",
        (D, A) => "pool transition DEPRECATED → AVAILABLE is forbidden",
        (D, U) => "pool transition DEPRECATED → USED is forbidden",
        (D, D) => "pool transition DEPRECATED → DEPRECATED is forbidden",
    })
}

/// `KeyStore._alice_expired` (`storage.py:2114-2123`); the boundary is inclusive. Python integers
/// do not overflow: a sum past `i64::MAX` is never exceeded by `now_ms` (`false`).
fn alice_expired(status: AlicePoolStatus, received: i64, dep: Option<i64>, now_ms: i64) -> bool {
    let after = |t: i64| t.checked_add(KEY_RETENTION_MS).is_some_and(|d| now_ms > d);
    match status {
        AlicePoolStatus::Deprecated => dep.is_some_and(after),
        AlicePoolStatus::Used => after(received),
        AlicePoolStatus::Available => false,
    }
}

/// `storage._check_contact_onion` (`:1115-1127`): the canonical onion v3 record
/// (`derive.onion_pubkey_from_address`: lower case, 56 base32 characters, ".onion", version 3,
/// checksum), then the form `_contact_onion_shape_ok` (62 characters, suffix). Constant text.
pub(crate) fn check_contact_onion(value: &str) -> Result<(), StoreError> {
    let bad = StoreError::InvalidInput("onion_address: not an onion v3 address");
    if myrtana_crypto::derive::onion_pubkey_from_address(value).is_err() {
        return Err(bad);
    }
    if value.chars().count() != CONTACT_ONION_LEN || !value.ends_with(ONION_SUFFIX) {
        return Err(bad);
    }
    Ok(())
}

/// `_contacts_blind_index_canonical` (`storage.py:1183-1188`) for an address that passed
/// [`check_contact_onion`]: HMAC-SHA256(K_blind, `"myrtana-v2-contacts-blind-onion"` ‖
/// ASCII(onion)).
pub(crate) fn contacts_blind_index(blind: &Key32, onion: &str) -> [u8; CONTACT_INDEX_LEN] {
    let mut h =
        Hmac::<Sha256>::new_from_slice(blind.expose_secret()).expect("HMAC accepts any key");
    h.update(CONTACTS_BLIND_PREFIX);
    h.update(onion.as_bytes());
    h.finalize().into_bytes().into()
}

/// `storage._check_contact_name` (`:1144-1153`) with `_contact_name_shape_ok` (`:1130-1141`):
/// NFC, then 1..64 code points without Unicode Cc (`char::is_control` is exactly the general
/// category Cc). A Rust `&str` is always UTF-8. Constant text.
fn check_contact_name(value: &str) -> Result<String, StoreError> {
    let value: String = value.nfc().collect();
    let n = value.chars().count();
    if !(1..=CONTACT_NAME_MAX).contains(&n) || value.chars().any(char::is_control) {
        return Err(StoreError::InvalidInput(
            "display_name: 1..64 characters, no control characters, UTF-8",
        ));
    }
    Ok(value)
}

// ------------------------------------------------------------------------------ tables

/// The tables with a state MAC, in the order of the recomputation before `COMMIT`
/// (`storage.py:1847-1858`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Table {
    Prekeys = 0,
    AlicePool = 1,
    PendingHardReset = 2,
    EpochKeys = 3,
    SendQueue = 4,
    Contacts = 5,
}

const RECOMPUTE_ORDER: [Table; 6] = [
    Table::Prekeys,
    Table::AlicePool,
    Table::PendingHardReset,
    Table::EpochKeys,
    Table::SendQueue,
    Table::Contacts,
];

/// The `meta` name, `RowMacError.table` and the Python texts of one table.
struct TableInfo {
    meta_name: &'static str,
    table: &'static str,
    /// The `SELECT` of the state MAC (row MACs in the state order); `pending_hard_reset`: all the
    /// columns of `_phr_raw_rows`, `ik_a` first and `row_mac` last.
    state_sql: &'static str,
    /// `None` for `prekeys` (Python reads it without checking that the table exists).
    exists_name: Option<&'static str>,
    cannot_read: &'static str,
    invalid_form: &'static str,
    mismatch: &'static str,
    missing: &'static str,
    /// `send_queue` and `contacts` refuse a missing `meta` row with the "missing" text before the
    /// comparison; the others with the "does not match" text.
    missing_row_is_missing: bool,
}

impl Table {
    fn info(self) -> TableInfo {
        match self {
            // :1717-1750
            Table::Prekeys => TableInfo {
                meta_name: read::META_PREKEYS_STATE,
                table: TABLE_PREKEYS,
                state_sql: "SELECT row_mac FROM prekeys ORDER BY contact_id, key_id",
                exists_name: None,
                cannot_read: read::PREKEYS_CANNOT_BE_READ,
                invalid_form: "row_mac: invalid form",
                mismatch: "state MAC of the prekey table does not match",
                missing: "state MAC of the prekey table is missing",
                missing_row_is_missing: false,
            },
            // :2126-2185
            Table::AlicePool => TableInfo {
                meta_name: read::META_ALICE_STATE,
                table: TABLE_ALICE_POOL,
                state_sql: "SELECT row_mac FROM alice_pool ORDER BY contact_id, key_id",
                exists_name: Some("alice_pool"),
                cannot_read: read::ALICE_CANNOT_BE_READ,
                invalid_form: "Alice's pool row_mac: invalid form",
                mismatch: "state MAC of Alice's pool table does not match",
                missing: "state MAC of Alice's pool table is missing",
                missing_row_is_missing: false,
            },
            // :1903-1972
            Table::PendingHardReset => TableInfo {
                meta_name: read::META_PHR_STATE,
                table: TABLE_PENDING_HARD_RESET,
                state_sql: "SELECT ik_a, nonce_a, created_at_ms, received_at_ms, expires_at_ms, \
                            request, ver, row_mac FROM pending_hard_reset",
                exists_name: Some("pending_hard_reset"),
                cannot_read: read::PHR_CANNOT_BE_READ,
                invalid_form: "pending_hard_reset row_mac: invalid form",
                mismatch: "state MAC of the pending_hard_reset table does not match",
                missing: "state MAC of the pending_hard_reset table is missing",
                missing_row_is_missing: false,
            },
            // :2555-2615
            Table::EpochKeys => TableInfo {
                meta_name: read::META_EPOCH_STATE,
                table: TABLE_EPOCH_KEYS,
                state_sql: "SELECT row_mac FROM epoch_keys ORDER BY contact_id, epoch_id",
                exists_name: Some("epoch_keys"),
                cannot_read: read::EPOCH_CANNOT_BE_READ,
                invalid_form: "row_mac epoch_keys: invalid form",
                mismatch: "state MAC of the epoch table does not match",
                missing: "state MAC of the epoch table is missing",
                missing_row_is_missing: false,
            },
            // :3165-3209
            Table::SendQueue => TableInfo {
                meta_name: read::META_SQ_STATE,
                table: TABLE_SEND_QUEUE,
                state_sql: "SELECT row_mac FROM send_queue ORDER BY contact_id, msg_id",
                exists_name: Some("send_queue"),
                cannot_read: read::SQ_CANNOT_BE_READ,
                invalid_form: "send queue row_mac: invalid form",
                mismatch: "state MAC of the send queue does not match",
                missing: "state MAC of the send queue is missing",
                missing_row_is_missing: true,
            },
            // :3525-3566
            Table::Contacts => TableInfo {
                meta_name: read::META_CT_STATE,
                table: TABLE_CONTACTS,
                state_sql: "SELECT row_mac FROM contacts ORDER BY ik",
                exists_name: Some("contacts"),
                cannot_read: read::CT_CANNOT_BE_READ,
                invalid_form: "address book row_mac: invalid form",
                mismatch: "state MAC of the address book does not match",
                missing: "state MAC of the address book is missing",
                missing_row_is_missing: true,
            },
        }
    }
}

// ------------------------------------------------------------------------------ the store

/// A `keys.sqlite` v2 opened for writing ([`open_for_write`]): the connection, the KEK and the MAC
/// keys (erased on drop), the events of the opening and the nonce source. Writes only through
/// [`with_write_transaction`].
pub struct WriteStore {
    conn: Connection,
    kek: Key32,
    status: StatusMacKey,
    integrity: IntegrityMacKey,
    /// K_field and K_blind of `contacts` (`storage.derive_contacts_keys`).
    ct_field: Key32,
    ct_blind: Key32,
    /// K_body of `messages` (`storage.derive_messages_key`).
    msg_body: Key32,
    events: Vec<IntegrityEvent>,
    nonces: Box<dyn NonceSource>,
    /// Task 218: the lock of the profile folder, taken before the connection is opened. The LAST
    /// field: fields drop in declaration order, so the connection is closed before the lock is
    /// released.
    _profile_lock: ProfileLock,
}

impl std::fmt::Debug for WriteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteStore")
            .field("events", &self.events)
            .finish_non_exhaustive()
    }
}

impl WriteStore {
    /// The integrity events of the opening (as [`read::ReadOnlyStore::events`]).
    pub fn events(&self) -> &[IntegrityEvent] {
        &self.events
    }

    /// Only for the tests: the connection. Not a public API.
    #[doc(hidden)]
    pub fn __connection(&self) -> &Connection {
        &self.conn
    }
}

/// Opens `path` for writing and runs the checks of `KeyStore.open` (the same checks and errors as
/// [`read::open_read_only`]; module docs for the hot journal, Q15). The file is never created
/// (no `SQLITE_OPEN_CREATE`): a missing file is [`StoreError::NotFound`]. `nonces`: the source of
/// the AEAD nonces of the writes (the OS CSPRNG in production).
///
/// No garbage collection here: this is Python `KeyStore.open` without `now_ms` (the working path
/// `node_layer.py:70`). The opening with the collection is [`open_for_write_at`].
pub fn open_for_write(
    path: &Path,
    password: &str,
    nonces: Box<dyn NonceSource>,
) -> Result<WriteStore, StoreError> {
    open_inner(path, KekSource::Password(password), nonces)
}

/// Only for the tests (Argon2id is slow in a debug build): [`open_for_write`] with a KEK given
/// instead of the password. Not a public API.
#[doc(hidden)]
pub fn __open_for_write_with_kek(
    path: &Path,
    kek: Key32,
    nonces: Box<dyn NonceSource>,
) -> Result<WriteStore, StoreError> {
    open_inner(path, KekSource::Kek(kek), nonces)
}

/// Python `KeyStore.open(path, password, now_ms=now_ms)` (`storage.py:1649-1657`): the checks of
/// [`open_for_write`], then one collection pass `collect_all(now_ms, at_init=True)` in its own
/// write transaction ([`WriteTx::collect_all`]; for `prekeys` "now" is `max(now_ms, the floor of
/// the contact)`, `storage.py:4155-4167`). Only the opening for writing collects; the read path
/// ([`read::open_read_only`]) never writes.
///
/// A failure of the collection (`now_ms < 0` — `now_ms: an integer 0..2^63-1`, as Python after
/// the checks; a row or state MAC; SQLite) rolls the pass back, closes the store (the connection
/// and the keys are dropped) and returns the error; the events of the opening are attached as
/// for a refused opening ([`StoreError::WithEvents`]).
pub fn open_for_write_at(
    path: &Path,
    password: &str,
    nonces: Box<dyn NonceSource>,
    now_ms: i64,
) -> Result<WriteStore, StoreError> {
    let store = open_inner(path, KekSource::Password(password), nonces)?;
    collect_at_open(store, now_ms)
}

/// Only for the tests: [`open_for_write_at`] with a KEK given instead of the password. Not a
/// public API.
#[doc(hidden)]
pub fn __open_for_write_with_kek_at(
    path: &Path,
    kek: Key32,
    nonces: Box<dyn NonceSource>,
    now_ms: i64,
) -> Result<WriteStore, StoreError> {
    let store = open_inner(path, KekSource::Kek(kek), nonces)?;
    collect_at_open(store, now_ms)
}

/// `storage.py:1650-1656`: `store.collect_all(now_ms, at_init=True)`; on failure `store.close()`
/// and the error.
fn collect_at_open(mut store: WriteStore, now_ms: i64) -> Result<WriteStore, StoreError> {
    match with_write_transaction(&mut store, |tx| tx.collect_all_inner(now_ms, true)) {
        Ok(_) => Ok(store),
        Err(e) => {
            let events = std::mem::take(&mut store.events);
            drop(store);
            Err(e.with_events(events))
        }
    }
}

fn open_inner(
    path: &Path,
    source: KekSource<'_>,
    nonces: Box<dyn NonceSource>,
) -> Result<WriteStore, StoreError> {
    if let KekSource::Password(p) = &source {
        myrtana_crypto::argon2id::normalize_password(p).map_err(StoreError::Crypto)?;
    }
    if !path.is_file() {
        return Err(StoreError::NotFound);
    }
    // Task 218: one writer per profile, BEFORE the file is opened read-write (a hot journal is
    // rolled back by this connection). A refusal leaves the file untouched; on any later error
    // the lock is dropped with the other locals.
    let profile_lock = lock_profile(path)?;
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_secs(5))?;
    // storage.py:1506; Q17: `synchronous = FULL` explicitly (the SQLite default, not stored).
    conn.execute_batch("PRAGMA secure_delete = ON; PRAGMA synchronous = FULL;")?;
    // Q15: a hot journal is rolled back by SQLite at the first read below (this connection can
    // write); the checks then see the state before the interrupted transaction.
    conn.execute_batch("BEGIN DEFERRED")?;
    let checked = match read::check_all(&conn, source) {
        Ok(c) => c,
        Err(e) => {
            rollback_quietly(&conn);
            return Err(e);
        }
    };
    conn.execute_batch("COMMIT")?;
    let (kek, events) = checked;
    let keystore::ContactsKeys { field, blind } = keystore::contacts_keys(&kek);
    Ok(WriteStore {
        status: StatusMacKey::derive(&kek),
        integrity: IntegrityMacKey::derive(&kek),
        ct_field: field,
        ct_blind: blind,
        msg_body: keystore::messages_key(&kek),
        conn,
        kek,
        events,
        nonces,
        _profile_lock: profile_lock,
    })
}

/// Task 218: locks the folder of `path` (the profile) with
/// [`myrtana_memlock::profile_lock::acquire`] — Windows: the named mutex
/// `Local\Myrtana-folder-<hash>` of `node_lock.acquire_folder`; Unix: `flock` of
/// `myrtana.lock` in the folder. Never waits: a held profile is [`StoreError::Locked`], a failed
/// system call [`StoreError::Io`].
fn lock_profile(path: &Path) -> Result<ProfileLock, StoreError> {
    let folder = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    profile_lock::acquire(folder).map_err(|e| match e {
        ProfileLockError::Busy => StoreError::Locked,
        ProfileLockError::Io(e) => StoreError::Io(e),
    })
}

/// `ROLLBACK` if a transaction is open; its own error is dropped (Q14).
fn rollback_quietly(conn: &Connection) {
    if !conn.is_autocommit() {
        let _ = conn.execute_batch(rollback_sql());
    }
}

/// The statement of [`rollback_quietly`]: `ROLLBACK`, or, only with the test hook on
/// ([`test_hooks::set_rollback_fails`]), a statement that SQLite refuses (no such savepoint), so
/// that the `ROLLBACK` fails and the transaction stays open on the connection.
#[cfg(any(test, feature = "test-hooks"))]
fn rollback_sql() -> &'static str {
    if test_hooks::rollback_fails() {
        "ROLLBACK TO SAVEPOINT myrtana_test_hook_no_such_savepoint"
    } else {
        "ROLLBACK"
    }
}

#[cfg(not(any(test, feature = "test-hooks")))]
fn rollback_sql() -> &'static str {
    "ROLLBACK"
}

/// Task 235: fault injection for the tests only (feature `test-hooks`, off by default; also
/// compiled under `cfg(test)`). Not a product API.
#[cfg(any(test, feature = "test-hooks"))]
pub mod test_hooks {
    use std::cell::Cell;

    thread_local! {
        static ROLLBACK_FAILS: Cell<bool> = const { Cell::new(false) };
    }

    /// While `on` is true, every `ROLLBACK` of this crate on THIS thread fails (Q14): instead of
    /// `ROLLBACK` a statement that SQLite refuses is run, its error is dropped as the error of a
    /// real `ROLLBACK`, and the transaction stays open on the connection (uncommitted; closing
    /// the connection, i.e. dropping the store, rolls it back). The caller still gets the
    /// original error of the body, of the recomputation or of `COMMIT`. Thread-local: parallel
    /// tests do not see each other's setting.
    pub fn set_rollback_fails(on: bool) {
        ROLLBACK_FAILS.with(|f| f.set(on));
    }

    /// The current setting of [`set_rollback_fails`] on this thread.
    pub fn rollback_fails() -> bool {
        ROLLBACK_FAILS.with(Cell::get)
    }
}

/// Rolls back on drop unless disarmed: covers a panic in the body.
struct RollbackGuard<'c> {
    conn: &'c Connection,
    armed: bool,
}

impl Drop for RollbackGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            rollback_quietly(self.conn);
        }
    }
}

// ------------------------------------------------------------------------ the transaction

/// The single write transaction (module docs): `BEGIN IMMEDIATE`; `body`; the recomputation of
/// the state MACs of the changed tables; `COMMIT`. Any error — `ROLLBACK` and the original error
/// (Q14). Returns the value of `body`.
pub fn with_write_transaction<T>(
    store: &mut WriteStore,
    body: impl FnOnce(&mut WriteTx<'_>) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    let WriteStore {
        conn,
        kek,
        status,
        integrity,
        ct_field,
        ct_blind,
        msg_body,
        nonces,
        ..
    } = store;
    let conn: &Connection = conn;
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let mut guard = RollbackGuard { conn, armed: true };
    let result = {
        let mut tx = WriteTx {
            conn,
            kek,
            status,
            integrity,
            ct_field,
            ct_blind,
            msg_body,
            nonces: nonces.as_mut(),
            dirty: [false; 6],
        };
        body(&mut tx).and_then(|value| tx.write_states().map(|()| value))
    };
    let value = result?; // the guard rolls back
    // A failed COMMIT (for example SQLITE_BUSY) may leave the transaction open: the guard rolls
    // it back and the COMMIT error is returned (storage.py:1863-1874).
    conn.execute_batch("COMMIT")?;
    guard.armed = false;
    Ok(value)
}

/// The operations of one write transaction ([`with_write_transaction`]). Each method is the
/// counterpart of the `storage.py` method named in its docs, with the same checks, guards and
/// error texts.
pub struct WriteTx<'s> {
    pub(crate) conn: &'s Connection,
    /// Also for the task 296 rows of `meta` ([`crate::restored`]).
    pub(crate) kek: &'s Key32,
    status: &'s StatusMacKey,
    integrity: &'s IntegrityMacKey,
    ct_field: &'s Key32,
    ct_blind: &'s Key32,
    msg_body: &'s Key32,
    nonces: &'s mut dyn NonceSource,
    /// The tables changed in this transaction, by [`Table`] index.
    dirty: [bool; 6],
}

impl WriteTx<'_> {
    // ----------------------------------------------------------- SQL helpers

    fn rows(&self, sql: &str, params: &[&dyn ToSql]) -> Result<Vec<Vec<Val>>, StoreError> {
        read::query_all(self.conn, sql, params).map_err(layout_guard)
    }

    fn exec<P: rusqlite::Params>(&self, sql: &str, params: P) -> Result<usize, StoreError> {
        self.conn.execute(sql, params).map_err(layout_guard)
    }

    fn count(&self, sql: &str, params: &[&dyn ToSql]) -> Result<i64, StoreError> {
        self.conn
            .query_row(sql, params, |r| r.get::<_, i64>(0))
            .map_err(layout_guard)
    }

    // ---------------------------------------------------- state MACs (12.4)

    /// The state MAC over the `row_mac` of the rows as they are in the file (`_current_state_mac`
    /// and the counterparts).
    fn current_state_mac(&self, t: Table) -> Result<[u8; MAC_LEN], StoreError> {
        let info = t.info();
        let rows = match info.exists_name {
            Some(name) if !read::table_exists(self.conn, name)? => Vec::new(),
            _ => read::query(self.conn, info.state_sql, &[], info.cannot_read)?,
        };
        let invalid = || row_mac_err(info.table, info.invalid_form);
        if t == Table::PendingHardReset {
            let mut pairs = Vec::with_capacity(rows.len());
            for r in &rows {
                let ik = r[0].blob::<CONTACT_ID_LEN>().ok_or_else(invalid)?;
                let m = r[7].blob::<MAC_LEN>().ok_or_else(invalid)?;
                pairs.push((*ik, *m));
            }
            return Ok(mac::pending_hard_reset_state_mac(self.integrity, &pairs));
        }
        let mut macs = Vec::with_capacity(rows.len());
        for r in &rows {
            macs.push(*r[0].blob::<MAC_LEN>().ok_or_else(invalid)?);
        }
        Ok(match t {
            Table::Prekeys => mac::prekeys_state_mac(self.status, &macs),
            Table::AlicePool => mac::alice_pool_state_mac(self.status, &macs),
            Table::EpochKeys => mac::epoch_keys_state_mac(self.status, &macs),
            Table::SendQueue => mac::send_queue_state_mac(self.status, &macs),
            Table::Contacts => mac::contacts_state_mac(self.status, &macs),
            Table::PendingHardReset => unreachable!("handled above"),
        })
    }

    /// `_verify_state` and the counterparts: the state MAC in `meta` against the file.
    /// `pending_hard_reset`: `_phr_verify` (every row MAC, then the state MAC).
    fn verify_state(&self, t: Table) -> Result<(), StoreError> {
        if t == Table::PendingHardReset {
            return read::verify_pending_hard_reset(self.conn, self.integrity);
        }
        let info = t.info();
        let stored = read::meta_value(self.conn, info.meta_name)?;
        if stored.is_none() && info.missing_row_is_missing {
            return Err(row_mac_err(info.table, info.missing));
        }
        let current = self.current_state_mac(t)?;
        match stored.as_ref().and_then(Val::blob::<MAC_LEN>) {
            Some(s) if mac::mac_eq(s, &current) => Ok(()),
            _ => Err(row_mac_err(info.table, info.mismatch)),
        }
    }

    /// Entering a write to `t` (`with self._prekeys_write():` and the counterparts, mode A): the
    /// state is checked before the first write of the transaction, then the table is marked.
    fn touch(&mut self, t: Table) -> Result<(), StoreError> {
        if !self.dirty[t as usize] {
            self.verify_state(t)?;
            self.dirty[t as usize] = true;
        }
        Ok(())
    }

    /// A read of `t` inside the transaction: the state is checked unless `t` has already changed
    /// in it (`_alice_state_pending` and the counterparts; Q13).
    fn check_state(&self, t: Table) -> Result<(), StoreError> {
        if self.dirty[t as usize] {
            Ok(())
        } else {
            self.verify_state(t)
        }
    }

    /// `_write_state` and the counterparts: `UPDATE meta`, `rowcount != 1` — "... is missing".
    fn write_state(&self, t: Table) -> Result<(), StoreError> {
        let info = t.info();
        let current = self.current_state_mac(t)?;
        let n = self.exec(
            "UPDATE meta SET value = ? WHERE name = ?",
            (current.as_slice(), info.meta_name),
        )?;
        if n != 1 {
            return Err(row_mac_err(info.table, info.missing));
        }
        Ok(())
    }

    /// Before `COMMIT`: every changed table, in [`RECOMPUTE_ORDER`].
    fn write_states(&self) -> Result<(), StoreError> {
        for t in RECOMPUTE_ORDER {
            if self.dirty[t as usize] {
                self.write_state(t)?;
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------ prekeys

    /// `put_prekey` (`storage.py:3974-4001`): encrypts the private key under the prekey wrapper and
    /// inserts the row with `ver` = 1. Only ACTIVE is created here (DEPRECATED and USED are
    /// `ValueError`, as Python). A taken (contact, Key_ID) — [`StoreError::KeyExists`].
    pub fn put_prekey(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
        key_id: &[u8; KEY_ID_LEN],
        private_key: &Key32,
        status: PrekeyStatus,
    ) -> Result<(), StoreError> {
        match status {
            PrekeyStatus::Deprecated => {
                return Err(StoreError::InvalidInput(
                    "put_prekey: DEPRECATED is not created without deprecated_at_ms; \
                     use set_status(..., now_ms=...)",
                ));
            }
            PrekeyStatus::Used => {
                return Err(StoreError::InvalidInput(
                    "put_prekey: USED is not created; the transition is mark_prekey_used",
                ));
            }
            PrekeyStatus::Active => {}
        }
        let nonce = self.nonces.nonce();
        let wrapper = mac::prekey_wrapper(self.kek, contact_id, key_id);
        let ciphertext = aead::seal(
            &wrapper,
            &nonce,
            &mac::prekey_aad(key_id),
            private_key.expose_secret(),
        )
        .map_err(StoreError::Crypto)?;
        let row_mac = mac::prekey_row_mac(self.status, contact_id, key_id, status, None, 1, None)
            .map_err(input)?;
        self.touch(Table::Prekeys)?;
        match self.conn.execute(
            "INSERT INTO prekeys (contact_id, key_id, nonce, ciphertext, status, row_mac, \
             deprecated_at_ms, ver) VALUES (?, ?, ?, ?, ?, ?, NULL, 1)",
            (
                contact_id.as_slice(),
                key_id.as_slice(),
                nonce.as_slice(),
                ciphertext.as_slice(),
                status.as_str(),
                row_mac.as_slice(),
            ),
        ) {
            Ok(_) => Ok(()),
            Err(e) if is_constraint(&e) => Err(StoreError::KeyExists(
                "pair (contact, Key_ID) is already written",
            )),
            Err(e) => Err(layout_guard(e)),
        }
    }

    /// `_row_checked_full` (`:1792-1804`): (status, deprecated_at_ms, ver, used_at_ms) after the
    /// check of the row MAC and the form.
    fn prekey_row_checked(
        &self,
        contact_id: &[u8; CONTACT_ID_LEN],
        key_id: &[u8; KEY_ID_LEN],
    ) -> Result<(PrekeyStatus, Option<i64>, i64, Option<i64>), StoreError> {
        let rows = self.rows(
            "SELECT contact_id, key_id, status, row_mac, deprecated_at_ms, ver, used_at_ms \
             FROM prekeys WHERE contact_id = ? AND key_id = ?",
            &[&contact_id.as_slice(), &key_id.as_slice()],
        )?;
        let Some(r) = rows.into_iter().next() else {
            return Err(StoreError::KeyNotFound("pair (contact, Key_ID) not found"));
        };
        let bad = || row_mac_err(TABLE_PREKEYS, "row MAC does not match");
        if !read::prekey_row_ok(self.status, &r) {
            return Err(bad());
        }
        let status = match r[2].text() {
            Some("ACTIVE") => PrekeyStatus::Active,
            Some("DEPRECATED") => PrekeyStatus::Deprecated,
            Some("USED") => PrekeyStatus::Used,
            _ => return Err(bad()),
        };
        let (Some(dep), Some(ver), Some(used)) =
            (r[4].opt_sql_int(0), r[5].sql_int(1), r[6].opt_sql_int(0))
        else {
            return Err(bad());
        };
        Ok((status, dep, ver, used))
    }

    /// `_row_update` (`:1806-1825`): status, marks, `ver + 1` and the new `row_mac` in one `UPDATE`
    /// guarded by `ver`.
    fn prekey_row_update(
        &self,
        contact_id: &[u8; CONTACT_ID_LEN],
        key_id: &[u8; KEY_ID_LEN],
        status: PrekeyStatus,
        dep: Option<i64>,
        ver: i64,
        used: Option<i64>,
    ) -> Result<(), StoreError> {
        exhausted(ver)?;
        let shape_ok = (status == PrekeyStatus::Used) == used.is_some()
            && dep.is_none_or(|v| v >= 0)
            && used.is_none_or(|v| v >= 0);
        if !shape_ok {
            return Err(StoreError::InvalidInput(
                "prekey row: used_at_ms is set if and only if the status is USED",
            ));
        }
        let new_mac =
            mac::prekey_row_mac(self.status, contact_id, key_id, status, dep, ver + 1, used)
                .map_err(input)?;
        let n = self.exec(
            "UPDATE prekeys SET status = ?, deprecated_at_ms = ?, ver = ?, used_at_ms = ?, \
             row_mac = ? WHERE contact_id = ? AND key_id = ? AND ver = ?",
            (
                status.as_str(),
                dep,
                ver + 1,
                used,
                new_mac.as_slice(),
                contact_id.as_slice(),
                key_id.as_slice(),
                ver,
            ),
        )?;
        if n != 1 {
            return Err(row_mac_err(TABLE_PREKEYS, "prekey row not updated"));
        }
        Ok(())
    }

    /// `set_status` (`storage.py:4038-4064`): ACTIVE ⇄ DEPRECATED. DEPRECATED needs `now_ms`
    /// (written to `deprecated_at_ms` in the same `UPDATE`); USED is only [`mark_prekey_used`]
    /// (`ValueError`); a USED row is not changed (`StorageError`).
    ///
    /// [`mark_prekey_used`]: Self::mark_prekey_used
    pub fn set_prekey_status(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
        key_id: &[u8; KEY_ID_LEN],
        status: PrekeyStatus,
        now_ms: Option<i64>,
    ) -> Result<(), StoreError> {
        if status == PrekeyStatus::Used {
            return Err(StoreError::InvalidInput(
                "transition to USED — only through mark_prekey_used (12.1)",
            ));
        }
        if status == PrekeyStatus::Deprecated && !now_ms.is_some_and(|v| v >= 0) {
            return Err(StoreError::InvalidInput(
                "transition to DEPRECATED requires now_ms (ms, >= 0)",
            ));
        }
        self.touch(Table::Prekeys)?;
        let (old, mut dep, ver, _used) = self.prekey_row_checked(contact_id, key_id)?;
        if old == PrekeyStatus::Used {
            return Err(StoreError::Storage(
                "prekey USED: changing the status is not allowed (12.1)",
            ));
        }
        if status == PrekeyStatus::Deprecated {
            dep = now_ms;
        }
        self.prekey_row_update(contact_id, key_id, status, dep, ver, None)
    }

    /// `mark_prekey_used` (`storage.py:4083-4103`): ACTIVE or DEPRECATED → USED with
    /// `used_at_ms = now_ms`. `true` — changed; `false` — already USED (unchanged).
    pub fn mark_prekey_used(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
        key_id: &[u8; KEY_ID_LEN],
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        if now_ms < 0 {
            return Err(StoreError::InvalidInput(
                "transition to USED requires now_ms (ms, >= 0)",
            ));
        }
        self.touch(Table::Prekeys)?;
        let (old, dep, ver, _used) = self.prekey_row_checked(contact_id, key_id)?;
        if old == PrekeyStatus::Used {
            return Ok(false);
        }
        self.prekey_row_update(
            contact_id,
            key_id,
            PrekeyStatus::Used,
            dep,
            ver,
            Some(now_ms),
        )?;
        Ok(true)
    }

    /// Task 222: `get_prekey_meta` (`storage.py:4066-4081`) inside the transaction: (status,
    /// `deprecated_at_ms`) after the row MAC and the form (`_row_checked`), then the state MAC of
    /// `prekeys` unless it has already changed in this transaction. No row —
    /// [`StoreError::KeyNotFound`] `pair (contact, Key_ID) not found`.
    pub fn get_prekey_meta(
        &self,
        contact_id: &[u8; CONTACT_ID_LEN],
        key_id: &[u8; KEY_ID_LEN],
    ) -> Result<(PrekeyStatus, Option<i64>), StoreError> {
        let (status, dep, _ver, _used) = self.prekey_row_checked(contact_id, key_id)?;
        self.check_state(Table::Prekeys)?;
        Ok((status, dep))
    }

    /// Task 222: `get_prekey` (`storage.py:4003-4024`) inside the transaction: the private key
    /// opened under the prekey wrapper and AAD. No row MAC check (as Python). No row —
    /// [`StoreError::KeyNotFound`] `pair (contact, Key_ID) not found`; a `nonce`/`ciphertext` of
    /// another form or a tag mismatch — [`StoreError::InvalidTag`] (Python `InvalidTag`).
    pub fn get_prekey(
        &self,
        contact_id: &[u8; CONTACT_ID_LEN],
        key_id: &[u8; KEY_ID_LEN],
    ) -> Result<Key32, StoreError> {
        let rows = self.rows(
            "SELECT nonce, ciphertext FROM prekeys WHERE contact_id = ? AND key_id = ?",
            &[&contact_id.as_slice(), &key_id.as_slice()],
        )?;
        let Some(r) = rows.into_iter().next() else {
            return Err(StoreError::KeyNotFound("pair (contact, Key_ID) not found"));
        };
        let (Some(nonce), Some(ciphertext)) = (
            r[0].blob::<NONCE_LEN>(),
            r[1].blob::<{ 32 + aead::TAG_LEN }>(),
        ) else {
            return Err(StoreError::InvalidTag);
        };
        let wrapper = mac::prekey_wrapper(self.kek, contact_id, key_id);
        let plain = aead::open(&wrapper, nonce, &mac::prekey_aad(key_id), ciphertext)
            .map_err(|_| StoreError::InvalidTag)?;
        Key32::from_slice(&plain).ok_or(StoreError::InvalidTag)
    }

    /// Task 225b: `list_key_ids` (`storage.py:4231-4245`) inside the transaction: the Key_IDs of
    /// one contact in ascending order, `status` — an optional filter. As Python: no row MAC and no
    /// state MAC check (a plain `SELECT`); a value that is not a 4-byte BLOB is a layout error
    /// ([`StoreError::Corrupted`] `table layout does not match the format`).
    pub fn list_key_ids(
        &self,
        contact_id: &[u8; CONTACT_ID_LEN],
        status: Option<PrekeyStatus>,
    ) -> Result<Vec<[u8; KEY_ID_LEN]>, StoreError> {
        let rows = match status {
            None => self.rows(
                "SELECT key_id FROM prekeys WHERE contact_id = ? ORDER BY key_id",
                &[&contact_id.as_slice()],
            )?,
            Some(s) => self.rows(
                "SELECT key_id FROM prekeys WHERE contact_id = ? AND status = ? ORDER BY key_id",
                &[&contact_id.as_slice(), &s.as_str()],
            )?,
        };
        rows.iter()
            .map(|r| {
                r.first()
                    .and_then(Val::blob::<KEY_ID_LEN>)
                    .copied()
                    .ok_or(StoreError::Corrupted(LAYOUT_MISMATCH))
            })
            .collect()
    }

    /// Task 225b: `has_contact` (`storage.py:2772-2792`) inside the transaction: a row of the
    /// contact in `prekeys`, else in `epoch_keys` (if that table exists). As Python (its OPEN
    /// NOTE): only the existence of a row, no row MAC and no state MAC check.
    pub fn has_contact(&self, ik: &[u8; CONTACT_ID_LEN]) -> Result<bool, StoreError> {
        if !self
            .rows(
                "SELECT 1 FROM prekeys WHERE contact_id = ? LIMIT 1",
                &[&ik.as_slice()],
            )?
            .is_empty()
        {
            return Ok(true);
        }
        if !read::table_exists(self.conn, "epoch_keys")? {
            return Ok(false);
        }
        Ok(!self
            .rows(
                "SELECT 1 FROM epoch_keys WHERE contact_id = ? LIMIT 1",
                &[&ik.as_slice()],
            )?
            .is_empty())
    }

    /// `delete_prekey` (`storage.py:4105-4115`): no guard and no row check (as Python, R7); only
    /// the state MAC. No row — [`StoreError::KeyNotFound`].
    pub fn delete_prekey(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
        key_id: &[u8; KEY_ID_LEN],
    ) -> Result<(), StoreError> {
        self.touch(Table::Prekeys)?;
        let n = self.exec(
            "DELETE FROM prekeys WHERE contact_id = ? AND key_id = ?",
            (contact_id.as_slice(), key_id.as_slice()),
        )?;
        if n != 1 {
            return Err(StoreError::KeyNotFound("pair (contact, Key_ID) not found"));
        }
        Ok(())
    }

    // --------------------------------------------------------- alice_pool

    /// `alice_store_pool` (`storage.py:2242-2299`): the 100 public keys of an accepted bundle,
    /// AVAILABLE, `ver` = 1, each sealed under the prekey wrapper and AAD (finding of 203). The
    /// limit "at most 100 AVAILABLE per contact" is checked before and after.
    pub fn alice_store_pool(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
        nonce_a: &[u8; ALICE_NONCE_A_LEN],
        entries: &[([u8; KEY_ID_LEN], [u8; 32])],
        received_at_ms: i64,
    ) -> Result<(), StoreError> {
        if received_at_ms < 0 {
            return Err(StoreError::InvalidInput(
                "received_at_ms: an integer 0..2^63-1",
            ));
        }
        if entries.len() != ALICE_POOL_SIZE {
            return Err(StoreError::InvalidInput("pool: expected 100 keys"));
        }
        self.touch(Table::AlicePool)?;
        let available_sql =
            "SELECT COUNT(*) FROM alice_pool WHERE contact_id = ? AND status = 'AVAILABLE'";
        let n = self.count(available_sql, &[&contact_id.as_slice()])?;
        // entries.len() == 100: the cast is exact.
        if n + entries.len() as i64 > ALICE_POOL_SIZE as i64 {
            return Err(StoreError::Storage(
                "the sum of AVAILABLE for the contact is over 100 (earlier AVAILABLE keys were \
                 not moved to DEPRECATED)",
            ));
        }
        for (key_id, public) in entries {
            let nonce = self.nonces.nonce();
            let wrapper = mac::alice_pool_wrapper(self.kek, contact_id, key_id);
            let ciphertext = aead::seal(&wrapper, &nonce, &mac::alice_pool_aad(key_id), public)
                .map_err(StoreError::Crypto)?;
            let row_mac = mac::alice_pool_row_mac(
                self.status,
                contact_id,
                key_id,
                AlicePoolStatus::Available,
                1,
                received_at_ms,
                None,
            )
            .map_err(input)?;
            match self.conn.execute(
                "INSERT INTO alice_pool (contact_id, key_id, nonce_a, nonce, ciphertext, status, \
                 row_mac, ver, received_at_ms, deprecated_at_ms) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, NULL)",
                (
                    contact_id.as_slice(),
                    key_id.as_slice(),
                    nonce_a.as_slice(),
                    nonce.as_slice(),
                    ciphertext.as_slice(),
                    AlicePoolStatus::Available.as_str(),
                    row_mac.as_slice(),
                    received_at_ms,
                ),
            ) {
                Ok(_) => {}
                Err(e) if is_constraint(&e) => {
                    return Err(StoreError::Storage(
                        "a pool key is already written for this contact",
                    ));
                }
                Err(e) => return Err(layout_guard(e)),
            }
        }
        let n2 = self.count(available_sql, &[&contact_id.as_slice()])?;
        if n2 > ALICE_POOL_SIZE as i64 {
            return Err(StoreError::Storage(
                "after writing the pool, AVAILABLE for the contact is over 100",
            ));
        }
        Ok(())
    }

    /// Parses an `alice_pool` row that passed `alice_row_ok` (columns contact_id, key_id, status,
    /// ver, received_at_ms, deprecated_at_ms, row_mac, ...).
    fn alice_fields(r: &[Val]) -> Option<AliceRow> {
        let status = match r[2].text()? {
            "AVAILABLE" => AlicePoolStatus::Available,
            "USED" => AlicePoolStatus::Used,
            "DEPRECATED" => AlicePoolStatus::Deprecated,
            _ => return None,
        };
        Some((
            *r[1].blob::<KEY_ID_LEN>()?,
            status,
            r[3].sql_int(1)?,
            r[4].sql_int(0)?,
            r[5].opt_sql_int(0)?,
        ))
    }

    /// `_alice_contact_rows_checked` (`:2302-2315`): all rows of the contact, every row MAC
    /// checked (no early exit).
    fn alice_contact_rows_checked(
        &self,
        contact_id: &[u8; CONTACT_ID_LEN],
    ) -> Result<Vec<AliceRow>, StoreError> {
        let rows = self.rows(
            "SELECT contact_id, key_id, status, ver, received_at_ms, deprecated_at_ms, row_mac \
             FROM alice_pool WHERE contact_id = ? ORDER BY key_id",
            &[&contact_id.as_slice()],
        )?;
        let mut out = Vec::with_capacity(rows.len());
        let mut bad = 0usize;
        for r in &rows {
            match Self::alice_fields(r).filter(|_| read::alice_row_ok(self.status, r)) {
                Some(f) => out.push(f),
                None => bad += 1,
            }
        }
        if bad > 0 {
            return Err(row_mac_err(
                TABLE_ALICE_POOL,
                format!("MAC of an Alice's pool row does not match (rows: {bad})"),
            ));
        }
        Ok(out)
    }

    /// `_alice_row_update` (`:2223-2240`): status, mark, `ver + 1`, `row_mac` in one `UPDATE`
    /// guarded by the old status and `ver`.
    #[allow(clippy::too_many_arguments)] // the row fields, as in Python
    fn alice_row_update(
        &self,
        contact_id: &[u8; CONTACT_ID_LEN],
        key_id: &[u8; KEY_ID_LEN],
        old: AlicePoolStatus,
        new: AlicePoolStatus,
        ver: i64,
        received: i64,
        dep: Option<i64>,
    ) -> Result<(), StoreError> {
        exhausted(ver)?;
        let new_mac =
            mac::alice_pool_row_mac(self.status, contact_id, key_id, new, ver + 1, received, dep)
                .map_err(input)?;
        let n = self.exec(
            "UPDATE alice_pool SET status = ?, deprecated_at_ms = ?, ver = ?, row_mac = ? \
             WHERE contact_id = ? AND key_id = ? AND status = ? AND ver = ?",
            (
                new.as_str(),
                dep,
                ver + 1,
                new_mac.as_slice(),
                contact_id.as_slice(),
                key_id.as_slice(),
                old.as_str(),
                ver,
            ),
        )?;
        if n != 1 {
            return Err(row_mac_err(
                TABLE_ALICE_POOL,
                format!("pool transition {} → {} failed", old.as_str(), new.as_str()),
            ));
        }
        Ok(())
    }

    /// `alice_deprecate_available` (`storage.py:2317-2339`): every AVAILABLE key of the contact →
    /// DEPRECATED with `deprecated_at_ms = now_ms`. Returns the number of changed rows.
    pub fn alice_deprecate_available(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        if now_ms < 0 {
            return Err(StoreError::InvalidInput("now_ms: an integer 0..2^63-1"));
        }
        self.touch(Table::AlicePool)?;
        let rows = self.alice_contact_rows_checked(contact_id)?;
        let mut changed = 0;
        for (key_id, status, ver, received, _dep) in rows {
            if status == AlicePoolStatus::Available {
                self.alice_row_update(
                    contact_id,
                    &key_id,
                    AlicePoolStatus::Available,
                    AlicePoolStatus::Deprecated,
                    ver,
                    received,
                    Some(now_ms),
                )?;
                changed += 1;
            }
        }
        Ok(changed)
    }

    /// `_alice_row_checked` (`:2381-2396`): (nonce, ciphertext, status, ver, received, dep).
    #[allow(clippy::type_complexity)]
    fn alice_row_checked(
        &self,
        contact_id: &[u8; CONTACT_ID_LEN],
        key_id: &[u8; KEY_ID_LEN],
    ) -> Result<(Val, Val, AlicePoolStatus, i64, i64, Option<i64>), StoreError> {
        let rows = self.rows(
            "SELECT contact_id, key_id, status, ver, received_at_ms, deprecated_at_ms, row_mac, \
             nonce, ciphertext FROM alice_pool WHERE contact_id = ? AND key_id = ?",
            &[&contact_id.as_slice(), &key_id.as_slice()],
        )?;
        let Some(mut r) = rows.into_iter().next() else {
            return Err(StoreError::KeyNotFound("pool key not found"));
        };
        let fields = Self::alice_fields(&r).filter(|_| read::alice_row_ok(self.status, &r));
        let Some((_k, status, ver, received, dep)) = fields else {
            return Err(row_mac_err(
                TABLE_ALICE_POOL,
                "MAC of the Alice's pool row status does not match",
            ));
        };
        let ciphertext = r.pop().unwrap_or(Val::Null);
        let nonce = r.pop().unwrap_or(Val::Null);
        Ok((nonce, ciphertext, status, ver, received, dep))
    }

    /// `alice_take_available_in_tx` (`storage.py:2460-2482`) with `alice_get_key` (`:2398-2418`):
    /// the AVAILABLE key of the contact with the smallest `received_at_ms` (then `key_id`) →
    /// USED. Returns (Key_ID, public key). No AVAILABLE — [`StoreError::KeyNotFound`]
    /// (`pool is empty: no AVAILABLE`). A blob that does not decrypt — [`StoreError::InvalidTag`].
    pub fn alice_take_available(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
    ) -> Result<([u8; KEY_ID_LEN], [u8; 32]), StoreError> {
        self.touch(Table::AlicePool)?;
        let rows = self.rows(
            "SELECT key_id FROM alice_pool WHERE contact_id = ? AND status = ? \
             ORDER BY received_at_ms ASC, key_id ASC LIMIT 1",
            &[&contact_id.as_slice(), &AlicePoolStatus::Available.as_str()],
        )?;
        let Some(row) = rows.into_iter().next() else {
            return Err(StoreError::KeyNotFound("pool is empty: no AVAILABLE"));
        };
        // alice_get_key: `_check_bytes(key_id, KEY_ID_LEN, "Key_ID")`.
        let key_id = *row[0]
            .blob::<KEY_ID_LEN>()
            .ok_or(StoreError::InvalidInput("Key_ID: expected 4 bytes"))?;
        // alice_get_key: the row, then the state (skipped: the pool is dirty after `touch`).
        let (nonce, ciphertext, status, ..) = self.alice_row_checked(contact_id, &key_id)?;
        self.check_state(Table::AlicePool)?;
        let (Some(nonce), Some(ciphertext)) = (
            nonce.blob::<NONCE_LEN>(),
            ciphertext.blob::<{ 32 + aead::TAG_LEN }>(),
        ) else {
            return Err(StoreError::InvalidTag);
        };
        let wrapper = mac::alice_pool_wrapper(self.kek, contact_id, &key_id);
        let plain = aead::open(&wrapper, nonce, &mac::alice_pool_aad(&key_id), ciphertext)
            .map_err(|_| StoreError::InvalidTag)?;
        let public: [u8; 32] = plain
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::InvalidTag)?;
        if status != AlicePoolStatus::Available {
            // Not reached: the status is under row_mac (storage.py:2478-2479).
            return Err(row_mac_err(
                TABLE_ALICE_POOL,
                "pool status is not AVAILABLE",
            ));
        }
        let (_n, _c, old, ver, received, dep) = self.alice_row_checked(contact_id, &key_id)?;
        self.alice_row_update(
            contact_id,
            &key_id,
            old,
            AlicePoolStatus::Used,
            ver,
            received,
            dep,
        )?;
        Ok((key_id, public))
    }

    /// `alice_set_status` (`storage.py:2420-2448`): AVAILABLE → USED or DEPRECATED
    /// (`ALICE_TRANSITIONS`). DEPRECATED needs `now_ms` (written to `deprecated_at_ms` in the same
    /// `UPDATE`); for USED `now_ms` is ignored (the mark stays NULL). The row is checked by
    /// `row_mac` (`_alice_row_checked`), the `UPDATE` is guarded by the old status and `ver`
    /// (`_alice_row_update`). Python opens its own `transaction()` here; in Rust the call is a
    /// part of the transaction of the caller ([`with_write_transaction`]).
    pub fn alice_set_status(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
        key_id: &[u8; KEY_ID_LEN],
        new_status: AlicePoolStatus,
        now_ms: Option<i64>,
    ) -> Result<(), StoreError> {
        if new_status == AlicePoolStatus::Deprecated && !now_ms.is_some_and(|v| v >= 0) {
            return Err(StoreError::InvalidInput(
                "transition of the pool to DEPRECATED requires now_ms (ms, >= 0)",
            ));
        }
        let dep = if new_status == AlicePoolStatus::Deprecated {
            now_ms
        } else {
            None
        };
        self.touch(Table::AlicePool)?;
        let (_n, _c, old, ver, received, _dep) = self.alice_row_checked(contact_id, key_id)?;
        if let Some(text) = alice_forbidden_transition(old, new_status) {
            return Err(StoreError::InvalidInput(text));
        }
        self.alice_row_update(contact_id, key_id, old, new_status, ver, received, dep)
    }

    /// `alice_drop_expired_conflicts` (`storage.py:2341-2379`): the rows of the contact with a
    /// Key_ID of `key_ids` whose period has expired (`_alice_expired`: USED — `now_ms >
    /// received_at_ms + W + D`, DEPRECATED — `now_ms > deprecated_at_ms + W + D`; AVAILABLE never)
    /// are deleted, each `DELETE` guarded by `status IN (USED, DEPRECATED)` (no `ver`, as Python).
    /// An empty `key_ids` or no `alice_pool` table — 0 without touching the table. Every row MAC of
    /// the contact is checked first. Returns the number of deleted rows.
    pub fn alice_drop_expired_conflicts(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
        key_ids: &[[u8; KEY_ID_LEN]],
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        if now_ms < 0 {
            return Err(StoreError::InvalidInput("now_ms: an integer 0..2^63-1"));
        }
        if key_ids.is_empty() || !read::table_exists(self.conn, "alice_pool")? {
            return Ok(0);
        }
        self.touch(Table::AlicePool)?;
        let rows = self.alice_contact_rows_checked(contact_id)?;
        let expired: Vec<[u8; KEY_ID_LEN]> = rows
            .iter()
            .filter(|(key_id, status, _ver, received, dep)| {
                key_ids.contains(key_id) && alice_expired(*status, *received, *dep, now_ms)
            })
            .map(|r| r.0)
            .collect();
        for key_id in &expired {
            let n = self.exec(
                "DELETE FROM alice_pool WHERE contact_id = ? AND key_id = ? \
                 AND status IN (?, ?)",
                (
                    contact_id.as_slice(),
                    key_id.as_slice(),
                    AlicePoolStatus::Used.as_str(),
                    AlicePoolStatus::Deprecated.as_str(),
                ),
            )?;
            if n != 1 {
                return Err(row_mac_err(TABLE_ALICE_POOL, "pool row not deleted"));
            }
        }
        Ok(expired.len())
    }

    // ---------------------------------------------------- pending_hard_reset

    /// `pending_hard_reset_put` (`storage.py:2029-2067`): the waiting state of a contact. No row —
    /// `INSERT` with `ver` = 1; a row — `UPDATE` of all the fields with `ver + 1`, guarded by `ver`.
    /// `row_mac` under INTEGRITY_MAC_KEY in the same statement; before the first write of the
    /// transaction every row MAC and the state MAC of the table are checked (`_phr_write`).
    pub fn pending_hard_reset_put(
        &mut self,
        ik_a: &[u8; CONTACT_ID_LEN],
        nonce_a: &[u8; PHR_NONCE_A_LEN],
        created_at_ms: i64,
        received_at_ms: i64,
        expires_at_ms: i64,
        request: &[u8],
    ) -> Result<(), StoreError> {
        // _check_phr_request
        if !PHR_REQUEST_LENS.contains(&request.len()) {
            return Err(StoreError::InvalidInput(
                "request: expected 171 or 3731 bytes",
            ));
        }
        // :2039-2040: ValueError before the write.
        mac::pending_hard_reset_row_mac(
            self.integrity,
            1,
            ik_a,
            nonce_a,
            created_at_ms,
            received_at_ms,
            expires_at_ms,
            request,
        )
        .map_err(input)?;
        self.touch(Table::PendingHardReset)?;
        let rows = self.rows(
            "SELECT ver FROM pending_hard_reset WHERE ik_a = ?",
            &[&ik_a.as_slice()],
        )?;
        let Some(row) = rows.into_iter().next() else {
            let row_mac = mac::pending_hard_reset_row_mac(
                self.integrity,
                1,
                ik_a,
                nonce_a,
                created_at_ms,
                received_at_ms,
                expires_at_ms,
                request,
            )
            .map_err(input)?;
            self.exec(
                "INSERT INTO pending_hard_reset (ik_a, nonce_a, created_at_ms, received_at_ms, \
                 expires_at_ms, request, ver, row_mac) VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
                (
                    ik_a.as_slice(),
                    nonce_a.as_slice(),
                    created_at_ms,
                    received_at_ms,
                    expires_at_ms,
                    request,
                    row_mac.as_slice(),
                ),
            )?;
            return Ok(());
        };
        let ver = match row[0].sql_int(1) {
            Some(v) if v < MAX_SQL_INT => v,
            _ => {
                return Err(StoreError::Storage(
                    "pending_hard_reset row version counter exhausted",
                ));
            }
        };
        let row_mac = mac::pending_hard_reset_row_mac(
            self.integrity,
            ver + 1,
            ik_a,
            nonce_a,
            created_at_ms,
            received_at_ms,
            expires_at_ms,
            request,
        )
        .map_err(input)?;
        let n = self.exec(
            "UPDATE pending_hard_reset SET nonce_a = ?, created_at_ms = ?, received_at_ms = ?, \
             expires_at_ms = ?, request = ?, ver = ?, row_mac = ? WHERE ik_a = ? AND ver = ?",
            (
                nonce_a.as_slice(),
                created_at_ms,
                received_at_ms,
                expires_at_ms,
                request,
                ver + 1,
                row_mac.as_slice(),
                ik_a.as_slice(),
                ver,
            ),
        )?;
        if n != 1 {
            return Err(row_mac_err(
                TABLE_PENDING_HARD_RESET,
                "pending_hard_reset row not updated",
            ));
        }
        Ok(())
    }

    /// `pending_hard_reset_delete` (`storage.py:2069-2083`): deletes the waiting state of a contact
    /// (with `nonce_a` — only if the pair matches). No `ver` guard and no check of the row itself
    /// beyond `_phr_write` (every row MAC and the state MAC before the first write; R7). Returns
    /// the number of deleted rows (0 or 1).
    pub fn pending_hard_reset_delete(
        &mut self,
        ik_a: &[u8; CONTACT_ID_LEN],
        nonce_a: Option<&[u8; PHR_NONCE_A_LEN]>,
    ) -> Result<usize, StoreError> {
        self.touch(Table::PendingHardReset)?;
        match nonce_a {
            None => self.exec(
                "DELETE FROM pending_hard_reset WHERE ik_a = ?",
                (ik_a.as_slice(),),
            ),
            Some(nonce_a) => self.exec(
                "DELETE FROM pending_hard_reset WHERE ik_a = ? AND nonce_a = ?",
                (ik_a.as_slice(), nonce_a.as_slice()),
            ),
        }
    }

    /// Task 225b: `pending_hard_reset_get` (`storage.py:2020-2027`, `pending_hard_reset_rows`
    /// `:2011-2017`, `_phr_verify` `:1932-1954`) inside the transaction: the row MAC of EVERY row
    /// is checked (`pending_hard_reset row MAC does not match (rows: N)`), then the state MAC
    /// (`state MAC of the pending_hard_reset table does not match`) unless the table has already
    /// changed in this transaction (`_phr_state_pending`). `None` — no row (confirmed by the state
    /// MAC). A table without `row_mac`/`ver` — [`StoreError::Corrupted`].
    pub fn pending_hard_reset_get(
        &self,
        ik_a: &[u8; CONTACT_ID_LEN],
    ) -> Result<Option<PendingHardResetRow>, StoreError> {
        let check_state = !self.dirty[Table::PendingHardReset as usize];
        let rows = read::pending_hard_reset_verified_rows(self.conn, self.integrity, check_state)?;
        for r in &rows {
            if r[0].blob::<CONTACT_ID_LEN>() != Some(ik_a) {
                continue;
            }
            // The form has passed `_phr_row_ok`.
            let bad = || {
                row_mac_err(
                    TABLE_PENDING_HARD_RESET,
                    "pending_hard_reset row MAC does not match (rows: 1)",
                )
            };
            let (Some(nonce_a), Some(created), Some(received), Some(expires), Some(request)) = (
                r[1].blob::<PHR_NONCE_A_LEN>(),
                r[2].int(),
                r[3].int(),
                r[4].int(),
                r[5].any_blob(),
            ) else {
                return Err(bad());
            };
            return Ok(Some(PendingHardResetRow {
                ik_a: *ik_a,
                nonce_a: *nonce_a,
                created_at_ms: created,
                received_at_ms: received,
                expires_at_ms: expires,
                request: request.to_vec(),
            }));
        }
        Ok(None)
    }

    // ----------------------------------------------------------- contacts

    /// `contacts_field_encrypt` (`storage.py:1200-1212`): nonce (12) ‖ ChaCha20-Poly1305(K_field,
    /// nonce, UTF-8(value), `"myrtana-v2-contacts-field"` ‖ field ‖ ik).
    fn ct_field_seal(
        &mut self,
        ik: &[u8; CONTACT_ID_LEN],
        field: u8,
        value: &str,
    ) -> Result<Vec<u8>, StoreError> {
        let mut aad = Vec::with_capacity(CONTACTS_AAD_PREFIX.len() + 1 + CONTACT_ID_LEN);
        aad.extend_from_slice(CONTACTS_AAD_PREFIX);
        aad.push(field);
        aad.extend_from_slice(ik);
        let nonce = self.nonces.nonce();
        let ct = aead::seal(self.ct_field, &nonce, &aad, value.as_bytes())
            .map_err(StoreError::Crypto)?;
        let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// `_contacts_blind_index_canonical` (`storage.py:1183-1188`):
    /// HMAC-SHA256(K_blind, `"myrtana-v2-contacts-blind-onion"` ‖ ASCII(onion)).
    fn ct_blind_index(&self, onion: &str) -> [u8; CONTACT_INDEX_LEN] {
        contacts_blind_index(self.ct_blind, onion)
    }

    /// `_ct_row_checked` (`storage.py:3601-3615`): (onion_index, onion blob, name blob,
    /// added_at_ms, ver) after the check of the form and `row_mac` (`_ct_row_ok`), without
    /// decryption. No row — `KeyNotFoundError`.
    #[allow(clippy::type_complexity)]
    fn ct_row_checked(
        &self,
        ik: &[u8; CONTACT_ID_LEN],
    ) -> Result<
        (
            [u8; CONTACT_INDEX_LEN],
            [u8; CONTACT_ONION_CT_LEN],
            Vec<u8>,
            i64,
            i64,
        ),
        StoreError,
    > {
        let rows = self.rows(
            "SELECT onion_index, onion_address, display_name, added_at_ms, ver, row_mac \
             FROM contacts WHERE ik = ?",
            &[&ik.as_slice()],
        )?;
        let Some(r) = rows.into_iter().next() else {
            return Err(StoreError::KeyNotFound("address book contact not found"));
        };
        let bad = || row_mac_err(TABLE_CONTACTS, "address book row MAC does not match");
        let (Some(index), Some(onion_ct), Some(name_ct), Some(added), Some(ver), Some(stored)) = (
            r[0].blob::<CONTACT_INDEX_LEN>(),
            r[1].blob::<CONTACT_ONION_CT_LEN>(),
            r[2].any_blob(),
            r[3].sql_int(0),
            r[4].sql_int(1),
            r[5].blob::<MAC_LEN>(),
        ) else {
            return Err(bad());
        };
        if !(CONTACT_NAME_CT_MIN..=CONTACT_NAME_CT_MAX).contains(&name_ct.len()) {
            return Err(bad());
        }
        match mac::contacts_row_mac(self.status, ik, index, onion_ct, name_ct, added, ver) {
            Ok(expected) if mac::mac_eq(stored, &expected) => {}
            _ => return Err(bad()),
        }
        Ok((*index, *onion_ct, name_ct.to_vec(), added, ver))
    }

    /// `address_book_add` (`storage.py:3617-3650`): a contact with `ver` = 1. `onion_address` — the
    /// canonical onion v3 record (`_check_contact_onion`), `display_name` — NFC, 1..64 code points
    /// without control characters (`_check_contact_name`). The blind index and the two field
    /// blobs are computed before the write; the plaintext does not get into the file. A taken
    /// `ik` or a taken onion address (UNIQUE `onion_index`) — [`StoreError::KeyExists`] with the
    /// two Python texts (told apart by the presence of the `ik` row).
    pub fn address_book_add(
        &mut self,
        ik: &[u8; CONTACT_ID_LEN],
        onion_address: &str,
        display_name: &str,
        added_at_ms: i64,
    ) -> Result<(), StoreError> {
        check_contact_onion(onion_address)?;
        let display_name = check_contact_name(display_name)?;
        if added_at_ms < 0 {
            return Err(StoreError::InvalidInput(
                "added_at_ms: an integer 0..2^63-1",
            ));
        }
        let index = self.ct_blind_index(onion_address);
        let onion_ct = self.ct_field_seal(ik, CT_FIELD_ONION, onion_address)?;
        let name_ct = self.ct_field_seal(ik, CT_FIELD_NAME, &display_name)?;
        let onion_ct: &[u8; CONTACT_ONION_CT_LEN] = onion_ct
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::InvalidInput("address book fields: invalid form"))?;
        let row_mac =
            mac::contacts_row_mac(self.status, ik, &index, onion_ct, &name_ct, added_at_ms, 1)
                .map_err(input)?;
        self.touch(Table::Contacts)?;
        match self.conn.execute(
            "INSERT INTO contacts (ik, onion_index, onion_address, display_name, added_at_ms, \
             ver, row_mac) VALUES (?, ?, ?, ?, ?, 1, ?)",
            (
                ik.as_slice(),
                index.as_slice(),
                onion_ct.as_slice(),
                name_ct.as_slice(),
                added_at_ms,
                row_mac.as_slice(),
            ),
        ) {
            Ok(_) => Ok(()),
            Err(e) if is_constraint(&e) => {
                let taken = self.rows("SELECT 1 FROM contacts WHERE ik = ?", &[&ik.as_slice()])?;
                if taken.is_empty() {
                    Err(StoreError::KeyExists(
                        "onion address is already written in the address book for another \
                         contact",
                    ))
                } else {
                    Err(StoreError::KeyExists(
                        "address book contact is already written",
                    ))
                }
            }
            Err(e) => Err(layout_guard(e)),
        }
    }

    /// `address_book_has` (`storage.py:3701-3717`) inside the transaction: as
    /// [`ReadOnlyStore::address_book_has`](crate::read::ReadOnlyStore::address_book_has) (no row
    /// — `present: false` without an event; a damaged row — `present: false` and one
    /// `STORE_INTEGRITY_FAILED` event, table `contacts`). As in Python, the state MAC of
    /// `contacts` is not checked (whether or not the table has changed in this transaction) and
    /// the table is not marked as changed; the rows written earlier in this transaction are seen.
    pub fn address_book_has(
        &self,
        ik: &[u8; CONTACT_ID_LEN],
    ) -> Result<read::AddressBookHas, StoreError> {
        let rows = self.rows(read::CT_SELECT_BY_IK, &[&ik.as_slice()])?;
        Ok(read::ct_has_row(
            self.status,
            rows.first().map(Vec::as_slice),
        ))
    }

    /// Task 242b: `SELECT 1 FROM contacts LIMIT 1` of `contacts_file.add_imported` inside the
    /// transaction: the address book has at least one row (a damaged row included). No row MAC
    /// and no state MAC check (as Python); the table is not marked as changed.
    pub fn address_book_any_row(&self) -> Result<bool, StoreError> {
        Ok(!self.rows("SELECT 1 FROM contacts LIMIT 1", &[])?.is_empty())
    }

    /// `address_book_get_by_onion` (`storage.py:3720-3749`) inside the transaction: as
    /// [`ReadOnlyStore::address_book_get_by_onion`](crate::read::ReadOnlyStore::address_book_get_by_onion),
    /// the same refusals and texts. The state MAC of `contacts` is not checked (as in Python);
    /// the rows written earlier in this transaction are seen.
    pub fn address_book_get_by_onion(
        &self,
        onion_address: &str,
    ) -> Result<Option<read::Contact>, StoreError> {
        check_contact_onion(onion_address)?;
        let index = self.ct_blind_index(onion_address);
        let rows = self.rows(read::CT_SELECT_BY_INDEX, &[&index.as_slice()])?;
        read::ct_by_onion_row(
            self.status,
            self.ct_field,
            onion_address,
            rows.first().map(Vec::as_slice),
        )
    }

    /// `address_book_rename` (`storage.py:3751-3771`): a new name blob (fresh nonce), `ver + 1` and
    /// the new `row_mac` in one `UPDATE` guarded by `ver`; the onion blob and the index unchanged.
    pub fn address_book_rename(
        &mut self,
        ik: &[u8; CONTACT_ID_LEN],
        display_name: &str,
    ) -> Result<(), StoreError> {
        let display_name = check_contact_name(display_name)?;
        self.touch(Table::Contacts)?;
        let (index, onion_ct, _name_ct, added, ver) = self.ct_row_checked(ik)?;
        exhausted(ver)?;
        let name_ct = self.ct_field_seal(ik, CT_FIELD_NAME, &display_name)?;
        let row_mac =
            mac::contacts_row_mac(self.status, ik, &index, &onion_ct, &name_ct, added, ver + 1)
                .map_err(input)?;
        let n = self.exec(
            "UPDATE contacts SET display_name = ?, ver = ?, row_mac = ? WHERE ik = ? AND ver = ?",
            (
                name_ct.as_slice(),
                ver + 1,
                row_mac.as_slice(),
                ik.as_slice(),
                ver,
            ),
        )?;
        if n != 1 {
            return Err(row_mac_err(TABLE_CONTACTS, "address book row not updated"));
        }
        Ok(())
    }

    /// `address_book_remove` (`storage.py:3773-3788`): the row is checked by `row_mac`, then
    /// deleted with the guard `ver`. Only `contacts` is touched (not `prekeys`, `epoch_keys`).
    /// No row — `false`.
    pub fn address_book_remove(&mut self, ik: &[u8; CONTACT_ID_LEN]) -> Result<bool, StoreError> {
        self.touch(Table::Contacts)?;
        let ver = match self.ct_row_checked(ik) {
            Ok((_i, _o, _n, _a, ver)) => ver,
            Err(StoreError::KeyNotFound(_)) => return Ok(false),
            Err(e) => return Err(e),
        };
        let n = self.exec(
            "DELETE FROM contacts WHERE ik = ? AND ver = ?",
            (ik.as_slice(), ver),
        )?;
        if n != 1 {
            return Err(row_mac_err(TABLE_CONTACTS, "address book row not deleted"));
        }
        Ok(true)
    }

    // --------------------------------------------------------- epoch_keys

    /// `epoch_put` (`storage.py:2711-2760`): writes (CK, `last_msg_index`, `last_active_ms` =
    /// `now_ms`). The first write inserts with `ver` = 1 and `created_at_ms` = `now_ms`; a repeated
    /// write keeps `created_at_ms` and updates guarded by `ver`.
    pub fn epoch_put(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
        epoch_id: &[u8; EPOCH_ID_LEN],
        ck: &Key32,
        last_msg_index: i64,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        if !(0..=50).contains(&last_msg_index) {
            return Err(StoreError::InvalidInput("last_msg_index: 0..50"));
        }
        if now_ms < 0 {
            return Err(StoreError::InvalidInput("now_ms: an integer 0..2^63-1"));
        }
        self.touch(Table::EpochKeys)?;
        // _epoch_row: the row MAC; the state is not checked again (dirty).
        let rows = self.rows(
            "SELECT contact_id, epoch_id, last_msg_index, last_active_ms, created_at_ms, ver, \
             nonce, ciphertext, row_mac FROM epoch_keys WHERE contact_id = ? AND epoch_id = ?",
            &[&contact_id.as_slice(), &epoch_id.as_slice()],
        )?;
        let prev = match rows.into_iter().next() {
            None => None,
            Some(r) => {
                let bad = || {
                    row_mac_err(
                        TABLE_EPOCH_KEYS,
                        "row_mac epoch_keys does not match: the row was changed",
                    )
                };
                if !read::epoch_row_ok(self.status, &r) {
                    return Err(bad());
                }
                let (Some(created), Some(ver)) = (r[4].int(), r[5].int()) else {
                    return Err(bad());
                };
                Some((created, ver))
            }
        };
        self.check_state(Table::EpochKeys)?;
        let created = prev.map_or(now_ms, |p| p.0);
        let old_ver = prev.map(|p| p.1);
        if let Some(v) = old_ver {
            exhausted(v)?;
        }
        let ver = old_ver.map_or(1, |v| v + 1);
        let nonce = self.nonces.nonce();
        let ciphertext = wrap::seal_epoch_ck(
            self.kek,
            contact_id,
            epoch_id,
            last_msg_index,
            now_ms,
            created,
            &nonce,
            ck,
        )
        .map_err(wrap_err)?;
        let row_mac = mac::epoch_row_mac(
            self.status,
            contact_id,
            epoch_id,
            last_msg_index,
            now_ms,
            created,
            ver,
            &nonce,
            &ciphertext,
        )
        .map_err(input)?;
        match old_ver {
            None => {
                self.exec(
                    "INSERT INTO epoch_keys (contact_id, epoch_id, last_msg_index, \
                     last_active_ms, created_at_ms, nonce, ciphertext, row_mac, ver) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        contact_id.as_slice(),
                        epoch_id.as_slice(),
                        last_msg_index,
                        now_ms,
                        created,
                        nonce.as_slice(),
                        ciphertext.as_slice(),
                        row_mac.as_slice(),
                        ver,
                    ),
                )?;
            }
            Some(old) => {
                let n = self.exec(
                    "UPDATE epoch_keys SET last_msg_index = ?, last_active_ms = ?, nonce = ?, \
                     ciphertext = ?, ver = ?, row_mac = ? \
                     WHERE contact_id = ? AND epoch_id = ? AND ver = ?",
                    (
                        last_msg_index,
                        now_ms,
                        nonce.as_slice(),
                        ciphertext.as_slice(),
                        ver,
                        row_mac.as_slice(),
                        contact_id.as_slice(),
                        epoch_id.as_slice(),
                        old,
                    ),
                )?;
                if n != 1 {
                    return Err(row_mac_err(TABLE_EPOCH_KEYS, "epoch row not updated"));
                }
            }
        }
        Ok(())
    }

    /// Task 222: `_epoch_row` (`storage.py:2653-2671`): the row of (contact, epoch) after its row
    /// MAC, then the state MAC of `epoch_keys` unless it has already changed in this transaction
    /// (the state is checked also when there is no row). Columns as in [`Self::epoch_put`].
    fn epoch_row(
        &self,
        contact_id: &[u8; CONTACT_ID_LEN],
        epoch_id: &[u8; EPOCH_ID_LEN],
    ) -> Result<Option<Vec<Val>>, StoreError> {
        let rows = self.rows(
            "SELECT contact_id, epoch_id, last_msg_index, last_active_ms, created_at_ms, ver, \
             nonce, ciphertext, row_mac FROM epoch_keys WHERE contact_id = ? AND epoch_id = ?",
            &[&contact_id.as_slice(), &epoch_id.as_slice()],
        )?;
        let row = rows.into_iter().next();
        if let Some(r) = &row
            && !read::epoch_row_ok(self.status, r)
        {
            return Err(row_mac_err(
                TABLE_EPOCH_KEYS,
                "row_mac epoch_keys does not match: the row was changed",
            ));
        }
        self.check_state(Table::EpochKeys)?;
        Ok(row)
    }

    /// Task 222: `epoch_exists` (`storage.py:2762-2769`) inside the transaction: the row MAC of the
    /// row (if any) and the state MAC of `epoch_keys` are checked before the answer.
    pub fn epoch_exists(
        &self,
        contact_id: &[u8; CONTACT_ID_LEN],
        epoch_id: &[u8; EPOCH_ID_LEN],
    ) -> Result<bool, StoreError> {
        Ok(self.epoch_row(contact_id, epoch_id)?.is_some())
    }

    /// Task 222: `epoch_get` (`storage.py:2696-2701`, `_epoch_open` `:2673-2694`) inside the
    /// transaction: (CK, `last_msg_index`). No row — [`StoreError::KeyNotFound`] `epoch state not
    /// found`; a row or state MAC mismatch, or a blob that does not open —
    /// `RowMacError(table="epoch_keys")`.
    pub fn epoch_get(
        &self,
        contact_id: &[u8; CONTACT_ID_LEN],
        epoch_id: &[u8; EPOCH_ID_LEN],
    ) -> Result<(Key32, i64), StoreError> {
        let Some(r) = self.epoch_row(contact_id, epoch_id)? else {
            return Err(StoreError::KeyNotFound("epoch state not found"));
        };
        let bad = || {
            row_mac_err(
                TABLE_EPOCH_KEYS,
                "row_mac epoch_keys does not match: the row was changed",
            )
        };
        let (Some(last), Some(last_active), Some(created), Some(nonce), Some(ciphertext)) = (
            r[2].int(),
            r[3].int(),
            r[4].int(),
            r[6].blob::<NONCE_LEN>(),
            r[7].blob::<{ mac::EPOCH_CK_BLOB_LEN }>(),
        ) else {
            return Err(bad());
        };
        let ck = wrap::open_epoch_ck(
            self.kek,
            contact_id,
            epoch_id,
            last,
            last_active,
            created,
            nonce,
            ciphertext,
        )
        .map_err(wrap_err)?;
        Ok((ck, last))
    }

    // --------------------------------------------------------- send_queue

    /// `send_queue_insert` (`storage.py:3289-3315`): WAITING_KEYS, `ver` = 1, the payload sealed
    /// under the queue wrapper. A taken (contact, msg_id) — [`StoreError::KeyExists`].
    pub fn send_queue_insert(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
        msg_id: &[u8; MSG_ID_LEN],
        created_at_ms: i64,
        payload: &[u8],
    ) -> Result<(), StoreError> {
        if created_at_ms < 0 {
            return Err(StoreError::InvalidInput(
                "created_at_ms: an integer 0..2^63-1",
            ));
        }
        let nonce = self.nonces.nonce();
        let blob = wrap::seal_send_queue_payload(self.kek, contact_id, msg_id, &nonce, payload)
            .map_err(wrap_err)?;
        let row_mac = mac::send_queue_row_mac(
            self.status,
            contact_id,
            msg_id,
            SendQueueStatus::WaitingKeys,
            created_at_ms,
            1,
            Some(&blob),
        )
        .map_err(input)?;
        self.touch(Table::SendQueue)?;
        match self.conn.execute(
            "INSERT INTO send_queue (contact_id, msg_id, status, created_at_ms, payload, ver, \
             row_mac) VALUES (?, ?, ?, ?, ?, 1, ?)",
            (
                contact_id.as_slice(),
                msg_id.as_slice(),
                SendQueueStatus::WaitingKeys.as_str(),
                created_at_ms,
                blob.as_slice(),
                row_mac.as_slice(),
            ),
        ) {
            Ok(_) => Ok(()),
            Err(e) if is_constraint(&e) => {
                Err(StoreError::KeyExists("send queue row is already written"))
            }
            Err(e) => Err(layout_guard(e)),
        }
    }

    /// Parses a `send_queue` row that passed `sq_row_ok` (columns contact_id, msg_id, status,
    /// created_at_ms, payload, ver, row_mac): (msg_id, status, created, ver).
    fn sq_fields(r: &[Val]) -> Option<SqRow> {
        let status = match r[2].text()? {
            "WAITING_KEYS" => SendQueueStatus::WaitingKeys,
            "EXPIRED" => SendQueueStatus::Expired,
            _ => return None,
        };
        Some((
            *r[1].blob::<MSG_ID_LEN>()?,
            status,
            r[3].sql_int(0)?,
            r[5].sql_int(1)?,
        ))
    }

    /// `_sq_row_checked` (`:3250-3263`): (status, created_at_ms, payload blob or `None`, ver)
    /// after the row MAC. No row — `KeyNotFound("send queue row not found")`.
    fn sq_row_with_blob(
        &self,
        contact_id: &[u8; CONTACT_ID_LEN],
        msg_id: &[u8; MSG_ID_LEN],
    ) -> Result<SqRowBlob, StoreError> {
        let rows = self.rows(
            "SELECT contact_id, msg_id, status, created_at_ms, payload, ver, row_mac \
             FROM send_queue WHERE contact_id = ? AND msg_id = ?",
            &[&contact_id.as_slice(), &msg_id.as_slice()],
        )?;
        let Some(mut r) = rows.into_iter().next() else {
            return Err(StoreError::KeyNotFound("send queue row not found"));
        };
        match Self::sq_fields(&r).filter(|_| read::sq_row_ok(self.status, &r)) {
            Some((_m, status, created, ver)) => {
                // `sq_row_ok` holds: WAITING_KEYS has a blob, EXPIRED has NULL.
                let blob = match std::mem::replace(&mut r[4], Val::Null) {
                    Val::Blob(b) => Some(b),
                    _ => None,
                };
                Ok((status, created, blob, ver))
            }
            None => Err(row_mac_err(
                TABLE_SEND_QUEUE,
                "send queue row MAC does not match",
            )),
        }
    }

    /// [`Self::sq_row_with_blob`] without the blob: (status, created_at_ms, ver).
    fn sq_row_checked(
        &self,
        contact_id: &[u8; CONTACT_ID_LEN],
        msg_id: &[u8; MSG_ID_LEN],
    ) -> Result<(SendQueueStatus, i64, i64), StoreError> {
        let (status, created, _blob, ver) = self.sq_row_with_blob(contact_id, msg_id)?;
        Ok((status, created, ver))
    }

    /// Task 227: `send_queue_list` (`storage.py:3345-3359`): `(msg_id, status, created_at_ms)` of
    /// the contact in the order `(created_at_ms, msg_id)`, optionally of one status. Every row
    /// MAC is checked (`send queue row MAC does not match (rows: N)`), then the state MAC of the
    /// table unless `send_queue` has already changed in this transaction (`_sq_state_pending`).
    /// The status is the type here: Python's `queue status: WAITING_KEYS or EXPIRED` cannot occur.
    pub fn send_queue_list(
        &self,
        contact_id: &[u8; CONTACT_ID_LEN],
        status: Option<SendQueueStatus>,
    ) -> Result<Vec<([u8; MSG_ID_LEN], SendQueueStatus, i64)>, StoreError> {
        let rows = self.sq_contact_rows(contact_id, status)?;
        self.check_state(Table::SendQueue)?;
        Ok(rows.into_iter().map(|(m, s, c, _ver)| (m, s, c)).collect())
    }

    /// Task 227: `send_queue_get` (`storage.py:3317-3343`): `(status, created_at_ms, payload)`;
    /// the payload is the plaintext for WAITING_KEYS (erased on drop), `None` for EXPIRED. First
    /// the row MAC (`send queue row MAC does not match`), then the state MAC (unless the table has
    /// changed in this transaction), then the AEAD (`send queue payload cannot be decrypted`). No
    /// row — `KeyNotFound("send queue row not found")` after the check of the state MAC.
    #[allow(clippy::type_complexity)]
    pub fn send_queue_get(
        &self,
        contact_id: &[u8; CONTACT_ID_LEN],
        msg_id: &[u8; MSG_ID_LEN],
    ) -> Result<(SendQueueStatus, i64, Option<Zeroizing<Vec<u8>>>), StoreError> {
        let (status, created, blob, _ver) = match self.sq_row_with_blob(contact_id, msg_id) {
            Ok(r) => r,
            Err(e @ StoreError::KeyNotFound(_)) => {
                self.check_state(Table::SendQueue)?;
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        self.check_state(Table::SendQueue)?;
        let Some(blob) = blob else {
            return Ok((status, created, None));
        };
        let plain =
            wrap::open_send_queue_payload(self.kek, contact_id, msg_id, &blob).map_err(wrap_err)?;
        // `plain` is erased on drop; the copy is erased on drop too.
        Ok((status, created, Some(Zeroizing::new(plain.to_vec()))))
    }

    /// `_sq_contact_rows` (`:3265-3287`): the rows of the contact, optionally of one status, in
    /// the order (created_at_ms, msg_id), every row MAC checked (no early exit).
    fn sq_contact_rows(
        &self,
        contact_id: &[u8; CONTACT_ID_LEN],
        status: Option<SendQueueStatus>,
    ) -> Result<Vec<SqRow>, StoreError> {
        let base = "SELECT contact_id, msg_id, status, created_at_ms, payload, ver, row_mac \
                    FROM send_queue WHERE contact_id = ?";
        let rows = match status {
            None => self.rows(
                &format!("{base} ORDER BY created_at_ms, msg_id"),
                &[&contact_id.as_slice()],
            )?,
            Some(s) => self.rows(
                &format!("{base} AND status = ? ORDER BY created_at_ms, msg_id"),
                &[&contact_id.as_slice(), &s.as_str()],
            )?,
        };
        let mut out = Vec::with_capacity(rows.len());
        let mut bad = 0usize;
        for r in &rows {
            match Self::sq_fields(r).filter(|_| read::sq_row_ok(self.status, r)) {
                Some(f) => out.push(f),
                None => bad += 1,
            }
        }
        if bad > 0 {
            return Err(row_mac_err(
                TABLE_SEND_QUEUE,
                format!("send queue row MAC does not match (rows: {bad})"),
            ));
        }
        Ok(out)
    }

    /// `send_queue_expire` (`storage.py:3372-3394`): WAITING_KEYS → EXPIRED, `payload = NULL`,
    /// `ver + 1`, new `row_mac`, guarded by status and `ver`. `false` — already EXPIRED.
    pub fn send_queue_expire(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
        msg_id: &[u8; MSG_ID_LEN],
    ) -> Result<bool, StoreError> {
        self.touch(Table::SendQueue)?;
        let (status, created, ver) = self.sq_row_checked(contact_id, msg_id)?;
        if status == SendQueueStatus::Expired {
            return Ok(false);
        }
        exhausted(ver)?;
        let new_mac = mac::send_queue_row_mac(
            self.status,
            contact_id,
            msg_id,
            SendQueueStatus::Expired,
            created,
            ver + 1,
            None,
        )
        .map_err(input)?;
        let n = self.exec(
            "UPDATE send_queue SET status = ?, payload = NULL, ver = ?, row_mac = ? \
             WHERE contact_id = ? AND msg_id = ? AND status = ? AND ver = ?",
            (
                SendQueueStatus::Expired.as_str(),
                ver + 1,
                new_mac.as_slice(),
                contact_id.as_slice(),
                msg_id.as_slice(),
                SendQueueStatus::WaitingKeys.as_str(),
                ver,
            ),
        )?;
        if n != 1 {
            return Err(row_mac_err(TABLE_SEND_QUEUE, "send queue row not updated"));
        }
        Ok(true)
    }

    /// `send_queue_delete` (`storage.py:3396-3407`): the row MAC is checked, then the row is
    /// deleted (no guard, as Python, R7). No row — `false`.
    pub fn send_queue_delete(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
        msg_id: &[u8; MSG_ID_LEN],
    ) -> Result<bool, StoreError> {
        self.touch(Table::SendQueue)?;
        match self.sq_row_checked(contact_id, msg_id) {
            Ok(_) => {}
            Err(StoreError::KeyNotFound(_)) => return Ok(false),
            Err(e) => return Err(e),
        }
        let n = self.exec(
            "DELETE FROM send_queue WHERE contact_id = ? AND msg_id = ?",
            (contact_id.as_slice(), msg_id.as_slice()),
        )?;
        Ok(n == 1)
    }

    /// `send_queue_delete_expired` (`storage.py:3409-3424`): every EXPIRED row of the contact,
    /// each `DELETE` guarded by status and `ver`. Returns the number of deleted rows.
    pub fn send_queue_delete_expired(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
    ) -> Result<usize, StoreError> {
        self.touch(Table::SendQueue)?;
        let rows = self.sq_contact_rows(contact_id, Some(SendQueueStatus::Expired))?;
        let mut n = 0usize;
        for (msg_id, _s, _c, ver) in &rows {
            n += self.exec(
                "DELETE FROM send_queue WHERE contact_id = ? AND msg_id = ? AND status = ? \
                 AND ver = ?",
                (
                    contact_id.as_slice(),
                    msg_id.as_slice(),
                    SendQueueStatus::Expired.as_str(),
                    *ver,
                ),
            )?;
        }
        if n != rows.len() {
            return Err(row_mac_err(TABLE_SEND_QUEUE, "send queue rows not deleted"));
        }
        Ok(n)
    }

    /// Task 266 (R59, not in `storage.py`): every row of `send_queue` of the contact, whatever
    /// its status (`clear_messages` deletes the unsent messages with the history). The state of
    /// the table is checked before the first write, every row MAC is checked before anything is
    /// deleted (no early exit), each `DELETE` is guarded by `ver`; the state MAC is rewritten at
    /// the commit (as every write of the table). The rows of other contacts are not touched.
    /// Returns the number of deleted rows.
    pub fn send_queue_delete_contact(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
    ) -> Result<usize, StoreError> {
        self.touch(Table::SendQueue)?;
        let rows = self.sq_contact_rows(contact_id, None)?;
        let mut n = 0usize;
        for (msg_id, _s, _c, ver) in &rows {
            n += self.exec(
                "DELETE FROM send_queue WHERE contact_id = ? AND msg_id = ? AND ver = ?",
                (contact_id.as_slice(), msg_id.as_slice(), *ver),
            )?;
        }
        if n != rows.len() {
            return Err(row_mac_err(TABLE_SEND_QUEUE, "send queue rows not deleted"));
        }
        Ok(n)
    }

    // ----------------------------------------------------------- messages

    /// `messages_put` (`storage.py:3856-3881`): a message row. `text` — UTF-8, 1..4096 bytes
    /// (`_message_plain`: the bytes branch); the body is nonce (12) ‖ ChaCha20-Poly1305(K_body,
    /// nonce, text, contact_ik ‖ msg_id ‖ ASCII(direction)) (`messages_body_encrypt`,
    /// `:1331-1343`); `row_mac` under STATUS_MAC_KEY over all the fields. The table has no state
    /// MAC (12.4, rule 3). The caller's buffer is not copied. A taken (contact_ik, msg_id) —
    /// [`StoreError::KeyExists`].
    pub fn messages_put(
        &mut self,
        contact_ik: &[u8; CONTACT_ID_LEN],
        msg_id: &[u8; MSG_ID_LEN],
        direction: MessageDirection,
        status: MessageStatus,
        ts_ms: i64,
        text: &[u8],
    ) -> Result<(), StoreError> {
        // _check_msg_status
        let pair_ok = matches!(
            (direction, status),
            (MessageDirection::In, MessageStatus::Received)
                | (
                    MessageDirection::Out,
                    MessageStatus::Sent | MessageStatus::Delivered
                )
        );
        if !pair_ok {
            return Err(StoreError::InvalidInput(
                "status: IN — RECEIVED; OUT — SENT or DELIVERED",
            ));
        }
        if ts_ms < 0 {
            return Err(StoreError::InvalidInput("ts_ms: an integer 0..2^63-1"));
        }
        // messages_body_encrypt: the AAD, the nonce, then the text (`_message_plain`).
        let mut aad = Vec::with_capacity(CONTACT_ID_LEN + MSG_ID_LEN + 3);
        aad.extend_from_slice(contact_ik);
        aad.extend_from_slice(msg_id);
        aad.extend_from_slice(direction.as_str().as_bytes());
        let nonce = self.nonces.nonce();
        if std::str::from_utf8(text).is_err() {
            return Err(StoreError::InvalidInput("message text: not UTF-8"));
        }
        if !(MESSAGE_TEXT_MIN..=MESSAGE_TEXT_MAX).contains(&text.len()) {
            return Err(StoreError::InvalidInput(
                "message text: 1..4096 bytes of UTF-8",
            ));
        }
        let ct = aead::seal(self.msg_body, &nonce, &aad, text).map_err(StoreError::Crypto)?;
        let mut body = Vec::with_capacity(NONCE_LEN + ct.len());
        body.extend_from_slice(&nonce);
        body.extend_from_slice(&ct);
        let row_mac = mac::messages_row_mac(
            self.status,
            contact_ik,
            msg_id,
            direction,
            status,
            ts_ms,
            &body,
        )
        .map_err(input)?;
        match self.conn.execute(
            "INSERT INTO messages (contact_ik, msg_id, direction, status, ts_ms, body, row_mac) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                contact_ik.as_slice(),
                msg_id.as_slice(),
                direction.as_str(),
                status.as_str(),
                ts_ms,
                body.as_slice(),
                row_mac.as_slice(),
            ),
        ) {
            Ok(_) => Ok(()),
            Err(e) if is_constraint(&e) => Err(StoreError::KeyExists("message already written")),
            Err(e) => Err(layout_guard(e)),
        }
    }

    /// `messages_set_status` (`storage.py:3883-3914`): OUT SENT ⇄ DELIVERED, new `row_mac` in one
    /// `UPDATE` guarded by the old `row_mac` (not `ver`, R7). No row — `false`. A bad row MAC —
    /// `RowMacError(table="messages")`; Python also logs `STORE_INTEGRITY_FAILED` there (the event
    /// is the caller's here).
    pub fn messages_set_status(
        &mut self,
        contact_ik: &[u8; CONTACT_ID_LEN],
        msg_id: &[u8; MSG_ID_LEN],
        status: MessageStatus,
    ) -> Result<bool, StoreError> {
        if status == MessageStatus::Received {
            return Err(StoreError::InvalidInput(
                "status: IN — RECEIVED; OUT — SENT or DELIVERED",
            ));
        }
        let rows = self.rows(
            "SELECT direction, status, ts_ms, body, row_mac FROM messages \
             WHERE contact_ik = ? AND msg_id = ?",
            &[&contact_ik.as_slice(), &msg_id.as_slice()],
        )?;
        let Some(r) = rows.into_iter().next() else {
            return Ok(false);
        };
        let bad = || row_mac_err(TABLE_MESSAGES, "conversation row MAC does not match");
        let direction = match r[0].text() {
            Some("IN") => MessageDirection::In,
            Some("OUT") => MessageDirection::Out,
            _ => return Err(bad()),
        };
        let old_status = match r[1].text() {
            Some("RECEIVED") => MessageStatus::Received,
            Some("SENT") => MessageStatus::Sent,
            Some("DELIVERED") => MessageStatus::Delivered,
            _ => return Err(bad()),
        };
        let (Some(ts_ms), Some(body), Some(old_mac)) =
            (r[2].sql_int(0), r[3].any_blob(), r[4].blob::<MAC_LEN>())
        else {
            return Err(bad());
        };
        if !(MESSAGE_BODY_MIN..=MESSAGE_BODY_MAX).contains(&body.len()) {
            return Err(bad());
        }
        // `messages_row_mac` refuses a wrong direction/status pair: a bad row, as `_msg_row_ok`.
        match mac::messages_row_mac(
            self.status,
            contact_ik,
            msg_id,
            direction,
            old_status,
            ts_ms,
            body,
        ) {
            Ok(expected) if mac::mac_eq(old_mac, &expected) => {}
            _ => return Err(bad()),
        }
        if direction != MessageDirection::Out {
            return Err(StoreError::InvalidInput(
                "status changes only for an outgoing message",
            ));
        }
        if old_status == status {
            return Ok(true);
        }
        let new_mac = mac::messages_row_mac(
            self.status,
            contact_ik,
            msg_id,
            direction,
            status,
            ts_ms,
            body,
        )
        .map_err(input)?;
        let n = self.exec(
            "UPDATE messages SET status = ?, row_mac = ? WHERE contact_ik = ? AND msg_id = ? \
             AND row_mac = ?",
            (
                status.as_str(),
                new_mac.as_slice(),
                contact_ik.as_slice(),
                msg_id.as_slice(),
                old_mac.as_slice(),
            ),
        )?;
        if n != 1 {
            return Err(row_mac_err(TABLE_MESSAGES, "conversation row not updated"));
        }
        Ok(true)
    }

    /// Task 266 (R58, not in `storage.py`): every row of `messages` of `contact_ik` is deleted
    /// (`DELETE FROM messages WHERE contact_ik = ?`); the rows of other contacts, the contact
    /// itself, its keys and the send queue are not touched here (`clear_messages` deletes the
    /// queue of the contact with [`WriteTx::send_queue_delete_contact`] in the same transaction,
    /// R59). The table has no state MAC (12.4, rule 3), so nothing is recomputed; `secure_delete`
    /// of the connection overwrites the freed pages. Returns the number of deleted rows.
    pub fn messages_delete_contact(
        &mut self,
        contact_ik: &[u8; CONTACT_ID_LEN],
    ) -> Result<usize, StoreError> {
        self.exec(
            "DELETE FROM messages WHERE contact_ik = ?",
            (contact_ik.as_slice(),),
        )
    }

    // ------------------------------------------------- removing a contact

    /// Task 266 (R61, not in `storage.py`): the address book row of `ik` and every key of the
    /// contact — its rows of `prekeys`, `alice_pool` and `epoch_keys` — are deleted, and (task
    /// 266e, owner's decision) its `pending_hard_reset` row (`ik_a = ik`; it holds the contact's
    /// public key inside the stored request). `remove_contact` calls it with
    /// [`WriteTx::messages_delete_contact`] and [`WriteTx::send_queue_delete_contact`] in the same
    /// transaction. For each table the state MAC is checked before the first write
    /// ([`WriteTx::touch`]), every row MAC is checked before anything of that table is deleted (no
    /// early exit), each `DELETE` is guarded by `ver`; the state MACs are rewritten at the commit.
    /// A missing `alice_pool`/`epoch_keys`/`pending_hard_reset` table is skipped. No address book
    /// row — [`StoreError::KeyNotFound`] (the caller rolls the transaction back). The rows of other
    /// contacts are not touched; the other service tables (`time_floor`, `err_throttle`,
    /// `nonce_cache`, `rejected_contacts`, `bob_cooldown`, `msg_id_cache`, `pending_requests`,
    /// `outbound_pending`) are not touched either. Returns the number of deleted key rows
    /// (including the `pending_hard_reset` row).
    pub fn contact_remove_with_keys(
        &mut self,
        ik: &[u8; CONTACT_ID_LEN],
    ) -> Result<usize, StoreError> {
        if !self.address_book_remove(ik)? {
            return Err(StoreError::KeyNotFound("contact not found"));
        }
        let mut n = self.prekeys_delete_contact(ik)?;
        n += self.alice_pool_delete_contact(ik)?;
        n += self.epoch_keys_delete_contact(ik)?;
        n += self.pending_hard_reset_delete_contact(ik)?;
        Ok(n)
    }

    /// Task 266e (R61, owner's decision): the `pending_hard_reset` row of the contact
    /// (`ik_a = ik`, primary key — 0 or 1 row). Before the delete the state MAC
    /// ([`WriteTx::touch`]) and EVERY row MAC of the table are checked (`_phr_row_ok`, also when
    /// the table has already changed in this transaction); the `DELETE` is guarded by `ver`; the
    /// state MAC is rewritten at the commit. No table — 0.
    fn pending_hard_reset_delete_contact(
        &mut self,
        ik_a: &[u8; CONTACT_ID_LEN],
    ) -> Result<usize, StoreError> {
        if !read::table_exists(self.conn, "pending_hard_reset")? {
            return Ok(0);
        }
        self.touch(Table::PendingHardReset)?;
        let rows = read::pending_hard_reset_verified_rows(self.conn, self.integrity, false)?;
        let mut vers = Vec::with_capacity(1);
        for r in &rows {
            if r[0].blob::<CONTACT_ID_LEN>() != Some(ik_a) {
                continue;
            }
            // The form has passed `_phr_row_ok`.
            let Some(ver) = r[6].sql_int(1) else {
                return Err(row_mac_err(
                    TABLE_PENDING_HARD_RESET,
                    "pending_hard_reset row MAC does not match (rows: 1)",
                ));
            };
            vers.push(ver);
        }
        let mut n = 0usize;
        for ver in &vers {
            n += self.exec(
                "DELETE FROM pending_hard_reset WHERE ik_a = ? AND ver = ?",
                (ik_a.as_slice(), *ver),
            )?;
        }
        if n != vers.len() {
            return Err(row_mac_err(
                TABLE_PENDING_HARD_RESET,
                "pending_hard_reset row not deleted",
            ));
        }
        Ok(n)
    }

    /// Task 266 (R61): every `prekeys` row of the contact, after the row MACs, guarded by `ver`.
    fn prekeys_delete_contact(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
    ) -> Result<usize, StoreError> {
        self.touch(Table::Prekeys)?;
        let rows = self.rows(
            "SELECT contact_id, key_id, status, row_mac, deprecated_at_ms, ver, used_at_ms \
             FROM prekeys WHERE contact_id = ? ORDER BY key_id",
            &[&contact_id.as_slice()],
        )?;
        let mut keys = Vec::with_capacity(rows.len());
        let mut bad = 0usize;
        for r in &rows {
            match (r[1].blob::<KEY_ID_LEN>(), r[5].sql_int(1)) {
                (Some(k), Some(ver)) if read::prekey_row_ok(self.status, r) => {
                    keys.push((*k, ver));
                }
                _ => bad += 1,
            }
        }
        if bad > 0 {
            return Err(row_mac_err(
                TABLE_PREKEYS,
                format!("row MAC does not match (rows: {bad})"),
            ));
        }
        let mut n = 0usize;
        for (key_id, ver) in &keys {
            n += self.exec(
                "DELETE FROM prekeys WHERE contact_id = ? AND key_id = ? AND ver = ?",
                (contact_id.as_slice(), key_id.as_slice(), *ver),
            )?;
        }
        if n != keys.len() {
            return Err(row_mac_err(TABLE_PREKEYS, "prekey rows not deleted"));
        }
        Ok(n)
    }

    /// Task 266 (R61): every `alice_pool` row of the contact, after the row MACs
    /// ([`Self::alice_contact_rows_checked`]), guarded by `ver`. No table — 0.
    fn alice_pool_delete_contact(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
    ) -> Result<usize, StoreError> {
        if !read::table_exists(self.conn, "alice_pool")? {
            return Ok(0);
        }
        self.touch(Table::AlicePool)?;
        let rows = self.alice_contact_rows_checked(contact_id)?;
        let mut n = 0usize;
        for (key_id, _status, ver, _received, _dep) in &rows {
            n += self.exec(
                "DELETE FROM alice_pool WHERE contact_id = ? AND key_id = ? AND ver = ?",
                (contact_id.as_slice(), key_id.as_slice(), *ver),
            )?;
        }
        if n != rows.len() {
            return Err(row_mac_err(TABLE_ALICE_POOL, "pool rows not deleted"));
        }
        Ok(n)
    }

    /// Task 266 (R61): every `epoch_keys` row of the contact, after the row MACs, guarded by
    /// `ver`. No table — 0.
    fn epoch_keys_delete_contact(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
    ) -> Result<usize, StoreError> {
        if !read::table_exists(self.conn, "epoch_keys")? {
            return Ok(0);
        }
        self.touch(Table::EpochKeys)?;
        let rows = self.rows(
            "SELECT contact_id, epoch_id, last_msg_index, last_active_ms, created_at_ms, ver, \
             nonce, ciphertext, row_mac FROM epoch_keys WHERE contact_id = ? ORDER BY epoch_id",
            &[&contact_id.as_slice()],
        )?;
        let mut epochs = Vec::with_capacity(rows.len());
        let mut bad = 0usize;
        for r in &rows {
            match (r[1].blob::<EPOCH_ID_LEN>(), r[5].int()) {
                (Some(e), Some(ver)) if read::epoch_row_ok(self.status, r) => {
                    epochs.push((*e, ver));
                }
                _ => bad += 1,
            }
        }
        if bad > 0 {
            return Err(row_mac_err(
                TABLE_EPOCH_KEYS,
                format!("row_mac epoch_keys does not match (rows: {bad})"),
            ));
        }
        let mut n = 0usize;
        for (epoch_id, ver) in &epochs {
            n += self.exec(
                "DELETE FROM epoch_keys WHERE contact_id = ? AND epoch_id = ? AND ver = ?",
                (contact_id.as_slice(), epoch_id.as_slice(), *ver),
            )?;
        }
        if n != epochs.len() {
            return Err(row_mac_err(TABLE_EPOCH_KEYS, "epoch rows not deleted"));
        }
        Ok(n)
    }

    // ---------------------------------------------------- outbound_pending

    /// `ProtocolA.get_outbound(msg_id) is not None` (`outbound_get`, `storage.py:2999-3004`).
    fn outbound_exists(&self, msg_id: &[u8; MSG_ID_LEN]) -> Result<bool, StoreError> {
        let rows = self.rows(
            "SELECT msg_id FROM outbound_pending WHERE msg_id = ?",
            &[&msg_id.as_slice()],
        )?;
        Ok(!rows.is_empty())
    }

    /// `outbound_insert` (`storage.py:2989-2997`; `ProtocolA.add_outbound`, `protocol_a.py:1556-1564`
    /// for the OPEN record): one row of `outbound_pending`. The table has no MAC, so no state MAC
    /// is recomputed (docs 1.3, 12.4 rule 3). The texts are those of `protocol_a`.
    ///
    /// `status` is one of `OPEN`, `CLOSED`, `EXPIRED_ON_RECIPIENT` (the `CHECK` of the table).
    /// An unknown status is refused here with [`StoreError::InvalidInput`] before the SQL runs
    /// (task 213, deviation R17: Python raises `sqlite3.IntegrityError` from the `CHECK`).
    pub fn outbound_insert(
        &self,
        msg_id: &[u8; MSG_ID_LEN],
        peer_ik: &[u8; CONTACT_ID_LEN],
        created_at_ms: i64,
        status: &str,
    ) -> Result<(), StoreError> {
        if !(0..=MAX_TIME_MS).contains(&created_at_ms) {
            return Err(StoreError::InvalidInput(
                "created_at: expected an integer number of milliseconds, 0..2^62",
            ));
        }
        if !OUTBOUND_STATUSES.contains(&status) {
            return Err(StoreError::InvalidInput(
                "outbound status: expected OPEN, CLOSED or EXPIRED_ON_RECIPIENT",
            ));
        }
        match self.conn.execute(
            "INSERT INTO outbound_pending (msg_id, peer_ik, created_at_ms, status) \
             VALUES (?, ?, ?, ?)",
            (msg_id.as_slice(), peer_ik.as_slice(), created_at_ms, status),
        ) {
            Ok(_) => Ok(()),
            Err(e) if is_constraint(&e) => Err(StoreError::InvalidInput(
                "msg_id is already in outbound_pending",
            )),
            Err(e) => Err(layout_guard(e)),
        }
    }

    // ------------------------------------------------ garbage collection (11.6)

    /// `time_floor` of a contact for the collection at opening (`storage.py:4161-4166`): no row —
    /// 0.
    fn time_floor_of(&self, contact_id: &[u8; CONTACT_ID_LEN]) -> Result<i64, StoreError> {
        self.conn
            .query_row(
                "SELECT max_observed_ms FROM time_floor WHERE contact_id = ?",
                [contact_id.as_slice()],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map(|v| v.unwrap_or(0))
            .map_err(layout_guard)
    }

    /// `_verify_rows` (`storage.py:1717-1750`) inside the transaction: the row MAC of every row
    /// (no early exit), then the state MAC unless `prekeys` has already changed in this
    /// transaction (Q13; Python checks it unconditionally, R6, 12.6).
    fn prekey_verify_rows(&self) -> Result<(), StoreError> {
        let rows = read::query(
            self.conn,
            "SELECT contact_id, key_id, status, row_mac, deprecated_at_ms, ver, used_at_ms \
             FROM prekeys ORDER BY contact_id, key_id",
            &[],
            read::PREKEYS_CANNOT_BE_READ,
        )?;
        let bad = rows
            .iter()
            .filter(|r| !read::prekey_row_ok(self.status, r))
            .count();
        if bad > 0 {
            return Err(row_mac_err(
                TABLE_PREKEYS,
                format!("row MAC does not match (rows: {bad})"),
            ));
        }
        self.check_state(Table::Prekeys)
    }

    /// `_sweep_prekeys` (`storage.py:4128-4172`): the row MACs of all rows and the state MAC
    /// ([`prekey_verify_rows`](Self::prekey_verify_rows): the state MAC is skipped if `prekeys`
    /// has already changed in this transaction, Q13), then the DEPRECATED rows with `now >
    /// deprecated_at_ms + W + D` and the USED rows with `now > used_at_ms + W + D` are deleted
    /// through [`delete_prekey`](Self::delete_prekey). `now` is `now_ms`; at opening (`at_init`)
    /// it is `max(now_ms, the floor of the contact)`.
    fn sweep_prekeys(&mut self, now_ms: i64, at_init: bool) -> Result<usize, StoreError> {
        self.prekey_verify_rows()?;
        let rows = self.rows(
            "SELECT contact_id, key_id, status, deprecated_at_ms, used_at_ms FROM prekeys \
             WHERE status IN (?, ?) ORDER BY contact_id, key_id",
            &[
                &PrekeyStatus::Deprecated.as_str(),
                &PrekeyStatus::Used.as_str(),
            ],
        )?;
        let mut expired = Vec::new();
        let mut floors: HashMap<[u8; CONTACT_ID_LEN], i64> = HashMap::new();
        for r in &rows {
            // Not reached: every row has passed `prekey_verify_rows` above.
            let bad = || row_mac_err(TABLE_PREKEYS, "row MAC does not match");
            let (Some(contact_id), Some(key_id)) =
                (r[0].blob::<CONTACT_ID_LEN>(), r[1].blob::<KEY_ID_LEN>())
            else {
                return Err(bad());
            };
            let (Some(dep), Some(used)) = (r[3].opt_sql_int(0), r[4].opt_sql_int(0)) else {
                return Err(bad());
            };
            let mark = if r[2].text() == Some(PrekeyStatus::Used.as_str()) {
                match used {
                    Some(u) => Some(u),
                    None => {
                        return Err(row_mac_err(TABLE_PREKEYS, "USED without used_at_ms"));
                    }
                }
            } else {
                dep
            };
            let mut now_eff = now_ms;
            if at_init {
                let floor = match floors.get(contact_id) {
                    Some(f) => *f,
                    None => {
                        let f = self.time_floor_of(contact_id)?;
                        floors.insert(*contact_id, f);
                        f
                    }
                };
                now_eff = now_ms.max(floor);
            }
            // Python integers do not overflow: a sum past i64::MAX is never exceeded.
            let due = mark.is_some_and(|m| {
                m.checked_add(KEY_RETENTION_MS)
                    .is_some_and(|deadline| now_eff > deadline)
            });
            if due {
                expired.push((*contact_id, *key_id));
            }
        }
        for (contact_id, key_id) in &expired {
            self.delete_prekey(contact_id, key_id)?;
        }
        Ok(expired.len())
    }

    /// `_epoch_verify_rows` (`storage.py:2584-2607`): the row MAC of every row (no early exit),
    /// then the state MAC unless the table has already changed in this transaction (Q13).
    /// Returns (contact_id, epoch_id, last_active_ms, created_at_ms) in the order
    /// (contact_id, epoch_id).
    #[allow(clippy::type_complexity)]
    fn epoch_verify_rows(
        &self,
    ) -> Result<Vec<([u8; CONTACT_ID_LEN], [u8; EPOCH_ID_LEN], i64, i64)>, StoreError> {
        let rows = if read::table_exists(self.conn, "epoch_keys")? {
            read::query(
                self.conn,
                "SELECT contact_id, epoch_id, last_msg_index, last_active_ms, created_at_ms, ver, \
                 nonce, ciphertext, row_mac FROM epoch_keys ORDER BY contact_id, epoch_id",
                &[],
                read::EPOCH_CANNOT_BE_READ,
            )?
        } else {
            Vec::new()
        };
        let mut out = Vec::with_capacity(rows.len());
        let mut bad = 0usize;
        for r in &rows {
            let parsed = match (
                r[0].blob::<CONTACT_ID_LEN>(),
                r[1].blob::<EPOCH_ID_LEN>(),
                r[3].int(),
                r[4].int(),
            ) {
                (Some(c), Some(e), Some(active), Some(created))
                    if read::epoch_row_ok(self.status, r) =>
                {
                    Some((*c, *e, active, created))
                }
                _ => None,
            };
            match parsed {
                Some(p) => out.push(p),
                None => bad += 1,
            }
        }
        if bad > 0 {
            return Err(row_mac_err(
                TABLE_EPOCH_KEYS,
                format!("row_mac epoch_keys does not match (rows: {bad})"),
            ));
        }
        self.check_state(Table::EpochKeys)?;
        Ok(out)
    }

    /// `_sweep_epoch_keys` (`storage.py:4184-4207`): the rows with `now_ms > max(created_at_ms,
    /// last_active_ms) + W + D` are deleted (`DELETE` by the key, `rowcount != 1` — `epoch row not
    /// deleted`). No `epoch_keys` table — 0.
    fn sweep_epoch_keys(&mut self, now_ms: i64) -> Result<usize, StoreError> {
        if !read::table_exists(self.conn, "epoch_keys")? {
            return Ok(0);
        }
        let rows = self.epoch_verify_rows()?;
        let expired: Vec<([u8; CONTACT_ID_LEN], [u8; EPOCH_ID_LEN])> = rows
            .iter()
            .filter(|(_c, _e, active, created)| {
                (*created)
                    .max(*active)
                    .checked_add(KEY_RETENTION_MS)
                    .is_some_and(|deadline| now_ms > deadline)
            })
            .map(|(c, e, _a, _cr)| (*c, *e))
            .collect();
        if expired.is_empty() {
            return Ok(0);
        }
        self.touch(Table::EpochKeys)?;
        for (contact_id, epoch_id) in &expired {
            let n = self.exec(
                "DELETE FROM epoch_keys WHERE contact_id = ? AND epoch_id = ?",
                (contact_id.as_slice(), epoch_id.as_slice()),
            )?;
            if n != 1 {
                return Err(row_mac_err(TABLE_EPOCH_KEYS, "epoch row not deleted"));
            }
        }
        Ok(expired.len())
    }

    /// `_alice_verify_rows` (`storage.py:2155-2177`): the row MAC of every row (no early exit),
    /// then the state MAC unless the pool has already changed in this transaction (Q13). Returns
    /// (contact_id, row) in the order (contact_id, key_id).
    fn alice_verify_rows(&self) -> Result<Vec<([u8; CONTACT_ID_LEN], AliceRow)>, StoreError> {
        let rows = if read::table_exists(self.conn, "alice_pool")? {
            read::query(
                self.conn,
                "SELECT contact_id, key_id, status, ver, received_at_ms, deprecated_at_ms, \
                 row_mac FROM alice_pool ORDER BY contact_id, key_id",
                &[],
                read::ALICE_CANNOT_BE_READ,
            )?
        } else {
            Vec::new()
        };
        let mut out = Vec::with_capacity(rows.len());
        let mut bad = 0usize;
        for r in &rows {
            let parsed = r[0]
                .blob::<CONTACT_ID_LEN>()
                .copied()
                .zip(Self::alice_fields(r))
                .filter(|_| read::alice_row_ok(self.status, r));
            match parsed {
                Some(p) => out.push(p),
                None => bad += 1,
            }
        }
        if bad > 0 {
            return Err(row_mac_err(
                TABLE_ALICE_POOL,
                format!("MAC of an Alice's pool row does not match (rows: {bad})"),
            ));
        }
        self.check_state(Table::AlicePool)?;
        Ok(out)
    }

    /// `_sweep_alice_pool` (`storage.py:2496-2522`): the rows whose period has expired by
    /// `_alice_expired` (USED — from `received_at_ms`, DEPRECATED — from `deprecated_at_ms`;
    /// AVAILABLE never) are deleted (`DELETE` by the key, `rowcount != 1` — `pool row not
    /// deleted`). No `alice_pool` table — 0.
    fn sweep_alice_pool(&mut self, now_ms: i64) -> Result<usize, StoreError> {
        if !read::table_exists(self.conn, "alice_pool")? {
            return Ok(0);
        }
        // Python selects the rows again after the check (`:2508-2510`); in the same transaction
        // the result is the same rows in the same order.
        let rows = self.alice_verify_rows()?;
        let expired: Vec<([u8; CONTACT_ID_LEN], [u8; KEY_ID_LEN])> = rows
            .iter()
            .filter(|(_c, (_k, status, _ver, received, dep))| {
                alice_expired(*status, *received, *dep, now_ms)
            })
            .map(|(c, (k, ..))| (*c, *k))
            .collect();
        if expired.is_empty() {
            return Ok(0);
        }
        self.touch(Table::AlicePool)?;
        for (contact_id, key_id) in &expired {
            let n = self.exec(
                "DELETE FROM alice_pool WHERE contact_id = ? AND key_id = ?",
                (contact_id.as_slice(), key_id.as_slice()),
            )?;
            if n != 1 {
                return Err(row_mac_err(TABLE_ALICE_POOL, "pool row not deleted"));
            }
        }
        Ok(expired.len())
    }

    /// `collect_prekeys` (`storage.py:4117-4126`) inside this transaction: the expired
    /// DEPRECATED/USED prekeys are deleted, the state MAC is recomputed before `COMMIT`. Returns
    /// the number of deleted rows. The state MAC is not checked again if `prekeys` has already
    /// changed in this transaction (Q13, module docs; Python checks it, 12.6).
    pub fn collect_prekeys(&mut self, now_ms: i64) -> Result<usize, StoreError> {
        if now_ms < 0 {
            return Err(StoreError::InvalidInput(NOW_MS_TEXT));
        }
        self.sweep_prekeys(now_ms, false)
    }

    /// `collect_epoch_keys` (`storage.py:4174-4182`) inside this transaction. Returns the number
    /// of deleted rows.
    pub fn collect_epoch_keys(&mut self, now_ms: i64) -> Result<usize, StoreError> {
        if now_ms < 0 {
            return Err(StoreError::InvalidInput(NOW_MS_TEXT));
        }
        self.sweep_epoch_keys(now_ms)
    }

    /// `collect_alice_pool` (`storage.py:2484-2494`) inside this transaction. Returns the number
    /// of deleted rows.
    pub fn collect_alice_pool(&mut self, now_ms: i64) -> Result<usize, StoreError> {
        if now_ms < 0 {
            return Err(StoreError::InvalidInput(NOW_MS_TEXT));
        }
        self.sweep_alice_pool(now_ms)
    }

    /// `collect_all` (`storage.py:4209-4228`): one collection pass inside this transaction —
    /// prekeys, epochs, Alice's pool, in that order; a failure of any step rolls the whole
    /// transaction back. Python runs it inside an open `transaction()` or opens its own; in Rust
    /// it is always a part of the caller's transaction ([`with_write_transaction`]).
    pub fn collect_all(&mut self, now_ms: i64) -> Result<Collected, StoreError> {
        self.collect_all_inner(now_ms, false)
    }

    /// `collect_all(now_ms, at_init=...)`.
    fn collect_all_inner(&mut self, now_ms: i64, at_init: bool) -> Result<Collected, StoreError> {
        if now_ms < 0 {
            return Err(StoreError::InvalidInput(NOW_MS_TEXT));
        }
        // The fields are evaluated in the order written.
        Ok(Collected {
            prekeys: self.sweep_prekeys(now_ms, at_init)?,
            epoch_keys: self.sweep_epoch_keys(now_ms)?,
            alice_pool: self.sweep_alice_pool(now_ms)?,
        })
    }

    // ------------------------------------- tables of part A without a MAC (5-12)
    //
    // No row_mac and no state MAC (12.4): nothing is recomputed before COMMIT. The methods
    // return the rowcount as Python does; a constraint violation passes unchanged
    // (`StoreError::Sqlite`, Python `sqlite3.IntegrityError`), a layout error is
    // `CorruptedStoreError` (`_layout_guard`). Byte lengths are given by the types.

    /// Task 222: whether the transaction is still open on the connection (Python
    /// `db.in_transaction`, `protocol_a._message_store_in`): a statement error that made SQLite
    /// roll the whole transaction back gives `false`.
    pub fn in_transaction(&self) -> bool {
        !self.conn.is_autocommit()
    }

    /// The first column of the first row as an INTEGER: `None` for no row or for NULL (as
    /// [`read::ReadOnlyStore`]'s reads of the tables without MAC).
    fn opt_int(&self, sql: &str, params: &[&dyn ToSql]) -> Result<Option<i64>, StoreError> {
        match self.rows(sql, params)?.into_iter().next() {
            None => Ok(None),
            Some(row) => match row.first() {
                None | Some(Val::Null) => Ok(None),
                Some(v) => v
                    .int()
                    .map(Some)
                    .ok_or(StoreError::Corrupted(LAYOUT_MISMATCH)),
            },
        }
    }

    /// Task 222: `time_floor_get` (`storage.py:2877-2887`) inside the transaction: the floor of
    /// `contact_id`, or the maximum over all contacts for `None`; 0 when there is no row.
    pub fn time_floor_get(
        &self,
        contact_id: Option<&[u8; CONTACT_ID_LEN]>,
    ) -> Result<i64, StoreError> {
        let value = match contact_id {
            None => self.opt_int("SELECT MAX(max_observed_ms) FROM time_floor", &[])?,
            Some(c) => self.opt_int(
                "SELECT max_observed_ms FROM time_floor WHERE contact_id = ?",
                &[&c.as_slice()],
            )?,
        };
        Ok(value.unwrap_or(0))
    }

    /// Task 222: `err_throttle_get` (`storage.py:2889-2894`) inside the transaction.
    pub fn err_throttle_get(&self, ik: &[u8; CONTACT_ID_LEN]) -> Result<Option<i64>, StoreError> {
        self.opt_int(
            "SELECT last_sent_ms FROM err_throttle WHERE ik = ?",
            &[&ik.as_slice()],
        )
    }

    /// Task 222: `msg_id_ttl_base` (`storage.py:2951-2958`) inside the transaction.
    pub fn msg_id_ttl_base(
        &self,
        ik_s: &[u8; CONTACT_ID_LEN],
        msg_id: &[u8; MSG_ID_LEN],
    ) -> Result<Option<i64>, StoreError> {
        self.opt_int(
            "SELECT ttl_base_ms FROM msg_id_cache WHERE ik_s = ? AND msg_id = ?",
            &[&ik_s.as_slice(), &msg_id.as_slice()],
        )
    }

    /// Task 225b: `bob_cooldown_get` (`storage.py:2902-2906`) inside the transaction:
    /// `started_at_ms` of the REQ_BUNDLE cooldown of `ik_a`, or `None` (a table without MAC).
    pub fn bob_cooldown_get(&self, ik_a: &[u8; CONTACT_ID_LEN]) -> Result<Option<i64>, StoreError> {
        self.opt_int(
            "SELECT started_at_ms FROM bob_cooldown WHERE ik_a = ?",
            &[&ik_a.as_slice()],
        )
    }

    /// Task 225b: `nonce_cache_seen` (`storage.py:2926-2930`) inside the transaction: whether
    /// `(ik_a, nonce_a)` is in the cache (a table without MAC).
    pub fn nonce_cache_seen(
        &self,
        ik_a: &[u8; CONTACT_ID_LEN],
        nonce_a: &[u8; NONCE_A_LEN],
    ) -> Result<bool, StoreError> {
        Ok(!self
            .rows(
                "SELECT 1 FROM nonce_cache WHERE ik_a = ? AND nonce_a = ?",
                &[&ik_a.as_slice(), &nonce_a.as_slice()],
            )?
            .is_empty())
    }

    /// `floor_advance` (`storage.py:2820-2833`): the row of the contact is created with 0 if it
    /// does not exist, then `max_observed_ms = max(max_observed_ms, now_ms)`.
    pub fn floor_advance(
        &mut self,
        contact_id: &[u8; CONTACT_ID_LEN],
        now_ms: i64,
    ) -> Result<(), StoreError> {
        if now_ms < 0 {
            return Err(StoreError::InvalidInput(NOW_MS_TEXT));
        }
        self.exec(
            "INSERT OR IGNORE INTO time_floor (contact_id, max_observed_ms) VALUES (?, 0)",
            (contact_id.as_slice(),),
        )?;
        self.exec(
            "UPDATE time_floor SET max_observed_ms = max(max_observed_ms, ?) WHERE contact_id = ?",
            (now_ms, contact_id.as_slice()),
        )?;
        Ok(())
    }

    /// `msg_id_insert` (`storage.py:2835-2853`): `INSERT OR REPLACE` into `msg_id_cache`.
    /// The three times are 0..2^63-1 (checked in this order), and `ttl_base_ms` must be
    /// `max(received_at_ms, created_at_ms)`.
    pub fn msg_id_insert(
        &mut self,
        ik_s: &[u8; CONTACT_ID_LEN],
        msg_id: &[u8; MSG_ID_LEN],
        received_at_ms: i64,
        created_at_ms: i64,
        ttl_base_ms: i64,
    ) -> Result<(), StoreError> {
        if received_at_ms < 0 {
            return Err(StoreError::InvalidInput(
                "received_at_ms: an integer 0..2^63-1",
            ));
        }
        if created_at_ms < 0 {
            return Err(StoreError::InvalidInput(
                "created_at_ms: an integer 0..2^63-1",
            ));
        }
        if ttl_base_ms < 0 {
            return Err(StoreError::InvalidInput(
                "ttl_base_ms: an integer 0..2^63-1",
            ));
        }
        if ttl_base_ms != received_at_ms.max(created_at_ms) {
            return Err(StoreError::InvalidInput(
                "ttl_base_ms: expected max(received_at_ms, created_at_ms)",
            ));
        }
        self.exec(
            "INSERT OR REPLACE INTO msg_id_cache \
             (ik_s, msg_id, received_at_ms, created_at_ms, ttl_base_ms) VALUES (?, ?, ?, ?, ?)",
            (
                ik_s.as_slice(),
                msg_id.as_slice(),
                received_at_ms,
                created_at_ms,
                ttl_base_ms,
            ),
        )?;
        Ok(())
    }

    /// `msg_id_purge_expired` (`storage.py:2855-2868`): deletes the rows with `ttl_base_ms +
    /// ttl_ms < max(system_time_ms, the floor of ik_s)`. Returns the number of deleted rows.
    pub fn msg_id_purge_expired(
        &mut self,
        ttl_ms: i64,
        system_time_ms: i64,
    ) -> Result<usize, StoreError> {
        if ttl_ms < 1 {
            return Err(StoreError::InvalidInput("ttl_ms: an integer 1..2^63-1"));
        }
        if system_time_ms < 0 {
            return Err(StoreError::InvalidInput(
                "system_time_ms: an integer 0..2^63-1",
            ));
        }
        self.exec(
            "DELETE FROM msg_id_cache WHERE ttl_base_ms + ? < \
             max(?, COALESCE((SELECT max_observed_ms FROM time_floor f \
             WHERE f.contact_id = msg_id_cache.ik_s), 0))",
            (ttl_ms, system_time_ms),
        )
    }

    /// `err_throttle_put` (`storage.py:2896-2899`): `INSERT OR REPLACE` of `last_sent_ms`.
    pub fn err_throttle_put(
        &mut self,
        ik: &[u8; CONTACT_ID_LEN],
        now: i64,
    ) -> Result<(), StoreError> {
        self.exec(
            "INSERT OR REPLACE INTO err_throttle (ik, last_sent_ms) VALUES (?, ?)",
            (ik.as_slice(), now),
        )?;
        Ok(())
    }

    /// `bob_cooldown_put` (`storage.py:2908-2912`): `INSERT OR REPLACE` of `started_at_ms`.
    pub fn bob_cooldown_put(
        &mut self,
        ik_a: &[u8; CONTACT_ID_LEN],
        now: i64,
    ) -> Result<(), StoreError> {
        self.exec(
            "INSERT OR REPLACE INTO bob_cooldown (ik_a, started_at_ms) VALUES (?, ?)",
            (ik_a.as_slice(), now),
        )?;
        Ok(())
    }

    /// `nonce_cache_insert` (`storage.py:2914-2923`): `INSERT OR IGNORE`. `false` — the record
    /// already exists (a repeat).
    pub fn nonce_cache_insert(
        &mut self,
        ik_a: &[u8; CONTACT_ID_LEN],
        nonce_a: &[u8; NONCE_A_LEN],
        created_at: i64,
        expires_at: i64,
    ) -> Result<bool, StoreError> {
        let n = self.exec(
            "INSERT OR IGNORE INTO nonce_cache (ik_a, nonce_a, created_at_ms, expires_at_ms) \
             VALUES (?, ?, ?, ?)",
            (ik_a.as_slice(), nonce_a.as_slice(), created_at, expires_at),
        )?;
        Ok(n == 1)
    }

    /// `rejected_put` (`storage.py:2932-2940`): the tombstone (IK_A, nonce_A); a repeat does not
    /// shorten the period (`max`).
    pub fn rejected_put(
        &mut self,
        ik_a: &[u8; CONTACT_ID_LEN],
        nonce_a: &[u8; NONCE_A_LEN],
        expires_at: i64,
    ) -> Result<(), StoreError> {
        self.exec(
            "INSERT INTO rejected_contacts (ik_a, nonce_a, expires_at_ms) VALUES (?, ?, ?) \
             ON CONFLICT (ik_a, nonce_a) DO UPDATE \
             SET expires_at_ms = max(expires_at_ms, excluded.expires_at_ms)",
            (ik_a.as_slice(), nonce_a.as_slice(), expires_at),
        )?;
        Ok(())
    }

    /// `pending_delete_peer` (`storage.py:2960-2964`): deletes the open requests to the contact.
    /// Returns the number of deleted rows.
    pub fn pending_delete_peer(
        &mut self,
        peer_ik: &[u8; CONTACT_ID_LEN],
    ) -> Result<usize, StoreError> {
        self.exec(
            "DELETE FROM pending_requests WHERE peer_ik = ?",
            (peer_ik.as_slice(),),
        )
    }

    /// `pending_insert` (`storage.py:2966-2974`): a `pending_requests` row. A taken nonce_A — the
    /// constraint error unchanged ([`StoreError::Sqlite`], Python `sqlite3.IntegrityError`).
    pub fn pending_insert(
        &mut self,
        nonce_a: &[u8; NONCE_A_LEN],
        kind: i64,
        peer_ik: Option<&[u8; CONTACT_ID_LEN]>,
        opened_at: i64,
        expires_at: i64,
    ) -> Result<(), StoreError> {
        self.exec(
            "INSERT INTO pending_requests (nonce_a, kind, peer_ik, opened_at_ms, expires_at_ms) \
             VALUES (?, ?, ?, ?, ?)",
            (
                nonce_a.as_slice(),
                kind,
                peer_ik.map(|p| p.as_slice()),
                opened_at,
                expires_at,
            ),
        )?;
        Ok(())
    }

    /// `pending_delete_nonce` (`storage.py:2984-2987`). Returns the number of deleted rows.
    pub fn pending_delete_nonce(
        &mut self,
        nonce_a: &[u8; NONCE_A_LEN],
    ) -> Result<usize, StoreError> {
        self.exec(
            "DELETE FROM pending_requests WHERE nonce_a = ?",
            (nonce_a.as_slice(),),
        )
    }

    /// `outbound_close_if_open` (`storage.py:3006-3011`): the status is changed only for a
    /// record with `open_status`. Returns the number of rows (0 or 1). The statuses are passed as
    /// in Python (the `CHECK` of the table refuses an unknown one).
    pub fn outbound_close_if_open(
        &mut self,
        msg_id: &[u8; MSG_ID_LEN],
        status: &str,
        open_status: &str,
    ) -> Result<usize, StoreError> {
        self.exec(
            "UPDATE outbound_pending SET status = ? WHERE msg_id = ? AND status = ?",
            (status, msg_id.as_slice(), open_status),
        )
    }

    /// `part_a_purge` (`storage.py:3013-3037`): the collection of `nonce_cache`,
    /// `rejected_contacts`, `pending_requests` and `bob_cooldown`. "Now" for a row is
    /// `max(system_time, the floor of its contact)`; for the requests — the floor of `own_ik`. A
    /// row is deleted if its period has strictly passed.
    pub fn part_a_purge(
        &mut self,
        system_time: i64,
        own_ik: &[u8; CONTACT_ID_LEN],
        cooldown_ms: i64,
    ) -> Result<PartAPurged, StoreError> {
        fn now_for(col: &str) -> String {
            format!(
                "max(?, COALESCE((SELECT max_observed_ms FROM time_floor f \
                 WHERE f.contact_id = {col}), 0))"
            )
        }
        let nonce_cache = self.exec(
            &format!(
                "DELETE FROM nonce_cache WHERE expires_at_ms < {}",
                now_for("nonce_cache.ik_a")
            ),
            (system_time,),
        )?;
        let rejected_contacts = self.exec(
            &format!(
                "DELETE FROM rejected_contacts WHERE expires_at_ms < {}",
                now_for("rejected_contacts.ik_a")
            ),
            (system_time,),
        )?;
        let pending_requests = self.exec(
            &format!(
                "DELETE FROM pending_requests WHERE expires_at_ms < {}",
                now_for("?")
            ),
            (system_time, own_ik.as_slice()),
        )?;
        let bob_cooldown = self.exec(
            &format!(
                "DELETE FROM bob_cooldown WHERE started_at_ms + ? < {}",
                now_for("bob_cooldown.ik_a")
            ),
            (cooldown_ms, system_time),
        )?;
        Ok(PartAPurged {
            nonce_cache,
            rejected_contacts,
            pending_requests,
            bob_cooldown,
        })
    }
}

/// The result of [`WriteTx::collect_all`]: the deleted rows by table (Python's dict).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Collected {
    pub prekeys: usize,
    pub epoch_keys: usize,
    pub alice_pool: usize,
}

/// The result of [`WriteTx::part_a_purge`]: the deleted rows by table (Python's dict).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PartAPurged {
    pub nonce_cache: usize,
    pub rejected_contacts: usize,
    pub pending_requests: usize,
    pub bob_cooldown: usize,
}

// ------------------------------------------------------------- groups H1-H3 (owner's amendment)

/// `outbound_insert` (`storage.py:2989-2997`) in its own write transaction (`BEGIN IMMEDIATE`,
/// [`with_write_transaction`]): the same row as [`WriteTx::outbound_insert`]. Python's
/// `outbound_insert` is an autocommit statement (`protocol_a.py:1559`); the transaction only
/// makes the insert atomic with the other writes of the caller, which are none here.
pub fn outbound_insert(
    store: &mut WriteStore,
    msg_id: &[u8; MSG_ID_LEN],
    peer_ik: &[u8; CONTACT_ID_LEN],
    created_at_ms: i64,
    status: &str,
) -> Result<(), StoreError> {
    with_write_transaction(store, |tx| {
        tx.outbound_insert(msg_id, peer_ik, created_at_ms, status)
    })
}

/// H1 (owner's amendment to 212; R3 in section 9): sending a queued message — the pool key
/// AVAILABLE → USED ([`WriteTx::alice_take_available`], `epoch_send.py:115-135`), `build` (for
/// example the envelope, with the key; inside the transaction), and the OPEN record of
/// `outbound_pending` if there is none (`core_entry.py:1653-1654`) — ONE transaction. A failure of
/// any step leaves the key AVAILABLE and no record. Python: separate transactions
/// (`core_entry.py:1648-1654`, `protocol_a.py:1559` in autocommit).
pub fn take_pool_key_for_send<T>(
    store: &mut WriteStore,
    contact_id: &[u8; CONTACT_ID_LEN],
    msg_id: &[u8; MSG_ID_LEN],
    created_at_ms: i64,
    build: impl FnOnce(&[u8; KEY_ID_LEN], &[u8; 32]) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    with_write_transaction(store, |tx| {
        let (key_id, public) = tx.alice_take_available(contact_id)?;
        let out = build(&key_id, &public)?;
        if !tx.outbound_exists(msg_id)? {
            tx.outbound_insert(msg_id, contact_id, created_at_ms, OUTBOUND_OPEN)?;
        }
        Ok(out)
    })
}

/// The outcome of [`deliver_queued_message`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delivery {
    /// `send_queue_delete` deleted the row.
    pub queue_row_removed: bool,
    /// `messages_set_status(..., DELIVERED)` found the chat row (it is DELIVERED now).
    pub message_marked: bool,
}

/// H2 (owner's amendment to 212; R3 in section 9): delivery — the queue row deleted
/// ([`WriteTx::send_queue_delete`]) and the chat row OUT → DELIVERED
/// ([`WriteTx::messages_set_status`]) in ONE transaction; an error of either rolls back both.
/// Python: separate transactions, and the error of the status is swallowed
/// (`core_entry.py:1595-1606`, `:1676-1682`, `:1624-1627`).
///
/// `ProtocolA.check_ack_bundle` is NOT a part of this transaction (task 212v, decision): it is
/// the protocol layer (parsing, the Ed25519 signature, `outbound_pending`, the floor, the pool
/// refill; `protocol_a.py:1583-1651`), it decides whether there is a delivery at all
/// (`core_entry.py:1679-1680`: the delivery follows a CLOSED record, not the ACK itself), the same
/// delivery runs without any ACK (`core_entry.py:1624-1627`), and its collection after the refill
/// is a separate transaction by design (`protocol_a.py:1597-1599`, a failure there leaves the ACK
/// accepted). Its store operations are [`WriteTx`] methods (`outbound_close_if_open`,
/// `pending_delete_nonce`, `floor_advance`, the pool methods, `collect_all`) for the protocol
/// layer to compose.
pub fn deliver_queued_message(
    store: &mut WriteStore,
    contact_id: &[u8; CONTACT_ID_LEN],
    msg_id: &[u8; MSG_ID_LEN],
) -> Result<Delivery, StoreError> {
    with_write_transaction(store, |tx| {
        let queue_row_removed = tx.send_queue_delete(contact_id, msg_id)?;
        let message_marked =
            tx.messages_set_status(contact_id, msg_id, MessageStatus::Delivered)?;
        Ok(Delivery {
            queue_row_removed,
            message_marked,
        })
    })
}

/// H3 (owner's amendment to 212; R3 in section 9): the expiry of the queue of a contact
/// (`outbox.SendQueue._expire_due`, `outbox.py:278-286`) — every WAITING_KEYS row with
/// `now_ms >= created_at_ms + 518400 s`, oldest first (`created_at_ms, msg_id`), → EXPIRED in ONE
/// transaction. Returns the number of rows moved. Python: one transaction per row
/// (`send_queue_expire`, mode B; `core_entry.py:1586-1592`).
pub fn expire_due_queue_rows(
    store: &mut WriteStore,
    contact_id: &[u8; CONTACT_ID_LEN],
    now_ms: i64,
) -> Result<usize, StoreError> {
    // outbox._check_ms
    if now_ms < 0 {
        return Err(StoreError::InvalidInput(
            "now_ms: a non-negative integer (ms)",
        ));
    }
    with_write_transaction(store, |tx| {
        // send_queue_list: the rows, then the state (not dirty yet: checked here).
        let rows = tx.sq_contact_rows(contact_id, Some(SendQueueStatus::WaitingKeys))?;
        tx.check_state(Table::SendQueue)?;
        let mut n = 0;
        for (msg_id, _s, created, _ver) in rows {
            // queue_expired: now >= created + QUEUE_DAYS_MS (no overflow: a sum past i64 is never
            // reached by `now_ms`).
            let expired = created
                .checked_add(QUEUE_DAYS_MS)
                .is_some_and(|deadline| now_ms >= deadline);
            if !expired {
                break;
            }
            if tx.send_queue_expire(contact_id, &msg_id)? {
                n += 1;
            }
        }
        Ok(n)
    })
}
