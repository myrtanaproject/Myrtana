//! Stage 4.3: read-only opening of `keys.sqlite` format 2 with the checks of `KeyStore.open`
//! (`storage.py:1568-1657`, revision `b5dd3b9865a96a2a`; `docs/keystore-format-v2.md`, 3.1-3.3).
//!
//! Order of the checks (as `KeyStore._open`):
//!
//! 1. the password is normalized (`normalize_password`), before the file is touched;
//! 2. no regular file at the path — [`StoreError::NotFound`]; the file is never created
//!    (`SQLITE_OPEN_READ_ONLY`, no `SQLITE_OPEN_CREATE`);
//! 3. `SELECT name, value FROM meta`; an SQLite error — `metadata cannot be read`;
//! 4. form of `format_version` (1 B), `kek_salt` (16 B), `meta_mac` (32 B), all BLOB —
//!    `metadata: invalid form`;
//! 5. `format_version` 1 — `storage version changed, create a new node`; anything else but 2 —
//!    `metadata: unknown format version` (before Argon2id);
//! 6. KEK (Argon2id), `meta_mac` — `password does not match or the metadata was changed`;
//! 7. `prekeys`: all row MACs, then `prekeys_state_mac`;
//! 8. `alice_pool`; 9. `epoch_keys`; 10. `pending_hard_reset` (INTEGRITY key);
//! 11. `send_queue`;
//! 12. `contacts` (state first, then rows; a bad row is not refused: one [`IntegrityEvent`] per
//!     row, as the `STORE_INTEGRITY_FAILED` of `storage.py:3520-3522`);
//! 13. `messages`: only the table version (the set of columns);
//! 14. the layout of `PROTOCOL_A_SCHEMA` (tables present, columns present), as Python.
//!
//! # Layout: what is checked (parity with Python, task 209)
//!
//! Exactly what `KeyStore._open` checks, nothing more (the stricter structural comparison of
//! task 208, step 15, is removed):
//!
//! - `meta`: only through `SELECT name, value FROM meta` (`storage.py:1607-1610`); no table or a
//!   missing column — `metadata cannot be read`. Extra columns are allowed.
//! - `prekeys` (`_SCHEMA`, not in `PROTOCOL_A_SCHEMA`): only through the `SELECT` of the seven
//!   columns of `_verify_rows` (`storage.py:1680-1685`); no table or one of those columns missing
//!   — `prekey table cannot be read`. Extra columns are allowed; `nonce` and `ciphertext` are not
//!   selected at opening, so their absence is not refused at opening (as Python).
//! - `alice_pool`, `epoch_keys`, `pending_hard_reset`, `send_queue`, `contacts`: the `SELECT` of
//!   the row checks (`:2168`, `:2597`, `:1908-1914`, `:3157`, `:3515-3519`); a missing column —
//!   the `... cannot be read` text of the table (`pending_hard_reset`: `... or has no row_mac/ver
//!   ...`, `:1912-1914`). No table — no rows at this step (the absence is refused at step 14).
//! - `contacts`: the table version by its columns (`_ct_format`, `:3457-3471`, `:3509-3510`).
//! - `messages`: all the columns of `PROTOCOL_A_SCHEMA` present (`_msg_format`, `:3800-3819`);
//!   extra columns are allowed.
//! - every table of `PROTOCOL_A_SCHEMA` (14 tables, sorted by name) exists in `sqlite_master`
//!   (`type = 'table'`) and has all its columns (`_protocol_a_verify_layout`, `:1660-1674`):
//!   `protocol table is missing` / `protocol table column is missing`; extra columns allowed.
//!
//! Not checked (Python does not check them either): column types, `NOT NULL`, defaults, `CHECK`,
//! primary keys, `WITHOUT ROWID`, the index `messages_by_contact_ts` (present or not), foreign
//! keys, the DDL texts, and extra tables, indexes, views and triggers. Triggers do not run on a
//! read-only connection.
//!
//! # Events
//!
//! A successful opening returns the [`IntegrityEvent`]s of the opening
//! ([`ReadOnlyStore::events`]): in `KeyStore._open` the only event written on a successful opening
//! is the `STORE_INTEGRITY_FAILED` per bad `contacts` row (`storage.py:3520-3522`). The single
//! event of a refused opening (`storage.py:1590-1596`) is not a list item: the opening returns
//! `Err`, and [`StoreError::is_integrity_failure`] tells the caller to record it.
//!
//! A refused opening returns the per-row events that Python has logged before the refusal with
//! the error (task 210): [`StoreError::events`], carried by [`StoreError::WithEvents`]. Python
//! checks `contacts` in the order "state MAC, then rows" (`_ct_verify_rows`,
//! `storage.py:3509-3522`), so the events exist only for a refusal after step 12 (steps 13-14:
//! `messages` version, layout). A refusal at step 12 itself (table version, state MAC missing,
//! a `row_mac` of invalid form, state MAC mismatch, `contacts` cannot be read) or before it has
//! no events: [`StoreError::events`] is empty and the error is not wrapped. A refusal after
//! step 12 with a clean `contacts` table is not wrapped either. The opening writes nothing to
//! stderr or to any log.
//!
//! Not done here: the garbage collection with `now_ms` (a write), AEAD of the blobs (4.3-b),
//! `secure_delete` (only affects writes).
//!
//! All the reads of one opening run in one deferred read transaction (one snapshot of the file);
//! Python reads in autocommit, statement by statement. The outcome for a file that nobody writes
//! during the opening is the same.

use std::path::Path;
use std::time::Duration;

use myrtana_crypto::Key32;
use myrtana_crypto::{aead, argon2id, keystore};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, ToSql};

use crate::mac::{
    self, AlicePoolStatus, CONTACT_ID_LEN, CONTACT_INDEX_LEN, CONTACT_NAME_CT_MAX,
    CONTACT_NAME_CT_MIN, CONTACT_ONION_CT_LEN, EPOCH_CK_BLOB_LEN, EPOCH_ID_LEN, IntegrityMacKey,
    KEY_ID_LEN, MAC_LEN, MSG_ID_LEN, MessageDirection, MessageStatus, MetaMacKey, NONCE_LEN,
    PHR_NONCE_A_LEN, PHR_REQUEST_LENS, PrekeyStatus, SQ_BLOB_MIN_LEN, SendQueueStatus,
    StatusMacKey,
};
use crate::schema;
use crate::wrap::{self, CT_FIELD_NAME, CT_FIELD_ONION, WrapError};
use crate::write::TABLE_MESSAGES;
use crate::{IntegrityEvent, META_NODE_SEED, StoreError, node_seed_aad};

// ------------------------------------------------------------------------ Python texts

/// `storage.py:1610` (and every `SELECT ... FROM meta` of the checks).
pub const METADATA_CANNOT_BE_READ: &str = "metadata cannot be read";
/// `storage.py:1617`.
pub const METADATA_INVALID_FORM: &str = "metadata: invalid form";
/// `storage.py:1622`.
pub const METADATA_UNKNOWN_VERSION: &str = "metadata: unknown format version";
/// `storage.py:1674`, `:2094`, `:3453`, ... (schema queries).
pub const SCHEMA_CANNOT_BE_READ: &str = "database schema cannot be read";
/// `storage.py:1669`.
pub const PROTOCOL_TABLE_MISSING: &str = "protocol table is missing";
/// `storage.py:1672`.
pub const PROTOCOL_COLUMN_MISSING: &str = "protocol table column is missing";
/// `storage.py:722` (`_layout_guard`: a layout error inside a method, not at opening). Not
/// produced by the opening since task 209 (no check beyond Python); kept for the methods (4.4).
pub const LAYOUT_MISMATCH: &str = "table layout does not match the format";
/// `storage.py:3510`.
pub const CONTACTS_UNSUPPORTED: &str = "address book: unsupported table format version";
/// `storage.py:3819`.
pub const MESSAGES_UNSUPPORTED: &str = "conversation: unsupported table format version";

pub(crate) const PREKEYS_CANNOT_BE_READ: &str = "prekey table cannot be read"; // :1685
pub(crate) const ALICE_CANNOT_BE_READ: &str = "Alice's pool table cannot be read"; // :2167
pub(crate) const EPOCH_CANNOT_BE_READ: &str = "epoch table cannot be read"; // :2597
pub(crate) const PHR_CANNOT_BE_READ: &str = "pending_hard_reset table cannot be read or has no row_mac/ver \
     (database from before the change; migration is not supported)"; // :1912-1914
pub(crate) const SQ_CANNOT_BE_READ: &str = "send queue table cannot be read"; // :3157
pub(crate) const CT_CANNOT_BE_READ: &str = "address book table cannot be read"; // :3519, :3533

/// `RowMacError.table` values (`storage.py:604-609`).
pub const TABLE_PREKEYS: &str = "prekeys";
pub const TABLE_ALICE_POOL: &str = "alice_pool";
pub const TABLE_EPOCH_KEYS: &str = "epoch_keys";
pub const TABLE_PENDING_HARD_RESET: &str = "pending_hard_reset";
pub const TABLE_SEND_QUEUE: &str = "send_queue";
pub const TABLE_CONTACTS: &str = "contacts";

/// `meta` row names (`storage.py:298-368`).
pub(crate) const META_PREKEYS_STATE: &str = "prekeys_state_mac";
pub(crate) const META_ALICE_STATE: &str = "alice_pool_state_mac";
pub(crate) const META_EPOCH_STATE: &str = "epoch_keys_state_mac";
pub(crate) const META_SQ_STATE: &str = "send_queue_state_mac";
pub(crate) const META_CT_STATE: &str = "contacts_state_mac";
pub(crate) const META_PHR_STATE: &str = "state_mac.pending_hard_reset";

/// `storage.py:253` `FORMAT_VERSION` = 2.
const FORMAT_VERSION: u8 = schema::FORMAT_VERSION;

fn row_mac_error(table: &'static str, text: impl Into<String>) -> StoreError {
    StoreError::RowMac {
        table,
        text: text.into(),
    }
}

// --------------------------------------------------------------------------- values

/// One SQLite value as Python's `sqlite3` returns it. A TEXT value that is not UTF-8 is a read
/// error (Python: `OperationalError: Could not decode to UTF-8`, a `DatabaseError`).
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Val {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl Val {
    /// `isinstance(v, bytes) and len(v) == N`.
    pub(crate) fn blob<const N: usize>(&self) -> Option<&[u8; N]> {
        match self {
            Self::Blob(b) => b.as_slice().try_into().ok(),
            _ => None,
        }
    }

    pub(crate) fn any_blob(&self) -> Option<&[u8]> {
        match self {
            Self::Blob(b) => Some(b),
            _ => None,
        }
    }

    /// `type(v) is int` (SQLite INTEGER, any i64).
    pub(crate) fn int(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    /// `storage._sql_int(v, low)`: an INTEGER in `low..=2^63-1`.
    pub(crate) fn sql_int(&self, low: i64) -> Option<i64> {
        self.int().filter(|v| *v >= low)
    }

    /// `v is None or _sql_int(v, low)`: `Some(None)` for NULL, `Some(Some(v))` for a valid
    /// integer, `None` otherwise.
    pub(crate) fn opt_sql_int(&self, low: i64) -> Option<Option<i64>> {
        match self {
            Self::Null => Some(None),
            other => other.sql_int(low).map(Some),
        }
    }

    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s),
            _ => None,
        }
    }
}

/// Runs `sql` and returns all rows (`fetchall`).
pub(crate) fn query_all(
    conn: &Connection,
    sql: &str,
    params: &[&dyn ToSql],
) -> rusqlite::Result<Vec<Vec<Val>>> {
    let mut stmt = conn.prepare(sql)?;
    let n = stmt.column_count();
    let mut rows = stmt.query(params)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let mut vals = Vec::with_capacity(n);
        for i in 0..n {
            vals.push(match row.get_ref(i)? {
                ValueRef::Null => Val::Null,
                ValueRef::Integer(v) => Val::Int(v),
                ValueRef::Real(v) => Val::Real(v),
                ValueRef::Text(t) => Val::Text(std::str::from_utf8(t)?.to_owned()),
                ValueRef::Blob(b) => Val::Blob(b.to_vec()),
            });
        }
        out.push(vals);
    }
    Ok(out)
}

/// `query_all`, an SQLite error mapped to `CorruptedStoreError(text)`.
pub(crate) fn query(
    conn: &Connection,
    sql: &str,
    params: &[&dyn ToSql],
    text: &'static str,
) -> Result<Vec<Vec<Val>>, StoreError> {
    query_all(conn, sql, params).map_err(|_| StoreError::Corrupted(text))
}

/// `SELECT value FROM meta WHERE name = ?` → `Some(value)` or `None` (no row).
pub(crate) fn meta_value(conn: &Connection, name: &str) -> Result<Option<Val>, StoreError> {
    let rows = query(
        conn,
        "SELECT value FROM meta WHERE name = ?",
        &[&name],
        METADATA_CANNOT_BE_READ,
    )?;
    Ok(rows.into_iter().next().and_then(|r| r.into_iter().next()))
}

/// `SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?` (`_*_table_exists`).
pub(crate) fn table_exists(conn: &Connection, name: &str) -> Result<bool, StoreError> {
    let rows = query(
        conn,
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        &[&name],
        SCHEMA_CANNOT_BE_READ,
    )?;
    Ok(!rows.is_empty())
}

/// The names of the columns of `table` (`PRAGMA table_info`); an unknown table gives none.
fn column_names(conn: &Connection, table: &str) -> rusqlite::Result<Vec<String>> {
    let rows = query_all(conn, "SELECT name FROM pragma_table_info(?1)", &[&table])?;
    Ok(rows
        .into_iter()
        .filter_map(|r| match r.into_iter().next() {
            Some(Val::Text(s)) => Some(s),
            _ => None,
        })
        .collect())
}

/// `stored` is a 32-byte BLOB equal (constant time) to `computed`.
fn stored_mac_eq(stored: Option<&Val>, computed: &[u8; MAC_LEN]) -> bool {
    match stored.and_then(Val::blob::<MAC_LEN>) {
        Some(s) => mac::mac_eq(s, computed),
        None => false,
    }
}

/// The row MACs of rows that already passed the row check (column `idx` is a 32-byte BLOB).
fn row_macs(rows: &[Vec<Val>], idx: usize) -> Vec<[u8; MAC_LEN]> {
    rows.iter()
        .filter_map(|r| r[idx].blob::<MAC_LEN>().copied())
        .collect()
}

// ------------------------------------------------------------------------------ meta

/// The three `meta` rows checked before the KEK (`storage.py:1607-1622`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaHeader {
    pub format_version: u8,
    pub kek_salt: [u8; argon2id::SALT_LEN],
    pub meta_mac: [u8; MAC_LEN],
}

/// Steps 3-5: reads `meta`, checks the form and the version (`storage.py:1607-1622`).
pub fn check_meta(conn: &Connection) -> Result<MetaHeader, StoreError> {
    let rows = query(
        conn,
        "SELECT name, value FROM meta",
        &[],
        METADATA_CANNOT_BE_READ,
    )?;
    // dict(...): the last row with a name wins (names are the primary key anyway); a name that is
    // not TEXT is not a str key and does not match.
    let get = |name: &str| {
        rows.iter()
            .rev()
            .find(|r| r[0].text() == Some(name))
            .map(|r| &r[1])
    };
    let version = get("format_version").and_then(Val::blob::<1>);
    let salt = get("kek_salt").and_then(Val::blob::<{ argon2id::SALT_LEN }>);
    let mac = get("meta_mac").and_then(Val::blob::<MAC_LEN>);
    let (Some(version), Some(salt), Some(mac)) = (version, salt, mac) else {
        return Err(StoreError::Corrupted(METADATA_INVALID_FORM));
    };
    let v = version[0];
    if (1..FORMAT_VERSION).contains(&v) {
        return Err(StoreError::VersionChanged);
    }
    if v != FORMAT_VERSION {
        return Err(StoreError::Corrupted(METADATA_UNKNOWN_VERSION));
    }
    Ok(MetaHeader {
        format_version: v,
        kek_salt: *salt,
        meta_mac: *mac,
    })
}

/// Step 6: `meta_mac` (`storage.py:1627-1628`).
pub fn verify_meta_mac(header: &MetaHeader, key: &MetaMacKey) -> Result<(), StoreError> {
    let expected = mac::meta_mac(key, &header.kek_salt, header.format_version);
    if mac::mac_eq(&header.meta_mac, &expected) {
        Ok(())
    } else {
        Err(StoreError::WrongPassword)
    }
}

// --------------------------------------------------------------------------- prekeys

/// `KeyStore._prekey_row_ok` (`storage.py:1688-1715`). Columns: contact_id, key_id, status,
/// row_mac, deprecated_at_ms, ver, used_at_ms.
pub(crate) fn prekey_row_ok(key: &StatusMacKey, r: &[Val]) -> bool {
    let (Some(contact), Some(key_id)) = (r[0].blob::<CONTACT_ID_LEN>(), r[1].blob::<KEY_ID_LEN>())
    else {
        return false;
    };
    let status = match r[2].text() {
        Some("ACTIVE") => PrekeyStatus::Active,
        Some("DEPRECATED") => PrekeyStatus::Deprecated,
        Some("USED") => PrekeyStatus::Used,
        _ => return false,
    };
    let (Some(dep), Some(used), Some(ver)) =
        (r[4].opt_sql_int(0), r[6].opt_sql_int(0), r[5].sql_int(1))
    else {
        return false;
    };
    if (status == PrekeyStatus::Used) != used.is_some() {
        return false;
    }
    match mac::prekey_row_mac(key, contact, key_id, status, dep, ver, used) {
        Ok(expected) => stored_mac_eq(Some(&r[3]), &expected),
        Err(_) => false,
    }
}

/// Step 7: `KeyStore._verify_rows` + `_verify_state` (`storage.py:1677-1743`).
pub fn verify_prekeys(conn: &Connection, key: &StatusMacKey) -> Result<(), StoreError> {
    let rows = query(
        conn,
        "SELECT contact_id, key_id, status, row_mac, deprecated_at_ms, ver, used_at_ms \
         FROM prekeys ORDER BY contact_id, key_id",
        &[],
        PREKEYS_CANNOT_BE_READ,
    )?;
    let bad = rows.iter().filter(|r| !prekey_row_ok(key, r)).count();
    if bad > 0 {
        return Err(row_mac_error(
            TABLE_PREKEYS,
            format!("row MAC does not match (rows: {bad})"),
        ));
    }
    let stored = meta_value(conn, META_PREKEYS_STATE)?;
    let current = mac::prekeys_state_mac(key, &row_macs(&rows, 3));
    if !stored_mac_eq(stored.as_ref(), &current) {
        return Err(row_mac_error(
            TABLE_PREKEYS,
            "state MAC of the prekey table does not match",
        ));
    }
    Ok(())
}

// ------------------------------------------------------------------------ alice_pool

/// `KeyStore._alice_row_ok` (`storage.py:2098-2112`). Columns: contact_id, key_id, status, ver,
/// received_at_ms, deprecated_at_ms, row_mac.
pub(crate) fn alice_row_ok(key: &StatusMacKey, r: &[Val]) -> bool {
    let (Some(contact), Some(key_id)) = (r[0].blob::<CONTACT_ID_LEN>(), r[1].blob::<KEY_ID_LEN>())
    else {
        return false;
    };
    let status = match r[2].text() {
        Some("AVAILABLE") => AlicePoolStatus::Available,
        Some("USED") => AlicePoolStatus::Used,
        Some("DEPRECATED") => AlicePoolStatus::Deprecated,
        _ => return false,
    };
    let (Some(ver), Some(received), Some(dep)) =
        (r[3].sql_int(1), r[4].sql_int(0), r[5].opt_sql_int(0))
    else {
        return false;
    };
    // "DEPRECATED ⇔ deprecated_at_ms" is checked by `alice_pool_row_mac` (Err → bad row).
    match mac::alice_pool_row_mac(key, contact, key_id, status, ver, received, dep) {
        Ok(expected) => stored_mac_eq(Some(&r[6]), &expected),
        Err(_) => false,
    }
}

/// Step 8: `KeyStore._alice_verify_rows` + `_alice_verify_state` (`storage.py:2141-2177`).
/// No table — the pool is empty (its absence is refused later by the layout check).
pub fn verify_alice_pool(conn: &Connection, key: &StatusMacKey) -> Result<(), StoreError> {
    let rows = if table_exists(conn, "alice_pool")? {
        query(
            conn,
            "SELECT contact_id, key_id, status, ver, received_at_ms, deprecated_at_ms, row_mac \
             FROM alice_pool ORDER BY contact_id, key_id",
            &[],
            ALICE_CANNOT_BE_READ,
        )?
    } else {
        Vec::new()
    };
    let bad = rows.iter().filter(|r| !alice_row_ok(key, r)).count();
    if bad > 0 {
        return Err(row_mac_error(
            TABLE_ALICE_POOL,
            format!("MAC of an Alice's pool row does not match (rows: {bad})"),
        ));
    }
    let stored = meta_value(conn, META_ALICE_STATE)?;
    let current = mac::alice_pool_state_mac(key, &row_macs(&rows, 6));
    if !stored_mac_eq(stored.as_ref(), &current) {
        return Err(row_mac_error(
            TABLE_ALICE_POOL,
            "state MAC of Alice's pool table does not match",
        ));
    }
    Ok(())
}

// ------------------------------------------------------------------------ epoch_keys

/// `KeyStore._epoch_row_ok` (`storage.py:2544-2552`). Columns: contact_id, epoch_id,
/// last_msg_index, last_active_ms, created_at_ms, ver, nonce, ciphertext, row_mac.
pub(crate) fn epoch_row_ok(key: &StatusMacKey, r: &[Val]) -> bool {
    let (Some(contact), Some(epoch_id), Some(nonce), Some(ct)) = (
        r[0].blob::<CONTACT_ID_LEN>(),
        r[1].blob::<EPOCH_ID_LEN>(),
        r[6].blob::<NONCE_LEN>(),
        r[7].blob::<EPOCH_CK_BLOB_LEN>(),
    ) else {
        return false;
    };
    let (Some(last), Some(active), Some(created), Some(ver)) =
        (r[2].int(), r[3].int(), r[4].int(), r[5].int())
    else {
        return false;
    };
    // The ranges (0..50, >= 0, >= 1) are checked by `epoch_row_mac` (Err → bad row).
    match mac::epoch_row_mac(
        key, contact, epoch_id, last, active, created, ver, nonce, ct,
    ) {
        Ok(expected) => stored_mac_eq(Some(&r[8]), &expected),
        Err(_) => false,
    }
}

/// Step 9: `KeyStore._epoch_verify_rows` + `_epoch_verify_state` (`storage.py:2570-2606`).
pub fn verify_epoch_keys(conn: &Connection, key: &StatusMacKey) -> Result<(), StoreError> {
    let rows = if table_exists(conn, "epoch_keys")? {
        query(
            conn,
            "SELECT contact_id, epoch_id, last_msg_index, last_active_ms, created_at_ms, ver, \
             nonce, ciphertext, row_mac FROM epoch_keys ORDER BY contact_id, epoch_id",
            &[],
            EPOCH_CANNOT_BE_READ,
        )?
    } else {
        Vec::new()
    };
    let bad = rows.iter().filter(|r| !epoch_row_ok(key, r)).count();
    if bad > 0 {
        return Err(row_mac_error(
            TABLE_EPOCH_KEYS,
            format!("row_mac epoch_keys does not match (rows: {bad})"),
        ));
    }
    let stored = meta_value(conn, META_EPOCH_STATE)?;
    let current = mac::epoch_keys_state_mac(key, &row_macs(&rows, 8));
    if !stored_mac_eq(stored.as_ref(), &current) {
        return Err(row_mac_error(
            TABLE_EPOCH_KEYS,
            "state MAC of the epoch table does not match",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------- pending_hard_reset

/// `KeyStore._phr_row_ok` (`storage.py:1917-1929`). Columns: ik_a, nonce_a, created_at_ms,
/// received_at_ms, expires_at_ms, request, ver, row_mac.
fn phr_row_ok(key: &IntegrityMacKey, r: &[Val]) -> bool {
    let (Some(ik_a), Some(nonce_a), Some(request)) = (
        r[0].blob::<CONTACT_ID_LEN>(),
        r[1].blob::<PHR_NONCE_A_LEN>(),
        r[5].any_blob(),
    ) else {
        return false;
    };
    // I64: any SQLite INTEGER.
    let (Some(created), Some(received), Some(expires), Some(ver)) =
        (r[2].int(), r[3].int(), r[4].int(), r[6].sql_int(1))
    else {
        return false;
    };
    if !PHR_REQUEST_LENS.contains(&request.len()) {
        return false;
    }
    match mac::pending_hard_reset_row_mac(
        key, ver, ik_a, nonce_a, created, received, expires, request,
    ) {
        Ok(expected) => stored_mac_eq(Some(&r[7]), &expected),
        Err(_) => false,
    }
}

/// Step 10: `KeyStore._phr_verify` (`storage.py:1932-1954`), key INTEGRITY_MAC_KEY.
pub fn verify_pending_hard_reset(
    conn: &Connection,
    key: &IntegrityMacKey,
) -> Result<(), StoreError> {
    pending_hard_reset_verified_rows(conn, key, true).map(|_| ())
}

/// Task 225b: `KeyStore._phr_verify` (`storage.py:1932-1954`) with `check_state`, returning the
/// rows (the eight columns as in the file; each has passed `_phr_row_ok`). `check_state = false`
/// — inside a transaction where the table has already changed (`_phr_state_pending`).
pub(crate) fn pending_hard_reset_verified_rows(
    conn: &Connection,
    key: &IntegrityMacKey,
    check_state: bool,
) -> Result<Vec<Vec<Val>>, StoreError> {
    let rows = if table_exists(conn, "pending_hard_reset")? {
        query(
            conn,
            "SELECT ik_a, nonce_a, created_at_ms, received_at_ms, expires_at_ms, request, \
             ver, row_mac FROM pending_hard_reset",
            &[],
            PHR_CANNOT_BE_READ,
        )?
    } else {
        Vec::new()
    };
    let bad = rows.iter().filter(|r| !phr_row_ok(key, r)).count();
    if bad > 0 {
        return Err(row_mac_error(
            TABLE_PENDING_HARD_RESET,
            format!("pending_hard_reset row MAC does not match (rows: {bad})"),
        ));
    }
    if !check_state {
        return Ok(rows);
    }
    let stored = meta_value(conn, META_PHR_STATE)?;
    let pairs: Vec<([u8; CONTACT_ID_LEN], [u8; MAC_LEN])> = rows
        .iter()
        .filter_map(|r| Some((*r[0].blob::<CONTACT_ID_LEN>()?, *r[7].blob::<MAC_LEN>()?)))
        .collect();
    let current = mac::pending_hard_reset_state_mac(key, &pairs);
    if !stored_mac_eq(stored.as_ref(), &current) {
        return Err(row_mac_error(
            TABLE_PENDING_HARD_RESET,
            "state MAC of the pending_hard_reset table does not match",
        ));
    }
    Ok(rows)
}

// ------------------------------------------------------------------------ send_queue

/// `KeyStore._sq_row_ok` (`storage.py:3128-3143`). Columns: contact_id, msg_id, status,
/// created_at_ms, payload, ver, row_mac.
pub(crate) fn sq_row_ok(key: &StatusMacKey, r: &[Val]) -> bool {
    let (Some(contact), Some(msg_id)) = (r[0].blob::<CONTACT_ID_LEN>(), r[1].blob::<MSG_ID_LEN>())
    else {
        return false;
    };
    let status = match r[2].text() {
        Some("WAITING_KEYS") => SendQueueStatus::WaitingKeys,
        Some("EXPIRED") => SendQueueStatus::Expired,
        _ => return false,
    };
    let (Some(created), Some(ver)) = (r[3].sql_int(0), r[5].sql_int(1)) else {
        return false;
    };
    let payload = match &r[4] {
        Val::Null => None,
        Val::Blob(p) if p.len() >= SQ_BLOB_MIN_LEN => Some(p.as_slice()),
        _ => return false,
    };
    // "WAITING_KEYS ⇔ payload" is checked by `send_queue_row_mac` (Err → bad row).
    match mac::send_queue_row_mac(key, contact, msg_id, status, created, ver, payload) {
        Ok(expected) => stored_mac_eq(Some(&r[6]), &expected),
        Err(_) => false,
    }
}

/// Step 11: `KeyStore._sq_verify_rows` + `_sq_verify_state` (`storage.py:3146-3198`).
/// No `meta` row — `state MAC of the send queue is missing` (unlike the tables above).
pub fn verify_send_queue(conn: &Connection, key: &StatusMacKey) -> Result<(), StoreError> {
    let rows = if table_exists(conn, "send_queue")? {
        query(
            conn,
            "SELECT contact_id, msg_id, status, created_at_ms, payload, ver, row_mac \
             FROM send_queue ORDER BY contact_id, msg_id",
            &[],
            SQ_CANNOT_BE_READ,
        )?
    } else {
        Vec::new()
    };
    let bad = rows.iter().filter(|r| !sq_row_ok(key, r)).count();
    if bad > 0 {
        return Err(row_mac_error(
            TABLE_SEND_QUEUE,
            format!("send queue row MAC does not match (rows: {bad})"),
        ));
    }
    let Some(stored) = meta_value(conn, META_SQ_STATE)? else {
        return Err(row_mac_error(
            TABLE_SEND_QUEUE,
            "state MAC of the send queue is missing",
        ));
    };
    let current = mac::send_queue_state_mac(key, &row_macs(&rows, 6));
    if !stored_mac_eq(Some(&stored), &current) {
        return Err(row_mac_error(
            TABLE_SEND_QUEUE,
            "state MAC of the send queue does not match",
        ));
    }
    Ok(())
}

// -------------------------------------------------------------------------- contacts

/// `KeyStore._ct_row_ok` (`storage.py:3474-3485`). Columns: ik, onion_index, onion_address,
/// display_name, added_at_ms, ver, row_mac.
pub(crate) fn ct_row_ok(key: &StatusMacKey, r: &[Val]) -> bool {
    let (Some(ik), Some(index), Some(onion), Some(name)) = (
        r[0].blob::<CONTACT_ID_LEN>(),
        r[1].blob::<CONTACT_INDEX_LEN>(),
        r[2].blob::<CONTACT_ONION_CT_LEN>(),
        r[3].any_blob(),
    ) else {
        return false;
    };
    if !(CONTACT_NAME_CT_MIN..=CONTACT_NAME_CT_MAX).contains(&name.len()) {
        return false;
    }
    let (Some(added), Some(ver)) = (r[4].sql_int(0), r[5].sql_int(1)) else {
        return false;
    };
    match mac::contacts_row_mac(key, ik, index, onion, name, added, ver) {
        Ok(expected) => stored_mac_eq(Some(&r[6]), &expected),
        Err(_) => false,
    }
}

/// The row of `address_book_has` (`storage.py:3709-3711`).
pub(crate) const CT_SELECT_BY_IK: &str = "SELECT ik, onion_index, onion_address, display_name, added_at_ms, ver, row_mac \
     FROM contacts WHERE ik = ?";
/// The row of `address_book_get_by_onion` (`storage.py:3731-3733`).
pub(crate) const CT_SELECT_BY_INDEX: &str = "SELECT ik, onion_index, onion_address, display_name, added_at_ms, ver, row_mac \
     FROM contacts WHERE onion_index = ?";

/// `address_book_has` (`storage.py:3712-3717`) over the row read by [`CT_SELECT_BY_IK`]: no
/// row — not present, no event; the row passes `_ct_row_ok` — present; otherwise not present and
/// one event (`_log.warning(STORE_INTEGRITY_FAILED)`, `storage.py:3716`), table `contacts`.
pub(crate) fn ct_has_row(key: &StatusMacKey, row: Option<&[Val]>) -> AddressBookHas {
    match row {
        None => AddressBookHas {
            present: false,
            events: Vec::new(),
        },
        Some(r) if ct_row_ok(key, r) => AddressBookHas {
            present: true,
            events: Vec::new(),
        },
        Some(_) => AddressBookHas {
            present: false,
            events: vec![IntegrityEvent::row_rejected(TABLE_CONTACTS)],
        },
    }
}

/// `address_book_get_by_onion` (`storage.py:3734-3749`) over the row read by
/// [`CT_SELECT_BY_INDEX`] for the canonical `onion_address`.
pub(crate) fn ct_by_onion_row(
    key: &StatusMacKey,
    field_key: &Key32,
    onion_address: &str,
    row: Option<&[Val]>,
) -> Result<Option<Contact>, StoreError> {
    let Some(r) = row else {
        return Ok(None);
    };
    let bad = || row_mac_error(TABLE_CONTACTS, "address book row MAC does not match");
    if !ct_row_ok(key, r) {
        return Err(bad());
    }
    let contact = ReadOnlyStore::ct_contact(field_key, r)?;
    // hmac.compare_digest(onion.encode("ascii"), onion_address.encode("ascii")): the index
    // matched, the decrypted address must too.
    let (a, b) = (contact.onion_address.as_bytes(), onion_address.as_bytes());
    let same = a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0;
    if !same {
        return Err(bad());
    }
    Ok(Some(contact))
}

/// `KeyStore._ct_format` (`storage.py:3457-3471`): `None` — no table; 2 — `onion_index`
/// present; 1 — `onion_address` without `onion_index`; 0 — anything else.
fn contacts_format(conn: &Connection) -> Result<Option<u8>, StoreError> {
    if !table_exists(conn, "contacts")? {
        return Ok(None);
    }
    let cols =
        column_names(conn, "contacts").map_err(|_| StoreError::Corrupted(SCHEMA_CANNOT_BE_READ))?;
    let has = |c: &str| cols.iter().any(|n| n == c);
    Ok(Some(if has("onion_index") {
        2
    } else if has("onion_address") {
        1
    } else {
        0
    }))
}

/// `KeyStore._ct_verify_state` (`storage.py:3540-3556`) with `_ct_current_state_mac`
/// (`:3524-3538`): the `meta` row first (absent — `state MAC of the address book is missing`),
/// then the state MAC over the `row_mac` of the rows as they are in the file, `ORDER BY ik` (no
/// table — no rows). A `row_mac` that is not a 32-byte BLOB — `address book row_mac: invalid
/// form`; a mismatch — `state MAC of the address book does not match`.
fn contacts_verify_state(conn: &Connection, key: &StatusMacKey) -> Result<(), StoreError> {
    let Some(stored) = meta_value(conn, META_CT_STATE)? else {
        return Err(row_mac_error(
            TABLE_CONTACTS,
            "state MAC of the address book is missing",
        ));
    };
    let mut macs = Vec::new();
    if table_exists(conn, "contacts")? {
        let rows = query(
            conn,
            "SELECT row_mac FROM contacts ORDER BY ik",
            &[],
            CT_CANNOT_BE_READ,
        )?;
        for r in &rows {
            match r[0].blob::<MAC_LEN>() {
                Some(m) => macs.push(*m),
                None => {
                    return Err(row_mac_error(
                        TABLE_CONTACTS,
                        "address book row_mac: invalid form",
                    ));
                }
            }
        }
    }
    let current = mac::contacts_state_mac(key, &macs);
    if !stored_mac_eq(Some(&stored), &current) {
        return Err(row_mac_error(
            TABLE_CONTACTS,
            "state MAC of the address book does not match",
        ));
    }
    Ok(())
}

/// `KeyStore._alice_verify_state` (`storage.py:2140-2153`) with `_alice_current_state_mac`
/// (`:2125-2138`): the `meta` row (absent — the same as a mismatch), then the state MAC over the
/// `row_mac` of the rows, `ORDER BY contact_id, key_id` (no table — the pool is empty). A
/// `row_mac` that is not a 32-byte BLOB — `Alice's pool row_mac: invalid form`; a mismatch —
/// `state MAC of Alice's pool table does not match`.
fn alice_verify_state(conn: &Connection, key: &StatusMacKey) -> Result<(), StoreError> {
    let stored = meta_value(conn, META_ALICE_STATE)?;
    let mut macs = Vec::new();
    if table_exists(conn, "alice_pool")? {
        let rows = query(
            conn,
            "SELECT row_mac FROM alice_pool ORDER BY contact_id, key_id",
            &[],
            ALICE_CANNOT_BE_READ,
        )?;
        for r in &rows {
            match r[0].blob::<MAC_LEN>() {
                Some(m) => macs.push(*m),
                None => {
                    return Err(row_mac_error(
                        TABLE_ALICE_POOL,
                        "Alice's pool row_mac: invalid form",
                    ));
                }
            }
        }
    }
    let current = mac::alice_pool_state_mac(key, &macs);
    if !stored_mac_eq(stored.as_ref(), &current) {
        return Err(row_mac_error(
            TABLE_ALICE_POOL,
            "state MAC of Alice's pool table does not match",
        ));
    }
    Ok(())
}

/// Step 12: `KeyStore._ct_verify_rows` (`storage.py:3498-3522`): the table version, then the
/// state MAC over the row MACs as they are in the file, then the rows. A bad row (form or row MAC)
/// does not refuse the opening: Python writes one `STORE_INTEGRITY_FAILED` per row
/// (`storage.py:3520-3522`) and skips the row when reading. Returns one [`IntegrityEvent`] per
/// such row, in the order of the rows (`ORDER BY ik`).
pub fn verify_contacts(
    conn: &Connection,
    key: &StatusMacKey,
) -> Result<Vec<IntegrityEvent>, StoreError> {
    if !matches!(contacts_format(conn)?, None | Some(2)) {
        return Err(StoreError::Corrupted(CONTACTS_UNSUPPORTED));
    }
    contacts_verify_state(conn, key)?;
    if !table_exists(conn, "contacts")? {
        return Ok(Vec::new());
    }
    let rows = query(
        conn,
        "SELECT ik, onion_index, onion_address, display_name, added_at_ms, ver, row_mac \
         FROM contacts ORDER BY ik",
        &[],
        CT_CANNOT_BE_READ,
    )?;
    Ok(rows
        .iter()
        .filter(|r| !ct_row_ok(key, r))
        .map(|_| IntegrityEvent::row_rejected(TABLE_CONTACTS))
        .collect())
}

// -------------------------------------------------------------------- messages, layout

/// An in-memory database with the given DDL (`storage._protocol_a_layout` does the same).
fn reference_db(scripts: &[&str]) -> Result<Connection, StoreError> {
    let mem = Connection::open_in_memory()?;
    for s in scripts {
        mem.execute_batch(s)?;
    }
    Ok(mem)
}

/// The table names of a database (`type = 'table'`), sorted.
fn table_names(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    let rows = query_all(
        conn,
        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
        &[],
    )?;
    Ok(rows
        .into_iter()
        .filter_map(|r| match r.into_iter().next() {
            Some(Val::Text(s)) => Some(s),
            _ => None,
        })
        .collect())
}

/// Step 13: `KeyStore._msg_verify_format` (`storage.py:3800-3819`): the table `messages` has all
/// the columns of `PROTOCOL_A_SCHEMA` (extra columns allowed); no table or a column missing —
/// refused.
pub fn verify_messages_format(conn: &Connection) -> Result<(), StoreError> {
    let reference = reference_db(&[schema::PROTOCOL_A_SCHEMA])?;
    let expected = column_names(&reference, "messages")?;
    if !table_exists(conn, "messages")? {
        return Err(StoreError::Corrupted(MESSAGES_UNSUPPORTED));
    }
    let cols =
        column_names(conn, "messages").map_err(|_| StoreError::Corrupted(SCHEMA_CANNOT_BE_READ))?;
    if expected.iter().all(|c| cols.contains(c)) {
        Ok(())
    } else {
        Err(StoreError::Corrupted(MESSAGES_UNSUPPORTED))
    }
}

/// Step 14: `KeyStore._protocol_a_verify_layout` (`storage.py:1660-1674`): every table of
/// `PROTOCOL_A_SCHEMA` (sorted by name) exists and has all its columns; extra columns are
/// allowed, as in Python. The Python text is constant; `detail` names the table / column.
pub fn verify_protocol_layout(conn: &Connection) -> Result<(), StoreError> {
    let reference = reference_db(&[schema::PROTOCOL_A_SCHEMA])?;
    let schema_err = |_| StoreError::Corrupted(SCHEMA_CANNOT_BE_READ);
    let present = table_names(conn).map_err(schema_err)?;
    for name in table_names(&reference)? {
        if !present.contains(&name) {
            return Err(StoreError::Layout {
                text: PROTOCOL_TABLE_MISSING,
                detail: format!("table `{name}`"),
            });
        }
        let cols = column_names(conn, &name).map_err(schema_err)?;
        for c in column_names(&reference, &name)? {
            if !cols.contains(&c) {
                return Err(StoreError::Layout {
                    text: PROTOCOL_COLUMN_MISSING,
                    detail: format!("table `{name}`, column `{c}`"),
                });
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------- opening

/// A `keys.sqlite` v2 opened read-only, after all the checks of [`open_read_only`].
pub struct ReadOnlyStore {
    pub(crate) conn: Connection,
    /// The KEK: for the node seed blob ([`ReadOnlyStore::node_seeds`], task 213) and the task 296
    /// rows of `meta` ([`crate::restored`]); erased on drop (`Key32`).
    pub(crate) kek: Key32,
    /// The events of the opening (module docs, "Events"); fixed after the opening.
    events: Vec<IntegrityEvent>,
}

impl std::fmt::Debug for ReadOnlyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadOnlyStore")
            .field("events", &self.events)
            .finish_non_exhaustive()
    }
}

impl ReadOnlyStore {
    /// The integrity events of the opening, in the order Python writes them: one per `contacts`
    /// row whose form or row MAC did not pass (step 12, `storage.py:3520-3522`), in `ORDER BY ik`.
    /// Empty for a clean file. Reading the list does not clear it; recording each event is the
    /// caller's (Python: logger `myrtana.protocol`, WARNING, only the code
    /// `STORE_INTEGRITY_FAILED`).
    pub fn events(&self) -> &[IntegrityEvent] {
        &self.events
    }

    /// The number of `contacts` rows whose form or row MAC did not pass at opening (step 12):
    /// the events of [`events`](Self::events) with the table `contacts`. Python skips these rows
    /// when reading.
    pub fn contacts_rejected_rows(&self) -> usize {
        self.events
            .iter()
            .filter(|e| e.table == TABLE_CONTACTS)
            .count()
    }

    /// Only for the tests: the read-only connection. Not a public API.
    #[doc(hidden)]
    pub fn __connection(&self) -> &Connection {
        &self.conn
    }
}

pub(crate) enum KekSource<'a> {
    Password(&'a str),
    Kek(Key32),
}

/// Opens `path` read-only and runs the checks of `KeyStore.open` in its order (module docs).
///
/// `password` is normalized first (`password: empty` before the file is touched); the KEK is
/// Argon2id(NFC(password), `meta.kek_salt`) (`myrtana_crypto::argon2id::derive_kek`), computed
/// only after the form and version of `meta` passed. The file is opened with
/// `SQLITE_OPEN_READ_ONLY` (no `SQLITE_OPEN_CREATE`): a missing file is
/// [`StoreError::NotFound`] and is not created. Busy timeout 5 s, as Python's `sqlite3.connect`.
pub fn open_read_only(path: &Path, password: &str) -> Result<ReadOnlyStore, StoreError> {
    open_inner(path, KekSource::Password(password))
}

/// Only for the tests (Argon2id is slow in a debug build): [`open_read_only`] with a KEK given
/// instead of the password. Steps 1 and the Argon2id of step 6 are skipped; everything else is
/// the same. Not a public API.
#[doc(hidden)]
pub fn __open_read_only_with_kek(path: &Path, kek: Key32) -> Result<ReadOnlyStore, StoreError> {
    open_inner(path, KekSource::Kek(kek))
}

fn open_inner(path: &Path, source: KekSource<'_>) -> Result<ReadOnlyStore, StoreError> {
    // 1. `normalize_password` (storage.py:1601), before the file.
    if let KekSource::Password(p) = &source {
        argon2id::normalize_password(p).map_err(StoreError::Crypto)?;
    }
    // 2. `os.path.isfile` (follows links; a directory or an error is "not found").
    if !path.is_file() {
        return Err(StoreError::NotFound);
    }
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_secs(5))?;
    // One snapshot for all the checks; no lock is taken until the first SELECT.
    conn.execute_batch("BEGIN DEFERRED")?;
    let checked = check_all(&conn, source)?;
    conn.execute_batch("COMMIT")?;
    let (kek, events) = checked;
    Ok(ReadOnlyStore { conn, kek, events })
}

/// Steps 3-14 on an open connection. On error the connection is dropped by the caller (closed,
/// the read transaction ends) and the KEK is erased (drop of `Key32`).
pub(crate) fn check_all(
    conn: &Connection,
    source: KekSource<'_>,
) -> Result<(Key32, Vec<IntegrityEvent>), StoreError> {
    let header = check_meta(conn)?;
    let kek = match source {
        KekSource::Password(p) => {
            argon2id::derive_kek(p, &header.kek_salt).map_err(StoreError::Crypto)?
        }
        KekSource::Kek(k) => k,
    };
    let status = StatusMacKey::derive(&kek);
    verify_meta_mac(&header, &MetaMacKey::derive(&kek))?;
    verify_prekeys(conn, &status)?;
    verify_alice_pool(conn, &status)?;
    verify_epoch_keys(conn, &status)?;
    verify_pending_hard_reset(conn, &IntegrityMacKey::derive(&kek))?;
    verify_send_queue(conn, &status)?;
    let events = verify_contacts(conn, &status)?;
    // Python has logged the events of step 12 before a refusal at steps 13-14: they go with the
    // error (task 210). An earlier refusal, including the one of step 12, has none.
    if let Err(e) = verify_messages_format(conn).and_then(|()| verify_protocol_layout(conn)) {
        return Err(e.with_events(events));
    }
    Ok((kek, events))
}

// ------------------------------------------------ tables 5-12 and node seeds (task 213)

/// `storage.node_seed_blob_decode` (format 2, revision `b5dd3b98`, `crypto\v2\storage.py` in
/// `myrtana_pub`): the length of the blob, nonce (12) ‖ ciphertext (2 × 32) ‖ tag (16).
const SEED_BLOB_LEN: usize = NONCE_LEN + 2 * 32 + 16;
/// `StorageError` texts of the node seed blob (format 2, `storage.py:1442`, `:1448`), verbatim.
/// Corrected in task 217 (the texts were taken from the format 1 copy in `Myrtana`).
const NODE_SEED_LENGTH: &str = "node seeds blob: invalid length";
const NODE_SEED_DECRYPT: &str = "node seeds blob cannot be decrypted";

/// A `pending_requests` row (`KeyStore.pending_get`, `storage.py:2990-2997`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRequest {
    pub nonce_a: [u8; PHR_NONCE_A_LEN],
    pub kind: i64,
    pub peer_ik: Option<[u8; CONTACT_ID_LEN]>,
    pub opened_at_ms: i64,
    pub expires_at_ms: i64,
}

/// An `outbound_pending` row (`KeyStore.outbound_get`, `storage.py:3013-3016`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundPending {
    pub msg_id: [u8; MSG_ID_LEN],
    pub peer_ik: [u8; CONTACT_ID_LEN],
    pub created_at_ms: i64,
    pub status: String,
}

/// A value of a column that the table's `CHECK`s and types do not allow: the layout does not
/// match the format (Python's `_layout_guard` text, as for the other reads).
fn unexpected_value() -> StoreError {
    StoreError::Corrupted(LAYOUT_MISMATCH)
}

/// The reads of the tables without a MAC (5-12) and of the node seeds, read-only (task 213).
///
/// The tables 5-12 have no row MAC and no state MAC (docs 1.3): the reads check nothing but the
/// layout, as Python. Each method is the `storage.py` method named in its doc, with the same SQL
/// (the same `WHERE`) and the same result shape. A SQLite error is mapped as `_layout_guard` maps
/// it ([`crate::write::layout_guard`]). The reads run on the connection of the opening (no
/// transaction of their own).
impl ReadOnlyStore {
    /// The first row of `sql`, or `None`.
    fn first_row(&self, sql: &str, params: &[&dyn ToSql]) -> Result<Option<Vec<Val>>, StoreError> {
        let rows = query_all(&self.conn, sql, params).map_err(crate::write::layout_guard)?;
        Ok(rows.into_iter().next())
    }

    /// The first column of the first row as an INTEGER: `None` for no row or for NULL.
    fn opt_int(&self, sql: &str, params: &[&dyn ToSql]) -> Result<Option<i64>, StoreError> {
        match self.first_row(sql, params)? {
            None => Ok(None),
            Some(row) => match row.first() {
                None | Some(Val::Null) => Ok(None),
                Some(v) => v.int().map(Some).ok_or_else(unexpected_value),
            },
        }
    }

    /// `KeyStore.time_floor_get` (`storage.py:2891-2900`): the floor of `contact_id`, or the
    /// maximum over all contacts for `None`; 0 when there is no row.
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

    /// `KeyStore.err_throttle_get` (`storage.py:2903-2906`): `last_sent_ms` of the last ERR_* to
    /// `ik`, or `None`.
    pub fn err_throttle_get(&self, ik: &[u8; CONTACT_ID_LEN]) -> Result<Option<i64>, StoreError> {
        self.opt_int(
            "SELECT last_sent_ms FROM err_throttle WHERE ik = ?",
            &[&ik.as_slice()],
        )
    }

    /// `KeyStore.bob_cooldown_get` (`storage.py:2915-2919`): `started_at_ms` of the REQ_BUNDLE
    /// cooldown of `ik_a`, or `None`.
    pub fn bob_cooldown_get(&self, ik_a: &[u8; CONTACT_ID_LEN]) -> Result<Option<i64>, StoreError> {
        self.opt_int(
            "SELECT started_at_ms FROM bob_cooldown WHERE ik_a = ?",
            &[&ik_a.as_slice()],
        )
    }

    /// `KeyStore.nonce_cache_seen` (`storage.py:2939-2944`): whether `(ik_a, nonce_a)` is in the
    /// cache.
    pub fn nonce_cache_seen(
        &self,
        ik_a: &[u8; CONTACT_ID_LEN],
        nonce_a: &[u8; PHR_NONCE_A_LEN],
    ) -> Result<bool, StoreError> {
        let row = self.first_row(
            "SELECT 1 FROM nonce_cache WHERE ik_a = ? AND nonce_a = ?",
            &[&ik_a.as_slice(), &nonce_a.as_slice()],
        )?;
        Ok(row.is_some())
    }

    /// `KeyStore.rejected_expires` (`storage.py:2956-2963`): `expires_at_ms` of the tombstone
    /// `(ik_a, nonce_a)`, or `None`.
    pub fn rejected_expires(
        &self,
        ik_a: &[u8; CONTACT_ID_LEN],
        nonce_a: &[u8; PHR_NONCE_A_LEN],
    ) -> Result<Option<i64>, StoreError> {
        self.opt_int(
            "SELECT expires_at_ms FROM rejected_contacts WHERE ik_a = ? AND nonce_a = ?",
            &[&ik_a.as_slice(), &nonce_a.as_slice()],
        )
    }

    /// `KeyStore.msg_id_ttl_base` (`storage.py:2965-2972`): `ttl_base_ms` of the `msg_id` cache
    /// entry `(ik_s, msg_id)`, or `None`.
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

    /// `KeyStore.pending_get` (`storage.py:2990-2997`): the `pending_requests` row of `nonce_a`,
    /// or `None`.
    pub fn pending_get(
        &self,
        nonce_a: &[u8; PHR_NONCE_A_LEN],
    ) -> Result<Option<PendingRequest>, StoreError> {
        let Some(row) = self.first_row(
            "SELECT nonce_a, kind, peer_ik, opened_at_ms, expires_at_ms \
             FROM pending_requests WHERE nonce_a = ?",
            &[&nonce_a.as_slice()],
        )?
        else {
            return Ok(None);
        };
        let [n, kind, peer, opened, expires] = row.as_slice() else {
            return Err(unexpected_value());
        };
        Ok(Some(PendingRequest {
            nonce_a: *n.blob::<PHR_NONCE_A_LEN>().ok_or_else(unexpected_value)?,
            kind: kind.int().ok_or_else(unexpected_value)?,
            peer_ik: match peer {
                Val::Null => None,
                v => Some(*v.blob::<CONTACT_ID_LEN>().ok_or_else(unexpected_value)?),
            },
            opened_at_ms: opened.int().ok_or_else(unexpected_value)?,
            expires_at_ms: expires.int().ok_or_else(unexpected_value)?,
        }))
    }

    /// `KeyStore.outbound_get` (`storage.py:3013-3016`): the `outbound_pending` row of `msg_id`,
    /// or `None`.
    pub fn outbound_get(
        &self,
        msg_id: &[u8; MSG_ID_LEN],
    ) -> Result<Option<OutboundPending>, StoreError> {
        let Some(row) = self.first_row(
            "SELECT msg_id, peer_ik, created_at_ms, status FROM outbound_pending WHERE msg_id = ?",
            &[&msg_id.as_slice()],
        )?
        else {
            return Ok(None);
        };
        let [m, peer, created, status] = row.as_slice() else {
            return Err(unexpected_value());
        };
        Ok(Some(OutboundPending {
            msg_id: *m.blob::<MSG_ID_LEN>().ok_or_else(unexpected_value)?,
            peer_ik: *peer.blob::<CONTACT_ID_LEN>().ok_or_else(unexpected_value)?,
            created_at_ms: created.int().ok_or_else(unexpected_value)?,
            status: status.text().ok_or_else(unexpected_value)?.to_owned(),
        }))
    }

    /// `KeyStore.node_seeds` (`storage.py:3096-3111`): the seeds `(ik_seed, onion_seed)` of the node
    /// from `meta.node_seed_blob`, or `None` when the row is absent (a file without seeds is not an
    /// error). The blob is opened with `seed_wrapper(KEK)` and [`node_seed_aad`]; a blob of another
    /// length is [`StoreError::Storage`] with the length text, a failed tag with the decryption text
    /// (Python `StorageError`, without details).
    ///
    /// Python caches the buffers in the object and returns the same ones again; here every call
    /// decrypts again and returns new buffers with the same values.
    pub fn node_seeds(&self) -> Result<Option<(Key32, Key32)>, StoreError> {
        let Some(value) = meta_value(&self.conn, META_NODE_SEED)? else {
            return Ok(None);
        };
        let blob = match value.any_blob() {
            Some(b) if b.len() == SEED_BLOB_LEN => b,
            _ => return Err(StoreError::Storage(NODE_SEED_LENGTH)),
        };
        let (nonce, ct) = blob.split_at(NONCE_LEN);
        let nonce: &[u8; NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| StoreError::Storage(NODE_SEED_LENGTH))?;
        let plain = aead::open(
            &keystore::seed_wrapper(&self.kek),
            nonce,
            &node_seed_aad(),
            ct,
        )
        .map_err(|_| StoreError::Storage(NODE_SEED_DECRYPT))?;
        match (
            Key32::from_slice(&plain[..32]),
            Key32::from_slice(&plain[32..]),
        ) {
            (Some(ik), Some(onion)) => Ok(Some((ik, onion))),
            _ => Err(StoreError::Storage(NODE_SEED_DECRYPT)),
        }
    }
}

// ------------------------------------- contacts, messages, Alice's pool (task 217v)
//
// Format 2: `myrtana_pub\crypto\v2\storage.py`, revision `b5dd3b98`. The line numbers below are
// of that file.

/// `storage.CONTACT_ONION_LEN`: 56 base32 characters + ".onion".
const CONTACT_ONION_LEN: usize = 62;
/// `storage.CONTACT_NAME_MAX`: `display_name` 1..64 code points.
const CONTACT_NAME_MAX: usize = 64;
/// `storage.MESSAGES_LIST_MAX` (`:349`): the most rows of one `messages_list`.
pub const MESSAGES_LIST_MAX: i64 = 100;

/// A contact of the address book: a `contacts` row whose form and `row_mac` passed, with the two
/// fields decrypted ([`ReadOnlyStore::address_book_list`], [`ReadOnlyStore::address_book_get`]).
///
/// `display_name` is returned as it was written: `address_book_add` / `address_book_rename`
/// write it in NFC (`_check_contact_name`, `storage.py:1144-1153`); the read does not normalize
/// again, as Python (`_ct_decrypt`, `:1487-1495`). Debug does not show the address and the name.
#[derive(Clone, PartialEq, Eq)]
pub struct Contact {
    pub ik: [u8; CONTACT_ID_LEN],
    pub onion_address: String,
    pub display_name: String,
    pub added_at_ms: i64,
    /// `contacts.ver` (Python does not return it; under `row_mac`).
    pub ver: i64,
}

impl std::fmt::Debug for Contact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Contact")
            .field("added_at_ms", &self.added_at_ms)
            .field("ver", &self.ver)
            .finish_non_exhaustive()
    }
}

/// A `messages` row without the text ([`ReadOnlyStore::messages_list`]): `(msg_id, direction,
/// status, ts_ms)` of `storage.messages_list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageInfo {
    pub msg_id: [u8; MSG_ID_LEN],
    pub direction: MessageDirection,
    pub status: MessageStatus,
    pub ts_ms: i64,
}

/// The result of a list read that skips bad rows instead of refusing: the rows in the Python
/// order and one [`IntegrityEvent`] per skipped row, in the order Python writes
/// `STORE_INTEGRITY_FAILED` to its log. This crate writes no log: recording the events is the
/// caller's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadList<T> {
    pub items: Vec<T>,
    pub events: Vec<IntegrityEvent>,
}

/// The result of `address_book_has` (`storage.py:3701-3717`): `present` is the Python return
/// value; `events` holds the `STORE_INTEGRITY_FAILED` that Python writes to its log for a damaged
/// row (`storage.py:3716`: at most one, table `contacts`). This crate writes no log: recording
/// the event is the caller's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressBookHas {
    pub present: bool,
    pub events: Vec<IntegrityEvent>,
}

/// A `WrapError` of a read as the Python exception (`RowMacError` / `ValueError`).
fn read_wrap_err(e: WrapError) -> StoreError {
    match e {
        WrapError::Open { table, text } => row_mac_error(table, text),
        WrapError::Input(e) => StoreError::InvalidInput(e.text()),
        WrapError::Seal => StoreError::Crypto(myrtana_crypto::CryptoError::AeadSeal),
    }
}

/// `KeyStore._msg_row_ok` (`storage.py:3821-3836`) over the columns msg_id, direction, status,
/// ts_ms, body, row_mac of a row of `contact_ik`: the parsed row, or `None` for a bad form or a
/// `row_mac` mismatch (a wrong direction/status pair or body length is refused by
/// `messages_row_mac`, as by `_msg_row_ok`).
fn msg_row_checked(
    key: &StatusMacKey,
    contact_ik: &[u8; CONTACT_ID_LEN],
    r: &[Val],
) -> Option<MessageInfo> {
    let msg_id = r[0].blob::<MSG_ID_LEN>()?;
    let direction = match r[1].text()? {
        "IN" => MessageDirection::In,
        "OUT" => MessageDirection::Out,
        _ => return None,
    };
    let status = match r[2].text()? {
        "RECEIVED" => MessageStatus::Received,
        "SENT" => MessageStatus::Sent,
        "DELIVERED" => MessageStatus::Delivered,
        _ => return None,
    };
    let ts_ms = r[3].sql_int(0)?;
    let body = r[4].any_blob()?;
    let stored = r[5].blob::<MAC_LEN>()?;
    let expected =
        mac::messages_row_mac(key, contact_ik, msg_id, direction, status, ts_ms, body).ok()?;
    mac::mac_eq(stored, &expected).then_some(MessageInfo {
        msg_id: *msg_id,
        direction,
        status,
        ts_ms,
    })
}

impl ReadOnlyStore {
    /// `KeyStore._ct_decrypt` (`storage.py:1487-1495`): the two fields of a row whose `row_mac`
    /// passed, then the form of the values (`_contact_onion_shape_ok` `:1101-1112`: 62 code points
    /// ending with `.onion`; `_contact_name_shape_ok` `:1130-1141`: 1..64 code points without
    /// Unicode Cc). A tag, UTF-8 or form failure — `RowMacError(table="contacts")`.
    pub(crate) fn ct_decrypt(
        field_key: &Key32,
        ik: &[u8; CONTACT_ID_LEN],
        onion_ct: &[u8],
        name_ct: &[u8],
    ) -> Result<(String, String), StoreError> {
        let onion = wrap::open_contacts_field(field_key, ik, CT_FIELD_ONION, onion_ct)
            .map_err(read_wrap_err)?;
        let name = wrap::open_contacts_field(field_key, ik, CT_FIELD_NAME, name_ct)
            .map_err(read_wrap_err)?;
        let onion_ok = onion.chars().count() == CONTACT_ONION_LEN && onion.ends_with(".onion");
        let n = name.chars().count();
        let name_ok = (1..=CONTACT_NAME_MAX).contains(&n) && !name.chars().any(char::is_control);
        if !onion_ok || !name_ok {
            return Err(row_mac_error(TABLE_CONTACTS, wrap::CT_FIELD_INVALID_FORM));
        }
        Ok((onion, name))
    }

    /// A `contacts` row (ik, onion_index, onion_address, display_name, added_at_ms, ver, row_mac)
    /// that passed [`ct_row_ok`], decrypted into a [`Contact`].
    pub(crate) fn ct_contact(field_key: &Key32, r: &[Val]) -> Result<Contact, StoreError> {
        let bad = || row_mac_error(TABLE_CONTACTS, "address book row MAC does not match");
        // The form was checked by `ct_row_ok`: the `else` branch is not reached.
        let (Some(ik), Some(onion_ct), Some(name_ct), Some(added), Some(ver)) = (
            r[0].blob::<CONTACT_ID_LEN>(),
            r[2].any_blob(),
            r[3].any_blob(),
            r[4].sql_int(0),
            r[5].sql_int(1),
        ) else {
            return Err(bad());
        };
        let (onion_address, display_name) = Self::ct_decrypt(field_key, ik, onion_ct, name_ct)?;
        Ok(Contact {
            ik: *ik,
            onion_address,
            display_name,
            added_at_ms: added,
            ver,
        })
    }

    /// `KeyStore.address_book_list` (`storage.py:3670-3698`): the contacts in ascending order of
    /// `ik`. A row whose form or `row_mac` does not pass (`_ct_row_ok`, `:3473-3485`) is skipped
    /// with one event; then the state MAC of the table (`_ct_verify_state`, `:3540-3556`) —
    /// `RowMacError(table="contacts")` on a mismatch, together with the events of the rows
    /// skipped before it ([`StoreError::events`]); then the fields are decrypted
    /// (`_ct_decrypt`), and a row that fails there is also skipped with one event. These are the
    /// rows counted at opening by [`contacts_rejected_rows`](Self::contacts_rejected_rows) plus
    /// the rows whose fields do not decrypt.
    ///
    /// The read-only store has no transaction of its own: the state MAC is always checked (Python
    /// skips it only inside `transaction()` after a write to `contacts`). Each statement runs in
    /// autocommit, as in Python.
    pub fn address_book_list(&self) -> Result<ReadList<Contact>, StoreError> {
        let status = StatusMacKey::derive(&self.kek);
        let rows = query_all(
            &self.conn,
            "SELECT ik, onion_index, onion_address, display_name, added_at_ms, ver, row_mac \
             FROM contacts ORDER BY ik",
            &[],
        )
        .map_err(crate::write::layout_guard)?;
        let mut events = Vec::new();
        let mut good = Vec::with_capacity(rows.len());
        for r in rows {
            if ct_row_ok(&status, &r) {
                good.push(r);
            } else {
                events.push(IntegrityEvent::row_rejected(TABLE_CONTACTS));
            }
        }
        if let Err(e) = contacts_verify_state(&self.conn, &status) {
            return Err(e.with_events(events));
        }
        let field_key = keystore::contacts_keys(&self.kek).field;
        let mut items = Vec::with_capacity(good.len());
        for r in &good {
            match Self::ct_contact(&field_key, r) {
                Ok(c) => items.push(c),
                Err(StoreError::RowMac { .. }) => {
                    events.push(IntegrityEvent::row_rejected(TABLE_CONTACTS));
                }
                Err(e) => return Err(e.with_events(events)),
            }
        }
        Ok(ReadList { items, events })
    }

    /// `KeyStore.address_book_get` (`storage.py:3652-3668`) with `_ct_row_checked`
    /// (`:3601-3615`): the contact `ik`. The `row_mac` of the row first — `RowMacError
    /// (table="contacts")` `address book row MAC does not match`; then the state MAC of the table
    /// (`_ct_verify_state`, the texts of [`address_book_list`](Self::address_book_list)); then the
    /// fields (`_ct_decrypt`: `address book field cannot be decrypted` / `address book field:
    /// invalid form`). No row — the state MAC is checked first (a deleted row is a state
    /// mismatch), then [`StoreError::KeyNotFound`] `address book contact not found`. Python
    /// writes no event here.
    pub fn address_book_get(&self, ik: &[u8; CONTACT_ID_LEN]) -> Result<Contact, StoreError> {
        let status = StatusMacKey::derive(&self.kek);
        let Some(r) = self.first_row(
            "SELECT ik, onion_index, onion_address, display_name, added_at_ms, ver, row_mac \
             FROM contacts WHERE ik = ?",
            &[&ik.as_slice()],
        )?
        else {
            contacts_verify_state(&self.conn, &status)?;
            return Err(StoreError::KeyNotFound("address book contact not found"));
        };
        if !ct_row_ok(&status, &r) {
            return Err(row_mac_error(
                TABLE_CONTACTS,
                "address book row MAC does not match",
            ));
        }
        contacts_verify_state(&self.conn, &status)?;
        Self::ct_contact(&keystore::contacts_keys(&self.kek).field, &r)
    }

    /// `KeyStore.address_book_has` (`storage.py:3701-3717`): one row of `ik` is read. No row —
    /// `present: false`, no event; the form or `row_mac` passes (`_ct_row_ok`) — `present: true`,
    /// no event; otherwise `present: false` and one [`IntegrityEvent`] (table `contacts`), the
    /// `STORE_INTEGRITY_FAILED` that Python writes to its log (`storage.py:3716`). The state MAC
    /// of the table is not checked, the fields are not decrypted.
    pub fn address_book_has(
        &self,
        ik: &[u8; CONTACT_ID_LEN],
    ) -> Result<AddressBookHas, StoreError> {
        let row = self.first_row(CT_SELECT_BY_IK, &[&ik.as_slice()])?;
        Ok(ct_has_row(&StatusMacKey::derive(&self.kek), row.as_deref()))
    }

    /// `KeyStore.address_book_get_by_onion` (`storage.py:3720-3749`): the contact whose blind
    /// index (`_contacts_blind_index_canonical`: HMAC-SHA256(K_blind,
    /// `"myrtana-v2-contacts-blind-onion"` ‖ ASCII(onion))) equals that of `onion_address`, or
    /// `None` (Python returns `(ik, display_name, added_at_ms)`; [`Contact`] also carries the
    /// decrypted address and `ver`). `onion_address` not canonical onion v3 —
    /// [`StoreError::InvalidInput`] `onion_address: not an onion v3 address`, before the file is
    /// read. The form or `row_mac` of the row does not pass, or the decrypted address is not
    /// `onion_address` — `RowMacError(table="contacts")` `address book row MAC does not match`; a
    /// field does not decrypt — the `_ct_decrypt` texts (`address book field cannot be
    /// decrypted` / `address book field: invalid form`). A damaged row is never `None`. Python
    /// writes one `STORE_INTEGRITY_FAILED` for each `RowMacError` of this method; here the event
    /// is the caller's (every `StoreError::RowMac` of this method is one event, table
    /// `contacts`). The state MAC of the table is not checked.
    pub fn address_book_get_by_onion(
        &self,
        onion_address: &str,
    ) -> Result<Option<Contact>, StoreError> {
        crate::write::check_contact_onion(onion_address)?;
        let keys = keystore::contacts_keys(&self.kek);
        let index = crate::write::contacts_blind_index(&keys.blind, onion_address);
        let row = self.first_row(CT_SELECT_BY_INDEX, &[&index.as_slice()])?;
        ct_by_onion_row(
            &StatusMacKey::derive(&self.kek),
            &keys.field,
            onion_address,
            row.as_deref(),
        )
    }

    /// `KeyStore.messages_list` (`storage.py:3916-3945`): the messages of `contact_ik` without the
    /// text, from new to old (`ORDER BY ts_ms DESC, msg_id DESC LIMIT limit`); `before_ts` — only
    /// rows with `ts_ms < before_ts`. `limit` outside 1..100 — [`StoreError::InvalidInput`]
    /// `limit: an integer 1..100`; a negative `before_ts` — `before_ts: an integer 0..2^63-1 or
    /// None`. The rows of other contacts are not read (`WHERE contact_ik = ?`). A row whose form
    /// or `row_mac` does not pass (`_msg_row_ok`, `:3821-3836`; any byte changed, the body
    /// included) is skipped with one event (table `messages`); the limit applies before the
    /// skip, as in Python. The table has no state MAC.
    pub fn messages_list(
        &self,
        contact_ik: &[u8; CONTACT_ID_LEN],
        limit: i64,
        before_ts: Option<i64>,
    ) -> Result<ReadList<MessageInfo>, StoreError> {
        if !(1..=MESSAGES_LIST_MAX).contains(&limit) {
            return Err(StoreError::InvalidInput("limit: an integer 1..100"));
        }
        if before_ts.is_some_and(|t| t < 0) {
            return Err(StoreError::InvalidInput(
                "before_ts: an integer 0..2^63-1 or None",
            ));
        }
        let status = StatusMacKey::derive(&self.kek);
        let rows = match before_ts {
            None => query_all(
                &self.conn,
                "SELECT msg_id, direction, status, ts_ms, body, row_mac FROM messages \
                 WHERE contact_ik = ? ORDER BY ts_ms DESC, msg_id DESC LIMIT ?",
                &[&contact_ik.as_slice(), &limit],
            ),
            Some(t) => query_all(
                &self.conn,
                "SELECT msg_id, direction, status, ts_ms, body, row_mac FROM messages \
                 WHERE contact_ik = ? AND ts_ms < ? ORDER BY ts_ms DESC, msg_id DESC LIMIT ?",
                &[&contact_ik.as_slice(), &t, &limit],
            ),
        }
        .map_err(crate::write::layout_guard)?;
        let mut items = Vec::with_capacity(rows.len());
        let mut events = Vec::new();
        for r in &rows {
            match msg_row_checked(&status, contact_ik, r) {
                Some(m) => items.push(m),
                None => events.push(IntegrityEvent::row_rejected(TABLE_MESSAGES)),
            }
        }
        Ok(ReadList { items, events })
    }

    /// `KeyStore.messages_get` (`storage.py:3947-3970`): the text (UTF-8) of the message
    /// `(contact_ik, msg_id)` in a buffer erased on drop (Python: a `bytearray` the caller
    /// erases). A message of another contact is not visible. No row —
    /// [`StoreError::KeyNotFound`] `message not found`. The form or `row_mac` does not pass
    /// (`_msg_row_ok`) — `RowMacError(table="messages")` `conversation row MAC does not match`;
    /// the body does not decrypt (`messages_body_decrypt`, `:1346-1366`: AAD contact_ik ‖ msg_id ‖
    /// ASCII(direction), key K_body) — `message cannot be decrypted` (`message: invalid form` for
    /// a body outside 29..4124 B, not reached after the row check). Python writes one
    /// `STORE_INTEGRITY_FAILED` for each `RowMacError` of this method; here the event is the
    /// caller's (every `StoreError::RowMac` of this method is one event, table `messages`).
    pub fn messages_get(
        &self,
        contact_ik: &[u8; CONTACT_ID_LEN],
        msg_id: &[u8; MSG_ID_LEN],
    ) -> Result<impl std::ops::Deref<Target = Vec<u8>> + use<>, StoreError> {
        let Some(r) = self.first_row(
            "SELECT msg_id, direction, status, ts_ms, body, row_mac FROM messages \
             WHERE contact_ik = ? AND msg_id = ?",
            &[&contact_ik.as_slice(), &msg_id.as_slice()],
        )?
        else {
            return Err(StoreError::KeyNotFound("message not found"));
        };
        let status = StatusMacKey::derive(&self.kek);
        let bad = || row_mac_error(TABLE_MESSAGES, "conversation row MAC does not match");
        let info = msg_row_checked(&status, contact_ik, &r).ok_or_else(bad)?;
        let body = r[4].any_blob().ok_or_else(bad)?;
        wrap::open_messages_body(
            &keystore::messages_key(&self.kek),
            contact_ik,
            msg_id,
            info.direction,
            body,
        )
        .map_err(read_wrap_err)
    }

    /// `KeyStore.alice_get_key` (`storage.py:2398-2418`) with `_alice_row_checked`
    /// (`:2381-2396`): (the public X25519 key of the pool, 32 B; the status). No row —
    /// [`StoreError::KeyNotFound`] `pool key not found` (the state MAC is not checked then, as in
    /// Python). The form or `row_mac` does not pass (`_alice_row_ok`, `:2097-2112`, DEPRECATED ⇔
    /// `deprecated_at_ms` included) — `RowMacError(table="alice_pool")` `MAC of the Alice's pool
    /// row status does not match`. Then the state MAC of the table (`_alice_verify_state`,
    /// `:2140-2153`) — `state MAC of Alice's pool table does not match` (always checked: the
    /// read-only store has no transaction). A `nonce`/`ciphertext` of another form or a tag
    /// mismatch (wrapper `derive_wrapper(KEK, contact, Key_ID)`, AAD `_aad(Key_ID)`) —
    /// [`StoreError::InvalidTag`] (Python `InvalidTag`, no text).
    ///
    /// The pool holds Alice's copies of the contact's **public** keys (`alice_store_pool`,
    /// `:2242-2299`): the value returned is not a secret.
    pub fn alice_get_key(
        &self,
        contact_id: &[u8; CONTACT_ID_LEN],
        key_id: &[u8; KEY_ID_LEN],
    ) -> Result<([u8; 32], AlicePoolStatus), StoreError> {
        let Some(r) = self.first_row(
            "SELECT contact_id, key_id, status, ver, received_at_ms, deprecated_at_ms, row_mac, \
             nonce, ciphertext FROM alice_pool WHERE contact_id = ? AND key_id = ?",
            &[&contact_id.as_slice(), &key_id.as_slice()],
        )?
        else {
            return Err(StoreError::KeyNotFound("pool key not found"));
        };
        let status_key = StatusMacKey::derive(&self.kek);
        let bad = || {
            row_mac_error(
                TABLE_ALICE_POOL,
                "MAC of the Alice's pool row status does not match",
            )
        };
        if !alice_row_ok(&status_key, &r) {
            return Err(bad());
        }
        let status = match r[2].text() {
            Some("AVAILABLE") => AlicePoolStatus::Available,
            Some("USED") => AlicePoolStatus::Used,
            Some("DEPRECATED") => AlicePoolStatus::Deprecated,
            _ => return Err(bad()),
        };
        alice_verify_state(&self.conn, &status_key)?;
        let (Some(nonce), Some(ciphertext)) = (
            r[7].blob::<NONCE_LEN>(),
            r[8].blob::<{ 32 + aead::TAG_LEN }>(),
        ) else {
            return Err(StoreError::InvalidTag);
        };
        let wrapper = mac::alice_pool_wrapper(&self.kek, contact_id, key_id);
        let plain = aead::open(&wrapper, nonce, &mac::alice_pool_aad(key_id), ciphertext)
            .map_err(|_| StoreError::InvalidTag)?;
        let public: [u8; 32] = plain
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::InvalidTag)?;
        Ok((public, status))
    }
}
