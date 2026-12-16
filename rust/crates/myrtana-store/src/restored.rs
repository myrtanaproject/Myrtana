//! Task 296 (owner's decision): the node restored from the mnemonic and the one free key issue
//! per contact after the restore. Two kinds of rows in the existing table `meta` (no schema
//! change, no new table, `format_version` stays 2):
//!
//! - [`META_RESTORED_FLAG`] = `"restored_from_mnemonic"`: the node was restored from the mnemonic;
//! - [`META_RESTORED_FREE_PREFIX`] ‖ lowercase hex of `ik_a` (64 characters), for example
//!   `"restored_free:3131…31"`: the first key issue to this contact after the restore is used.
//!
//! # Values and MACs
//!
//! `meta.meta_mac` covers only `format_version`, the Argon2id parameters and `kek_salt`
//! (`mac::meta_mac`, Python `storage.meta_mac`); the opening (Rust and Python) checks only that
//! and ignores the other rows of `meta` (as `node_seed_blob`). It is therefore NOT recomputed:
//! rewriting it over the new rows would change its formula, and the Python reference would refuse
//! the file (`password does not match or the metadata was changed`).
//!
//! Instead every new row carries its own 32-byte MAC as its value, under META_MAC_KEY
//! (`mac::MetaMacKey`, derived from the KEK), with its own label:
//!
//! - flag: HMAC(META, `"myrtana-v2-restored-flag-v1"` ‖ `0x01`);
//! - marker: HMAC(META, `"myrtana-v2-restored-free-v1"` ‖ ik_a (32)).
//!
//! The labels differ from the label of `meta_mac` (`"myrtana-v2-keystore-meta"`) and from each
//! other, and every input has a fixed length: no value can stand for another. A row written by
//! hand (for example the value `1`) or copied from another node does not match.
//!
//! A row whose value does not match is read in the safe direction (no privilege): the flag as
//! not set, a marker as used. This is not an error of the opening: the opening checks are those
//! of `KeyStore.open` and stay unchanged.
//!
//! Limits: there is no state MAC over the set of these rows, so the deletion of a marker row is
//! not detected (the same as the `bob_cooldown` table, which has no MAC at all, docs 1.3).

use hmac::{Hmac, Mac};
use rusqlite::Connection;
use sha2::Sha256;

use crate::StoreError;
use crate::mac::{MAC_LEN, MetaMacKey};
use crate::read::{self, ReadOnlyStore, Val};
use crate::write::{self as w, WriteTx};
use myrtana_crypto::Key32;

/// The `meta` row name of the flag "restored from the mnemonic".
pub const META_RESTORED_FLAG: &str = "restored_from_mnemonic";
/// The prefix of the `meta` row name of the marker "first issue to the contact used".
pub const META_RESTORED_FREE_PREFIX: &str = "restored_free:";
/// Task 305 (owner decision 2026-12-16, «скрыть»): the `meta` row of a contact that is hidden
/// from the list. Keys and the conversation are kept; adding the contact again clears the row.
pub const META_HIDDEN_PREFIX: &str = "hidden:";
/// The length of a contact key (`ik_a`).
pub const IK_LEN: usize = 32;

const FLAG_LABEL: &[u8] = b"myrtana-v2-restored-flag-v1";
const FREE_LABEL: &[u8] = b"myrtana-v2-restored-free-v1";
const HIDDEN_LABEL: &[u8] = b"myrtana-v2-hidden-contact-v1";

/// The text of the (impossible) HMAC key error: HMAC-SHA256 accepts a key of any length.
const HMAC_KEY: &str = "restored rows: MAC key cannot be used";

fn hmac_meta(kek: &Key32, parts: &[&[u8]]) -> Result<[u8; MAC_LEN], StoreError> {
    let key = MetaMacKey::derive(kek);
    let mut h = <Hmac<Sha256> as Mac>::new_from_slice(key.expose_secret())
        .map_err(|_| StoreError::Corrupted(HMAC_KEY))?;
    for p in parts {
        h.update(p);
    }
    Ok(h.finalize().into_bytes().into())
}

fn flag_value(kek: &Key32) -> Result<[u8; MAC_LEN], StoreError> {
    hmac_meta(kek, &[FLAG_LABEL, &[1]])
}

fn hidden_value(kek: &Key32, ik: &[u8; IK_LEN]) -> Result<[u8; MAC_LEN], StoreError> {
    hmac_meta(kek, &[HIDDEN_LABEL, ik])
}

fn free_value(kek: &Key32, ik: &[u8; IK_LEN]) -> Result<[u8; MAC_LEN], StoreError> {
    hmac_meta(kek, &[FREE_LABEL, ik])
}

/// The `meta` row name of the marker of `ik`: [`META_RESTORED_FREE_PREFIX`] ‖ lowercase hex.
pub fn restored_free_name(ik: &[u8; IK_LEN]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(META_RESTORED_FREE_PREFIX.len() + 2 * IK_LEN);
    s.push_str(META_RESTORED_FREE_PREFIX);
    for b in ik {
        s.push(char::from(HEX[usize::from(b >> 4)]));
        s.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    s
}

/// The `meta` row name of the hidden mark of `ik`: [`META_HIDDEN_PREFIX`] ‖ lowercase hex.
pub fn hidden_name(ik: &[u8; IK_LEN]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(META_HIDDEN_PREFIX.len() + 2 * IK_LEN);
    s.push_str(META_HIDDEN_PREFIX);
    for b in ik {
        s.push(char::from(HEX[usize::from(b >> 4)]));
        s.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    s
}

/// The row `name` exists and its value is a 32-byte BLOB equal (constant time) to `expected`.
/// `None` — no row; `Some(false)` — a row that does not match.
fn row_matches(
    conn: &Connection,
    name: &str,
    expected: &[u8; MAC_LEN],
) -> Result<Option<bool>, StoreError> {
    Ok(read::meta_value(conn, name)?.map(|v: Val| {
        v.blob::<MAC_LEN>()
            .is_some_and(|s| crate::mac::mac_eq(s, expected))
    }))
}

fn flag_get(conn: &Connection, kek: &Key32) -> Result<bool, StoreError> {
    // No row or a row that does not match: not set (no privilege).
    Ok(row_matches(conn, META_RESTORED_FLAG, &flag_value(kek)?)? == Some(true))
}

fn free_used(conn: &Connection, kek: &Key32, ik: &[u8; IK_LEN]) -> Result<bool, StoreError> {
    // A row that does not match counts as used (no privilege).
    Ok(row_matches(conn, &restored_free_name(ik), &free_value(kek, ik)?)?.is_some())
}

fn hidden_get(conn: &Connection, kek: &Key32, ik: &[u8; IK_LEN]) -> Result<bool, StoreError> {
    // No row or a row that does not match: not hidden.
    Ok(row_matches(conn, &hidden_name(ik), &hidden_value(kek, ik)?)? == Some(true))
}

fn del_row(conn: &Connection, name: &str) -> Result<(), StoreError> {
    conn.execute("DELETE FROM meta WHERE name = ?", (name,))
        .map_err(w::layout_guard)?;
    Ok(())
}

fn put_row(conn: &Connection, name: &str, value: &[u8; MAC_LEN]) -> Result<(), StoreError> {
    conn.execute(
        "INSERT OR REPLACE INTO meta (name, value) VALUES (?, ?)",
        (name, value.as_slice()),
    )
    .map_err(w::layout_guard)?;
    Ok(())
}

impl ReadOnlyStore {
    /// Task 296: whether the node is marked as restored from the mnemonic (module docs).
    pub fn restored_flag_get(&self) -> Result<bool, StoreError> {
        flag_get(&self.conn, &self.kek)
    }

    /// Task 296: whether the free first key issue to `ik` after the restore is already used.
    pub fn restored_free_used(&self, ik: &[u8; IK_LEN]) -> Result<bool, StoreError> {
        free_used(&self.conn, &self.kek, ik)
    }
}

impl WriteTx<'_> {
    /// Task 296: [`ReadOnlyStore::restored_flag_get`] inside the transaction.
    pub fn restored_flag_get(&self) -> Result<bool, StoreError> {
        flag_get(self.conn, self.kek)
    }

    /// Task 296: sets (`true`, the row with its MAC, `INSERT OR REPLACE`) or clears (`false`, the
    /// row deleted) the flag. The markers of the contacts are not touched.
    pub fn restored_flag_set(&mut self, on: bool) -> Result<(), StoreError> {
        if on {
            put_row(self.conn, META_RESTORED_FLAG, &flag_value(self.kek)?)
        } else {
            self.conn
                .execute("DELETE FROM meta WHERE name = ?", [META_RESTORED_FLAG])
                .map_err(w::layout_guard)?;
            Ok(())
        }
    }

    /// Task 296: [`ReadOnlyStore::restored_free_used`] inside the transaction.
    pub fn restored_free_used(&self, ik: &[u8; IK_LEN]) -> Result<bool, StoreError> {
        free_used(self.conn, self.kek, ik)
    }

    /// Task 296: marks the free first key issue to `ik` as used (the row with its MAC,
    /// `INSERT OR REPLACE`; idempotent). Does not depend on the flag: the caller decides.
    pub fn restored_free_mark(&mut self, ik: &[u8; IK_LEN]) -> Result<(), StoreError> {
        put_row(
            self.conn,
            &restored_free_name(ik),
            &free_value(self.kek, ik)?,
        )
    }
}

impl ReadOnlyStore {
    /// Task 305: whether the contact is hidden from the list (the keys and the conversation stay).
    pub fn contact_hidden(&self, ik: &[u8; IK_LEN]) -> Result<bool, StoreError> {
        hidden_get(&self.conn, &self.kek, ik)
    }
}

impl WriteTx<'_> {
    /// Task 305: hides (`on = true`) or shows again (`on = false`) a contact. The keys, the
    /// conversation and the address-book row are not touched.
    pub fn contact_hidden_set(&mut self, ik: &[u8; IK_LEN], on: bool) -> Result<(), StoreError> {
        if on {
            put_row(self.conn, &hidden_name(ik), &hidden_value(self.kek, ik)?)
        } else {
            del_row(self.conn, &hidden_name(ik))
        }
    }

    /// Task 305: [`ReadOnlyStore::contact_hidden`] inside the transaction.
    pub fn contact_hidden(&self, ik: &[u8; IK_LEN]) -> Result<bool, StoreError> {
        hidden_get(self.conn, self.kek, ik)
    }
}
