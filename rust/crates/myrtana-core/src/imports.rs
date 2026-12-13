//! `core_entry.CardImports` (task 238): the unfinished card imports of the window
//! (`card_import_prepare` -> `card_import_confirm`), memory only.
//!
//! token -> (IK, onion address, created). At most [`CARD_IMPORT_MAX`] requests; a request with
//! `now - created >= TOKEN_TTL_MS` has expired and is removed on any access; `take` of an
//! expired token is `TOKEN_EXPIRED`. The clock is a parameter (`None`: the clock is unavailable,
//! nothing expires). Neither the token, nor the IK, nor the address goes into `Debug` or an
//! error.

use std::fmt;

use myrtana_ipc::CoreError;

/// `CARD_IMPORT_MAX`: unfinished imports in memory.
pub const CARD_IMPORT_MAX: usize = 8;
/// `TOKEN_TTL_MS`: the lifetime of a token (10 minutes).
pub const TOKEN_TTL_MS: i64 = 10 * 60 * 1000;
/// The codes of [`CardImports`].
pub const CODE_QUEUE_FULL: &str = "QUEUE_FULL";
pub const CODE_TOKEN_EXPIRED: &str = "TOKEN_EXPIRED";
const CODE_BAD_ARG: &str = "BAD_ARG";

/// One unfinished import.
#[derive(Clone, PartialEq, Eq)]
pub struct CardImport {
    pub ik: [u8; 32],
    pub onion: String,
    pub created: i64,
}

impl fmt::Debug for CardImport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CardImport(..)")
    }
}

/// `CardImports`.
#[derive(Default)]
pub struct CardImports {
    items: Vec<(String, CardImport)>,
}

impl fmt::Debug for CardImports {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CardImports(pending={})", self.items.len())
    }
}

impl fmt::Display for CardImports {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

fn is_expired(item: &CardImport, now: Option<i64>) -> bool {
    match now {
        None => false,
        Some(now) => i128::from(now) - i128::from(item.created) >= i128::from(TOKEN_TTL_MS),
    }
}

/// `secrets.compare_digest` (the lengths are not secret).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    s
}

impl CardImports {
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of unfinished imports.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    fn purge(&mut self, now: Option<i64>) {
        if now.is_some() {
            self.items.retain(|(_, it)| !is_expired(it, now));
        }
    }

    /// `add(ik, onion, created)`: a new request, its token (16 random bytes in hex, from
    /// `fill`). After the expired ones are removed, [`CARD_IMPORT_MAX`] requests — `QUEUE_FULL`.
    pub fn add(
        &mut self,
        ik: [u8; 32],
        onion: String,
        created: i64,
        now: Option<i64>,
        fill: impl FnOnce(&mut [u8]),
    ) -> Result<String, CoreError> {
        self.purge(now);
        if self.items.len() >= CARD_IMPORT_MAX {
            return Err(CoreError::new(CODE_QUEUE_FULL));
        }
        let mut raw = [0u8; 16];
        fill(&mut raw);
        let token = hex(&raw);
        self.items
            .push((token.clone(), CardImport { ik, onion, created }));
        Ok(token)
    }

    /// `take(token)`: the request removed and returned. Unknown — `BAD_ARG`; expired — removed,
    /// `TOKEN_EXPIRED`. The other expired requests are removed too.
    pub fn take(&mut self, token: &str, now: Option<i64>) -> Result<CardImport, CoreError> {
        let mut found = None;
        for (i, (key, _)) in self.items.iter().enumerate() {
            if ct_eq(key.as_bytes(), token.as_bytes()) && found.is_none() {
                found = Some(i);
            }
        }
        let item = found.map(|i| self.items.remove(i).1);
        self.purge(now);
        let item = item.ok_or_else(|| CoreError::new(CODE_BAD_ARG))?;
        if is_expired(&item, now) {
            return Err(CoreError::new(CODE_TOKEN_EXPIRED));
        }
        Ok(item)
    }

    /// `clear()`.
    pub fn clear(&mut self) {
        self.items.clear();
    }
}
