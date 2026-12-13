//! Bob's side of the requests (format 2): REQ_CONTACT (`protocol_a.py` `check_req_contact`,
//! `reject_contact`, `is_rejected`, `:1091-1138`), REQ_BUNDLE (`check_req_bundle` / `_bob_check`,
//! `:757-850`) and the parts of `protocol_b1b.py` (`BobIssuer`, `Issued`) and
//! `protocol_bob_contact.py` (`issue_res_contact`, `IssuedContact`) that the store allows.
//!
//! # What is here
//!
//! - [`check_req_contact`]: parse → the `created_at` window with the floor of IK_A (read only) →
//!   FUTURE and EXPIRED dropped BEFORE the signature (Silent Drop, no ERR_* for REQ_CONTACT, 13.2)
//!   → the signature → the floor of IK_A advanced → the tombstone. nonce_A is not written.
//! - [`reject_contact`]: the tombstone (IK_A, nonce_A) with the period `now + W + D`; a repeat does
//!   not shorten it (`rejected_put` takes the maximum).
//! - [`check_req_bundle`]: steps 1-6 of 12.5, read only except the floor and `_err_allowed`: an
//!   expired request of a known contact is REPLY_STALE `EXPIRED` (ERR_STALE_REQUEST), or DROP
//!   `ERR_THROTTLED` inside the 10-minute window.
//! - [`BobIssuer`]: the seed of IK_B (checked against the node IK), the signatures of RES_BUNDLE /
//!   RES_CONTACT over the bundle ([`BobIssuer::assemble_res_bundle`],
//!   [`BobIssuer::assemble_res_contact`] → [`Issued`]), [`BobIssuer::request_pool_after_reset`]
//!   (REQ_BUNDLE after "Accept" with `open_request`), [`BobIssuer::close`].
//! - [`generate_bundle`]: 100 X25519 pairs with random Key_IDs that are not taken.
//!
//! - Task 225b, the issue transactions (each ONE write transaction, as Python):
//!   [`BobIssuer::handle_req_bundle`] (`_issue` / `_issue_tx` with `bob_reserve`),
//!   [`hold_hard_reset`], [`hard_reset_prepare`], [`BobIssuer::confirm_hard_reset`] and
//!   [`issue_res_contact`] (`protocol_bob_contact._issue_tx`). Inside the transaction the reads
//!   are those of `WriteTx` (`list_key_ids`, `has_contact`, `nonce_cache_seen`,
//!   `bob_cooldown_get`, `pending_hard_reset_get`).
//!
//! # Reads of the tables without MAC
//!
//! Outside the issue transactions `nonce_cache_seen`, `bob_cooldown_get`, `rejected_expires`
//! come from [`ReadOnlyStore`] through [`PartAReads`] (implemented for it). Python reads them
//! outside a transaction (autocommit): a second, read-only connection to the same file sees the
//! same committed rows.
//!
//! Error texts are constants (no IK, nonce_A, Key_ID or key material).

use std::fmt;

use myrtana_crypto::{Key32, ed25519, hpke};
use myrtana_store::StoreError;
use myrtana_store::mac::PrekeyStatus;
use myrtana_store::read::{
    ReadOnlyStore, TABLE_ALICE_POOL, TABLE_EPOCH_KEYS, TABLE_PENDING_HARD_RESET, TABLE_PREKEYS,
};
use myrtana_store::write::{PendingHardResetRow, WriteStore, WriteTx, with_write_transaction};
use myrtana_wire::{
    Ed25519Verifier, FLAG_HARD_RESET, Ik, KEY_COUNT, KEY_ENTRY_LEN, KEYS_LEN, Keys, Nonce,
    REQ_BUNDLE_LEN, ReqBundle, ReqContact, T_REQ_BUNDLE, VerifyError, build_req_bundle,
    build_res_bundle, build_res_contact, parse_req_bundle, parse_req_contact, parse_res_contact,
    signed_req_bundle, signed_res_bundle, signed_res_contact, verify_req_bundle,
    verify_req_contact,
};
use zeroize::Zeroizing;

use crate::epoch_send::EpochRandom;
use crate::incoming::{
    Action, D_MS, Reason, TimeInputError, TimeView, W_MS, Window, check_created_at, check_time,
};
use crate::receive::{
    LIBRARY_UNAVAILABLE, STORE_INTEGRITY_ALICE_POOL, STORE_INTEGRITY_EPOCH, STORE_INTEGRITY_FAILED,
    STORE_INTEGRITY_PENDING_HARD_RESET, STORE_INTEGRITY_PREKEYS, err_allowed,
};

/// `protocol_a.py:175`: TTL of the tombstone, W + D (11.3).
pub const TOMBSTONE_TTL_MS: u64 = W_MS + D_MS;
/// `protocol_a.py:180`: one REQ_BUNDLE per 10 minutes per contact (12.5, step 6).
pub const COOLDOWN_REQ_BUNDLE_MS: u64 = 10 * 60 * 1000;
/// `protocol_a.py:167`, `:176`: Q, the local TTL of an open REQ_BUNDLE (12.2).
pub const PENDING_TTL_REQ_BUNDLE_MS: u64 = 518_400 * 1000;
/// `protocol_a.py:188`: `KIND_REQ_BUNDLE = wire.T_REQ_BUNDLE`.
pub const KIND_REQ_BUNDLE: u8 = T_REQ_BUNDLE;
/// `protocol_b1b.py:46` / `protocol_bob_contact.py:84`: 100 keys, fixed (17.2).
pub const ISSUE_KEY_COUNT: usize = KEY_COUNT as usize;

/// `protocol_b1b.py:76` / `protocol_bob_contact.py:155`.
pub const ERR_SEED_MISMATCH: &str = "seed does not match the node IK";
/// `protocol_b1b.py:101`.
pub const ERR_ISSUER_CLOSED: &str = "BobIssuer closed: seed wiped";
/// `protocol_bob_contact.py:92` (`PoolEmptyError`).
pub const ERR_POOL_NOT_COMPLETE: &str = "RES_CONTACT bundle not complete: packet not issued";
/// `protocol_bob_contact.py:97` (`ContactIssueReason.KNOWN_CONTACT`).
pub const KNOWN_CONTACT: &str = "KNOWN_CONTACT";

// ------------------------------------------------------------------------------- errors

/// What leaves these functions as an exception in Python.
#[derive(Debug)]
#[non_exhaustive]
pub enum ContactError {
    /// `ValueError` of `_time` (`system_time` above 2^62).
    Time(TimeInputError),
    /// A store error (Python lets it pass: `_store_sql`, `peek`, `advance`).
    Store(StoreError),
    /// `ValueError("seed does not match the node IK")`.
    SeedMismatch,
    /// `ValueError("BobIssuer closed: seed wiped")`.
    Closed,
    /// `PoolEmptyError`: the bundle is not exactly 100 keys.
    PoolNotComplete,
    /// `hpke.HpkeError` of the X25519 public key (not reachable for 32 bytes).
    Hpke(myrtana_crypto::CryptoError),
    /// Task 225b: `ValueError(text)` of the arguments (`hold_hard_reset`, `bob_reserve`).
    Value(&'static str),
    /// Task 225b: `wire.ParseError` of `hold_hard_reset` (the raw packet does not parse).
    Parse(myrtana_wire::ParseError),
    /// Task 225b: `protocol_a.HardResetNotPending` (no waiting state with this pair). Python
    /// raises it without a message: the text is empty.
    HardResetNotPending,
    /// Task 225b: `wire_verify.LibraryError` of `hard_reset_prepare` (the repeated signature
    /// check): nothing is written, the waiting state stays.
    LibraryUnavailable,
    /// Task 225b: `RowMacError` / `CorruptedStoreError` of an issue transaction after the
    /// rollback, with the one security event written before the raise
    /// (`_store_integrity_raise_event`: the code by table, else `STORE_INTEGRITY_FAILED`).
    /// Display is that of `source`.
    Integrity {
        event: &'static str,
        source: StoreError,
    },
}

impl fmt::Display for ContactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContactError::Time(e) => fmt::Display::fmt(e, f),
            ContactError::Store(e) => fmt::Display::fmt(e, f),
            ContactError::SeedMismatch => f.write_str(ERR_SEED_MISMATCH),
            ContactError::Closed => f.write_str(ERR_ISSUER_CLOSED),
            ContactError::PoolNotComplete => f.write_str(ERR_POOL_NOT_COMPLETE),
            ContactError::Hpke(e) => fmt::Display::fmt(e, f),
            ContactError::Value(t) => f.write_str(t),
            ContactError::Parse(e) => fmt::Display::fmt(e, f),
            ContactError::HardResetNotPending => Ok(()),
            ContactError::LibraryUnavailable => {
                fmt::Display::fmt(&VerifyError::LibraryUnavailable, f)
            }
            ContactError::Integrity { source, .. } => fmt::Display::fmt(source, f),
        }
    }
}

impl std::error::Error for ContactError {}

impl From<TimeInputError> for ContactError {
    fn from(e: TimeInputError) -> Self {
        ContactError::Time(e)
    }
}

impl From<StoreError> for ContactError {
    fn from(e: StoreError) -> Self {
        ContactError::Store(e)
    }
}

// ------------------------------------------------------------------- reads without MAC

/// The reads of the tables without MAC that Bob's checks need (`storage.py` `nonce_cache_seen`,
/// `bob_cooldown_get`, `rejected_expires`). Implemented for [`ReadOnlyStore`].
pub trait PartAReads {
    fn nonce_cache_seen(&self, ik_a: &Ik, nonce_a: &Nonce) -> Result<bool, StoreError>;
    fn bob_cooldown_get(&self, ik_a: &Ik) -> Result<Option<i64>, StoreError>;
    fn rejected_expires(&self, ik_a: &Ik, nonce_a: &Nonce) -> Result<Option<i64>, StoreError>;
    /// Task 296: the restore flag of the store and the per-contact mark (first issue done).
    fn restored_flag_get(&self) -> Result<bool, StoreError>;
    fn restored_free_used(&self, ik_a: &Ik) -> Result<bool, StoreError>;
}

impl PartAReads for ReadOnlyStore {
    fn nonce_cache_seen(&self, ik_a: &Ik, nonce_a: &Nonce) -> Result<bool, StoreError> {
        ReadOnlyStore::nonce_cache_seen(self, ik_a, nonce_a)
    }
    fn bob_cooldown_get(&self, ik_a: &Ik) -> Result<Option<i64>, StoreError> {
        ReadOnlyStore::bob_cooldown_get(self, ik_a)
    }
    fn restored_flag_get(&self) -> Result<bool, StoreError> {
        ReadOnlyStore::restored_flag_get(self)
    }
    fn restored_free_used(&self, ik_a: &Ik) -> Result<bool, StoreError> {
        ReadOnlyStore::restored_free_used(self, ik_a)
    }
    fn rejected_expires(&self, ik_a: &Ik, nonce_a: &Nonce) -> Result<Option<i64>, StoreError> {
        ReadOnlyStore::rejected_expires(self, ik_a, nonce_a)
    }
}

// ------------------------------------------------------------------------- the floor

/// `peek(ik, system_time)` (`protocol_a.py:732-740`): `_time`, then the floor (read only).
pub(crate) fn peek(
    store: &mut WriteStore,
    ik: Option<&Ik>,
    system_time: u64,
) -> Result<TimeView, ContactError> {
    let system_time = check_time(system_time, "system_time")?;
    let floor = with_write_transaction(store, |tx| tx.time_floor_get(ik))?;
    Ok(TimeView {
        system_time,
        max_observed: u64::try_from(floor).unwrap_or(0).max(system_time),
    })
}

/// `advance(ik, system_time)` (`protocol_a.py:742-753`): the floor of `ik` raised (its own
/// transaction, Python autocommit), then `peek`.
pub(crate) fn advance(
    store: &mut WriteStore,
    ik: &Ik,
    system_time: u64,
) -> Result<TimeView, ContactError> {
    let system_time = check_time(system_time, "system_time")?;
    let st = system_time as i64; // <= 2^62
    let floor = with_write_transaction(store, |tx| {
        tx.floor_advance(ik, st)?;
        tx.time_floor_get(Some(ik))
    })?;
    Ok(TimeView {
        system_time,
        max_observed: u64::try_from(floor).unwrap_or(0).max(system_time),
    })
}

// ---------------------------------------------------------------------- REQ_CONTACT

/// The `Decision` of Python for REQ_CONTACT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactDecision {
    pub action: Action,
    pub reason: Reason,
    /// The verified request: only on ACCEPT (every refusal is `_drop`).
    pub packet: Option<ReqContact>,
    /// The log codes of this decision (`LIBRARY_UNAVAILABLE`), only the codes.
    pub events: Vec<&'static str>,
}

impl ContactDecision {
    fn drop(reason: Reason) -> Self {
        ContactDecision {
            action: Action::Drop,
            reason,
            packet: None,
            events: Vec::new(),
        }
    }

    /// `Decision.accepted`.
    pub fn accepted(&self) -> bool {
        self.action == Action::Accept
    }
}

/// `check_req_contact` (`protocol_a.py:1091-1119`). Every refusal is a Silent Drop (13.2):
/// DROP `MALFORMED` / `FUTURE` / `EXPIRED` (the last two before the signature, nothing written) /
/// `BAD_SIGNATURE` / `LIBRARY_UNAVAILABLE` / `TOMBSTONE`. ACCEPT carries the verified request;
/// the floor of IK_A is raised after the signature; nonce_A is not written (Alice repeats the same
/// packet, 13.1). An unknown IK_A is allowed (1.10).
pub fn check_req_contact<V: Ed25519Verifier + ?Sized, R: PartAReads + ?Sized>(
    store: &mut WriteStore,
    reads: &R,
    verifier: &V,
    data: &[u8],
    system_time: u64,
) -> Result<ContactDecision, ContactError> {
    check_req_contact_inner(store, reads, verifier, data, system_time, true)
}

/// Task 287 (F1 of the second audit, no Python counterpart): [`check_req_contact`] without the
/// write of the floor of IK_A. The checks and the decision are the same: the tombstone is checked
/// with `peek(IK_A).now`, which equals `advance(IK_A).now` (`max(floor, system_time)` either
/// way). The caller raises the floor with [`commit_req_contact_floor`] only after the limits of
/// the link (`link::req_contact_gate`): a signed request over the quota leaves no `time_floor`
/// row.
pub fn check_req_contact_deferred<V: Ed25519Verifier + ?Sized, R: PartAReads + ?Sized>(
    store: &mut WriteStore,
    reads: &R,
    verifier: &V,
    data: &[u8],
    system_time: u64,
) -> Result<ContactDecision, ContactError> {
    check_req_contact_inner(store, reads, verifier, data, system_time, false)
}

/// Task 287 (F1): the deferred write of [`check_req_contact_deferred`]: the floor of IK_A raised
/// (`advance(IK_A, system_time)`, its own transaction) for an ACCEPT with the request; any other
/// decision writes nothing.
pub fn commit_req_contact_floor(
    store: &mut WriteStore,
    decision: &ContactDecision,
    system_time: u64,
) -> Result<(), ContactError> {
    match (&decision.packet, decision.accepted()) {
        (Some(p), true) => advance(store, &p.ik_a, system_time).map(|_| ()),
        _ => Ok(()),
    }
}

fn check_req_contact_inner<V: Ed25519Verifier + ?Sized, R: PartAReads + ?Sized>(
    store: &mut WriteStore,
    reads: &R,
    verifier: &V,
    data: &[u8],
    system_time: u64,
    raise_floor: bool,
) -> Result<ContactDecision, ContactError> {
    let Ok(p) = parse_req_contact(data) else {
        return Ok(ContactDecision::drop(Reason::Malformed));
    };
    let view = peek(store, Some(&p.ik_a), system_time)?; // IK_A not authenticated yet
    match check_created_at(p.created_at, &view) {
        Window::Future => return Ok(ContactDecision::drop(Reason::Future)),
        Window::Expired => return Ok(ContactDecision::drop(Reason::Expired)),
        Window::Ok => {}
    }
    let p = match verify_req_contact(verifier, data) {
        Ok(p) => p,
        Err(VerifyError::LibraryUnavailable) => {
            let mut d = ContactDecision::drop(Reason::LibraryUnavailable);
            d.events.push(LIBRARY_UNAVAILABLE);
            return Ok(d);
        }
        Err(_) => return Ok(ContactDecision::drop(Reason::BadSignature)),
    };
    let view = if raise_floor {
        advance(store, &p.ik_a, system_time)? // after the signature
    } else {
        view // task 287: the same `now`; the floor is written by the caller
    };
    if is_rejected(reads, &p.ik_a, &p.nonce_a, view.now())? {
        return Ok(ContactDecision::drop(Reason::Tombstone));
    }
    Ok(ContactDecision {
        action: Action::Accept,
        reason: Reason::Ok,
        packet: Some(p),
        events: Vec::new(),
    })
}

/// `reject_contact` (`protocol_a.py:1121-1130`): the tombstone (IK_A, nonce_A) on "Reject", the
/// period `advance(IK_A).now + W + D` (from the moment of the rejection); a repeated rejection
/// does not shorten it. Returns the period written.
pub fn reject_contact(
    store: &mut WriteStore,
    ik_a: &Ik,
    nonce_a: &Nonce,
    system_time: u64,
) -> Result<u64, ContactError> {
    let expires = advance(store, ik_a, system_time)?.now() + TOMBSTONE_TTL_MS;
    let e = expires as i64; // <= 2^62 + W + D
    with_write_transaction(store, |tx| tx.rejected_put(ik_a, nonce_a, e))?;
    Ok(expires)
}

/// `is_rejected` (`protocol_a.py:1132-1138`): the tombstone is in force while `now <= expires`;
/// an expired one that is not yet collected is not.
pub fn is_rejected<R: PartAReads + ?Sized>(
    reads: &R,
    ik_a: &Ik,
    nonce_a: &Nonce,
    now: u64,
) -> Result<bool, StoreError> {
    Ok(match reads.rejected_expires(ik_a, nonce_a)? {
        Some(e) => i128::from(now) <= i128::from(e),
        None => false,
    })
}

// ----------------------------------------------------------------------- REQ_BUNDLE

/// `RateLimited` (`protocol_a.py:309-315`): the data of ERR_RATE_LIMITED.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimited {
    pub nonce_a: Nonce,
    pub retry_after_s: u64,
    pub ik_a: Ik,
}

/// The `Decision` of Python for REQ_BUNDLE. `packet` is the request for ACCEPT, REPLY_STALE and
/// DROP `HARD_RESET_UNCONFIRMED`; `rate_limited` is the `packet` of REPLY_RATE_LIMITED.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleDecision {
    pub action: Action,
    pub reason: Reason,
    pub packet: Option<ReqBundle>,
    pub rate_limited: Option<RateLimited>,
    /// Task 225b: the `packet` of ACCEPT of an issue (`Issued`: RES_BUNDLE and the Key_IDs).
    pub issued: Option<Issued>,
    pub events: Vec<&'static str>,
}

impl BundleDecision {
    fn new(action: Action, reason: Reason, packet: Option<ReqBundle>) -> Self {
        BundleDecision {
            action,
            reason,
            packet,
            rate_limited: None,
            issued: None,
            events: Vec::new(),
        }
    }

    fn drop(reason: Reason) -> Self {
        Self::new(Action::Drop, reason, None)
    }

    /// `Decision.accepted`.
    pub fn accepted(&self) -> bool {
        self.action == Action::Accept
    }
}

/// `check_req_bundle` (`protocol_a.py:757-802`) with `_bob_check` (`:819-850`), steps 1-6 of 12.5:
/// parse (`MALFORMED`) → the addressee (`WRONG_RECIPIENT`) → a known contact (`UNKNOWN_SENDER`) →
/// the window with the floor (read only), FUTURE before the signature → the signature
/// (`BAD_SIGNATURE`, `LIBRARY_UNAVAILABLE`) → the floor raised → EXPIRED: REPLY_STALE `EXPIRED`
/// (the caller sends ERR_STALE_REQUEST), or DROP `ERR_THROTTLED` (`_err_allowed`) → a repeat of
/// nonce_A (`NONCE_REPLAY`) → HARD_RESET_FLAG (DROP `HARD_RESET_UNCONFIRMED` with the request, no
/// cooldown check) → the cooldown (REPLY_RATE_LIMITED `RATE_LIMITED`) → ACCEPT. nonce_A and the
/// cooldown are not written here (they are written by the issue, `bob_reserve`).
pub fn check_req_bundle<V: Ed25519Verifier + ?Sized, R: PartAReads + ?Sized>(
    store: &mut WriteStore,
    reads: &R,
    verifier: &V,
    own_ik: &Ik,
    data: &[u8],
    system_time: u64,
    is_known_contact: impl FnOnce(&Ik) -> bool,
) -> Result<BundleDecision, ContactError> {
    let Ok(p) = parse_req_bundle(data) else {
        return Ok(BundleDecision::drop(Reason::Malformed)); // step 1
    };
    if &p.ik_b != own_ik {
        return Ok(BundleDecision::drop(Reason::WrongRecipient)); // M1
    }
    if !is_known_contact(&p.ik_a) {
        return Ok(BundleDecision::drop(Reason::UnknownSender)); // step 2
    }
    let view = peek(store, Some(&p.ik_a), system_time)?;
    let window = check_created_at(p.created_at, &view); // step 3
    if window == Window::Future {
        return Ok(BundleDecision::drop(Reason::Future));
    }
    let p = match verify_req_bundle(verifier, data, own_ik) {
        Ok(p) => p, // step 4
        Err(VerifyError::LibraryUnavailable) => {
            let mut d = BundleDecision::drop(Reason::LibraryUnavailable);
            d.events.push(LIBRARY_UNAVAILABLE);
            return Ok(d);
        }
        Err(_) => return Ok(BundleDecision::drop(Reason::BadSignature)),
    };
    let now = advance(store, &p.ik_a, system_time)?.now();
    if window == Window::Expired {
        if !err_allowed(store, &p.ik_a, now as i64)? {
            return Ok(BundleDecision::drop(Reason::ErrThrottled));
        }
        return Ok(BundleDecision::new(
            Action::ReplyStale,
            Reason::Expired,
            Some(p),
        ));
    }
    bob_check(reads, p, now)
}

/// `_bob_check` (`protocol_a.py:819-850`) without `hard_reset_confirmed`, read only.
fn bob_check<R: PartAReads + ?Sized>(
    reads: &R,
    p: ReqBundle,
    now: u64,
) -> Result<BundleDecision, ContactError> {
    Ok(bob_check_with(
        |ik, n| reads.nonce_cache_seen(ik, n),
        // задача 296: тот же критерий, что в bob_check_tx (признак восстановления и отметка контакта)
        |ik| {
            if reads.restored_flag_get()? && !reads.restored_free_used(ik)? {
                Ok(None)
            } else {
                reads.bob_cooldown_get(ik)
            }
        },
        p,
        now,
        false,
    )?)
}

/// `_bob_check` (`protocol_a.py:819-850`) over the two reads (a read-only connection, or the
/// [`WriteTx`] of the issue): the repeat of nonce_A → DROP `NONCE_REPLAY`; HARD_RESET_FLAG
/// without `hard_reset_confirmed` → DROP `HARD_RESET_UNCONFIRMED` (before the cooldown); the
/// cooldown → REPLY_RATE_LIMITED `RATE_LIMITED`; else ACCEPT.
fn bob_check_with(
    seen: impl FnOnce(&Ik, &Nonce) -> Result<bool, StoreError>,
    cooldown: impl FnOnce(&Ik) -> Result<Option<i64>, StoreError>,
    p: ReqBundle,
    now: u64,
    hard_reset_confirmed: bool,
) -> Result<BundleDecision, StoreError> {
    if seen(&p.ik_a, &p.nonce_a)? {
        return Ok(BundleDecision::drop(Reason::NonceReplay)); // step 5
    }
    if p.flags & FLAG_HARD_RESET != 0 && !hard_reset_confirmed {
        return Ok(BundleDecision::new(
            Action::Drop,
            Reason::HardResetUnconfirmed,
            Some(p),
        ));
    }
    if let Some(started) = cooldown(&p.ik_a)? {
        let end = i128::from(started) + i128::from(COOLDOWN_REQ_BUNDLE_MS);
        let now = i128::from(now);
        if now < end {
            // ceil, not less than 1 s
            let left_ms = end - now;
            let retry_after_s = u64::try_from((left_ms + 999) / 1000)
                .unwrap_or(u64::MAX)
                .max(1);
            let mut d = BundleDecision::new(Action::ReplyRateLimited, Reason::RateLimited, None);
            d.rate_limited = Some(RateLimited {
                nonce_a: p.nonce_a,
                retry_after_s,
                ik_a: p.ik_a,
            });
            return Ok(d);
        }
    }
    Ok(BundleDecision::new(Action::Accept, Reason::Ok, Some(p)))
}

// -------------------------------------------------------------------------- the bundle

/// A generated bundle: 100 (Key_ID, X25519 private key) in the order of the packet, and the
/// `keys` field (`Key_ID || public` × 100). The private keys are erased on drop.
pub struct Bundle {
    pub entries: Vec<([u8; 4], Key32)>,
    pub keys: Box<Keys>,
}

impl fmt::Debug for Bundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bundle")
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl Bundle {
    /// The Key_IDs in the order of the packet.
    pub fn key_ids(&self) -> Vec<[u8; 4]> {
        self.entries.iter().map(|(k, _)| *k).collect()
    }
}

/// The generation loop of `_issue_tx` (`protocol_b1b.py:226-239`,
/// `protocol_bob_contact.py:185-194`): a random 4-byte Key_ID, skipped while `taken` (the live
/// Key_IDs of the contact) or already drawn; a random X25519 private key (`X25519PrivateKey.generate`).
pub fn generate_bundle<G: EpochRandom + ?Sized>(
    rng: &mut G,
    mut taken: impl FnMut(&[u8; 4]) -> bool,
) -> Result<Bundle, ContactError> {
    let mut entries: Vec<([u8; 4], Key32)> = Vec::with_capacity(ISSUE_KEY_COUNT);
    let mut keys = Box::new([0u8; KEYS_LEN]);
    while entries.len() < ISSUE_KEY_COUNT {
        let mut key_id = [0u8; 4];
        rng.fill(&mut key_id);
        if taken(&key_id) || entries.iter().any(|(k, _)| *k == key_id) {
            continue;
        }
        let mut raw = Zeroizing::new([0u8; 32]);
        rng.fill(raw.as_mut());
        let public = hpke::public_from_private(raw.as_ref()).map_err(ContactError::Hpke)?;
        let off = entries.len() * KEY_ENTRY_LEN;
        keys[off..off + 4].copy_from_slice(&key_id);
        keys[off + 4..off + KEY_ENTRY_LEN].copy_from_slice(&public);
        entries.push((key_id, Key32::from_array(*raw)));
    }
    Ok(Bundle { entries, keys })
}

/// `Issued` (`protocol_b1b.py:60-64`) / `IssuedContact` (`protocol_bob_contact.py:100-104`): the
/// ready RES_BUNDLE (3732 B) or RES_CONTACT (3731 B) and the Key_IDs in the order of the packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    pub response: Vec<u8>,
    pub key_ids: Vec<[u8; 4]>,
}

// ------------------------------------------------------------------------- BobIssuer

/// `BobIssuer` (`protocol_b1b.py:67-102`): the seed of IK_B (its own copy, erased by
/// [`close`](Self::close) and on drop) and the signatures of the replies.
pub struct BobIssuer {
    own_ik: Ik,
    seed: Option<Key32>,
}

impl fmt::Debug for BobIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BobIssuer")
            .field("closed", &self.seed.is_none())
            .finish_non_exhaustive()
    }
}

impl BobIssuer {
    /// `BobIssuer.__init__`: the seed must give the node IK, else `seed does not match the node IK`
    /// (`ValueError("seed: 32 bytes")` is unrepresentable: [`Key32`]).
    pub fn new(own_ik: Ik, seed: Key32) -> Result<Self, ContactError> {
        if ed25519::public_from_seed(&seed) != own_ik {
            return Err(ContactError::SeedMismatch);
        }
        Ok(BobIssuer {
            own_ik,
            seed: Some(seed),
        })
    }

    /// The public IK of this node.
    pub fn own_ik(&self) -> &Ik {
        &self.own_ik
    }

    /// `close`: the seed is erased; a repeat does nothing; no signature afterwards.
    pub fn close(&mut self) {
        self.seed = None;
    }

    /// `_sign`: after [`close`](Self::close) — `BobIssuer closed: seed wiped`.
    fn sign(&self, signed: &[u8]) -> Result<[u8; 64], ContactError> {
        let seed = self.seed.as_ref().ok_or(ContactError::Closed)?;
        Ok(ed25519::sign(seed, signed))
    }

    /// RES_BUNDLE of `_issue_tx` (`protocol_b1b.py:239-242`): flags 0, signed by IK_B over
    /// `signed_res_bundle(IK_A, IK_B, nonce_A, 0, keys)`.
    pub fn assemble_res_bundle(
        &self,
        ik_a: &Ik,
        nonce_a: &Nonce,
        bundle: &Bundle,
    ) -> Result<Issued, ContactError> {
        check_bundle(bundle)?;
        let signed = signed_res_bundle(ik_a, &self.own_ik, nonce_a, 0, &bundle.keys);
        let sig = self.sign(&signed)?;
        let response = build_res_bundle(&self.own_ik, nonce_a, 0, &bundle.keys, &sig)
            .map_err(|_| ContactError::PoolNotComplete)?;
        Ok(Issued {
            response,
            key_ids: bundle.key_ids(),
        })
    }

    /// RES_CONTACT of `protocol_bob_contact._issue_tx` (`:204-210`): signed by IK_B over
    /// `signed_res_contact(IK_A, IK_B, nonce_A, keys)` (section 8), 3731 bytes.
    pub fn assemble_res_contact(
        &self,
        ik_a: &Ik,
        nonce_a: &Nonce,
        bundle: &Bundle,
    ) -> Result<Issued, ContactError> {
        check_bundle(bundle)?;
        let signed = signed_res_contact(ik_a, &self.own_ik, nonce_a, &bundle.keys);
        let sig = self.sign(&signed)?;
        Ok(Issued {
            response: build_res_contact(&self.own_ik, nonce_a, &bundle.keys, &sig),
            key_ids: bundle.key_ids(),
        })
    }

    /// `request_pool_after_reset` (`protocol_b1b.py:171-193`) with `open_request`
    /// (`protocol_a.py:1190-1224`): a fresh nonce_A from `rng`; the floor of the own IK raised
    /// (its own transaction), `now = peek(own IK).now`; ONE transaction: the open requests to
    /// `ik_a` deleted, the request (kind 1, `opened_at = now`, `expires_at = now + Q`) inserted.
    /// `created_at` = `opened_at`, flags 0, signed by the own IK. A failed signature deletes the
    /// request. Returns REQ_BUNDLE (171 B); nothing is sent.
    pub fn request_pool_after_reset<G: EpochRandom + ?Sized>(
        &self,
        store: &mut WriteStore,
        rng: &mut G,
        ik_a: &Ik,
        system_time: u64,
    ) -> Result<Vec<u8>, ContactError> {
        let mut nonce_a: Nonce = [0u8; 32];
        rng.fill(&mut nonce_a);
        let now = advance(store, &self.own_ik, system_time)?.now();
        let opened = now as i64; // <= 2^62
        let expires = (now + PENDING_TTL_REQ_BUNDLE_MS) as i64;
        with_write_transaction(store, |tx| {
            tx.pending_delete_peer(ik_a)?;
            tx.pending_insert(
                &nonce_a,
                i64::from(KIND_REQ_BUNDLE),
                Some(ik_a),
                opened,
                expires,
            )
        })?;
        let signed = signed_req_bundle(&self.own_ik, ik_a, now, &nonce_a, 0);
        let built = self.sign(&signed).and_then(|sig| {
            build_req_bundle(&self.own_ik, ik_a, now, &nonce_a, 0, &sig)
                .map_err(|_| ContactError::PoolNotComplete)
        });
        match built {
            Ok(b) => Ok(b),
            Err(e) => {
                with_write_transaction(store, |tx| tx.pending_delete_nonce(&nonce_a))?;
                Err(e)
            }
        }
    }
}

/// `PoolEmptyError` (`protocol_bob_contact.py:201-206`): exactly 100 distinct Key_IDs.
fn check_bundle(bundle: &Bundle) -> Result<(), ContactError> {
    let ids = bundle.key_ids();
    let distinct = ids.iter().enumerate().all(|(i, k)| !ids[..i].contains(k));
    if ids.len() != ISSUE_KEY_COUNT || !distinct {
        return Err(ContactError::PoolNotComplete);
    }
    Ok(())
}

// ======================================================================= task 225b: the issue

/// `protocol_a.py:174`: `NONCE_RETENTION_MS = W + D` (11.3), the period of a nonce_A record from
/// `created_at`.
pub const NONCE_RETENTION_MS: u64 = W_MS + D_MS;
/// `protocol_a.py:186`: `HARD_RESET_TTL_MS = W` (12.6): the waiting state lives until
/// `created_at + W`.
pub const HARD_RESET_TTL_MS: u64 = W_MS;
/// `protocol_a.py:194`: `PHR_LEN_HARD_RESET = wire.REQ_BUNDLE_LEN` (171, scenario A).
pub const PHR_LEN_HARD_RESET: usize = REQ_BUNDLE_LEN;
/// `protocol_b1b.py:166`: the event of a confirmed Hard Reset.
pub const HARD_RESET_CONFIRMED: &str = "HARD_RESET_CONFIRMED";
/// `protocol_a.py:1060`: the contact of the waiting state was removed.
pub const HARD_RESET_UNKNOWN_SENDER: &str = "HARD_RESET_UNKNOWN_SENDER";
/// `protocol_a.py:1070`: the repeated signature check of the saved packet failed.
pub const HARD_RESET_BAD_SIGNATURE: &str = "HARD_RESET_BAD_SIGNATURE";
/// `protocol_a.py:917-919`: `hold_hard_reset` with a packet other than the verified request.
pub const ERR_HOLD_PACKET_MISMATCH: &str =
    "REQ_BUNDLE: the packet does not match the verified request";
/// `protocol_a.py:535` (`_blob(raw, wire.REQ_BUNDLE_LEN, "REQ_BUNDLE")`).
pub const ERR_HOLD_PACKET_LENGTH: &str = "REQ_BUNDLE: expected 171 bytes";
/// `protocol_a.py:872`: `bob_reserve(hard_reset_confirmed=True)` for a request without the flag.
pub const ERR_CONFIRMED_WITHOUT_FLAG: &str =
    "hard_reset_confirmed: request without HARD_RESET_FLAG";

/// The internal error text of a rolled-back transaction whose real error is a [`ContactError`]
/// (never returned).
const ROLLBACK_TEXT: &str = "contact issue aborted";

/// `_store_integrity_code` / `_store_integrity_raise_event` (`protocol_a.py:396-450`): the event
/// of a `RowMacError` (by table, else `STORE_INTEGRITY_FAILED`) or of a `CorruptedStoreError`
/// (`STORE_INTEGRITY_FAILED`); `None` for every other error.
pub(crate) fn integrity_event(e: &StoreError) -> Option<&'static str> {
    let src = match e {
        StoreError::WithEvents { source, .. } => source.as_ref(),
        other => other,
    };
    match src {
        StoreError::RowMac { table, .. } => Some(match *table {
            t if t == TABLE_PREKEYS => STORE_INTEGRITY_PREKEYS,
            t if t == TABLE_EPOCH_KEYS => STORE_INTEGRITY_EPOCH,
            t if t == TABLE_ALICE_POOL => STORE_INTEGRITY_ALICE_POOL,
            t if t == TABLE_PENDING_HARD_RESET => STORE_INTEGRITY_PENDING_HARD_RESET,
            _ => STORE_INTEGRITY_FAILED,
        }),
        StoreError::Corrupted(_) | StoreError::Layout { .. } | StoreError::VersionChanged => {
            Some(STORE_INTEGRITY_FAILED)
        }
        _ => None,
    }
}

/// `_drop_store_integrity` (`protocol_a.py:425-435`): DROP `STORE_FAILED` with the one event for
/// `RowMacError` / `CorruptedStoreError`; any other error stays an error.
fn drop_store_integrity(e: ContactError) -> Result<BundleDecision, ContactError> {
    let ContactError::Store(s) = e else {
        return Err(e);
    };
    match integrity_event(&s) {
        Some(code) => {
            let mut d = BundleDecision::drop(Reason::StoreFailed);
            d.events.push(code);
            Ok(d)
        }
        None => Err(ContactError::Store(s)),
    }
}

/// ONE write transaction whose body fails with a [`ContactError`]: a store error rolls back and
/// is returned as [`ContactError::Store`]; any other error also rolls back and is returned
/// as it is.
pub(crate) fn contact_tx<T>(
    store: &mut WriteStore,
    body: impl FnOnce(&mut WriteTx<'_>) -> Result<T, ContactError>,
) -> Result<T, ContactError> {
    let mut failure: Option<ContactError> = None;
    let r = with_write_transaction(store, |tx| {
        body(tx).map_err(|e| match e {
            ContactError::Store(s) => s,
            other => {
                failure = Some(other);
                StoreError::Storage(ROLLBACK_TEXT)
            }
        })
    });
    match r {
        Ok(v) => Ok(v),
        Err(e) => Err(failure.take().unwrap_or(ContactError::Store(e))),
    }
}

/// `advance(ik, system_time).now` inside the transaction (`protocol_a.py:742-753`): the floor of
/// `ik` raised, `now = max(floor, system_time)`.
pub(crate) fn advance_tx(
    tx: &mut WriteTx<'_>,
    ik: &Ik,
    system_time: u64,
) -> Result<u64, ContactError> {
    let system_time = check_time(system_time, "system_time")?;
    tx.floor_advance(ik, system_time as i64)?; // <= 2^62
    peek_tx(tx, ik, system_time)
}

/// `peek(ik, system_time).now` inside the transaction (`protocol_a.py:732-740`).
pub(crate) fn peek_tx(tx: &WriteTx<'_>, ik: &Ik, system_time: u64) -> Result<u64, ContactError> {
    let system_time = check_time(system_time, "system_time")?;
    let floor = tx.time_floor_get(Some(ik))?;
    Ok(u64::try_from(floor).unwrap_or(0).max(system_time))
}

/// `_nonce_insert` (`protocol_a.py:1074-1081`): nonce_A to the cache with the period
/// `created_at + W + D`. `false` — already there (a repeat).
pub(crate) fn nonce_insert(
    tx: &mut WriteTx<'_>,
    ik_a: &Ik,
    nonce_a: &Nonce,
    created_at: i64,
) -> Result<bool, StoreError> {
    let expires = created_at.saturating_add(NONCE_RETENTION_MS as i64);
    tx.nonce_cache_insert(ik_a, nonce_a, created_at, expires)
}

/// `_phr_row` (`protocol_a.py:903-910`): the waiting row of the contact only if its `request` is
/// `length` bytes; the row MAC and the state MAC are checked by `pending_hard_reset_get`.
pub(crate) fn phr_row(
    tx: &WriteTx<'_>,
    ik: &Ik,
    length: usize,
) -> Result<Option<PendingHardResetRow>, StoreError> {
    Ok(tx
        .pending_hard_reset_get(ik)?
        .filter(|r| r.request.len() == length))
}

/// `_bob_check` inside the transaction (the reads of [`WriteTx`]).
fn bob_check_tx(
    tx: &WriteTx<'_>,
    p: ReqBundle,
    now: u64,
    hard_reset_confirmed: bool,
) -> Result<BundleDecision, StoreError> {
    bob_check_with(
        |ik, n| tx.nonce_cache_seen(ik, n),
        // задача 296: восстановленная нода — первая выдача контакту без кулдауна (признак и отметка в сторе)
        |ik| {
            if tx.restored_flag_get()? && !tx.restored_free_used(ik)? {
                Ok(None)
            } else {
                tx.bob_cooldown_get(ik)
            }
        },
        p,
        now,
        hard_reset_confirmed,
    )
}

/// `bob_reserve` (`protocol_a.py:852-875`) with `_settle_pending_hard_reset` (`:877-901`), inside
/// the issue transaction: the floor raised; `_bob_check` repeated (a race); ACCEPT writes nonce_A
/// (a lost race — DROP `NONCE_REPLAY`) and the cooldown (`now`), then settles the waiting state:
/// confirmed — the row (IK_A, nonce_A) of scenario A is deleted, else
/// [`ContactError::HardResetNotPending`]; an ordinary issue — a live waiting state of scenario A
/// is deleted and its nonce_A burned (`created_at + W + D`).
fn bob_reserve(
    tx: &mut WriteTx<'_>,
    p: ReqBundle,
    system_time: u64,
    hard_reset_confirmed: bool,
) -> Result<BundleDecision, ContactError> {
    let now = advance_tx(tx, &p.ik_a, system_time)?;
    let d = bob_check_tx(tx, p, now, hard_reset_confirmed)?;
    if d.action != Action::Accept {
        return Ok(d);
    }
    let Some(p) = d.packet else {
        return Ok(d);
    };
    if hard_reset_confirmed && p.flags & FLAG_HARD_RESET == 0 {
        return Err(ContactError::Value(ERR_CONFIRMED_WITHOUT_FLAG));
    }
    if !nonce_insert(tx, &p.ik_a, &p.nonce_a, p.created_at as i64)? {
        return Ok(BundleDecision::drop(Reason::NonceReplay));
    }
    if tx.restored_flag_get()? {
        tx.restored_free_mark(&p.ik_a)?; // задача 296: первая выдача контакту сделана
    }
    tx.bob_cooldown_put(&p.ik_a, now as i64)?;
    // _settle_pending_hard_reset
    let row = phr_row(tx, &p.ik_a, PHR_LEN_HARD_RESET)?;
    if hard_reset_confirmed {
        match row {
            Some(r)
                if r.nonce_a == p.nonce_a
                    && tx.pending_hard_reset_delete(&p.ik_a, Some(&p.nonce_a))? == 1 => {}
            _ => return Err(ContactError::HardResetNotPending),
        }
    } else if let Some(r) = row {
        tx.pending_hard_reset_delete(&p.ik_a, None)?;
        nonce_insert(tx, &p.ik_a, &r.nonce_a, r.created_at_ms)?;
    }
    Ok(BundleDecision::new(Action::Accept, Reason::Ok, Some(p)))
}

impl BobIssuer {
    /// `handle_req_bundle` (`protocol_b1b.py:104-121`): [`check_req_bundle`]; DROP
    /// `HARD_RESET_UNCONFIRMED` → [`hold_hard_reset`]; another refusal — as it is; ACCEPT → the
    /// issue (`_issue`, one transaction). A `RowMacError` / `CorruptedStoreError` of the issue —
    /// [`ContactError::Integrity`] (rolled back, the one event).
    #[allow(clippy::too_many_arguments)]
    pub fn handle_req_bundle<V: Ed25519Verifier + ?Sized, R: PartAReads + ?Sized, G>(
        &self,
        store: &mut WriteStore,
        reads: &R,
        verifier: &V,
        rng: &mut G,
        data: &[u8],
        system_time: u64,
        is_known_contact: impl FnOnce(&Ik) -> bool,
    ) -> Result<BundleDecision, ContactError>
    where
        G: EpochRandom + ?Sized,
    {
        let d = check_req_bundle(
            store,
            reads,
            verifier,
            &self.own_ik,
            data,
            system_time,
            is_known_contact,
        )?;
        if d.reason == Reason::HardResetUnconfirmed {
            let Some(p) = d.packet else {
                return Ok(d);
            };
            return hold_hard_reset(store, &self.own_ik, &p, data, system_time);
        }
        if d.action != Action::Accept {
            return Ok(d);
        }
        let Some(p) = d.packet else {
            return Ok(d);
        };
        self.issue(store, rng, p, system_time, false)
    }

    /// `_issue` (`protocol_b1b.py:197-210`): [`issue_tx`](Self::issue_tx); a `RowMacError` /
    /// `CorruptedStoreError` — after the rollback [`ContactError::Integrity`] with the one event.
    fn issue<G: EpochRandom + ?Sized>(
        &self,
        store: &mut WriteStore,
        rng: &mut G,
        p: ReqBundle,
        system_time: u64,
        hard_reset_confirmed: bool,
    ) -> Result<BundleDecision, ContactError> {
        match self.issue_tx(store, rng, p, system_time, hard_reset_confirmed) {
            Err(ContactError::Store(s)) => match integrity_event(&s) {
                Some(event) => Err(ContactError::Integrity { event, source: s }),
                None => Err(ContactError::Store(s)),
            },
            other => other,
        }
    }

    /// `BobIssuer._issue_tx` (`protocol_b1b.py:212-259`): ONE transaction — [`bob_reserve`]
    /// (nonce_A, the cooldown, the waiting state; not ACCEPT — returned as it is, and for a
    /// confirmation with `NONCE_REPLAY` the waiting row (IK_A, nonce_A) is deleted) → the Key_IDs
    /// of the contact (all, and the ACTIVE ones) → 100 new X25519 pairs ([`generate_bundle`]) →
    /// the signature of RES_BUNDLE (flags 0) → the 100 private keys written ACTIVE → the former
    /// ACTIVE → DEPRECATED with `deprecated_at_ms = peek(IK_A).now` → for a confirmation Alice's
    /// AVAILABLE keys of the contact → DEPRECATED (`alice_deprecate_available`). Any failure
    /// rolls everything back.
    fn issue_tx<G: EpochRandom + ?Sized>(
        &self,
        store: &mut WriteStore,
        rng: &mut G,
        p: ReqBundle,
        system_time: u64,
        hard_reset_confirmed: bool,
    ) -> Result<BundleDecision, ContactError> {
        let contact = p.ik_a;
        let nonce_a = p.nonce_a;
        contact_tx(store, |tx| {
            let reserved = bob_reserve(tx, p, system_time, hard_reset_confirmed)?;
            if reserved.action != Action::Accept {
                if hard_reset_confirmed && reserved.reason == Reason::NonceReplay {
                    // nonce_A is already burned: this waiting state can never be confirmed
                    tx.pending_hard_reset_delete(&contact, Some(&nonce_a))?;
                }
                return Ok(reserved);
            }
            let taken = tx.list_key_ids(&contact, None)?;
            let old_active = tx.list_key_ids(&contact, Some(PrekeyStatus::Active))?;
            let bundle = generate_bundle(rng, |k| taken.contains(k))?;
            let issued = self.assemble_res_bundle(&contact, &nonce_a, &bundle)?;
            for (key_id, private) in &bundle.entries {
                tx.put_prekey(&contact, key_id, private, PrekeyStatus::Active)?;
            }
            let now_ms = peek_tx(tx, &contact, system_time)? as i64;
            for key_id in &old_active {
                tx.set_prekey_status(&contact, key_id, PrekeyStatus::Deprecated, Some(now_ms))?;
            }
            if hard_reset_confirmed {
                tx.alice_deprecate_available(&contact, now_ms)?;
            }
            let mut d = BundleDecision::new(Action::Accept, Reason::Ok, None);
            d.issued = Some(issued);
            Ok(d)
        })
    }

    /// `BobIssuer.confirm_hard_reset` (`protocol_b1b.py:123-169`), "Accept" on the Hard Reset
    /// screen: [`hard_reset_prepare`] (not ACCEPT — returned as it is) → the issue with
    /// `hard_reset_confirmed` (the waiting state deleted in the same transaction). A
    /// `RowMacError` / `CorruptedStoreError` of the issue — DROP `STORE_FAILED` with the one
    /// event (the waiting state stays). ACCEPT — the event `HARD_RESET_CONFIRMED`;
    /// REPLY_RATE_LIMITED — DROP `RATE_LIMITED` with the [`RateLimited`] (no ERR_RATE_LIMITED to
    /// Alice). [`ContactError::HardResetNotPending`] — no waiting state with this pair.
    #[allow(clippy::too_many_arguments)]
    pub fn confirm_hard_reset<V: Ed25519Verifier + ?Sized, G: EpochRandom + ?Sized>(
        &self,
        store: &mut WriteStore,
        verifier: &V,
        rng: &mut G,
        ik_a: &Ik,
        nonce_a: &Nonce,
        system_time: u64,
        is_known_contact: impl FnOnce(&Ik) -> bool,
    ) -> Result<BundleDecision, ContactError> {
        let d = hard_reset_prepare(
            store,
            verifier,
            &self.own_ik,
            ik_a,
            nonce_a,
            system_time,
            is_known_contact,
        )?;
        if d.action != Action::Accept {
            return Ok(d);
        }
        let Some(p) = d.packet else {
            return Ok(d);
        };
        let mut d = match self.issue(store, rng, p, system_time, true) {
            Ok(d) => d,
            Err(ContactError::Integrity { event, .. }) => {
                let mut d = BundleDecision::drop(Reason::StoreFailed);
                d.events.push(event);
                return Ok(d);
            }
            Err(e) => return Err(e),
        };
        if d.action == Action::Accept {
            d.events.push(HARD_RESET_CONFIRMED);
        } else if d.reason == Reason::RateLimited {
            d.action = Action::Drop; // no ERR_RATE_LIMITED to Alice
        }
        Ok(d)
    }
}

/// `hold_hard_reset` (`protocol_a.py:915-967`): the waiting state of the Hard Reset confirmation
/// (12.6). `raw` must be the 171 bytes of the verified request `p` addressed to `own_ik`
/// (`ValueError`). ONE transaction: the floor raised; `_bob_check` repeated (not DROP
/// `HARD_RESET_UNCONFIRMED` — returned as it is); the same nonce_A — nothing written; another
/// nonce_A with `created_at` not greater — DROP `HARD_RESET_SUPERSEDED`; a newer one — the old
/// nonce_A burned and the row replaced; no row — inserted (`received_at = now`, `expires_at =
/// created_at + W`). Returns DROP `HARD_RESET_UNCONFIRMED` with the request. A `RowMacError` /
/// `CorruptedStoreError` — DROP `STORE_FAILED` with the one event (rolled back as a whole).
pub fn hold_hard_reset(
    store: &mut WriteStore,
    own_ik: &Ik,
    p: &ReqBundle,
    raw: &[u8],
    system_time: u64,
) -> Result<BundleDecision, ContactError> {
    if raw.len() != REQ_BUNDLE_LEN {
        return Err(ContactError::Value(ERR_HOLD_PACKET_LENGTH));
    }
    let parsed = parse_req_bundle(raw).map_err(ContactError::Parse)?;
    if (
        parsed.ik_a,
        parsed.ik_b,
        parsed.nonce_a,
        parsed.created_at,
        parsed.flags,
    ) != (p.ik_a, p.ik_b, p.nonce_a, p.created_at, p.flags)
        || &p.ik_b != own_ik
    {
        return Err(ContactError::Value(ERR_HOLD_PACKET_MISMATCH));
    }
    let result = contact_tx(store, |tx| {
        let now = advance_tx(tx, &p.ik_a, system_time)?;
        let d = bob_check_tx(tx, p.clone(), now, false)?;
        if d.reason != Reason::HardResetUnconfirmed {
            return Ok(d);
        }
        let row = phr_row(tx, &p.ik_a, PHR_LEN_HARD_RESET)?;
        if let Some(r) = &row {
            if r.nonce_a == p.nonce_a {
                return Ok(d); // the same waiting state
            }
            if i128::from(p.created_at) <= i128::from(r.created_at_ms) {
                return Ok(BundleDecision::new(
                    Action::Drop,
                    Reason::HardResetSuperseded,
                    Some(p.clone()),
                ));
            }
            nonce_insert(tx, &p.ik_a, &r.nonce_a, r.created_at_ms)?; // the old nonce_A annulled
        }
        let created = p.created_at as i64; // in the window: <= 2^62 + D
        tx.pending_hard_reset_put(
            &p.ik_a,
            &p.nonce_a,
            created,
            now as i64,
            created.saturating_add(HARD_RESET_TTL_MS as i64),
            raw,
        )?;
        Ok(d)
    });
    result.or_else(drop_store_integrity)
}

/// `hard_reset_prepare` (`protocol_a.py:1011-1072`): the checks of "Accept" before the issue
/// transaction (each read or write in its own transaction, Python autocommit): no row (IK_A,
/// nonce_A) of scenario A — [`ContactError::HardResetNotPending`]; the contact removed — the row
/// deleted, the event `HARD_RESET_UNKNOWN_SENDER`, DROP `UNKNOWN_SENDER`; the repeated signature
/// check of the saved packet against the columns and the flag fails — the row deleted, the event
/// `HARD_RESET_BAD_SIGNATURE`, DROP `BAD_SIGNATURE` (the library unavailable —
/// [`ContactError::LibraryUnavailable`], nothing written); the floor raised; FUTURE — DROP
/// `FUTURE` (the row stays); EXPIRED — the row deleted, REPLY_STALE `EXPIRED` or DROP
/// `ERR_THROTTLED`; ACCEPT with the request. A `RowMacError` / `CorruptedStoreError` — DROP
/// `STORE_FAILED` with the one event.
pub fn hard_reset_prepare<V: Ed25519Verifier + ?Sized>(
    store: &mut WriteStore,
    verifier: &V,
    own_ik: &Ik,
    ik_a: &Ik,
    nonce_a: &Nonce,
    system_time: u64,
    is_known_contact: impl FnOnce(&Ik) -> bool,
) -> Result<BundleDecision, ContactError> {
    let system_time = check_time(system_time, "system_time")?;
    hard_reset_prepare_inner(
        store,
        verifier,
        own_ik,
        ik_a,
        nonce_a,
        system_time,
        is_known_contact,
    )
    .or_else(drop_store_integrity)
}

fn hard_reset_prepare_inner<V: Ed25519Verifier + ?Sized>(
    store: &mut WriteStore,
    verifier: &V,
    own_ik: &Ik,
    ik_a: &Ik,
    nonce_a: &Nonce,
    system_time: u64,
    is_known_contact: impl FnOnce(&Ik) -> bool,
) -> Result<BundleDecision, ContactError> {
    let row = with_write_transaction(store, |tx| phr_row(tx, ik_a, PHR_LEN_HARD_RESET))?;
    let row = match row {
        Some(r) if &r.nonce_a == nonce_a => r,
        _ => return Err(ContactError::HardResetNotPending),
    };
    let discard = |store: &mut WriteStore| {
        with_write_transaction(store, |tx| {
            tx.pending_hard_reset_delete(ik_a, Some(nonce_a))
        })
    };
    if !is_known_contact(ik_a) {
        discard(store)?;
        let mut d = BundleDecision::drop(Reason::UnknownSender);
        d.events.push(HARD_RESET_UNKNOWN_SENDER);
        return Ok(d);
    }
    let p = match verify_req_bundle(verifier, &row.request, own_ik) {
        Ok(p) => Some(p),
        Err(VerifyError::LibraryUnavailable) => return Err(ContactError::LibraryUnavailable),
        Err(_) => None,
    };
    let p = match p {
        Some(p)
            if (p.ik_a, p.ik_b, p.nonce_a) == (*ik_a, *own_ik, *nonce_a)
                && i128::from(p.created_at) == i128::from(row.created_at_ms)
                && p.flags & FLAG_HARD_RESET != 0 =>
        {
            p
        }
        _ => {
            discard(store)?;
            let mut d = BundleDecision::drop(Reason::BadSignature);
            d.events.push(HARD_RESET_BAD_SIGNATURE);
            return Ok(d);
        }
    };
    let view = advance(store, ik_a, system_time)?; // after the signature
    match check_created_at(p.created_at, &view) {
        Window::Future => Ok(BundleDecision::drop(Reason::Future)),
        Window::Expired => {
            discard(store)?;
            if !err_allowed(store, ik_a, view.now() as i64)? {
                return Ok(BundleDecision::drop(Reason::ErrThrottled));
            }
            Ok(BundleDecision::new(
                Action::ReplyStale,
                Reason::Expired,
                Some(p),
            ))
        }
        Window::Ok => Ok(BundleDecision::new(Action::Accept, Reason::Ok, Some(p))),
    }
}

// ---------------------------------------------------------------------- RES_CONTACT issue

/// The result of [`issue_res_contact`] (`protocol_bob_contact.issue_res_contact`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContactIssue {
    /// The decision of [`check_req_contact`] when it is not ACCEPT (Silent Drop, nothing
    /// written).
    Refused(ContactDecision),
    /// DROP `ContactIssueReason.KNOWN_CONTACT`: IK_A is already known (before the transaction or
    /// inside it — a race with another "Accept"); nothing written.
    KnownContact,
    /// ACCEPT/OK with `IssuedContact`: RES_CONTACT (3731 B) and the Key_IDs in order.
    Issued(Issued),
}

/// `issue_res_contact` (`protocol_bob_contact.py:130-173`) with `_issue_tx` (`:176-216`): the
/// seed must give `own_ik` (`seed does not match the node IK`); [`check_req_contact`] (not ACCEPT
/// — [`ContactIssue::Refused`]); a known IK_A — [`ContactIssue::KnownContact`]; then ONE
/// transaction: the known check repeated → the Key_IDs of the contact → 100 new pairs → written
/// ACTIVE → the ACTIVE Key_IDs must be exactly the 100 new ones (else `PoolEmptyError`
/// [`ContactError::PoolNotComplete`], rolled back) → the signature over `signed_res_contact`
/// (section 8) → RES_CONTACT and its layout check. `is_known_contact = None` — the store's
/// `has_contact` (inside the transaction for the repeat). A `RowMacError` /
/// `CorruptedStoreError` — [`ContactError::Integrity`] after the rollback.
#[allow(clippy::too_many_arguments)]
pub fn issue_res_contact<V, R, G>(
    store: &mut WriteStore,
    reads: &R,
    verifier: &V,
    rng: &mut G,
    own_ik: &Ik,
    own_seed: &Key32,
    req_contact: &[u8],
    system_time: u64,
    is_known_contact: Option<&dyn Fn(&Ik) -> bool>,
) -> Result<ContactIssue, ContactError>
where
    V: Ed25519Verifier + ?Sized,
    R: PartAReads + ?Sized,
    G: EpochRandom + ?Sized,
{
    if &ed25519::public_from_seed(own_seed) != own_ik {
        return Err(ContactError::SeedMismatch);
    }
    let d = check_req_contact(store, reads, verifier, req_contact, system_time)?;
    if d.action != Action::Accept {
        return Ok(ContactIssue::Refused(d));
    }
    let Some(p) = d.packet else {
        return Ok(ContactIssue::Refused(d));
    };
    let known = match is_known_contact {
        Some(f) => f(&p.ik_a),
        None => with_write_transaction(store, |tx| tx.has_contact(&p.ik_a))?,
    };
    if known {
        return Ok(ContactIssue::KnownContact);
    }
    let contact = p.ik_a;
    let nonce_a = p.nonce_a;
    let r = contact_tx(store, |tx| {
        let known = match is_known_contact {
            Some(f) => f(&contact),
            None => tx.has_contact(&contact)?,
        };
        if known {
            return Ok(ContactIssue::KnownContact); // a race: another "Accept" was earlier
        }
        let taken = tx.list_key_ids(&contact, None)?;
        let bundle = generate_bundle(rng, |k| taken.contains(k))?;
        for (key_id, private) in &bundle.entries {
            tx.put_prekey(&contact, key_id, private, PrekeyStatus::Active)?;
        }
        let key_ids = bundle.key_ids();
        let active = tx.list_key_ids(&contact, Some(PrekeyStatus::Active))?;
        if active.len() != ISSUE_KEY_COUNT || active.iter().any(|k| !key_ids.contains(k)) {
            return Err(ContactError::PoolNotComplete);
        }
        let signed = signed_res_contact(&contact, own_ik, &nonce_a, &bundle.keys);
        let sig = ed25519::sign(own_seed, &signed);
        let response = build_res_contact(own_ik, &nonce_a, &bundle.keys, &sig);
        parse_res_contact(&response).map_err(ContactError::Parse)?;
        Ok(ContactIssue::Issued(Issued { response, key_ids }))
    });
    match r {
        Err(ContactError::Store(s)) => match integrity_event(&s) {
            Some(event) => Err(ContactError::Integrity { event, source: s }),
            None => Err(ContactError::Store(s)),
        },
        other => other,
    }
}
