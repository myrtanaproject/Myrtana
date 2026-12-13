//! Receipt of DATA_ENVELOPE (`protocol_a.py` of format 2, part 2): `check_envelope`
//! (`protocol_a.py:1655-1686`) and `receive_envelope` (`:1690-1854`) — the window, the signature,
//! the msg_id cache (11.4), the epoch (17.3), the HPKE opening of a new epoch, the ACK.
//!
//! # Transactions (as Python)
//!
//! Python writes in up to four separate steps; the same split is kept here:
//!
//! 1. before the signature — only a read of the floor of IK_S (`peek`); nothing is written;
//! 2. after the signature — `advance(IK_S)` (the floor, `floor_advance`), its own transaction
//!    (Python: autocommit outside `store.transaction()`); then, for an expired window only,
//!    `_err_allowed` (its own transaction, `err_throttle`);
//! 3. ONE transaction `store.transaction()` (`:1731-1836`): the msg_id cache, the epoch, the
//!    pre-key, `epoch_put`, `mark_prekey_used`, `msg_id_insert`, `messages_put`, the ACK. A Python
//!    `return` inside the `with` COMMITs what was written before it: for IS_EPOCH_INIT the floor of
//!    the own IK (`advance(own_ik)`, `:1746`) stays written also on `BAD_MAC` and on `KEY_LOST`;
//!    nothing else is written before a refusal. An exception ROLLs everything back;
//! 4. after the transaction, only for `KEY_LOST` of IS_EPOCH_INIT — `_err_allowed` (its own
//!    transaction, `:1850-1853`).
//!
//! # Store errors (`:1837-1840`)
//!
//! Inside the transaction: a row or state MAC (`RowMacError`), a layout error
//! (`CorruptedStoreError`) — DROP `STORE_FAILED` and one event by table
//! (`STORE_INTEGRITY_PREKEYS` / `_EPOCH` / `_ALICE_POOL` / `_PENDING_HARD_RESET`, otherwise
//! `STORE_INTEGRITY_FAILED`); any other store / SQLite error — DROP `STORE_FAILED` without an
//! event. What Python does not catch (`ValueError` → [`StoreError::InvalidInput`],
//! [`StoreError::Crypto`], `InvalidTag` outside the pre-key, a failed ACK signer) leaves as
//! [`ReceiveError`] after the rollback. Store errors of steps 1, 2 and 4 are not caught in Python
//! either: [`ReceiveError::Store`].
//!
//! The module writes no log: the event codes of Python (`security_event`, the `LIBRARY_UNAVAILABLE`
//! record) are returned in [`Decision::events`], only the codes.
//!
//! # Differences from Python
//!
//! - One [`WriteStore`] (Python passes `store` and keeps `self._store`; they are the same object
//!   in the node).
//! - The A4 branch (`:1761-1764`, a DEPRECATED mark that is not an integer 0..2^63-1): the Rust
//!   store refuses such a row in `get_prekey_meta` itself (`RowMacError` of `prekeys`), so the
//!   decision and the event are the same (DROP `STORE_FAILED`, `STORE_INTEGRITY_PREKEYS`), but the
//!   transaction is rolled back (Python commits the floor of the own IK there).
//! - The signers return `None` on failure; a failed ACK signer is [`ReceiveError::AckSigner`]
//!   (Python: the signer's exception, after the rollback).

use std::fmt;

use myrtana_crypto::{Key32, hpke};
use myrtana_store::StoreError;
use myrtana_store::mac::{MessageDirection, MessageStatus, PrekeyStatus};
use myrtana_store::read::{
    TABLE_ALICE_POOL, TABLE_EPOCH_KEYS, TABLE_PENDING_HARD_RESET, TABLE_PREKEYS,
};
use myrtana_store::write::{WriteStore, WriteTx, with_write_transaction};
use myrtana_wire::{
    Ed25519Verifier, Envelope, Ik, MsgId, Sig, VerifyError, build_ack_bundle, signed_ack_bundle,
    verify_envelope,
};
use zeroize::Zeroizing;

use crate::epoch::{EpochError, KEY_ID_LEN, chain_init, epoch_init_info, epoch_root, open_at};
use crate::incoming::{
    Action, D_MS, Reason, Reject, TimeInputError, TimeView, W_MS, Window, check_created_at,
    check_envelope_frame, check_envelope_not_expired, check_epoch_init, check_epoch_state,
    check_msg_index_max, check_msg_index_nonzero, check_not_future, check_time, is_epoch_init,
};

/// `protocol_a.py:184`: one outgoing ERR_* per IK per 10 minutes.
pub const ERR_THROTTLE_MS: u64 = 10 * 60 * 1000;
/// `protocol_a.py:185`: the TTL of the msg_id cache, W + D (11.4).
pub const MSG_ID_TTL_MS: u64 = W_MS + D_MS;
/// ACK_BUNDLE `ack_kind` (6): NEW — the delivery is accepted (`:1836`).
pub const ACK_NEW: u8 = 0x00;
/// ACK_BUNDLE `ack_kind` (6): DUPLICATE — a repeat of msg_id (`:1735`, `:1822`).
pub const ACK_DUPLICATE: u8 = 0x01;

/// `protocol_a.py:364`: the event of a damaged row of an unknown table / a layout error.
pub const STORE_INTEGRITY_FAILED: &str = "STORE_INTEGRITY_FAILED";
/// `protocol_a.py:388-393` (`STORE_INTEGRITY_CODES`).
pub const STORE_INTEGRITY_PREKEYS: &str = "STORE_INTEGRITY_PREKEYS";
pub const STORE_INTEGRITY_EPOCH: &str = "STORE_INTEGRITY_EPOCH";
pub const STORE_INTEGRITY_ALICE_POOL: &str = "STORE_INTEGRITY_ALICE_POOL";
pub const STORE_INTEGRITY_PENDING_HARD_RESET: &str = "STORE_INTEGRITY_PENDING_HARD_RESET";
/// `protocol_a.py:367`: the incoming text was not written to the chat; the receipt stands.
pub const MESSAGE_STORE_FAILED: &str = "MESSAGE_STORE_FAILED";
/// `protocol_a.py:517`: the log record of an unavailable signature library.
pub const LIBRARY_UNAVAILABLE: &str = "LIBRARY_UNAVAILABLE";

/// `_PrekeyBlobError` (`protocol_a.py:476-483`).
pub const ERR_PREKEY_BLOB: &str = "prekey blob cannot be decrypted";
/// `_PrekeyRowGoneError` (`protocol_a.py:486-496`).
pub const ERR_PREKEY_ROW_GONE: &str = "prekey row disappeared before the transition to USED";
/// `wire.build_ack_bundle` (`wire.py:232`): the signature is not 64 bytes.
pub const ERR_ACK_SIGNATURE: &str = "field size";

/// Internal: the text of the `StoreError` that rolls the transaction back for a failure that is
/// not a store error (the caller gets the original [`ReceiveError`], never this value).
const ROLLBACK_TEXT: &str = "envelope receipt aborted";

/// The `Decision` of Python (`protocol_a.py:318-334`) for an envelope.
pub struct Decision {
    pub action: Action,
    pub reason: Reason,
    /// The envelope: for ACCEPT and the REPLY_* decisions; `None` for every DROP (`_drop`).
    pub packet: Option<Envelope>,
    /// The decrypted text: only for ACCEPT of `receive_envelope`. Erased on drop.
    pub plaintext: Option<Zeroizing<Vec<u8>>>,
    /// ACK_BUNDLE (116 B) to the sender: NEW on ACCEPT, DUPLICATE on REPLY_ACK; `None` without an
    /// ACK signer or for the other decisions.
    pub ack: Option<Vec<u8>>,
    /// The codes of the security / log events of this decision, in the Python order (only the
    /// codes: no IK, no Key_ID, no content).
    pub events: Vec<&'static str>,
}

impl Decision {
    fn new(action: Action, reason: Reason, packet: Option<Envelope>) -> Self {
        Decision {
            action,
            reason,
            packet,
            plaintext: None,
            ack: None,
            events: Vec::new(),
        }
    }

    /// `_drop(reason)`: no packet.
    fn drop(reason: Reason) -> Self {
        Self::new(Action::Drop, reason, None)
    }

    /// A [`Reject`] of `incoming`: DROP without the packet, a REPLY_* with it.
    fn from_reject(r: Reject, p: Envelope) -> Self {
        if r.action == Action::Drop {
            Self::drop(r.reason)
        } else {
            Self::new(r.action, r.reason, Some(p))
        }
    }

    /// `Decision.accepted`.
    pub fn accepted(&self) -> bool {
        self.action == Action::Accept
    }
}

impl fmt::Debug for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decision")
            .field("action", &self.action)
            .field("reason", &self.reason)
            .field("packet", &self.packet.is_some())
            .field("plaintext", &self.plaintext.as_ref().map(|_| "redacted"))
            .field("ack", &self.ack.as_ref().map(Vec::len))
            .field("events", &self.events)
            .finish()
    }
}

/// What leaves `check_envelope` / `receive_envelope` as an exception in Python.
#[derive(Debug)]
#[non_exhaustive]
pub enum ReceiveError {
    /// `ValueError` of `_time` (`system_time` above 2^62).
    Time(TimeInputError),
    /// A store error that Python does not turn into a decision (outside the transaction, or a
    /// `ValueError` inside it).
    Store(StoreError),
    /// The ACK signer failed; the transaction was rolled back. Display: [`ERR_ACK_SIGNATURE`].
    AckSigner,
    /// The HPKE export of the epoch root failed (not reachable for L = 32).
    Epoch(EpochError),
}

impl fmt::Display for ReceiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReceiveError::Time(e) => fmt::Display::fmt(e, f),
            ReceiveError::Store(e) => fmt::Display::fmt(e, f),
            ReceiveError::AckSigner => f.write_str(ERR_ACK_SIGNATURE),
            ReceiveError::Epoch(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for ReceiveError {}

impl From<TimeInputError> for ReceiveError {
    fn from(e: TimeInputError) -> Self {
        ReceiveError::Time(e)
    }
}

impl From<StoreError> for ReceiveError {
    fn from(e: StoreError) -> Self {
        ReceiveError::Store(e)
    }
}

/// The signer of ACK_BUNDLE with the own IK (`ack_signer` of `ProtocolA.__init__`). `None` — the
/// signature failed. A closure `FnMut(&[u8]) -> Option<[u8; 64]>` is a signer.
pub trait AckSigner {
    fn sign(&mut self, signed: &[u8]) -> Option<Sig>;
}

impl<F: FnMut(&[u8]) -> Option<Sig>> AckSigner for F {
    fn sign(&mut self, signed: &[u8]) -> Option<Sig> {
        self(signed)
    }
}

/// The signer type of a receiver without ACK (`ack_signer=None`).
pub type NoAckSigner = fn(&[u8]) -> Option<Sig>;

/// The result of the transaction of `receive_envelope` (a Python `return` inside the `with`).
enum TxOutcome {
    /// REPLY_ACK DUPLICATE_MSG_ID with the ACK.
    Duplicate(Option<Vec<u8>>),
    /// A silent DROP (INIT_INDEX, DUPLICATE_INIT, STALE_INDEX, BAD_MAC).
    Drop(Reason),
    /// No pre-key / no epoch; `now` of the contact for `_err_allowed`.
    KeyLost(i64),
    /// ACCEPT.
    Accept(Zeroizing<Vec<u8>>, Option<Vec<u8>>),
}

/// The receiving side of `ProtocolA` for envelopes: the own IK, the signature verifier
/// (`wire_verify`), the optional ACK signer.
pub struct Receiver<V, S> {
    own_ik: Ik,
    verifier: V,
    ack_signer: Option<S>,
}

impl<V: Ed25519Verifier, S: AckSigner> Receiver<V, S> {
    /// `ProtocolA.__init__` (`protocol_a.py:681-689`) without the store.
    pub fn new(own_ik: Ik, verifier: V, ack_signer: Option<S>) -> Self {
        Receiver {
            own_ik,
            verifier,
            ack_signer,
        }
    }

    /// The public IK of this node.
    pub fn own_ik(&self) -> &Ik {
        &self.own_ik
    }

    /// `check_envelope` (`protocol_a.py:1655-1686`): parse → window (future before the signature)
    /// → signature → floor of IK_S → index 0 → expiry (`_err_allowed`) → index above 50. ACCEPT
    /// carries the envelope.
    pub fn check_envelope(
        &mut self,
        store: &mut WriteStore,
        data: &[u8],
        system_time: u64,
    ) -> Result<Decision, ReceiveError> {
        Ok(match self.check(store, data, system_time)? {
            Ok(p) => Decision::new(Action::Accept, Reason::Ok, Some(p)),
            Err(d) => d,
        })
    }

    /// `check_envelope`: `Ok(Ok(envelope))` is ACCEPT, `Ok(Err(decision))` a refusal.
    fn check(
        &self,
        store: &mut WriteStore,
        data: &[u8],
        system_time: u64,
    ) -> Result<Result<Envelope, Decision>, ReceiveError> {
        let p = match check_envelope_frame(data) {
            Ok(p) => p,
            Err(r) => return Ok(Err(Decision::drop(r.reason))),
        };
        // peek(IK_S): `_time` first, then the read of the floor (IK_S is not authenticated yet).
        let system_time = check_time(system_time, "system_time")?;
        let floor = with_write_transaction(store, |tx| tx.time_floor_get(Some(&p.ik_s)))?;
        let view = TimeView {
            system_time,
            max_observed: u64::try_from(floor).unwrap_or(0).max(system_time),
        };
        let window = check_created_at(p.created_at, &view);
        if let Err(r) = check_not_future(window) {
            return Ok(Err(Decision::drop(r.reason)));
        }
        let p = match verify_envelope(&self.verifier, data) {
            Ok(p) => p,
            Err(VerifyError::LibraryUnavailable) => {
                let mut d = Decision::drop(Reason::LibraryUnavailable);
                d.events.push(LIBRARY_UNAVAILABLE);
                return Ok(Err(d));
            }
            Err(_) => return Ok(Err(Decision::drop(Reason::BadSignature))),
        };
        let st = system_time as i64; // <= 2^62
        let now = with_write_transaction(store, |tx| {
            tx.floor_advance(&p.ik_s, st)?;
            Ok(tx.time_floor_get(Some(&p.ik_s))?.max(st))
        })?;
        if let Err(r) = check_msg_index_nonzero(p.msg_index) {
            return Ok(Err(Decision::from_reject(r, p)));
        }
        if window == Window::Expired {
            let allowed = err_allowed(store, &p.ik_s, now)?;
            if let Err(r) = check_envelope_not_expired(window, || allowed) {
                return Ok(Err(Decision::from_reject(r, p)));
            }
        }
        if let Err(r) = check_msg_index_max(p.msg_index) {
            return Ok(Err(Decision::from_reject(r, p)));
        }
        Ok(Ok(p))
    }

    /// `receive_envelope` (`protocol_a.py:1690-1854`): `check_envelope`, then ONE transaction
    /// (module docs). Decisions: REPLY_ACK `DUPLICATE_MSG_ID` (with the ACK DUPLICATE), DROP
    /// `INIT_INDEX` / `DUPLICATE_INIT` / `STALE_INDEX` / `BAD_MAC` / `STORE_FAILED` /
    /// `ERR_THROTTLED`, REPLY_KEY_LOST `KEY_LOST`, ACCEPT `OK` (plaintext, ACK NEW), and every
    /// decision of `check_envelope`.
    pub fn receive_envelope(
        &mut self,
        store: &mut WriteStore,
        data: &[u8],
        system_time: u64,
    ) -> Result<Decision, ReceiveError> {
        let p = match self.check(store, data, system_time)? {
            Ok(p) => p,
            Err(d) => return Ok(d),
        };
        let st = system_time as i64; // checked by `check`: <= 2^62
        let init = is_epoch_init(p.flags);
        let own_ik = self.own_ik;
        let signer = &mut self.ack_signer;
        let mut failure: Option<ReceiveError> = None;
        let mut events: Vec<&'static str> = Vec::new();
        let result = with_write_transaction(store, |tx| {
            let mut ctx = TxCtx {
                tx,
                own_ik: &own_ik,
                p: &p,
                st,
                signer,
                failure: &mut failure,
                events: &mut events,
            };
            ctx.run(init)
        });
        let outcome = match result {
            Ok(o) => o,
            Err(e) => {
                if let Some(f) = failure {
                    return Err(f);
                }
                let mut d = store_failed(e)?;
                events.append(&mut d.events);
                d.events = events;
                return Ok(d);
            }
        };
        let mut d = match outcome {
            TxOutcome::Duplicate(ack) => {
                let mut d = Decision::new(Action::ReplyAck, Reason::DuplicateMsgId, Some(p));
                d.ack = ack;
                d
            }
            TxOutcome::Drop(reason) => Decision::drop(reason),
            TxOutcome::KeyLost(now) => {
                // 17.3: an envelope of an epoch without epoch_keys — no _err_allowed (`:1845-1849`).
                // R71 (task 296 amendment): a restored node answers ERR_KEY_LOST without the 10-minute throttle.
                let restored = with_write_transaction(store, |tx| tx.restored_flag_get())?;
                if !init && restored {
                    // R71 (task 296 amendment): a restored node answers an envelope without a key id
                    // with ERR_EPOCH_EXCEEDED, so the sender drops its old keys and asks for a new set.
                    Decision::new(Action::ReplyEpochExceeded, Reason::EpochExceeded, Some(p))
                } else if init && !restored && !err_allowed(store, &p.ik_s, now)? {
                    Decision::drop(Reason::ErrThrottled)
                } else {
                    Decision::new(Action::ReplyKeyLost, Reason::KeyLost, Some(p))
                }
            }
            TxOutcome::Accept(plaintext, ack) => {
                let mut d = Decision::new(Action::Accept, Reason::Ok, Some(p));
                d.plaintext = Some(plaintext);
                d.ack = ack;
                d
            }
        };
        d.events = events;
        Ok(d)
    }
}

/// `_err_allowed` (`protocol_a.py:804-817`): its own transaction; `false` — an ERR_* to this IK
/// was sent less than 10 minutes ago (nothing written), `true` — the moment is written.
pub(crate) fn err_allowed(store: &mut WriteStore, ik: &Ik, now: i64) -> Result<bool, StoreError> {
    with_write_transaction(store, |tx| {
        if let Some(last) = tx.err_throttle_get(ik)?
            && i128::from(now) < i128::from(last) + i128::from(ERR_THROTTLE_MS)
        {
            return Ok(false);
        }
        tx.err_throttle_put(ik, now)?;
        Ok(true)
    })
}

/// `except (RowMacError, CorruptedStoreError)` / `except (StorageError, sqlite3.Error)`
/// (`protocol_a.py:1837-1840`); what Python does not catch is returned as the error.
fn store_failed(e: StoreError) -> Result<Decision, ReceiveError> {
    let code = {
        let src = match &e {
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
            // ValueError, the AEAD of a write, InvalidTag: not caught by Python.
            StoreError::InvalidInput(_) | StoreError::Crypto(_) | StoreError::InvalidTag => {
                return Err(ReceiveError::Store(e));
            }
            _ => None,
        }
    };
    let mut d = Decision::drop(Reason::StoreFailed);
    d.events.extend(code);
    Ok(d)
}

/// The state of the one transaction of `receive_envelope`.
struct TxCtx<'a, 't, S> {
    tx: &'a mut WriteTx<'t>,
    own_ik: &'a Ik,
    p: &'a Envelope,
    st: i64,
    signer: &'a mut Option<S>,
    failure: &'a mut Option<ReceiveError>,
    events: &'a mut Vec<&'static str>,
}

impl<S: AckSigner> TxCtx<'_, '_, S> {
    /// Rolls the transaction back with `f` as the error of the call.
    fn abort(&mut self, f: ReceiveError) -> StoreError {
        *self.failure = Some(f);
        StoreError::Storage(ROLLBACK_TEXT)
    }

    /// `peek(IK_S, system_time).now` inside the transaction.
    fn now(&self) -> Result<i64, StoreError> {
        Ok(self.tx.time_floor_get(Some(&self.p.ik_s))?.max(self.st))
    }

    /// `msg_id_seen` / the check of `_msg_id_put`: a valid record (IK_S, msg_id).
    fn msg_id_valid(&self, now: i64) -> Result<bool, StoreError> {
        Ok(
            match self.tx.msg_id_ttl_base(&self.p.ik_s, &self.p.msg_id)? {
                Some(base) => i128::from(now) <= i128::from(base) + i128::from(MSG_ID_TTL_MS),
                None => false,
            },
        )
    }

    /// `_build_ack` (`protocol_a.py:696-704`): ACK_BUNDLE without a block, flags 0, signed with
    /// the own IK over `signed_ack_bundle(IK_S, own IK, ...)`. No signer — `None`.
    fn ack(&mut self, kind: u8) -> Result<Option<Vec<u8>>, StoreError> {
        let Some(s) = self.signer.as_mut() else {
            return Ok(None);
        };
        let msg_id: &MsgId = &self.p.msg_id;
        let signed = signed_ack_bundle(&self.p.ik_s, self.own_ik, msg_id, kind, 0, &[]);
        let built = s
            .sign(&signed)
            .and_then(|sig| build_ack_bundle(self.own_ik, msg_id, kind, 0, &[], &sig).ok());
        match built {
            Some(a) => Ok(Some(a)),
            None => Err(self.abort(ReceiveError::AckSigner)),
        }
    }

    /// The body of `with store.transaction():` (`protocol_a.py:1731-1836`).
    fn run(&mut self, init: bool) -> Result<TxOutcome, StoreError> {
        let p = self.p;
        let contact = p.ik_s;
        // 11.4: the msg_id cache first — before the index, the key and the AEAD.
        if self.msg_id_valid(self.now()?)? {
            return Ok(TxOutcome::Duplicate(self.ack(ACK_DUPLICATE)?));
        }
        let (ck, last, key_id) = if init {
            if p.msg_index != 1 {
                return Ok(TxOutcome::Drop(Reason::InitIndex));
            }
            if let Err(r) =
                check_epoch_init(p.msg_index, self.tx.epoch_exists(&contact, &p.epoch_id)?)
            {
                return Ok(TxOutcome::Drop(r.reason));
            }
            // The parser guarantees both fields with IS_EPOCH_INIT.
            let (Some(kid), Some(enc)) = (p.key_id, p.hpke_encap) else {
                return Ok(TxOutcome::Drop(Reason::Malformed));
            };
            let key_id: [u8; KEY_ID_LEN] = kid.to_be_bytes();
            // Item 64 (b): the own clock in the field of the own IK; the DEPRECATED period from the
            // floor of IK_S.
            self.tx.floor_advance(self.own_ik, self.st)?;
            let now = self.now()?;
            let usable = match self.tx.get_prekey_meta(&contact, &key_id) {
                Ok((status, dep)) => {
                    status == PrekeyStatus::Active
                        || (status == PrekeyStatus::Deprecated
                            && dep.is_some_and(|d| {
                                i128::from(now)
                                    <= i128::from(d) + i128::from(W_MS) + i128::from(D_MS)
                            }))
                }
                Err(StoreError::KeyNotFound(_)) => false,
                Err(e) => return Err(e),
            };
            if !usable {
                return Ok(TxOutcome::KeyLost(now));
            }
            let sk: Key32 = match self.tx.get_prekey(&contact, &key_id) {
                Ok(k) => k,
                Err(StoreError::InvalidTag) => return Err(prekey_err(ERR_PREKEY_BLOB)),
                Err(StoreError::KeyNotFound(_)) => return Err(prekey_err(ERR_PREKEY_ROW_GONE)),
                Err(e) => return Err(e),
            };
            let info = epoch_init_info(&contact, self.own_ik, &p.epoch_id, &key_id);
            let Ok(hctx) = hpke::setup_base_r(&enc, sk.expose_secret(), &info) else {
                return Ok(TxOutcome::Drop(Reason::BadMac));
            };
            drop(sk);
            let root = match epoch_root(&hctx) {
                Ok(r) => r,
                Err(e) => return Err(self.abort(ReceiveError::Epoch(e))),
            };
            drop(hctx);
            let ck0 = chain_init(&p.epoch_id, &root);
            drop(root); // the root of the epoch is no longer needed
            (ck0, 0u16, Some(key_id))
        } else {
            let (ck, last) = match self.tx.epoch_get(&contact, &p.epoch_id) {
                Ok(v) => v,
                Err(StoreError::KeyNotFound(_)) => return Ok(TxOutcome::KeyLost(self.now()?)),
                Err(e) => return Err(e),
            };
            // `last_msg_index` 0..50 is covered by the row MAC.
            let last = u16::try_from(last).unwrap_or(u16::MAX);
            if let Err(r) = check_epoch_state(Some(last), p.msg_index) {
                return Ok(TxOutcome::Drop(r.reason));
            }
            (ck, last, None)
        };
        let Ok((plaintext, ck_j)) = open_at(&ck, last, p.msg_index, &p.header, &p.body) else {
            return Ok(TxOutcome::Drop(Reason::BadMac));
        };
        drop(ck);
        // 11.4: the msg_id — in the same transaction as the state of the epoch.
        let rx_now = self.now()?;
        if self.msg_id_valid(rx_now)? {
            return Ok(TxOutcome::Duplicate(self.ack(ACK_DUPLICATE)?));
        }
        let created_at = i64::try_from(p.created_at)
            .map_err(|_| StoreError::InvalidInput("created_at_ms: an integer 0..2^63-1"))?;
        self.tx.msg_id_insert(
            &contact,
            &p.msg_id,
            rx_now,
            created_at,
            rx_now.max(created_at),
        )?;
        if let Some(key_id) = key_id {
            // 12.1: in the same commit; used_at_ms = the time of receipt (item 48).
            match self.tx.mark_prekey_used(&contact, &key_id, rx_now) {
                Ok(_) => {}
                Err(StoreError::KeyNotFound(_)) => return Err(prekey_err(ERR_PREKEY_ROW_GONE)),
                Err(e) => return Err(e),
            }
        }
        self.tx
            .epoch_put(&contact, &p.epoch_id, &ck_j, i64::from(p.msg_index), rx_now)?;
        drop(ck_j);
        // `_message_store_in` (`:370-385`): a refusal does not cancel the receipt, unless SQLite
        // rolled the whole transaction back.
        if let Err(e) = self.tx.messages_put(
            &contact,
            &p.msg_id,
            MessageDirection::In,
            MessageStatus::Received,
            rx_now,
            &plaintext,
        ) {
            if !self.tx.in_transaction() {
                return Err(e);
            }
            self.events.push(MESSAGE_STORE_FAILED);
        }
        let ack = self.ack(ACK_NEW)?;
        Ok(TxOutcome::Accept(plaintext, ack))
    }
}

/// `_PrekeyBlobError` / `_PrekeyRowGoneError`: a `RowMacError` of `prekeys`.
fn prekey_err(text: &'static str) -> StoreError {
    StoreError::RowMac {
        table: TABLE_PREKEYS,
        text: text.to_owned(),
    }
}
