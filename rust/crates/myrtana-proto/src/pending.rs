//! Task 230 (step 5.7, the tail): the waiting of a contact and the TOFU confirmation (format 2).
//!
//! # What is here
//!
//! - [`PendingContacts`] (`protocol_a.py:563-671`): Bob's buffer of incoming REQ_CONTACT (13.2),
//!   20 slots, one slot per IK_A, the lifetime W, the eviction by the time of receipt. Memory only.
//! - [`TofuQueue`] (`core_entry.py:169-336`): the queue of TOFU requests for the window (8 at most,
//!   FIFO, one record per nonce_A, the lifetime W by the injected clock). The expired packets are
//!   returned to the caller (`on_expire` of Python); [`tofu_pending`] and [`tofu_answer`] close
//!   their `pending_requests` slots as `CoreState._tofu_expired` does.
//! - [`check_res_contact`] (`protocol_a.py:1352-1450`): Alice's RES_CONTACT — the open request
//!   (before the signature), the signature of IK_B, the floor, scenario B of a known IK_B
//!   (`_hold_res_contact`), the pin of the address book or the TOFU confirmation.
//! - [`confirm_known_res_contact`] (`ProtocolA.confirm_res_contact`, `protocol_a.py:1452-1503`):
//!   "Accept" of a saved RES_CONTACT from a known IK_B (12.6, scenario B).
//! - [`confirm_res_contact`] / [`reject_res_contact`] (`link.py:388-408`): the decision of the
//!   person on a TOFU request; [`tofu_answer`] (`core_entry._tofu_answer`, `:2051-2073`).
//! - [`confirm_with_timeout`] (`link.py:159-183`) and [`tofu_confirm_sync`] (`Link._tofu_confirm`,
//!   `:356-367`) without threads and without a real clock: the reply of the window and its delay
//!   are parameters. [`route_res_contact_queued`] is `Link.route` for 0x05 with `_tofu_defer`
//!   (`:369-386`).
//!
//! # What is not here
//!
//! The window, the IPC (`tofu_pending` / `tofu_answer` commands, the role check), the node thread
//! and the network. Python's confirmation of RES_CONTACT does not write the address book and its
//! refusal writes no tombstone: the refusal closes the `pending_requests` slot
//! (`cancel_request`). The pool of 100 keys after ACCEPT belongs to the caller (as in Python).
//!
//! Error texts are constants (never IK, nonce_A, id, Safety Number or a packet).

use std::collections::VecDeque;
use std::fmt;

use myrtana_crypto::safety_number::{format_for_display, safety_number_digits};
use myrtana_store::StoreError;
use myrtana_store::read::{PendingRequest, ReadOnlyStore};
use myrtana_store::write::{WriteStore, with_write_transaction};
use myrtana_wire::{
    Ed25519Verifier, IK_LEN, Ik, Nonce, RES_CONTACT_LEN, ResContact, T_REQ_CONTACT, T_RES_CONTACT,
    VerifyError, parse_res_contact, verify_res_contact,
};

use crate::contact::{
    ContactError, HARD_RESET_TTL_MS, PHR_LEN_HARD_RESET, advance, advance_tx, contact_tx,
    integrity_event, nonce_insert, peek, peek_tx, phr_row,
};
use crate::epoch_send::EpochRandom;
use crate::incoming::{Action, MAX_TIME_MS, Reason, TimeInputError, TimeView, W_MS, check_time};
use crate::link::{PendingAdmit, TOFU_PENDING, TOFU_QUEUE_REFUSED, peek_type};
use crate::receive::LIBRARY_UNAVAILABLE;

// ----------------------------------------------------------------------------- constants

/// `protocol_a.py:566`: 13.2 / L5, the slots of the REQ_CONTACT buffer.
pub const PENDING_CONTACTS_CAPACITY: i64 = 20;
/// `protocol_a.py:569-570`: 13.2, the lifetime of a slot is W.
pub const PENDING_CONTACTS_TTL_MS: u64 = W_MS;
/// `core_entry.py:173`: at most 8 pending TOFU requests.
pub const TOFU_QUEUE_MAX: usize = 8;
/// `core_entry.py:174`: the lifetime of a TOFU request, 604800 s (W).
pub const TOFU_PENDING_TTL_MS: i64 = 604_800 * 1000;
/// `link.py:142`: N1, `TOFU_TIMEOUT_S = 60.0` in milliseconds.
pub const TOFU_TIMEOUT_MS: u64 = 60_000;
/// `protocol_a.py:189`: `KIND_REQ_CONTACT = wire.T_REQ_CONTACT` (4).
pub const KIND_REQ_CONTACT: u8 = T_REQ_CONTACT;
/// `protocol_a.py:195`: `PHR_LEN_RES_CONTACT = wire.RES_CONTACT_LEN` (3731, scenario B).
pub const PHR_LEN_RES_CONTACT: usize = RES_CONTACT_LEN;
/// `protocol_a.py:1487`: the saved RES_CONTACT of scenario B does not verify.
pub const RES_CONTACT_BAD_SIGNATURE: &str = "RES_CONTACT_BAD_SIGNATURE";
/// `protocol_a.py:1502`: scenario B confirmed.
pub const RES_CONTACT_CONFIRMED: &str = "RES_CONTACT_CONFIRMED";
/// `core_ipc.CoreError("BAD_ARG")`.
pub const BAD_ARG: &str = "BAD_ARG";
/// `protocol_a.py:610`: `ValueError("capacity: a positive integer")`.
pub const ERR_CAPACITY: &str = "capacity: a positive integer";

// -------------------------------------------------------------------------------- errors

/// The refusals of this module.
#[derive(Debug)]
#[non_exhaustive]
pub enum PendingError {
    /// `core_ipc.CoreError("BAD_ARG")`: an unknown, answered or expired id.
    BadArg,
    /// `ValueError(text)`.
    Value(&'static str),
    /// `ValueError` of `_time`.
    Time(TimeInputError),
    /// An error of the protocol layer (the store) that Python lets pass.
    Contact(ContactError),
}

impl PendingError {
    /// The code of `CoreError` (`BAD_ARG`), `None` for the other refusals.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            PendingError::BadArg => Some(BAD_ARG),
            _ => None,
        }
    }
}

impl fmt::Display for PendingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PendingError::BadArg => f.write_str(BAD_ARG),
            PendingError::Value(t) => f.write_str(t),
            PendingError::Time(e) => fmt::Display::fmt(e, f),
            PendingError::Contact(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for PendingError {}

impl From<TimeInputError> for PendingError {
    fn from(e: TimeInputError) -> Self {
        PendingError::Time(e)
    }
}

impl From<ContactError> for PendingError {
    fn from(e: ContactError) -> Self {
        PendingError::Contact(e)
    }
}

/// `secrets.compare_digest` of two byte strings (the lengths are not secret).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[usize::from(b >> 4)] as char);
        s.push(DIGITS[usize::from(b & 0x0f)] as char);
    }
    s
}

// ------------------------------------------------------------ PendingContacts (13.2)

/// `PendingContacts` (`protocol_a.py:582-671`): the buffer of incoming REQ_CONTACT. Call
/// [`admit`](Self::admit) only after the signature check. The order of the slots is the order of
/// insertion (`OrderedDict`).
#[derive(Clone)]
pub struct PendingContacts {
    cap: usize,
    /// (nonce_A, IK_A, created_at, received_at) in the order of insertion.
    slots: Vec<(Nonce, Ik, u64, u64)>,
    latest_rx: u64,
}

impl fmt::Debug for PendingContacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingContacts")
            .field("slots", &self.slots.len())
            .finish_non_exhaustive()
    }
}

impl Default for PendingContacts {
    fn default() -> Self {
        PendingContacts {
            cap: PENDING_CONTACTS_CAPACITY as usize,
            slots: Vec::new(),
            latest_rx: 0,
        }
    }
}

impl PendingContacts {
    /// `__init__(capacity)`: `capacity < 1` — `capacity: a positive integer`.
    pub fn new(capacity: i64) -> Result<Self, PendingError> {
        if capacity < 1 {
            return Err(PendingError::Value(ERR_CAPACITY));
        }
        Ok(PendingContacts {
            cap: usize::try_from(capacity).unwrap_or(usize::MAX),
            slots: Vec::new(),
            latest_rx: 0,
        })
    }

    /// `__len__`.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// No slots.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// `admit` (`protocol_a.py:618-648`): `created_at` and `received_at` are checked (`_time`,
    /// in this order: `created_at` first; `received_at = None` — one tick after the latest
    /// receipt seen, at most 2^62); the floor of receipt raised; the expired slots freed
    /// ([`expire`](Self::expire)); the same nonce_A — `DUPLICATE`; the same IK_A — `DROPPED` if
    /// `created_at` is not newer, else the old slot removed and the new one appended (`REPLACED`);
    /// a free slot — `ADDED`; the buffer full — the earliest received slot (the first one on a tie)
    /// is evicted only if this request was received strictly later (`EVICTED`), else `DROPPED`.
    pub fn admit(
        &mut self,
        ik_a: &Ik,
        nonce_a: &Nonce,
        created_at: u64,
        received_at: Option<u64>,
    ) -> Result<PendingAdmit, PendingError> {
        let created_at = check_time(created_at, "created_at")?;
        let received_at = match received_at {
            Some(r) => r,
            None => (self.latest_rx + 1).min(MAX_TIME_MS),
        };
        let received_at = check_time(received_at, "received_at")?;
        self.latest_rx = self.latest_rx.max(received_at);
        self.expire(self.latest_rx);
        if self.slots.iter().any(|s| &s.0 == nonce_a) {
            return Ok(PendingAdmit::Duplicate);
        }
        if let Some(i) = self.slots.iter().position(|s| &s.1 == ik_a) {
            if created_at <= self.slots[i].2 {
                return Ok(PendingAdmit::Dropped);
            }
            self.slots.remove(i);
            self.slots.push((*nonce_a, *ik_a, created_at, received_at));
            return Ok(PendingAdmit::Replaced);
        }
        if self.slots.len() < self.cap {
            self.slots.push((*nonce_a, *ik_a, created_at, received_at));
            return Ok(PendingAdmit::Added);
        }
        let mut oldest = 0;
        for (i, s) in self.slots.iter().enumerate() {
            if s.3 < self.slots[oldest].3 {
                oldest = i;
            }
        }
        if self.slots.is_empty() || received_at <= self.slots[oldest].3 {
            return Ok(PendingAdmit::Dropped);
        }
        self.slots.remove(oldest);
        self.slots.push((*nonce_a, *ik_a, created_at, received_at));
        Ok(PendingAdmit::Evicted)
    }

    /// `_expire(now)`: the slots with `created_at < now - W` are freed silently (strict: a slot
    /// exactly W old remains). Returns the count.
    pub fn expire(&mut self, now: u64) -> usize {
        let limit = i128::from(now) - i128::from(PENDING_CONTACTS_TTL_MS);
        let before = self.slots.len();
        self.slots.retain(|s| i128::from(s.2) >= limit);
        before - self.slots.len()
    }

    /// `__contains__`: a slot with this nonce_A (a read without a change).
    pub fn contains(&self, nonce_a: &[u8]) -> bool {
        self.slots.iter().any(|s| s.0.as_slice() == nonce_a)
    }

    /// `remove` (accepted or rejected by the user): `true` — the slot existed.
    pub fn remove(&mut self, nonce_a: &Nonce) -> bool {
        match self.slots.iter().position(|s| &s.0 == nonce_a) {
            Some(i) => {
                self.slots.remove(i);
                true
            }
            None => false,
        }
    }

    /// `clear` ("Reset all new requests"): the number of removed slots.
    pub fn clear(&mut self) -> usize {
        let n = self.slots.len();
        self.slots.clear();
        n
    }
}

// ------------------------------------------------------------------- TofuQueue (13.1)

struct TofuItem {
    id: String,
    ik: Ik,
    sn: String,
    fp: String,
    nonce: Nonce,
    packet: Vec<u8>,
    created_ms: i64,
}

/// The request shown to the window (`TofuQueue.pending()["request"]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TofuRequest {
    pub id: String,
    pub safety_number: String,
    /// The first 4 bytes of IK_B in hex (8 characters), never the whole IK.
    pub fingerprint: String,
}

/// `TofuQueue` (`core_entry.py:188-336`). The clock is a parameter of every call: `now = None`
/// is the unavailable clock of Python (`_now` returned `None`) — nothing expires, and
/// [`request`](Self::request) refuses. Every call returns the packets that expired during it
/// (`on_expire(packet)` of Python, in the order of the queue); the caller closes their slots.
#[derive(Default)]
pub struct TofuQueue {
    items: VecDeque<TofuItem>,
}

impl fmt::Debug for TofuQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TofuQueue(pending={})", self.items.len())
    }
}

impl fmt::Display for TofuQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl TofuQueue {
    /// An empty queue.
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of pending requests (`len(q._items)`).
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// No pending requests.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// `_purge_locked`: the requests with `now - created_ms >= TTL` removed and returned.
    fn purge(&mut self, now: Option<i64>) -> Vec<TofuItem> {
        let Some(now) = now else {
            return Vec::new();
        };
        let mut expired = Vec::new();
        let mut keep = VecDeque::with_capacity(self.items.len());
        for it in self.items.drain(..) {
            if i128::from(now) - i128::from(it.created_ms) < i128::from(TOFU_PENDING_TTL_MS) {
                keep.push_back(it);
            } else {
                expired.push(it);
            }
        }
        self.items = keep;
        expired
    }

    /// `request(ik_b, sn, packet)` (`core_entry.py:243-282`), `tofu_enqueue` of the link.
    /// `true` — in the queue (new, or a duplicate by nonce_A: no second record, the first packet
    /// stays); `false` — IK_B not 32 bytes, no packet, nonce_A not parsed (`parse_res_contact`),
    /// no clock (nothing expires then), a request with this nonce_A has just expired (it is not
    /// queued again), or the queue is full (8). The id is 16 random bytes in hex.
    pub fn request<G: EpochRandom + ?Sized>(
        &mut self,
        rng: &mut G,
        ik_b: &[u8],
        sn: &str,
        packet: Option<&[u8]>,
        now: Option<i64>,
    ) -> (bool, Vec<Vec<u8>>) {
        let Ok(ik) = Ik::try_from(ik_b) else {
            return (false, Vec::new());
        };
        let Some(packet) = packet else {
            return (false, Vec::new());
        };
        let Ok(parsed) = parse_res_contact(packet) else {
            return (false, Vec::new());
        };
        let nonce = parsed.nonce_a;
        let Some(now) = now else {
            return (false, Vec::new());
        };
        let expired = self.purge(Some(now));
        let stale = expired.iter().any(|it| ct_eq(&it.nonce, &nonce));
        let dup = !stale && self.items.iter().any(|it| ct_eq(&it.nonce, &nonce));
        let result = if stale {
            false
        } else if dup {
            true
        } else if self.items.len() >= TOFU_QUEUE_MAX {
            false
        } else {
            let mut id = [0u8; 16];
            rng.fill(&mut id);
            self.items.push_back(TofuItem {
                id: hex(&id),
                ik,
                sn: sn.to_owned(),
                fp: hex(&ik[..4]),
                nonce,
                packet: packet.to_vec(),
                created_ms: now,
            });
            true
        };
        (result, packets(expired))
    }

    /// `pending()`: the first request of the FIFO (id, Safety Number, fingerprint) or `None`.
    pub fn pending(&mut self, now: Option<i64>) -> (Option<TofuRequest>, Vec<Vec<u8>>) {
        let expired = self.purge(now);
        let out = self.items.front().map(|it| TofuRequest {
            id: it.id.clone(),
            safety_number: it.sn.clone(),
            fingerprint: it.fp.clone(),
        });
        (out, packets(expired))
    }

    /// `take(id)`: the request removed, `(IK_B, packet)` returned; an unknown, answered or
    /// expired id — [`PendingError::BadArg`] (after the expiry).
    pub fn take(
        &mut self,
        id: &str,
        now: Option<i64>,
    ) -> (Result<Taken, PendingError>, Vec<Vec<u8>>) {
        let expired = self.purge(now);
        let pos = self
            .items
            .iter()
            .position(|it| ct_eq(it.id.as_bytes(), id.as_bytes()));
        let r = match pos.and_then(|i| self.items.remove(i)) {
            Some(it) => Ok((it.ik, it.packet)),
            None => Err(PendingError::BadArg),
        };
        (r, packets(expired))
    }

    /// `answer(id, accept)`: the queue only — the request removed (`{}`), else BAD_ARG. `accept`
    /// that is not a bool is unrepresentable here.
    pub fn answer(
        &mut self,
        id: &str,
        _accept: bool,
        now: Option<i64>,
    ) -> (Result<(), PendingError>, Vec<Vec<u8>>) {
        let (r, expired) = self.take(id, now);
        (r.map(|_| ()), expired)
    }

    /// `cancel_all` (closing the node): everything removed; nothing is returned as expired and
    /// no slot is closed.
    pub fn cancel_all(&mut self) {
        self.items.clear();
    }
}

/// What [`TofuQueue::take`] returns: IK_B and the saved RES_CONTACT.
pub type Taken = (Ik, Vec<u8>);

fn packets(items: Vec<TofuItem>) -> Vec<Vec<u8>> {
    items.into_iter().map(|it| it.packet).collect()
}

// -------------------------------------------------------- the timeout of the window (N1)

/// What the confirmation function of the window did (`confirm_tofu(ik_b, sn)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowReply {
    /// It returned; `true` — exactly `True`.
    Returned(bool),
    /// It raised an exception.
    Raised,
}

/// `_confirm_with_timeout` (`link.py:159-183`) without a thread: `reply` is what the function did
/// and after how many ms (`None` — it never returned). `true` only for `Returned(true)` within
/// `timeout_ms` (strictly earlier: at the limit the wait is over, a refusal); a late reply, an
/// exception, another value — `false`.
pub fn confirm_with_timeout(reply: Option<(WindowReply, u64)>, timeout_ms: u64) -> bool {
    matches!(reply, Some((WindowReply::Returned(true), after)) if after < timeout_ms)
}

/// `Link._safety_number`: the Safety Number (own IK, IK_B) for display, or `None` (the IK of the
/// node is not 32 bytes).
pub fn safety_number_for(own_ik: Option<&[u8]>, ik_b: &Ik) -> Option<String> {
    let own = own_ik.filter(|b| b.len() == IK_LEN)?;
    let digits = safety_number_digits(own, ik_b).ok()?;
    format_for_display(&digits).ok()
}

/// `Link._tofu_confirm` (`link.py:356-367`), the synchronous path: no `confirm` — `false`; no
/// Safety Number — `false`; else `confirm(IK_B, sn)` under [`confirm_with_timeout`].
pub fn tofu_confirm_sync<F>(
    confirm: Option<F>,
    own_ik: Option<&[u8]>,
    ik_b: &Ik,
    timeout_ms: u64,
) -> bool
where
    F: FnOnce(&Ik, &str) -> Option<(WindowReply, u64)>,
{
    let Some(confirm) = confirm else {
        return false;
    };
    let Some(sn) = safety_number_for(own_ik, ik_b) else {
        return false;
    };
    confirm_with_timeout(confirm(ik_b, &sn), timeout_ms)
}

// ------------------------------------------------------------------- RES_CONTACT (Alice)

/// The reads of [`check_res_contact`] that `WriteTx` does not have (`pending_get`,
/// `address_book_get`); implemented for [`ReadOnlyStore`].
pub trait ResContactReads {
    /// `KeyStore.pending_get`.
    fn pending_get(&self, nonce_a: &Nonce) -> Result<Option<PendingRequest>, StoreError>;
    /// `KeyStore.address_book_get` (the row and state MAC checked); only the presence.
    fn address_book_get(&self, ik: &Ik) -> Result<(), StoreError>;
}

impl ResContactReads for ReadOnlyStore {
    fn pending_get(&self, nonce_a: &Nonce) -> Result<Option<PendingRequest>, StoreError> {
        ReadOnlyStore::pending_get(self, nonce_a)
    }
    fn address_book_get(&self, ik: &Ik) -> Result<(), StoreError> {
        ReadOnlyStore::address_book_get(self, ik).map(|_| ())
    }
}

/// The `Decision` of Python for RES_CONTACT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResContactDecision {
    pub action: Action,
    pub reason: Reason,
    /// The verified packet: only on ACCEPT.
    pub packet: Option<ResContact>,
    /// The log codes of this decision, only the codes.
    pub events: Vec<&'static str>,
}

impl ResContactDecision {
    fn drop(reason: Reason) -> Self {
        ResContactDecision {
            action: Action::Drop,
            reason,
            packet: None,
            events: Vec::new(),
        }
    }

    fn drop_with(reason: Reason, event: &'static str) -> Self {
        let mut d = Self::drop(reason);
        d.events.push(event);
        d
    }

    fn accept(p: ResContact) -> Self {
        ResContactDecision {
            action: Action::Accept,
            reason: Reason::Ok,
            packet: Some(p),
            events: Vec::new(),
        }
    }

    /// `Decision.accepted`.
    pub fn accepted(&self) -> bool {
        self.action == Action::Accept
    }
}

/// `_drop_store_integrity` / `_drop_store_failed`: DROP `STORE_FAILED`, with the one event for a
/// damaged row or layout (`RowMacError` by table, else `STORE_INTEGRITY_FAILED`); another store
/// error — without an event. A non-store error stays an error.
fn drop_store(e: ContactError) -> Result<ResContactDecision, ContactError> {
    match e {
        ContactError::Store(s) => Ok(match integrity_event(&s) {
            Some(code) => ResContactDecision::drop_with(Reason::StoreFailed, code),
            None => ResContactDecision::drop(Reason::StoreFailed),
        }),
        other => Err(other),
    }
}

/// `_pending_for` (`protocol_a.py:1235-1250`), before the signature: no request — `NO_PENDING`;
/// `now > expires_at` — `PENDING_EXPIRED`; another kind — `KIND_MISMATCH`; a recorded peer_ik
/// that is not the signer — `SIGNER_MISMATCH`.
fn pending_for<R: ResContactReads + ?Sized>(
    reads: &R,
    nonce_a: &Nonce,
    kind: u8,
    signer: &Ik,
    view: &TimeView,
) -> Result<Option<Reason>, StoreError> {
    let Some(rec) = reads.pending_get(nonce_a)? else {
        return Ok(Some(Reason::NoPending));
    };
    if i128::from(view.now()) > i128::from(rec.expires_at_ms) {
        return Ok(Some(Reason::PendingExpired));
    }
    if rec.kind != i64::from(kind) {
        return Ok(Some(Reason::KindMismatch));
    }
    if matches!(&rec.peer_ik, Some(p) if p != signer) {
        return Ok(Some(Reason::SignerMismatch));
    }
    Ok(None)
}

/// `cancel_request` (`protocol_a.py:1230-1233`): `true` — the row existed.
fn cancel_request(store: &mut WriteStore, nonce_a: &Nonce) -> Result<bool, StoreError> {
    Ok(with_write_transaction(store, |tx| tx.pending_delete_nonce(nonce_a))? == 1)
}

/// `check_res_contact` (`protocol_a.py:1352-1411`): parse (`MALFORMED`) → the local view (the
/// floor of the own IK raised, then the floor of all) → the open REQ_CONTACT request
/// ([`pending_for`], before the signature) → the signature of IK_B relative to `own_ik`
/// (`BAD_SIGNATURE`; the library unavailable — `LIBRARY_UNAVAILABLE` with the event) → the floor
/// of IK_B raised → a known IK_B (`has_contact`) — scenario B ([`hold_res_contact`], DROP
/// `RES_CONTACT_UNCONFIRMED`) → the request read again (`NO_PENDING`) → without peer_ik: the pin
/// of the address book (a damaged row — DROP `STORE_FAILED` with the event), else
/// `tofu_confirm(IK_B)` must give `true` (no function — a refusal), else DROP
/// `TOFU_UNCONFIRMED` (nonce_A not burned) → the request closed (`NO_PENDING` if it is gone) →
/// ACCEPT with the packet.
#[allow(clippy::too_many_arguments)]
pub fn check_res_contact<V, R>(
    store: &mut WriteStore,
    reads: &R,
    verifier: &V,
    own_ik: &Ik,
    data: &[u8],
    system_time: u64,
    tofu_confirm: Option<&mut dyn FnMut(&Ik) -> bool>,
) -> Result<ResContactDecision, ContactError>
where
    V: Ed25519Verifier + ?Sized,
    R: ResContactReads + ?Sized,
{
    let Ok(p) = parse_res_contact(data) else {
        return Ok(ResContactDecision::drop(Reason::Malformed));
    };
    advance(store, own_ik, system_time)?; // _local_view: the node's own clock
    let view = peek(store, None, system_time)?;
    if let Some(reason) = pending_for(reads, &p.nonce_a, KIND_REQ_CONTACT, &p.ik_b, &view)? {
        return Ok(ResContactDecision::drop(reason));
    }
    let p = match verify_res_contact(verifier, data, own_ik) {
        Ok(p) => p,
        Err(VerifyError::LibraryUnavailable) => {
            return Ok(ResContactDecision::drop_with(
                Reason::LibraryUnavailable,
                LIBRARY_UNAVAILABLE,
            ));
        }
        Err(_) => return Ok(ResContactDecision::drop(Reason::BadSignature)),
    };
    let now = advance(store, &p.ik_b, system_time)?.now(); // the floor — after the signature
    if with_write_transaction(store, |tx| tx.has_contact(&p.ik_b))? {
        return hold_res_contact(store, &p, data, system_time, now); // scenario B
    }
    let Some(rec) = reads.pending_get(&p.nonce_a)? else {
        return Ok(ResContactDecision::drop(Reason::NoPending));
    };
    if rec.peer_ik.is_none() {
        let pinned = match reads.address_book_get(&p.ik_b) {
            Ok(()) => true,
            Err(StoreError::KeyNotFound(_)) => false,
            Err(e) => return drop_store(ContactError::Store(e)), // nonce_A is not burned
        };
        // not pinned: the confirmation is asked only then (`and` short-circuits in Python)
        if !pinned && !tofu_confirm.is_some_and(|f| f(&p.ik_b)) {
            return Ok(ResContactDecision::drop(Reason::TofuUnconfirmed));
        }
    }
    if !cancel_request(store, &p.nonce_a)? {
        return Ok(ResContactDecision::drop(Reason::NoPending));
    }
    Ok(ResContactDecision::accept(p))
}

/// `_hold_res_contact` (`protocol_a.py:1434-1450`): ONE transaction — the request closed (gone —
/// `NO_PENDING`); a waiting row of scenario A (171 B) has its nonce_A burned; the packet saved in
/// `pending_hard_reset` (`created_at = system_time`, `received_at = now`, `expires_at =
/// system_time + W`). DROP `RES_CONTACT_UNCONFIRMED`; a failure — rolled back, DROP
/// `STORE_FAILED` (with the event for a damaged row).
fn hold_res_contact(
    store: &mut WriteStore,
    p: &ResContact,
    raw: &[u8],
    system_time: u64,
    now: u64,
) -> Result<ResContactDecision, ContactError> {
    let st = system_time as i64; // <= 2^62
    let r = contact_tx(store, |tx| {
        if tx.pending_delete_nonce(&p.nonce_a)? != 1 {
            return Ok(false);
        }
        if let Some(old) = phr_row(tx, &p.ik_b, PHR_LEN_HARD_RESET)? {
            nonce_insert(tx, &p.ik_b, &old.nonce_a, old.created_at_ms)?;
        }
        tx.pending_hard_reset_put(
            &p.ik_b,
            &p.nonce_a,
            st,
            now as i64,
            st + HARD_RESET_TTL_MS as i64,
            raw,
        )?;
        Ok(true)
    });
    match r {
        Ok(true) => Ok(ResContactDecision::drop(Reason::ResContactUnconfirmed)),
        Ok(false) => Ok(ResContactDecision::drop(Reason::NoPending)),
        Err(e) => drop_store(e),
    }
}

/// `ProtocolA.confirm_res_contact` (`protocol_a.py:1452-1503`): "Accept" of the saved RES_CONTACT
/// of a known IK (scenario B), only by an explicit command of the user. ONE transaction: no row
/// of 3731 B — `NO_PENDING`; `peek(ik).now > expires_at` — `PENDING_EXPIRED`; the signature of the
/// saved packet fails — `BAD_SIGNATURE` with the event `RES_CONTACT_BAD_SIGNATURE` (the library
/// unavailable — `LIBRARY_UNAVAILABLE`); IK_B of the packet not `ik` — `SIGNER_MISMATCH`; nonce_A
/// not that of the row — `NONCE_MISMATCH`; then the floor raised and the row deleted (not one row
/// — `NO_PENDING`). Every refusal leaves the row. A damaged row — `STORE_FAILED` with the event.
/// ACCEPT with the packet and the event `RES_CONTACT_CONFIRMED`; the pool and the pin are the
/// caller's.
pub fn confirm_known_res_contact<V: Ed25519Verifier + ?Sized>(
    store: &mut WriteStore,
    verifier: &V,
    own_ik: &Ik,
    ik: &Ik,
    system_time: u64,
) -> Result<ResContactDecision, ContactError> {
    let system_time = check_time(system_time, "system_time")?;
    let r = contact_tx(store, |tx| {
        let Some(row) = phr_row(tx, ik, PHR_LEN_RES_CONTACT)? else {
            return Ok(ResContactDecision::drop(Reason::NoPending));
        };
        if i128::from(peek_tx(tx, ik, system_time)?) > i128::from(row.expires_at_ms) {
            return Ok(ResContactDecision::drop(Reason::PendingExpired));
        }
        let p = match verify_res_contact(verifier, &row.request, own_ik) {
            Ok(p) => p,
            Err(VerifyError::LibraryUnavailable) => {
                return Ok(ResContactDecision::drop_with(
                    Reason::LibraryUnavailable,
                    LIBRARY_UNAVAILABLE,
                ));
            }
            Err(_) => {
                return Ok(ResContactDecision::drop_with(
                    Reason::BadSignature,
                    RES_CONTACT_BAD_SIGNATURE,
                ));
            }
        };
        if &p.ik_b != ik {
            return Ok(ResContactDecision::drop(Reason::SignerMismatch));
        }
        if p.nonce_a != row.nonce_a {
            return Ok(ResContactDecision::drop(Reason::NonceMismatch));
        }
        advance_tx(tx, ik, system_time)?;
        if tx.pending_hard_reset_delete(ik, Some(&row.nonce_a))? != 1 {
            return Ok(ResContactDecision::drop(Reason::NoPending));
        }
        let mut d = ResContactDecision::accept(p);
        d.events.push(RES_CONTACT_CONFIRMED);
        Ok(d)
    });
    r.or_else(drop_store)
}

/// `Link.confirm_res_contact` (`link.py:388-398`), "Confirm" of a TOFU request: not RES_CONTACT
/// — `None`; else the full [`check_res_contact`] again with the confirmation only for the IK_B
/// that was shown to the window.
#[allow(clippy::too_many_arguments)]
pub fn confirm_res_contact<V, R>(
    store: &mut WriteStore,
    reads: &R,
    verifier: &V,
    own_ik: &Ik,
    data: &[u8],
    ik_b: &Ik,
    system_time: u64,
) -> Result<Option<ResContactDecision>, ContactError>
where
    V: Ed25519Verifier + ?Sized,
    R: ResContactReads + ?Sized,
{
    if peek_type(data) != Some(T_RES_CONTACT) {
        return Ok(None);
    }
    let expected = *ik_b;
    let mut confirm = |ik: &Ik| *ik == expected;
    check_res_contact(
        store,
        reads,
        verifier,
        own_ik,
        data,
        system_time,
        Some(&mut confirm),
    )
    .map(Some)
}

/// `Link.reject_res_contact` (`link.py:400-408`), "Reject" of a TOFU request (and its timeout):
/// the `pending_requests` slot with the nonce_A of the saved packet is closed without a network
/// reply. `true` — the slot existed; a packet that does not parse — `false`.
pub fn reject_res_contact(store: &mut WriteStore, data: &[u8]) -> Result<bool, ContactError> {
    let Ok(p) = parse_res_contact(data) else {
        return Ok(false);
    };
    Ok(cancel_request(store, &p.nonce_a)?)
}

/// `CoreState._tofu_expired` for each expired packet: the slot closed, errors swallowed.
fn close_expired(store: &mut WriteStore, expired: Vec<Vec<u8>>) {
    for packet in expired {
        let _ = reject_res_contact(store, &packet);
    }
}

/// `Link.route` for 0x05 with `tofu_enqueue` (`_tofu_defer`, `link.py:369-386`): when the TOFU is
/// needed, (IK_B, Safety Number, the packet) goes to `queue` and the check gives DROP
/// `TOFU_UNCONFIRMED` (no pin, nonce_A not burned, no reply) with the event `TOFU_PENDING`, or
/// `TOFU_QUEUE_REFUSED` if the queue did not accept. No Safety Number — no event. The packets that
/// expired in the queue meanwhile have their slots closed afterwards.
#[allow(clippy::too_many_arguments)]
pub fn route_res_contact_queued<V, R, G>(
    store: &mut WriteStore,
    reads: &R,
    verifier: &V,
    own_ik: &Ik,
    data: &[u8],
    system_time: u64,
    queue: &mut TofuQueue,
    rng: &mut G,
    now: Option<i64>,
) -> Result<ResContactDecision, ContactError>
where
    V: Ed25519Verifier + ?Sized,
    R: ResContactReads + ?Sized,
    G: EpochRandom + ?Sized,
{
    let mut event: Option<&'static str> = None;
    let mut expired = Vec::new();
    let mut defer = |ik_b: &Ik| {
        let Some(sn) = safety_number_for(Some(own_ik), ik_b) else {
            return false;
        };
        let (queued, exp) = queue.request(rng, ik_b, &sn, Some(data), now);
        expired = exp;
        event = Some(if queued {
            TOFU_PENDING
        } else {
            TOFU_QUEUE_REFUSED
        });
        false
    };
    let r = check_res_contact(
        store,
        reads,
        verifier,
        own_ik,
        data,
        system_time,
        Some(&mut defer),
    );
    close_expired(store, expired);
    let mut d = r?;
    if let Some(e) = event {
        d.events.insert(0, e);
    }
    Ok(d)
}

/// `CoreState.tofu.pending()` with `on_expire`: the first request for the window; the expired
/// requests have their slots closed (errors swallowed).
pub fn tofu_pending(
    queue: &mut TofuQueue,
    store: &mut WriteStore,
    now: Option<i64>,
) -> Option<TofuRequest> {
    let (out, expired) = queue.pending(now);
    close_expired(store, expired);
    out
}

/// `_tofu_answer` (`core_entry.py:2051-2073`): the request is taken from the queue in any case
/// (an unknown, answered or expired id — [`PendingError::BadArg`], after the expired slots are
/// closed). `accept = false` — [`reject_res_contact`], `false`; `accept = true` —
/// [`confirm_res_contact`] at `system_time`, `true` only for ACCEPT. A repeated answer with the
/// same id is BAD_ARG: no second check, no second contact.
#[allow(clippy::too_many_arguments)]
pub fn tofu_answer<V, R>(
    queue: &mut TofuQueue,
    store: &mut WriteStore,
    reads: &R,
    verifier: &V,
    own_ik: &Ik,
    id: &str,
    accept: bool,
    now: Option<i64>,
    system_time: u64,
) -> Result<bool, PendingError>
where
    V: Ed25519Verifier + ?Sized,
    R: ResContactReads + ?Sized,
{
    let (taken, expired) = queue.take(id, now);
    close_expired(store, expired);
    let (ik_b, packet) = taken?;
    if !accept {
        reject_res_contact(store, &packet)?;
        return Ok(false);
    }
    let d = confirm_res_contact(store, reads, verifier, own_ik, &packet, &ik_b, system_time)?;
    Ok(matches!(d, Some(d) if d.accepted()))
}
