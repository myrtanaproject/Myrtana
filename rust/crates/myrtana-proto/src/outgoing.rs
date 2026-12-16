//! Task 240 (step 8.3): the node-thread part of the outgoing side of the open node
//! (`core_entry.py` N2: `Outgoing` without its threads and waits, `_blocked_code`,
//! `_enqueue_in_node`, `_next_in_node`, `_reply_in_node`, `_tor_back_in_node`, `_tick_in_node`,
//! `_req_reply_in_node`, `_has_pending_in_node`).
//!
//! [`OutgoingState`] holds what Python keeps in memory for the open node: the sending epochs
//! ([`EpochSender`]), the counters of 12.2 / 12.4 ([`RetryCounters`]), the ready envelopes by
//! msg_id (a repeat sends the same envelope), the messages no longer sent automatically
//! (`skipped`), the schedule of the envelope repeats (`attempts`, `next_due`), the contacts waiting
//! for keys (`needs_keys`) and the contacts with an automatic REQ_BUNDLE sent (`req_started`). The
//! queue itself is the `send_queue` table ([`SendQueue`], the store); the delivery is the
//! `outbound_pending` record ([`crate::alice`]); a row is removed only after ACK_BUNDLE closed the
//! record.
//!
//! Every method runs in the node thread with the open store (`write` for the writes, `read` for
//! the reads `WriteTx` does not have). The network, the threads and the waits of `send` are the
//! caller's (`myrtana-core`).
//!
//! The integrity events of the store reads (the address book) and the event codes of the protocol
//! decisions go to [`OutEvents`]; nothing is logged here. No error text carries a key, an IK, a
//! msg_id, an address or a payload.

use std::collections::{HashMap, HashSet};
use std::fmt;

use myrtana_store::mac::{MessageDirection, MessageStatus, SendQueueStatus};
use myrtana_store::read::ReadOnlyStore;
use myrtana_store::write::{WriteStore, with_write_transaction};
use myrtana_store::{IntegrityEvent, StoreError};
use myrtana_wire::{
    ACK_LEN_WITH_BLOCK, ENVELOPE_HEADER_LEN, EPOCH_INIT_MIN_PAYLOAD, Ed25519Verifier, Ik, MsgId,
    SIG_LEN, T_ACK_BUNDLE, T_ERR_EPOCH_EXCEEDED, T_ERR_EXPIRED, T_ERR_KEY_LOST, T_ERR_RATE_LIMITED,
    T_ERR_STALE_REQUEST, T_RES_BUNDLE,
};

use crate::alice::{
    STATUS_CLOSED, STATUS_OPEN, accept_res_bundle, add_outbound, check_ack_bundle, check_error,
    error_msg_id, get_outbound,
};
use crate::contact::{BobIssuer, ContactError, integrity_event};
use crate::epoch_send::{EnvelopeSigner, EpochRandom, EpochSender, SendError};
use crate::incoming::TimeInputError;
use crate::link::peek_type;
use crate::outbox::{
    CryptoErrorOutcome, MessageErrorOutcome, OutboxError, QueueError, RetryCounters, SendQueue,
};
use crate::receive::MESSAGE_STORE_FAILED;

// ------------------------------------------------------------------------------ constants

/// `ENVELOPE_RETRY_INTERVALS_S`: the pause before the repeat No. n of the same envelope.
pub const ENVELOPE_RETRY_INTERVALS_S: [u64; 4] = [10, 30, 120, 300];
/// `ENVELOPE_MAX_ATTEMPTS`: the first attempt and 4 repeats.
pub const ENVELOPE_MAX_ATTEMPTS: u32 = 1 + ENVELOPE_RETRY_INTERVALS_S.len() as u32;
/// `ENVELOPE_REPEAT_AFTER_EXHAUST_S` (задача 292, поправка владельца: 2 минуты). После исчерпания
/// `ENVELOPE_MAX_ATTEMPTS` сообщение не останавливается: оно повторяется с этим постоянным интервалом
/// (без нарастания), пока не истечёт срок жизни в очереди (`EXPIRED`). Одна попытка на контакт в
/// полёте обеспечивает проход контакта. Отступление от эталона Python: R-номер в `docs\deviations.md`.
pub const ENVELOPE_REPEAT_AFTER_EXHAUST_S: u64 = 120;
/// `SEND_MAX_TEXT_BYTES`: the longest text of `send` (the IS_EPOCH_INIT envelope fits the frame).
pub const SEND_MAX_TEXT_BYTES: usize =
    ACK_LEN_WITH_BLOCK - ENVELOPE_HEADER_LEN - EPOCH_INIT_MIN_PAYLOAD - SIG_LEN;

/// `SEND_NOT_IN_CONTACTS`.
pub const SEND_NOT_IN_CONTACTS: &str = "NOT_IN_CONTACTS";
/// `SEND_QUEUED_NO_KEYS`.
pub const SEND_QUEUED_NO_KEYS: &str = "QUEUED_NO_KEYS";
/// `SEND_QUEUED_TERMINAL`.
pub const SEND_QUEUED_TERMINAL: &str = "QUEUED_TERMINAL";
/// `SEND_SENT`.
pub const SEND_SENT: &str = "SENT";
/// `SEND_NETWORK_FAILURE`.
pub const SEND_NETWORK_FAILURE: &str = "NETWORK_FAILURE";
/// `_RESEND`: the envelope is re-encrypted, repeat at once (internal).
pub const SEND_RESEND: &str = "RESEND";
/// `_SKIP`: the message is no longer sent automatically (internal).
pub const SEND_SKIP: &str = "SKIP";

/// The text of the rollback of a probe transaction (never shown).
const PROBE_TEXT: &str = "alice pool probe";
/// The text of the rollback of a queue transaction refused by `outbox` (never shown).
const QUEUE_ROLLBACK_TEXT: &str = "send queue call refused";

// ------------------------------------------------------------------------------ errors, events

/// A failure of a node-thread step (Python: an exception in `node.run`; the caller treats it as
/// `NETWORK_FAILURE` and swallows it). The texts are those of the sources, without data.
#[derive(Debug)]
#[non_exhaustive]
pub enum OutgoingError {
    Store(StoreError),
    Contact(ContactError),
    Outbox(OutboxError),
    Send(SendError),
    Time(TimeInputError),
}

impl OutgoingError {
    /// The integrity event of a damaged row or layout behind this failure (Python's `_store_sql`
    /// writes it before raising), or `None`.
    pub fn integrity_code(&self) -> Option<&'static str> {
        match self {
            OutgoingError::Store(e) | OutgoingError::Send(SendError::Store(e)) => {
                integrity_event(e)
            }
            OutgoingError::Contact(ContactError::Store(e)) => integrity_event(e),
            _ => None,
        }
    }
}

impl fmt::Display for OutgoingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OutgoingError::Store(e) => fmt::Display::fmt(e, f),
            OutgoingError::Contact(e) => fmt::Display::fmt(e, f),
            OutgoingError::Outbox(e) => fmt::Display::fmt(e, f),
            OutgoingError::Send(e) => fmt::Display::fmt(e, f),
            OutgoingError::Time(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for OutgoingError {}

impl From<StoreError> for OutgoingError {
    fn from(e: StoreError) -> Self {
        OutgoingError::Store(e)
    }
}

impl From<ContactError> for OutgoingError {
    fn from(e: ContactError) -> Self {
        OutgoingError::Contact(e)
    }
}

impl From<OutboxError> for OutgoingError {
    fn from(e: OutboxError) -> Self {
        OutgoingError::Outbox(e)
    }
}

impl From<QueueError> for OutgoingError {
    fn from(e: QueueError) -> Self {
        match e {
            QueueError::Outbox(o) => OutgoingError::Outbox(o),
            QueueError::Store(s) => OutgoingError::Store(s),
        }
    }
}

impl From<SendError> for OutgoingError {
    fn from(e: SendError) -> Self {
        OutgoingError::Send(e)
    }
}

impl From<TimeInputError> for OutgoingError {
    fn from(e: TimeInputError) -> Self {
        OutgoingError::Time(e)
    }
}

/// The events of one node-thread step: the codes for the journal (in the order they happened) and
/// the integrity events of the store reads (for `take_integrity_events`).
#[derive(Debug, Default, Clone)]
pub struct OutEvents {
    pub codes: Vec<&'static str>,
    pub integrity: Vec<IntegrityEvent>,
}

impl OutEvents {
    fn codes(&mut self, codes: &[&'static str]) {
        self.codes.extend_from_slice(codes);
    }

    fn integrity(&mut self, events: &[IntegrityEvent]) {
        for e in events {
            self.codes.push(e.code());
            self.integrity.push(e.clone());
        }
    }
}

// ------------------------------------------------------------------------------ results

/// One step of the queue pass of a contact (`_next_in_node`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// `("SEND", msg_id, onion, envelope)`: send it.
    Send {
        msg_id: MsgId,
        onion: String,
        envelope: Vec<u8>,
    },
    /// `(code, msg_id | None)`: stop the pass (`QUEUED_TERMINAL`, `QUEUED_NO_KEYS`,
    /// `NETWORK_FAILURE`).
    Stop {
        code: &'static str,
        msg_id: Option<MsgId>,
    },
    /// `(SENT, msg_id)`: the row was confirmed earlier and is removed now.
    Sent(MsgId),
    /// `(_SKIP, msg_id)`: the message is no longer sent automatically.
    Skip(MsgId),
    /// `(None, None)`: the queue is empty.
    Empty,
}

/// One tick of the timer (`_tick_in_node`): the contacts whose pass starts, and the REQ_BUNDLE
/// packets to send `(IK, onion address, packet)`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Tick {
    pub kicks: Vec<Ik>,
    pub reqs: Vec<(Ik, String, Vec<u8>)>,
}

// ------------------------------------------------------------------------------ the queue helper

/// The calls of one [`SendQueue`] in ONE write transaction; a refusal of `outbox` rolls back and
/// is returned as it is.
fn queue_call<T>(
    write: &mut WriteStore,
    f: impl FnOnce(&mut SendQueue<'_, '_>) -> Result<T, QueueError>,
) -> Result<T, OutgoingError> {
    let mut failure: Option<OutboxError> = None;
    let r = with_write_transaction(write, |tx| {
        let mut q = SendQueue::new(tx);
        f(&mut q).map_err(|e| match e {
            QueueError::Store(s) => s,
            QueueError::Outbox(o) => {
                failure = Some(o);
                StoreError::Storage(QUEUE_ROLLBACK_TEXT)
            }
        })
    });
    r.map_err(|e| match failure.take() {
        Some(o) => OutgoingError::Outbox(o),
        None => OutgoingError::Store(e),
    })
}

/// `store.send_queue_list(ik, WAITING_KEYS)`: the msg_ids in the order of the queue.
fn waiting_rows(write: &mut WriteStore, ik: &Ik) -> Result<Vec<(MsgId, i64)>, StoreError> {
    with_write_transaction(write, |tx| {
        tx.send_queue_list(ik, Some(SendQueueStatus::WaitingKeys))
    })
    .map(|rows| rows.into_iter().map(|(m, _s, c)| (m, c)).collect())
}

/// `store.alice_count(ik, "AVAILABLE") > 0`: the store has no count, so the oldest AVAILABLE key
/// is taken in a transaction that is always rolled back (nothing changes).
fn alice_available(write: &mut WriteStore, ik: &Ik) -> Result<bool, StoreError> {
    let r = with_write_transaction(write, |tx| match tx.alice_take_available(ik) {
        Ok(_) => Err(StoreError::Storage(PROBE_TEXT)), // roll the take back
        Err(StoreError::KeyNotFound(_)) => Ok(false),
        Err(e) => Err(e),
    });
    match r {
        Ok(v) => Ok(v),
        Err(StoreError::Storage(t)) if t == PROBE_TEXT => Ok(true),
        Err(e) => Err(e),
    }
}

/// `ms` (`state.clock()`) as the `system_time` of the protocol checks.
fn system_time(now: i64) -> Result<u64, OutgoingError> {
    u64::try_from(now).map_err(|_| OutgoingError::Time(TimeInputError("system_time")))
}

/// `_message_delivered_in_node` after `send_queue_delete`: the chat row OUT → DELIVERED in its own
/// transaction; a failure or no row — the event `MESSAGE_STORE_FAILED` (only the code).
fn message_delivered(write: &mut WriteStore, ik: &Ik, msg_id: &MsgId, ev: &mut OutEvents) {
    let r = with_write_transaction(write, |tx| {
        tx.messages_set_status(ik, msg_id, MessageStatus::Delivered)
    });
    if !matches!(r, Ok(true)) {
        ev.codes(&[MESSAGE_STORE_FAILED]);
    }
}

/// The delivered row: `send_queue_delete` (its own transaction), then the chat status.
fn deliver(
    write: &mut WriteStore,
    ik: &Ik,
    msg_id: &MsgId,
    ev: &mut OutEvents,
) -> Result<(), OutgoingError> {
    with_write_transaction(write, |tx| tx.send_queue_delete(ik, msg_id))?;
    message_delivered(write, ik, msg_id, ev);
    Ok(())
}

// ------------------------------------------------------------------------------ the state

/// The in-memory part of Python's `Outgoing` (see the module documentation). `S` signs the
/// envelopes with the own IK; `R` is the random source of the epochs.
pub struct OutgoingState<S, R> {
    own_ik: Ik,
    epochs: EpochSender<S, R>,
    retry: RetryCounters,
    envelopes: HashMap<MsgId, Vec<u8>>,
    skipped: HashSet<MsgId>,
    attempts: HashMap<MsgId, u32>,
    next_due: HashMap<MsgId, Option<i64>>,
    needs_keys: HashSet<Ik>,
    /// Task 306 (2026-12-16): after the second ERR_KEY_LOST the old pool is not used any more; the
    /// contact waits for a new RES_BUNDLE (no encryption with the leftover pool, no shortcut).
    awaiting_pool: HashSet<Ik>,
    req_started: HashSet<Ik>,
    closed: bool,
}

impl<S, R> fmt::Debug for OutgoingState<S, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OutgoingState(closed={})", self.closed)
    }
}

impl<S: EnvelopeSigner, R: EpochRandom> OutgoingState<S, R> {
    /// `_build_outgoing`: the state of the open node with the IK `own_ik`.
    pub fn new(own_ik: Ik, signer: S, rng: R) -> Self {
        OutgoingState {
            own_ik,
            epochs: EpochSender::new(own_ik, signer, rng),
            retry: RetryCounters::new(),
            envelopes: HashMap::new(),
            skipped: HashSet::new(),
            attempts: HashMap::new(),
            next_due: HashMap::new(),
            needs_keys: HashSet::new(),
            awaiting_pool: HashSet::new(),
            req_started: HashSet::new(),
            closed: false,
        }
    }

    // -------------------------------------------------- read access (tests, the window)

    /// The own IK.
    pub fn own_ik(&self) -> &Ik {
        &self.own_ik
    }

    /// `out.retry`.
    pub fn retry(&self) -> &RetryCounters {
        &self.retry
    }

    /// `out.attempts.get(msg_id, 0)`: the network failures of the current series.
    pub fn attempts(&self, msg_id: &MsgId) -> u32 {
        self.attempts.get(msg_id).copied().unwrap_or(0)
    }

    /// The number of messages with a counted failure (`len(out.attempts)`).
    pub fn attempts_len(&self) -> usize {
        self.attempts.len()
    }

    /// `out.next_due.get(msg_id)`: `None` — no record; `Some(None)` — the repeats are exhausted;
    /// `Some(Some(t))` — no repeat before `t` (ms of `state.clock()`).
    pub fn next_due(&self, msg_id: &MsgId) -> Option<Option<i64>> {
        self.next_due.get(msg_id).copied()
    }

    /// `msg_id in out.skipped`.
    pub fn is_skipped(&self, msg_id: &MsgId) -> bool {
        self.skipped.contains(msg_id)
    }

    /// `ik in out.needs_keys`.
    pub fn needs_keys(&self, ik: &Ik) -> bool {
        self.needs_keys.contains(ik)
    }

    /// `ik in out.req_started`.
    pub fn req_started(&self, ik: &Ik) -> bool {
        self.req_started.contains(ik)
    }

    /// `out.envelopes.get(msg_id)`: the ready envelope (sent again by a repeat).
    pub fn envelope(&self, msg_id: &MsgId) -> Option<&[u8]> {
        self.envelopes.get(msg_id).map(Vec::as_slice)
    }

    /// `len(out.envelopes)`.
    pub fn envelopes_len(&self) -> usize {
        self.envelopes.len()
    }

    /// `out.closed`.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    // -------------------------------------------------- the schedule of the repeats

    /// `due(msg_id, now)`: the first attempt has not happened, or its repeat time has come and the
    /// limit is not exhausted (inclusive).
    pub fn due(&self, msg_id: &MsgId, now: i64) -> bool {
        if self.attempts(msg_id) == 0 {
            return true;
        }
        matches!(self.next_due.get(msg_id), Some(Some(due)) if now >= *due)
    }

    /// `record_failure(msg_id, now)`: the failure No. n; the next repeat after
    /// `ENVELOPE_RETRY_INTERVALS_S[n-1]`; after `ENVELOPE_MAX_ATTEMPTS` failures — every
    /// `ENVELOPE_REPEAT_AFTER_EXHAUST_S` (задача 292), until the queue expires the message
    /// (`next_due = None`) until "Tor is available again".
    pub fn record_failure(&mut self, msg_id: &MsgId, now: i64) {
        let n = self.attempts(msg_id).saturating_add(1);
        self.attempts.insert(*msg_id, n);
        let idx = usize::try_from(n).unwrap_or(usize::MAX);
        let next = if n < ENVELOPE_MAX_ATTEMPTS && idx <= ENVELOPE_RETRY_INTERVALS_S.len() {
            let ms = i64::try_from(ENVELOPE_RETRY_INTERVALS_S[idx - 1] * 1000).unwrap_or(i64::MAX);
            Some(now.saturating_add(ms))
        } else {
            // задача 292: после исчерпания — повтор с постоянным интервалом, не остановка
            let ms = i64::try_from(ENVELOPE_REPEAT_AFTER_EXHAUST_S * 1000).unwrap_or(i64::MAX);
            Some(now.saturating_add(ms))
        };
        self.next_due.insert(*msg_id, next);
    }

    /// `forget(msg_id)`: the schedule and the ready envelope of the message.
    pub fn forget(&mut self, msg_id: &MsgId) {
        self.attempts.remove(msg_id);
        self.next_due.remove(msg_id);
        self.envelopes.remove(msg_id);
    }

    /// `reset_schedule()`: "Tor is available again" — a new series for every message.
    pub fn reset_schedule(&mut self) {
        self.attempts.clear();
        self.next_due.clear();
    }

    /// `Outgoing.close()` (the memory part): the envelopes dropped, the CK of the sending epochs
    /// erased. A repeated call does nothing more.
    pub fn close(&mut self) {
        self.closed = true;
        self.envelopes.clear();
        self.epochs.close();
    }

    // -------------------------------------------------- node-thread steps

    /// `_blocked_code(out, contact, now)`: the terminal of the queue (12.3), the freezing or
    /// `automation_off` (12.4) — `QUEUED_TERMINAL`; otherwise `None`.
    pub fn blocked_code(
        &self,
        write: &mut WriteStore,
        ik: &Ik,
        now: i64,
    ) -> Result<Option<&'static str>, OutgoingError> {
        if !queue_call(write, |q| q.can_send(ik, now))? {
            return Ok(Some(SEND_QUEUED_TERMINAL));
        }
        if self.retry.is_frozen(ik)? || !self.retry.automation_enabled(ik)? {
            return Ok(Some(SEND_QUEUED_TERMINAL));
        }
        Ok(None)
    }

    /// `_enqueue_in_node`: not in the address book — `NOT_IN_CONTACTS` (nothing queued); otherwise
    /// the WAITING_KEYS row and the chat row OUT / SENT in ONE transaction, then
    /// `QUEUED_TERMINAL` or `None`.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &mut self,
        write: &mut WriteStore,
        read: &ReadOnlyStore,
        ik: &Ik,
        msg_id: &MsgId,
        created_ms: i64,
        payload: &[u8],
        ev: &mut OutEvents,
    ) -> Result<Option<&'static str>, OutgoingError> {
        let has = read.address_book_has(ik)?;
        ev.integrity(&has.events);
        if !has.present {
            return Ok(Some(SEND_NOT_IN_CONTACTS));
        }
        let mut failure: Option<OutboxError> = None;
        let r = with_write_transaction(write, |tx| {
            {
                let mut q = SendQueue::new(tx);
                q.enqueue(ik, msg_id, created_ms, payload)
                    .map_err(|e| match e {
                        QueueError::Store(s) => s,
                        QueueError::Outbox(o) => {
                            failure = Some(o);
                            StoreError::Storage(QUEUE_ROLLBACK_TEXT)
                        }
                    })?;
            }
            tx.messages_put(
                ik,
                msg_id,
                MessageDirection::Out,
                MessageStatus::Sent,
                created_ms,
                payload,
            )
        });
        if let Err(e) = r {
            return Err(match failure.take() {
                Some(o) => OutgoingError::Outbox(o),
                None => OutgoingError::Store(e),
            });
        }
        self.blocked_code(write, ik, created_ms)
    }

    /// `_next_in_node(store, out, contact_id, now)`: the next step of the pass of the contact.
    pub fn next_step(
        &mut self,
        write: &mut WriteStore,
        read: &ReadOnlyStore,
        ik: &Ik,
        now: i64,
        ev: &mut OutEvents,
    ) -> Result<Step, OutgoingError> {
        if let Some(code) = self.blocked_code(write, ik, now)? {
            return Ok(Step::Stop { code, msg_id: None });
        }
        let wr = waiting_rows(write, ik)?;
        for (msg_id, _created) in wr {
            if self.skipped.contains(&msg_id) {
                continue;
            }
            let rec = get_outbound(read, &msg_id)?;
            if let Some(r) = &rec {
                if r.status == STATUS_CLOSED {
                    deliver(write, ik, &msg_id, ev)?; // the ACK was already there: delivered
                    self.forget(&msg_id);
                    return Ok(Step::Sent(msg_id));
                }
                if r.status != STATUS_OPEN {
                    self.skipped.insert(msg_id); // EXPIRED_ON_RECIPIENT
                    self.forget(&msg_id);
                    return Ok(Step::Skip(msg_id));
                }
            }
            if !self.due(&msg_id, now) {
                // the repeat time has not come or the repeats are exhausted; strict order
                return Ok(Step::Stop {
                    code: SEND_NETWORK_FAILURE,
                    msg_id: Some(msg_id),
                });
            }
            let onion = match read.address_book_get(ik) {
                Ok(c) => c.onion_address,
                Err(StoreError::KeyNotFound(_)) => {
                    return Ok(Step::Stop {
                        code: SEND_NETWORK_FAILURE,
                        msg_id: Some(msg_id),
                    }); // the contact was removed: the rows remain
                }
                Err(e) => return Err(e.into()),
            };
            let envelope = match self.envelopes.get(&msg_id) {
                Some(e) => e.clone(),
                None => {
                    let (status, created, payload) =
                        with_write_transaction(write, |tx| tx.send_queue_get(ik, &msg_id))?;
                    let Some(payload) = payload.filter(|_| status == SendQueueStatus::WaitingKeys)
                    else {
                        continue;
                    };
                    let Ok(created_u) = u64::try_from(created) else {
                        continue;
                    };
                    if self.awaiting_pool.contains(ik) {
                        self.needs_keys.insert(*ik);
                        return Ok(Step::Stop {
                            code: SEND_QUEUED_NO_KEYS,
                            msg_id: Some(msg_id),
                        });
                    }
                    let envelope = match self.epochs.send(write, ik, &msg_id, created_u, &payload) {
                        Ok(e) => e,
                        Err(SendError::PoolEmpty) => {
                            self.needs_keys.insert(*ik); // the timer will request a bundle
                            return Ok(Step::Stop {
                                code: SEND_QUEUED_NO_KEYS,
                                msg_id: Some(msg_id),
                            });
                        }
                        Err(e) => return Err(e.into()),
                    };
                    self.needs_keys.remove(ik);
                    if rec.is_none() {
                        add_outbound(write, &msg_id, ik, created_u)?;
                    }
                    self.envelopes.insert(msg_id, envelope.clone());
                    envelope
                }
            };
            return Ok(Step::Send {
                msg_id,
                onion,
                envelope,
            });
        }
        Ok(Step::Empty)
    }

    /// `_reply_in_node(store, out, contact_id, msg_id, reply, now)`: the reply to an envelope.
    /// ACK_BUNDLE — `check_ack_bundle`; ERR_EPOCH_EXCEEDED / ERR_KEY_LOST / ERR_EXPIRED —
    /// `check_error`. The record CLOSED — the row removed, `SENT`. An accepted crypto error of this
    /// msg_id: counted (12.4); `RESEND` (re-encrypted, repeat at once), `SKIP` (FATAL or
    /// ERR_EXPIRED), `QUEUED_TERMINAL` (freezing / automation off), `QUEUED_NO_KEYS`. Anything else
    /// (no reply, another type, a refused check, an ACK that did not close the record) —
    /// `NETWORK_FAILURE` with the repeat of the same envelope by the schedule.
    #[allow(clippy::too_many_arguments)]
    pub fn on_reply<V: Ed25519Verifier + ?Sized>(
        &mut self,
        write: &mut WriteStore,
        read: &ReadOnlyStore,
        verifier: &V,
        ik: &Ik,
        msg_id: &MsgId,
        reply: Option<&[u8]>,
        now: i64,
        ev: &mut OutEvents,
    ) -> Result<&'static str, OutgoingError> {
        let t = reply.and_then(peek_type);
        let own_ik = self.own_ik;
        // (accepted, the msg_id of the error ref)
        let mut decision: Option<(bool, Option<MsgId>)> = None;
        if let Some(data) = reply {
            match t {
                Some(T_ACK_BUNDLE) => {
                    let d =
                        check_ack_bundle(write, read, verifier, &own_ik, data, system_time(now)?)?;
                    ev.codes(&d.events);
                    decision = Some((d.accepted(), None));
                }
                Some(T_ERR_EPOCH_EXCEEDED | T_ERR_KEY_LOST | T_ERR_EXPIRED) => {
                    let d = check_error(write, read, verifier, &own_ik, data, system_time(now)?)?;
                    ev.codes(&d.events);
                    let mid = d.packet.as_ref().and_then(|p| error_msg_id(&p.ref_));
                    decision = Some((d.accepted(), mid));
                }
                _ => {}
            }
        }
        let rec = get_outbound(read, msg_id)?;
        if rec.as_ref().is_some_and(|r| r.status == STATUS_CLOSED) {
            deliver(write, ik, msg_id, ev)?;
            self.forget(msg_id);
            self.retry.record_success(ik)?;
            self.retry.forget_message(msg_id)?;
            return Ok(SEND_SENT);
        }
        let Some((true, ref_msg)) = decision.filter(|_| t != Some(T_ACK_BUNDLE)) else {
            self.record_failure(msg_id, now); // a repeat with the same envelope
            return Ok(SEND_NETWORK_FAILURE);
        };
        if ref_msg.as_ref() != Some(msg_id) {
            self.record_failure(msg_id, now);
            return Ok(SEND_NETWORK_FAILURE);
        }
        self.forget(msg_id); // a new envelope — a new series of repeats
        let Some(err_type) = t else {
            return Ok(SEND_NETWORK_FAILURE);
        };
        if err_type == T_ERR_EXPIRED {
            self.skipped.insert(*msg_id);
            return Ok(SEND_SKIP);
        }
        match self.retry.record_crypto_error(ik, err_type)? {
            CryptoErrorOutcome::ContactFrozen | CryptoErrorOutcome::AutomationOff => {
                return Ok(SEND_QUEUED_TERMINAL);
            }
            CryptoErrorOutcome::ErrorCounted => {}
        }
        if self.retry.record_message_error(msg_id)? == MessageErrorOutcome::Fatal {
            // задача 294 (решение владельца «а»): вместо пропуска — сброс всего пула ключей контакта,
            // сообщение остаётся в очереди, ставится запрос нового набора (REQ_BUNDLE по расписанию)
            with_write_transaction(write, |tx| tx.alice_deprecate_available(ik, now))?;
            self.awaiting_pool.insert(*ik);
            self.needs_keys.insert(*ik);
            return Ok(SEND_QUEUED_NO_KEYS);
        }
        let (status, created, payload) =
            with_write_transaction(write, |tx| tx.send_queue_get(ik, msg_id))?;
        let Some(payload) = payload.filter(|_| status == SendQueueStatus::WaitingKeys) else {
            return Ok(SEND_SKIP);
        };
        let Ok(created_u) = u64::try_from(created) else {
            return Ok(SEND_SKIP);
        };
        match self
            .epochs
            .reencrypt(write, ik, msg_id, created_u, &payload)
        {
            Ok(envelope) => {
                self.envelopes.insert(*msg_id, envelope);
                Ok(SEND_RESEND)
            }
            Err(SendError::PoolEmpty) => {
                self.needs_keys.insert(*ik);
                Ok(SEND_QUEUED_NO_KEYS)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// `_contacts_with_rows(store)`: the contacts of the address book with WAITING_KEYS rows.
    fn contacts_with_rows(
        write: &mut WriteStore,
        read: &ReadOnlyStore,
        ev: &mut OutEvents,
    ) -> Result<Vec<Ik>, OutgoingError> {
        let list = read.address_book_list()?;
        ev.integrity(&list.events);
        let mut out = Vec::new();
        for c in list.items {
            if !waiting_rows(write, &c.ik)?.is_empty() {
                out.push(c.ik);
            }
        }
        Ok(out)
    }

    /// `_tor_back_in_node(store, out)`: a new series of repeats; the contacts with rows.
    pub fn tor_back(
        &mut self,
        write: &mut WriteStore,
        read: &ReadOnlyStore,
        ev: &mut OutEvents,
    ) -> Result<Vec<Ik>, OutgoingError> {
        self.reset_schedule();
        Self::contacts_with_rows(write, read, ev)
    }

    /// `_tick_in_node(store, out, now)`: terminal, freezing, automation off — nothing. A contact
    /// waiting for keys: AVAILABLE keys appeared — a pass; otherwise an automatic REQ_BUNDLE (the
    /// first at once, the repeats by `req_bundle_due`, `issuer` assembles it; `None` — none).
    /// Otherwise a pass when the repeat time of the first message has come.
    #[allow(clippy::too_many_arguments)]
    pub fn tick<G: EpochRandom + ?Sized>(
        &mut self,
        write: &mut WriteStore,
        read: &ReadOnlyStore,
        now: i64,
        rng: &mut G,
        issuer: Option<&BobIssuer>,
        ev: &mut OutEvents,
    ) -> Result<Tick, OutgoingError> {
        let mut tick = Tick::default();
        let list = read.address_book_list()?;
        ev.integrity(&list.events);
        for c in list.items {
            let ik = c.ik;
            let rows = waiting_rows(write, &ik)?;
            if rows.is_empty() || self.blocked_code(write, &ik, now)?.is_some() {
                continue;
            }
            if self.awaiting_pool.contains(&ik) {
                self.needs_keys.insert(ik);
            }
            if self.needs_keys.contains(&ik) {
                if !self.awaiting_pool.contains(&ik) && alice_available(write, &ik)? {
                    self.needs_keys.remove(&ik);
                    tick.kicks.push(ik);
                    continue;
                }
                if !self.retry.automation_enabled(&ik)? || self.retry.is_frozen(&ik)? {
                    continue;
                }
                if !queue_call(write, |q| q.auto_req_bundle_allowed(&ik, now))? {
                    continue;
                }
                if self.req_started.contains(&ik) && !self.retry.req_bundle_due(&ik, now)? {
                    continue;
                }
                let Some(issuer) = issuer else {
                    continue;
                };
                let req = issuer.request_pool_after_reset(write, rng, &ik, system_time(now)?)?;
                self.retry.record_req_bundle_sent(&ik, now)?;
                self.req_started.insert(ik);
                tick.reqs.push((ik, c.onion_address, req));
                continue;
            }
            let head = rows.iter().map(|r| r.0).find(|m| !self.skipped.contains(m));
            if head.is_some_and(|m| self.due(&m, now)) && !self.awaiting_pool.contains(&ik) {
                tick.kicks.push(ik);
            }
        }
        Ok(tick)
    }

    /// `_req_reply_in_node(store, out, contact_id, reply, now)`: RES_BUNDLE — `accept_res_bundle`
    /// (accepted: the REQ_BUNDLE cycle closed, `true`); ERR_RATE_LIMITED / ERR_STALE_REQUEST —
    /// `check_error`. Otherwise `false`.
    #[allow(clippy::too_many_arguments)]
    pub fn on_req_reply<V: Ed25519Verifier + ?Sized>(
        &mut self,
        write: &mut WriteStore,
        read: &ReadOnlyStore,
        verifier: &V,
        ik: &Ik,
        reply: Option<&[u8]>,
        now: i64,
        ev: &mut OutEvents,
    ) -> Result<bool, OutgoingError> {
        let Some(data) = reply else {
            return Ok(false);
        };
        let own_ik = self.own_ik;
        match peek_type(data) {
            Some(T_RES_BUNDLE) => {
                let d = accept_res_bundle(write, read, verifier, &own_ik, data, system_time(now)?)?;
                ev.codes(&d.events);
                if d.accepted() {
                    // Cached envelopes of this contact were made with the old keys: drop them, so the
                    // queue is encrypted again with the new set (fix 2026-12-16; cache was never cleared).
                    let queued = with_write_transaction(write, |tx| tx.send_queue_list(ik, None))?;
                    for (msg_id, _status, _created) in queued {
                        self.envelopes.remove(&msg_id);
                    }
                    self.retry.clear_req_bundle(ik)?;
                    self.req_started.remove(ik);
                    self.needs_keys.remove(ik);
                    self.awaiting_pool.remove(ik);
                    return Ok(true);
                }
            }
            Some(T_ERR_RATE_LIMITED | T_ERR_STALE_REQUEST) => {
                let d = check_error(write, read, verifier, &own_ik, data, system_time(now)?)?;
                ev.codes(&d.events);
            }
            _ => {}
        }
        Ok(false)
    }
}

/// `_has_pending_in_node(store)`: a row of the send queue (any status) of a contact of the address
/// book.
pub fn has_pending(
    write: &mut WriteStore,
    read: &ReadOnlyStore,
    ev: &mut OutEvents,
) -> Result<bool, OutgoingError> {
    let list = read.address_book_list()?;
    ev.integrity(&list.events);
    let iks: Vec<Ik> = list.items.iter().map(|c| c.ik).collect();
    Ok(with_write_transaction(write, |tx| {
        for ik in &iks {
            if !tx.send_queue_list(ik, None)?.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    })?)
}

/// `node.queue_counts(contact)`: `(WAITING_KEYS, EXPIRED)` rows of the contact.
pub fn queue_counts(write: &mut WriteStore, ik: &Ik) -> Result<(usize, usize), OutgoingError> {
    let rows = with_write_transaction(write, |tx| tx.send_queue_list(ik, None))?;
    let waiting = rows
        .iter()
        .filter(|r| r.1 == SendQueueStatus::WaitingKeys)
        .count();
    Ok((waiting, rows.len() - waiting))
}
