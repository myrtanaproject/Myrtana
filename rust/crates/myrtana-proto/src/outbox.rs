//! The outgoing side (task 226, step 5.5 part 1): `outbox.py` of format 2 — the backoff of the
//! REQ_BUNDLE repeats (12.2), the delivery period of the queue (11.5), the counters and the
//! circuit breaker ([`RetryCounters`], 12.2 and 12.4) and the queue state machine Option A
//! ([`SendQueue`], 12.3).
//!
//! # Memory and the store
//!
//! [`RetryCounters`] is in memory in Python too (a reset on restart is an accepted risk).
//! [`SendQueue`] (task 227) keeps no state: it reads and writes the `send_queue` table through a
//! [`WriteTx`] (`send_queue_insert`, `send_queue_list`, `send_queue_get`, `send_queue_expire`,
//! `send_queue_delete`, `send_queue_delete_expired`), as Python's class over `storage.KeyStore`;
//! the state after a restart is that of the table.
//!
//! # Integers
//!
//! The times are Unix ms as `i64` arguments: a negative value is the refusal of `_check_ms`; the
//! range of the type is `0..=2^63-1`, the range of `storage._sql_int`. The derived moments
//! (`created_at + 518400 s`, `now + backoff`) are `u64` and cannot overflow from that range.
//!
//! Time is injected (`now_ms`); no logs; the error texts are the constants of Python (no
//! contact_id, msg_id or payload).

use std::collections::HashMap;
use std::fmt;

use myrtana_store::StoreError;
use myrtana_store::mac::SendQueueStatus;
use myrtana_store::write::WriteTx;
use myrtana_wire::{IK_LEN, T_ERR_EPOCH_EXCEEDED, T_ERR_KEY_LOST};

/// 12.2: the backoff of the REQ_BUNDLE repeats, minutes.
pub const BACKOFF_MINUTES: [u64; 8] = [1, 5, 15, 60, 120, 240, 480, 720];
/// 12.2: the ceiling, 12 hours.
pub const BACKOFF_CAP_MINUTES: u64 = 720;
const MINUTE_MS: u64 = 60_000;

/// 12.4: consecutive ERR_KEY_LOST / ERR_EPOCH_EXCEEDED from a contact → freezing.
pub const MAX_CONTACT_ERRORS: u64 = 3;
/// 12.4: the recreation of the session; after a failure the automation is switched off.
pub const MAX_RESET_ATTEMPTS: u64 = 1;
/// 12.4: for one message.
pub const MAX_RETRIES: u64 = 1;
/// 12.2: the limit of repeats per contact.
pub const MAX_REQ_BUNDLE_RETRIES: u64 = 10;

/// 11.5, 12.3: the delivery period from `created_at` of the message, seconds.
pub const QUEUE_DAYS_S: u64 = 518_400;
/// The same in ms.
pub const QUEUE_DAYS_MS: u64 = QUEUE_DAYS_S * 1000;

/// `_MSG_ID_LEN`.
pub const MSG_ID_LEN: usize = 16;

/// A contact id: the IK of the contact (`wire.IK_LEN` = 32 bytes).
pub type ContactId = [u8; IK_LEN];
/// A message id (16 bytes).
pub type MsgId = [u8; MSG_ID_LEN];

// The refusal texts, verbatim from `outbox.py` (format 2) and `storage.py`.
const E_RETRY_NUMBER: &str = "retry_number: an integer >= 1";
const E_CREATED_AT_MS: &str = "created_at_ms: a non-negative integer (ms)";
const E_NOW_MS: &str = "now_ms: a non-negative integer (ms)";
const E_CONTACT: &str = "contact_id: expected 32 bytes";
const E_MSG_ID: &str = "msg_id: expected 16 bytes";
const E_ERR_TYPE: &str = "err_type: expected ERR_KEY_LOST or ERR_EPOCH_EXCEEDED";
const E_KEY_EXISTS: &str = "send queue row is already written";

/// The refusals of this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxError {
    /// `ValueError` of `outbox.py`; the text is verbatim.
    Value(&'static str),
    /// `storage.KeyExistsError` of `send_queue_insert`: the pair (contact_id, msg_id) is queued.
    KeyExists,
}

impl OutboxError {
    /// The text of the refusal, verbatim from Python.
    pub fn message(&self) -> &'static str {
        match self {
            OutboxError::Value(m) => m,
            OutboxError::KeyExists => E_KEY_EXISTS,
        }
    }
}

impl fmt::Display for OutboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for OutboxError {}

/// The name of a time argument of `_check_ms` (it selects the refusal text).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsArg {
    /// `"created_at_ms"`.
    CreatedAtMs,
    /// `"now_ms"`.
    NowMs,
}

/// `_check_ms`: a non-negative integer (ms); otherwise `"{name}: a non-negative integer (ms)"`.
pub fn check_ms(v: i64, name: MsArg) -> Result<u64, OutboxError> {
    u64::try_from(v).map_err(|_| {
        OutboxError::Value(match name {
            MsArg::CreatedAtMs => E_CREATED_AT_MS,
            MsArg::NowMs => E_NOW_MS,
        })
    })
}

/// `_check_contact`: exactly 32 bytes; otherwise `"contact_id: expected 32 bytes"`.
pub fn check_contact(contact_id: &[u8]) -> Result<ContactId, OutboxError> {
    ContactId::try_from(contact_id).map_err(|_| OutboxError::Value(E_CONTACT))
}

/// `_check_msg_id`: exactly 16 bytes; otherwise `"msg_id: expected 16 bytes"`.
pub fn check_msg_id(msg_id: &[u8]) -> Result<MsgId, OutboxError> {
    MsgId::try_from(msg_id).map_err(|_| OutboxError::Value(E_MSG_ID))
}

/// `backoff_ms`: the delay before the repeat No. `retry_number` (1, 2, ...) of REQ_BUNDLE, ms
/// (12.2). The repeats after the eighth — by the ceiling of 720 minutes. `retry_number < 1` —
/// `"retry_number: an integer >= 1"`.
pub fn backoff_ms(retry_number: i64) -> Result<u64, OutboxError> {
    if retry_number < 1 {
        return Err(OutboxError::Value(E_RETRY_NUMBER));
    }
    let idx = usize::try_from(retry_number)
        .unwrap_or(usize::MAX)
        .min(BACKOFF_MINUTES.len())
        - 1;
    Ok(BACKOFF_MINUTES[idx].min(BACKOFF_CAP_MINUTES) * MINUTE_MS)
}

/// `queue_deadline_ms`: `created_at + 518400 s` (11.5); the freezing does not extend it (12.4).
pub fn queue_deadline_ms(created_at_ms: i64) -> Result<u64, OutboxError> {
    Ok(check_ms(created_at_ms, MsArg::CreatedAtMs)? + QUEUE_DAYS_MS)
}

/// `queue_expired`: `now >= created_at + 518400 s` (the boundary is inclusive). `now_ms` is
/// checked first, as in Python.
pub fn queue_expired(created_at_ms: i64, now_ms: i64) -> Result<bool, OutboxError> {
    let now = check_ms(now_ms, MsArg::NowMs)?;
    Ok(now >= queue_deadline_ms(created_at_ms)?)
}

/// The result of [`RetryCounters::record_crypto_error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoErrorOutcome {
    /// `ERROR_COUNTED`: counted, the threshold is not reached.
    ErrorCounted,
    /// `CONTACT_FROZEN`: the threshold `MAX_CONTACT_ERRORS`; a reset is needed.
    ContactFrozen,
    /// `AUTOMATION_OFF`: `MAX_RESET_ATTEMPTS` is exhausted; only manual actions.
    AutomationOff,
}

impl CryptoErrorOutcome {
    /// The code of Python.
    pub fn as_str(&self) -> &'static str {
        match self {
            CryptoErrorOutcome::ErrorCounted => "ERROR_COUNTED",
            CryptoErrorOutcome::ContactFrozen => "CONTACT_FROZEN",
            CryptoErrorOutcome::AutomationOff => "AUTOMATION_OFF",
        }
    }
}

/// The result of [`RetryCounters::record_message_error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageErrorOutcome {
    /// `RETRY`: the message can be re-encrypted and resent (12.1).
    Retry,
    /// `FATAL`: `MAX_RETRIES` is exhausted.
    Fatal,
}

impl MessageErrorOutcome {
    /// The code of Python.
    pub fn as_str(&self) -> &'static str {
        match self {
            MessageErrorOutcome::Retry => "RETRY",
            MessageErrorOutcome::Fatal => "FATAL",
        }
    }
}

#[derive(Debug, Default, Clone)]
struct ContactState {
    errors: u64,
    frozen: bool,
    reset_attempts: u64,
    automation_off: bool,
    req_retries: u64,
    req_next_ms: Option<u64>,
}

/// `RetryCounters`: the counters of 12.2 and 12.4 in memory, by contact and by message.
#[derive(Debug, Default, Clone)]
pub struct RetryCounters {
    contacts: HashMap<ContactId, ContactState>,
    msg_errors: HashMap<MsgId, u64>,
}

impl RetryCounters {
    /// An empty set of counters.
    pub fn new() -> Self {
        Self::default()
    }

    fn get(&mut self, contact_id: &[u8]) -> Result<&mut ContactState, OutboxError> {
        let cid = check_contact(contact_id)?;
        Ok(self.contacts.entry(cid).or_default())
    }

    fn peek(&self, contact_id: &[u8]) -> Result<Option<&ContactState>, OutboxError> {
        let cid = check_contact(contact_id)?;
        Ok(self.contacts.get(&cid))
    }

    /// `record_crypto_error`: `err_type` is checked before the contact.
    pub fn record_crypto_error(
        &mut self,
        contact_id: &[u8],
        err_type: u8,
    ) -> Result<CryptoErrorOutcome, OutboxError> {
        if err_type != T_ERR_KEY_LOST && err_type != T_ERR_EPOCH_EXCEEDED {
            return Err(OutboxError::Value(E_ERR_TYPE));
        }
        let st = self.get(contact_id)?;
        if st.automation_off {
            return Ok(CryptoErrorOutcome::AutomationOff);
        }
        st.errors = st.errors.saturating_add(1);
        if st.errors >= MAX_CONTACT_ERRORS {
            st.frozen = true;
            return Ok(CryptoErrorOutcome::ContactFrozen);
        }
        Ok(CryptoErrorOutcome::ErrorCounted)
    }

    /// `record_success`: the counter of errors in a row = 0 (the freezing stays).
    pub fn record_success(&mut self, contact_id: &[u8]) -> Result<(), OutboxError> {
        self.get(contact_id)?.errors = 0;
        Ok(())
    }

    /// `begin_reset`: `true` if an attempt of recreation is allowed; the attempt is counted.
    pub fn begin_reset(&mut self, contact_id: &[u8]) -> Result<bool, OutboxError> {
        let st = self.get(contact_id)?;
        if st.automation_off || st.reset_attempts >= MAX_RESET_ATTEMPTS {
            return Ok(false);
        }
        st.reset_attempts += 1;
        Ok(true)
    }

    /// `reset_failed`: when `MAX_RESET_ATTEMPTS` is exhausted, the automation is switched off.
    pub fn reset_failed(&mut self, contact_id: &[u8]) -> Result<(), OutboxError> {
        let st = self.get(contact_id)?;
        if st.reset_attempts >= MAX_RESET_ATTEMPTS {
            st.automation_off = true;
        }
        Ok(())
    }

    /// `reset_succeeded`: the freezing is removed, the counters zeroed, the automation on.
    pub fn reset_succeeded(&mut self, contact_id: &[u8]) -> Result<(), OutboxError> {
        let st = self.get(contact_id)?;
        st.errors = 0;
        st.frozen = false;
        st.reset_attempts = 0;
        st.automation_off = false;
        Ok(())
    }

    /// `is_frozen`.
    pub fn is_frozen(&self, contact_id: &[u8]) -> Result<bool, OutboxError> {
        Ok(self.peek(contact_id)?.is_some_and(|s| s.frozen))
    }

    /// `automation_enabled`.
    pub fn automation_enabled(&self, contact_id: &[u8]) -> Result<bool, OutboxError> {
        Ok(self.peek(contact_id)?.is_none_or(|s| !s.automation_off))
    }

    /// `consecutive_errors`.
    pub fn consecutive_errors(&self, contact_id: &[u8]) -> Result<u64, OutboxError> {
        Ok(self.peek(contact_id)?.map_or(0, |s| s.errors))
    }

    /// `record_message_error`: `Retry` while fewer than `MAX_RETRIES` errors, then `Fatal`.
    pub fn record_message_error(
        &mut self,
        msg_id: &[u8],
    ) -> Result<MessageErrorOutcome, OutboxError> {
        let mid = check_msg_id(msg_id)?;
        let n = self.msg_errors.get(&mid).copied().unwrap_or(0);
        if n >= MAX_RETRIES {
            return Ok(MessageErrorOutcome::Fatal);
        }
        self.msg_errors.insert(mid, n + 1);
        Ok(MessageErrorOutcome::Retry)
    }

    /// `forget_message`.
    pub fn forget_message(&mut self, msg_id: &[u8]) -> Result<(), OutboxError> {
        self.msg_errors.remove(&check_msg_id(msg_id)?);
        Ok(())
    }

    /// `record_req_bundle_sent`: counts the sending (the first one is not a repeat); returns the
    /// moment before which the next repeat is not allowed, or `None` if
    /// `MAX_REQ_BUNDLE_RETRIES` is exhausted. `now_ms` is checked before the contact.
    pub fn record_req_bundle_sent(
        &mut self,
        contact_id: &[u8],
        now_ms: i64,
    ) -> Result<Option<u64>, OutboxError> {
        let now = check_ms(now_ms, MsArg::NowMs)?;
        let st = self.get(contact_id)?;
        if st.req_next_ms.is_some() {
            if st.req_retries >= MAX_REQ_BUNDLE_RETRIES {
                return Ok(None);
            }
            st.req_retries += 1;
        }
        if st.req_retries >= MAX_REQ_BUNDLE_RETRIES {
            st.req_next_ms = Some(now);
            return Ok(None);
        }
        // req_retries + 1 is in 1..=10: backoff_ms cannot refuse.
        let retry = i64::try_from(st.req_retries + 1).unwrap_or(i64::MAX);
        let next = now + backoff_ms(retry)?;
        st.req_next_ms = Some(next);
        Ok(Some(next))
    }

    /// `req_bundle_due`: a repeat is allowed now (inclusive); `false` before the first sending
    /// and when the limit is exhausted. `now_ms` is checked before the contact.
    pub fn req_bundle_due(&self, contact_id: &[u8], now_ms: i64) -> Result<bool, OutboxError> {
        let now = check_ms(now_ms, MsArg::NowMs)?;
        let Some(st) = self.peek(contact_id)? else {
            return Ok(false);
        };
        let Some(next) = st.req_next_ms else {
            return Ok(false);
        };
        if st.req_retries >= MAX_REQ_BUNDLE_RETRIES {
            return Ok(false);
        }
        Ok(now >= next)
    }

    /// `req_bundle_retries`.
    pub fn req_bundle_retries(&self, contact_id: &[u8]) -> Result<u64, OutboxError> {
        Ok(self.peek(contact_id)?.map_or(0, |s| s.req_retries))
    }

    /// `clear_req_bundle`: a new cycle.
    pub fn clear_req_bundle(&mut self, contact_id: &[u8]) -> Result<(), OutboxError> {
        let cid = check_contact(contact_id)?;
        if let Some(st) = self.contacts.get_mut(&cid) {
            st.req_retries = 0;
            st.req_next_ms = None;
        }
        Ok(())
    }

    /// `clear`.
    pub fn clear(&mut self) {
        self.contacts.clear();
        self.msg_errors.clear();
    }
}

/// `storage.SQ_STATUSES`: the status of a row (QUEUED_NO_KEYS is not a row status: it is the
/// answer of a sending, the row stays WAITING_KEYS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueStatus {
    /// `WAITING_KEYS`: waits for the bundle (12.3).
    WaitingKeys,
    /// `EXPIRED`: the delivery period has expired, the payload is nulled (11.5).
    Expired,
}

impl QueueStatus {
    /// The status text of the table.
    pub fn as_str(&self) -> &'static str {
        match self {
            QueueStatus::WaitingKeys => "WAITING_KEYS",
            QueueStatus::Expired => "EXPIRED",
        }
    }

    fn to_store(self) -> SendQueueStatus {
        match self {
            QueueStatus::WaitingKeys => SendQueueStatus::WaitingKeys,
            QueueStatus::Expired => SendQueueStatus::Expired,
        }
    }

    fn from_store(s: SendQueueStatus) -> Self {
        match s {
            SendQueueStatus::WaitingKeys => QueueStatus::WaitingKeys,
            SendQueueStatus::Expired => QueueStatus::Expired,
        }
    }
}

/// A row of [`SendQueue::pending`]: `(msg_id, status, created_at_ms)`.
pub type PendingRow = (MsgId, QueueStatus, u64);

/// The refusals of [`SendQueue`]: an argument (the texts of `outbox.py`), a repeated
/// `(contact_id, msg_id)` ([`OutboxError::KeyExists`]), or the store (`RowMacError`,
/// `KeyNotFoundError`, SQLite...: the original [`StoreError`]).
#[derive(Debug)]
pub enum QueueError {
    /// A refusal of this module, [`OutboxError::KeyExists`] included.
    Outbox(OutboxError),
    /// A store error, as returned by `myrtana_store`.
    Store(StoreError),
}

impl fmt::Display for QueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QueueError::Outbox(e) => fmt::Display::fmt(e, f),
            QueueError::Store(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for QueueError {}

impl From<OutboxError> for QueueError {
    fn from(e: OutboxError) -> Self {
        QueueError::Outbox(e)
    }
}

impl From<StoreError> for QueueError {
    fn from(e: StoreError) -> Self {
        QueueError::Store(e)
    }
}

/// The error of [`SendQueue::on_keys_received`]: a refusal of an argument, a store error, or the
/// error of `send` passed out without changes.
#[derive(Debug)]
pub enum OnKeysError<E> {
    /// A refusal of this module.
    Outbox(OutboxError),
    /// A store error.
    Store(StoreError),
    /// The error returned by `send`.
    Send(E),
}

impl<E> From<OutboxError> for OnKeysError<E> {
    fn from(e: OutboxError) -> Self {
        OnKeysError::Outbox(e)
    }
}

impl<E> From<StoreError> for OnKeysError<E> {
    fn from(e: StoreError) -> Self {
        OnKeysError::Store(e)
    }
}

impl<E> From<QueueError> for OnKeysError<E> {
    fn from(e: QueueError) -> Self {
        match e {
            QueueError::Outbox(e) => OnKeysError::Outbox(e),
            QueueError::Store(e) => OnKeysError::Store(e),
        }
    }
}

/// `SendQueue` (`outbox.py:268-339`): the state machine of the queue Option A (12.3, 11.5) over
/// the `send_queue` table, inside one write transaction ([`WriteTx`]), as Python's class over
/// `storage.KeyStore`. There is no state in memory: after a restart the same state is derived
/// from the same rows.
///
/// The terminal of a contact is derived from the rows: [`SendQueue::terminal`] first moves the
/// expired WAITING_KEYS rows (oldest first) to EXPIRED with the payload nulled; the terminal =
/// the contact has an EXPIRED row. The exit is only [`SendQueue::restart_with_new_nonce`].
/// There is no size limit of the queue in `outbox.py` / `storage.py`, so none here.
///
/// # Transactions
///
/// Python runs every store call in its own transaction (mode A); here all the calls of one
/// [`SendQueue`] belong to the caller's transaction. [`with_write_transaction`] rolls back when
/// its body returns `Err`: to keep the rows already sent when `send` fails (Python), the body
/// returns `Ok` for [`OnKeysError::Send`] and `Err` only for [`OnKeysError::Store`].
///
/// [`with_write_transaction`]: myrtana_store::write::with_write_transaction
pub struct SendQueue<'t, 's> {
    tx: &'t mut WriteTx<'s>,
}

impl fmt::Debug for SendQueue<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendQueue").finish_non_exhaustive()
    }
}

impl<'t, 's> SendQueue<'t, 's> {
    /// The queue over the `send_queue` table of the transaction `tx`.
    pub fn new(tx: &'t mut WriteTx<'s>) -> Self {
        Self { tx }
    }

    /// `store.send_queue_list(cid, status)` in the types of this module.
    fn list(
        &self,
        cid: &ContactId,
        status: Option<QueueStatus>,
    ) -> Result<Vec<PendingRow>, QueueError> {
        let rows = self
            .tx
            .send_queue_list(cid, status.map(QueueStatus::to_store))?;
        Ok(rows
            .into_iter()
            // created_at_ms is 0..=2^63-1 (the row MAC check, `_sql_int(created, 0)`).
            .map(|(m, s, c)| (m, QueueStatus::from_store(s), c.unsigned_abs()))
            .collect())
    }

    /// `enqueue`: a WAITING_KEYS row (`send_queue_insert`). The checks in the order of Python:
    /// `created_at_ms`, the contact, the msg_id; a repeat of the pair —
    /// [`OutboxError::KeyExists`] (`send queue row is already written`).
    pub fn enqueue(
        &mut self,
        contact_id: &[u8],
        msg_id: &[u8],
        created_at_ms: i64,
        payload: &[u8],
    ) -> Result<(), QueueError> {
        check_ms(created_at_ms, MsArg::CreatedAtMs)?;
        let cid = check_contact(contact_id)?;
        let mid = check_msg_id(msg_id)?;
        match self
            .tx
            .send_queue_insert(&cid, &mid, created_at_ms, payload)
        {
            Ok(()) => Ok(()),
            Err(StoreError::KeyExists(_)) => Err(OutboxError::KeyExists.into()),
            Err(e) => Err(e.into()),
        }
    }

    /// `_expire_due` (`outbox.py:278-286`): moves to EXPIRED the expired WAITING_KEYS rows (oldest
    /// first, `send_queue_expire`); their number.
    fn expire_due(&mut self, cid: &ContactId, now: u64) -> Result<usize, QueueError> {
        let mut n = 0;
        for (mid, _, created) in self.list(cid, Some(QueueStatus::WaitingKeys))? {
            // queue_expired: created <= 2^63-1, the sum fits in u64.
            if now < created + QUEUE_DAYS_MS {
                break; // the order by created_at_ms: after that the rows are younger
            }
            if self.tx.send_queue_expire(cid, &mid)? {
                n += 1;
            }
        }
        Ok(n)
    }

    /// `terminal`: `now_ms` is checked before the contact. `send_queue_oldest_waiting`, then
    /// `_expire_due` if it has expired, then `send_queue_has_expired`.
    pub fn terminal(&mut self, contact_id: &[u8], now_ms: i64) -> Result<bool, QueueError> {
        let now = check_ms(now_ms, MsArg::NowMs)?;
        let cid = check_contact(contact_id)?;
        let oldest = self
            .list(&cid, Some(QueueStatus::WaitingKeys))?
            .first()
            .map(|r| r.2);
        if let Some(created) = oldest
            && now >= created + QUEUE_DAYS_MS
        {
            self.expire_due(&cid, now)?;
        }
        Ok(!self.list(&cid, Some(QueueStatus::Expired))?.is_empty())
    }

    /// `can_send`: the contact is not in the terminal.
    pub fn can_send(&mut self, contact_id: &[u8], now_ms: i64) -> Result<bool, QueueError> {
        Ok(!self.terminal(contact_id, now_ms)?)
    }

    /// `auto_req_bundle_allowed`: the contact is not in the terminal.
    pub fn auto_req_bundle_allowed(
        &mut self,
        contact_id: &[u8],
        now_ms: i64,
    ) -> Result<bool, QueueError> {
        Ok(!self.terminal(contact_id, now_ms)?)
    }

    /// `on_keys_received`: the contact is checked first, then [`SendQueue::terminal`]; in the
    /// terminal nothing is sent. The WAITING_KEYS rows in the order `(created_at_ms, msg_id)` are
    /// read with `send_queue_get`, go to `send(msg_id, payload)` and are deleted
    /// (`send_queue_delete`) after its success. An error of `send` interrupts the pass: this and
    /// the following rows stay, the sent ones are deleted (see "Transactions" for the commit).
    pub fn on_keys_received<E, F>(
        &mut self,
        contact_id: &[u8],
        now_ms: i64,
        mut send: F,
    ) -> Result<Vec<MsgId>, OnKeysError<E>>
    where
        F: FnMut(&MsgId, &[u8]) -> Result<(), E>,
    {
        let cid = check_contact(contact_id)?;
        if self.terminal(&cid, now_ms)? {
            return Ok(Vec::new());
        }
        let mut sent = Vec::new();
        for (mid, _, _) in self.list(&cid, Some(QueueStatus::WaitingKeys))? {
            let (status, _created, payload) = self.tx.send_queue_get(&cid, &mid)?;
            let Some(payload) = payload.filter(|_| status == SendQueueStatus::WaitingKeys) else {
                continue;
            };
            send(&mid, &payload).map_err(OnKeysError::Send)?;
            self.tx.send_queue_delete(&cid, &mid)?;
            sent.push(mid);
        }
        Ok(sent)
    }

    /// `restart_with_new_nonce`: deletes the EXPIRED rows of the contact
    /// (`send_queue_delete_expired`); their number.
    pub fn restart_with_new_nonce(&mut self, contact_id: &[u8]) -> Result<usize, QueueError> {
        let cid = check_contact(contact_id)?;
        Ok(self.tx.send_queue_delete_expired(&cid)?)
    }

    /// `pending`: `[(msg_id, status, created_at_ms)]` in the order `(created_at_ms, msg_id)`
    /// (`send_queue_list` without a filter) — for the interface and the check after a restart.
    pub fn pending(&self, contact_id: &[u8]) -> Result<Vec<PendingRow>, QueueError> {
        self.list(&check_contact(contact_id)?, None)
    }
}
