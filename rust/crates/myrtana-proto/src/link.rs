//! Routing of incoming packets and the REQ_CONTACT limits (task 228, step 5.6): `link.py` of
//! format 2 (`crypto\v2\link.py`).
//!
//! # What is here
//!
//! - [`peek_type`] (`transport.peek_type`) and [`route`] (`Link.route`): the choice of the
//!   handler by the packet type; an unknown type is the Silent Drop `DROP_TYPE`.
//! - [`envelope_gate`] (`Link._envelope`): the addressee/sender check of DATA_ENVELOPE before the
//!   signature — an unknown IK_S is `DROP_UNKNOWN_IK`; an unparseable envelope goes to
//!   `receive_envelope` as it is (it returns DROP MALFORMED there).
//! - [`req_contact_gate`] (`Link._req_contact`): the order after `check_req_contact` — rejected →
//!   a known contact → the per-IK limit → the node quota (L5) → `PendingContacts.admit` → `record`
//!   only on ADDED/REPLACED/EVICTED. There is never a reply to REQ_CONTACT.
//! - [`ReqContactRateLimiter`]: "1 REQ_CONTACT per hour per IK_A" (13.2) and the node-wide quota
//!   (L5), memory only, the order of the marks as `collections.OrderedDict` of Python.
//! - [`error_reply`] (`Link.error_reply` / `_error_spec`): the signed ERR_* by the decision.
//!
//! # What is not here
//!
//! The transport (Tor, sockets), the logger, the TOFU thread with the timeout
//! (`_confirm_with_timeout`, `_tofu_confirm`, `_tofu_defer`, [`TOFU_TIMEOUT_S`] is only the
//! constant) and the calls of the handlers themselves (`ProtocolA`, `BobIssuer`,
//! `PendingContacts`): the caller dispatches by [`Route`] and passes `is_known` / `admit` as
//! closures. The events are returned as the codes of Python (`"DROP_TYPE"`, ...), never IK,
//! nonce or msg_id.
//!
//! # Time and integers
//!
//! The time is injected (`system_time`, Unix ms, `i64` as an argument): a negative value is the
//! `ValueError` of Python with its text. The parameters of the limiter are `i64`: a value `< 1` is
//! the refusal of Python. Inside everything is `u64` (`last + interval` and `t + window` of two
//! values `<= 2^63-1` cannot overflow).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;

use myrtana_wire::{
    ErrorRef, IK_LEN, Ik, ReqContact, Sig, T_ACK_BUNDLE, T_DATA_ENVELOPE, T_ERR_EPOCH_EXCEEDED,
    T_ERR_EXPIRED, T_ERR_KEY_LOST, T_ERR_RATE_LIMITED, T_ERR_STALE_REQUEST, T_REQ_BUNDLE,
    T_REQ_CONTACT, T_RES_BUNDLE, T_RES_CONTACT, VER, build_error, parse_envelope, signed_error,
};

use crate::contact::{BundleDecision, ContactDecision};
use crate::incoming::Action;
use crate::receive::Decision;

// ------------------------------------------------------------------ constants (link.py:115-142)

/// The type is not recognised.
pub const DROP_TYPE: &str = "DROP_TYPE";
/// DATA_ENVELOPE from an unknown IK_S.
pub const DROP_UNKNOWN_IK: &str = "DROP_UNKNOWN_IK";
/// `check_req_contact` did not accept.
pub const DROP_CONTACT_REJECTED: &str = "DROP_CONTACT_REJECTED";
/// REQ_CONTACT from a known contact (without a buffer).
pub const DROP_KNOWN_CONTACT: &str = "DROP_KNOWN_CONTACT";
/// The per-IK limit (1 per hour).
pub const DROP_RATE_LIMIT: &str = "DROP_RATE_LIMIT";
/// The node-wide REQ_CONTACT quota is exhausted (L5).
pub const DROP_NODE_QUOTA: &str = "DROP_NODE_QUOTA";
/// The request was passed to `PendingContacts.admit`.
pub const PENDING_ADMIT: &str = "PENDING_ADMIT";
/// RES_CONTACT without a pin was queued for the window (not used here: no TOFU thread).
pub const TOFU_PENDING: &str = "TOFU_PENDING";
/// The TOFU queue did not accept (not used here).
pub const TOFU_QUEUE_REFUSED: &str = "TOFU_QUEUE_REFUSED";
/// The signed ERR_* was not assembled.
pub const ERR_REPLY_FAILED: &str = "ERR_REPLY_FAILED";

/// 13.2: one REQ_CONTACT per hour per IK_A, ms.
pub const REQ_CONTACT_INTERVAL_MS: u64 = 3600 * 1000;
/// L5: accepted requests per window for the whole node.
pub const REQ_CONTACT_NODE_QUOTA: u64 = 20;
/// L5: the sliding window of the node quota, seconds.
pub const REQ_CONTACT_NODE_WINDOW_S: u64 = 3600;
/// L5: the bound of the per-IK marks in memory.
pub const REQ_CONTACT_RATE_MAX_ENTRIES: u64 = 4096;
/// N1: the TOFU waiting limit, seconds (the thread is not ported; the constant only).
pub const TOFU_TIMEOUT_S: f64 = 60.0;

// The refusal texts (`ValueError`), verbatim from `link.py:212-240`.
const E_INTERVAL_MS: &str = "interval_ms: a positive integer";
const E_NODE_QUOTA: &str = "node_quota: a positive integer";
const E_NODE_WINDOW_MS: &str = "node_window_ms: a positive integer";
const E_MAX_ENTRIES: &str = "max_entries: a positive integer";
const E_IK_A: &str = "IK_A: expected 32 bytes";
const E_SYSTEM_TIME: &str = "system_time: a non-negative integer (ms)";

/// The refusals of this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkError {
    /// `ValueError` of `link.py`; the text is verbatim.
    Value(&'static str),
}

impl LinkError {
    /// The text of the refusal, verbatim from Python.
    pub fn message(&self) -> &'static str {
        match self {
            LinkError::Value(m) => m,
        }
    }
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for LinkError {}

/// The Silent Drops of the link (the log codes of Python; there is no reply).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkDrop {
    Type,
    UnknownIk,
    ContactRejected,
    KnownContact,
    RateLimit,
    NodeQuota,
}

impl LinkDrop {
    /// The event code of Python verbatim.
    pub const fn code(self) -> &'static str {
        match self {
            LinkDrop::Type => DROP_TYPE,
            LinkDrop::UnknownIk => DROP_UNKNOWN_IK,
            LinkDrop::ContactRejected => DROP_CONTACT_REJECTED,
            LinkDrop::KnownContact => DROP_KNOWN_CONTACT,
            LinkDrop::RateLimit => DROP_RATE_LIMIT,
            LinkDrop::NodeQuota => DROP_NODE_QUOTA,
        }
    }
}

fn check_time(system_time: i64) -> Result<u64, LinkError> {
    u64::try_from(system_time).map_err(|_| LinkError::Value(E_SYSTEM_TIME))
}

fn check_positive(v: i64, text: &'static str) -> Result<u64, LinkError> {
    if v < 1 {
        return Err(LinkError::Value(text));
    }
    Ok(v as u64)
}

// ------------------------------------------------- ReqContactRateLimiter (link.py:186-287)

/// `ReqContactRateLimiter`: the per-IK limit (13.2) and the node-wide quota (L5). Memory only;
/// reset on restart.
///
/// The per-IK boundary: refused while `system_time < last + interval_ms`; exactly at the interval
/// — allowed. The node quota: a mark counts while `system_time < t + node_window_ms` (it stops
/// counting exactly `node_window_ms` after it was set); allowed while the count `< node_quota`.
#[derive(Debug, Clone)]
pub struct ReqContactRateLimiter {
    interval: u64,
    node_quota: usize,
    node_window: u64,
    max_entries: usize,
    /// IK_A -> (the time of the last mark, its place in `order`).
    last: HashMap<Ik, (u64, u64)>,
    /// The order of `OrderedDict` (old ones first): place -> IK_A.
    order: BTreeMap<u64, Ik>,
    next_place: u64,
    /// The times of the accepted requests of the node (old ones first), at most `node_quota`.
    node: VecDeque<u64>,
}

impl Default for ReqContactRateLimiter {
    fn default() -> Self {
        Self::build(
            REQ_CONTACT_INTERVAL_MS,
            REQ_CONTACT_NODE_QUOTA,
            REQ_CONTACT_NODE_WINDOW_S * 1000,
            REQ_CONTACT_RATE_MAX_ENTRIES,
        )
    }
}

impl ReqContactRateLimiter {
    /// `__init__(interval_ms, *, node_quota, node_window_ms, max_entries)`: each `< 1` is the
    /// refusal, checked in this order (`interval_ms`, `node_quota`, `node_window_ms`,
    /// `max_entries`). The defaults are [`Default`].
    pub fn new(
        interval_ms: i64,
        node_quota: i64,
        node_window_ms: i64,
        max_entries: i64,
    ) -> Result<Self, LinkError> {
        let interval = check_positive(interval_ms, E_INTERVAL_MS)?;
        let quota = check_positive(node_quota, E_NODE_QUOTA)?;
        let window = check_positive(node_window_ms, E_NODE_WINDOW_MS)?;
        let entries = check_positive(max_entries, E_MAX_ENTRIES)?;
        Ok(Self::build(interval, quota, window, entries))
    }

    fn build(interval: u64, quota: u64, window: u64, entries: u64) -> Self {
        let quota = usize::try_from(quota).unwrap_or(usize::MAX);
        ReqContactRateLimiter {
            interval,
            node_quota: quota,
            node_window: window,
            max_entries: usize::try_from(entries).unwrap_or(usize::MAX),
            last: HashMap::new(),
            order: BTreeMap::new(),
            next_place: 0,
            node: VecDeque::with_capacity(quota.min(64)),
        }
    }

    /// `__len__`: the number of per-IK marks.
    pub fn len(&self) -> usize {
        self.last.len()
    }

    /// No per-IK marks.
    pub fn is_empty(&self) -> bool {
        self.last.is_empty()
    }

    /// `node_count`: the accepted requests of the node within the window ending at `system_time`.
    pub fn node_count(&self, system_time: i64) -> Result<usize, LinkError> {
        let now = check_time(system_time)?;
        Ok(self
            .node
            .iter()
            .filter(|&&t| now < t + self.node_window)
            .count())
    }

    /// `_check_args`: IK_A of 32 bytes first, then the time.
    fn check_args(ik_a: &[u8], system_time: i64) -> Result<(Ik, u64), LinkError> {
        let ik = Ik::try_from(ik_a).map_err(|_| LinkError::Value(E_IK_A))?;
        Ok((ik, check_time(system_time)?))
    }

    /// `ik_allowed`: only the per-IK check; the state does not change.
    pub fn ik_allowed(&self, ik_a: &[u8], system_time: i64) -> Result<bool, LinkError> {
        let (ik, now) = Self::check_args(ik_a, system_time)?;
        Ok(match self.last.get(&ik) {
            None => true,
            Some(&(last, _)) => now >= last + self.interval,
        })
    }

    /// `node_allowed`: only the node quota check; the state does not change.
    pub fn node_allowed(&self, system_time: i64) -> Result<bool, LinkError> {
        Ok(self.node_count(system_time)? < self.node_quota)
    }

    /// `allowed`: `ik_allowed and node_allowed` (short-circuit, as Python); no write.
    pub fn allowed(&self, ik_a: &[u8], system_time: i64) -> Result<bool, LinkError> {
        Ok(self.ik_allowed(ik_a, system_time)? && self.node_allowed(system_time)?)
    }

    /// `record`: the mark of IK_A at `system_time` (moved to the end of the order), the node mark
    /// (beyond the quota the oldest is dropped, `deque(maxlen)`), `_expire`, then the size bound
    /// (the oldest marks go first).
    pub fn record(&mut self, ik_a: &[u8], system_time: i64) -> Result<(), LinkError> {
        let (ik, now) = Self::check_args(ik_a, system_time)?;
        let place = self.next_place;
        self.next_place += 1;
        if let Some((_, old)) = self.last.insert(ik, (now, place)) {
            self.order.remove(&old);
        }
        self.order.insert(place, ik);
        if self.node.len() >= self.node_quota {
            self.node.pop_front();
        }
        self.node.push_back(now);
        self.expire(now);
        while self.last.len() > self.max_entries {
            self.pop_oldest();
        }
        Ok(())
    }

    fn pop_oldest(&mut self) {
        if let Some((_, ik)) = self.order.pop_first() {
            self.last.remove(&ik);
        }
    }

    /// `_expire`: only the expired marks at the front are deleted; one behind an unexpired one is
    /// not touched.
    fn expire(&mut self, now: u64) {
        while let Some((_, ik)) = self.order.first_key_value() {
            let t = match self.last.get(ik) {
                Some(&(t, _)) => t,
                None => break, // unreachable: `order` and `last` change together
            };
            if now < t + self.interval {
                break;
            }
            self.pop_oldest();
        }
    }

    /// `allow`: `allowed`, and on true — `record` (a compatible wrapper; not used by the link).
    pub fn allow(&mut self, ik_a: &[u8], system_time: i64) -> Result<bool, LinkError> {
        if !self.allowed(ik_a, system_time)? {
            return Ok(false);
        }
        self.record(ik_a, system_time)?;
        Ok(true)
    }

    /// `clear`.
    pub fn clear(&mut self) {
        self.last.clear();
        self.order.clear();
        self.node.clear();
    }
}

// -------------------------------------------------------------------- routing (link.py:418-442)

/// `transport.ALLOWED_TYPES`.
pub const ALLOWED_TYPES: [u8; 11] = [
    T_DATA_ENVELOPE,
    T_REQ_BUNDLE,
    T_RES_BUNDLE,
    T_ACK_BUNDLE,
    T_REQ_CONTACT,
    T_RES_CONTACT,
    T_ERR_RATE_LIMITED,
    T_ERR_STALE_REQUEST,
    T_ERR_EPOCH_EXCEEDED,
    T_ERR_KEY_LOST,
    T_ERR_EXPIRED,
];

/// `transport.peek_type`: the type if the version is `wire.VER` and the type is allowed.
pub fn peek_type(data: &[u8]) -> Option<u8> {
    match data {
        [v, t, ..] if *v == VER && ALLOWED_TYPES.contains(t) => Some(*t),
        _ => None,
    }
}

/// The handler chosen by `Link.route`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Route {
    /// 0x01 — `BobIssuer.handle_req_bundle(data, system_time, is_known)`.
    ReqBundle,
    /// 0x02 — `ProtocolA.accept_res_bundle`.
    ResBundle,
    /// 0x03 — `ProtocolA.check_ack_bundle`.
    AckBundle,
    /// 0x00 — [`envelope_gate`], then `ProtocolA.receive_envelope`.
    DataEnvelope,
    /// 0x04 — `check_req_contact`, then [`req_contact_gate`]; never a reply.
    ReqContact,
    /// 0x05 — `ProtocolA.check_res_contact` with the TOFU confirmation (not ported here).
    ResContact,
    /// 0x10–0x14 — `ProtocolA.check_error`; the type byte.
    Error(u8),
}

/// `Link.route`: the handler by the type; an unrecognised type — [`LinkDrop::Type`].
pub fn route(data: &[u8]) -> Result<Route, LinkDrop> {
    match peek_type(data) {
        Some(T_REQ_BUNDLE) => Ok(Route::ReqBundle),
        Some(T_RES_BUNDLE) => Ok(Route::ResBundle),
        Some(T_ACK_BUNDLE) => Ok(Route::AckBundle),
        Some(T_DATA_ENVELOPE) => Ok(Route::DataEnvelope),
        Some(T_REQ_CONTACT) => Ok(Route::ReqContact),
        Some(T_RES_CONTACT) => Ok(Route::ResContact),
        Some(t) => Ok(Route::Error(t)), // the rest of ALLOWED_TYPES are the ERR_* types
        None => Err(LinkDrop::Type),
    }
}

/// `Link._envelope` before `receive_envelope`: an unparseable envelope — `Ok` (passed on as it
/// is: `receive_envelope` returns DROP MALFORMED without a write); IK_S unknown —
/// [`LinkDrop::UnknownIk`] (nothing written, the floor does not move); known — `Ok`.
pub fn envelope_gate<K: FnMut(&Ik) -> bool>(data: &[u8], mut is_known: K) -> Result<(), LinkDrop> {
    match parse_envelope(data) {
        Err(_) => Ok(()),
        Ok(e) if is_known(&e.ik_s) => Ok(()),
        Ok(_) => Err(LinkDrop::UnknownIk),
    }
}

/// `protocol_a.PendingAdmit`: the outcome of `PendingContacts.admit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PendingAdmit {
    Added,
    Duplicate,
    Replaced,
    Evicted,
    Dropped,
}

impl PendingAdmit {
    /// The Python value verbatim.
    pub const fn code(self) -> &'static str {
        match self {
            PendingAdmit::Added => "ADDED",
            PendingAdmit::Duplicate => "DUPLICATE",
            PendingAdmit::Replaced => "REPLACED",
            PendingAdmit::Evicted => "EVICTED",
            PendingAdmit::Dropped => "DROPPED",
        }
    }

    /// `_ADMIT_ACCEPTED`: the buffer accepted the request (ADDED, REPLACED, EVICTED).
    pub const fn accepted(self) -> bool {
        matches!(
            self,
            PendingAdmit::Added | PendingAdmit::Replaced | PendingAdmit::Evicted
        )
    }
}

/// The outcome of [`req_contact_gate`] (there is never a reply to REQ_CONTACT).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReqContactOutcome {
    /// A Silent Drop before the buffer.
    Dropped(LinkDrop),
    /// `PENDING_ADMIT`: `admit` was called with this outcome; the limit is spent only if
    /// [`PendingAdmit::accepted`].
    Admitted(PendingAdmit),
}

impl ReqContactOutcome {
    /// The event code of Python.
    pub const fn code(self) -> &'static str {
        match self {
            ReqContactOutcome::Dropped(d) => d.code(),
            ReqContactOutcome::Admitted(_) => PENDING_ADMIT,
        }
    }

    /// Task 287 (F1 of the second audit): whether the floor of IK_A is raised after this outcome
    /// ([`crate::contact::commit_req_contact_floor`]): a known contact (its IK is in the address
    /// book, a bounded set) or a request that reached the buffer and was not dropped by it. A
    /// request refused by the limits of the link (`DROP_RATE_LIMIT`, `DROP_NODE_QUOTA`), by the
    /// check (`DROP_CONTACT_REJECTED`) or by the buffer (`DROPPED`) writes no `time_floor` row.
    pub const fn raises_floor(self) -> bool {
        match self {
            ReqContactOutcome::Dropped(d) => matches!(d, LinkDrop::KnownContact),
            ReqContactOutcome::Admitted(a) => !matches!(a, PendingAdmit::Dropped),
        }
    }
}

/// `Link._req_contact` after `check_req_contact(data, system_time)` (`decision`):
/// not ACCEPT — `DROP_CONTACT_REJECTED`; `is_known(IK_A)` — `DROP_KNOWN_CONTACT`;
/// `ik_allowed` false (no write) — `DROP_RATE_LIMIT`; `node_allowed` false (no write) —
/// `DROP_NODE_QUOTA`; otherwise `admit(request, received_at = system_time)` and
/// `limiter.record` only on ADDED/REPLACED/EVICTED.
///
/// An ACCEPT without the request (impossible in `check_req_contact`) is `DROP_CONTACT_REJECTED`
/// (no panic). A negative `system_time` is the `ValueError` of the limiter.
pub fn req_contact_gate<K, A>(
    decision: &ContactDecision,
    mut is_known: K,
    limiter: &mut ReqContactRateLimiter,
    system_time: i64,
    admit: A,
) -> Result<ReqContactOutcome, LinkError>
where
    K: FnMut(&Ik) -> bool,
    A: FnOnce(&ReqContact, u64) -> PendingAdmit,
{
    let p = match (&decision.packet, decision.accepted()) {
        (Some(p), true) => p,
        _ => return Ok(ReqContactOutcome::Dropped(LinkDrop::ContactRejected)),
    };
    if is_known(&p.ik_a) {
        return Ok(ReqContactOutcome::Dropped(LinkDrop::KnownContact));
    }
    if !limiter.ik_allowed(&p.ik_a, system_time)? {
        return Ok(ReqContactOutcome::Dropped(LinkDrop::RateLimit));
    }
    if !limiter.node_allowed(system_time)? {
        return Ok(ReqContactOutcome::Dropped(LinkDrop::NodeQuota));
    }
    let received_at = check_time(system_time)?;
    let res = admit(p, received_at);
    if res.accepted() {
        limiter.record(&p.ik_a, system_time)?;
    }
    Ok(ReqContactOutcome::Admitted(res))
}

// ------------------------------------------------------------ error_reply (link.py:444-505)

/// The decision of `route()` for [`error_reply`].
#[derive(Debug, Clone, Copy)]
pub enum ReplyDecision<'a> {
    /// REQ_BUNDLE (`handle_req_bundle` / `check_req_bundle`).
    Bundle(&'a BundleDecision),
    /// DATA_ENVELOPE (`receive_envelope`).
    Envelope(&'a Decision),
}

/// The outcome of [`error_reply`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorReply {
    /// The decision gives no reply (or no signer / no IK of the node).
    None,
    /// `ERR_REPLY_FAILED`: the signature or the assembly failed; there is no reply.
    Failed,
    /// The signed ERR_* (section 9).
    Reply(Vec<u8>),
}

/// `_error_spec`: (the ERR_* reference, the addressee) by the decision; `Ok(None)` — no reply;
/// `Err(())` — the assembly failed (`retry_after_s` beyond the 4 bytes of the field).
fn error_spec(decision: ReplyDecision<'_>) -> Result<Option<(ErrorRef, Ik)>, ()> {
    match decision {
        ReplyDecision::Bundle(d) => match d.action {
            Action::ReplyStale => Ok(d
                .packet
                .as_ref()
                .map(|p| (ErrorRef::StaleRequest { nonce_a: p.nonce_a }, p.ik_a))),
            Action::ReplyRateLimited => match &d.rate_limited {
                None => Ok(None),
                Some(r) => {
                    let retry_after_s = u32::try_from(r.retry_after_s).map_err(|_| ())?;
                    Ok(Some((
                        ErrorRef::RateLimited {
                            nonce_a: r.nonce_a,
                            retry_after_s,
                        },
                        r.ik_a,
                    )))
                }
            },
            _ => Ok(None),
        },
        ReplyDecision::Envelope(d) => {
            let Some(p) = &d.packet else { return Ok(None) };
            Ok(match d.action {
                Action::ReplyExpired => Some((ErrorRef::Expired { msg_id: p.msg_id }, p.ik_s)),
                Action::ReplyEpochExceeded => Some((
                    ErrorRef::EpochExceeded {
                        msg_id: p.msg_id,
                        epoch_id: p.epoch_id,
                        msg_index: p.msg_index,
                    },
                    p.ik_s,
                )),
                // an envelope of an epoch (no KEY_ID): no ERR_KEY_LOST (sections 9, 17.3).
                // A restored node answers such an envelope with ERR_EPOCH_EXCEEDED instead (R71, receive.rs).
                Action::ReplyKeyLost => p.key_id.map(|key_id| {
                    (
                        ErrorRef::KeyLost {
                            msg_id: p.msg_id,
                            epoch_id: p.epoch_id,
                            key_id,
                        },
                        p.ik_s,
                    )
                }),
                _ => None,
            })
        }
    }
}

/// `Link.error_reply`: the signed ERR_* by the decision of `route()`. No decision or no signer —
/// [`ErrorReply::None`]; `own_ik` not 32 bytes — [`ErrorReply::None`]; a decision without a reply
/// — [`ErrorReply::None`]; the signer refused (`None`) or returned not 64 bytes, or the reference
/// is out of range — [`ErrorReply::Failed`] (`ERR_REPLY_FAILED`).
pub fn error_reply<S>(
    decision: Option<ReplyDecision<'_>>,
    own_ik: Option<&[u8]>,
    err_signer: Option<S>,
) -> ErrorReply
where
    S: FnOnce(&[u8]) -> Option<Vec<u8>>,
{
    let (Some(decision), Some(signer)) = (decision, err_signer) else {
        return ErrorReply::None;
    };
    let Some(own) = own_ik.and_then(|b| <[u8; IK_LEN]>::try_from(b).ok()) else {
        return ErrorReply::None;
    };
    let (r, peer) = match error_spec(decision) {
        Ok(Some(s)) => s,
        Ok(None) => return ErrorReply::None,
        Err(()) => return ErrorReply::Failed,
    };
    let signed = signed_error(&r, &own, &peer);
    let Some(sig) = signer(&signed).and_then(|s| Sig::try_from(s.as_slice()).ok()) else {
        return ErrorReply::Failed;
    };
    ErrorReply::Reply(build_error(&own, &r, &sig))
}
