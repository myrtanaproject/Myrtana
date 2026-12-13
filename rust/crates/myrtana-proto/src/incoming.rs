//! The checks of an incoming packet (`protocol_a.py` of format 2, part 1): frame size, addressee,
//! epoch generation, the `created_at` window, the message index.
//!
//! Each check is a pure function returning `Result<_, Reject>`; a [`Reject`] is the pair
//! (`Action`, `Reason`) of the Python `Decision`, and its text is the Python `Reason` value
//! verbatim (`MALFORMED`, `WRONG_RECIPIENT`, ...). The store reads / writes of Python (the floor
//! `peek` / `advance`, `_err_allowed`, `epoch_exists`, `epoch_get`) and the signature check
//! (`wire_verify.verify_*`, crate `myrtana-wire`) stay with the caller: their results are the
//! parameters here. The order of the checks is the caller's; [`check_envelope_before_signature`]
//! and [`check_envelope_after_signature`] give the order of `check_envelope`
//! (`protocol_a.py:1655-1686`).
//!
//! The upper bound of a frame (`onion_transport.MAX_PACKET`) is the transport's, not part A's.

use std::fmt;

use myrtana_crypto::epoch::MAX_MSG_INDEX;
use myrtana_wire::{
    Envelope, FLAG_EPOCH_INIT, Ik, ReqBundle, ReqContact, parse_envelope, parse_req_bundle,
    parse_req_contact,
};

/// `protocol_a.py:160-169`: W (recv_window), D (clock_drift), in milliseconds.
pub const W_MS: u64 = 604_800 * 1000;
pub const D_MS: u64 = 300 * 1000;
/// `protocol_a.py:164`: `EPOCH_MAX = epoch.MAX_MSG_INDEX`.
pub const EPOCH_MAX: u16 = MAX_MSG_INDEX;
/// `protocol_a.py:205`: `_MAX_TIME_MS = 1 << 62`.
pub const MAX_TIME_MS: u64 = 1 << 62;

/// `protocol_a.py:217-225` (`Action`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    Accept,
    Drop,
    ReplyStale,
    ReplyRateLimited,
    ReplyExpired,
    ReplyEpochExceeded,
    ReplyKeyLost,
    ReplyAck,
}

impl Action {
    /// The Python value verbatim.
    pub const fn code(self) -> &'static str {
        match self {
            Action::Accept => "ACCEPT",
            Action::Drop => "DROP",
            Action::ReplyStale => "REPLY_STALE",
            Action::ReplyRateLimited => "REPLY_RATE_LIMITED",
            Action::ReplyExpired => "REPLY_EXPIRED",
            Action::ReplyEpochExceeded => "REPLY_EPOCH_EXCEEDED",
            Action::ReplyKeyLost => "REPLY_KEY_LOST",
            Action::ReplyAck => "REPLY_ACK",
        }
    }
}

/// `protocol_a.py:228-272` (`Reason`), every value verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    Ok,
    Malformed,
    UnknownSender,
    Future,
    ErrThrottled,
    Expired,
    BadSignature,
    NonceReplay,
    RateLimited,
    Tombstone,
    NoPending,
    PendingExpired,
    KindMismatch,
    SignerMismatch,
    NoOutbound,
    OutboundClosed,
    StoreFailed,
    EpochIndexZero,
    EpochExceeded,
    BadMac,
    KeyLost,
    DuplicateInit,
    StaleIndex,
    InitIndex,
    DuplicateMsgId,
    HardResetUnconfirmed,
    HardResetSuperseded,
    LibraryUnavailable,
    ResContactUnconfirmed,
    NonceMismatch,
    TofuUnconfirmed,
    WrongRecipient,
}

impl Reason {
    /// The Python value verbatim.
    pub const fn code(self) -> &'static str {
        match self {
            Reason::Ok => "OK",
            Reason::Malformed => "MALFORMED",
            Reason::UnknownSender => "UNKNOWN_SENDER",
            Reason::Future => "FUTURE",
            Reason::ErrThrottled => "ERR_THROTTLED",
            Reason::Expired => "EXPIRED",
            Reason::BadSignature => "BAD_SIGNATURE",
            Reason::NonceReplay => "NONCE_REPLAY",
            Reason::RateLimited => "RATE_LIMITED",
            Reason::Tombstone => "TOMBSTONE",
            Reason::NoPending => "NO_PENDING",
            Reason::PendingExpired => "PENDING_EXPIRED",
            Reason::KindMismatch => "KIND_MISMATCH",
            Reason::SignerMismatch => "SIGNER_MISMATCH",
            Reason::NoOutbound => "NO_OUTBOUND",
            Reason::OutboundClosed => "OUTBOUND_CLOSED",
            Reason::StoreFailed => "STORE_FAILED",
            Reason::EpochIndexZero => "EPOCH_INDEX_ZERO",
            Reason::EpochExceeded => "EPOCH_EXCEEDED",
            Reason::BadMac => "BAD_MAC",
            Reason::KeyLost => "KEY_LOST",
            Reason::DuplicateInit => "DUPLICATE_INIT",
            Reason::StaleIndex => "STALE_INDEX",
            Reason::InitIndex => "INIT_INDEX",
            Reason::DuplicateMsgId => "DUPLICATE_MSG_ID",
            Reason::HardResetUnconfirmed => "HARD_RESET_UNCONFIRMED",
            Reason::HardResetSuperseded => "HARD_RESET_SUPERSEDED",
            Reason::LibraryUnavailable => "LIBRARY_UNAVAILABLE",
            Reason::ResContactUnconfirmed => "RES_CONTACT_UNCONFIRMED",
            Reason::NonceMismatch => "NONCE_MISMATCH",
            Reason::TofuUnconfirmed => "TOFU_UNCONFIRMED",
            Reason::WrongRecipient => "WRONG_RECIPIENT",
        }
    }
}

/// A refused packet: the `Decision` of Python without the packet. Display is the `Reason` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reject {
    pub action: Action,
    pub reason: Reason,
}

impl Reject {
    /// `_drop(reason)` (`protocol_a.py:507-508`).
    pub const fn drop(reason: Reason) -> Self {
        Reject {
            action: Action::Drop,
            reason,
        }
    }
}

impl fmt::Display for Reject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason.code())
    }
}

impl std::error::Error for Reject {}

/// `ValueError` of the time arguments: `_time` (`protocol_a.py:528-531`),
/// `"{name}: expected an integer number of milliseconds, 0..2^62"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeInputError(pub &'static str);

impl fmt::Display for TimeInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: expected an integer number of milliseconds, 0..2^62",
            self.0
        )
    }
}

impl std::error::Error for TimeInputError {}

/// `_time` (`protocol_a.py:528-531`): 0..=2^62 ms. A negative value is unrepresentable (`u64`).
pub fn check_time(value: u64, name: &'static str) -> Result<u64, TimeInputError> {
    if value > MAX_TIME_MS {
        return Err(TimeInputError(name));
    }
    Ok(value)
}

/// `TimeView` (`protocol_a.py:281-289`): a snapshot of the time after the floor (11.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeView {
    pub system_time: u64,
    pub max_observed: u64,
}

impl TimeView {
    /// `ProtocolA.peek` (`protocol_a.py:732-740`) without the store: `floor` is the stored floor
    /// of the contact (0 if none); `max_observed = max(floor, system_time)`.
    pub fn new(system_time: u64, floor: u64) -> Result<Self, TimeInputError> {
        let system_time = check_time(system_time, "system_time")?;
        Ok(TimeView {
            system_time,
            max_observed: floor.max(system_time),
        })
    }

    /// `now = max(system_time, max_observed)`.
    pub fn now(&self) -> u64 {
        self.system_time.max(self.max_observed)
    }
}

/// `Window` (`protocol_a.py:210-214`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    Ok,
    /// `created_at < max_observed − W`.
    Expired,
    /// `created_at > system_time + D`.
    Future,
}

impl Window {
    /// The Python value verbatim.
    pub const fn code(self) -> &'static str {
        match self {
            Window::Ok => "OK",
            Window::Expired => "EXPIRED",
            Window::Future => "FUTURE",
        }
    }
}

// ------------------------------------------------------------------ size (the frame layout)

/// DATA_ENVELOPE size and layout (`protocol_a.py:1663-1666`): `wire.parse_envelope` (length
/// < 157, version, type, reserved flags, IS_EPOCH_INIT payload < 52) → DROP `MALFORMED`.
pub fn check_envelope_frame(data: &[u8]) -> Result<Envelope, Reject> {
    parse_envelope(data).map_err(|_| Reject::drop(Reason::Malformed))
}

/// REQ_BUNDLE size and layout (`protocol_a.py:779-782`): 171 bytes → else DROP `MALFORMED`.
pub fn check_req_bundle_frame(data: &[u8]) -> Result<ReqBundle, Reject> {
    parse_req_bundle(data).map_err(|_| Reject::drop(Reason::Malformed))
}

/// REQ_CONTACT size and layout (`protocol_a.py:1100-1103`): 138 bytes → else DROP `MALFORMED`.
pub fn check_req_contact_frame(data: &[u8]) -> Result<ReqContact, Reject> {
    parse_req_contact(data).map_err(|_| Reject::drop(Reason::Malformed))
}

// ------------------------------------------------------------------ addressee

/// The addressee (`protocol_a.py:783-784`, pre-audit item M1): the IK_B field of REQ_BUNDLE must
/// be the own IK → else DROP `WRONG_RECIPIENT` (before the signature: no reply, no state).
pub fn check_recipient(ik_b: &Ik, own_ik: &Ik) -> Result<(), Reject> {
    if ik_b != own_ik {
        return Err(Reject::drop(Reason::WrongRecipient));
    }
    Ok(())
}

// ------------------------------------------------------------------ the created_at window (11.1)

/// `check_created_at` (`protocol_a.py:546-563`): both bounds inclusive; the future first, then
/// the expiry. (`ValueError("created_at: expected a non-negative integer")` is unrepresentable:
/// `u64`.)
pub fn check_created_at(created_at: u64, view: &TimeView) -> Window {
    if created_at > view.system_time.saturating_add(D_MS) {
        return Window::Future;
    }
    if created_at < view.max_observed.saturating_sub(W_MS) {
        return Window::Expired;
    }
    Window::Ok
}

/// A packet from the future is dropped BEFORE the signature check (`protocol_a.py:1669-1670`,
/// `:789-790`, `:1106-1107`): DROP `FUTURE`.
pub fn check_not_future(window: Window) -> Result<(), Reject> {
    if window == Window::Future {
        return Err(Reject::drop(Reason::Future));
    }
    Ok(())
}

/// An expired DATA_ENVELOPE, after the signature (`protocol_a.py:1680-1683`): REPLY_EXPIRED
/// `EXPIRED`, or DROP `ERR_THROTTLED` when `err_allowed` (Python `_err_allowed(IK_S, now)`, one
/// ERR per 10 minutes per IK) says no. `err_allowed` is called only for an expired window.
pub fn check_envelope_not_expired(
    window: Window,
    err_allowed: impl FnOnce() -> bool,
) -> Result<(), Reject> {
    if window == Window::Expired {
        if !err_allowed() {
            return Err(Reject::drop(Reason::ErrThrottled));
        }
        return Err(Reject {
            action: Action::ReplyExpired,
            reason: Reason::Expired,
        });
    }
    Ok(())
}

// ------------------------------------------------------------------ message index (12.1)

/// `msg_index == 0` (`protocol_a.py:1678-1679`): DROP `EPOCH_INDEX_ZERO`, silently, before the
/// expiry check.
pub fn check_msg_index_nonzero(msg_index: u16) -> Result<(), Reject> {
    if msg_index == 0 {
        return Err(Reject::drop(Reason::EpochIndexZero));
    }
    Ok(())
}

/// `msg_index > 50` (`protocol_a.py:1684-1685`): REPLY_EPOCH_EXCEEDED `EPOCH_EXCEEDED`.
pub fn check_msg_index_max(msg_index: u16) -> Result<(), Reject> {
    if msg_index > EPOCH_MAX {
        return Err(Reject {
            action: Action::ReplyEpochExceeded,
            reason: Reason::EpochExceeded,
        });
    }
    Ok(())
}

// ------------------------------------------------------------------ epoch generation (17.3)

/// `true` for IS_EPOCH_INIT (`protocol_a.py:1726`, `init = bool(p.flags & FLAG_EPOCH_INIT)`).
pub fn is_epoch_init(flags: u8) -> bool {
    flags & FLAG_EPOCH_INIT != 0
}

/// A new epoch (IS_EPOCH_INIT, `protocol_a.py:1737-1740`): `msg_index` must be 1 → else DROP
/// `INIT_INDEX`; an already known `epoch_id` (`store.epoch_exists`) → DROP `DUPLICATE_INIT`.
pub fn check_epoch_init(msg_index: u16, epoch_exists: bool) -> Result<(), Reject> {
    if msg_index != 1 {
        return Err(Reject::drop(Reason::InitIndex));
    }
    if epoch_exists {
        return Err(Reject::drop(Reason::DuplicateInit));
    }
    Ok(())
}

/// A message of a known epoch (no IS_EPOCH_INIT, `protocol_a.py:1802-1807`, `:1844-1849`):
/// `last` is `last_msg_index` of `store.epoch_get`, `None` when there is no row → REPLY_KEY_LOST
/// `KEY_LOST` (no `_err_allowed` for an envelope without the flag); `msg_index <= last` → DROP
/// `STALE_INDEX`. Returns `last`.
pub fn check_epoch_state(last: Option<u16>, msg_index: u16) -> Result<u16, Reject> {
    let Some(last) = last else {
        return Err(Reject {
            action: Action::ReplyKeyLost,
            reason: Reason::KeyLost,
        });
    };
    if msg_index <= last {
        return Err(Reject::drop(Reason::StaleIndex));
    }
    Ok(last)
}

// ------------------------------------------------------------------ check_envelope, in order

/// `check_envelope` before the signature (`protocol_a.py:1663-1670`): the frame, then the window
/// with the floor of IK_S (`view_of` — Python `peek(IK_S, system_time)`, read only), the future
/// dropped. Returns the parsed envelope and the window for
/// [`check_envelope_after_signature`].
pub fn check_envelope_before_signature(
    data: &[u8],
    view_of: impl FnOnce(&Ik) -> TimeView,
) -> Result<(Envelope, Window), Reject> {
    let p = check_envelope_frame(data)?;
    let view = view_of(&p.ik_s);
    let window = check_created_at(p.created_at, &view);
    check_not_future(window)?;
    Ok((p, window))
}

/// `check_envelope` after the signature and `advance` (`protocol_a.py:1678-1686`): index 0, the
/// expiry (with `err_allowed`), index above 50. `Ok` is Python `ACCEPT`.
pub fn check_envelope_after_signature(
    p: &Envelope,
    window: Window,
    err_allowed: impl FnOnce() -> bool,
) -> Result<(), Reject> {
    check_msg_index_nonzero(p.msg_index)?;
    check_envelope_not_expired(window, err_allowed)?;
    check_msg_index_max(p.msg_index)
}
