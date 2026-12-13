//! The network of the open node (task 239; `core_entry.py` N1/N2: `_open_node` after the store,
//! `_try_publish`, `_retry_publish`, `_autoclose_node`, `_start_socks`, `_ensure_socks`,
//! `_start_timer`, `_restore_tor`, `CoreState.close`; `link.py` `Link.route` /
//! `Link.error_reply`; `core_entry._make_route` / `_route_in_node` / `_reply_bytes`) and, since
//! task 240 (step 8.3), the messages: the replies RES_BUNDLE / ACK_BUNDLE / ERR_* and the send
//! queue of the timer (`Outgoing`, `_drain_contact`, `_kick`, `_queue_tick`, `_on_tor_back`,
//! `_send_req_bundle`, `_send` / `_send_payload`, `DeliveryCounters`).
//!
//! After the store is opened and the node's Tor is started, [`bring_up`] (in the order of
//! Python): the link of the incoming packets, the outgoing side with its timer
//! (`state.outgoing`, `_start_timer`), the second Tor for sending (`_start_socks`; a failure does
//! not close the node), the first publication (`_try_publish`: the `OnionListener` with the route
//! into the node thread, `listener.start()`, ADD_ONION; a failure does not close the node).
//! [`retry_publish`] is `_retry_publish` (no more often than once per [`PUBLISH_RETRY_MS`]; after
//! [`PUBLISH_MAX_FAILURES`] failures in a row the node is closed, `TOR_START_FAILED`). The timer
//! (every [`QUEUE_DRAIN_INTERVAL`]) is `_queue_tick`: `_restore_tor` (while the queue has rows and
//! Tor is not available: the publication and [`ensure_socks`]), then the tick of the queue in the
//! node thread (the passes of the contacts whose repeat time has come, the automatic REQ_BUNDLE).
//! [`close_all`] is `CoreState.close` (the reverse order).
//!
//! The route (`Link.route` in the node thread, with the reply bytes of `_reply_bytes`):
//! REQ_BUNDLE (`BobIssuer.handle_req_bundle`, RES_BUNDLE or the signed ERR_*), DATA_ENVELOPE
//! (`_envelope`: the sender gate, `receive_envelope`, ACK or ERR_*; a decrypted envelope is counted
//! as `decrypted`), REQ_CONTACT (`_req_contact`, never a reply), RES_CONTACT (`check_res_contact`
//! with the asynchronous TOFU queue), RES_BUNDLE (`accept_res_bundle`), ACK_BUNDLE
//! (`check_ack_bundle`), ERR_* (`check_error`) — the last three never have a reply
//! (`myrtana_proto::alice`). The event codes go to the journal (`security_event`).
//!
//! The outgoing side: the queue and the delivery are the store (`send_queue`, `outbound_pending`,
//! the chat rows); the schedule of the envelope repeats, the counters of 12.2 / 12.4 and the
//! epochs are in memory as in Python ([`myrtana_proto::outgoing::OutgoingState`], touched only in
//! the node thread). One pass per contact at a time (`send-drain` threads), the messages of a
//! contact strictly in order; the network (up to [`SEND_SENDER_TIMEOUT`]) is outside the node
//! thread.
//!
//! # Locks (task 240, item 4)
//!
//! The long Tor operations never run under the lock of the network state (`net`): the start of the
//! second Tor (up to 60 s) runs with only a "starting" mark set; the publication (ADD_ONION) holds
//! only the lock of the Tor handle; the node's Tor itself is started by `open_node` with no lock
//! held. `tofu_pending` / `tofu_answer` take only the TOFU queue and the link (its own lock), never
//! the Tor handle. A result that arrives after the node was closed (another generation) is stopped
//! and dropped. Python holds one `tor_lock` for the whole check-and-start.
//!
//! The IK seed of the open node is pinned in memory ([`crate::node::PinnedSeed`]) at the opening
//! and released at the closing; the envelopes and the automatic REQ_BUNDLE are signed with it.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::net::Ipv4Addr;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::{Duration, Instant};

use myrtana_crypto::{Key32, ed25519};
use myrtana_ipc::CoreError;
use myrtana_proto::alice::{accept_res_bundle, check_ack_bundle, check_error};
use myrtana_proto::contact::{
    BobIssuer, ContactError, check_req_contact_deferred, commit_req_contact_floor,
};
use myrtana_proto::epoch_send::{EnvelopeSigner, EpochRandom};
use myrtana_proto::link::{
    DROP_TYPE, ERR_REPLY_FAILED, ErrorReply, PendingAdmit, ReplyDecision, ReqContactRateLimiter,
    envelope_gate, error_reply, peek_type, req_contact_gate,
};
use myrtana_proto::node_layer::NodeErrorCode;
pub use myrtana_proto::outgoing::{
    ENVELOPE_MAX_ATTEMPTS, ENVELOPE_RETRY_INTERVALS_S, SEND_MAX_TEXT_BYTES, SEND_NETWORK_FAILURE,
    SEND_NOT_IN_CONTACTS, SEND_QUEUED_NO_KEYS, SEND_QUEUED_TERMINAL, SEND_RESEND, SEND_SENT,
    SEND_SKIP,
};
use myrtana_proto::outgoing::{OutEvents, OutgoingError, OutgoingState, Step, has_pending};
use myrtana_proto::pending::{PendingContacts, TofuQueue, route_res_contact_queued};
use myrtana_proto::receive::Receiver;
use myrtana_store::IntegrityEvent;
use myrtana_store::read::ReadOnlyStore;
use myrtana_store::write::with_write_transaction;
use myrtana_tor::listener::{ListenerConfig, OnionListener};
use myrtana_tor::sender::OnionSender;
use myrtana_tor::transport::{Route, RouteFailed, RouteReply};
use myrtana_wire::{
    Ik, MsgId, Sig, T_ACK_BUNDLE, T_DATA_ENVELOPE, T_ERR_EPOCH_EXCEEDED, T_ERR_EXPIRED,
    T_ERR_KEY_LOST, T_ERR_RATE_LIMITED, T_ERR_STALE_REQUEST, T_REQ_BUNDLE, T_REQ_CONTACT,
    T_RES_BUNDLE, T_RES_CONTACT, parse_envelope, parse_req_bundle,
};
use zeroize::Zeroizing;

use crate::commands::{
    CODE_NODE_NOT_OPEN, CODE_STORAGE_ERROR, CODE_TOR_START_FAILED, SocksHandle, TorFactory,
    TorHandle,
};
use crate::ed25519::CryptoVerifier;
use crate::imports::CardImports;
use crate::journal::Journal;
use crate::node::{NodeLayer, NodeStores, PinnedSeed, SharedRandom, fill_random, lock};

// ------------------------------------------------------------------------------ constants

/// `LISTENER_MAX_CONNECTIONS`: the connections of the incoming listener by default.
pub const LISTENER_MAX_CONNECTIONS: usize = 64;
/// `LISTENER_MAX_CONNECTIONS_ENV`.
pub const LISTENER_MAX_CONNECTIONS_ENV: &str = "MYRTANA_LISTENER_MAX_CONNECTIONS";
/// `LISTENER_MAX_CONNECTIONS_MIN`.
pub const LISTENER_MAX_CONNECTIONS_MIN: usize = 1;
/// `LISTENER_MAX_CONNECTIONS_MAX`.
pub const LISTENER_MAX_CONNECTIONS_MAX: usize = 256;
/// `LISTENER_READ_TIMEOUT_S`.
pub const LISTENER_READ_TIMEOUT: Duration = Duration::from_secs(20);
/// `LISTENER_CONN_LIFETIME_S`.
pub const LISTENER_CONN_LIFETIME: Duration = Duration::from_secs(60);
/// `LISTENER_MAX_FRAMES_PER_CONN`.
pub const LISTENER_MAX_FRAMES_PER_CONN: u32 = 32;
/// `LISTENER_IDLE_TIMEOUT_S`.
pub const LISTENER_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// `PUBLISH_MAX_FAILURES`: failed publications in a row before the node is closed.
pub const PUBLISH_MAX_FAILURES: u32 = 3;
/// `PUBLISH_RETRY_MS`: the pause between two publication attempts (by `state.clock()`).
pub const PUBLISH_RETRY_MS: i64 = 10_000;
/// `SOCKS_RETRY_MS`: the pause between two starts of the second Tor (by `state.clock()`).
pub const SOCKS_RETRY_MS: i64 = 10_000;
/// `QUEUE_DRAIN_INTERVAL_S`: the period of the timer of the outgoing side.
pub const QUEUE_DRAIN_INTERVAL: Duration = Duration::from_secs(10);
/// Task 287 (F3 of the second audit, no Python counterpart): the period of the collection pass
/// of the store (`collect_all`: the expired USED/DEPRECATED prekeys, epochs, Alice's pool) in the
/// timer thread. The pass also runs once at the opening of the node.
pub const STORE_COLLECT_INTERVAL: Duration = Duration::from_secs(3600);
/// `SEND_WAIT_S`: `send` waits for the outcome of its message no longer than this.
pub const SEND_WAIT: Duration = Duration::from_secs(30);
/// `SEND_SENDER_TIMEOUT_S`: the upper bound of one `OnionSender.send` (L_MAX).
pub const SEND_SENDER_TIMEOUT: Duration = Duration::from_secs(120);
/// `_SEND_THREAD_PREFIX`: the names of the threads of the outgoing side start with it.
pub const SEND_THREAD_PREFIX: &str = "send-";

/// `ConfigError` of `listener_max_connections`: the text does not carry the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigError(pub &'static str);

/// `"%s: expected an integer"`.
pub const CONFIG_NOT_INTEGER: &str = "MYRTANA_LISTENER_MAX_CONNECTIONS: expected an integer";
/// `"%s: out of range %d–%d"`.
pub const CONFIG_OUT_OF_RANGE: &str = "MYRTANA_LISTENER_MAX_CONNECTIONS: out of range 1–256";

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ConfigError {}

/// `listener_max_connections(environ)`: not set or empty — 64; 1-4 ASCII digits in 1..=256 —
/// the value; otherwise [`ConfigError`].
pub fn listener_max_connections_from(
    get: impl Fn(&str) -> Option<OsString>,
) -> Result<usize, ConfigError> {
    let Some(raw) = get(LISTENER_MAX_CONNECTIONS_ENV) else {
        return Ok(LISTENER_MAX_CONNECTIONS);
    };
    if raw.is_empty() {
        return Ok(LISTENER_MAX_CONNECTIONS);
    }
    let text = raw
        .to_str()
        .filter(|t| (1..=4).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_digit()))
        .ok_or(ConfigError(CONFIG_NOT_INTEGER))?;
    let value: usize = text.parse().map_err(|_| ConfigError(CONFIG_NOT_INTEGER))?;
    if !(LISTENER_MAX_CONNECTIONS_MIN..=LISTENER_MAX_CONNECTIONS_MAX).contains(&value) {
        return Err(ConfigError(CONFIG_OUT_OF_RANGE));
    }
    Ok(value)
}

/// `listener_max_connections()` from the process environment.
pub fn listener_max_connections() -> Result<usize, ConfigError> {
    listener_max_connections_from(|k| std::env::var_os(k))
}

/// The arguments of `OnionListener(...)` of `_try_publish`: `max_connections`, the read timeout
/// 20 s, the connection lifetime 60 s, 32 frames per connection, the idle timeout 10 s (the rest:
/// the defaults of the listener). The listener of the open node is built with exactly this value
/// ([`crate::CoreState::listener_config`] returns it).
pub fn listener_config(max_connections: usize) -> ListenerConfig {
    ListenerConfig {
        read_timeout: LISTENER_READ_TIMEOUT,
        max_connections,
        max_conn_lifetime: LISTENER_CONN_LIFETIME,
        max_frames: LISTENER_MAX_FRAMES_PER_CONN,
        idle_timeout: LISTENER_IDLE_TIMEOUT,
        ..ListenerConfig::default()
    }
}

// ------------------------------------------------------------------------------ the sender

/// `state.sender_factory(state).send(onion, packet)`: one attempt of sending over the SOCKS port
/// of the second Tor (`None` — not started). The reply packet, or `None` for any failure or no
/// reply (Python: any exception — `None`; the text is not shown). Tests supply their own.
pub trait PacketSender: Send + Sync {
    fn send(&self, socks_port: Option<u16>, onion: &str, packet: &[u8]) -> Option<Vec<u8>>;
}

/// `_default_sender_factory`: `OnionSender(state.socks_port, timeout=SEND_SENDER_TIMEOUT_S)`.
#[derive(Debug, Clone, Copy, Default)]
pub struct OnionPacketSender;

impl PacketSender for OnionPacketSender {
    fn send(&self, socks_port: Option<u16>, onion: &str, packet: &[u8]) -> Option<Vec<u8>> {
        let port = socks_port.filter(|p| *p > 0)?;
        let sender =
            OnionSender::with_options(port, Ipv4Addr::LOCALHOST, SEND_SENDER_TIMEOUT).ok()?;
        sender.send(onion, packet).ok().flatten()
    }
}

// ------------------------------------------------------------------------------ the counters

/// `DeliveryCounters`: by the IK of a contact, memory only, cleared when the node is closed.
/// `delivered` — the queue row removed after ACK_BUNDLE (sender side); `decrypted` — an envelope
/// of the contact decrypted by this node (recipient side).
#[derive(Debug, Default)]
pub struct DeliveryCounters {
    delivered: HashMap<Ik, u64>,
    decrypted: HashMap<Ik, u64>,
}

impl DeliveryCounters {
    pub fn note_delivered(&mut self, ik: &Ik) {
        *self.delivered.entry(*ik).or_default() += 1;
    }

    pub fn note_decrypted(&mut self, ik: &Ik) {
        *self.decrypted.entry(*ik).or_default() += 1;
    }

    pub fn delivered(&self, ik: &Ik) -> u64 {
        self.delivered.get(ik).copied().unwrap_or(0)
    }

    pub fn decrypted(&self, ik: &Ik) -> u64 {
        self.decrypted.get(ik).copied().unwrap_or(0)
    }

    pub fn clear(&mut self) {
        self.delivered.clear();
        self.decrypted.clear();
    }
}

/// The reply of `_delivery` (`{"queued", "delivered", "decrypted"}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeliveryCounts {
    /// The WAITING_KEYS rows of the contact.
    pub queued: usize,
    /// The EXPIRED rows of the contact (`queue_counts`).
    pub expired: usize,
    pub delivered: u64,
    pub decrypted: u64,
}

// ------------------------------------------------------------------------------ signer, random

/// The pinned IK seed of the open node, shared by the signers (`None` once closed).
pub(crate) type SeedPin = Arc<Mutex<Option<PinnedSeed>>>;

/// The signer of the envelopes (`sign` of `_build_outgoing`): the pinned IK seed; `None` after
/// the closing.
pub struct PinSigner(SeedPin);

impl EnvelopeSigner for PinSigner {
    fn sign(&mut self, signed: &[u8]) -> Option<Sig> {
        let g = lock(&self.0);
        g.as_ref().map(|p| ed25519::sign(p.seed(), signed))
    }
}

/// The random source of the epochs: the shared source of the core.
pub struct CoreRng(SharedRandom);

impl EpochRandom for CoreRng {
    fn fill(&mut self, buf: &mut [u8]) {
        fill_random(&self.0, buf);
    }
}

/// The in-memory outgoing state of the open node (see [`myrtana_proto::outgoing`]).
pub type CoreOutgoing = OutgoingState<PinSigner, CoreRng>;

/// `BobIssuer` for one automatic REQ_BUNDLE with a copy of the pinned seed (erased on drop).
fn pin_issuer(pin: &SeedPin, own_ik: Ik) -> Option<BobIssuer> {
    let seed = {
        let g = lock(pin);
        Key32::from_slice(g.as_ref()?.seed().expose_secret())?
    };
    BobIssuer::new(own_ik, seed).ok()
}

// ------------------------------------------------------------------------------ state

pub(crate) type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// The in-memory state of `Link` (`_pending`, `_limiter`); touched only in the node thread.
#[derive(Default)]
struct LinkState {
    pending: PendingContacts,
    limiter: ReqContactRateLimiter,
}

/// `state.link`: the IK of the node and the state of the link.
pub(crate) struct LinkCtx {
    pub(crate) own_ik: Ik,
    state: Mutex<LinkState>,
}

impl LinkCtx {
    pub(crate) fn new(own_ik: Ik) -> Self {
        LinkCtx {
            own_ik,
            state: Mutex::new(LinkState::default()),
        }
    }
}

/// `_Waiter`: the wait of `send` for the outcome of one message.
struct Waiter {
    contact: Ik,
    code: Option<&'static str>,
    armed: bool,
}

/// The flags of `Outgoing` under its own lock (`out.lock` of Python).
#[derive(Default)]
struct OutFlags {
    waiters: HashMap<MsgId, Waiter>,
    running: HashSet<Ik>,
    rekick: HashSet<Ik>,
    closed: bool,
    net_down: bool,
    /// `send-req` threads still running.
    reqs: usize,
}

/// `Outgoing` of Python without the timer handle: the flags of the passes and the waits, and the
/// node-thread state.
pub(crate) struct OutShared {
    own_ik: Ik,
    flags: Mutex<OutFlags>,
    cv: Condvar,
    state: Arc<Mutex<CoreOutgoing>>,
}

impl OutShared {
    fn new(own_ik: Ik, pin: SeedPin, rng: SharedRandom) -> Self {
        OutShared {
            own_ik,
            flags: Mutex::new(OutFlags::default()),
            cv: Condvar::new(),
            state: Arc::new(Mutex::new(OutgoingState::new(
                own_ik,
                PinSigner(pin),
                CoreRng(rng),
            ))),
        }
    }

    fn closed(&self) -> bool {
        lock(&self.flags).closed
    }

    fn add_waiter(&self, msg_id: MsgId, contact: Ik) {
        lock(&self.flags).waiters.insert(
            msg_id,
            Waiter {
                contact,
                code: None,
                armed: false,
            },
        );
    }

    fn drop_waiter(&self, msg_id: &MsgId) {
        lock(&self.flags).waiters.remove(msg_id);
    }

    /// `notify(msg_id, code)`: the outcome of one message (accepted before `arm` too).
    fn notify(&self, msg_id: &MsgId, code: &'static str) {
        let mut f = lock(&self.flags);
        if let Some(w) = f.waiters.get_mut(msg_id)
            && w.code.is_none()
        {
            w.code = Some(code);
        }
        drop(f);
        self.cv.notify_all();
    }

    /// `end_pass(contact_id, code)`: `true` — a rekick and the node is not closed (the caller
    /// starts a new pass); otherwise the contact leaves `running` and its armed waits get `code`.
    fn end_pass(&self, contact: &Ik, code: &'static str) -> bool {
        let mut f = lock(&self.flags);
        if f.rekick.contains(contact) && !f.closed {
            f.rekick.remove(contact);
            return true;
        }
        f.running.remove(contact);
        for w in f.waiters.values_mut() {
            if &w.contact == contact && w.armed && w.code.is_none() {
                w.code = Some(code);
            }
        }
        drop(f);
        self.cv.notify_all();
        false
    }

    /// A pass that could not start (no thread): the contact leaves `running`, its armed waits get
    /// `NETWORK_FAILURE`.
    fn abort_pass(&self, contact: &Ik) {
        lock(&self.flags).rekick.remove(contact);
        let _ = self.end_pass(contact, SEND_NETWORK_FAILURE);
    }

    /// `_note_network(out, reply)`: a failure sets `net_down`; the first reply after a failure —
    /// `true` ("Tor is available again").
    fn note_network(&self, replied: bool) -> bool {
        let mut f = lock(&self.flags);
        if !replied {
            f.net_down = true;
            return false;
        }
        std::mem::replace(&mut f.net_down, false)
    }

    /// The wait of `send` for its message: the code, or `None` after `timeout`.
    fn wait(&self, msg_id: &MsgId, timeout: Duration) -> Option<&'static str> {
        let deadline = Instant::now() + timeout;
        let mut f = lock(&self.flags);
        loop {
            match f.waiters.get(msg_id) {
                Some(w) if w.code.is_some() => return w.code,
                None => return None,
                Some(_) => {}
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            f = match self.cv.wait_timeout(f, left) {
                Ok((g, _)) => g,
                Err(p) => p.into_inner().0,
            };
        }
    }

    /// `Outgoing.close()`: the passes stop, every waiting `send` gets `NETWORK_FAILURE`, the
    /// envelopes and the CK of the epochs are erased.
    fn close(&self) {
        {
            let mut f = lock(&self.flags);
            f.closed = true;
            for w in f.waiters.values_mut() {
                if w.code.is_none() {
                    w.code = Some(SEND_NETWORK_FAILURE);
                }
            }
        }
        self.cv.notify_all();
        lock(&self.state).close();
    }

    /// No pass and no REQ_BUNDLE of this side is running.
    fn idle(&self) -> bool {
        let f = lock(&self.flags);
        f.running.is_empty() && f.reqs == 0
    }
}

/// `state.outgoing` of this crate: the shared side and the timer thread; dropping the stop
/// sender stops the timer at its next wake-up.
pub(crate) struct Outgoing {
    shared: Arc<OutShared>,
    stop: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    id: Option<ThreadId>,
}

impl Outgoing {
    /// `_close_outgoing` without the wait (`_autoclose_node`, also from the timer itself).
    fn close_no_wait(mut self) {
        self.shared.close();
        drop(self.stop.take());
    }

    /// `Outgoing.close()` with the wait for the timer (not from the timer thread itself).
    fn close_and_wait(mut self) {
        self.shared.close();
        drop(self.stop.take());
        if let Some(t) = self.thread.take()
            && self.id != Some(thread::current().id())
        {
            let _ = t.join();
        }
    }
}

/// The started Tor of the node: its own lock, so that the publication (ADD_ONION) does not hold
/// the lock of the network state.
pub(crate) type SharedTor = Arc<Mutex<Box<dyn TorHandle>>>;

/// The network of the open node under one lock: `tor`, `listener`, `socks`, `socks_port`,
/// `publish_*`, `outgoing`; the long operations run outside it (module docs).
#[derive(Default)]
pub(crate) struct Net {
    pub(crate) tor: Option<SharedTor>,
    listener: Option<OnionListener>,
    listener_cfg: Option<ListenerConfig>,
    socks: Option<Box<dyn SocksHandle>>,
    socks_port: Option<u16>,
    socks_attempt_ms: Option<i64>,
    socks_starting: bool,
    publishing: bool,
    publish_failures: u32,
    publish_attempt_ms: Option<i64>,
    outgoing: Option<Outgoing>,
    /// Changed by every bring-up and closing: a late result of another generation is dropped.
    generation: u64,
}

/// What the tests and the window may see of the network (no address, no port of the service).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetStatus {
    /// `state.tor is not None` and the tor process has not exited (task 240): `false` in the status
    /// once the tor process has exited.
    pub tor: bool,
    /// `state.listener is not None`: the address is published.
    pub listener: bool,
    /// `state.socks is not None`: the second Tor is started.
    pub socks: bool,
    /// `state.outgoing is not None`: the timer runs.
    pub outgoing: bool,
    /// `state.publish_failures`.
    pub publish_failures: u32,
}

impl Net {
    pub(crate) fn status(&self) -> NetStatus {
        NetStatus {
            tor: self.tor.is_some(),
            listener: self.listener.is_some(),
            socks: self.socks.is_some(),
            outgoing: self.outgoing.is_some(),
            publish_failures: self.publish_failures,
        }
    }

    pub(crate) fn socks_port(&self) -> Option<u16> {
        self.socks_port
    }

    pub(crate) fn socks_attempt_ms(&self) -> Option<i64> {
        self.socks_attempt_ms
    }

    pub(crate) fn listener_config(&self) -> Option<ListenerConfig> {
        self.listener.as_ref().and(self.listener_cfg.clone())
    }
}

/// The shared pieces of the core state that the network threads (the timer, the passes, the
/// route of the listener) need.
#[derive(Clone)]
pub(crate) struct Ctx {
    pub(crate) node: Arc<NodeLayer>,
    pub(crate) tor_factory: Arc<dyn TorFactory>,
    pub(crate) net: Arc<Mutex<Net>>,
    pub(crate) link: Arc<Mutex<Option<Arc<LinkCtx>>>>,
    pub(crate) pin: SeedPin,
    pub(crate) tofu: Arc<Mutex<TofuQueue>>,
    pub(crate) card_imports: Arc<Mutex<CardImports>>,
    pub(crate) delivery: Arc<Mutex<DeliveryCounters>>,
    pub(crate) sender: Arc<Mutex<Arc<dyn PacketSender>>>,
    pub(crate) rng: SharedRandom,
    pub(crate) clock: Arc<Mutex<Clock>>,
    pub(crate) events: Arc<Mutex<Vec<IntegrityEvent>>>,
    pub(crate) journal: Journal,
}

impl Ctx {
    pub(crate) fn now(&self) -> i64 {
        let c = Arc::clone(&lock(&self.clock));
        c()
    }

    /// The events of a node-thread step of the outgoing side: the codes to the journal, the
    /// integrity events kept.
    fn record_out(&self, ev: OutEvents) {
        for code in &ev.codes {
            self.journal.event(code);
        }
        if !ev.integrity.is_empty() {
            lock(&self.events).extend(ev.integrity);
        }
    }

    fn route_ctx(&self, link: Arc<LinkCtx>) -> RouteCtx {
        RouteCtx {
            node: Arc::clone(&self.node),
            link,
            tofu: Arc::clone(&self.tofu),
            rng: Arc::clone(&self.rng),
            clock: Arc::clone(&self.clock),
            events: Arc::clone(&self.events),
            delivery: Arc::clone(&self.delivery),
            journal: self.journal.clone(),
        }
    }

    /// `state.outgoing` (the shared side), if any.
    fn current_out(&self) -> Option<Arc<OutShared>> {
        lock(&self.net)
            .outgoing
            .as_ref()
            .map(|o| Arc::clone(&o.shared))
    }

    /// `state.outgoing is out`.
    fn is_current(&self, out: &Arc<OutShared>) -> bool {
        lock(&self.net)
            .outgoing
            .as_ref()
            .is_some_and(|o| Arc::ptr_eq(&o.shared, out))
    }
}

// ------------------------------------------------------------------------------ the route

/// The event codes and the integrity events of one routed packet, in the order of Python.
#[derive(Default)]
struct Trace {
    codes: Vec<&'static str>,
    integrity: Vec<IntegrityEvent>,
    /// The sender of a decrypted envelope (`on_decrypted`).
    decrypted: Option<Ik>,
}

impl Trace {
    fn code(&mut self, code: &'static str) {
        self.codes.push(code);
    }

    fn codes(&mut self, codes: &[&'static str]) {
        self.codes.extend_from_slice(codes);
    }

    fn integrity(&mut self, events: &[IntegrityEvent]) {
        for e in events {
            self.codes.push(e.code());
            self.integrity.push(e.clone());
        }
    }

    /// A refusal of the store inside a `ContactError`: its event (`_store_integrity_event`).
    fn contact_error(&mut self, e: &ContactError) {
        match e {
            ContactError::Integrity { event, .. } => self.code(event),
            ContactError::Store(s) => self.integrity(s.events()),
            _ => {}
        }
    }
}

/// `_make_route(state, lnk)`: the handler of the listener; the packet goes into the node thread
/// with `system_time = state.clock()`. It never touches the network state.
struct RouteCtx {
    node: Arc<NodeLayer>,
    link: Arc<LinkCtx>,
    tofu: Arc<Mutex<TofuQueue>>,
    rng: SharedRandom,
    clock: Arc<Mutex<Clock>>,
    events: Arc<Mutex<Vec<IntegrityEvent>>>,
    delivery: Arc<Mutex<DeliveryCounters>>,
    journal: Journal,
}

impl Route for RouteCtx {
    fn route(&mut self, packet: &[u8]) -> Result<RouteReply, RouteFailed> {
        let now = {
            let c = Arc::clone(&lock(&self.clock));
            c()
        };
        let system_time = u64::try_from(now).map_err(|_| RouteFailed)?;
        let data = packet.to_vec();
        let link = Arc::clone(&self.link);
        let tofu = Arc::clone(&self.tofu);
        let rng = Arc::clone(&self.rng);
        let (result, trace) = self
            .node
            .run(move |s: &mut NodeStores| {
                let mut tr = Trace::default();
                let at = At { system_time, now };
                let r = route_in_node(s, &link, &tofu, &rng, &data, at, &mut tr);
                (r, tr)
            })
            .map_err(|_| RouteFailed)?;
        for code in &trace.codes {
            self.journal.event(code);
        }
        if !trace.integrity.is_empty() {
            lock(&self.events).extend(trace.integrity);
        }
        if let Some(ik) = trace.decrypted {
            lock(&self.delivery).note_decrypted(&ik);
        }
        match result {
            Ok(Some(reply)) => Ok(RouteReply::bytes(reply)),
            Ok(None) => Ok(RouteReply::none()),
            Err(()) => Err(RouteFailed),
        }
    }
}

/// The time of one packet: `system_time` (ms, checked non-negative) and the same as `i64`.
#[derive(Clone, Copy)]
struct At {
    system_time: u64,
    now: i64,
}

/// The node thread: `Link.route` and `_reply_bytes`. `Err(())` — an exception of Python (the
/// listener closes the connection, `ROUTE_EXCEPTION`).
fn route_in_node(
    s: &mut NodeStores,
    link: &LinkCtx,
    tofu: &Mutex<TofuQueue>,
    rng: &SharedRandom,
    data: &[u8],
    at: At,
    tr: &mut Trace,
) -> Result<Option<Vec<u8>>, ()> {
    match peek_type(data) {
        None => {
            tr.code(DROP_TYPE);
            Ok(None)
        }
        Some(T_REQ_BUNDLE) => req_bundle(s, link, rng, data, at, tr),
        Some(T_DATA_ENVELOPE) => envelope(s, link, data, at, tr),
        Some(T_REQ_CONTACT) => {
            req_contact(s, link, data, at, tr)?;
            Ok(None) // there is never a reply to REQ_CONTACT (13.2)
        }
        Some(T_RES_CONTACT) => {
            res_contact(s, link, tofu, rng, data, at, tr)?;
            Ok(None)
        }
        Some(t @ (T_RES_BUNDLE | T_ACK_BUNDLE)) => {
            alice_reply(s, link, t, data, at, tr)?;
            Ok(None) // the decisions of Alice have no reply bytes
        }
        Some(
            t @ (T_ERR_RATE_LIMITED | T_ERR_STALE_REQUEST | T_ERR_EPOCH_EXCEEDED | T_ERR_KEY_LOST
            | T_ERR_EXPIRED),
        ) => {
            alice_reply(s, link, t, data, at, tr)?;
            Ok(None)
        }
        Some(_) => {
            tr.code(DROP_TYPE); // peek_type allowed a type that is not in the link
            Ok(None)
        }
    }
}

/// 0x02 / 0x03 / 0x10-0x14 at the listener: `accept_res_bundle`, `check_ack_bundle`,
/// `check_error` of Alice (`myrtana_proto::alice`); the record and the addressee before the
/// signature, the body after it. Only the event codes leave the node thread.
fn alice_reply(
    s: &mut NodeStores,
    link: &LinkCtx,
    t: u8,
    data: &[u8],
    at: At,
    tr: &mut Trace,
) -> Result<(), ()> {
    let NodeStores { write, read } = s;
    let own = &link.own_ik;
    let events = match t {
        T_RES_BUNDLE => accept_res_bundle(write, read, &CryptoVerifier, own, data, at.system_time)
            .map(|d| d.events),
        T_ACK_BUNDLE => check_ack_bundle(write, read, &CryptoVerifier, own, data, at.system_time)
            .map(|d| d.events),
        _ => check_error(write, read, &CryptoVerifier, own, data, at.system_time).map(|d| d.events),
    }
    .map_err(|e| tr.contact_error(&e))?;
    tr.codes(&events);
    Ok(())
}

/// `Link._is_known`: the address book (with the row MAC; a damaged row is an event), then
/// `has_contact`.
fn is_known(s: &mut NodeStores, ik: &Ik, tr: &mut Trace) -> Result<bool, ()> {
    let has = s.read.address_book_has(ik).map_err(|e| {
        tr.integrity(e.events());
    })?;
    tr.integrity(&has.events);
    if has.present {
        return Ok(true);
    }
    with_write_transaction(&mut s.write, |tx| tx.has_contact(ik)).map_err(|e| {
        tr.integrity(e.events());
    })
}

/// The signer of ACK / ERR_*: the IK seed is read from the store for each signature (Python's
/// `sign`), and erased on drop.
fn sign_with(read: &ReadOnlyStore, message: &[u8]) -> Option<Sig> {
    let (ik_seed, _onion_seed) = read.node_seeds().ok()??;
    Some(ed25519::sign(&ik_seed, message))
}

/// `Link.error_reply` for the decision: the signed ERR_* or no reply (`ERR_REPLY_FAILED`).
fn err_reply(
    tr: &mut Trace,
    decision: ReplyDecision<'_>,
    own_ik: &Ik,
    read: &ReadOnlyStore,
) -> Option<Vec<u8>> {
    let signer = |m: &[u8]| sign_with(read, m).map(|s| s.to_vec());
    match error_reply(Some(decision), Some(own_ik), Some(signer)) {
        ErrorReply::Reply(bytes) => Some(bytes),
        ErrorReply::Failed => {
            tr.code(ERR_REPLY_FAILED);
            None
        }
        ErrorReply::None => None,
    }
}

/// 0x01: `BobIssuer.handle_req_bundle(data, system_time, is_known)`; RES_BUNDLE or ERR_*.
fn req_bundle(
    s: &mut NodeStores,
    link: &LinkCtx,
    rng: &SharedRandom,
    data: &[u8],
    at: At,
    tr: &mut Trace,
) -> Result<Option<Vec<u8>>, ()> {
    let known = match parse_req_bundle(data) {
        Ok(p) => is_known(s, &p.ik_a, tr)?,
        Err(_) => false,
    };
    let Ok(Some((ik_seed, _onion_seed))) = s.read.node_seeds() else {
        return Err(());
    };
    let issuer = BobIssuer::new(link.own_ik, ik_seed).map_err(|_| ())?;
    let decision = {
        let mut r = CoreRng(Arc::clone(rng));
        issuer.handle_req_bundle(
            &mut s.write,
            &s.read,
            &CryptoVerifier,
            &mut r,
            data,
            at.system_time,
            |_| known,
        )
    };
    drop(issuer); // the seed copy is erased
    let d = decision.map_err(|e| tr.contact_error(&e))?;
    tr.codes(&d.events);
    if let Some(issued) = &d.issued {
        return Ok(Some(issued.response.clone()));
    }
    Ok(err_reply(
        tr,
        ReplyDecision::Bundle(&d),
        &link.own_ik,
        &s.read,
    ))
}

/// 0x00: `Link._envelope` (the sender gate), `receive_envelope`; the ACK or ERR_*. A decrypted
/// envelope (ACCEPT with the plaintext) marks its sender for the `decrypted` counter.
fn envelope(
    s: &mut NodeStores,
    link: &LinkCtx,
    data: &[u8],
    at: At,
    tr: &mut Trace,
) -> Result<Option<Vec<u8>>, ()> {
    let known = match parse_envelope(data) {
        Ok(e) => is_known(s, &e.ik_s, tr)?,
        Err(_) => true, // receive_envelope gives DROP MALFORMED itself
    };
    if let Err(drop) = envelope_gate(data, |_| known) {
        tr.code(drop.code());
        return Ok(None);
    }
    let NodeStores { write, read } = s;
    let read: &ReadOnlyStore = read;
    let signer = |m: &[u8]| sign_with(read, m);
    let mut receiver = Receiver::new(link.own_ik, CryptoVerifier, Some(signer));
    let d = receiver
        .receive_envelope(write, data, at.system_time)
        .map_err(|_| ())?;
    tr.codes(&d.events);
    if d.accepted() && d.plaintext.is_some() {
        tr.decrypted = d.packet.as_ref().map(|p| p.ik_s);
    }
    if let Some(ack) = &d.ack {
        return Ok(Some(ack.clone()));
    }
    Ok(err_reply(
        tr,
        ReplyDecision::Envelope(&d),
        &link.own_ik,
        read,
    ))
}

/// 0x04: `Link._req_contact`: `check_req_contact`, the known contact, the limits, the buffer.
fn req_contact(
    s: &mut NodeStores,
    link: &LinkCtx,
    data: &[u8],
    at: At,
    tr: &mut Trace,
) -> Result<(), ()> {
    // Task 287 (F1 of the second audit): the floor of IK_A is written only after the limits of
    // the link and the buffer (`commit_req_contact_floor`), not right after the signature: a
    // signed request over the quota leaves no `time_floor` row.
    let d =
        check_req_contact_deferred(&mut s.write, &s.read, &CryptoVerifier, data, at.system_time)
            .map_err(|e| tr.contact_error(&e))?;
    tr.codes(&d.events);
    let known = match (&d.packet, d.accepted()) {
        (Some(p), true) => is_known(s, &p.ik_a, tr)?,
        _ => false,
    };
    let outcome = {
        let mut st = lock(&link.state);
        let LinkState { pending, limiter } = &mut *st;
        req_contact_gate(
            &d,
            |_| known,
            limiter,
            at.now,
            |p, rx| {
                pending
                    .admit(&p.ik_a, &p.nonce_a, p.created_at, Some(rx))
                    .unwrap_or(PendingAdmit::Dropped)
            },
        )
        .map_err(|_| ())?
    };
    tr.code(outcome.code());
    if outcome.raises_floor() {
        commit_req_contact_floor(&mut s.write, &d, at.system_time)
            .map_err(|e| tr.contact_error(&e))?;
    }
    Ok(())
}

/// 0x05: `check_res_contact` with `tofu_enqueue` (the asynchronous TOFU of the window).
fn res_contact(
    s: &mut NodeStores,
    link: &LinkCtx,
    tofu: &Mutex<TofuQueue>,
    rng: &SharedRandom,
    data: &[u8],
    at: At,
    tr: &mut Trace,
) -> Result<(), ()> {
    let decision = {
        // the order of the locks of `CoreState::tofu_request`: the random source, then the queue
        let mut g = lock(rng);
        let mut q = lock(tofu);
        route_res_contact_queued(
            &mut s.write,
            &s.read,
            &CryptoVerifier,
            &link.own_ik,
            data,
            at.system_time,
            &mut q,
            &mut **g,
            Some(at.now),
        )
    };
    let d = decision.map_err(|e| tr.contact_error(&e))?;
    tr.codes(&d.events);
    Ok(())
}

// ------------------------------------------------------------------------------ publication

/// The outcome of one publication attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Publish {
    Published,
    Failed,
    /// Another attempt is in progress, or the node was closed meanwhile: nothing counted.
    Skipped,
}

/// `_try_publish(state)`: one attempt, the long part (the listener start, ADD_ONION) outside the
/// lock of the network state. Success — the listener is kept, the counter reset; a failure — the
/// listener stopped, the counter +1, the time mark `state.clock()`.
fn try_publish(cx: &Ctx) -> Publish {
    let (tor, generation) = {
        let mut n = lock(&cx.net);
        if n.publishing {
            return Publish::Skipped;
        }
        n.publishing = true;
        (n.tor.clone(), n.generation)
    };
    let link = lock(&cx.link).clone();
    let mut slot: Option<OnionListener> = None;
    let cfg = match (tor, link) {
        (Some(tor), Some(link)) => publish_attempt(cx, &tor, link, &mut slot),
        _ => None,
    };
    let now = cx.now();
    let mut n = lock(&cx.net);
    n.publishing = false;
    if n.generation != generation {
        drop(n);
        if let Some(mut l) = slot {
            let _ = l.stop();
        }
        return Publish::Skipped;
    }
    let started = slot.take();
    match (cfg, started) {
        (Some(cfg), Some(listener)) => {
            n.listener = Some(listener);
            n.listener_cfg = Some(cfg);
            n.publish_failures = 0;
            n.publish_attempt_ms = None;
            Publish::Published
        }
        (_, started) => {
            let old = n.listener.take();
            n.listener_cfg = None;
            n.publish_failures = n.publish_failures.saturating_add(1);
            n.publish_attempt_ms = Some(now);
            drop(n);
            for mut l in started.into_iter().chain(old) {
                let _ = l.stop();
            }
            Publish::Failed
        }
    }
}

/// `OnionListener(route=..., max_connections=..., ...)`, `start()`, `publish(state.tor)` (only the
/// lock of the Tor handle is held). The configuration of the listener on success.
fn publish_attempt(
    cx: &Ctx,
    tor: &SharedTor,
    link: Arc<LinkCtx>,
    slot: &mut Option<OnionListener>,
) -> Option<ListenerConfig> {
    let max_connections = listener_max_connections().ok()?;
    let cfg = listener_config(max_connections);
    let route = cx.route_ctx(link);
    let listener = OnionListener::new(move || route, cfg.clone()).ok()?;
    let listener = slot.insert(listener);
    let port = listener.start().ok()?;
    lock(tor).publish(port).ok()?;
    Some(cfg)
}

/// `_autoclose_node(state)`: the TOFU requests, the card imports, the timer (not waited for), the
/// second Tor, the node's Tor, the listener, the link, the counters; then the node and the pinned
/// seed (the delivery counters stay, as in Python: only `close()` clears them).
fn autoclose(cx: &Ctx) {
    lock(&cx.tofu).cancel_all();
    lock(&cx.card_imports).clear();
    let (out, socks, tor, listener) = {
        let mut n = lock(&cx.net);
        n.generation = n.generation.wrapping_add(1);
        n.socks_port = None;
        n.listener_cfg = None;
        n.publish_failures = 0;
        n.publish_attempt_ms = None;
        (
            n.outgoing.take(),
            n.socks.take(),
            n.tor.take(),
            n.listener.take(),
        )
    };
    if let Some(o) = out {
        o.close_no_wait(); // the timer stops at its next wake-up
    }
    if let Some(mut s) = socks {
        s.stop();
    }
    if let Some(t) = tor {
        lock(&t).stop();
    }
    if let Some(mut l) = listener {
        let _ = l.stop();
    }
    *lock(&cx.link) = None;
    let _ = cx.node.close();
    *lock(&cx.pin) = None; // erased, then unpinned (`KeyStore.close`)
}

/// `_retry_publish(state)`: the listener exists, no Tor or no link, no failure yet, or less than
/// [`PUBLISH_RETRY_MS`] since the last failure — nothing; otherwise one attempt (success — "Tor is
/// available again"); after [`PUBLISH_MAX_FAILURES`] failures in a row the node is closed and
/// `TOR_START_FAILED`.
pub(crate) fn retry_publish(cx: &Ctx) -> Result<(), CoreError> {
    let now = cx.now();
    {
        let n = lock(&cx.net);
        if n.listener.is_some() || n.tor.is_none() || n.publishing {
            return Ok(());
        }
        if n.publish_failures == 0 {
            return Ok(());
        }
        if let Some(last) = n.publish_attempt_ms
            && now.saturating_sub(last) < PUBLISH_RETRY_MS
        {
            return Ok(());
        }
    }
    if lock(&cx.link).is_none() {
        return Ok(());
    }
    match try_publish(cx) {
        Publish::Published => {
            on_tor_back(cx, None);
            Ok(())
        }
        Publish::Skipped => Ok(()),
        Publish::Failed => {
            let failures = lock(&cx.net).publish_failures;
            if failures >= PUBLISH_MAX_FAILURES {
                autoclose(cx);
                return Err(CoreError::new(CODE_TOR_START_FAILED));
            }
            Ok(())
        }
    }
}

// ------------------------------------------------------------------------------ the second Tor

/// `_start_socks(state)`: the previous one stopped; no factory — `false` without a time mark; the
/// port must be > 0 and not the listener's; a failure — stopped, the time mark. The start (up to
/// 60 s) runs outside the lock with the "starting" mark (a second caller gets `false`).
fn start_socks(cx: &Ctx) -> bool {
    let (generation, old) = {
        let mut n = lock(&cx.net);
        if n.socks_starting {
            return false;
        }
        n.socks_starting = true;
        n.socks_port = None;
        (n.generation, n.socks.take())
    };
    if let Some(mut s) = old {
        s.stop();
    }
    let started = cx.tor_factory.start_socks();
    let now = cx.now();
    let mut n = lock(&cx.net);
    n.socks_starting = false;
    let Some(started) = started else {
        return false;
    };
    if n.generation != generation {
        drop(n);
        if let Ok(mut s) = started {
            s.stop();
        }
        return false;
    }
    let listener_port = n.listener.as_ref().and_then(OnionListener::port);
    match started {
        Ok(mut socks) => match socks.port() {
            Some(port) if port > 0 && Some(port) != listener_port => {
                n.socks = Some(socks);
                n.socks_port = Some(port);
                n.socks_attempt_ms = None;
                true
            }
            _ => {
                n.socks_attempt_ms = Some(now);
                drop(n);
                socks.stop();
                false
            }
        },
        Err(_) => {
            n.socks_attempt_ms = Some(now);
            false
        }
    }
}

/// `_socks_available(state)`.
fn socks_available_in(net: &mut Net) -> bool {
    net.socks_port.is_some() && net.socks.as_mut().is_some_and(|s| s.is_alive())
}

/// `_socks_available(state)`.
pub(crate) fn socks_available(cx: &Ctx) -> bool {
    socks_available_in(&mut lock(&cx.net))
}

/// `_tor_available(state)`: the node's Tor and the listener exist and the tor process has not
/// exited ([`TorHandle::is_alive`]; the lock of the network state is not held meanwhile).
pub(crate) fn tor_available(cx: &Ctx) -> bool {
    let (tor, listener) = {
        let n = lock(&cx.net);
        (n.tor.clone(), n.listener.is_some())
    };
    listener && tor.is_some_and(|t| lock(&t).is_alive())
}

/// `_ensure_socks(state)`: available — `true`; otherwise a start no more often than once per
/// [`SOCKS_RETRY_MS`]; a successful start is "Tor is available again".
pub(crate) fn ensure_socks(cx: &Ctx) -> bool {
    let now = cx.now();
    {
        let mut n = lock(&cx.net);
        if socks_available_in(&mut n) {
            return true;
        }
        if n.socks_starting {
            return false;
        }
        if let Some(last) = n.socks_attempt_ms
            && now.saturating_sub(last) < SOCKS_RETRY_MS
        {
            return false;
        }
    }
    if !start_socks(cx) {
        return false;
    }
    on_tor_back(cx, None);
    true
}

// ------------------------------------------------------------------------------ the queue

/// One node-thread step of the outgoing side: `f(state, stores, events)`; `Err` — the node is
/// not open (or the thread failed); `Ok(Err)` — the step failed (its integrity event journaled).
fn node_out<T, F>(
    cx: &Ctx,
    out: &OutShared,
    f: F,
) -> Result<Result<T, OutgoingError>, NodeErrorCode>
where
    T: Send + 'static,
    F: FnOnce(&mut CoreOutgoing, &mut NodeStores, &mut OutEvents) -> Result<T, OutgoingError>
        + Send
        + 'static,
{
    let st = Arc::clone(&out.state);
    let (r, ev) = cx.node.run(move |s: &mut NodeStores| {
        let mut ev = OutEvents::default();
        let r = {
            let mut g = lock(&st);
            f(&mut g, s, &mut ev)
        };
        (r, ev)
    })?;
    cx.record_out(ev);
    if let Err(e) = &r
        && let Some(code) = e.integrity_code()
    {
        cx.journal.event(code);
    }
    Ok(r)
}

/// [`node_out`] where any failure is `None` (Python: the exception is swallowed).
fn run_out<T, F>(cx: &Ctx, out: &OutShared, f: F) -> Option<T>
where
    T: Send + 'static,
    F: FnOnce(&mut CoreOutgoing, &mut NodeStores, &mut OutEvents) -> Result<T, OutgoingError>
        + Send
        + 'static,
{
    node_out(cx, out, f).ok()?.ok()
}

/// `_network_send(state, onion, envelope)`: one attempt outside the node thread.
fn network_send(cx: &Ctx, onion: &str, packet: &[u8]) -> Option<Vec<u8>> {
    let port = lock(&cx.net).socks_port;
    let sender = Arc::clone(&*lock(&cx.sender));
    sender.send(port, onion, packet)
}

/// A thread of the outgoing side (`send-...`); `None` — it could not be started.
fn spawn_send(name: &str, f: impl FnOnce() + Send + 'static) -> Option<()> {
    thread::Builder::new()
        .name(format!("{SEND_THREAD_PREFIX}{name}"))
        .spawn(f)
        .ok()
        .map(|_| ())
}

/// `_drain_contact(state, out, contact_id)`: the pass of the queue of one contact, one message at
/// a time, in order. Each waiting `send` gets the outcome of its own message; on a stop all the
/// armed waits of the contact get the stop code.
fn drain_contact(cx: Ctx, out: Arc<OutShared>, ik: Ik) {
    let mut stop_code = SEND_NETWORK_FAILURE;
    loop {
        if out.closed() || !cx.is_current(&out) {
            break;
        }
        let now = cx.now();
        let Some(step) = run_out(&cx, &out, move |st, s, ev| {
            st.next_step(&mut s.write, &s.read, &ik, now, ev)
        }) else {
            break; // the node is closed or a store failure: NETWORK_FAILURE
        };
        let (code, msg_id) = match step {
            Step::Send {
                msg_id,
                onion,
                envelope,
            } => {
                let reply = network_send(&cx, &onion, &envelope);
                if out.closed() || !cx.is_current(&out) {
                    break;
                }
                let tor_back = out.note_network(reply.is_some());
                let now = cx.now();
                let code = run_out(&cx, &out, move |st, s, ev| {
                    st.on_reply(
                        &mut s.write,
                        &s.read,
                        &CryptoVerifier,
                        &ik,
                        &msg_id,
                        reply.as_deref(),
                        now,
                        ev,
                    )
                });
                if tor_back {
                    on_tor_back(&cx, Some(&out));
                }
                let Some(code) = code else {
                    break;
                };
                if code == SEND_RESEND {
                    continue;
                }
                (code, Some(msg_id))
            }
            Step::Empty => {
                stop_code = SEND_NETWORK_FAILURE; // Python: None -> NETWORK_FAILURE for the waits
                break;
            }
            Step::Sent(m) => (SEND_SENT, Some(m)),
            Step::Skip(m) => (SEND_SKIP, Some(m)),
            Step::Stop { code, msg_id } => (code, msg_id),
        };
        match (code, msg_id) {
            (SEND_SENT, Some(m)) => {
                lock(&cx.delivery).note_delivered(&ik);
                out.notify(&m, SEND_SENT);
            }
            (SEND_SKIP, Some(m)) => out.notify(&m, SEND_NETWORK_FAILURE),
            _ => {
                stop_code = code;
                break;
            }
        }
    }
    if out.end_pass(&ik, stop_code) {
        start_drain(cx, out, ik);
    }
}

/// `_start_drain_thread`; a thread that cannot be started ends the pass at once.
fn start_drain(cx: Ctx, out: Arc<OutShared>, ik: Ik) {
    let out2 = Arc::clone(&out);
    if spawn_send("drain", move || drain_contact(cx, out2, ik)).is_none() {
        out.abort_pass(&ik);
    }
}

/// `_kick(state, out, contact_id, arm_msg_id)`: a pass of the queue of the contact, or a repeat
/// of the running one; the wait of `arm` is armed under the same lock.
fn kick(cx: &Ctx, out: &Arc<OutShared>, ik: Ik, arm: Option<MsgId>) {
    {
        let mut f = lock(&out.flags);
        if f.closed {
            return;
        }
        if let Some(m) = arm
            && let Some(w) = f.waiters.get_mut(&m)
        {
            w.armed = true;
        }
        if f.running.contains(&ik) {
            f.rekick.insert(ik);
            return;
        }
        f.running.insert(ik);
    }
    start_drain(cx.clone(), Arc::clone(out), ik);
}

/// `_on_tor_back(state, out)`: a new series of repeats for every message and a pass of every
/// contact with rows. Errors are swallowed.
fn on_tor_back(cx: &Ctx, out: Option<&Arc<OutShared>>) {
    let Some(out) = out.cloned().or_else(|| cx.current_out()) else {
        return;
    };
    if out.closed() {
        return;
    }
    let Some(contacts) = run_out(cx, &out, |st, s, ev| st.tor_back(&mut s.write, &s.read, ev))
    else {
        return;
    };
    for ik in contacts {
        kick(cx, &out, ik, None);
    }
}

/// `_send_req_bundle(state, out, contact_id, onion, packet)`: REQ_BUNDLE over the network, the
/// reply in the node thread; the pool refilled — a pass of the contact.
fn send_req_bundle(cx: &Ctx, out: &Arc<OutShared>, ik: Ik, onion: &str, packet: &[u8]) {
    let reply = network_send(cx, onion, packet);
    if out.closed() || !cx.is_current(out) {
        return;
    }
    let tor_back = out.note_network(reply.is_some());
    let now = cx.now();
    let ok = run_out(cx, out, move |st, s, ev| {
        st.on_req_reply(
            &mut s.write,
            &s.read,
            &CryptoVerifier,
            &ik,
            reply.as_deref(),
            now,
            ev,
        )
    })
    .unwrap_or(false);
    if tor_back {
        on_tor_back(cx, Some(out));
    }
    if ok {
        kick(cx, out, ik, None);
    }
}

/// `_restore_tor(state, out)`: while the queue has rows and Tor is not available, the repeated
/// publication and the second Tor (each with its own pause).
fn restore_tor(cx: &Ctx, out: &Arc<OutShared>) {
    if out.closed() || !cx.is_current(out) {
        return;
    }
    if tor_available(cx) && socks_available(cx) {
        return;
    }
    let Ok((pending, ev)) = cx.node.run(|s: &mut NodeStores| {
        let mut ev = OutEvents::default();
        let r = has_pending(&mut s.write, &s.read, &mut ev);
        (r, ev)
    }) else {
        return;
    };
    cx.record_out(ev);
    if !matches!(pending, Ok(true)) {
        return;
    }
    if retry_publish(cx).is_err() {
        return;
    }
    if cx.node.is_open() {
        ensure_socks(cx);
    }
}

/// `_queue_tick(state, out)`: `_restore_tor`, then the tick in the node thread: the passes and the
/// automatic REQ_BUNDLE (each in its `send-req` thread).
pub(crate) fn queue_tick(cx: &Ctx, out: Option<&Arc<OutShared>>) {
    let Some(out) = out.cloned().or_else(|| cx.current_out()) else {
        return;
    };
    if out.closed() {
        return;
    }
    restore_tor(cx, &out);
    let now = cx.now();
    let pin = Arc::clone(&cx.pin);
    let rng = Arc::clone(&cx.rng);
    let own_ik = out.own_ik;
    let Some(tick) = run_out(cx, &out, move |st, s, ev| {
        let issuer = pin_issuer(&pin, own_ik);
        let mut r = CoreRng(rng);
        st.tick(&mut s.write, &s.read, now, &mut r, issuer.as_ref(), ev)
    }) else {
        return;
    };
    for ik in tick.kicks {
        kick(cx, &out, ik, None);
    }
    for (ik, onion, packet) in tick.reqs {
        lock(&out.flags).reqs += 1;
        let (cx2, out2) = (cx.clone(), Arc::clone(&out));
        let started = spawn_send("req", move || {
            send_req_bundle(&cx2, &out2, ik, &onion, &packet);
            let mut f = lock(&out2.flags);
            f.reqs = f.reqs.saturating_sub(1);
        });
        if started.is_none() {
            let mut f = lock(&out.flags);
            f.reqs = f.reqs.saturating_sub(1);
        }
    }
}

/// Task 287 (F3 of the second audit, no Python counterpart): one collection pass of the store in
/// the node thread, `collect_all(state.clock())` in its own write transaction (the expired
/// USED/DEPRECATED prekeys with `now > used_at/deprecated_at + W + D`, the expired epochs and
/// Alice's pool; the format is unchanged). Called at the opening of the node and by the timer.
/// The node not open — nothing; a failure of the pass (rolled back) — its integrity events kept
/// and journaled, the node stays open. Returns the number of deleted rows, `None` on failure.
pub(crate) fn collect_store(cx: &Ctx) -> Option<usize> {
    let now = cx.now();
    let r = cx
        .node
        .run(move |s: &mut NodeStores| {
            with_write_transaction(&mut s.write, |tx| tx.collect_all(now))
                .map(|c| c.prekeys + c.epoch_keys + c.alice_pool)
                .map_err(|e| e.events().to_vec())
        })
        .ok()?;
    match r {
        Ok(n) => Some(n),
        Err(events) => {
            let mut ev = OutEvents::default();
            for e in &events {
                ev.codes.push(e.code());
            }
            if ev.codes.is_empty() {
                ev.codes.push(myrtana_store::STORE_INTEGRITY_FAILED);
            }
            ev.integrity = events;
            cx.record_out(ev);
            None
        }
    }
}

/// `_start_timer(state, out)`: one timer per open node, a tick every [`QUEUE_DRAIN_INTERVAL`].
fn start_timer(cx: &Ctx, shared: Arc<OutShared>) -> Outgoing {
    let (stop, rx) = mpsc::channel::<()>();
    let tcx = cx.clone();
    let tshared = Arc::clone(&shared);
    let thread = thread::Builder::new()
        .name(format!("{SEND_THREAD_PREFIX}timer"))
        .spawn(move || {
            let mut last_collect = Instant::now();
            while let Err(RecvTimeoutError::Timeout) = rx.recv_timeout(QUEUE_DRAIN_INTERVAL) {
                if tshared.closed() || !tcx.is_current(&tshared) {
                    break;
                }
                queue_tick(&tcx, Some(&tshared));
                // Task 287 (F3): the collection of the store, once per STORE_COLLECT_INTERVAL.
                if last_collect.elapsed() >= STORE_COLLECT_INTERVAL {
                    last_collect = Instant::now();
                    collect_store(&tcx);
                }
            }
        })
        .ok();
    let id = thread.as_ref().map(|t| t.thread().id());
    Outgoing {
        shared,
        stop: Some(stop),
        thread,
        id,
    }
}

// ------------------------------------------------------------------------------ the commands

/// `_send_payload(state, contact_id, payload)` after the checks of `_send` (the node open, the
/// publication retried, the contact and the text checked by the caller): too long —
/// `BAD_ARG`; no outgoing side — `NODE_NOT_OPEN`; the second Tor ensured; the wait registered;
/// the row queued in the node thread (`NOT_IN_CONTACTS` — an error, nothing queued;
/// `QUEUED_TERMINAL` — returned); Tor not available — `NETWORK_FAILURE` (the row stays); otherwise
/// a pass of the contact and the wait for the outcome no longer than `wait`.
pub(crate) fn send_payload(
    cx: &Ctx,
    ik: Ik,
    payload: Zeroizing<Vec<u8>>,
    wait: Duration,
) -> Result<(&'static str, MsgId), CoreError> {
    if payload.len() > SEND_MAX_TEXT_BYTES {
        return Err(CoreError::new(myrtana_ipc::CODE_BAD_ARG));
    }
    let out = cx
        .current_out()
        .ok_or_else(|| CoreError::new(CODE_NODE_NOT_OPEN))?;
    let socks_ok = ensure_socks(cx);
    let online = tor_available(cx) && socks_ok;
    let mut msg_id: MsgId = [0u8; 16];
    fill_random(&cx.rng, &mut msg_id);
    let created = cx.now();
    out.add_waiter(msg_id, ik);
    let result = (|| {
        let queued = node_out(cx, &out, move |st, s, ev| {
            st.enqueue(&mut s.write, &s.read, &ik, &msg_id, created, &payload, ev)
        })
        .map_err(|c| CoreError::new(c.as_str()))?
        .map_err(|_| CoreError::new(CODE_STORAGE_ERROR))?;
        match queued {
            Some(SEND_NOT_IN_CONTACTS) => return Err(CoreError::new(SEND_NOT_IN_CONTACTS)),
            Some(code) => return Ok(code),
            None => {}
        }
        if !online {
            return Ok(SEND_NETWORK_FAILURE);
        }
        kick(cx, &out, ik, Some(msg_id));
        Ok(out.wait(&msg_id, wait).unwrap_or(SEND_NETWORK_FAILURE))
    })();
    out.drop_waiter(&msg_id);
    result.map(|code| (code, msg_id))
}

/// The test access to the node-thread steps of the outgoing side (`_reply_in_node`,
/// `_req_reply_in_node`): `Err` — no outgoing side or the node closed (`NODE_NOT_OPEN`), a
/// failure of the step (`STORAGE_ERROR`).
pub(crate) fn with_node_out<T, F>(cx: &Ctx, f: F) -> Result<T, CoreError>
where
    T: Send + 'static,
    F: FnOnce(&mut CoreOutgoing, &mut NodeStores, &mut OutEvents) -> Result<T, OutgoingError>
        + Send
        + 'static,
{
    let out = cx
        .current_out()
        .ok_or_else(|| CoreError::new(CODE_NODE_NOT_OPEN))?;
    node_out(cx, &out, f)
        .map_err(|c| CoreError::new(c.as_str()))?
        .map_err(|_| CoreError::new(CODE_STORAGE_ERROR))
}

/// Read access to the in-memory outgoing state (`None` — no outgoing side).
pub(crate) fn read_out<R>(cx: &Ctx, f: impl FnOnce(&CoreOutgoing) -> R) -> Option<R> {
    let out = cx.current_out()?;
    let g = lock(&out.state);
    Some(f(&g))
}

/// `_on_tor_back(state)` (the test access).
pub(crate) fn tor_back(cx: &Ctx) {
    on_tor_back(cx, None);
}

/// Waits until no pass and no REQ_BUNDLE of the outgoing side runs (`true`), at most `timeout`.
pub(crate) fn wait_idle(cx: &Ctx, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match cx.current_out() {
            None => return true,
            Some(o) if o.idle() => return true,
            Some(_) => {}
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

// ------------------------------------------------------------------------------ up and down

/// `_open_node` after `tor.start()`: `state.tor`, `state.link`, `state.outgoing` with its timer,
/// the counters, the second Tor, the first publication. Failures of the last two do not close the
/// node. Only short locks are held: the second Tor and the publication run outside them.
pub(crate) fn bring_up(cx: &Ctx, tor: Box<dyn TorHandle>, link: Arc<LinkCtx>) {
    let own_ik = link.own_ik;
    *lock(&cx.link) = Some(link);
    let shared = Arc::new(OutShared::new(
        own_ik,
        Arc::clone(&cx.pin),
        Arc::clone(&cx.rng),
    ));
    let outgoing = start_timer(cx, shared);
    {
        let mut n = lock(&cx.net);
        n.generation = n.generation.wrapping_add(1);
        n.tor = Some(Arc::new(Mutex::new(tor)));
        n.outgoing = Some(outgoing);
        n.publish_failures = 0;
        n.publish_attempt_ms = None;
        n.socks_attempt_ms = None;
    }
    start_socks(cx);
    try_publish(cx);
}

/// Task 242c: `_close_outgoing(state)` alone (the emergency wipe, phase 1): `state.outgoing`
/// taken and closed (the epochs' CKs erased), its timer waited for. No network call is made.
pub(crate) fn close_outgoing(cx: &Ctx) {
    let outgoing = lock(&cx.net).outgoing.take();
    if let Some(o) = outgoing {
        o.close_and_wait();
    }
}

/// `CoreState.close()`: the TOFU requests, the card imports, the timer (waited for), then the
/// second Tor, the link, the counters, the listener, the node's Tor; then the node, the pinned
/// IK seed (erased, then unpinned) and the delivery counters. Errors are swallowed.
pub(crate) fn close_all(cx: &Ctx) {
    lock(&cx.tofu).cancel_all();
    lock(&cx.card_imports).clear();
    let outgoing = lock(&cx.net).outgoing.take();
    if let Some(o) = outgoing {
        o.close_and_wait();
    }
    let (socks, listener, tor) = {
        let mut n = lock(&cx.net);
        n.generation = n.generation.wrapping_add(1);
        n.socks_port = None;
        n.publish_failures = 0;
        n.publish_attempt_ms = None;
        n.socks_attempt_ms = None;
        n.listener_cfg = None;
        (n.socks.take(), n.listener.take(), n.tor.take())
    };
    if let Some(mut s) = socks {
        s.stop();
    }
    *lock(&cx.link) = None;
    if let Some(mut l) = listener {
        let _ = l.stop();
    }
    if let Some(t) = tor {
        lock(&t).stop();
    }
    let _ = cx.node.close();
    *lock(&cx.pin) = None;
    lock(&cx.delivery).clear();
}
