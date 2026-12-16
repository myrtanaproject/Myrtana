//! The core state and the window commands of steps 8.1-8.2 (`core_entry.py`, task 238).
//!
//! 8.1, the state of the node: [`open_node`], [`create_node`], [`close_node`], [`restore_node`].
//! 8.2, the card and the contacts: [`own_card`], [`card_import_prepare`],
//! [`card_import_confirm`], [`contacts_list`], [`tofu_pending`], [`tofu_answer`].
//! [`handlers`] / [`dispatcher`] give the command table for `myrtana_ipc::Dispatcher`.
//! Task 242b: [`export_contacts`] / [`import_contacts`] (the encrypted contacts file,
//! [`crate::contacts_file`]), only for the window; their table [`contacts_file_handlers`] is
//! joined to [`handlers`] by [`dispatcher`].
//! Task 242c: the emergency wipe ([`CoreState::emergency_wipe`], `core_entry.py:2448-2620`) and
//! its commands `emergency_wipe` / `shutdown` ([`emergency_handlers`], only for the window). The
//! store files are neither deleted nor changed (as Python); the signal handlers are not here.
//!
//! The roles are those of Python's `handlers()` (the reference `py_core_238.json`, records
//! `role_035..044`): `restore_node`, `own_card`, `card_import_prepare`, `card_import_confirm`,
//! `contacts_list`, `tofu_pending`, `tofu_answer` are only for the window
//! (`myrtana_ipc::window_only`, `FORBIDDEN_ROLE`, checked before the arguments); `open_node`,
//! `create_node`, `close_node` are not role-checked ([`WINDOW_ONLY_COMMANDS`]).
//!
//! Task 234e: `open_node` and `create_node` take an optional `store_path` argument (the folder of
//! the store, chosen in the window); it is accepted only from the window role (`FORBIDDEN_ROLE`
//! otherwise, checked before the arguments) and checked by [`store_file_in`]. Without it the
//! commands are unchanged (the path of [`CoreState::store_path`]).
//! Task 263 (R56): `restore_node` takes the same optional `store_path` (already window-only).
//!
//! The arguments are those of the Python keyword parameters: a missing or an extra key (a `peer`
//! key included) is `BAD_ARG`, as Python's `TypeError`; the type checks come where Python has
//! them.
//!
//! # The network of `open_node` (task 239)
//!
//! As Python `_open_node`: after the store is opened, the link of the incoming packets, the
//! node's Tor ([`TorFactory`]; its refusal closes the node, `TOR_START_FAILED`), the timer of the
//! outgoing side, the second Tor for sending, the incoming `OnionListener` with the route into
//! the node thread and the publication of the onion service (a failure does not close the node;
//! the retries and the auto-close after 3 failures: [`CoreState::retry_publish`]). The working
//! factory is [`TorNodeFactory`] ([`CoreState::with_default_tor`]); the tests may supply their
//! own. `close_node` stops it all in the reverse order. Details and what is not ported (the
//! messages of 8.3): [`crate::net`]. The TOFU requests are queued by the route and by
//! [`CoreState::tofu_request`] (Python's `tofu_enqueue` of the link); `tofu_answer` treats the
//! node as having its link while the node is open with Tor started.
//!
//! # The messages (task 240, step 8.3)
//!
//! Task 244: the commands `send`, `queue`, `queue_state` (open) and `delivery`, `messages_list`,
//! `message_get` (only for the window) are in [`messages_handlers`], joined by [`dispatcher`].
//! Task 266 (R58, no Python counterpart): [`clear_messages`] deletes the history of one contact
//! and its unsent messages of the send queue (R59), only for the window; its table is [`history_handlers`], joined by [`dispatcher`].
//! Task 266 (R61, no Python counterpart): [`remove_contact`] removes one contact completely (the
//! address book row, its messages, its send queue, its keys and its `pending_hard_reset` row),
//! only for the window; its table
//! is [`contact_removal_handlers`] ([`CONTACT_REMOVAL_WINDOW_ONLY_COMMANDS`]), joined by
//! [`dispatcher`].
//!
//! [`CoreState::send`] is `_send` without the IPC wrapper (the command is [`send`]):
//! the row in the send queue of the store, the pass of the contact, the wait no longer than
//! `SEND_WAIT_S`. The timer of the open node drains the queue with the repeats of the same
//! envelope by the window (`ENVELOPE_RETRY_INTERVALS_S`) and the automatic REQ_BUNDLE; the replies
//! (ACK_BUNDLE, RES_BUNDLE, ERR_*) are checked by `myrtana_proto::alice` (the record and the
//! addressee before the signature). [`CoreState::delivery`] gives the counters. The IK seed is
//! pinned in memory while the node is open ([`CoreState::ik_seed_pinned`]). Details: [`crate::net`].
//!
//! The integrity events (`STORE_INTEGRITY_FAILED`) of the commands, of the store openings and
//! of the incoming packets are written to [`CoreState::journal`].
//!
//! The random source and the clock are supplied by the caller (the workspace has no OS CSPRNG).
//! Passwords, mnemonics, seeds, paths, addresses, IKs, tokens and Safety Numbers go into no
//! error and no `Debug` (the own card and the mnemonic of `create_node` go only into their reply).

use std::ffi::OsString;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, TryLockError, mpsc};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::bip39::{generate_mnemonic_with, mnemonic_to_entropy, mnemonic_to_master_seed};
use myrtana_crypto::derive::derive_seeds;
use myrtana_crypto::ed25519::public_from_seed;
use myrtana_crypto::password_policy::check_password;
use myrtana_crypto::py_unicode::is_space;
use myrtana_crypto::safety_number::{format_for_display, safety_number_digits};
use myrtana_ipc::{
    CODE_BAD_ARG, CODE_FORBIDDEN_ROLE, CODE_INTERNAL, CoreError, Dispatcher, Handler, Json, Map,
    Peer, no_args, peer_is_window, window_only,
};
use myrtana_proto::contact::ContactError;
use myrtana_proto::epoch_send::EpochRandom;
use myrtana_proto::node_layer::{
    CardImportCode, NodeErrorCode, card_add, card_prepare, parse_card_for_import,
};
use myrtana_proto::pending::{TofuQueue, confirm_res_contact, reject_res_contact};
use myrtana_store::IntegrityEvent;
use myrtana_store::StoreError;
use myrtana_store::read::ReadOnlyStore;
use myrtana_store::write::with_write_transaction;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::contacts_file;
use crate::ed25519::CryptoVerifier;
use crate::imports::{CardImports, hex};
use crate::journal::{Journal, JournalRecord};
use crate::net::{
    Clock, CoreOutgoing, Ctx, DeliveryCounters, DeliveryCounts, LinkCtx, Net, NetStatus,
    OnionPacketSender, PacketSender, SEND_WAIT, SeedPin,
};
use crate::node::{
    NodeLayer, NodeStores, PasswordStores, PinnedSeed, SharedRandom, StoreAccess, lock,
};
use crate::tor_factory::TorNodeFactory;
use myrtana_proto::outgoing::queue_counts;
use myrtana_tor::listener::ListenerConfig;
use myrtana_wire::MsgId;
use std::time::Duration;

// ------------------------------------------------------------------------------ constants

/// The response codes of the commands (`core_ipc.CoreError` codes of `core_entry.py`).
pub const CODE_NODE_NOT_OPEN: &str = "NODE_NOT_OPEN";
pub const CODE_NODE_ALREADY_OPEN: &str = "NODE_ALREADY_OPEN";
pub const CODE_NODE_NEEDS_MNEMONIC: &str = "NODE_NEEDS_MNEMONIC";
pub const CODE_PASSWORD_POLICY: &str = "PASSWORD_POLICY";
pub const CODE_STORE_EXISTS: &str = "STORE_EXISTS";
pub const CODE_STORAGE_ERROR: &str = "STORAGE_ERROR";
pub const CODE_BAD_MNEMONIC: &str = "BAD_MNEMONIC";
pub const CODE_TOR_START_FAILED: &str = "TOR_START_FAILED";
pub use crate::imports::{CODE_QUEUE_FULL, CODE_TOKEN_EXPIRED};

/// `ui_texts.MNEMONIC_WARNING`, the `warning` of the `create_node` reply.
pub const MNEMONIC_WARNING: &str = "Save your recovery phrase: without it, the node cannot be \
                                    recovered if you forget the password.";
/// `MNEMONIC_WORDS`: create_node generates 12 words; restore_node accepts only 12.
pub const MNEMONIC_WORDS: usize = 12;
/// `STORE_PATH_ENV`.
pub const STORE_PATH_ENV: &str = "MYRTANA_STORE_PATH";
/// `_STORE_FILE_SUFFIXES`: the store file and the SQLite files next to it.
pub const STORE_FILE_SUFFIXES: [&str; 4] = ["", "-journal", "-wal", "-shm"];

/// The commands of this module that are only for the window (`_window_only` in `handlers()`).
pub const WINDOW_ONLY_COMMANDS: [&str; 7] = [
    "restore_node",
    "own_card",
    "card_import_prepare",
    "card_import_confirm",
    "contacts_list",
    "tofu_pending",
    "tofu_answer",
];
/// The commands of this module without the role check (Python: no `_window_only`).
pub const OPEN_COMMANDS: [&str; 3] = ["open_node", "create_node", "close_node"];
/// Task 242b: the contacts file commands, only for the window (`core_entry.py:2429-2433`,
/// `_window_only`); their table is [`contacts_file_handlers`], joined by [`dispatcher`].
pub const CONTACTS_FILE_COMMANDS: [&str; 2] = ["export_contacts", "import_contacts"];
/// Task 244: the message commands only for the window (`core_entry.py:2424`, `2440-2441`,
/// `_window_only`); their table is [`messages_handlers`], joined by [`dispatcher`].
pub const MESSAGES_WINDOW_ONLY_COMMANDS: [&str; 3] = ["delivery", "messages_list", "message_get"];
/// Task 244: the message commands without the role check (`core_entry.py:2404`, `2408-2409`: no
/// `_window_only`); their table is [`messages_handlers`].
pub const MESSAGES_OPEN_COMMANDS: [&str; 3] = ["send", "queue", "queue_state"];
/// `MESSAGES_LIST_DEFAULT`: the default `limit` of `messages_list`.
pub const MESSAGES_LIST_DEFAULT: i64 = 50;
/// `storage.MESSAGES_LIST_MAX`: the largest `limit` of `messages_list`.
pub const MESSAGES_LIST_MAX: i64 = myrtana_store::read::MESSAGES_LIST_MAX;
/// The code of `message_get` for a message the contact does not have.
pub const CODE_NOT_FOUND: &str = "NOT_FOUND";
/// The code of a contact that is not in the address book (`send`, `clear_messages`,
/// `remove_contact`).
pub const CODE_NOT_IN_CONTACTS: &str = "NOT_IN_CONTACTS";
/// Task 266 (R58): the history commands, only for the window, without a Python counterpart;
/// their table is [`history_handlers`], joined by [`dispatcher`]. Kept apart from
/// [`WINDOW_ONLY_COMMANDS`] (the table checked against `py_core_238.json`) and from
/// [`MESSAGES_WINDOW_ONLY_COMMANDS`] (the Python message commands).
pub const HISTORY_WINDOW_ONLY_COMMANDS: [&str; 1] = ["clear_messages"];
/// Task 266 (R61): the contact removal command, only for the window, without a Python
/// counterpart; its table is [`contact_removal_handlers`], joined by [`dispatcher`]. Kept apart
/// from [`WINDOW_ONLY_COMMANDS`] and [`HISTORY_WINDOW_ONLY_COMMANDS`] (their tables are checked
/// by exact lists).
pub const CONTACT_REMOVAL_WINDOW_ONLY_COMMANDS: [&str; 1] = ["remove_contact"];

/// `ui_texts.WAIT_BUNDLE` (`queue_state` of `WAITING_KEYS`).
pub const TEXT_WAIT_BUNDLE: &str =
    "[WAIT_BUNDLE] Waiting for the contact's key bundle. The queue is paused.";
/// `ui_texts.DELIVERY_EXPIRED` (`queue_state` of `EXPIRED`).
pub const TEXT_DELIVERY_EXPIRED: &str = "Delivery period expired";
/// `ui_texts.SEND_QUEUED_NO_KEYS`.
pub const TEXT_SEND_QUEUED_NO_KEYS: &str =
    "Message queued: waiting for the contact's keys. It will be sent automatically.";
/// `ui_texts.SEND_QUEUED_TERMINAL`.
pub const TEXT_SEND_QUEUED_TERMINAL: &str =
    "Contact is in a terminal state. Message queued; it will be sent after a manual action.";
/// `ui_texts.SEND_SENT`.
pub const TEXT_SEND_SENT: &str = "Sent.";
/// `ui_texts.SEND_NETWORK_FAILURE`.
pub const TEXT_SEND_NETWORK_FAILURE: &str = "No connection to the contact. Will retry later.";

// ------------------------------------------------------------------------------ store path

/// `default_store_path(environ)`: `<LOCALAPPDATA or ~>/Myrtana/keys.sqlite`; `get` reads the
/// environment. `~` is `USERPROFILE` on Windows, `HOME` elsewhere (Python `expanduser`).
pub fn default_store_path_from(get: impl Fn(&str) -> Option<OsString>) -> PathBuf {
    let non_empty = |k: &str| get(k).filter(|v| !v.is_empty());
    let home_var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    let base = non_empty("LOCALAPPDATA")
        .or_else(|| non_empty(home_var))
        .unwrap_or_else(|| OsString::from("~"));
    PathBuf::from(base).join("Myrtana").join("keys.sqlite")
}

/// `store_path(environ)`: `MYRTANA_STORE_PATH` if set and not empty, else the default path.
pub fn store_path_from(get: impl Fn(&str) -> Option<OsString>) -> PathBuf {
    match get(STORE_PATH_ENV).filter(|v| !v.is_empty()) {
        Some(p) => PathBuf::from(p),
        None => default_store_path_from(get),
    }
}

/// `store_path()` from the process environment, read at call time.
pub fn store_path() -> PathBuf {
    store_path_from(|k| std::env::var_os(k))
}

/// Task 234e: the name of the store file in the folder given by the `store_path` argument.
pub const STORE_FILE_NAME: &str = "keys.sqlite";
/// Task 234e: the optional argument of `open_node` / `create_node` (the folder of the store);
/// task 263: also of `restore_node`.
pub const STORE_PATH_ARG: &str = "store_path";

/// Task 234e: the store file `<folder>/keys.sqlite` of the folder chosen in the window. The
/// folder must be an absolute path (no `..`, no NUL, not a device namespace `\\.\`), and not an
/// existing non-folder. Any refusal — `STORAGE_ERROR` (the path goes into no error). The folder
/// is not created here: `create_node` creates it after the `STORE_EXISTS` check
/// (`ensure_store_dir`); `open_node` never creates it (a missing store is the node layer's code).
pub fn store_file_in(folder: &str) -> Result<PathBuf, CoreError> {
    let refuse = || err(CODE_STORAGE_ERROR);
    if folder.is_empty() || folder.contains('\0') {
        return Err(refuse());
    }
    let dir = Path::new(folder);
    if !dir.is_absolute() {
        return Err(refuse());
    }
    for c in dir.components() {
        match c {
            std::path::Component::ParentDir => return Err(refuse()),
            #[cfg(windows)]
            std::path::Component::Prefix(p)
                if matches!(p.kind(), std::path::Prefix::DeviceNS(_)) =>
            {
                return Err(refuse());
            }
            _ => {}
        }
    }
    if dir.exists() && !dir.is_dir() {
        return Err(refuse());
    }
    Ok(dir.join(STORE_FILE_NAME))
}

/// Task 234e: the optional `store_path` argument taken out of `args`. Absent — `None` (the
/// caller uses [`CoreState::store_path`]). Present: not the window role — `FORBIDDEN_ROLE`
/// (before any check of the value); not a string — `BAD_ARG`; the path — [`store_file_in`].
fn take_store_path(peer: Option<&Peer>, args: &mut Map) -> Result<Option<PathBuf>, CoreError> {
    let Some(value) = args.remove(STORE_PATH_ARG) else {
        return Ok(None);
    };
    if !peer_is_window(peer) {
        return Err(err(CODE_FORBIDDEN_ROLE));
    }
    let Json::Str(folder) = value else {
        return Err(bad_arg());
    };
    store_file_in(&folder).map(Some)
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// `_remove_created_files`: the store files that did not exist before the command. Errors are
/// swallowed.
fn remove_created_files(path: &Path, preexisting: &[PathBuf]) {
    for suffix in STORE_FILE_SUFFIXES {
        let name = with_suffix(path, suffix);
        if preexisting.contains(&name) {
            continue;
        }
        if name.exists() {
            let _ = std::fs::remove_file(&name);
        }
    }
}

/// `_ensure_store_dir`: the folder of the store is created if missing; failure — `STORAGE_ERROR`.
fn ensure_store_dir(path: &Path) -> Result<(), CoreError> {
    if let Some(folder) = path.parent().filter(|p| !p.as_os_str().is_empty())
        && !folder.is_dir()
    {
        std::fs::create_dir_all(folder).map_err(|_| err(CODE_STORAGE_ERROR))?;
    }
    Ok(())
}

// ------------------------------------------------------------------------------ network

/// The refusal of [`TorFactory::start`] (Python: any exception of `tor_factory` / `start()`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TorStartError;

impl fmt::Display for TorStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("tor start failed")
    }
}

impl std::error::Error for TorStartError {}

/// A started Tor of the node (`state.tor`); [`stop`](Self::stop) is `tor.stop()`.
pub trait TorHandle: Send {
    fn stop(&mut self);

    /// `listener.publish(state.tor)`: the onion service of the node (ADD_ONION, the virtual
    /// port 80 -> `127.0.0.1:<target_port>`). The default refuses (a Tor without an onion
    /// service, as the fake Tor of the tests): the publication counts as failed.
    fn publish(&mut self, _target_port: u16) -> Result<(), TorStartError> {
        Err(TorStartError)
    }

    /// The tor process is still there (`_tor_available`). The default: `true`.
    fn is_alive(&mut self) -> bool {
        true
    }
}

/// A started second Tor for sending (`state.socks`, `onion_transport.SocksTor`).
pub trait SocksHandle: Send {
    /// `socks.start()` gave this SOCKS port (`None` once stopped).
    fn port(&self) -> Option<u16>;

    /// `_socks_available`: the process is still there. The default: `true`.
    fn is_alive(&mut self) -> bool {
        true
    }

    fn stop(&mut self);
}

/// `state.tor_factory(onion_seed)` + `tor.start()`: the Tor of the open node; on a refusal the
/// factory stops what it started. The working one is
/// [`TorNodeFactory`](crate::tor_factory::TorNodeFactory).
pub trait TorFactory: Send + Sync {
    fn start(&self, onion_seed: &Key32) -> Result<Box<dyn TorHandle>, TorStartError>;

    /// `_socks_factory_for(state)` + `socks.start()`: `None` — the second Tor is not started
    /// (the default, as Python with a replaced `tor_factory` and no `socks_factory`); otherwise
    /// the started process or the refusal (the factory stops what it started).
    fn start_socks(&self) -> Option<Result<Box<dyn SocksHandle>, TorStartError>> {
        None
    }
}

// ------------------------------------------------------------------------------ state

/// The reply of `send` (`_send_result`): the status code and the msg_id of the queued message
/// (Python gives it as 32 hex; the text of the status is the window's).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendOutcome {
    pub status: &'static str,
    pub msg_id: MsgId,
}

/// `_now_ms()`: the system time, Unix, ms.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// `CoreState`: the node, the started network, the TOFU queue, the card imports, the clock and
/// the random source of one run of the core.
pub struct CoreState {
    node: Arc<NodeLayer>,
    stores: Arc<dyn StoreAccess>,
    tor_factory: Arc<dyn TorFactory>,
    /// The network of the open node (`state.tor`, `state.listener`, `state.outgoing`, ...).
    net: Arc<Mutex<Net>>,
    /// `state.link` (its own lock: `tofu_*` never wait for the network).
    link: Arc<Mutex<Option<Arc<LinkCtx>>>>,
    /// The IK seed of the open node, pinned in memory (task 240).
    pin: SeedPin,
    tofu: Arc<Mutex<TofuQueue>>,
    card_imports: Arc<Mutex<CardImports>>,
    /// `state.delivery` (task 240).
    delivery: Arc<Mutex<DeliveryCounters>>,
    /// `state.sender_factory` (task 240).
    sender: Arc<Mutex<Arc<dyn PacketSender>>>,
    /// `SEND_WAIT_S` of this state (task 240).
    send_wait: Mutex<Duration>,
    rng: SharedRandom,
    clock: Arc<Mutex<Clock>>,
    store_path: Mutex<Option<PathBuf>>,
    events: Arc<Mutex<Vec<IntegrityEvent>>>,
    journal: Journal,
    /// Task 242c: `_EMERGENCY_LOCK` (one wipe at a time) of this state.
    emergency: Mutex<()>,
    /// Task 242c: the `exit_fn` of `shutdown` (by default [`default_exit`]).
    exit_fn: Mutex<ExitFn>,
}

/// Task 240: the node's Tor exists and its process has not exited ([`TorHandle::is_alive`]).
/// The caller has already released the lock of the network state (as `net::tor_available`).
fn tor_alive(tor: Option<crate::net::SharedTor>) -> bool {
    tor.is_some_and(|t| lock(&t).is_alive())
}

impl fmt::Debug for CoreState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CoreState(node_open={}, tor={})",
            self.node_open(),
            self.tor_running()
        )
    }
}

impl CoreState {
    /// A state with the working store access ([`PasswordStores`]), the network `tor_factory`
    /// and the random source `rng` (the OS CSPRNG in production).
    pub fn new(tor_factory: Box<dyn TorFactory>, rng: Box<dyn EpochRandom + Send>) -> Self {
        Self::with_stores(Arc::new(PasswordStores), tor_factory, rng)
    }

    /// [`new`](Self::new) with the given store access.
    pub fn with_stores(
        stores: Arc<dyn StoreAccess>,
        tor_factory: Box<dyn TorFactory>,
        rng: Box<dyn EpochRandom + Send>,
    ) -> Self {
        Self::build(stores, Arc::from(tor_factory), Arc::new(Mutex::new(rng)))
    }

    /// The state of the product (task 239): the working store access ([`PasswordStores`]) and
    /// the working network ([`TorNodeFactory`]: tor of `MYRTANA_TOR_PATH` / `PATH`), both on
    /// the random source `rng` (the OS CSPRNG in production).
    pub fn with_default_tor(rng: Box<dyn EpochRandom + Send>) -> Self {
        Self::with_stores_and_default_tor(Arc::new(PasswordStores), rng)
    }

    /// [`with_default_tor`](Self::with_default_tor) with the given store access.
    pub fn with_stores_and_default_tor(
        stores: Arc<dyn StoreAccess>,
        rng: Box<dyn EpochRandom + Send>,
    ) -> Self {
        let rng: SharedRandom = Arc::new(Mutex::new(rng));
        let factory = TorNodeFactory::new(Arc::clone(&rng));
        Self::build(stores, Arc::new(factory), rng)
    }

    fn build(
        stores: Arc<dyn StoreAccess>,
        tor_factory: Arc<dyn TorFactory>,
        rng: SharedRandom,
    ) -> Self {
        Self {
            node: Arc::new(NodeLayer::new()),
            stores,
            tor_factory,
            net: Arc::new(Mutex::new(Net::default())),
            link: Arc::new(Mutex::new(None)),
            pin: Arc::new(Mutex::new(None)),
            tofu: Arc::new(Mutex::new(TofuQueue::new())),
            card_imports: Arc::new(Mutex::new(CardImports::new())),
            delivery: Arc::new(Mutex::new(DeliveryCounters::default())),
            sender: Arc::new(Mutex::new(Arc::new(OnionPacketSender))),
            send_wait: Mutex::new(SEND_WAIT),
            rng,
            clock: Arc::new(Mutex::new(Arc::new(now_ms))),
            store_path: Mutex::new(None),
            events: Arc::new(Mutex::new(Vec::new())),
            journal: Journal::new(),
            emergency: Mutex::new(()),
            exit_fn: Mutex::new(Arc::new(default_exit)),
        }
    }

    /// The shared pieces for the network threads.
    fn ctx(&self) -> Ctx {
        Ctx {
            node: Arc::clone(&self.node),
            tor_factory: Arc::clone(&self.tor_factory),
            net: Arc::clone(&self.net),
            link: Arc::clone(&self.link),
            pin: Arc::clone(&self.pin),
            tofu: Arc::clone(&self.tofu),
            card_imports: Arc::clone(&self.card_imports),
            delivery: Arc::clone(&self.delivery),
            sender: Arc::clone(&self.sender),
            rng: Arc::clone(&self.rng),
            clock: Arc::clone(&self.clock),
            events: Arc::clone(&self.events),
            journal: self.journal.clone(),
        }
    }

    /// `state.clock = ...`: the clock of the TTLs and of `system_time` (ms).
    pub fn set_clock(&self, clock: impl Fn() -> i64 + Send + Sync + 'static) {
        *lock(&self.clock) = Arc::new(clock);
    }

    /// `state.clock()`.
    pub fn clock(&self) -> i64 {
        let c = Arc::clone(&lock(&self.clock));
        c()
    }

    /// The journal of the core (the logger `myrtana.protocol`: `STORE_INTEGRITY_FAILED` and the
    /// other security event codes; no secrets, no paths).
    pub fn journal(&self) -> &Journal {
        &self.journal
    }

    /// The network of the open node: Tor, the listener (the address published), the second Tor,
    /// the timer, the failed publications in a row.
    pub fn net_status(&self) -> NetStatus {
        let (mut st, tor) = {
            let n = lock(&self.net);
            (n.status(), n.tor.clone())
        };
        // Task 240: the tor process has exited — `tor` is false (the handle stays; no restart).
        st.tor = tor_alive(tor);
        st
    }

    /// The SOCKS port of the second Tor (`state.socks_port`, for `OnionSender`); `None` — not
    /// started.
    pub fn socks_port(&self) -> Option<u16> {
        lock(&self.net).socks_port()
    }

    /// `_retry_publish(state)` (for `send` and the timer): `Err(TOR_START_FAILED)` — the third
    /// failure in a row, the node is closed.
    pub fn retry_publish(&self) -> Result<(), CoreError> {
        crate::net::retry_publish(&self.ctx())
    }

    // -------------------------------------------------- task 240: the messages

    /// `state.sender_factory = ...`: the sender of one attempt (tests supply their own; the
    /// working one is [`OnionPacketSender`] on the SOCKS port of the second Tor).
    pub fn set_sender(&self, sender: Arc<dyn PacketSender>) {
        *lock(&self.sender) = sender;
    }

    /// `SEND_WAIT_S` of this state (by default [`SEND_WAIT`], 30 s).
    pub fn set_send_wait(&self, wait: Duration) {
        *lock(&self.send_wait) = wait;
    }

    /// `_send(state, contact, text)` without the IPC wrapper: not open — `NODE_NOT_OPEN`; the
    /// publication retried (`TOR_START_FAILED` — the node closed); an empty text or one longer
    /// than `SEND_MAX_TEXT_BYTES` — `BAD_ARG`; not in the address book — `NOT_IN_CONTACTS`; then
    /// the status (`SENT`, `QUEUED_NO_KEYS`, `QUEUED_TERMINAL`, `NETWORK_FAILURE`) and the msg_id
    /// of the queued message.
    pub fn send(&self, contact: &[u8; 32], text: &str) -> Result<SendOutcome, CoreError> {
        require_open(self)?;
        self.retry_publish()?;
        if text.is_empty() {
            return Err(bad_arg());
        }
        self.send_checked(contact, text)
    }

    /// The rest of [`send`](Self::send) after its checks (task 244: the `send` command makes
    /// them in the Python order itself, then calls this).
    fn send_checked(&self, contact: &[u8; 32], text: &str) -> Result<SendOutcome, CoreError> {
        let payload = Zeroizing::new(text.as_bytes().to_vec());
        let wait = *lock(&self.send_wait);
        let (status, msg_id) = crate::net::send_payload(&self.ctx(), *contact, payload, wait)?;
        Ok(SendOutcome { status, msg_id })
    }

    /// `_delivery(state, contact)`: the rows of the queue of the contact and the delivery
    /// counters. Not open — `NODE_NOT_OPEN`; the store — `STORAGE_ERROR`.
    pub fn delivery(&self, contact: &[u8; 32]) -> Result<DeliveryCounts, CoreError> {
        require_open(self)?;
        let ik = *contact;
        let (queued, expired) = self
            .node
            .run(move |s: &mut NodeStores| queue_counts(&mut s.write, &ik))
            .map_err(node_err)?
            .map_err(|_| err(CODE_STORAGE_ERROR))?;
        let d = lock(&self.delivery);
        Ok(DeliveryCounts {
            queued,
            expired,
            delivered: d.delivered(contact),
            decrypted: d.decrypted(contact),
        })
    }

    /// `_queue_tick(state)`: one tick of the timer now (the passes run in their own threads; see
    /// [`wait_outgoing_idle`](Self::wait_outgoing_idle)).
    pub fn queue_tick(&self) {
        crate::net::queue_tick(&self.ctx(), None);
    }

    /// `_on_tor_back(state)`: "Tor is available again".
    pub fn on_tor_back(&self) {
        crate::net::tor_back(&self.ctx());
    }

    /// Waits until no queue pass and no automatic REQ_BUNDLE runs; `false` after `timeout`.
    pub fn wait_outgoing_idle(&self, timeout: Duration) -> bool {
        crate::net::wait_idle(&self.ctx(), timeout)
    }

    /// `_reply_in_node(store, out, contact, msg_id, reply, now)` in the node thread: the outcome
    /// code (`SENT`, `NETWORK_FAILURE`, `RESEND`, `SKIP`, `QUEUED_TERMINAL`, `QUEUED_NO_KEYS`).
    pub fn reply_in(
        &self,
        contact: &[u8; 32],
        msg_id: &MsgId,
        reply: Option<&[u8]>,
        now: i64,
    ) -> Result<&'static str, CoreError> {
        let (ik, mid, reply) = (*contact, *msg_id, reply.map(<[u8]>::to_vec));
        crate::net::with_node_out(&self.ctx(), move |st, s, ev| {
            st.on_reply(
                &mut s.write,
                &s.read,
                &CryptoVerifier,
                &ik,
                &mid,
                reply.as_deref(),
                now,
                ev,
            )
        })
    }

    /// `_req_reply_in_node(store, out, contact, reply, now)` in the node thread: `true` — the
    /// pool was refilled by RES_BUNDLE.
    pub fn req_in(
        &self,
        contact: &[u8; 32],
        reply: Option<&[u8]>,
        now: i64,
    ) -> Result<bool, CoreError> {
        let (ik, reply) = (*contact, reply.map(<[u8]>::to_vec));
        crate::net::with_node_out(&self.ctx(), move |st, s, ev| {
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
    }

    /// Read access to the in-memory outgoing state (`out.attempts`, `out.next_due`,
    /// `out.skipped`, `out.needs_keys`, `out.req_started`, `out.envelopes`, `out.retry`, `due`);
    /// `None` — no outgoing side (the node closed).
    pub fn with_outgoing<R>(&self, f: impl FnOnce(&CoreOutgoing) -> R) -> Option<R> {
        crate::net::read_out(&self.ctx(), f)
    }

    /// `_tor_available(state)`: the node's Tor and the listener exist, the tor process has not
    /// exited.
    pub fn tor_available(&self) -> bool {
        crate::net::tor_available(&self.ctx())
    }

    /// `_socks_available(state)`: the second Tor and its port exist, its process has not exited.
    pub fn socks_available(&self) -> bool {
        crate::net::socks_available(&self.ctx())
    }

    /// `_ensure_socks(state)`: available, or a start no more often than once per the window
    /// ([`socks_retry_window_ms`](Self::socks_retry_window_ms)).
    pub fn ensure_socks(&self) -> bool {
        crate::net::ensure_socks(&self.ctx())
    }

    /// The window of the repeated start of the second Tor (`SOCKS_RETRY_MS`, ms of
    /// `state.clock()`).
    pub fn socks_retry_window_ms(&self) -> i64 {
        crate::net::SOCKS_RETRY_MS
    }

    /// `state.socks_attempt_ms`: the clock of the last failed start of the second Tor (`None` —
    /// none since the last success). No new start before it + the window.
    pub fn socks_attempt_ms(&self) -> Option<i64> {
        lock(&self.net).socks_attempt_ms()
    }

    /// The configuration of the running listener (`OnionListener(...)` of `_try_publish`:
    /// 64 / 20 s / 60 s / 32 / 10 s by default); `None` — not published.
    pub fn listener_config(&self) -> Option<ListenerConfig> {
        lock(&self.net).listener_config()
    }

    /// The IK seed of the open node in memory: `None` — none (the node closed); `Some(true)` —
    /// pinned by the OS (`memlock.lock`), `Some(false)` — the OS refused (the node works).
    pub fn ik_seed_pinned(&self) -> Option<bool> {
        lock(&self.pin).as_ref().map(PinnedSeed::is_locked)
    }

    /// The store path of the commands instead of [`store_path()`] (`None`: the environment).
    pub fn set_store_path(&self, path: Option<PathBuf>) {
        *lock(&self.store_path) = path;
    }

    /// The store path of the next command.
    pub fn store_path(&self) -> PathBuf {
        lock(&self.store_path).clone().unwrap_or_else(store_path)
    }

    /// `node_open()`.
    pub fn node_open(&self) -> bool {
        self.node.is_open()
    }

    /// `state.tor is not None` and (task 240) its tor process has not exited.
    pub fn tor_running(&self) -> bool {
        let tor = lock(&self.net).tor.clone();
        tor_alive(tor)
    }

    /// Task 240: the literal `state.tor is not None` of Python — the Tor handle is present,
    /// whether or not its process is alive. Only for the "node already open" preconditions.
    fn tor_handle_present(&self) -> bool {
        lock(&self.net).tor.is_some()
    }

    /// The node layer (`state.node`), for the node-thread calls of the tests.
    pub fn node(&self) -> &NodeLayer {
        &self.node
    }

    /// The `STORE_INTEGRITY_FAILED` events of the commands and of the incoming packets since the
    /// last call; each is also written to the [`journal`](Self::journal) when it happens (Python:
    /// the log `myrtana.protocol`, WARNING, the code only).
    pub fn take_integrity_events(&self) -> Vec<IntegrityEvent> {
        std::mem::take(&mut *lock(&self.events))
    }

    /// The number of unfinished card imports (`repr(state.card_imports)`).
    pub fn card_imports_pending(&self) -> usize {
        lock(&self.card_imports).len()
    }

    /// The number of pending TOFU requests.
    pub fn tofu_len(&self) -> usize {
        lock(&self.tofu).len()
    }

    /// `state.tofu.request(ik_b, sn, packet)` (`tofu_enqueue` of the link): `true` — queued (or a
    /// duplicate by nonce_A). The expired requests have their slots closed.
    pub fn tofu_request(&self, ik_b: &[u8], sn: &str, packet: &[u8]) -> bool {
        let now = self.clock();
        let (ok, expired) = {
            let mut rng = lock(&self.rng);
            lock(&self.tofu).request(&mut **rng, ik_b, sn, Some(packet), Some(now))
        };
        self.close_expired(expired);
        ok
    }

    fn record(&self, events: Vec<IntegrityEvent>) {
        if events.is_empty() {
            return;
        }
        for e in &events {
            self.journal.event(e.code());
        }
        lock(&self.events).extend(events);
    }

    /// The integrity codes of the store openings (`KeyStore.open` logs them): journal only.
    fn journal_open_events(&self) {
        for code in self.node.take_open_events() {
            self.journal.event(code);
        }
    }

    fn fill(&self, buf: &mut [u8]) {
        crate::node::fill_random(&self.rng, buf);
    }

    /// The IK of the link: only the lock of the link (never the network state, task 240).
    fn link_ik(&self) -> Option<[u8; 32]> {
        if !self.node_open() {
            return None;
        }
        lock(&self.link).as_ref().map(|l| l.own_ik)
    }

    /// `CoreState._tofu_expired` for each packet: the `pending_requests` slot is closed in the
    /// node thread; no link or the node closed — nothing. Errors are swallowed.
    fn close_expired(&self, packets: Vec<Vec<u8>>) {
        if packets.is_empty() || self.link_ik().is_none() {
            return;
        }
        let _ = self.node.run(move |s: &mut NodeStores| {
            for p in packets {
                let _ = reject_res_contact(&mut s.write, &p);
            }
        });
    }

    /// `_close_node_quietly`: the node closed, then its pinned IK seed erased and unpinned
    /// (`KeyStore.close`).
    fn close_node_quietly(&self) {
        let _ = self.node.close();
        *lock(&self.pin) = None;
    }

    /// `CoreState.close()`: the TOFU requests (removed, no slot closed), the card imports, the
    /// timer of the outgoing side, the second Tor, the link, the listener, the node's Tor, the
    /// node (the reverse of [`open_node`]). Errors are swallowed.
    pub fn close(&self) {
        crate::net::close_all(&self.ctx());
    }

    /// Task 242c: the `exit_fn` of `shutdown` (`None`: [`default_exit`]); the tests give their
    /// own, as Python's `exit_fn`.
    pub fn set_exit_fn(&self, exit_fn: Option<ExitFn>) {
        *lock(&self.exit_fn) = exit_fn.unwrap_or_else(|| Arc::new(default_exit));
    }

    /// `emergency_wipe(state)` with the default timeouts ([`EMERGENCY_SECRETS_TIMEOUT`],
    /// [`EMERGENCY_NETWORK_TIMEOUT`]).
    pub fn emergency_wipe(&self) -> bool {
        self.emergency_wipe_with(EMERGENCY_SECRETS_TIMEOUT, EMERGENCY_NETWORK_TIMEOUT)
    }

    /// `emergency_wipe(state, secrets_timeout=, network_timeout=)`: phase 1 — the secrets in
    /// memory without the network ([`WIPE_STEPS`]: the TOFU requests, the card imports, the
    /// outgoing side, the link, the node with its pinned IK seed, the delivery counters); phase
    /// 2 — [`close`](Self::close) (the second Tor, the listener, the node's Tor; the repeated
    /// steps of phase 1 are safe). Each phase runs in its own thread, waited for no longer than
    /// its timeout. The store files are neither deleted nor changed. A repeat is safe. One wipe at
    /// a time: the wait for a running one is no longer than the sum of the timeouts (else
    /// `false`). The journal: [`EMERGENCY_STEP_FAILED_LOG`] per failed step (the code only), then
    /// [`EMERGENCY_WIPE_LOG`] if phase 1 finished. `true` — both phases in time and no step
    /// failed. Never panics.
    pub fn emergency_wipe_with(
        &self,
        secrets_timeout: Duration,
        network_timeout: Duration,
    ) -> bool {
        let Some(_guard) = self.emergency_lock(secrets_timeout + network_timeout) else {
            return false;
        };
        let failed: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let (cx, f) = (self.ctx(), Arc::clone(&failed));
        let secrets_ok = run_bounded(move || wipe_secrets(&cx, &f), secrets_timeout);
        let (cx, f) = (self.ctx(), Arc::clone(&failed));
        let network_ok = run_bounded(
            move || {
                let r = catch_unwind(AssertUnwindSafe(|| crate::net::close_all(&cx)));
                if r.is_err() {
                    lock(&f).push(WIPE_STEP_STATE_CLOSE);
                }
            },
            network_timeout,
        );
        let failed = lock(&failed).clone();
        for code in &failed {
            self.journal.write(core_record(step_failed_log(code)));
        }
        if secrets_ok {
            self.journal.write(core_record(EMERGENCY_WIPE_LOG));
        }
        secrets_ok && network_ok && failed.is_empty()
    }

    /// `_EMERGENCY_LOCK.acquire(timeout=...)`: the guard, or `None` after `timeout`.
    fn emergency_lock(&self, timeout: Duration) -> Option<std::sync::MutexGuard<'_, ()>> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.emergency.try_lock() {
                Ok(g) => return Some(g),
                Err(TryLockError::Poisoned(p)) => return Some(p.into_inner()),
                Err(TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------ emergency wipe

/// `EMERGENCY_WIPE_LOG`: the only record of a wipe (a constant, no value, path or name).
pub const EMERGENCY_WIPE_LOG: &str = "core: emergency wipe completed";
/// `EMERGENCY_STEP_FAILED_LOG` (`"core: emergency wipe step failed: %s"`) without the code.
pub const EMERGENCY_STEP_FAILED_LOG: &str = "core: emergency wipe step failed: ";
/// `SHUTDOWN_LOG`.
pub const SHUTDOWN_LOG: &str = "core: shutdown requested by the window; wipe done, exiting";
/// `EMERGENCY_SECRETS_TIMEOUT_S`: the wait for phase 1 (the secrets).
pub const EMERGENCY_SECRETS_TIMEOUT: Duration = Duration::from_secs(2);
/// `EMERGENCY_NETWORK_TIMEOUT_S`: the wait for phase 2 (Tor, the listener).
pub const EMERGENCY_NETWORK_TIMEOUT: Duration = Duration::from_secs(2);
/// `SHUTDOWN_EXIT_DELAY_S`: the reply `{}` is written before the exit.
pub const SHUTDOWN_EXIT_DELAY: Duration = Duration::from_millis(300);
/// `EXIT_OK`.
pub const EXIT_OK: i32 = 0;
/// The logger of the core's own records (Python prints them to stderr; level INFO).
pub const LOGGER_CORE: &str = "myrtana.core";
/// The level of [`LOGGER_CORE`] records.
pub const LEVEL_INFO: &str = "INFO";
/// The window-only commands of the emergency wipe (`core_entry.py:2434-2438`); their table is
/// [`emergency_handlers`], joined by [`dispatcher`]; since task 242d only `emergency_wipe` is
/// registered there (`shutdown` is not reachable through the channel).
pub const EMERGENCY_COMMANDS: [&str; 2] = ["emergency_wipe", "shutdown"];

/// The codes of the wipe steps (`WIPE_STEP_*`).
pub const WIPE_STEP_TOFU: &str = "TOFU_QUEUE";
pub const WIPE_STEP_CARD_IMPORTS: &str = "CARD_IMPORTS";
pub const WIPE_STEP_OUTGOING: &str = "OUTGOING";
pub const WIPE_STEP_LINK: &str = "LINK_SECRETS";
pub const WIPE_STEP_NODE: &str = "NODE_CLOSE";
pub const WIPE_STEP_DELIVERY: &str = "DELIVERY_COUNTERS";
pub const WIPE_STEP_STATE_CLOSE: &str = "STATE_CLOSE";
/// The steps of phase 1, in the order of `_wipe_secrets`.
pub const WIPE_STEPS: [&str; 6] = [
    WIPE_STEP_TOFU,
    WIPE_STEP_CARD_IMPORTS,
    WIPE_STEP_OUTGOING,
    WIPE_STEP_LINK,
    WIPE_STEP_NODE,
    WIPE_STEP_DELIVERY,
];

/// The `exit_fn` of `shutdown`.
pub type ExitFn = Arc<dyn Fn(i32) + Send + Sync>;

/// `os._exit(code)` after `_flush_std()`.
pub fn default_exit(code: i32) {
    flush_std();
    std::process::exit(code);
}

/// `_flush_std()`: errors ignored.
fn flush_std() {
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
}

fn core_record(message: &'static str) -> JournalRecord {
    JournalRecord {
        logger: LOGGER_CORE,
        level: LEVEL_INFO,
        message,
    }
}

/// `EMERGENCY_STEP_FAILED_LOG % code` (constant texts: the journal keeps `&'static str` only).
fn step_failed_log(code: &str) -> &'static str {
    match code {
        WIPE_STEP_TOFU => "core: emergency wipe step failed: TOFU_QUEUE",
        WIPE_STEP_CARD_IMPORTS => "core: emergency wipe step failed: CARD_IMPORTS",
        WIPE_STEP_OUTGOING => "core: emergency wipe step failed: OUTGOING",
        WIPE_STEP_LINK => "core: emergency wipe step failed: LINK_SECRETS",
        WIPE_STEP_NODE => "core: emergency wipe step failed: NODE_CLOSE",
        WIPE_STEP_DELIVERY => "core: emergency wipe step failed: DELIVERY_COUNTERS",
        _ => "core: emergency wipe step failed: STATE_CLOSE",
    }
}

/// `_wipe_secrets(state)`: each step separately (a panic or an error does not stop the next);
/// the codes of the failed steps go to `failed`.
fn wipe_secrets(cx: &Ctx, failed: &Mutex<Vec<&'static str>>) {
    for code in WIPE_STEPS {
        let ok = catch_unwind(AssertUnwindSafe(|| match code {
            WIPE_STEP_TOFU => {
                lock(&cx.tofu).cancel_all();
                true
            }
            WIPE_STEP_CARD_IMPORTS => {
                lock(&cx.card_imports).clear();
                true
            }
            WIPE_STEP_OUTGOING => {
                crate::net::close_outgoing(cx);
                true
            }
            WIPE_STEP_LINK => {
                *lock(&cx.link) = None;
                true
            }
            WIPE_STEP_NODE => {
                let closed = cx.node.close().is_ok();
                *lock(&cx.pin) = None;
                closed
            }
            _ => {
                lock(&cx.delivery).clear();
                true
            }
        }))
        .unwrap_or(false);
        if !ok {
            lock(failed).push(code);
        }
    }
}

/// `_run_bounded(fn, timeout)`: `f` in its own thread, waited for no longer than `timeout`;
/// `true` — it finished in time (a panic of `f` is swallowed). If the thread cannot be started,
/// `f` runs in the calling thread (the secrets are erased in any case).
fn run_bounded(f: impl FnOnce() + Send + 'static, timeout: Duration) -> bool {
    let cell = Arc::new(Mutex::new(Some(f)));
    let (tx, rx) = mpsc::channel();
    let in_thread = Arc::clone(&cell);
    let spawned = std::thread::Builder::new()
        .name("core-emergency-wipe".into())
        .spawn(move || {
            let f = lock(&in_thread).take();
            if let Some(f) = f {
                let _ = catch_unwind(AssertUnwindSafe(f));
            }
            let _ = tx.send(());
        });
    if spawned.is_err() {
        let f = lock(&cell).take();
        if let Some(f) = f {
            let _ = catch_unwind(AssertUnwindSafe(f));
        }
        return true;
    }
    rx.recv_timeout(timeout).is_ok()
}

/// `_emergency_wipe_cmd(state)`: the node is not open (a repeat after the wipe included) —
/// `NODE_NOT_OPEN`; else [`CoreState::emergency_wipe`] and the reply `{}`. The core keeps
/// running. The store files stay as they are.
pub fn emergency_wipe(state: &CoreState) -> Result<Map, CoreError> {
    require_open(state)?;
    state.emergency_wipe();
    Ok(Map::new())
}

/// `_shutdown_cmd(state, exit_fn=, delay=)`: [`CoreState::emergency_wipe`] (also when no node
/// is open; never `NODE_NOT_OPEN`), the [`SHUTDOWN_LOG`] record, then the `exit_fn`
/// ([`CoreState::set_exit_fn`]) with [`EXIT_OK`] from its own thread after `delay`, so that
/// the reply `{}` is written first. The thread not started — `INTERNAL` (Python's exception).
pub fn shutdown(state: &CoreState, delay: Duration) -> Result<Map, CoreError> {
    state.emergency_wipe();
    state.journal.write(core_record(SHUTDOWN_LOG));
    let exit_fn = Arc::clone(&lock(&state.exit_fn));
    std::thread::Builder::new()
        .name("core-shutdown".into())
        .spawn(move || {
            std::thread::sleep(delay);
            flush_std();
            exit_fn(EXIT_OK);
        })
        .map_err(|_| err(CODE_INTERNAL))?;
    Ok(Map::new())
}

impl Drop for CoreState {
    fn drop(&mut self) {
        self.close();
    }
}

// ------------------------------------------------------------------------------ helpers

fn err(code: &str) -> CoreError {
    CoreError::new(code)
}

fn bad_arg() -> CoreError {
    err(CODE_BAD_ARG)
}

fn node_err(code: NodeErrorCode) -> CoreError {
    err(code.as_str())
}

fn require_open(state: &CoreState) -> Result<(), CoreError> {
    if state.node_open() {
        Ok(())
    } else {
        Err(err(CODE_NODE_NOT_OPEN))
    }
}

/// The keyword arguments of a Python handler: exactly `names` (a missing or an extra key —
/// `BAD_ARG`, Python's `TypeError`), in this order.
fn take_args<const N: usize>(mut args: Map, names: [&str; N]) -> Result<[Json; N], CoreError> {
    if args.len() != N {
        return Err(bad_arg());
    }
    let mut out: [Json; N] = std::array::from_fn(|_| Json::Null);
    for (slot, name) in out.iter_mut().zip(names) {
        match args.remove(name) {
            Some(v) => *slot = v,
            None => {
                // Task 283 (SEC-01): the arguments already taken (the password, the mnemonic)
                // are wiped; the rest of `args` is wiped by `Map` on drop.
                for v in &mut out {
                    zeroize::Zeroize::zeroize(v);
                }
                return Err(bad_arg());
            }
        }
    }
    Ok(out)
}

/// A string argument moved into `Zeroizing` (the password, the mnemonic). Task 283: the string
/// is moved, not copied (its buffer, reserved once by the parser, is the one wiped); a refused
/// value (for example an array of strings) is wiped.
fn secret_str(v: Json) -> Option<Zeroizing<String>> {
    match v {
        Json::Str(s) => Some(Zeroizing::new(s)),
        mut other => {
            zeroize::Zeroize::zeroize(&mut other);
            None
        }
    }
}

fn contact_code(e: &ContactError) -> CoreError {
    match e {
        ContactError::Store(_) => err(CODE_STORAGE_ERROR),
        _ => err(CODE_INTERNAL),
    }
}

// ------------------------------------------------------------------------------ 8.1

/// `_open_node(state, password, path)`: the node open — `NODE_ALREADY_OPEN`; the codes of the
/// node layer (`NO_STORE_FILE`, `WRONG_PASSWORD`, `BAD_PASSWORD`, `STORAGE_ERROR`); no node
/// seeds — `NODE_NEEDS_MNEMONIC`; the refusal of the network — `TOR_START_FAILED`. Every refusal
/// after the opening closes the node. The reply `{}`.
pub fn open_node(
    state: &CoreState,
    password: Zeroizing<String>,
    path: &Path,
) -> Result<Map, CoreError> {
    if state.node_open() || state.tor_handle_present() {
        return Err(err(CODE_NODE_ALREADY_OPEN));
    }
    let opened = state.node.open(
        path,
        password,
        Arc::clone(&state.stores),
        Arc::clone(&state.rng),
    );
    state.journal_open_events();
    opened.map_err(node_err)?;

    // Task 287 (F3 of the second audit): one collection pass right after the opening with the
    // clock of the core (the expired USED/DEPRECATED prekeys are deleted; the timer repeats it
    // every `STORE_COLLECT_INTERVAL`). A failure is journaled; the opening goes on.
    let _ = crate::net::collect_store(&state.ctx());

    // `_take_onion_seed` and the IK of the link: the public IK, the onion seed and the IK seed
    // pinned in memory (task 240: `memlock.lock`; built in the node thread, only the heap
    // pointer moves out).
    let taken = state.node.run(|s: &mut NodeStores| {
        s.read.node_seeds().map(|seeds| {
            seeds.map(|(ik_seed, onion_seed)| {
                let own_ik = public_from_seed(&ik_seed);
                (own_ik, onion_seed, PinnedSeed::new(ik_seed))
            })
        })
    });
    let (own_ik, onion_seed) = match taken {
        Ok(Ok(Some((own_ik, onion_seed, pin)))) => {
            *lock(&state.pin) = Some(pin);
            (own_ik, onion_seed)
        }
        Ok(Ok(None)) => {
            state.close_node_quietly();
            return Err(err(CODE_NODE_NEEDS_MNEMONIC));
        }
        Ok(Err(_)) => {
            state.close_node_quietly();
            return Err(err(CODE_STORAGE_ERROR));
        }
        Err(code) => {
            state.close_node_quietly();
            return Err(node_err(code));
        }
    };

    // N1: the link of the incoming packets (its state lives in memory, used in the node thread).
    let link = Arc::new(LinkCtx::new(own_ik));

    // One Tor process per node; then the timer, the second Tor, the listener and the publication.
    let started = state.tor_factory.start(&onion_seed);
    drop(onion_seed);
    match started {
        Ok(tor) => {
            crate::net::bring_up(&state.ctx(), tor, link);
            Ok(Map::new())
        }
        Err(TorStartError) => {
            drop(link);
            state.close_node_quietly();
            Err(err(CODE_TOR_START_FAILED))
        }
    }
}

/// The common preconditions of `create_node` / `restore_node` after the password policy: the
/// node closed, no store, the folder created. Returns the store files that existed before.
fn prepare_new_store(state: &CoreState, path: &Path) -> Result<Vec<PathBuf>, CoreError> {
    if state.node_open() || state.tor_handle_present() {
        return Err(err(CODE_NODE_ALREADY_OPEN));
    }
    if path.exists() {
        return Err(err(CODE_STORE_EXISTS));
    }
    let preexisting: Vec<PathBuf> = STORE_FILE_SUFFIXES
        .iter()
        .map(|s| with_suffix(path, s))
        .filter(|p| p.exists())
        .collect();
    ensure_store_dir(path)?;
    Ok(preexisting)
}

/// `_store_from_mnemonic_and_open`: seeds from the mnemonic -> a new store -> [`open_node`]. A
/// failure of the derivation — `INTERNAL`; of the creation — `STORAGE_ERROR` (the created files
/// removed); of the opening — its code (the node closed, the created files removed).
fn store_from_mnemonic_and_open(
    state: &CoreState,
    password: &Zeroizing<String>,
    path: &Path,
    words: &str,
    preexisting: &[PathBuf],
) -> Result<(), CoreError> {
    let seeds = mnemonic_to_entropy(words)
        .and_then(|_entropy| mnemonic_to_master_seed(words, ""))
        .and_then(|master| derive_seeds(master.expose_secret()))
        .map_err(|_| err(CODE_INTERNAL))?;
    let mut salt = [0u8; myrtana_crypto::argon2id::SALT_LEN];
    let mut nonce = [0u8; myrtana_crypto::aead::NONCE_LEN];
    state.fill(&mut salt);
    state.fill(&mut nonce);
    let created = state.stores.create(
        path,
        password,
        &seeds.ik_seed,
        &seeds.onion_seed,
        &salt,
        &nonce,
    );
    drop(seeds);
    if created.is_err() {
        remove_created_files(path, preexisting);
        return Err(err(CODE_STORAGE_ERROR));
    }
    if let Err(e) = open_node(state, Zeroizing::new(password.to_string()), path) {
        if state.node_open() {
            state.close_node_quietly();
        }
        remove_created_files(path, preexisting);
        return Err(e);
    }
    Ok(())
}

/// `_create_node(state, password, path)`: the password policy — `PASSWORD_POLICY`; the node
/// open — `NODE_ALREADY_OPEN`; the store exists — `STORE_EXISTS`; then a new 12-word mnemonic,
/// the store, the opening as `open_node`. The reply `{"mnemonic", "warning"}` (the mnemonic only
/// here, nowhere stored).
pub fn create_node(
    state: &CoreState,
    password: Zeroizing<String>,
    path: &Path,
) -> Result<Map, CoreError> {
    check_password(&password).map_err(|_| err(CODE_PASSWORD_POLICY))?;
    let preexisting = prepare_new_store(state, path)?;
    let words = generate_mnemonic_with(MNEMONIC_WORDS, |b| state.fill(b))
        .map_err(|_| err(CODE_INTERNAL))?;
    store_from_mnemonic_and_open(state, &password, path, &words, &preexisting)?;
    let mut out = Map::new();
    out.insert("mnemonic", Json::from(words.as_str()));
    out.insert("warning", Json::from(MNEMONIC_WARNING));
    Ok(out)
}

/// `_canonical_mnemonic`: NFKD, lower case, split by the Python whitespace, exactly 12 words,
/// joined by single spaces, then the bip39 check (words and checksum). Any refusal —
/// `BAD_MNEMONIC`.
pub fn canonical_mnemonic(mnemonic: &str) -> Result<Zeroizing<String>, CoreError> {
    let nfkd: Zeroizing<String> = Zeroizing::new(mnemonic.nfkd().collect());
    let lower = Zeroizing::new(nfkd.to_lowercase());
    let words: Vec<&str> = lower.split(is_space).filter(|w| !w.is_empty()).collect();
    if words.len() != MNEMONIC_WORDS {
        return Err(err(CODE_BAD_MNEMONIC));
    }
    let canon = Zeroizing::new(words.join(" "));
    drop(words);
    mnemonic_to_entropy(&canon).map_err(|_| err(CODE_BAD_MNEMONIC))?;
    Ok(canon)
}

/// `_restore_node(state, password, mnemonic, path)`: the mnemonic — `BAD_MNEMONIC`; the
/// password policy — `PASSWORD_POLICY`; then as `create_node` (`NODE_ALREADY_OPEN`,
/// `STORE_EXISTS`, the store, the opening). The reply `{}`: the mnemonic is not returned.
pub fn restore_node(
    state: &CoreState,
    password: Zeroizing<String>,
    mnemonic: Zeroizing<String>,
    path: &Path,
) -> Result<Map, CoreError> {
    let words = canonical_mnemonic(&mnemonic)?;
    drop(mnemonic);
    check_password(&password).map_err(|_| err(CODE_PASSWORD_POLICY))?;
    let preexisting = prepare_new_store(state, path)?;
    store_from_mnemonic_and_open(state, &password, path, &words, &preexisting)?;
    // задача 296: признак «восстановлено из мнемоники» — разовая выдача ключей контактам без кулдауна
    state
        .node
        .run(|s: &mut NodeStores| {
            with_write_transaction(&mut s.write, |tx| tx.restored_flag_set(true))
        })
        .map_err(node_err)?
        .map_err(|_| err(CODE_STORAGE_ERROR))?;
    Ok(Map::new())
}

/// `_close_node(state)`: not open — `NODE_NOT_OPEN`; else `CoreState.close()`. The reply `{}`.
pub fn close_node(state: &CoreState) -> Result<Map, CoreError> {
    if !state.node_open() {
        return Err(err(CODE_NODE_NOT_OPEN));
    }
    state.close();
    Ok(Map::new())
}

// ------------------------------------------------------------------------------ 8.2

/// `_own_card(state)`: `{"card": text}`. Not open — `NODE_NOT_OPEN`; no seeds —
/// `NODE_NEEDS_MNEMONIC`; the store — `STORAGE_ERROR`.
pub fn own_card(state: &CoreState) -> Result<Map, CoreError> {
    require_open(state)?;
    let text = state
        .node
        .run(|s: &mut NodeStores| myrtana_proto::node_layer::own_card(&s.read))
        .map_err(node_err)?
        .map_err(|_| err(CODE_STORAGE_ERROR))?
        .ok_or_else(|| err(CODE_NODE_NEEDS_MNEMONIC))?;
    let mut out = Map::new();
    out.insert("card", Json::from(text));
    Ok(out)
}

/// Task 305: the contact with this IK is hidden by «Remove» and its stored address is `onion`
/// (the same card). Such a contact is added again through the usual steps.
fn hidden_same_card(read: &ReadOnlyStore, ik: &[u8; 32], onion: &str) -> Result<bool, StoreError> {
    if !read.contact_hidden(ik)? {
        return Ok(false);
    }
    Ok(read
        .address_book_get_by_onion(onion)?
        .is_some_and(|c| c.ik == *ik))
}

/// `_card_import_prepare(state, card)`: not open — `NODE_NOT_OPEN`; not a string or the card
/// does not parse (`contact card: invalid format` / `contact card: invalid identity key` of
/// `card.py`) — `BAD_ARG`; `NODE_NEEDS_MNEMONIC`, `OWN_CARD`, `PIN_MISMATCH`,
/// `CONTACT_EXISTS`, `STORAGE_ERROR`; 8 imports pending — `QUEUE_FULL`. The reply
/// `{"token", "safety_number"}`; nothing is written.
pub fn card_import_prepare(state: &CoreState, card: &Json) -> Result<Map, CoreError> {
    require_open(state)?;
    let Json::Str(text) = card else {
        return Err(bad_arg());
    };
    let (onion, ik_pub) = parse_card_for_import(text).map_err(|c| err(c.as_str()))?;
    let onion_in = onion.clone();
    let onion_for_flag = onion.clone();
    let (result, events) = state
        .node
        .run(move |s: &mut NodeStores| {
            let mut events = Vec::new();
            // Task 305: a contact hidden by «Remove» and added again with the same card goes on to
            // the safety number as a new contact (the name is given again, the keys are kept).
            let r = match hidden_same_card(&s.read, &ik_pub, &onion_in) {
                Err(e) => Err(e),
                Ok(true) => match s.read.node_seeds() {
                    Ok(Some((ik_seed, _onion_seed))) => {
                        let ik_node = public_from_seed(&ik_seed);
                        Ok(Ok(ik_node))
                    }
                    Ok(None) => Ok(Err(CardImportCode::NodeNeedsMnemonic)),
                    Err(e) => Err(e),
                },
                Ok(false) => card_prepare(&s.read, &onion_in, &ik_pub, &mut events),
            };
            (r, events)
        })
        .map_err(node_err)?;
    state.record(events);
    let ik_node = result
        .map_err(|_| err(CODE_STORAGE_ERROR))?
        .map_err(|c| err(c.as_str()))?;
    let digits = safety_number_digits(&ik_node, &ik_pub).map_err(|_| bad_arg())?;
    let shown = format_for_display(&digits).map_err(|_| bad_arg())?;
    let now = state.clock();
    let token = {
        let mut imports = lock(&state.card_imports);
        imports.add(ik_pub, onion, now, Some(now), |b| state.fill(b))?
    };
    // Task 305: the window says that the contact was removed before (the status line).
    let was_removed = state
        .node
        .run(move |s: &mut NodeStores| hidden_same_card(&s.read, &ik_pub, &onion_for_flag))
        .map_err(node_err)?
        .unwrap_or(false);
    let mut out = Map::new();
    out.insert("token", Json::from(token));
    out.insert("safety_number", Json::from(shown));
    if was_removed {
        out.insert("was_removed", Json::Bool(true));
    }
    Ok(out)
}

/// `_card_import_confirm(state, token, display_name)`: not open — `NODE_NOT_OPEN` (the token
/// stays); the token not a string or unknown — `BAD_ARG`, expired — `TOKEN_EXPIRED`; the name
/// not a string — `BAD_ARG` (the token is gone); an empty or whitespace name — the onion address;
/// then the conflicts again and the write. The reply `{"added": true}`.
pub fn card_import_confirm(
    state: &CoreState,
    token: &Json,
    display_name: &Json,
) -> Result<Map, CoreError> {
    require_open(state)?;
    let Json::Str(token) = token else {
        return Err(bad_arg());
    };
    let now = state.clock();
    let item = lock(&state.card_imports).take(token, Some(now))?;
    let Json::Str(name) = display_name else {
        return Err(bad_arg());
    };
    let name = if name.trim_matches(is_space).is_empty() {
        item.onion.clone()
    } else {
        name.clone()
    };
    let added_at = state.clock();
    let (result, events) = state
        .node
        .run(move |s: &mut NodeStores| {
            let mut events = Vec::new();
            let r = with_write_transaction(&mut s.write, |tx| {
                // Task 305: a hidden contact of the same card is shown again with the new name.
                let hidden = tx.contact_hidden(&item.ik)?
                    && tx
                        .address_book_get_by_onion(&item.onion)?
                        .is_some_and(|c| c.ik == item.ik);
                if hidden {
                    tx.contact_hidden_set(&item.ik, false)?;
                    tx.address_book_rename(&item.ik, &name)?;
                    return Ok(None);
                }
                card_add(tx, &item.onion, &item.ik, &name, added_at, &mut events)
            });
            (r, events)
        })
        .map_err(node_err)?;
    state.record(events);
    if let Some(code) = result.map_err(|_| err(CODE_STORAGE_ERROR))? {
        return Err(err(code.as_str()));
    }
    let mut out = Map::new();
    out.insert("added", Json::Bool(true));
    Ok(out)
}

/// `_contacts_list(state)`: `{"contacts": [{"ik": 64 hex, "name", "added_at_ms"}, ...]}` by
/// `added_at_ms`, then by IK; no onion address. Not open — `NODE_NOT_OPEN`; the book cannot be
/// read — `STORAGE_ERROR`. The skipped rows are recorded as events.
pub fn contacts_list(state: &CoreState) -> Result<Map, CoreError> {
    require_open(state)?;
    let list = state
        .node
        .run(|s: &mut NodeStores| {
            s.read.address_book_list().map(|l| {
                // Task 305: hidden contacts are not in the list.
                let rows: Vec<([u8; 32], String, i64)> = l
                    .items
                    .into_iter()
                    .filter(|c| !s.read.contact_hidden(&c.ik).unwrap_or(false))
                    .map(|c| (c.ik, c.display_name, c.added_at_ms))
                    .collect();
                (rows, l.events)
            })
        })
        .map_err(node_err)?;
    let (mut rows, events) = match list {
        Ok(v) => v,
        Err(e) => {
            state.record(e.events().to_vec());
            return Err(err(CODE_STORAGE_ERROR));
        }
    };
    state.record(events);
    rows.sort_by_key(|r| (r.2, r.0));
    let contacts = rows
        .into_iter()
        .map(|(ik, name, added)| {
            let mut m = Map::new();
            m.insert("ik", Json::from(hex(&ik)));
            m.insert("name", Json::from(name));
            m.insert("added_at_ms", Json::Int(added));
            Json::Obj(m)
        })
        .collect();
    let mut out = Map::new();
    out.insert("contacts", Json::Arr(contacts));
    Ok(out)
}

/// `state.tofu.pending()`: `{"request": null}` or `{"request": {"id", "safety_number",
/// "fingerprint"}}` (the first of the FIFO). The node need not be open (the queue is empty then).
pub fn tofu_pending(state: &CoreState) -> Result<Map, CoreError> {
    let now = state.clock();
    let (first, expired) = lock(&state.tofu).pending(Some(now));
    state.close_expired(expired);
    let request = match first {
        None => Json::Null,
        Some(r) => {
            let mut m = Map::new();
            m.insert("id", Json::from(r.id));
            m.insert("safety_number", Json::from(r.safety_number));
            m.insert("fingerprint", Json::from(r.fingerprint));
            Json::Obj(m)
        }
    };
    let mut out = Map::new();
    out.insert("request", request);
    Ok(out)
}

/// `_tofu_answer(state, id, accept)`: `accept` not a bool or `id` not a string — `BAD_ARG`; the
/// request is taken from the queue (unknown, answered or expired — `BAD_ARG`); no link —
/// `{"accepted": false}`; `accept = false` — the slot closed, `{"accepted": false}`;
/// `accept = true` — the full RES_CONTACT check again with the confirmation only for the shown
/// IK_B, `{"accepted": ACCEPT}`.
pub fn tofu_answer(state: &CoreState, id: &Json, accept: &Json) -> Result<Map, CoreError> {
    let (Json::Bool(accept), Json::Str(id)) = (accept, id) else {
        return Err(bad_arg());
    };
    let accept = *accept;
    let now = state.clock();
    let (taken, expired) = lock(&state.tofu).take(id, Some(now));
    state.close_expired(expired);
    let (ik_b, packet) = taken.map_err(|_| bad_arg())?;
    let reply = |accepted: bool| {
        let mut out = Map::new();
        out.insert("accepted", Json::Bool(accepted));
        out
    };
    let Some(own_ik) = state.link_ik() else {
        return Ok(reply(false));
    };
    if !accept {
        state
            .node
            .run(move |s: &mut NodeStores| reject_res_contact(&mut s.write, &packet))
            .map_err(node_err)?
            .map_err(|e| contact_code(&e))?;
        return Ok(reply(false));
    }
    let system_time = u64::try_from(state.clock()).map_err(|_| err(CODE_INTERNAL))?;
    let decision = state
        .node
        .run(move |s: &mut NodeStores| {
            confirm_res_contact(
                &mut s.write,
                &s.read,
                &CryptoVerifier,
                &own_ik,
                &packet,
                &ik_b,
                system_time,
            )
            .map(|d| d.is_some_and(|d| d.accepted()))
        })
        .map_err(node_err)?
        .map_err(|e| contact_code(&e))?;
    Ok(reply(decision))
}

// ------------------------------------------------------------------------------ contacts file

/// `_export_contacts(state, password, path)` (task 242b): not open — `NODE_NOT_OPEN`; the
/// password not a string — `BAD_ARG`; the path ([`contacts_file::contacts_path`]) — `BAD_ARG`;
/// the password policy — `PASSWORD_POLICY`; the book (a damaged row, the state MAC) —
/// `STORAGE_ERROR`; then the file written atomically (`FILE_EXISTS`, `FILE_ERROR`). The reply
/// `{}`. The password, the path and the content go into no reply and no error.
pub fn export_contacts(state: &CoreState, password: Json, path: &Json) -> Result<Map, CoreError> {
    require_open(state)?;
    let password = secret_str(password).ok_or_else(bad_arg)?;
    let Json::Str(path) = path else {
        return Err(bad_arg());
    };
    let full = contacts_file::contacts_path(path)?;
    check_password(&password).map_err(|_| err(CODE_PASSWORD_POLICY))?;
    let (list, events) = state
        .node
        .run(|s: &mut NodeStores| contacts_file::list_for_export(&s.read))
        .map_err(node_err)?;
    state.record(events);
    let contacts = list?;
    let data = contacts_file::encode_contacts_file(&password, &contacts, |b| state.fill(b))?;
    drop(password);
    drop(contacts);
    contacts_file::write_atomic(&full, &data, |b| state.fill(b))?;
    Ok(Map::new())
}

/// `_import_contacts(state, password, path)` (task 242b): not open — `NODE_NOT_OPEN`; the
/// password not a string or the path — `BAD_ARG`; the file read (`FILE_ERROR`; over 1 MiB —
/// `BAD_FILE`) and fully checked before any write (DIGEST, the header, CHECK, the AEAD tag, the
/// records: `BAD_FILE` / `BAD_PASSWORD`); then one transaction into an empty book
/// (`CONTACT_EXISTS`: nothing written). The reply `{"added": N}`.
pub fn import_contacts(state: &CoreState, password: Json, path: &Json) -> Result<Map, CoreError> {
    require_open(state)?;
    let password = secret_str(password).ok_or_else(bad_arg)?;
    let Json::Str(path) = path else {
        return Err(bad_arg());
    };
    let full = contacts_file::contacts_path(path)?;
    let data = contacts_file::read_limited(&full)?;
    let contacts = contacts_file::decode_contacts_file(&password, &data)?;
    drop(password);
    drop(data);
    let now = state.clock();
    let added = state
        .node
        .run(move |s: &mut NodeStores| contacts_file::add_imported(&mut s.write, &contacts, now))
        .map_err(node_err)??;
    let mut out = Map::new();
    out.insert(
        "added",
        Json::Int(i64::try_from(added).map_err(|_| err(CODE_INTERNAL))?),
    );
    Ok(out)
}

// ------------------------------------------------------------------------------ messages (244)

/// The keyword arguments of a Python handler with defaults: each of `names` may be absent
/// (`None`); any other key — `BAD_ARG` (Python's `TypeError`, before the body).
fn take_kwargs<const N: usize>(
    mut args: Map,
    names: [&str; N],
) -> Result<[Option<Json>; N], CoreError> {
    let mut out: [Option<Json>; N] = std::array::from_fn(|_| None);
    for (slot, name) in out.iter_mut().zip(names) {
        *slot = args.remove(name);
    }
    if !args.is_empty() {
        return Err(bad_arg());
    }
    Ok(out)
}

/// `_ik` / `_msg_id_arg`: a string of exactly `2 * N` ASCII hex digits (either case), else
/// `BAD_ARG`. The value goes into no error.
fn hex_arg<const N: usize>(v: Option<&Json>) -> Result<[u8; N], CoreError> {
    let Some(Json::Str(text)) = v else {
        return Err(bad_arg());
    };
    let digits = text.as_bytes();
    if digits.len() != 2 * N {
        return Err(bad_arg());
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    let (pairs, _) = digits.as_chunks::<2>();
    for (byte, &[a, b]) in out.iter_mut().zip(pairs) {
        let (Some(hi), Some(lo)) = (nibble(a), nibble(b)) else {
            return Err(bad_arg());
        };
        *byte = (hi << 4) | lo;
    }
    Ok(out)
}

/// `ui_texts.send_result_text(code)`: the text of a status of `send`; an unknown status —
/// `INTERNAL` (Python's `ValueError` outside the IPC codes).
fn send_result_text(code: &str) -> Result<&'static str, CoreError> {
    match code {
        "QUEUED_NO_KEYS" => Ok(TEXT_SEND_QUEUED_NO_KEYS),
        "QUEUED_TERMINAL" => Ok(TEXT_SEND_QUEUED_TERMINAL),
        "SENT" => Ok(TEXT_SEND_SENT),
        "NETWORK_FAILURE" => Ok(TEXT_SEND_NETWORK_FAILURE),
        _ => Err(err(CODE_INTERNAL)),
    }
}

fn count_json(n: u64) -> Result<Json, CoreError> {
    i64::try_from(n)
        .map(Json::Int)
        .map_err(|_| err(CODE_INTERNAL))
}

/// `_send(state, contact=None, text=None)` (task 244): an unknown key — `BAD_ARG`; not open —
/// `NODE_NOT_OPEN`; the publication retried (`TOR_START_FAILED`); the contact not 64 hex —
/// `BAD_ARG`; the text not a string or empty — `BAD_ARG`; then [`CoreState::send`] (too long —
/// `BAD_ARG`, `NOT_IN_CONTACTS`, ...). The reply `{"status", "text", "msg_id": 32 hex}`; the text
/// of the message goes into no reply, no error and no journal.
pub fn send(state: &CoreState, args: Map) -> Result<Map, CoreError> {
    let [contact, text] = take_kwargs(args, ["contact", "text"])?;
    require_open(state)?;
    state.retry_publish()?;
    let contact: [u8; 32] = hex_arg(contact.as_ref())?;
    let text = match text {
        Some(Json::Str(t)) if !t.is_empty() => Zeroizing::new(t),
        _ => return Err(bad_arg()),
    };
    let outcome = state.send_checked(&contact, &text)?;
    drop(text);
    let mut out = Map::new();
    out.insert("status", Json::from(outcome.status));
    out.insert("text", Json::from(send_result_text(outcome.status)?));
    out.insert("msg_id", Json::from(hex(&outcome.msg_id)));
    Ok(out)
}

/// `_delivery(state, contact)` (task 244): the contact not 64 hex — `BAD_ARG`; then
/// [`CoreState::delivery`] (`NODE_NOT_OPEN`, `STORAGE_ERROR`). The reply `{"queued",
/// "delivered", "decrypted"}` (no text, no msg_id).
pub fn delivery(state: &CoreState, contact: &Json) -> Result<Map, CoreError> {
    let contact: [u8; 32] = hex_arg(Some(contact))?;
    let d = state.delivery(&contact)?;
    let mut out = Map::new();
    out.insert("queued", count_json(d.queued as u64)?);
    out.insert("delivered", count_json(d.delivered)?);
    out.insert("decrypted", count_json(d.decrypted)?);
    Ok(out)
}

/// `_queue(state, contact)` (task 244): the contact not 64 hex — `BAD_ARG`; not open —
/// `NODE_NOT_OPEN`; the store — `STORAGE_ERROR`. The reply `{"counts": {"WAITING_KEYS": n,
/// "EXPIRED": m}}` (`node_layer.queue_counts`).
pub fn queue(state: &CoreState, contact: &Json) -> Result<Map, CoreError> {
    let ik: [u8; 32] = hex_arg(Some(contact))?;
    require_open(state)?;
    let (waiting, expired) = state
        .node
        .run(move |s: &mut NodeStores| queue_counts(&mut s.write, &ik))
        .map_err(node_err)?
        .map_err(|_| err(CODE_STORAGE_ERROR))?;
    let mut counts = Map::new();
    counts.insert("WAITING_KEYS", count_json(waiting as u64)?);
    counts.insert("EXPIRED", count_json(expired as u64)?);
    let mut out = Map::new();
    out.insert("counts", Json::Obj(counts));
    Ok(out)
}

/// `_queue_state(status)` (task 244): `{"text": ...}` of a queue row status (`WAITING_KEYS`,
/// `EXPIRED`); anything else — `BAD_ARG`. No state is read.
pub fn queue_state(status: &Json) -> Result<Map, CoreError> {
    let text = match status {
        Json::Str(s) if s == "WAITING_KEYS" => TEXT_WAIT_BUNDLE,
        Json::Str(s) if s == "EXPIRED" => TEXT_DELIVERY_EXPIRED,
        _ => return Err(bad_arg()),
    };
    let mut out = Map::new();
    out.insert("text", Json::from(text));
    Ok(out)
}

/// `_messages_list(state, contact=None, limit=50, before_ts=None)` (task 244): an unknown key,
/// the contact not 64 hex, `limit` not an integer 1..100, `before_ts` neither null nor an
/// integer >= 0 — `BAD_ARG`; not open — `NODE_NOT_OPEN`; the store — `STORAGE_ERROR`. The reply
/// `{"messages": [{"msg_id", "direction", "status", "ts_ms"}, ...]}` from new to old, without
/// the text; a damaged row is skipped and recorded as an integrity event.
pub fn messages_list(state: &CoreState, args: Map) -> Result<Map, CoreError> {
    let [contact, limit, before_ts] = take_kwargs(args, ["contact", "limit", "before_ts"])?;
    let ik: [u8; 32] = hex_arg(contact.as_ref())?;
    let limit = match limit {
        None => MESSAGES_LIST_DEFAULT,
        Some(Json::Int(n)) if (1..=MESSAGES_LIST_MAX).contains(&n) => n,
        Some(_) => return Err(bad_arg()),
    };
    let before_ts = match before_ts {
        None | Some(Json::Null) => None,
        Some(Json::Int(t)) if t >= 0 => Some(t),
        Some(_) => return Err(bad_arg()),
    };
    require_open(state)?;
    let list = state
        .node
        .run(move |s: &mut NodeStores| s.read.messages_list(&ik, limit, before_ts))
        .map_err(node_err)?;
    let list = match list {
        Ok(l) => l,
        Err(e) => {
            state.record(e.events().to_vec());
            return Err(err(CODE_STORAGE_ERROR));
        }
    };
    state.record(list.events);
    let messages = list
        .items
        .into_iter()
        .map(|m| {
            let mut row = Map::new();
            row.insert("msg_id", Json::from(hex(&m.msg_id)));
            row.insert("direction", Json::from(m.direction.as_str()));
            row.insert("status", Json::from(m.status.as_str()));
            row.insert("ts_ms", Json::Int(m.ts_ms));
            Json::Obj(row)
        })
        .collect();
    let mut out = Map::new();
    out.insert("messages", Json::Arr(messages));
    Ok(out)
}

/// `_message_get(state, contact=None, msg_id=None)` (task 244): an unknown key, the contact not
/// 64 hex or the msg_id not 32 hex — `BAD_ARG`; not open — `NODE_NOT_OPEN`; no such message of
/// this contact — `NOT_FOUND`; a damaged row or body — `STORAGE_ERROR` (one integrity event). The
/// reply `{"text": ...}` — the only reply with the text of a message; the decrypted buffer is
/// erased, the text goes into no error and no journal.
pub fn message_get(state: &CoreState, args: Map) -> Result<Map, CoreError> {
    let [contact, msg_id] = take_kwargs(args, ["contact", "msg_id"])?;
    let ik: [u8; 32] = hex_arg(contact.as_ref())?;
    let mid: MsgId = hex_arg(msg_id.as_ref())?;
    require_open(state)?;
    let got = state
        .node
        .run(move |s: &mut NodeStores| {
            s.read.messages_get(&ik, &mid).map(|buf| {
                std::str::from_utf8(&buf)
                    .ok()
                    .map(|t| Zeroizing::new(t.to_owned()))
            })
        })
        .map_err(node_err)?;
    let mut text = match got {
        Ok(Some(t)) => t,
        Ok(None) => return Err(err(CODE_STORAGE_ERROR)),
        Err(myrtana_store::StoreError::KeyNotFound(_)) => return Err(err(CODE_NOT_FOUND)),
        Err(myrtana_store::StoreError::RowMac { table, .. }) => {
            state.record(vec![IntegrityEvent::row_rejected(table)]);
            return Err(err(CODE_STORAGE_ERROR));
        }
        Err(_) => return Err(err(CODE_STORAGE_ERROR)),
    };
    let mut out = Map::new();
    out.insert("text", Json::Str(std::mem::take(&mut *text)));
    Ok(out)
}

/// Task 266 (R58, no Python counterpart): `clear_messages(contact)` deletes the message history
/// of one contact from the local store. An unknown key or the contact not 64 hex — `BAD_ARG`;
/// not open — `NODE_NOT_OPEN`; the contact not in the address book — `NOT_IN_CONTACTS`
/// (nothing is deleted); the store — `STORAGE_ERROR`. The rows of `messages` of this contact
/// ([`myrtana_store::write::WriteTx::messages_delete_contact`]) and, by the owner's decision
/// (R59), its rows of the send queue
/// ([`myrtana_store::write::WriteTx::send_queue_delete_contact`]) are deleted in one write
/// transaction (both or nothing): the contact, its keys and the messages and the queue of other
/// contacts stay. The reply `{"deleted": n}`, `n` — the deleted messages; no text, no msg_id, no
/// IK goes into a reply, an error or the journal.
pub fn clear_messages(state: &CoreState, args: Map) -> Result<Map, CoreError> {
    let [contact] = take_kwargs(args, ["contact"])?;
    let ik: [u8; 32] = hex_arg(contact.as_ref())?;
    require_open(state)?;
    let (result, events) = state
        .node
        .run(move |s: &mut NodeStores| {
            let has = match s.read.address_book_has(&ik) {
                Ok(h) => h,
                Err(e) => return (Err(CODE_STORAGE_ERROR), e.events().to_vec()),
            };
            if !has.present {
                return (Err(CODE_NOT_IN_CONTACTS), has.events);
            }
            let deleted = with_write_transaction(&mut s.write, |tx| {
                let n = tx.messages_delete_contact(&ik)?;
                tx.send_queue_delete_contact(&ik)?;
                Ok(n)
            });
            match deleted {
                Ok(n) => (Ok(n), has.events),
                Err(e) => {
                    let mut events = has.events;
                    events.extend_from_slice(e.events());
                    (Err(CODE_STORAGE_ERROR), events)
                }
            }
        })
        .map_err(node_err)?;
    state.record(events);
    let n = result.map_err(err)?;
    let mut out = Map::new();
    out.insert("deleted", count_json(n as u64)?);
    Ok(out)
}

/// Task 266 (R61, no Python counterpart): `remove_contact(contact)` removes one contact from the
/// local store completely. An unknown key or the contact not 64 hex — `BAD_ARG`; not open —
/// `NODE_NOT_OPEN`; the contact not in the address book (also a repeated removal) —
/// `NOT_IN_CONTACTS` (nothing is deleted); the store — `STORAGE_ERROR` (nothing is deleted). In
/// one write transaction (all or nothing): the rows of `messages`
/// ([`myrtana_store::write::WriteTx::messages_delete_contact`]), of `send_queue`, any status
/// ([`myrtana_store::write::WriteTx::send_queue_delete_contact`]), the address book row and the
/// keys of the contact in `prekeys`, `alice_pool` and `epoch_keys`, and its `pending_hard_reset`
/// row (task 266e, owner's decision)
/// ([`myrtana_store::write::WriteTx::contact_remove_with_keys`]). Other contacts stay; the other
/// service tables (`time_floor`, `err_throttle`, `nonce_cache`, `rejected_contacts`,
/// `bob_cooldown`, `msg_id_cache`, `pending_requests`, `outbound_pending`) are not touched. The reply
/// `{"removed": true}`; no IK, name or text goes into a reply, an error or the journal.
pub fn remove_contact(state: &CoreState, args: Map) -> Result<Map, CoreError> {
    let [contact] = take_kwargs(args, ["contact"])?;
    let ik: [u8; 32] = hex_arg(contact.as_ref())?;
    require_open(state)?;
    let (result, events) = state
        .node
        .run(move |s: &mut NodeStores| {
            let has = match s.read.address_book_has(&ik) {
                Ok(h) => h,
                Err(e) => return (Err(CODE_STORAGE_ERROR), e.events().to_vec()),
            };
            if !has.present {
                return (Err(CODE_NOT_IN_CONTACTS), has.events);
            }
            // Task 305 (owner decision 2026-12-16): «Remove» hides the contact; the keys, the
            // conversation and the queue are kept, so adding the contact again needs no new exchange.
            let removed = with_write_transaction(&mut s.write, |tx| {
                tx.contact_hidden_set(&ik, true)?;
                Ok(())
            });
            match removed {
                Ok(()) => (Ok(()), has.events),
                Err(myrtana_store::StoreError::KeyNotFound(_)) => {
                    (Err(CODE_NOT_IN_CONTACTS), has.events)
                }
                Err(e) => {
                    let mut events = has.events;
                    events.extend_from_slice(e.events());
                    (Err(CODE_STORAGE_ERROR), events)
                }
            }
        })
        .map_err(node_err)?;
    state.record(events);
    result.map_err(err)?;
    let mut out = Map::new();
    out.insert("removed", Json::Bool(true));
    Ok(out)
}

// ------------------------------------------------------------------------------ the table

fn open_node_cmd(state: &CoreState, peer: Option<&Peer>, mut args: Map) -> Result<Map, CoreError> {
    let chosen = take_store_path(peer, &mut args)?;
    let [password] = take_args(args, ["password"])?;
    let password = secret_str(password).ok_or_else(bad_arg)?;
    let given = chosen.is_some();
    let path = chosen.unwrap_or_else(|| state.store_path());
    // Task 234f: a store folder chosen in the window without the store file (the folder missing
    // or empty) — `STORAGE_ERROR` (no path); the default store keeps `NO_STORE_FILE`.
    open_node(state, password, &path).map_err(|e| {
        if given && e.code == NodeErrorCode::NoStoreFile.as_str() {
            err(CODE_STORAGE_ERROR)
        } else {
            e
        }
    })
}

fn create_node_cmd(
    state: &CoreState,
    peer: Option<&Peer>,
    mut args: Map,
) -> Result<Map, CoreError> {
    let chosen = take_store_path(peer, &mut args)?;
    let [password] = take_args(args, ["password"])?;
    let password = secret_str(password).ok_or_else(bad_arg)?;
    let path = chosen.unwrap_or_else(|| state.store_path());
    create_node(state, password, &path)
}

/// Task 263 (R56): the optional `store_path` argument as in `create_node` (the folder of the
/// store; [`take_store_path`]); without it the path of [`CoreState::store_path`] as before. An
/// existing `<folder>/keys.sqlite` — `STORE_EXISTS` ([`prepare_new_store`]), nothing is written.
fn restore_node_cmd(
    state: &CoreState,
    peer: Option<&Peer>,
    mut args: Map,
) -> Result<Map, CoreError> {
    let chosen = take_store_path(peer, &mut args)?;
    let [password, mnemonic] = take_args(args, ["password", "mnemonic"])?;
    let (Some(password), Some(mnemonic)) = (secret_str(password), secret_str(mnemonic)) else {
        return Err(bad_arg());
    };
    let path = chosen.unwrap_or_else(|| state.store_path());
    restore_node(state, password, mnemonic, &path)
}

/// The command table of steps 8.1-8.2 for `myrtana_ipc::Dispatcher` (the roles: module docs).
pub fn handlers(state: Arc<CoreState>) -> Vec<(String, Handler)> {
    fn h(state: &Arc<CoreState>, f: fn(&CoreState, Map) -> Result<Map, CoreError>) -> Handler {
        let st = Arc::clone(state);
        Box::new(move |_peer, args| f(&st, args))
    }
    /// A handler that sees the peer (task 234e: the role of the `store_path` argument).
    fn hp(
        state: &Arc<CoreState>,
        f: fn(&CoreState, Option<&Peer>, Map) -> Result<Map, CoreError>,
    ) -> Handler {
        let st = Arc::clone(state);
        Box::new(move |peer, args| f(&st, peer, args))
    }
    let s = &state;
    vec![
        ("open_node".into(), hp(s, open_node_cmd)),
        ("create_node".into(), hp(s, create_node_cmd)),
        (
            "close_node".into(),
            h(s, |st, a| {
                no_args(&a)?;
                close_node(st)
            }),
        ),
        ("restore_node".into(), window_only(hp(s, restore_node_cmd))),
        (
            "own_card".into(),
            window_only(h(s, |st, a| {
                no_args(&a)?;
                own_card(st)
            })),
        ),
        (
            "card_import_prepare".into(),
            window_only(h(s, |st, a| {
                let [card] = take_args(a, ["card"])?;
                card_import_prepare(st, &card)
            })),
        ),
        (
            "card_import_confirm".into(),
            window_only(h(s, |st, a| {
                let [token, name] = take_args(a, ["token", "display_name"])?;
                card_import_confirm(st, &token, &name)
            })),
        ),
        (
            "contacts_list".into(),
            window_only(h(s, |st, a| {
                no_args(&a)?;
                contacts_list(st)
            })),
        ),
        (
            "tofu_pending".into(),
            window_only(h(s, |st, a| {
                no_args(&a)?;
                tofu_pending(st)
            })),
        ),
        (
            "tofu_answer".into(),
            window_only(h(s, |st, a| {
                let [id, accept] = take_args(a, ["id", "accept"])?;
                tofu_answer(st, &id, &accept)
            })),
        ),
    ]
}

/// Task 242b: the command table of the contacts file ([`CONTACTS_FILE_COMMANDS`]), both only for
/// the window (`FORBIDDEN_ROLE` before the arguments). Kept apart from [`handlers`] (the table
/// of steps 8.1-8.2 checked against `py_core_238.json`).
pub fn contacts_file_handlers(state: Arc<CoreState>) -> Vec<(String, Handler)> {
    let ex = Arc::clone(&state);
    let im = state;
    vec![
        (
            "export_contacts".into(),
            window_only(Box::new(move |_peer, a| {
                let [password, path] = take_args(a, ["password", "path"])?;
                export_contacts(&ex, password, &path)
            })),
        ),
        (
            "import_contacts".into(),
            window_only(Box::new(move |_peer, a| {
                let [password, path] = take_args(a, ["password", "path"])?;
                import_contacts(&im, password, &path)
            })),
        ),
    ]
}

/// Task 242c: the command table of the emergency wipe: `emergency_wipe`, only for the window
/// (`FORBIDDEN_ROLE` before the arguments), without arguments (an extra one — `BAD_ARG`).
/// Kept apart from [`handlers`] (the table checked against `py_core_238.json`).
/// Task 242d (the owner's decision of 2026-12-10): `shutdown` is not registered, so it is not
/// reachable through the channel of the server ([`dispatcher`] answers `UNKNOWN_CMD`); the
/// function [`shutdown`] stays for direct calls.
pub fn emergency_handlers(state: Arc<CoreState>) -> Vec<(String, Handler)> {
    vec![(
        "emergency_wipe".into(),
        window_only(Box::new(move |_peer, a| {
            no_args(&a)?;
            emergency_wipe(&state)
        })),
    )]
}

/// Task 244: the command table of the messages, the roles of Python's `handlers()`:
/// [`MESSAGES_OPEN_COMMANDS`] (`send`, `queue`, `queue_state`) without the role check,
/// [`MESSAGES_WINDOW_ONLY_COMMANDS`] (`delivery`, `messages_list`, `message_get`) only for the
/// window (`FORBIDDEN_ROLE` before the arguments). Kept apart from [`handlers`] (the table
/// checked against `py_core_238.json`).
pub fn messages_handlers(state: Arc<CoreState>) -> Vec<(String, Handler)> {
    fn h(state: &Arc<CoreState>, f: fn(&CoreState, Map) -> Result<Map, CoreError>) -> Handler {
        let st = Arc::clone(state);
        Box::new(move |_peer, args| f(&st, args))
    }
    let s = &state;
    vec![
        ("send".into(), h(s, send)),
        (
            "queue".into(),
            h(s, |st, a| {
                let [contact] = take_args(a, ["contact"])?;
                queue(st, &contact)
            }),
        ),
        (
            "queue_state".into(),
            Box::new(|_peer, a| {
                let [status] = take_args(a, ["status"])?;
                queue_state(&status)
            }),
        ),
        (
            "delivery".into(),
            window_only(h(s, |st, a| {
                let [contact] = take_args(a, ["contact"])?;
                delivery(st, &contact)
            })),
        ),
        ("messages_list".into(), window_only(h(s, messages_list))),
        ("message_get".into(), window_only(h(s, message_get))),
    ]
}

/// Task 266 (R58): the command table of the history ([`HISTORY_WINDOW_ONLY_COMMANDS`]):
/// `clear_messages`, only for the window (`FORBIDDEN_ROLE` before the arguments).
pub fn history_handlers(state: Arc<CoreState>) -> Vec<(String, Handler)> {
    vec![(
        "clear_messages".into(),
        window_only(Box::new(move |_peer, a| clear_messages(&state, a))),
    )]
}

/// Task 266 (R61): the command table of the contact removal
/// ([`CONTACT_REMOVAL_WINDOW_ONLY_COMMANDS`]): `remove_contact`, only for the window
/// (`FORBIDDEN_ROLE` before the arguments).
pub fn contact_removal_handlers(state: Arc<CoreState>) -> Vec<(String, Handler)> {
    vec![(
        "remove_contact".into(),
        window_only(Box::new(move |_peer, a| remove_contact(&state, a))),
    )]
}

/// A [`Dispatcher`] with the commands of [`handlers`], [`contacts_file_handlers`],
/// [`emergency_handlers`], [`messages_handlers`], [`history_handlers`] and
/// [`contact_removal_handlers`].
pub fn dispatcher(state: Arc<CoreState>) -> Dispatcher {
    let mut table = handlers(Arc::clone(&state));
    table.extend(contacts_file_handlers(Arc::clone(&state)));
    table.extend(emergency_handlers(Arc::clone(&state)));
    table.extend(messages_handlers(Arc::clone(&state)));
    table.extend(history_handlers(Arc::clone(&state)));
    table.extend(contact_removal_handlers(state));
    Dispatcher::new(table)
}
