//! The command protocol of the window and the core over the local channel (`core_ipc.py`,
//! step 7.1).
//!
//! A message is JSON in UTF-8: the request `{"cmd": "...", ...arguments}`, the response
//! `{"ok": true, ...}` or `{"ok": false, "code": "..."}`. Error responses carry no internal
//! details: only the code.
//!
//! Command handlers run in the thread that serves the channel ([`serve`]). The core keeps its
//! storage in its own thread, as in Python (`node_layer.NodeLayer.run`); that is the business of
//! the handlers, not of this module.
//!
//! Differences from Python: a handler is a Rust closure `(peer, arguments) -> result` instead of
//! a function with keyword arguments: every handler gets the [`Peer`] (Python passes it only to
//! handlers marked `core_wants_peer`), and argument checking (Python's `TypeError` -> `BAD_ARG`)
//! is the handler's own (see [`no_args`]). A panic in a handler is `INTERNAL` (Python: any
//! exception).

use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::json::{Json, Map};
use crate::local_ipc::{IpcError, LocalConnection, LocalListener, ROLE_WINDOW};

/// `MAX_REQUEST`: the limit of one protocol message (64 KiB).
pub const MAX_REQUEST: usize = 64 * 1024;

/// Response codes of the dispatcher and of the client.
pub const CODE_BAD_REQUEST: &str = "BAD_REQUEST";
pub const CODE_UNKNOWN_CMD: &str = "UNKNOWN_CMD";
pub const CODE_BAD_ARG: &str = "BAD_ARG";
pub const CODE_INTERNAL: &str = "INTERNAL";
/// The command is only for the window role (`core_entry._window_only`).
pub const CODE_FORBIDDEN_ROLE: &str = "FORBIDDEN_ROLE";
/// `CoreClient.call` before `connect` (`core_client.py`).
pub const CODE_NOT_CONNECTED: &str = "NOT_CONNECTED";

/// Pre-audit L9: the idle wait for the next request while another client waits (s).
pub const CORE_IPC_IDLE_TIMEOUT_S: u64 = 30;
/// Accepted clients waiting for their turn; extra ones are closed.
pub const CORE_IPC_MAX_WAITING: usize = 4;
/// The period of repeated abort attempts on an idle connection (0.1 s).
pub const CORE_IPC_ABORT_RETRY: Duration = Duration::from_millis(100);
/// The upper bound of the idle watchdog polling period (0.5 s).
pub const CORE_IPC_WATCH_PERIOD: Duration = Duration::from_millis(500);
/// Task 287 (F8 of the second audit, no Python counterpart): the bound of writing one response
/// frame (5 s). A client that does not read its response is dropped after it, so it does not hold
/// the clients waiting for their turn.
pub const CORE_IPC_SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// Task 287 (F8): the number of connections dropped by [`CORE_IPC_SEND_TIMEOUT`] (the whole
/// process).
static SEND_TIMEOUTS: AtomicU64 = AtomicU64::new(0);

/// Task 287 (F8): how many connections were dropped because a response was not written in time
/// (the record of the error; the text also goes to the standard error stream, without any data of
/// the connection).
pub fn send_timeouts() -> u64 {
    SEND_TIMEOUTS.load(Ordering::SeqCst)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A command error (`CoreError`): `code` is the code of the core response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreError {
    pub code: String,
}

impl CoreError {
    pub fn new(code: impl Into<String>) -> Self {
        Self { code: code.into() }
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.code)
    }
}

impl std::error::Error for CoreError {}

/// `encode(obj)`: compact JSON in UTF-8; over [`MAX_REQUEST`]: `"message exceeds the limit"`.
///
/// Task 283: a refused message is wiped; the temporary copy of `obj` is wiped by [`Map`] on drop.
/// The caller wipes the returned bytes (they may hold the password or the mnemonic).
pub fn encode(obj: &Map) -> Result<Vec<u8>, IpcError> {
    let mut data = Zeroizing::new(Json::Obj(obj.clone()).write().into_bytes());
    if data.len() > MAX_REQUEST {
        return Err(IpcError::channel("message exceeds the limit"));
    }
    Ok(std::mem::take(&mut *data))
}

/// Why a message could not be decoded (Python: `ValueError` / `UnicodeDecodeError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// `"message too large"`.
    TooLarge,
    /// Not UTF-8 or not JSON.
    Invalid,
    /// `"object expected"`.
    NotObject,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DecodeError::TooLarge => "message too large",
            DecodeError::Invalid => "invalid message",
            DecodeError::NotObject => "object expected",
        })
    }
}

impl std::error::Error for DecodeError {}

/// `decode(data)`: a JSON object.
pub fn decode(data: &[u8]) -> Result<Map, DecodeError> {
    if data.len() > MAX_REQUEST {
        return Err(DecodeError::TooLarge);
    }
    let text = std::str::from_utf8(data).map_err(|_| DecodeError::Invalid)?;
    match Json::parse(text) {
        Some(Json::Obj(m)) => Ok(m),
        Some(mut other) => {
            // Task 283: a refused value is wiped (only a `Map` wipes itself on drop).
            zeroize::Zeroize::zeroize(&mut other);
            Err(DecodeError::NotObject)
        }
        None => Err(DecodeError::Invalid),
    }
}

/// The connection information for the role check (`Peer`): the role (if the connection knows
/// it), the SID of the client (Windows) and the user id of the peer (Unix). `Debug` shows only
/// which fields are known (SIDs and user ids do not go into logs or error texts).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Peer {
    pub role: Option<String>,
    pub peer_sid: Option<String>,
    pub peer_uid: Option<u32>,
}

impl fmt::Debug for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Peer(role={}, sid={}, uid={})",
            self.role.is_some(),
            self.peer_sid.is_some(),
            self.peer_uid.is_some()
        )
    }
}

/// `peer_of(conn)`: the peer of the connection.
pub fn peer_of(conn: &dyn LocalConnection) -> Peer {
    Peer {
        role: conn.role(),
        peer_sid: conn.peer_sid(),
        peer_uid: conn.peer_uid(),
    }
}

/// `_peer_is_window(peer)`: the connection of the window role.
///
/// `None` (a call not from the channel): refusal. A role on the connection: compared with
/// `"window"`. Otherwise, Windows: the SID of the peer against `MYRTANA_SIDS_WINDOW` or, if the
/// variable is not set, the account of the process; Unix (no Python reference): the user of the
/// peer equals the effective user of the process. Unknown SID or user, or the list could not be
/// read: refusal.
pub fn peer_is_window(peer: Option<&Peer>) -> bool {
    let Some(peer) = peer else {
        return false;
    };
    if let Some(role) = &peer.role {
        return role == ROLE_WINDOW;
    }
    sys_peer_is_window(peer)
}

#[cfg(windows)]
fn sys_peer_is_window(peer: &Peer) -> bool {
    let Some(sid) = peer.peer_sid.as_deref().filter(|s| !s.is_empty()) else {
        return false;
    };
    let allowed = match crate::local_ipc::allowed_sids_from_env(crate::local_ipc::Role::Window) {
        Ok(Some(list)) => list,
        Ok(None) => match myrtana_memlock::current_user_sid() {
            Ok(own) => vec![own],
            Err(_) => return false,
        },
        Err(_) => return false,
    };
    allowed.iter().any(|s| s == sid)
}

#[cfg(unix)]
fn sys_peer_is_window(peer: &Peer) -> bool {
    peer.peer_uid == Some(myrtana_memlock::current_euid())
}

#[cfg(not(any(windows, unix)))]
fn sys_peer_is_window(_peer: &Peer) -> bool {
    false
}

/// A command handler: `(peer, arguments) -> fields of the response` (without `ok`; the
/// dispatcher adds it). `peer` is `None` when the dispatcher is called outside the channel.
pub type Handler = Box<dyn Fn(Option<&Peer>, Map) -> Result<Map, CoreError> + Send + Sync>;

/// `BAD_ARG` if the request has arguments (a handler without parameters; Python: `TypeError`).
pub fn no_args(args: &Map) -> Result<(), CoreError> {
    if args.is_empty() {
        Ok(())
    } else {
        Err(CoreError::new(CODE_BAD_ARG))
    }
}

/// `_window_only(fn)`: the command only for a connection of the window role; otherwise
/// `FORBIDDEN_ROLE` (without SID and without the channel name).
pub fn window_only(handler: Handler) -> Handler {
    Box::new(move |peer, args| {
        if !peer_is_window(peer) {
            return Err(CoreError::new(CODE_FORBIDDEN_ROLE));
        }
        handler(peer, args)
    })
}

fn error_response(code: &str) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("ok", Json::Bool(false));
    m.insert("code", Json::from(code));
    // A response of two short fields is far below MAX_REQUEST.
    Json::Obj(m).write().into_bytes()
}

/// The command table (`Dispatcher`): name -> handler.
pub struct Dispatcher {
    handlers: Vec<(String, Handler)>,
}

impl Dispatcher {
    pub fn new(handlers: impl IntoIterator<Item = (String, Handler)>) -> Self {
        let mut d = Self {
            handlers: Vec::new(),
        };
        for (name, h) in handlers {
            d.insert(name, h);
        }
        d
    }

    /// Adds or replaces the handler of `name`.
    pub fn insert(&mut self, name: impl Into<String>, handler: Handler) {
        let name = name.into();
        if let Some(slot) = self.handlers.iter_mut().find(|(n, _)| *n == name) {
            slot.1 = handler;
        } else {
            self.handlers.push((name, handler));
        }
    }

    fn get(&self, name: &str) -> Option<&Handler> {
        self.handlers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, h)| h)
    }

    /// `handle(data, peer)`: the encoded response to the request `data`.
    ///
    /// Task 283: the parsed request (`req`, moved into the handler), the handler's fields and
    /// the response map are [`Map`]s: wiped when dropped. The caller wipes `data` and the
    /// returned bytes ([`serve_connection`] does).
    pub fn handle(&self, data: &[u8], peer: Option<&Peer>) -> Vec<u8> {
        let Ok(mut req) = decode(data) else {
            return error_response(CODE_BAD_REQUEST);
        };
        let cmd = req.remove("cmd");
        let handler = match &cmd {
            Some(Json::Str(name)) => self.get(name),
            _ => None,
        };
        let Some(handler) = handler else {
            return error_response(CODE_UNKNOWN_CMD);
        };
        // Internal failure: only the code goes into the response, without the panic text.
        let result = match catch_unwind(AssertUnwindSafe(|| handler(peer, req))) {
            Ok(Ok(fields)) => fields,
            Ok(Err(e)) => return error_response(&e.code),
            Err(_) => return error_response(CODE_INTERNAL),
        };
        let mut out = Map::new();
        out.insert("ok", Json::Bool(true));
        for (k, v) in result.iter() {
            out.insert(k, v.clone());
        }
        // A response over the limit: a code instead of the message.
        encode(&out).unwrap_or_else(|_| error_response(CODE_INTERNAL))
    }
}

impl fmt::Debug for Dispatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dispatcher")
            .field("commands", &self.handlers.len())
            .finish()
    }
}

/// `others_waiting()` of the serving loop.
pub type OthersWaiting = Arc<dyn Fn() -> bool + Send + Sync>;

struct WatchState {
    /// `(in_recv, since)`.
    recv: Mutex<(bool, Instant)>,
    /// Task 287 (F8): `(in_send, since)`.
    send: Mutex<(bool, Instant)>,
    stop: Mutex<bool>,
    wake: Condvar,
    fired: AtomicBool,
    /// Task 287 (F8): the write of a response took longer than the send timeout.
    send_fired: AtomicBool,
}

impl WatchState {
    /// Waits up to `d` or until `stop`; `true` if stopped.
    fn wait_stop(&self, d: Duration) -> bool {
        let guard = lock(&self.stop);
        let (guard, _) = self
            .wake
            .wait_timeout_while(guard, d, |stopped| !*stopped)
            .unwrap_or_else(PoisonError::into_inner);
        *guard
    }
}

/// Aborts `conn` while `flag` (`in_recv` / `in_send`) stays set: the serving thread may be
/// between the abort check and the blocking call, so the abort is repeated.
fn abort_while(st: &WatchState, conn: &dyn LocalConnection, flag: &Mutex<(bool, Instant)>) {
    loop {
        if !lock(flag).0 {
            break;
        }
        conn.abort();
        if st.wait_stop(CORE_IPC_ABORT_RETRY) {
            break;
        }
    }
}

/// `_IdleWatchdog`: drops a connection that waits for a request longer than `idle` while
/// `others_waiting()` is true. Only the wait for a request counts: a running command is never
/// interrupted.
///
/// Task 287 (F8 of the second audit): with `send` set it also drops a connection whose response
/// is not written within `send` (a client that does not read), whether or not others wait.
struct IdleWatchdog {
    state: Arc<WatchState>,
    thread: Option<thread::JoinHandle<()>>,
}

impl IdleWatchdog {
    fn start(
        conn: Arc<dyn LocalConnection>,
        idle: Option<(Duration, OthersWaiting)>,
        send: Option<Duration>,
    ) -> Self {
        let state = Arc::new(WatchState {
            recv: Mutex::new((false, Instant::now())),
            send: Mutex::new((false, Instant::now())),
            stop: Mutex::new(false),
            wake: Condvar::new(),
            fired: AtomicBool::new(false),
            send_fired: AtomicBool::new(false),
        });
        let st = Arc::clone(&state);
        let thread = thread::Builder::new()
            .name("core-ipc-idle".into())
            .spawn(move || Self::run(&st, conn.as_ref(), idle, send))
            .ok();
        Self { state, thread }
    }

    fn run(
        st: &WatchState,
        conn: &dyn LocalConnection,
        idle: Option<(Duration, OthersWaiting)>,
        send: Option<Duration>,
    ) {
        let mut period = CORE_IPC_WATCH_PERIOD;
        if let Some((i, _)) = &idle {
            period = period.min(*i / 4);
        }
        if let Some(s) = send {
            period = period.min(s / 4);
        }
        while !st.wait_stop(period) {
            if let Some(limit) = send {
                let expired = {
                    let s = lock(&st.send);
                    s.0 && s.1.elapsed() >= limit
                };
                if expired {
                    st.send_fired.store(true, Ordering::SeqCst);
                    abort_while(st, conn, &st.send);
                    return;
                }
            }
            let Some((idle, others)) = &idle else {
                continue;
            };
            let waiting = catch_unwind(AssertUnwindSafe(|| others())).unwrap_or(false);
            if !waiting {
                continue;
            }
            let expired = {
                let r = lock(&st.recv);
                r.0 && r.1.elapsed() >= *idle
            };
            if !expired {
                continue;
            }
            st.fired.store(true, Ordering::SeqCst);
            abort_while(st, conn, &st.recv);
            return;
        }
    }

    fn enter_recv(&self) {
        *lock(&self.state.recv) = (true, Instant::now());
    }

    fn leave_recv(&self) {
        lock(&self.state.recv).0 = false;
    }

    fn enter_send(&self) {
        *lock(&self.state.send) = (true, Instant::now());
    }

    fn leave_send(&self) {
        lock(&self.state.send).0 = false;
    }

    fn fired(&self) -> bool {
        self.state.fired.load(Ordering::SeqCst)
    }

    fn send_fired(&self) -> bool {
        self.state.send_fired.load(Ordering::SeqCst)
    }

    fn stop(&mut self) {
        *lock(&self.state.stop) = true;
        self.state.wake.notify_all();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for IdleWatchdog {
    fn drop(&mut self) {
        self.stop();
    }
}

/// `serve_connection(conn, dispatcher, idle_timeout, others_waiting)`: serves one connection
/// until it is closed. The peer of the connection ([`peer_of`]) is passed to the dispatcher.
///
/// With `idle_timeout` and `others_waiting` both set (L9), the connection is dropped if it waits
/// for a request longer than `idle_timeout` while `others_waiting()` is true.
///
/// A channel error ends the serving normally (`Ok`); another error is returned (unless the
/// watchdog aborted the connection).
///
/// Task 287 (F8): the write of each response is bounded by [`CORE_IPC_SEND_TIMEOUT`] (see
/// [`serve_connection_with_send_timeout`]).
pub fn serve_connection(
    conn: Arc<dyn LocalConnection>,
    dispatcher: &Dispatcher,
    idle_timeout: Option<Duration>,
    others_waiting: Option<OthersWaiting>,
) -> Result<(), IpcError> {
    serve_connection_with_send_timeout(
        conn,
        dispatcher,
        idle_timeout,
        others_waiting,
        Some(CORE_IPC_SEND_TIMEOUT),
    )
}

/// Task 287 (F8 of the second audit, no Python counterpart): [`serve_connection`] with the bound
/// of writing one response frame. A response not written within `send_timeout` (the client does
/// not read it and the channel buffer is full) aborts the connection: the serving ends with `Ok`
/// (the core keeps serving the others), the event is counted ([`send_timeouts`]) and its text goes
/// to the standard error stream. `None`: no bound (the behaviour before task 287).
pub fn serve_connection_with_send_timeout(
    conn: Arc<dyn LocalConnection>,
    dispatcher: &Dispatcher,
    idle_timeout: Option<Duration>,
    others_waiting: Option<OthersWaiting>,
    send_timeout: Option<Duration>,
) -> Result<(), IpcError> {
    let peer = peer_of(conn.as_ref());
    let idle = match (idle_timeout, others_waiting) {
        (Some(idle), Some(ow)) => Some((idle, ow)),
        _ => None,
    };
    let mut watchdog = if idle.is_some() || send_timeout.is_some() {
        Some(IdleWatchdog::start(Arc::clone(&conn), idle, send_timeout))
    } else {
        None
    };
    let result = loop {
        if let Some(w) = &watchdog {
            w.enter_recv();
        }
        let data = conn.recv_bytes();
        if let Some(w) = &watchdog {
            w.leave_recv();
        }
        // Task 283: the request frame (the password, the mnemonic) and the response frame (the
        // mnemonic of `create_node`) are wiped right after use (`Zeroizing`).
        let data = match data {
            Ok(d) => Zeroizing::new(d),
            Err(IpcError::Channel(_)) => break Ok(()),
            Err(e) => {
                if watchdog.as_ref().is_some_and(IdleWatchdog::fired) {
                    break Ok(()); // the transport failed because the idle connection was aborted
                }
                break Err(e);
            }
        };
        let response = Zeroizing::new(dispatcher.handle(&data, Some(&peer)));
        drop(data);
        if let Some(w) = &watchdog {
            w.enter_send();
        }
        let sent = conn.send_bytes(&response);
        if let Some(w) = &watchdog {
            w.leave_send();
        }
        if sent.is_err() && watchdog.as_ref().is_some_and(IdleWatchdog::send_fired) {
            // Task 287 (F8): the response was not written in time; the connection is dropped.
            SEND_TIMEOUTS.fetch_add(1, Ordering::SeqCst);
            eprintln!("core-ipc: response write timed out; connection dropped");
            break Ok(());
        }
        match sent {
            Ok(()) => {}
            // The client closed the channel before the response: the core keeps working.
            Err(IpcError::Channel(_)) => break Ok(()),
            Err(e) => break Err(e),
        }
    };
    if let Some(w) = &mut watchdog {
        w.stop();
    }
    result
}

enum Accepted {
    Conn(Arc<dyn LocalConnection>),
    End(Option<IpcError>),
}

/// `serve(listener, dispatcher, idle_timeout, max_waiting)`: serves connections one at a time
/// until the receiver is closed ([`LocalListener::close`]).
///
/// L9: a separate thread accepts the next clients (at most `max_waiting` wait for their turn,
/// extra ones are closed at once); the current connection is dropped after `idle_timeout` of
/// waiting for a request if another client is waiting. `idle_timeout = None`: no idle limit.
///
/// A channel error of `accept` (the receiver closed) ends the serving with `Ok`; another error of
/// `accept` (or a panic in it) is returned.
///
/// Task 287 (F8): the write of each response is bounded by [`CORE_IPC_SEND_TIMEOUT`].
pub fn serve(
    listener: Arc<dyn LocalListener>,
    dispatcher: &Dispatcher,
    idle_timeout: Option<Duration>,
    max_waiting: usize,
) -> Result<(), IpcError> {
    serve_with_send_timeout(
        listener,
        dispatcher,
        idle_timeout,
        max_waiting,
        Some(CORE_IPC_SEND_TIMEOUT),
    )
}

/// Task 287 (F8 of the second audit): [`serve`] with the bound of writing one response frame
/// (see [`serve_connection_with_send_timeout`]); `None` — no bound.
pub fn serve_with_send_timeout(
    listener: Arc<dyn LocalListener>,
    dispatcher: &Dispatcher,
    idle_timeout: Option<Duration>,
    max_waiting: usize,
    send_timeout: Option<Duration>,
) -> Result<(), IpcError> {
    let (tx, rx) = mpsc::channel::<Accepted>();
    let pending = Arc::new(Mutex::new(0usize));
    let acceptor = {
        let pending = Arc::clone(&pending);
        thread::Builder::new()
            .name("core-ipc-accept".into())
            .spawn(move || {
                loop {
                    let conn = match listener.accept() {
                        Ok(c) => c,
                        Err(IpcError::Channel(_)) => {
                            let _ = tx.send(Accepted::End(None));
                            return;
                        }
                        Err(e) => {
                            let _ = tx.send(Accepted::End(Some(e)));
                            return;
                        }
                    };
                    let full = {
                        let mut p = lock(&pending);
                        let full = *p >= max_waiting;
                        if !full {
                            *p += 1;
                        }
                        full
                    };
                    if full {
                        conn.close();
                        continue;
                    }
                    if tx.send(Accepted::Conn(Arc::from(conn))).is_err() {
                        return;
                    }
                }
            })
            .map_err(|_| IpcError::Other("accept thread could not be started".into()))?
    };
    let others_waiting: OthersWaiting = {
        let pending = Arc::clone(&pending);
        Arc::new(move || *lock(&pending) > 0)
    };
    loop {
        match rx.recv() {
            Ok(Accepted::Conn(conn)) => {
                {
                    let mut p = lock(&pending);
                    *p = p.saturating_sub(1);
                }
                let ow = idle_timeout.map(|_| Arc::clone(&others_waiting));
                let r = serve_connection_with_send_timeout(
                    Arc::clone(&conn),
                    dispatcher,
                    idle_timeout,
                    ow,
                    send_timeout,
                );
                conn.close();
                r?;
            }
            Ok(Accepted::End(err)) => {
                let _ = acceptor.join();
                return match err {
                    None => Ok(()),
                    Some(e) => Err(e),
                };
            }
            // The accept thread ended without a marker: it panicked.
            Err(_) => {
                let _ = acceptor.join();
                return Err(IpcError::Other("accept failure".into()));
            }
        }
    }
}

/// [`serve`] with the defaults: idle timeout [`CORE_IPC_IDLE_TIMEOUT_S`], at most
/// [`CORE_IPC_MAX_WAITING`] waiting clients.
pub fn serve_default(
    listener: Arc<dyn LocalListener>,
    dispatcher: &Dispatcher,
) -> Result<(), IpcError> {
    serve(
        listener,
        dispatcher,
        Some(Duration::from_secs(CORE_IPC_IDLE_TIMEOUT_S)),
        CORE_IPC_MAX_WAITING,
    )
}

/// A failure of a client call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// The core answered `{"ok": false, "code": ...}` (`CoreError`), or the client is not
    /// connected (`NOT_CONNECTED`).
    Core(CoreError),
    /// A channel error (`LocalIPCError`).
    Channel(IpcError),
    /// The reply is not a JSON object (Python: `ValueError` of `decode`).
    BadReply(DecodeError),
    /// No answer within the call timeout (`ERR_CORE_BUSY`, `core_client`).
    Busy,
}

impl ClientError {
    /// The core code, if the error is a core error.
    pub fn code(&self) -> Option<&str> {
        match self {
            ClientError::Core(e) => Some(&e.code),
            _ => None,
        }
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Core(e) => write!(f, "{e}"),
            ClientError::Channel(e) => write!(f, "{e}"),
            ClientError::BadReply(e) => write!(f, "{e}"),
            ClientError::Busy => f.write_str(crate::core_client::ERR_CORE_BUSY),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<CoreError> for ClientError {
    fn from(e: CoreError) -> Self {
        ClientError::Core(e)
    }
}

impl From<IpcError> for ClientError {
    fn from(e: IpcError) -> Self {
        ClientError::Channel(e)
    }
}

/// `str(code)` of Python for a code that is not a string.
fn code_text(code: Option<&Json>) -> String {
    match code {
        None => CODE_INTERNAL.to_owned(),
        Some(Json::Str(s)) => s.clone(),
        Some(Json::Null) => "None".to_owned(),
        Some(Json::Bool(true)) => "True".to_owned(),
        Some(Json::Bool(false)) => "False".to_owned(),
        Some(other) => other.write(),
    }
}

/// `CoreClientConnection`: the client side of one connection: a command call and the response.
pub struct CoreClientConnection {
    conn: Arc<dyn LocalConnection>,
}

impl fmt::Debug for CoreClientConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreClientConnection(..)")
    }
}

impl CoreClientConnection {
    pub fn new(conn: Box<dyn LocalConnection>) -> Self {
        Self {
            conn: Arc::from(conn),
        }
    }

    pub fn from_arc(conn: Arc<dyn LocalConnection>) -> Self {
        Self { conn }
    }

    /// `call(cmd, **args)`: the response fields (with `ok`), or the error. The request is
    /// `args` with `cmd` set last (`dict(args, cmd=cmd)`).
    ///
    /// Task 283: the request map (the password, the mnemonic) is wiped when dropped ([`Map`]);
    /// the request frame and the reply frame (the mnemonic of `create_node`) are wiped right after
    /// use (`Zeroizing`). The returned map is wiped when the caller drops it.
    pub fn call(&self, cmd: &str, args: Map) -> Result<Map, ClientError> {
        let mut req = args;
        req.insert("cmd", Json::from(cmd));
        let frame = Zeroizing::new(encode(&req)?);
        drop(req);
        self.conn.send_bytes(&frame)?;
        drop(frame);
        let raw = Zeroizing::new(self.conn.recv_bytes()?);
        let reply = decode(&raw).map_err(ClientError::BadReply)?;
        drop(raw);
        if !reply.get("ok").is_some_and(Json::truthy) {
            return Err(ClientError::Core(CoreError::new(code_text(
                reply.get("code"),
            ))));
        }
        Ok(reply)
    }

    /// The process identifier of the channel server, if the transport knows it.
    pub fn server_pid(&self) -> Option<u32> {
        self.conn.server_pid()
    }

    pub fn close(&self) {
        self.conn.close();
    }
}
