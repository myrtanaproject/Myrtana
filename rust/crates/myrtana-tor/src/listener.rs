//! Step 6.3: `OnionListener` of `onion_transport.py`: a local listener of frames on 127.0.0.1;
//! every accepted packet goes to the [`Route`] handler, its reply (if any) goes back as a frame on
//! the same connection.
//!
//! Threads, as in Python: the connections are accepted (`onion-accept`) and read (`onion-conn`)
//! in their own threads, but every call of the handler runs in ONE owning thread of the listener
//! (`onion-owner`): the packets of all connections are processed in turn, through a queue of
//! jobs. The handler is created in the owning thread by the factory given to
//! [`OnionListener::new`] (the Python contract "create the store through `run_owner`": a SQLite
//! connection is used only in the thread that created it); [`OnionListener::run_owner`] runs any
//! other job there, [`OnionListener::stop_with`] closes the store there (`stop(finalize=...)`).
//!
//! Per-connection limits (pre-audit M4): the lifetime of a connection, the number of frames, the
//! idle wait for the next frame. The frame log keeps the last [`FRAME_LOG_MAX`] records without
//! msg_id, IK, nonce or content (`test_t165_frame_log.py`). The crate has no logger: the INFO line
//! of Python is [`FrameRecord::log_line`].

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::Write;
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::{Duration, Instant};

use crate::error::{OnionError, TransportError, ValueError, texts};
use crate::frame::{L_MAX, encode_frame, read_frame_until, type_name};
use crate::node::TorNode;
use crate::onion::VIRTUAL_PORT;
use crate::transport::{Route, RouteReply};

/// `FRAME_LOG_MAX`.
pub const FRAME_LOG_MAX: usize = 200;
/// `LISTENER_MAX_CONN_LIFETIME_S`.
pub const LISTENER_MAX_CONN_LIFETIME: Duration = Duration::from_secs(60);
/// `LISTENER_MAX_FRAMES_PER_CONN`.
pub const LISTENER_MAX_FRAMES_PER_CONN: u32 = 32;
/// `LISTENER_IDLE_TIMEOUT_S`.
pub const LISTENER_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// The frame-log reason when the handler raised.
pub const REASON_ROUTE_EXCEPTION: &str = "ROUTE_EXCEPTION";
/// The frame-log reason when the handler did not finish within `route_timeout`.
pub const REASON_ROUTE_TIMEOUT: &str = "ROUTE_TIMEOUT";

/// The pause of the accept loop between two looks at a non-blocking socket (Python: the
/// accept timeout of 0.5 s); it bounds how long `stop()` waits for the accept thread.
const ACCEPT_POLL: Duration = Duration::from_millis(50);
/// `join(timeout=5)` of the threads in `stop()`.
const JOIN_WAIT: Duration = Duration::from_secs(5);

/// The arguments of `OnionListener(route, read_timeout, max_connections, host, port,
/// route_timeout, max_conn_lifetime, max_frames, idle_timeout)` after `route`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerConfig {
    pub read_timeout: Duration,
    pub max_connections: usize,
    pub host: Ipv4Addr,
    pub port: u16,
    pub route_timeout: Duration,
    pub max_conn_lifetime: Duration,
    pub max_frames: u32,
    pub idle_timeout: Duration,
}

impl Default for ListenerConfig {
    fn default() -> Self {
        ListenerConfig {
            read_timeout: L_MAX,
            max_connections: 32,
            host: Ipv4Addr::LOCALHOST,
            port: 0,
            route_timeout: L_MAX,
            max_conn_lifetime: LISTENER_MAX_CONN_LIFETIME,
            max_frames: LISTENER_MAX_FRAMES_PER_CONN,
            idle_timeout: LISTENER_IDLE_TIMEOUT,
        }
    }
}

impl ListenerConfig {
    /// The `ValueError` checks of the constructor, in the Python order.
    pub fn check(&self) -> Result<(), ValueError> {
        if self.read_timeout.is_zero() {
            return Err(ValueError(texts::READ_TIMEOUT_POSITIVE));
        }
        if self.route_timeout.is_zero() || self.route_timeout > L_MAX {
            return Err(ValueError(texts::ROUTE_TIMEOUT_RANGE));
        }
        if self.max_conn_lifetime.is_zero() {
            return Err(ValueError(texts::MAX_CONN_LIFETIME_POSITIVE));
        }
        if self.max_frames < 1 {
            return Err(ValueError(texts::MAX_FRAMES_POSITIVE));
        }
        if self.idle_timeout.is_zero() {
            return Err(ValueError(texts::IDLE_TIMEOUT_POSITIVE));
        }
        Ok(())
    }
}

/// One record of `frame_log()`: `(seq, type, action, reason, replied, reply_len)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameRecord {
    /// The number of the frame in the listener, from 1.
    pub seq: u64,
    /// `T_DATA_ENVELOPE` ... or `0x..` ([`type_name`]).
    pub ptype: String,
    pub action: Option<String>,
    pub reason: Option<String>,
    /// The handler returned a reply packet.
    pub replied: bool,
    pub reply_len: usize,
}

impl FrameRecord {
    /// The INFO line of Python: `onion: frame #<seq> type=<t> action=<a> reason=<r>
    /// reply=<True|False>/<len>` (`None` for a missing name).
    pub fn log_line(&self) -> String {
        format!(
            "onion: frame #{} type={} action={} reason={} reply={}/{}",
            self.seq,
            self.ptype,
            self.action.as_deref().unwrap_or("None"),
            self.reason.as_deref().unwrap_or("None"),
            if self.replied { "True" } else { "False" },
            self.reply_len
        )
    }
}

/// `stats`: the counters for the tests (no addresses, no content).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ListenerStats {
    pub accepted: u64,
    pub frames: u64,
    pub replies: u64,
    pub dropped: u64,
}

type Job = Box<dyn FnOnce(&mut dyn Route) + Send>;

#[derive(Default)]
struct Counters {
    accepted: AtomicU64,
    frames: AtomicU64,
    replies: AtomicU64,
    dropped: AtomicU64,
}

#[derive(Default)]
struct FrameLog {
    seq: u64,
    rows: VecDeque<FrameRecord>,
}

struct Shared {
    cfg: ListenerConfig,
    stop: AtomicBool,
    counters: Counters,
    flog: Mutex<FrameLog>,
    conns: Mutex<HashMap<u64, TcpStream>>,
    next_conn: AtomicU64,
    active: AtomicUsize,
    jobs: Mutex<Option<mpsc::Sender<Job>>>,
    conn_threads: Mutex<Vec<JoinHandle<()>>>,
}

/// A poisoned lock still guards consistent data here (every critical section is a plain
/// insert / remove / push): take it anyway instead of panicking.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

impl Shared {
    fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    fn submit(&self, job: Job) -> bool {
        match lock(&self.jobs).as_ref() {
            Some(tx) => tx.send(job).is_ok(),
            None => false,
        }
    }

    fn record(
        &self,
        ptype: String,
        action: Option<String>,
        reason: Option<String>,
        reply: Option<usize>,
    ) -> FrameRecord {
        let mut log = lock(&self.flog);
        log.seq += 1;
        let rec = FrameRecord {
            seq: log.seq,
            ptype,
            action,
            reason,
            replied: reply.is_some(),
            reply_len: reply.unwrap_or(0),
        };
        log.rows.push_back(rec.clone());
        while log.rows.len() > FRAME_LOG_MAX {
            log.rows.pop_front();
        }
        rec
    }
}

enum RouteCall {
    Done(RouteReply),
    Failed,
    Timeout,
}

/// `_call_route(packet)`: the handler in the owning thread, the wait at most `route_timeout`.
fn call_route(shared: &Arc<Shared>, packet: Vec<u8>) -> RouteCall {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::sync_channel(1);
    let job_cancelled = Arc::clone(&cancelled);
    let job_shared = Arc::clone(shared);
    let job: Job = Box::new(move |route: &mut dyn Route| {
        if job_cancelled.load(Ordering::SeqCst) {
            return; // `fut.cancel()` of a call that had not started
        }
        // `_route_owned`: after stop() the queued packets are not processed
        let out = if job_shared.stopping() {
            None
        } else {
            route.route(&packet).ok()
        };
        let _ = tx.send(out);
    });
    if !shared.submit(job) {
        return RouteCall::Failed;
    }
    match rx.recv_timeout(shared.cfg.route_timeout) {
        Ok(Some(reply)) => RouteCall::Done(reply),
        Ok(None) => RouteCall::Failed,
        Err(RecvTimeoutError::Timeout) => {
            cancelled.store(true, Ordering::SeqCst);
            RouteCall::Timeout
        }
        Err(RecvTimeoutError::Disconnected) => RouteCall::Failed,
    }
}

fn close(s: &TcpStream) {
    let _ = s.shutdown(Shutdown::Both);
}

/// `_serve(conn)` without the cleanup.
fn serve_frames(shared: &Arc<Shared>, conn: &mut TcpStream) {
    let cfg = &shared.cfg;
    let hard_deadline = Instant::now() + cfg.max_conn_lifetime;
    let mut served: u32 = 0;
    while !shared.stopping() {
        if served >= cfg.max_frames {
            return;
        }
        let now = Instant::now();
        if now >= hard_deadline {
            bump(&shared.counters.dropped);
            return;
        }
        let frame_deadline = (now + cfg.read_timeout).min(hard_deadline);
        let header_deadline = if served > 0 {
            frame_deadline.min(now + cfg.idle_timeout)
        } else {
            frame_deadline
        };
        let packet = match read_frame_until(conn, Some(header_deadline), Some(frame_deadline)) {
            Ok(Some(p)) => p,
            Ok(None) => return,
            Err(_) => {
                bump(&shared.counters.dropped);
                return;
            }
        };
        served += 1;
        bump(&shared.counters.frames);
        let ptype = type_name(&packet);
        let reply = match call_route(shared, packet) {
            RouteCall::Done(r) => r,
            RouteCall::Timeout => {
                shared.record(ptype, None, Some(REASON_ROUTE_TIMEOUT.to_owned()), None);
                bump(&shared.counters.dropped);
                return;
            }
            RouteCall::Failed => {
                shared.record(ptype, None, Some(REASON_ROUTE_EXCEPTION.to_owned()), None);
                bump(&shared.counters.dropped);
                return;
            }
        };
        let RouteReply {
            reply,
            action,
            reason,
        } = reply;
        shared.record(ptype, action, reason, reply.as_ref().map(Vec::len));
        let Some(reply) = reply else {
            continue;
        };
        let sent = (|| -> Result<(), ()> {
            let frame = encode_frame(&reply).map_err(|_| ())?;
            let left = hard_deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(());
            }
            conn.set_write_timeout(Some(cfg.read_timeout.min(left)))
                .map_err(|_| ())?;
            conn.write_all(&frame).map_err(|_| ())
        })();
        if sent.is_err() {
            bump(&shared.counters.dropped);
            return;
        }
        bump(&shared.counters.replies);
    }
}

fn serve(shared: Arc<Shared>, mut conn: TcpStream, id: u64) {
    serve_frames(&shared, &mut conn);
    lock(&shared.conns).remove(&id);
    close(&conn);
    shared.active.fetch_sub(1, Ordering::SeqCst);
}

fn accept_loop(shared: Arc<Shared>, listener: TcpListener) {
    while !shared.stopping() {
        let conn = match listener.accept() {
            Ok((c, _)) => c,
            Err(_) => {
                // WouldBlock (nothing to accept) or a transient error: look again later
                thread::sleep(ACCEPT_POLL);
                continue;
            }
        };
        if conn.set_nonblocking(false).is_err() {
            close(&conn);
            continue;
        }
        // the BoundedSemaphore of the slots
        if shared.active.load(Ordering::SeqCst) >= shared.cfg.max_connections {
            bump(&shared.counters.dropped);
            close(&conn);
            continue;
        }
        shared.active.fetch_add(1, Ordering::SeqCst);
        bump(&shared.counters.accepted);
        let id = shared.next_conn.fetch_add(1, Ordering::SeqCst);
        if let Ok(c) = conn.try_clone() {
            lock(&shared.conns).insert(id, c);
        }
        let worker = Arc::clone(&shared);
        let spawned = thread::Builder::new()
            .name("onion-conn".to_owned())
            .spawn(move || serve(worker, conn, id));
        match spawned {
            Ok(h) => {
                let mut threads = lock(&shared.conn_threads);
                threads.retain(|t| !t.is_finished());
                threads.push(h);
            }
            Err(_) => {
                // the closure (and the connection) is dropped by the failed spawn
                if let Some(c) = lock(&shared.conns).remove(&id) {
                    close(&c);
                }
                shared.active.fetch_sub(1, Ordering::SeqCst);
                bump(&shared.counters.dropped);
            }
        }
    }
    // the listening socket closes here
}

/// `OnionListener`: see the module documentation. `Drop` stops it (without a finalizer).
pub struct OnionListener {
    shared: Arc<Shared>,
    owner: Option<JoinHandle<()>>,
    owner_id: Option<ThreadId>,
    accept: Option<JoinHandle<()>>,
    port: Option<u16>,
    closed: bool,
}

impl fmt::Debug for OnionListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "OnionListener(port={:?}, running={}, closed={})",
            self.port,
            self.accept.is_some(),
            self.closed
        )
    }
}

impl OnionListener {
    /// `OnionListener(route, ...)`: checks the configuration, starts the owning thread and
    /// creates the handler there with `make_route` (the handler itself need not be `Send`).
    pub fn new<F, R>(make_route: F, cfg: ListenerConfig) -> Result<Self, ValueError>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Route + 'static,
    {
        cfg.check()?;
        let (tx, rx) = mpsc::channel::<Job>();
        let shared = Arc::new(Shared {
            cfg,
            stop: AtomicBool::new(false),
            counters: Counters::default(),
            flog: Mutex::new(FrameLog::default()),
            conns: Mutex::new(HashMap::new()),
            next_conn: AtomicU64::new(0),
            active: AtomicUsize::new(0),
            jobs: Mutex::new(Some(tx)),
            conn_threads: Mutex::new(Vec::new()),
        });
        let owner = thread::Builder::new()
            .name("onion-owner".to_owned())
            .spawn(move || {
                let mut route = make_route();
                while let Ok(job) = rx.recv() {
                    // an exception of a job does not stop the owning thread (as the executor)
                    let _ = catch_unwind(AssertUnwindSafe(|| job(&mut route)));
                }
            })
            .ok();
        if owner.is_none() {
            // no owning thread: every job fails with "the owning thread has stopped"
            *lock(&shared.jobs) = None;
        }
        let owner_id = owner.as_ref().map(|h| h.thread().id());
        Ok(OnionListener {
            shared,
            owner,
            owner_id,
            accept: None,
            port: None,
            closed: false,
        })
    }

    /// The local port after [`OnionListener::start`] (`port`).
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// `in_owner()`: the caller is the owning thread.
    pub fn in_owner(&self) -> bool {
        self.owner_id == Some(thread::current().id())
    }

    /// `run_owner(fn)`: runs `f` in the owning thread with the handler and returns its result.
    /// After `stop()`: `the listener's owning thread has stopped`.
    ///
    /// Difference from Python: from the owning thread itself Python runs `fn` at once; here the
    /// code of the owning thread already holds the handler, so the call is refused with the
    /// same text instead of waiting for itself.
    pub fn run_owner<T, F>(&self, f: F) -> Result<T, TransportError>
    where
        T: Send + 'static,
        F: FnOnce(&mut dyn Route) -> T + Send + 'static,
    {
        let stopped = || TransportError::fixed(texts::OWNER_STOPPED);
        if self.in_owner() {
            return Err(stopped());
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let job: Job = Box::new(move |route: &mut dyn Route| {
            let _ = tx.send(f(route));
        });
        if !self.shared.submit(job) {
            return Err(stopped());
        }
        rx.recv().map_err(|_| stopped())
    }

    /// `start()`: binds the listening socket, starts the accept thread; the local port.
    pub fn start(&mut self) -> Result<u16, TransportError> {
        if self.closed {
            return Err(TransportError::fixed(texts::LISTENER_STOPPED_FOR_GOOD));
        }
        if self.accept.is_some() {
            return Err(TransportError::fixed(texts::LISTENER_ALREADY_RUNNING));
        }
        let failed = || TransportError::fixed(texts::LISTEN_PORT_FAILED);
        let addr = SocketAddr::from((self.shared.cfg.host, self.shared.cfg.port));
        let listener = TcpListener::bind(addr).map_err(|_| failed())?;
        listener.set_nonblocking(true).map_err(|_| failed())?;
        let port = listener.local_addr().map_err(|_| failed())?.port();
        self.shared.stop.store(false, Ordering::SeqCst);
        let shared = Arc::clone(&self.shared);
        let handle = thread::Builder::new()
            .name("onion-accept".to_owned())
            .spawn(move || accept_loop(shared, listener))
            .map_err(|_| failed())?;
        self.accept = Some(handle);
        self.port = Some(port);
        Ok(port)
    }

    /// `publish(tor_node, virtual_port=VIRTUAL_PORT)`: ADD_ONION through the node, the virtual
    /// port -> `127.0.0.1:<port of the listener>`; the service id without `.onion`.
    pub fn publish(&self, tor_node: &mut TorNode) -> Result<String, OnionError> {
        self.publish_port(tor_node, VIRTUAL_PORT)
    }

    /// `publish(tor_node, virtual_port)`.
    pub fn publish_port(
        &self,
        tor_node: &mut TorNode,
        virtual_port: u16,
    ) -> Result<String, OnionError> {
        let Some(port) = self.port else {
            return Err(TransportError::fixed(texts::LISTENER_NOT_RUNNING).into());
        };
        let target = format!("127.0.0.1:{port}");
        Ok(tor_node.publish(Some(&[(i64::from(virtual_port), target.as_str())]))?)
    }

    /// The first part of `stop()`: the reception is stopped; `false` if it was already closed.
    fn halt(&mut self) -> bool {
        self.shared.stop.store(true, Ordering::SeqCst);
        for c in lock(&self.shared.conns).values() {
            close(c);
        }
        if let Some(h) = self.accept.take() {
            let _ = h.join();
        }
        if self.closed {
            return false;
        }
        self.closed = true;
        true
    }

    /// The last part of `stop()`: the owning thread, then the connection threads.
    fn shutdown_owner(&mut self) {
        lock(&self.shared.jobs).take();
        if let Some(h) = self.owner.take() {
            let _ = h.join();
        }
        let threads: Vec<JoinHandle<()>> = lock(&self.shared.conn_threads).drain(..).collect();
        let deadline = Instant::now() + JOIN_WAIT;
        for t in threads {
            while !t.is_finished() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            if t.is_finished() {
                let _ = t.join();
            }
        }
    }

    /// `stop()`: the reception, then the owning thread. A repeated `stop()` is harmless. From the
    /// owning thread: `stop() must not be called from the owning thread`.
    pub fn stop(&mut self) -> Result<(), TransportError> {
        if self.in_owner() {
            return Err(TransportError::fixed(texts::STOP_FROM_OWNER));
        }
        if self.halt() {
            self.shutdown_owner();
        }
        Ok(())
    }

    /// `stop(finalize=...)`: as [`OnionListener::stop`], and `finalize` runs in the owning thread
    /// after the reception stopped and before the thread stops (the store is closed where it
    /// was created). `Ok(None)` when the listener was already stopped (`finalize` not called).
    pub fn stop_with<T, F>(&mut self, finalize: F) -> Result<Option<T>, TransportError>
    where
        T: Send + 'static,
        F: FnOnce(&mut dyn Route) -> T + Send + 'static,
    {
        if self.in_owner() {
            return Err(TransportError::fixed(texts::STOP_FROM_OWNER));
        }
        if !self.halt() {
            return Ok(None);
        }
        let result = self.run_owner(finalize);
        self.shutdown_owner();
        result.map(Some)
    }

    /// `stats`.
    pub fn stats(&self) -> ListenerStats {
        let c = &self.shared.counters;
        ListenerStats {
            accepted: c.accepted.load(Ordering::Relaxed),
            frames: c.frames.load(Ordering::Relaxed),
            replies: c.replies.load(Ordering::Relaxed),
            dropped: c.dropped.load(Ordering::Relaxed),
        }
    }

    /// `frame_log()`: a copy of the last [`FRAME_LOG_MAX`] records.
    pub fn frame_log(&self) -> Vec<FrameRecord> {
        lock(&self.shared.flog).rows.iter().cloned().collect()
    }

    /// `_frame_record(ptype, action, reason, reply)` (for the tests of the log without a socket,
    /// as `test_t165_frame_log.test_frame_record_without_socket`); `reply_len` `None`: no reply.
    pub fn frame_record(
        &self,
        ptype: &str,
        action: Option<&str>,
        reason: Option<&str>,
        reply_len: Option<usize>,
    ) -> FrameRecord {
        self.shared.record(
            ptype.to_owned(),
            action.map(str::to_owned),
            reason.map(str::to_owned),
            reply_len,
        )
    }
}

impl Drop for OnionListener {
    fn drop(&mut self) {
        if !self.in_owner() {
            let _ = self.stop();
        }
    }
}
