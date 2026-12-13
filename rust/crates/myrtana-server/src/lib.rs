//! Library of the myrtana-server crate (task 234): the random source of the core.
//!
//! Task 246: the normal stop of the serving loop on a signal ([`StopSignal`], [`serve_until`]):
//! the console handler of `main` only sets the signal; a watcher thread closes the receiver of the
//! channel and aborts the open connections, so `serve_default` returns `Ok` and `main` returns
//! normally (the `Drop` of the core state stops the child tor processes).

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use myrtana_ipc::core_ipc::{CORE_IPC_ABORT_RETRY, Dispatcher, serve_default};
use myrtana_ipc::{IpcError, LocalConnection, LocalListener};
use myrtana_proto::epoch_send::EpochRandom;

/// The random source of the core: the CSPRNG of the operating system (`getrandom`; owner's
/// decision of task 234). It feeds `epoch_id`, the HPKE ephemeral keys and the other secrets
/// the core generates.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRandom;

impl EpochRandom for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) {
        // No fallback: without the OS CSPRNG the core would produce predictable keys and
        // identifiers, which breaks the confidentiality of every message. `EpochRandom::fill`
        // cannot report an error, so the only safe reaction is to stop (panic).
        getrandom::fill(buf).expect("OS random source is unavailable");
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Task 246: the request to stop the server. [`request`](Self::request) only sets a flag and
/// wakes the waiting threads: it is light enough for a console control handler. Usable as a
/// `static` (`StopSignal::new` is `const`).
#[derive(Debug, Default)]
pub struct StopSignal {
    requested: Mutex<bool>,
    wake: Condvar,
}

impl StopSignal {
    pub const fn new() -> Self {
        Self {
            requested: Mutex::new(false),
            wake: Condvar::new(),
        }
    }

    /// Sets the request (repeats change nothing) and wakes the watchers.
    pub fn request(&self) {
        *lock(&self.requested) = true;
        self.wake.notify_all();
    }

    /// The request was made.
    pub fn is_requested(&self) -> bool {
        *lock(&self.requested)
    }

    /// Waits until the request or `done`; `true` if requested.
    fn wait_requested_or(&self, done: &AtomicBool) -> bool {
        let guard = lock(&self.requested);
        let guard = self
            .wake
            .wait_while(guard, |req| !*req && !done.load(Ordering::SeqCst))
            .unwrap_or_else(PoisonError::into_inner);
        *guard
    }

    /// Waits up to `d` or until `done`; `true` if done.
    fn wait_done(&self, done: &AtomicBool, d: Duration) -> bool {
        let guard = lock(&self.requested);
        let _ = self
            .wake
            .wait_timeout_while(guard, d, |_| !done.load(Ordering::SeqCst))
            .unwrap_or_else(PoisonError::into_inner);
        done.load(Ordering::SeqCst)
    }

    /// Wakes the watchers after `done` was set (under the lock: no lost wake-up).
    fn wake_all(&self) {
        let _guard = lock(&self.requested);
        self.wake.notify_all();
    }
}

struct Tracked {
    stopped: bool,
    conns: Vec<Weak<dyn LocalConnection>>,
}

/// The receiver of [`serve_until`]: the channel receiver plus the connections it handed out,
/// so that [`stop`](Self::stop) can close the receiver and abort them.
struct StoppableListener {
    inner: Arc<dyn LocalListener>,
    tracked: Mutex<Tracked>,
}

impl StoppableListener {
    fn new(inner: Arc<dyn LocalListener>) -> Self {
        Self {
            inner,
            tracked: Mutex::new(Tracked {
                stopped: false,
                conns: Vec::new(),
            }),
        }
    }

    /// Closes the receiver (a waiting `accept` wakes with the channel error) and aborts every
    /// live connection (a blocked read fails). Repeated calls repeat the abort: a read that had
    /// not yet entered the OS call may miss one.
    fn stop(&self) {
        let live: Vec<Arc<dyn LocalConnection>> = {
            let mut t = lock(&self.tracked);
            t.stopped = true;
            t.conns.retain(|w| w.strong_count() > 0);
            t.conns.iter().filter_map(Weak::upgrade).collect()
        };
        self.inner.close();
        for c in live {
            c.abort();
        }
    }
}

impl LocalListener for StoppableListener {
    fn accept(&self) -> Result<Box<dyn LocalConnection>, IpcError> {
        let conn: Arc<dyn LocalConnection> = Arc::from(self.inner.accept()?);
        let mut t = lock(&self.tracked);
        if t.stopped {
            conn.close();
            return Err(IpcError::channel("channel closed"));
        }
        t.conns.retain(|w| w.strong_count() > 0);
        t.conns.push(Arc::downgrade(&conn));
        Ok(Box::new(TrackedConn(conn)))
    }

    fn close(&self) {
        self.inner.close();
    }
}

/// A connection handed out by [`StoppableListener`]: every call goes to the shared connection.
struct TrackedConn(Arc<dyn LocalConnection>);

impl LocalConnection for TrackedConn {
    fn recv_bytes(&self) -> Result<Vec<u8>, IpcError> {
        self.0.recv_bytes()
    }

    fn send_bytes(&self, data: &[u8]) -> Result<(), IpcError> {
        self.0.send_bytes(data)
    }

    fn peer_sid(&self) -> Option<String> {
        self.0.peer_sid()
    }

    fn peer_uid(&self) -> Option<u32> {
        self.0.peer_uid()
    }

    fn role(&self) -> Option<String> {
        self.0.role()
    }

    fn server_pid(&self) -> Option<u32> {
        self.0.server_pid()
    }

    fn abort(&self) {
        self.0.abort();
    }

    fn close(&self) {
        self.0.close();
    }
}

/// Task 246: [`serve_default`] until `stop` is requested. A watcher thread waits for the
/// request; then it closes the receiver and aborts the open connections (repeated every
/// [`CORE_IPC_ABORT_RETRY`] until the serving ends), so `serve_default` ends with `Ok` (the
/// channel error of `accept` is its normal end). A command already running is not interrupted:
/// the serving ends after it. The result is the one of `serve_default`.
pub fn serve_until(
    listener: Arc<dyn LocalListener>,
    dispatcher: &Dispatcher,
    stop: &StopSignal,
) -> Result<(), IpcError> {
    let stoppable = Arc::new(StoppableListener::new(listener));
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let watcher = std::thread::Builder::new()
            .name("server-stop".into())
            .spawn_scoped(s, || {
                if !stop.wait_requested_or(&done) {
                    return;
                }
                loop {
                    stoppable.stop();
                    if stop.wait_done(&done, CORE_IPC_ABORT_RETRY) {
                        return;
                    }
                }
            })
            .map_err(|_| IpcError::Other("stop thread could not be started".into()))?;
        let as_listener: Arc<dyn LocalListener> = stoppable.clone();
        let result = serve_default(as_listener, dispatcher);
        done.store(true, Ordering::SeqCst);
        stop.wake_all();
        let _ = watcher.join();
        result
    })
}
