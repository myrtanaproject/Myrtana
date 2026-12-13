//! The core client of the window and of `myrtana-cli` (`core_client.py`, step 7.5), with the
//! bounded call of the launchers (`tools\run_chat_ui.py`: `CALL_TIMEOUT_S`, `ERR_CORE_BUSY`,
//! `_bounded_call`).
//!
//! The core serves one client connection at a time (`serve`): while another window holds its
//! connection, a request gets no answer. [`CoreClient::call_bounded`] waits at most
//! [`CALL_TIMEOUT_S`] seconds and then fails with [`ClientError::Busy`], whose text is
//! [`ERR_CORE_BUSY`]; the connection is then dropped (the request thread may stay blocked until
//! the core answers or the process exits, as the daemon thread of the reference).
//!
//! A core error is [`ClientError::Core`] with a code (`BAD_ARG`, `NODE_NOT_OPEN`, ...). The
//! error text contains no secrets.

use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::core_ipc::{CODE_NOT_CONNECTED, ClientError, CoreClientConnection, CoreError};
use crate::json::Map;
use crate::local_ipc::{IpcError, LocalConnection, ROLE_CORE, connect_client};

/// `DEFAULT_PIPE`: the default channel name of the core.
pub const DEFAULT_PIPE: &str = "colony";

/// `CALL_TIMEOUT_S`: the bound of one request to the core (s).
pub const CALL_TIMEOUT_S: u64 = 15;

/// `ERR_CORE_BUSY`: the text when the core did not answer in time.
/// Python text (`run_chat_ui.py`), deviation R55: "The core did not answer. Another window may be
/// connected to it (close the node window and try again), or the core is not running."
pub const ERR_CORE_BUSY: &str = "The core did not answer. It may be busy (for example, starting Tor) \
or another window may be connected. Try again in a few seconds.";

/// `_bounded_call(fn, timeout)`: `f()` in a separate thread, waiting at most `timeout`.
/// `Some(result)`, or `None` on timeout (the thread may stay blocked). A panic of `f` is resumed
/// in the calling thread (Python passes the exception on).
pub fn bounded_call<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
    timeout: Duration,
) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    let spawned = thread::Builder::new()
        .name("core-request".into())
        .spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
            let _ = tx.send(r);
        });
    if spawned.is_err() {
        return None;
    }
    match rx.recv_timeout(timeout) {
        Ok(Ok(v)) => Some(v),
        Ok(Err(panic)) => std::panic::resume_unwind(panic),
        Err(_) => None,
    }
}

/// `CoreClient`: the connection to the core channel `pipe` (server role `core`).
pub struct CoreClient {
    pipe: String,
    conn: Option<Arc<CoreClientConnection>>,
}

impl std::fmt::Debug for CoreClient {
    /// No channel name.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreClient")
            .field("connected", &self.conn.is_some())
            .finish()
    }
}

impl CoreClient {
    pub fn new(pipe: impl Into<String>) -> Self {
        Self {
            pipe: pipe.into(),
            conn: None,
        }
    }

    /// Connects to the channel (once; a connected client stays as it is).
    pub fn connect(&mut self) -> Result<(), IpcError> {
        if self.conn.is_none() {
            let c = connect_client(&self.pipe, ROLE_CORE)?;
            self.conn = Some(Arc::new(CoreClientConnection::new(c)));
        }
        Ok(())
    }

    /// Uses an already open connection (tests, a transport other than the platform channel).
    pub fn with_connection(pipe: impl Into<String>, conn: Box<dyn LocalConnection>) -> Self {
        Self {
            pipe: pipe.into(),
            conn: Some(Arc::new(CoreClientConnection::new(conn))),
        }
    }

    /// `true` after a successful [`connect`](CoreClient::connect) and before
    /// [`close`](CoreClient::close).
    pub fn is_connected(&self) -> bool {
        self.conn.is_some()
    }

    /// `call(cmd, **args)`; not connected: `CoreError("NOT_CONNECTED")`. No time bound.
    pub fn call(&self, cmd: &str, args: Map) -> Result<Map, ClientError> {
        let Some(conn) = &self.conn else {
            return Err(ClientError::Core(CoreError::new(CODE_NOT_CONNECTED)));
        };
        conn.call(cmd, args)
    }

    /// [`call`](CoreClient::call) bounded by `timeout`; no answer in time:
    /// [`ClientError::Busy`] ([`ERR_CORE_BUSY`]) and the client is no longer connected.
    pub fn call_bounded(
        &mut self,
        cmd: &str,
        args: Map,
        timeout: Duration,
    ) -> Result<Map, ClientError> {
        let Some(conn) = self.conn.clone() else {
            return Err(ClientError::Core(CoreError::new(CODE_NOT_CONNECTED)));
        };
        let cmd = cmd.to_owned();
        match bounded_call(move || conn.call(&cmd, args), timeout) {
            Some(r) => r,
            None => {
                // The request thread still holds the connection: drop ours.
                if let Some(c) = self.conn.take() {
                    c.close();
                }
                Err(ClientError::Busy)
            }
        }
    }

    /// [`call_bounded`](CoreClient::call_bounded) with [`CALL_TIMEOUT_S`].
    pub fn call_default(&mut self, cmd: &str, args: Map) -> Result<Map, ClientError> {
        self.call_bounded(cmd, args, Duration::from_secs(CALL_TIMEOUT_S))
    }

    /// The process identifier of the core holding the channel (L8), or `None` if unknown or not
    /// connected.
    pub fn server_pid(&self) -> Option<u32> {
        self.conn.as_ref().and_then(|c| c.server_pid())
    }

    pub fn close(&mut self) {
        if let Some(c) = self.conn.take() {
            c.close();
        }
    }
}

impl Drop for CoreClient {
    fn drop(&mut self) {
        self.close();
    }
}
