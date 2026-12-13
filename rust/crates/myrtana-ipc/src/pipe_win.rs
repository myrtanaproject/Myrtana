//! The Windows named pipe of the local channel (`local_ipc_win.py`, step 7.3).
//!
//! Protection, as the reference:
//!   - the DACL of the pipe is protected (`D:P`), one entry with full access for the account of
//!     the process and for each allowed SID;
//!   - `FILE_FLAG_FIRST_PIPE_INSTANCE`: if the name is taken, creation fails (no joining someone
//!     else's pipe);
//!   - `PIPE_REJECT_REMOTE_CLIENTS`: network connections are rejected;
//!   - the client SID is read by impersonation and checked against the allowed list; a foreign
//!     client is disconnected, its messages are not read;
//!   - the client connects at the identification level (`SECURITY_IDENTIFICATION`): the server
//!     learns its SID but cannot act on its behalf; the client checks that the owner of the
//!     server process is in its allowed list;
//!   - handles are not inherited.
//!
//! All Win32 calls are in `myrtana-memlock::peer_sid`; this module has no `unsafe`. Errors carry
//! the operation and the Win32 code only: no pipe name, no SID.

use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use myrtana_memlock as ml;

use crate::local_ipc::{
    IpcError, LocalConnection, LocalListener, check_name, check_sids, os_error, read_frame,
    read_some, write_frame,
};

/// `PIPE_PREFIX`.
pub const PIPE_PREFIX: &str = r"\\.\pipe\";
/// The default wait for a free pipe instance in [`connect`] (`timeout_ms=5000`).
pub const CONNECT_TIMEOUT_MS: u32 = 5000;
/// `SECURITY_IDENTIFICATION` (winbase.h): the impersonation level of the client end; the
/// standard library adds `SECURITY_SQOS_PRESENT` itself.
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `current_user_sid()`: the SID of the account of the process.
pub fn current_user_sid() -> Result<String, IpcError> {
    ml::current_user_sid().map_err(|e| os_error("process token", &e))
}

/// One pipe connection: messages with a 4-byte length (`WindowsPipeConnection`).
pub struct PipeConnection {
    /// The pipe handle; taken out by `close` (a read in progress keeps its own reference, so
    /// the handle is closed when it returns).
    file: Mutex<Option<Arc<File>>>,
    peer: Option<String>,
    server: bool,
    server_pid: Option<u32>,
    aborted: AtomicBool,
    /// The native id of the thread blocked in a read, 0 if none.
    reader_tid: AtomicU32,
    /// Task 287 (F8): the native id of the thread blocked in a write, 0 if none.
    writer_tid: AtomicU32,
}

impl PipeConnection {
    fn new(file: File, peer: Option<String>, server: bool, server_pid: Option<u32>) -> Self {
        Self {
            file: Mutex::new(Some(Arc::new(file))),
            peer,
            server,
            server_pid,
            aborted: AtomicBool::new(false),
            reader_tid: AtomicU32::new(0),
            writer_tid: AtomicU32::new(0),
        }
    }

    fn handle(&self) -> Result<Arc<File>, IpcError> {
        lock(&self.file)
            .clone()
            .ok_or_else(|| IpcError::channel("connection closed"))
    }

    fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::SeqCst)
    }
}

impl std::fmt::Debug for PipeConnection {
    /// No SID and no handle value.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipeConnection")
            .field("server", &self.server)
            .field("peer_sid", &self.peer.is_some())
            .finish_non_exhaustive()
    }
}

impl LocalConnection for PipeConnection {
    fn recv_bytes(&self) -> Result<Vec<u8>, IpcError> {
        let file = self.handle()?;
        self.reader_tid
            .store(ml::current_thread_id(), Ordering::SeqCst);
        let r = read_frame(|buf| read_some(&*file, buf, || self.is_aborted()));
        self.reader_tid.store(0, Ordering::SeqCst);
        r
    }

    fn send_bytes(&self, data: &[u8]) -> Result<(), IpcError> {
        let file = self.handle()?;
        self.writer_tid
            .store(ml::current_thread_id(), Ordering::SeqCst);
        let r = write_frame(&*file, data, || self.is_aborted());
        self.writer_tid.store(0, Ordering::SeqCst);
        r
    }

    fn peer_sid(&self) -> Option<String> {
        self.peer.clone()
    }

    /// Client end: the process identifier of the server read at connect time; `None` on the
    /// server end.
    fn server_pid(&self) -> Option<u32> {
        self.server_pid
    }

    /// L9: unblocks a read waiting in another thread (`CancelSynchronousIo` on that thread);
    /// later reads fail. A read that has not yet entered `ReadFile` may be missed: the caller
    /// repeats `abort` (the watchdog does). Task 287 (F8): a write blocked in another thread
    /// (`WriteFile` to a client that does not read) is cancelled the same way; later writes fail.
    fn abort(&self) {
        self.aborted.store(true, Ordering::SeqCst);
        if lock(&self.file).is_none() {
            return;
        }
        let reader = self.reader_tid.load(Ordering::SeqCst);
        if reader != 0 {
            ml::cancel_thread_io(reader);
        }
        let writer = self.writer_tid.load(Ordering::SeqCst);
        if writer != 0 && writer != reader {
            ml::cancel_thread_io(writer);
        }
    }

    fn close(&self) {
        let Some(file) = lock(&self.file).take() else {
            return;
        };
        if self.server {
            let _ = ml::disconnect_pipe(&file);
        }
        drop(file);
    }
}

impl Drop for PipeConnection {
    fn drop(&mut self) {
        self.close();
    }
}

struct ListenerState {
    closed: bool,
    pending: Option<File>,
}

/// The receiver (`WindowsPipeListener`): one waiting pipe instance; `accept` hands over a client
/// with an allowed SID.
pub struct PipeListener {
    path: String,
    own: String,
    allowed: Vec<String>,
    state: Mutex<ListenerState>,
}

impl std::fmt::Debug for PipeListener {
    /// No name and no SID.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PipeListener(..)")
    }
}

impl PipeListener {
    /// Creates the first instance of the pipe `\\.\pipe\<name>`. `allowed_sids`: the client
    /// SIDs allowed to connect; `None`: only the account of the process.
    pub fn new(name: &str, allowed_sids: Option<&[String]>) -> Result<Self, IpcError> {
        check_name(name)?;
        let own = current_user_sid()?;
        let allowed = match allowed_sids {
            Some(s) => check_sids(s)?,
            None => vec![own.clone()],
        };
        let mut me = Self {
            path: format!("{PIPE_PREFIX}{name}"),
            own,
            allowed,
            state: Mutex::new(ListenerState {
                closed: false,
                pending: None,
            }),
        };
        let first = me.create(true)?;
        me.state
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .pending = Some(first);
        Ok(me)
    }

    fn create(&self, first: bool) -> Result<File, IpcError> {
        // DACL: the process account and each SID of the role list (checked by format).
        let mut sids: Vec<&str> = vec![self.own.as_str()];
        let mut others: Vec<&str> = self
            .allowed
            .iter()
            .map(String::as_str)
            .filter(|s| *s != self.own)
            .collect();
        others.sort_unstable();
        others.dedup();
        sids.extend(others);
        ml::create_pipe(&self.path, first, &sids).map_err(|e| os_error("channel creation", &e))
    }

    fn drop_handle(h: File) {
        let _ = ml::disconnect_pipe(&h);
        drop(h);
    }
}

impl LocalListener for PipeListener {
    fn accept(&self) -> Result<Box<dyn LocalConnection>, IpcError> {
        loop {
            let h = {
                let mut st = lock(&self.state);
                if st.closed {
                    return Err(IpcError::channel("channel closed"));
                }
                st.pending.take()
            };
            let Some(h) = h else {
                return Err(IpcError::channel("channel is not ready to receive"));
            };
            if let Err(e) = ml::connect_pipe(&h) {
                drop(h);
                if lock(&self.state).closed {
                    return Err(IpcError::channel("channel closed"));
                }
                return Err(os_error("waiting for a client", &e));
            }
            {
                let mut st = lock(&self.state);
                if st.closed {
                    Self::drop_handle(h);
                    return Err(IpcError::channel("channel closed"));
                }
                match self.create(false) {
                    Ok(next) => st.pending = Some(next),
                    Err(e) => {
                        Self::drop_handle(h);
                        return Err(e);
                    }
                }
            }
            let sid = ml::pipe_client_sid(&h).ok();
            match sid {
                Some(sid) if self.allowed.contains(&sid) => {
                    return Ok(Box::new(PipeConnection::new(h, Some(sid), true, None)));
                }
                // A foreign or unknown client: disconnect, messages are not read.
                _ => Self::drop_handle(h),
            }
        }
    }

    fn close(&self) {
        {
            let mut st = lock(&self.state);
            if st.closed {
                return;
            }
            st.closed = true;
        }
        // Wake a possibly waiting accept: a short connection to the current instance.
        if let Ok(poke) = OpenOptions::new().read(true).write(true).open(&self.path) {
            drop(poke);
        }
        let h = lock(&self.state).pending.take();
        if let Some(h) = h {
            Self::drop_handle(h);
        }
    }
}

impl Drop for PipeListener {
    fn drop(&mut self) {
        self.close();
    }
}

/// `connect(name, timeout_ms, allowed_server_sids)`: the client connection to the pipe.
///
/// `allowed_server_sids`: the SIDs allowed to own the server process (the server role); `None`:
/// only the account of the process. A server with a foreign SID: refusal, the connection is
/// closed.
pub fn connect(
    name: &str,
    timeout_ms: u32,
    allowed_server_sids: Option<&[String]>,
) -> Result<PipeConnection, IpcError> {
    check_name(name)?;
    let sids = match allowed_server_sids {
        Some(s) => check_sids(s)?,
        None => vec![current_user_sid()?],
    };
    let path = format!("{PIPE_PREFIX}{name}");
    ml::wait_pipe(&path, timeout_ms);
    // Identification level: the server can learn the client's SID but cannot act on its behalf.
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(&path)
        .map_err(|e| os_error("connection to the channel", &e))?;
    let server_pid = ml::pipe_server_pid(&file)
        .map_err(|e| os_error("channel server process identifier", &e))?;
    let server =
        ml::process_user_sid(server_pid).map_err(|e| os_error("channel server token", &e))?;
    if !sids.contains(&server) {
        return Err(IpcError::channel(
            "channel server is not in the list of allowed SIDs",
        ));
    }
    // L8: the server process identifier, so that a caller that started the server itself can
    // check that the channel is held by that process.
    Ok(PipeConnection::new(file, None, false, Some(server_pid)))
}
