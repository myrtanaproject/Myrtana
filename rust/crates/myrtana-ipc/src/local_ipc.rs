//! The transport interface of the local channel without OS binding (`local_ipc.py`, step 7.2).
//!
//! The interface does not depend on the OS; the differences are only in the implementation:
//!   - Windows: the named pipe (`pipe_win`, `local_ipc_win.py`);
//!   - Unix: the Unix domain socket (`socket_unix`; Python moved it to a separate package and
//!     has no reference: written here by the plan of step 7.4).
//!
//! Frame of both transports: 4 bytes of length (big-endian) + the message; the length is at most
//! [`MAX_MESSAGE`].

use std::fmt;
use std::io::{self, Read, Write};

use zeroize::Zeroizing;

/// A local channel error or a missing platform implementation (`LocalIPCError`), or another
/// failure (any other Python exception: it ends the serving loop with an error). The text has
/// no secrets, no channel name, no path and no SID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcError {
    /// `LocalIPCError`.
    Channel(String),
    /// Any other failure (Python: an exception other than `LocalIPCError`).
    Other(String),
}

impl IpcError {
    /// A `LocalIPCError` with the text `msg`.
    pub fn channel(msg: impl Into<String>) -> Self {
        IpcError::Channel(msg.into())
    }

    /// The text of the error.
    pub fn message(&self) -> &str {
        match self {
            IpcError::Channel(m) | IpcError::Other(m) => m,
        }
    }

    /// `true` for a `LocalIPCError`.
    pub fn is_channel(&self) -> bool {
        matches!(self, IpcError::Channel(_))
    }
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for IpcError {}

/// `"<what> (OS code N)"`: only the operation and the OS code (Python: `"<what> (Win32 code N)"`
/// on Windows).
pub(crate) fn os_error(what: &str, e: &io::Error) -> IpcError {
    let label = if cfg!(windows) {
        "Win32 code"
    } else {
        "OS code"
    };
    IpcError::Channel(format!(
        "{what} ({label} {})",
        e.raw_os_error().unwrap_or(0)
    ))
}

/// One local channel connection: whole messages, bytes (`LocalConnection`).
///
/// The methods take `&self`: the idle watchdog of [`crate::serve`] calls [`abort`] from another
/// thread while the serving thread is blocked in [`recv_bytes`].
///
/// [`abort`]: LocalConnection::abort
/// [`recv_bytes`]: LocalConnection::recv_bytes
pub trait LocalConnection: Send + Sync {
    /// The next whole message. A closed or aborted connection: `IpcError::Channel`.
    fn recv_bytes(&self) -> Result<Vec<u8>, IpcError>;

    /// Sends one whole message.
    fn send_bytes(&self, data: &[u8]) -> Result<(), IpcError>;

    /// The SID of the client (Windows server end), if the platform knows it; otherwise `None`.
    fn peer_sid(&self) -> Option<String>;

    /// The user id of the peer (Unix, `SO_PEERCRED`), if the platform knows it; otherwise `None`.
    /// Not in the Python interface (it has no POSIX channel).
    fn peer_uid(&self) -> Option<u32> {
        None
    }

    /// The role of the connection, if the connection knows it (`peer_of`: attribute `role`).
    fn role(&self) -> Option<String> {
        None
    }

    /// Client end: the process identifier of the channel server (L8); `None` if unknown.
    fn server_pid(&self) -> Option<u32> {
        None
    }

    /// Unblocks a [`recv_bytes`](LocalConnection::recv_bytes) waiting in another thread; later
    /// reads fail. The default is [`close`](LocalConnection::close) (`_abort_connection`).
    fn abort(&self) {
        self.close();
    }

    /// Closes the connection; repeated calls do nothing.
    fn close(&self);
}

/// The receiver of the local channel (`LocalListener`): [`accept`](LocalListener::accept)
/// returns a connection whose peer passed the check of the transport.
pub trait LocalListener: Send + Sync {
    /// Waits for the next allowed client. After [`close`](LocalListener::close):
    /// `IpcError::Channel("channel closed")`.
    fn accept(&self) -> Result<Box<dyn LocalConnection>, IpcError>;

    /// Closes the receiver and wakes a waiting `accept`.
    fn close(&self);
}

/// The limit of one message of the transport (`MAX_MESSAGE`, 1 MiB).
pub const MAX_MESSAGE: usize = 1 << 20;

/// `ROLE_WINDOW`, `ROLE_CORE`, `ROLE_CHANNEL`.
pub const ROLE_WINDOW: &str = "window";
pub const ROLE_CORE: &str = "core";
pub const ROLE_CHANNEL: &str = "channel";
/// `ROLES`.
pub const ROLES: [&str; 3] = [ROLE_WINDOW, ROLE_CORE, ROLE_CHANNEL];

/// A channel role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Window,
    Core,
    Channel,
}

impl Role {
    /// The role name: `"window"`, `"core"`, `"channel"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Window => ROLE_WINDOW,
            Role::Core => ROLE_CORE,
            Role::Channel => ROLE_CHANNEL,
        }
    }

    /// The name of the environment variable with the SID list of the role
    /// (`MYRTANA_SIDS_WINDOW`, `MYRTANA_SIDS_CORE`, `MYRTANA_SIDS_CHANNEL`).
    pub fn sids_env_var(self) -> String {
        format!("{SIDS_ENV_PREFIX}{}", self.as_str().to_uppercase())
    }
}

/// `check_role`: the role by name. Error without the role value in the text.
pub fn check_role(role: &str) -> Result<Role, IpcError> {
    match role {
        ROLE_WINDOW => Ok(Role::Window),
        ROLE_CORE => Ok(Role::Core),
        ROLE_CHANNEL => Ok(Role::Channel),
        _ => Err(IpcError::channel("unknown channel role")),
    }
}

/// `SIDS_ENV_PREFIX`: the prefix of the environment variables with the allowed SIDs of a role.
pub const SIDS_ENV_PREFIX: &str = "MYRTANA_SIDS_";

/// `allowed_sids_from_env(role)` with the process environment.
pub fn allowed_sids_from_env(role: Role) -> Result<Option<Vec<String>>, IpcError> {
    allowed_sids_from(role, |name| {
        std::env::var_os(name).map(|v| v.to_string_lossy().into_owned())
    })
}

/// `allowed_sids_from_env(role, environ)`: the allowed SIDs of the role from `env` (a lookup of
/// a variable by name). `None`: the variable is not set or blank (the process account is used).
/// An invalid SID: an error without its text.
pub fn allowed_sids_from(
    role: Role,
    env: impl Fn(&str) -> Option<String>,
) -> Result<Option<Vec<String>>, IpcError> {
    let var = role.sids_env_var();
    let Some(raw) = env(&var) else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let sids: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if sids.is_empty() {
        return Err(IpcError::Channel(format!("empty SID list in {var}")));
    }
    if !sids.iter().all(|s| myrtana_memlock::is_sid_string(s)) {
        return Err(IpcError::Channel(format!("invalid SID in {var}")));
    }
    Ok(Some(sids))
}

/// `check_sids`: a non-empty list of strings of the form `S-1-…`.
pub fn check_sids(sids: &[String]) -> Result<Vec<String>, IpcError> {
    if sids.is_empty() {
        return Err(IpcError::channel(
            "the list of allowed SIDs must be a non-empty list, tuple or set",
        ));
    }
    if !sids.iter().all(|s| myrtana_memlock::is_sid_string(s)) {
        return Err(IpcError::channel("invalid SID in the list of allowed SIDs"));
    }
    Ok(sids.to_vec())
}

/// `_check_name` (`NAME_RE = ^[A-Za-z0-9_.-]{1,128}$`): the channel name. The name does not go
/// into the error text.
pub fn check_name(name: &str) -> Result<(), IpcError> {
    let ok = (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(IpcError::channel("invalid channel name"))
    }
}

/// `open_listener(name, role)`: the receiver of role `role` for the current platform.
///
/// Windows: the named pipe; allowed client SIDs: the role variable (`MYRTANA_SIDS_<ROLE>`), or
/// the account of the process. Unix: the Unix socket `socket_unix::socket_path(name)`; allowed
/// peer: the effective user of the process. `name` does not get into error texts.
pub fn open_listener(name: &str, role: &str) -> Result<Box<dyn LocalListener>, IpcError> {
    let role = check_role(role)?;
    sys::open_listener(name, role)
}

/// `connect_client(name, role)`: the client connection to the channel of the platform.
///
/// `role` is the role of the channel SERVER. Windows: the owner of the server process must be in
/// the SID list of this role (`MYRTANA_SIDS_<ROLE>`) or, without it, the account of the process.
/// Unix: the server must run under the effective user of the process. Another owner: refusal,
/// the connection is closed.
pub fn connect_client(name: &str, role: &str) -> Result<Box<dyn LocalConnection>, IpcError> {
    let role = check_role(role)?;
    sys::connect_client(name, role)
}

#[cfg(windows)]
mod sys {
    use super::{IpcError, LocalConnection, LocalListener, Role, allowed_sids_from_env};
    use crate::pipe_win;

    pub(super) fn open_listener(
        name: &str,
        role: Role,
    ) -> Result<Box<dyn LocalListener>, IpcError> {
        let sids = allowed_sids_from_env(role)?;
        Ok(Box::new(pipe_win::PipeListener::new(
            name,
            sids.as_deref(),
        )?))
    }

    pub(super) fn connect_client(
        name: &str,
        role: Role,
    ) -> Result<Box<dyn LocalConnection>, IpcError> {
        let sids = allowed_sids_from_env(role)?;
        Ok(Box::new(pipe_win::connect(
            name,
            pipe_win::CONNECT_TIMEOUT_MS,
            sids.as_deref(),
        )?))
    }
}

#[cfg(unix)]
mod sys {
    use super::{IpcError, LocalConnection, LocalListener, Role, check_name};
    use crate::socket_unix;

    pub(super) fn open_listener(
        name: &str,
        _role: Role,
    ) -> Result<Box<dyn LocalListener>, IpcError> {
        check_name(name)?;
        let path = socket_unix::socket_path(name)?;
        Ok(Box::new(socket_unix::UnixSocketListener::bind(
            &path, None,
        )?))
    }

    pub(super) fn connect_client(
        name: &str,
        _role: Role,
    ) -> Result<Box<dyn LocalConnection>, IpcError> {
        check_name(name)?;
        let path = socket_unix::socket_path(name)?;
        Ok(Box::new(socket_unix::connect(&path, None)?))
    }
}

#[cfg(not(any(windows, unix)))]
mod sys {
    use super::{IpcError, LocalConnection, LocalListener, Role};

    fn unavailable() -> IpcError {
        IpcError::channel("local channel (unknown platform): not implemented")
    }

    pub(super) fn open_listener(
        _name: &str,
        _role: Role,
    ) -> Result<Box<dyn LocalListener>, IpcError> {
        Err(unavailable())
    }

    pub(super) fn connect_client(
        _name: &str,
        _role: Role,
    ) -> Result<Box<dyn LocalConnection>, IpcError> {
        Err(unavailable())
    }
}

/// Writes one frame (4-byte big-endian length + `data`) to `w`.
///
/// Task 287 (F8 of the second audit): `aborted()` is checked before every write and after a
/// failed one, so a write cancelled by [`LocalConnection::abort`] (the write timeout of
/// `core_ipc::serve_connection`) ends with `"connection aborted"` and is not repeated.
#[cfg_attr(not(any(windows, unix)), allow(dead_code))]
pub(crate) fn write_frame(
    mut w: impl Write,
    data: &[u8],
    aborted: impl Fn() -> bool,
) -> Result<(), IpcError> {
    if data.len() > MAX_MESSAGE {
        return Err(IpcError::channel("message exceeds the limit"));
    }
    // MAX_MESSAGE < 2^32: the length fits in the header.
    // Task 283 (SEC-01): the copy of the message (the password, the mnemonic) is reserved once
    // and wiped on every return (`Zeroizing`).
    let mut frame = Zeroizing::new(Vec::with_capacity(4 + data.len()));
    frame.extend_from_slice(&(data.len() as u32).to_be_bytes());
    frame.extend_from_slice(data);
    let mut off = 0;
    while off < frame.len() {
        if aborted() {
            return Err(IpcError::channel("connection aborted"));
        }
        match w.write(&frame[off..]) {
            Ok(0) => return Err(IpcError::channel("channel write made no progress")),
            Ok(n) => off += n,
            Err(_) if aborted() => return Err(IpcError::channel("connection aborted")),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                return Err(IpcError::channel("connection closed"));
            }
            Err(e) => return Err(os_error("channel write", &e)),
        }
    }
    Ok(())
}

/// Reads one frame from `read` (a function that reads into a buffer, as `Read::read`): the
/// message, or `"message exceeds the limit"` for a length over [`MAX_MESSAGE`].
#[cfg_attr(not(any(windows, unix)), allow(dead_code))]
pub(crate) fn read_frame(
    mut read: impl FnMut(&mut [u8]) -> Result<usize, IpcError>,
) -> Result<Vec<u8>, IpcError> {
    let mut hdr = [0u8; 4];
    read_exact(&mut read, &mut hdr)?;
    let n = u32::from_be_bytes(hdr) as usize;
    if n > MAX_MESSAGE {
        return Err(IpcError::channel("message exceeds the limit"));
    }
    // Task 283 (SEC-01): a frame cut short is wiped (`Zeroizing`); a whole one goes to the caller,
    // which wipes it after use (`core_ipc`: `serve_connection`, `CoreClientConnection::call`).
    let mut buf = Zeroizing::new(vec![0u8; n]);
    read_exact(&mut read, &mut buf)?;
    Ok(std::mem::take(&mut *buf))
}

fn read_exact(
    read: &mut impl FnMut(&mut [u8]) -> Result<usize, IpcError>,
    buf: &mut [u8],
) -> Result<(), IpcError> {
    let mut got = 0;
    while got < buf.len() {
        let n = read(&mut buf[got..])?;
        if n == 0 {
            return Err(IpcError::channel("connection closed"));
        }
        got += n;
    }
    Ok(())
}

/// One `Read::read` call mapped to the channel errors: interrupted calls are repeated; end of
/// stream is `Ok(0)`; `aborted()` true after a failure: `"connection aborted"`.
#[cfg_attr(not(any(windows, unix)), allow(dead_code))]
pub(crate) fn read_some(
    mut r: impl Read,
    buf: &mut [u8],
    aborted: impl Fn() -> bool,
) -> Result<usize, IpcError> {
    loop {
        if aborted() {
            return Err(IpcError::channel("connection aborted"));
        }
        match r.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) if aborted() => return Err(IpcError::channel("connection aborted")),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::UnexpectedEof
                ) =>
            {
                return Err(IpcError::channel("connection closed"));
            }
            Err(e) => return Err(os_error("channel read", &e)),
        }
    }
}
