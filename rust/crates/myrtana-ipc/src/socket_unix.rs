//! The Unix domain socket of the local channel (step 7.4). Python moved the POSIX channel to a
//! separate package and has no reference; this module follows the plan of step 7.4 and the
//! protection of the Windows pipe:
//!   - the socket file gets mode `0600` right after `bind`;
//!   - an existing live socket at the path is not replaced (as `FILE_FLAG_FIRST_PIPE_INSTANCE`);
//!     a stale one (nobody listens) is removed;
//!   - the server checks the user of each client by `SO_PEERCRED` (Linux;
//!     `myrtana-memlock::peer_cred`): a foreign or unknown client is closed, its messages are
//!     not read. The window between `bind` and `chmod` is covered by this check;
//!   - the client checks that the server runs under an allowed user (`SO_PEERCRED` on its end);
//!   - task 285 (SEC-15): the socket lives in a private folder of the user (mode `0700`, owner
//!     checked): `$XDG_RUNTIME_DIR/myrtana` or `$HOME/.local/share/myrtana`, never the shared
//!     temporary directory; `close` removes the path only while it names the bound socket.
//!
//! macOS (`getpeereid`) is postponed by the owner: there the credentials are unknown and every
//! peer is refused. Errors carry the operation and the OS code only: no path, no user id.

use std::fs;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use myrtana_memlock as ml;

use crate::local_ipc::{
    IpcError, LocalConnection, LocalListener, os_error, read_frame, read_some, write_frame,
};

/// The mode of the socket file.
pub const SOCKET_MODE: u32 = 0o600;

/// Task 285 (SEC-15): the mode of the folder of the sockets.
pub const SOCKET_DIR_MODE: u32 = 0o700;

/// Task 285 (SEC-15): the folder of the sockets, not created: `$XDG_RUNTIME_DIR/myrtana` if the
/// variable is an absolute path, otherwise `$HOME/.local/share/myrtana` (`HOME` absolute). Never
/// the shared temporary directory: neither set is an error. `xdg` / `home` are the values of the
/// variables (parameters for the tests: changing the environment needs `unsafe` in edition 2024).
pub fn socket_dir_with(
    xdg: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Result<PathBuf, IpcError> {
    let absolute = |v: Option<std::ffi::OsString>| v.map(PathBuf::from).filter(|p| p.is_absolute());
    if let Some(run) = absolute(xdg) {
        return Ok(run.join("myrtana"));
    }
    match absolute(home) {
        Some(h) => Ok(h.join(".local").join("share").join("myrtana")),
        None => Err(IpcError::channel(
            "no folder for the channel: neither XDG_RUNTIME_DIR nor HOME is an absolute path",
        )),
    }
}

/// Task 285 (SEC-15): creates `dir` with mode `0700` (its parents with the default mode) or
/// accepts an existing one: a real folder (not a link), owned by the effective user of the
/// process; a wider mode is narrowed to `0700`. Errors carry no path and no user id.
pub fn ensure_private_dir(dir: &Path) -> Result<(), IpcError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent).map_err(|e| os_error("channel folder creation", &e))?;
    }
    match fs::DirBuilder::new().mode(SOCKET_DIR_MODE).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(os_error("channel folder creation", &e)),
    }
    let meta = fs::symlink_metadata(dir).map_err(|e| os_error("channel folder", &e))?;
    if !meta.file_type().is_dir() {
        return Err(IpcError::channel("channel folder is not a folder"));
    }
    if meta.uid() != current_uid() {
        return Err(IpcError::channel("channel folder belongs to another user"));
    }
    if meta.permissions().mode() & 0o777 != SOCKET_DIR_MODE {
        fs::set_permissions(dir, fs::Permissions::from_mode(SOCKET_DIR_MODE))
            .map_err(|e| os_error("channel folder access rights", &e))?;
    }
    Ok(())
}

/// The socket path of the channel `name`: `<folder>/myrtana-<name>.sock`, the folder of
/// [`socket_dir_with`] for the environment of the process, created or checked by
/// [`ensure_private_dir`] (task 285, SEC-15: a private `0700` folder of the user instead of the
/// shared temporary directory). The name is checked by the caller (`check_name`).
///
/// The file name stays `myrtana-<name>.sock` (no PID or random suffix): the client finds the
/// server by the channel name alone; in a `0700` folder of the user no other user can create or
/// hold that name.
pub fn socket_path(name: &str) -> Result<PathBuf, IpcError> {
    let dir = socket_dir_with(
        std::env::var_os("XDG_RUNTIME_DIR"),
        std::env::var_os("HOME"),
    )?;
    ensure_private_dir(&dir)?;
    Ok(dir.join(format!("myrtana-{name}.sock")))
}

/// The effective user id of the process.
pub fn current_uid() -> u32 {
    ml::current_euid()
}

/// One socket connection: messages with a 4-byte length.
pub struct UnixSocketConnection {
    stream: UnixStream,
    peer_uid: Option<u32>,
    server_pid: Option<u32>,
    aborted: AtomicBool,
    closed: AtomicBool,
}

impl std::fmt::Debug for UnixSocketConnection {
    /// No user id and no path.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnixSocketConnection")
            .field("peer_uid", &self.peer_uid.is_some())
            .finish_non_exhaustive()
    }
}

impl UnixSocketConnection {
    fn new(stream: UnixStream, peer_uid: Option<u32>, server_pid: Option<u32>) -> Self {
        Self {
            stream,
            peer_uid,
            server_pid,
            aborted: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        }
    }
}

impl LocalConnection for UnixSocketConnection {
    fn recv_bytes(&self) -> Result<Vec<u8>, IpcError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(IpcError::channel("connection closed"));
        }
        read_frame(|buf| read_some(&self.stream, buf, || self.aborted.load(Ordering::SeqCst)))
    }

    fn send_bytes(&self, data: &[u8]) -> Result<(), IpcError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(IpcError::channel("connection closed"));
        }
        write_frame(&self.stream, data, || self.aborted.load(Ordering::SeqCst))
    }

    fn peer_sid(&self) -> Option<String> {
        None
    }

    fn peer_uid(&self) -> Option<u32> {
        self.peer_uid
    }

    fn server_pid(&self) -> Option<u32> {
        self.server_pid
    }

    /// L9: `shutdown` wakes a read blocked in another thread; later reads fail. Task 287 (F8): it
    /// also wakes a blocked write (`EPIPE`); later writes fail.
    fn abort(&self) {
        self.aborted.store(true, Ordering::SeqCst);
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }

    fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

/// The receiver: `accept` hands over a client whose user is allowed.
pub struct UnixSocketListener {
    path: PathBuf,
    /// Task 285 (SEC-15): device and inode of the bound socket file; `close` removes the path
    /// only while it still names this file.
    file_id: Option<(u64, u64)>,
    listener: UnixListener,
    allowed: Vec<u32>,
    closed: AtomicBool,
}

impl std::fmt::Debug for UnixSocketListener {
    /// No path and no user id.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnixSocketListener(..)")
    }
}

impl UnixSocketListener {
    /// Binds the socket `path` (mode `0600`). `allowed_uids`: the client users allowed to
    /// connect; `None`: only the effective user of the process.
    pub fn bind(path: &Path, allowed_uids: Option<&[u32]>) -> Result<Self, IpcError> {
        let allowed = match allowed_uids {
            Some([]) => return Err(IpcError::channel("the list of allowed users is empty")),
            Some(u) => u.to_vec(),
            None => vec![current_uid()],
        };
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if !meta.file_type().is_socket() {
                    return Err(IpcError::channel("channel path is not a socket"));
                }
                if UnixStream::connect(path).is_ok() {
                    return Err(IpcError::channel("channel is already in use"));
                }
                fs::remove_file(path).map_err(|e| os_error("stale channel removal", &e))?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(os_error("channel path", &e)),
        }
        let listener = UnixListener::bind(path).map_err(|e| os_error("channel creation", &e))?;
        if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(SOCKET_MODE)) {
            drop(listener);
            let _ = fs::remove_file(path);
            return Err(os_error("channel access rights", &e));
        }
        Ok(Self {
            path: path.to_path_buf(),
            file_id: file_id(path),
            listener,
            allowed,
            closed: AtomicBool::new(false),
        })
    }
}

impl LocalListener for UnixSocketListener {
    fn accept(&self) -> Result<Box<dyn LocalConnection>, IpcError> {
        loop {
            if self.closed.load(Ordering::SeqCst) {
                return Err(IpcError::channel("channel closed"));
            }
            let stream = match self.listener.accept() {
                Ok((s, _)) => s,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    if self.closed.load(Ordering::SeqCst) {
                        return Err(IpcError::channel("channel closed"));
                    }
                    return Err(os_error("waiting for a client", &e));
                }
            };
            if self.closed.load(Ordering::SeqCst) {
                return Err(IpcError::channel("channel closed"));
            }
            match ml::peer_cred(stream.as_fd()) {
                Ok(cred) if self.allowed.contains(&cred.uid) => {
                    return Ok(Box::new(UnixSocketConnection::new(
                        stream,
                        Some(cred.uid),
                        None,
                    )));
                }
                // A foreign or unknown client: closed, messages are not read.
                _ => drop(stream),
            }
        }
    }

    fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        // Wake a possibly waiting accept: a short connection to the socket.
        if let Ok(poke) = UnixStream::connect(&self.path) {
            drop(poke);
        }
        // Task 285 (SEC-15): only our own socket file is removed, not a file put in its place.
        if self.file_id.is_some() && file_id(&self.path) == self.file_id {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Device and inode of the file at `path` (not following a link); `None` when unknown.
fn file_id(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

impl Drop for UnixSocketListener {
    fn drop(&mut self) {
        self.close();
    }
}

/// The client connection to the socket `path`. `allowed_server_uids`: the users allowed to run
/// the server; `None`: only the effective user of the process. Another user: refusal, the
/// connection is closed.
pub fn connect(
    path: &Path,
    allowed_server_uids: Option<&[u32]>,
) -> Result<UnixSocketConnection, IpcError> {
    let allowed = match allowed_server_uids {
        Some([]) => return Err(IpcError::channel("the list of allowed users is empty")),
        Some(u) => u.to_vec(),
        None => vec![current_uid()],
    };
    let stream =
        UnixStream::connect(path).map_err(|e| os_error("connection to the channel", &e))?;
    let cred =
        ml::peer_cred(stream.as_fd()).map_err(|e| os_error("channel server credentials", &e))?;
    if !allowed.contains(&cred.uid) {
        return Err(IpcError::channel(
            "channel server is not in the list of allowed users",
        ));
    }
    let pid = u32::try_from(cred.pid).ok();
    Ok(UnixSocketConnection::new(stream, Some(cred.uid), pid))
}
