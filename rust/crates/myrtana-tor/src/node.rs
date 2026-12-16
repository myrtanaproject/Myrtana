//! Steps 6.3 / 6.5: the tor processes. [`TorNode`] is `tor_control.TorNode` (the onion service
//! through the control port: ADD_ONION with the key derived from the seed, the address checked
//! against the derived one); [`SocksTor`] is `onion_transport.SocksTor` (a second tor with only a
//! SocksPort, the client side of [`crate::sender::OnionSender`]).
//!
//! Step 6.5 (`test_t165_tor_secrets.py`): the address of a node is fixed at construction and kept
//! across `stop()` / `start()` (a restart needs the seed again and refuses a seed of another
//! address); `stop()` removes the published services, kills tor, deletes its temporary folder and
//! erases the key material (the seeds and the expanded secret are `SecretBytes`, zeroed on drop;
//! the ADD_ONION command and its base64 key are `Zeroizing`). `Drop` calls `stop()`.
//!
//! Neither `Debug` nor any error text carries the onion address, a key or a path.

use std::collections::BTreeSet;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use myrtana_crypto::derive::{derive_seeds, onion_address, onion_expanded_secret};
use myrtana_crypto::{Key32, SecretBytes, ed25519};
use myrtana_memlock::KillOnCloseJob;

use crate::b64;
use crate::bridges::{bridge_config, scrub_log, torrc_dir};
use crate::control::{ControlConnection, add_onion, authenticate_safecookie};
use crate::error::{OnionError, TorError, TransportError, ValueError, texts};
use crate::frame::L_MAX;
use crate::onion::{VIRTUAL_PORT, build_add_onion_command};
use crate::safecookie::{COOKIE_FILE, NONCE_LEN};
use crate::sender::OnionSender;
use crate::version::{TorVersionError, require_min_version, tor_version};

/// `startup_timeout=60` of `TorNode` / `SocksTor`.
pub const STARTUP_TIMEOUT: Duration = Duration::from_secs(60);
/// The pause between two looks at the port (`time.sleep(0.25)`).
const PORT_POLL: Duration = Duration::from_millis(250);
/// `socket.create_connection(..., timeout=1)` of the port probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(1);
/// `self._proc.wait(timeout=30)` after `kill()`.
const KILL_WAIT: Duration = Duration::from_secs(30);
/// `ValueError` of `derive.derive_onion_keys`.
pub const ONION_SEED_LEN_TEXT: &str = "onion_seed: exactly 32 bytes";
/// `ValueError` of `derive.derive_seeds`.
pub const MASTER_SEED_EMPTY_TEXT: &str = "master seed: non-empty bytes";

/// The nonce source of SAFECOOKIE (the caller's CSPRNG: the workspace has none of its own).
pub type FillNonce<'a> = &'a mut dyn FnMut(&mut [u8; NONCE_LEN]);

// ------------------------------------------------------------------------------ port owner

/// `_listener_pids(port)`: the PIDs listening on 127.0.0.1:port / 0.0.0.0:port, `None` when
/// unknown. On Windows the IPv4 table of `GetExtendedTcpTable` (the FFI lives in
/// `myrtana-memlock`, task 233, owner's decision 2026-12-09); elsewhere `None`, the Python
/// behaviour outside Windows ("the owner of the port is not checked").
pub fn listener_pids(port: u16) -> Option<BTreeSet<u32>> {
    myrtana_memlock::listener_pids(port)
}

/// `check_port_owner` with the table given: `TorError("the tor port is held by another
/// process")` unless the port is held by `pid` alone; no table: no check.
pub fn check_port_owner_with(pids: Option<&BTreeSet<u32>>, pid: u32) -> Result<(), TorError> {
    match pids {
        None => Ok(()),
        Some(p) if p.len() == 1 && p.contains(&pid) => Ok(()),
        Some(_) => Err(TorError::fixed(texts::TOR_PORT_FOREIGN)),
    }
}

/// `check_port_owner(port, pid)`.
pub fn check_port_owner(port: u16, pid: u32) -> Result<(), TorError> {
    check_port_owner_with(listener_pids(port).as_ref(), pid)
}

/// Task 284 (SEC-03): the owner check of the SOCKS port of [`SocksTor`]. Linux: from `/proc`
/// (`proc_owner`), strict: the port must be held by the tor process (or its descendants) alone,
/// an undetermined owner is a refusal. Elsewhere: [`check_port_owner`] (the Windows table).
fn check_socks_owner(port: u16, pid: u32) -> Result<(), TransportError> {
    #[cfg(target_os = "linux")]
    {
        use crate::proc_owner::{PortOwner, port_owner};
        match port_owner(port, pid) {
            PortOwner::Ours => Ok(()),
            PortOwner::Foreign => Err(TransportError::fixed(texts::SOCKS_PORT_FOREIGN)),
            PortOwner::Unknown => Err(TransportError::fixed(texts::SOCKS_PORT_OWNER_UNKNOWN)),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        check_port_owner(port, pid).map_err(|_| TransportError::fixed(texts::SOCKS_PORT_FOREIGN))
    }
}

// ------------------------------------------------------------------------------ process helpers

/// An OS failure that Python lets through as an `OSError` (mkdtemp, the torrc, Popen); here a
/// `TorError` with the operation and the error kind, without a path.
fn os_error(what: &str, e: &io::Error) -> TorError {
    TorError::owned(format!("{what} failed ({:?})", e.kind()))
}

fn version_error(e: TorVersionError) -> TorError {
    match e {
        TorVersionError::Tor(t) => t,
        other => TorError::owned(other.to_string()),
    }
}

/// `_free_port()`: a free loopback port (bound, then released).
fn free_port() -> io::Result<u16> {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    Ok(l.local_addr()?.port())
}

/// `tempfile.mkdtemp(prefix=...)`: a new folder in the temporary directory.
fn make_temp_dir(prefix: &str) -> io::Result<PathBuf> {
    const CHARS: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let base = std::env::temp_dir();
    let mut last = io::Error::from(io::ErrorKind::AlreadyExists);
    for _ in 0..100 {
        let mut r = RandomState::new().build_hasher();
        r.write_u128(Instant::now().elapsed().as_nanos());
        let mut v = r.finish();
        let mut name = String::from(prefix);
        for _ in 0..8 {
            name.push(char::from(CHARS[(v % 36) as usize]));
            v /= 36;
        }
        let dir = base.join(name);
        let b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        let b = {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = b;
            b.mode(0o700);
            b
        };
        match b.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = e,
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

#[cfg(windows)]
fn no_window(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    /// `subprocess.CREATE_NO_WINDOW`.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn no_window(_cmd: &mut Command) {}

/// `subprocess.Popen([path, "-f", torrc], stdout=DEVNULL, stderr=DEVNULL, cwd=...,
/// creationflags=CREATE_NO_WINDOW)`.
fn spawn_tor(path: &Path, torrc: &Path, cwd: Option<&Path>) -> io::Result<Child> {
    let mut cmd = Command::new(path);
    cmd.arg("-f")
        .arg(torrc)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    no_window(&mut cmd);
    // Task 252: on Linux the tor dies with the thread that started it (no effect on Windows).
    myrtana_memlock::parent_death::arm_parent_death(&mut cmd);
    cmd.spawn()
}

/// Task 247: the Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) that holds the tor process
/// just spawned. The owner keeps it next to the `Child`: its handle is closed when the owner drops
/// it or when this process dies in any way (kill, abort, crash), and the OS then ends tor and the
/// processes tor started. Called right after `spawn`; tor runs from `CreateProcess` on, so a
/// process it started before this call would not be in the job (tor starts a helper only for a
/// pluggable transport, after reading the torrc and opening its data folder: far later than this
/// call). A failure is a start failure (the caller's `stop()` kills the process).
/// Not Windows: no job (`None`), the behaviour before task 247.
#[cfg(windows)]
fn contain(child: &Child) -> Result<Option<KillOnCloseJob>, TorError> {
    KillOnCloseJob::for_child(child)
        .map(Some)
        .map_err(|e| TorError::owned(format!("tor job failed ({e})")))
}

#[cfg(not(windows))]
fn contain(_child: &Child) -> Result<Option<KillOnCloseJob>, TorError> {
    Ok(None)
}

/// `proc.kill(); proc.wait(timeout=30)` (a failure of either is ignored).
fn kill_and_reap(mut child: Child) {
    let _ = child.kill();
    let deadline = Instant::now() + KILL_WAIT;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

fn exited(child: &mut Child) -> bool {
    !matches!(child.try_wait(), Ok(None))
}

fn probe(port: u16) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).is_ok()
}

fn path_text(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn read_log(dir: Option<&Path>) -> String {
    match dir.map(|d| d.join("tor.log")) {
        Some(p) => std::fs::read(p)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default(),
        None => String::new(),
    }
}

/// The tor log of `dir`, with the bridge values scrubbed (`scrub_log`) when `bridges` is set.
/// Task 285 (SEC-10): shared by `TorNode::log_text` and `SocksTor::log_text`.
fn scrubbed_log(dir: Option<&Path>, bridges: Option<&[String]>) -> String {
    let text = read_log(dir);
    match bridges {
        Some(b) => scrub_log(&text, b),
        None => text,
    }
}

// ------------------------------------------------------------------------------ keys

/// The seed of a node: `master_seed` (from the mnemonic) or `onion_seed` (32 bytes from the node
/// storage). The node copies it; the caller may erase its buffer right after the call.
#[derive(Clone, Copy)]
pub enum NodeSeed<'a> {
    Master(&'a [u8]),
    Onion(&'a [u8]),
}

impl fmt::Debug for NodeSeed<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeSeed::Master(_) => f.write_str("NodeSeed::Master(redacted)"),
            NodeSeed::Onion(_) => f.write_str("NodeSeed::Onion(redacted)"),
        }
    }
}

/// `DerivedKeys` / `OnionKeys` without the public fields: every buffer is zeroed on drop
/// (`wipe()` is dropping the value).
struct NodeKeys {
    _ik_seed: Option<Key32>,
    _onion_seed: Key32,
    expanded: SecretBytes<64>,
}

/// `derive_from_master_seed` / `derive_onion_keys`: the keys and the address (`<56>.onion`).
fn derive_keys(seed: NodeSeed<'_>) -> Result<(NodeKeys, String), ValueError> {
    let (ik_seed, onion_seed) = match seed {
        NodeSeed::Onion(s) => (
            None,
            Key32::from_slice(s).ok_or(ValueError(ONION_SEED_LEN_TEXT))?,
        ),
        NodeSeed::Master(m) => {
            let seeds = derive_seeds(m).map_err(|_| ValueError(MASTER_SEED_EMPTY_TEXT))?;
            (Some(seeds.ik_seed), seeds.onion_seed)
        }
    };
    let expanded = onion_expanded_secret(&onion_seed);
    let address = onion_address(&ed25519::public_from_seed(&onion_seed));
    Ok((
        NodeKeys {
            _ik_seed: ik_seed,
            _onion_seed: onion_seed,
            expanded,
        },
        address,
    ))
}

// ------------------------------------------------------------------------------ TorNode

/// `tor_control.TorNode(master_seed | onion_seed, network=False, startup_timeout=60)`.
pub struct TorNode {
    keys: Option<NodeKeys>,
    /// The public address `<56>.onion`, kept across `stop()`.
    onion_address: String,
    network: bool,
    startup_timeout: Duration,
    tor_path: Option<PathBuf>,
    proc: Option<Child>,
    /// Task 247: the kill-on-close job of `proc` (Windows); dropped in `stop()` after the kill.
    job: Option<KillOnCloseJob>,
    ctl: Option<ControlConnection>,
    dir: Option<PathBuf>,
    service_ids: Vec<String>,
    /// Task 285 (SEC-10): the bridge lines of the last `start` with the network on, for
    /// `scrub_log` in [`TorNode::log_text`] (as `SocksTor`).
    bridges: Option<Vec<String>>,
}

impl fmt::Debug for TorNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TorNode(running={}, keys={}, services={})",
            self.proc.is_some() || self.ctl.is_some(),
            if self.keys.is_some() {
                "present"
            } else {
                "erased"
            },
            self.service_ids.len()
        )
    }
}

impl TorNode {
    /// `TorNode(seed)`: network off, startup timeout 60 s. A wrong seed is the Python
    /// `ValueError` (`onion_seed: exactly 32 bytes`, `master seed: non-empty bytes`).
    pub fn new(seed: NodeSeed<'_>) -> Result<Self, ValueError> {
        Self::with_options(seed, false, STARTUP_TIMEOUT)
    }

    /// `TorNode(seed, network, startup_timeout)`.
    pub fn with_options(
        seed: NodeSeed<'_>,
        network: bool,
        startup_timeout: Duration,
    ) -> Result<Self, ValueError> {
        let (keys, onion_address) = derive_keys(seed)?;
        Ok(TorNode {
            keys: Some(keys),
            onion_address,
            network,
            startup_timeout,
            tor_path: None,
            proc: None,
            job: None,
            ctl: None,
            dir: None,
            service_ids: Vec::new(),
            bridges: None,
        })
    }

    /// The tor executable to use instead of `tor_path()` (`None`: `tor_path()`).
    pub fn set_tor_path(&mut self, path: Option<PathBuf>) {
        self.tor_path = path;
    }

    /// `_onion_address`: the derived address with `.onion`; the same before and after `stop()`.
    /// Never log it.
    pub fn onion_address(&self) -> &str {
        &self.onion_address
    }

    /// `_keys is not None`: the key material is present (false after `stop()`).
    pub fn has_keys(&self) -> bool {
        self.keys.is_some()
    }

    /// A tor process or a control connection is held.
    pub fn is_running(&self) -> bool {
        self.proc.is_some() || self.ctl.is_some()
    }

    /// Task 240: the process of the node is still there (`core_entry._tor_available`: `poll()` of
    /// `_proc` is `None`). A held tor process — `true` until it has exited (a failure of the check
    /// counts as exited, as the `except` of Python); no process but a control connection (a fake
    /// control port of the tests: Python has no `_proc` there) — `true`; neither — `false`. The
    /// exited process is not reaped here: `stop()` does it.
    pub fn is_alive(&mut self) -> bool {
        match self.proc.as_mut() {
            Some(child) => !exited(child),
            None => self.ctl.is_some(),
        }
    }

    /// The tests' `node._ctl = Controller.from_port(fake)`: a control connection that is already
    /// authenticated (a fake control port); `publish` and `stop` use it.
    pub fn attach_control(&mut self, conn: ControlConnection) {
        self.ctl = Some(conn);
    }

    /// `_rekey(master_seed, onion_seed)`: the seed must give the address of this node.
    fn rekey(&mut self, seed: NodeSeed<'_>) -> Result<(), OnionError> {
        let (keys, address) = derive_keys(seed)?;
        if address != self.onion_address {
            drop(keys);
            return Err(TorError::fixed(texts::SEED_DOES_NOT_MATCH).into());
        }
        if self.keys.is_none() {
            self.keys = Some(keys);
        }
        Ok(())
    }

    /// `start(master_seed=, onion_seed=)`: starts tor (ControlPort on a free loopback port,
    /// SocksPort 0, CookieAuthentication), connects, authenticates by SAFECOOKIE only. After
    /// `stop()` the keys are erased: the seed is needed again. Any failure after the folder is
    /// created calls `stop()` (which erases the keys), as in Python.
    pub fn start(
        &mut self,
        seed: Option<NodeSeed<'_>>,
        fill_nonce: FillNonce<'_>,
    ) -> Result<(), OnionError> {
        if let Some(seed) = seed {
            self.rekey(seed)?;
        }
        if self.keys.is_none() {
            return Err(TorError::fixed(texts::KEYS_ERASED).into());
        }
        if self.is_running() {
            return Err(TorError::fixed(texts::NODE_ALREADY_STARTED).into());
        }
        let path = match &self.tor_path {
            Some(p) => p.clone(),
            None => crate::path::tor_path()?,
        };
        let version = tor_version(Some(&path)).map_err(version_error)?;
        require_min_version(&version)?;
        let bridges = if self.network { bridge_config()? } else { None };
        self.bridges = bridges.as_ref().map(|b| b.bridges.clone());
        let dir = make_temp_dir("myrt_tor_").map_err(|e| os_error("mkdtemp", &e))?;
        self.dir = Some(dir.clone());
        let result = self.launch(&path, &dir, bridges.as_ref(), fill_nonce);
        if result.is_err() {
            self.stop();
        }
        result.map_err(OnionError::from)
    }

    fn launch(
        &mut self,
        path: &Path,
        dir: &Path,
        bridges: Option<&crate::bridges::BridgeConfig>,
        fill_nonce: FillNonce<'_>,
    ) -> Result<(), TorError> {
        let tdir = torrc_dir(dir)?;
        let port = free_port().map_err(|e| os_error("free port", &e))?;
        let torrc = tdir.join("torrc");
        let mut text = format!(
            "DataDirectory {}\nSocksPort 0\nControlPort 127.0.0.1:{port}\nCookieAuthentication 1\n\
             DisableNetwork {}\nLog notice file {}\n",
            path_text(&tdir.join("data")),
            if self.network { 0 } else { 1 },
            path_text(&tdir.join("tor.log"))
        );
        if let Some(b) = bridges {
            text.push_str(&b.text);
        }
        std::fs::write(&torrc, text).map_err(|e| os_error("torrc", &e))?;
        let child = spawn_tor(path, &torrc, bridges.and_then(|b| b.cwd.as_deref()))
            .map_err(|e| os_error("tor start", &e))?;
        let job = contain(&child);
        let pid = child.id();
        self.proc = Some(child);
        self.job = job?;
        let deadline = Instant::now() + self.startup_timeout;
        loop {
            if probe(port) {
                check_port_owner(port, pid)?;
                if let Ok(c) = ControlConnection::connect_local(port, self.startup_timeout) {
                    self.ctl = Some(c);
                    break;
                }
            }
            let gone = self.proc.as_mut().is_none_or(exited);
            if gone || Instant::now() > deadline {
                return Err(TorError::fixed(texts::CONTROL_PORT_NO_RESPONSE));
            }
            std::thread::sleep(PORT_POLL);
        }
        let left = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_secs(1));
        let cookie = dir.join("data").join(COOKIE_FILE);
        match self.ctl.as_mut() {
            Some(ctl) => authenticate_safecookie(ctl, &cookie, left, fill_nonce),
            None => Err(TorError::fixed(texts::CONTROL_PORT_NO_RESPONSE)),
        }
    }

    /// `publish(ports=None)`: ADD_ONION with the key of the node; the service id (the address
    /// without `.onion`). `ports` `None` or empty: `{80: "127.0.0.1:1"}`. The id must be the
    /// derived address (`service address does not match ...`).
    pub fn publish(&mut self, ports: Option<&[(i64, &str)]>) -> Result<String, TorError> {
        let (Some(ctl), Some(keys)) = (self.ctl.as_mut(), self.keys.as_ref()) else {
            return Err(TorError::fixed(texts::NODE_NOT_STARTED));
        };
        let default = [(i64::from(VIRTUAL_PORT), "127.0.0.1:1")];
        let ports = match ports {
            Some(p) if !p.is_empty() => p,
            _ => &default[..],
        };
        let reply = {
            let key = b64::encode(keys.expanded.expose_secret());
            let command = build_add_onion_command(&key, ports, None)?;
            add_onion(ctl, &command)?
            // the key and the command are erased here (Zeroizing)
        };
        self.service_ids.push(reply.service_id.clone());
        let expected = self
            .onion_address
            .strip_suffix(".onion")
            .unwrap_or(&self.onion_address);
        if reply.service_id != expected {
            return Err(TorError::fixed(texts::SERVICE_ADDRESS_MISMATCH));
        }
        Ok(reply.service_id.clone())
    }

    /// `log_text()`: the tor log ("" when there is none). Task 285 (SEC-10): the bridge lines
    /// scrubbed when bridges are on, as [`SocksTor::log_text`].
    pub fn log_text(&self) -> String {
        scrubbed_log(self.dir.as_deref(), self.bridges.as_deref())
    }

    /// `stop()`: DEL_ONION of the published services, the control connection closed, tor
    /// killed, the folder deleted, the keys erased. The address stays. Repeating it is harmless.
    pub fn stop(&mut self) {
        if let Some(mut ctl) = self.ctl.take() {
            for sid in &self.service_ids {
                let _ = ctl.request(&format!("DEL_ONION {sid}"));
            }
        }
        if let Some(child) = self.proc.take() {
            kill_and_reap(child);
        }
        // closes the job handle: a process tor started that is still alive is ended by the OS
        self.job = None;
        if let Some(dir) = self.dir.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
        self.service_ids.clear();
        // the seeds and the expanded secret are zeroed by their drop (SecretBytes)
        self.keys = None;
    }
}

impl Drop for TorNode {
    fn drop(&mut self) {
        self.stop();
    }
}

// ------------------------------------------------------------------------------ SocksTor

/// `onion_transport.SocksTor(network=True, startup_timeout=60, control=False)`: a tor with only a
/// SocksPort (ControlPort 0); `control=true` only for the tests (a control port with SAFECOOKIE).
pub struct SocksTor {
    network: bool,
    /// Task 304: `false` for the check of the connection: no bridges even when configured.
    use_bridges: bool,
    startup_timeout: Duration,
    control: bool,
    tor_path: Option<PathBuf>,
    proc: Option<Child>,
    /// Task 247: the kill-on-close job of `proc` (Windows); dropped in `stop()` after the kill.
    job: Option<KillOnCloseJob>,
    dir: Option<PathBuf>,
    bridges: Option<Vec<String>>,
    ctl: Option<ControlConnection>,
    socks_port: Option<u16>,
    control_port: Option<u16>,
}

impl fmt::Debug for SocksTor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SocksTor(running={}, socks_port={:?}, control={})",
            self.proc.is_some(),
            self.socks_port,
            self.control
        )
    }
}

impl SocksTor {
    /// `SocksTor(network, startup_timeout, control)`.
    pub fn new(network: bool, startup_timeout: Duration, control: bool) -> Self {
        SocksTor {
            network,
            use_bridges: true,
            startup_timeout,
            control,
            tor_path: None,
            proc: None,
            job: None,
            dir: None,
            bridges: None,
            ctl: None,
            socks_port: None,
            control_port: None,
        }
    }

    /// Task 304: `false` skips the bridges (the connection check); default `true`.
    pub fn set_use_bridges(&mut self, on: bool) {
        self.use_bridges = on;
    }

    /// The tor executable to use instead of `tor_path()`.
    pub fn set_tor_path(&mut self, path: Option<PathBuf>) {
        self.tor_path = path;
    }

    /// `socks_port` (`None` before `start` / after `stop`).
    pub fn socks_port(&self) -> Option<u16> {
        self.socks_port
    }

    /// Task 240: `core_entry._socks_available`: the SOCKS port is known and the process (if
    /// held) has not exited (a failure of the check counts as exited).
    pub fn is_alive(&mut self) -> bool {
        if self.socks_port.is_none() {
            return false;
        }
        match self.proc.as_mut() {
            Some(child) => !exited(child),
            None => true,
        }
    }

    /// `control_port` (only with `control=true`).
    pub fn control_port(&self) -> Option<u16> {
        self.control_port
    }

    /// The authenticated control connection (only with `control=true`).
    pub fn control_connection(&mut self) -> Option<&mut ControlConnection> {
        self.ctl.as_mut()
    }

    /// `start()`: the SOCKS port. `fill_nonce` is used only with `control=true`.
    pub fn start(&mut self, fill_nonce: FillNonce<'_>) -> Result<u16, OnionError> {
        let path = match &self.tor_path {
            Some(p) => p.clone(),
            None => crate::path::tor_path()?,
        };
        let version = tor_version(Some(&path)).map_err(version_error)?;
        require_min_version(&version)?;
        let bridges = if self.network && self.use_bridges {
            bridge_config()?
        } else {
            None
        };
        self.bridges = bridges.as_ref().map(|b| b.bridges.clone());
        let dir = make_temp_dir("myrt_socks_").map_err(|e| os_error("mkdtemp", &e))?;
        self.dir = Some(dir.clone());
        let result = self.launch(&path, &dir, bridges.as_ref(), fill_nonce);
        if result.is_err() {
            self.stop();
        }
        result
    }

    fn launch(
        &mut self,
        path: &Path,
        dir: &Path,
        bridges: Option<&crate::bridges::BridgeConfig>,
        fill_nonce: FillNonce<'_>,
    ) -> Result<u16, OnionError> {
        let tdir = torrc_dir(dir)?;
        let port = free_port().map_err(|e| os_error("free port", &e))?;
        let control_lines = if self.control {
            let cport = free_port().map_err(|e| os_error("free port", &e))?;
            self.control_port = Some(cport);
            format!("ControlPort 127.0.0.1:{cport}\nCookieAuthentication 1\n")
        } else {
            "ControlPort 0\n".to_owned()
        };
        let torrc = tdir.join("torrc");
        let mut text = format!(
            "DataDirectory {}\nSocksPort 127.0.0.1:{port}\n{control_lines}DisableNetwork {}\n\
             Log notice file {}\n",
            path_text(&tdir.join("data")),
            if self.network { 0 } else { 1 },
            path_text(&tdir.join("tor.log"))
        );
        if let Some(b) = bridges {
            text.push_str(&b.text);
        }
        std::fs::write(&torrc, text).map_err(|e| os_error("torrc", &e))?;
        let child = spawn_tor(path, &torrc, bridges.and_then(|b| b.cwd.as_deref()))
            .map_err(|e| os_error("tor start", &e))?;
        let job = contain(&child);
        let pid = child.id();
        self.proc = Some(child);
        self.job = job?;
        let deadline = Instant::now() + self.startup_timeout;
        while !probe(port) {
            let gone = self.proc.as_mut().is_none_or(exited);
            if gone || Instant::now() > deadline {
                return Err(TransportError::fixed(texts::SOCKS_PORT_NOT_OPENED).into());
            }
            std::thread::sleep(PORT_POLL);
        }
        // the port from free_port may have been taken by a foreign process before tor started
        check_socks_owner(port, pid)?;
        self.socks_port = Some(port);
        if self.control {
            self.connect_control(dir, pid, fill_nonce)?;
        }
        Ok(port)
    }

    /// `_connect_control()`: wait for the control port, check its owner, SAFECOOKIE only.
    fn connect_control(
        &mut self,
        dir: &Path,
        pid: u32,
        fill_nonce: FillNonce<'_>,
    ) -> Result<(), TransportError> {
        let Some(cport) = self.control_port else {
            return Err(TransportError::fixed(texts::SOCKS_CONTROL_PORT_NOT_OPENED));
        };
        let deadline = Instant::now() + self.startup_timeout;
        let mut conn = loop {
            if probe(cport) {
                check_port_owner(cport, pid)
                    .map_err(|_| TransportError::fixed(texts::SOCKS_CONTROL_PORT_FOREIGN))?;
                if let Ok(c) = ControlConnection::connect_local(cport, self.startup_timeout) {
                    break c;
                }
            }
            let gone = self.proc.as_mut().is_none_or(exited);
            if gone || Instant::now() > deadline {
                return Err(TransportError::fixed(texts::SOCKS_CONTROL_PORT_NOT_OPENED));
            }
            std::thread::sleep(PORT_POLL);
        };
        let left = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_secs(1));
        let cookie = dir.join("data").join(COOKIE_FILE);
        authenticate_safecookie(&mut conn, &cookie, left, fill_nonce)
            .map_err(|_| TransportError::fixed(texts::SOCKS_SAFECOOKIE_FAILED))?;
        self.ctl = Some(conn);
        Ok(())
    }

    /// `wait_bootstrapped(timeout=120)`: `Bootstrapped 100%` in the tor log within `timeout`.
    pub fn wait_bootstrapped(&mut self, timeout: Duration) -> bool {
        if !self.network {
            return false;
        }
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.log_text().contains("Bootstrapped 100%") {
                return true;
            }
            if self.proc.as_mut().is_none_or(exited) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        false
    }

    /// `sender(timeout=L_MAX)`.
    pub fn sender(&self, timeout: Duration) -> Result<OnionSender, OnionError> {
        let Some(port) = self.socks_port else {
            return Err(TransportError::fixed(texts::CLIENT_TOR_NOT_RUNNING).into());
        };
        Ok(OnionSender::with_options(
            port,
            Ipv4Addr::LOCALHOST,
            timeout,
        )?)
    }

    /// `sender()` with `L_MAX`.
    pub fn default_sender(&self) -> Result<OnionSender, OnionError> {
        self.sender(L_MAX)
    }

    /// `log_text()`: the tor log, the bridge lines scrubbed when bridges are on.
    pub fn log_text(&self) -> String {
        scrubbed_log(self.dir.as_deref(), self.bridges.as_deref())
    }

    /// `stop()`.
    pub fn stop(&mut self) {
        self.ctl = None;
        if let Some(child) = self.proc.take() {
            kill_and_reap(child);
        }
        // closes the job handle: a process tor started that is still alive is ended by the OS
        self.job = None;
        if let Some(dir) = self.dir.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
        self.socks_port = None;
        self.control_port = None;
    }
}

impl Drop for SocksTor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fictional bridges (documentation addresses), as `tests/bridges_232.rs`.
    const FP: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const BRIDGE1: &str = "obfs4 192.0.2.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA iat-mode=0";
    const BRIDGE2: &str = "obfs4 198.51.100.7:9001 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB cert=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB iat-mode=1";

    /// Task 285 (SEC-10): `TorNode::log_text` scrubs the bridges as `SocksTor::log_text`: the
    /// `Bridge` lines lose their values, no bridge address, fingerprint or cert stays; an
    /// ordinary line is kept.
    #[test]
    fn tor_node_log_text_scrubs_bridges() {
        let dir = make_temp_dir("myrt_test285_").expect("temporary folder");
        let log = format!(
            "[notice] Bootstrapped 100% (done): Done\n[warn] Bridge line failed: Bridge {BRIDGE1}\n\
             [notice] new bridge descriptor {BRIDGE2}\n[info] 192.0.2.1:443 and {FP}~nick\n"
        );
        std::fs::write(dir.join("tor.log"), &log).expect("tor.log");
        let mut node = TorNode::new(NodeSeed::Onion(&[7u8; 32])).expect("node");
        node.dir = Some(dir.clone());
        // without bridges the log is as it is (network off)
        assert_eq!(node.log_text(), log);
        node.bridges = Some(vec![BRIDGE1.to_owned(), BRIDGE2.to_owned()]);
        let out = node.log_text();
        for s in [
            BRIDGE1,
            BRIDGE2,
            "192.0.2.1",
            "198.51.100.7",
            FP,
            &"B".repeat(40),
            &"A".repeat(44),
            "cert=A",
            "cert=B",
        ] {
            assert!(!out.contains(s), "{s:?} still in the log");
        }
        assert!(out.contains("Bootstrapped 100% (done): Done"));
        // the same text as the SocksTor scrubbing
        assert_eq!(out, scrub_log(&log, node.bridges.as_deref().unwrap_or(&[])));
        node.stop();
        assert!(!dir.exists(), "stop() deletes the folder");
        assert_eq!(node.log_text(), "");
    }
}
