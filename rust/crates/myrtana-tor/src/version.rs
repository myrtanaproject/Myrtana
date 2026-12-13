//! `tor_control.parse_version` / `version_ok` / `MIN_TOR_VERSION` / `tor_version`.

use std::fmt;
use std::io::{self, Read};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::error::{TorError, texts};

/// `MIN_TOR_VERSION = (0, 4, 9, 16)`.
pub const MIN_TOR_VERSION: [u64; 4] = [0, 4, 9, 16];

const PREFIX: &str = "Tor version ";

/// `parse_version(text)`: the first `Tor version A.B.C.D` (regex
/// `Tor version (\d+)\.(\d+)\.(\d+)\.(\d+)`, `re.search`) -> `[A, B, C, D]`.
///
/// Differences from Python (only on input tor never prints): `\d` is ASCII here (Python also
/// accepts other Unicode decimal digits); a component above `u64::MAX` saturates to `u64::MAX`
/// (Python keeps the big integer; the comparison with the minimum is the same).
pub fn parse_version(text: &str) -> Result<[u64; 4], TorError> {
    let mut start = 0;
    while let Some(off) = text[start..].find(PREFIX) {
        let at = start + off + PREFIX.len();
        if let Some(v) = parse_four(&text.as_bytes()[at..]) {
            return Ok(v);
        }
        start = start + off + 1;
    }
    Err(TorError::fixed(texts::VERSION_NOT_RECOGNIZED))
}

/// Four greedy digit runs separated by '.'. The digit runs cannot be followed by a digit, so the
/// greedy match is the only one the regex can find (no backtracking needed).
fn parse_four(b: &[u8]) -> Option<[u64; 4]> {
    let mut out = [0u64; 4];
    let mut i = 0;
    for (n, slot) in out.iter_mut().enumerate() {
        if n > 0 {
            if b.get(i) != Some(&b'.') {
                return None;
            }
            i += 1;
        }
        let begin = i;
        let mut value: u64 = 0;
        while let Some(&c) = b.get(i) {
            if !c.is_ascii_digit() {
                break;
            }
            value = value.saturating_mul(10).saturating_add(u64::from(c - b'0'));
            i += 1;
        }
        if i == begin {
            return None;
        }
        *slot = value;
    }
    Some(out)
}

/// `version_ok(version)`: `tuple(version) >= MIN_TOR_VERSION` (lexicographic).
pub fn version_ok(version: &[u64; 4]) -> bool {
    *version >= MIN_TOR_VERSION
}

/// The check of `TorNode.start`: `TorError("Tor version is below the minimum 0.4.9.16")`.
pub fn require_min_version(version: &[u64; 4]) -> Result<(), TorError> {
    if version_ok(version) {
        Ok(())
    } else {
        Err(TorError::fixed(texts::VERSION_BELOW_MINIMUM))
    }
}

/// The `timeout=60` of `subprocess.run([path, "--version"], ...)` in `tor_version`.
pub const TOR_VERSION_TIMEOUT: Duration = Duration::from_secs(60);

/// The pause between two looks at the finished `tor --version` process.
const WAIT_POLL: Duration = Duration::from_millis(10);

/// A failure of [`tor_version`]. Python raises a `TorError` only for [`TorVersionError::Tor`]
/// (`tor_path`, `parse_version`); a process that cannot be started (`OSError`) or does not finish
/// in time (`subprocess.TimeoutExpired`) propagates as another exception there. Their Python texts
/// carry the full path of tor (`TimeoutExpired`) or an OS-localized message (`OSError`), so these
/// two variants have their own texts without a path; they carry no output of tor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorVersionError {
    /// `tor_path()` or `parse_version(stdout)` failed: the Python text.
    Tor(TorError),
    /// `tor --version` could not be started or its output could not be read (`OSError`).
    Io(io::ErrorKind),
    /// `tor --version` did not finish within the timeout (`TimeoutExpired`); it was killed.
    Timeout(Duration),
}

impl fmt::Display for TorVersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TorVersionError::Tor(e) => fmt::Display::fmt(e, f),
            TorVersionError::Io(k) => write!(f, "tor --version could not be run ({k:?})"),
            TorVersionError::Timeout(t) => write!(
                f,
                "tor --version timed out after {} seconds",
                t.as_secs_f64()
            ),
        }
    }
}

impl std::error::Error for TorVersionError {}

impl From<TorError> for TorVersionError {
    fn from(e: TorError) -> Self {
        TorVersionError::Tor(e)
    }
}

/// `tor_version(path=None)`: runs `<path> --version` (`path` `None` -> [`crate::path::tor_path`])
/// with [`TOR_VERSION_TIMEOUT`] and parses its standard output with [`parse_version`].
pub fn tor_version(path: Option<&Path>) -> Result<[u64; 4], TorVersionError> {
    match path {
        Some(p) => tor_version_with_timeout(p, TOR_VERSION_TIMEOUT),
        None => tor_version_with_timeout(&crate::path::tor_path()?, TOR_VERSION_TIMEOUT),
    }
}

/// [`tor_version`] with an explicit timeout for the whole run (start, output, exit).
///
/// As `subprocess.run(..., capture_output=True, text=True, timeout=...)`: the exit code is not
/// checked; on the timeout the process is killed and reaped. Differences from Python: the
/// standard output is decoded as UTF-8 with replacement (Python uses the locale encoding and would
/// raise on undecodable bytes; tor prints ASCII); stdin is closed and stderr discarded (Python
/// inherits stdin and captures stderr without using it); on Windows no console window is created
/// (`CREATE_NO_WINDOW`, as `TorNode.start` does for tor itself).
pub fn tor_version_with_timeout(
    path: &Path,
    timeout: Duration,
) -> Result<[u64; 4], TorVersionError> {
    let deadline = Instant::now() + timeout;
    let mut cmd = Command::new(path);
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    no_window(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| TorVersionError::Io(e.kind()))?;
    let Some(mut stdout) = child.stdout.take() else {
        kill(&mut child);
        return Err(TorVersionError::Io(io::ErrorKind::BrokenPipe));
    };
    // The output is read on its own thread so that the timeout also bounds a process that keeps
    // its standard output open without writing.
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let res = stdout.read_to_end(&mut buf).map(|_| buf);
        // the receiver is gone only after a timeout: nothing to report then
        let _ = tx.send(res);
    });
    let left = deadline.saturating_duration_since(Instant::now());
    let out = match rx.recv_timeout(left) {
        Ok(Ok(buf)) => buf,
        Ok(Err(e)) => {
            kill(&mut child);
            return Err(TorVersionError::Io(e.kind()));
        }
        Err(_) => {
            kill(&mut child);
            return Err(TorVersionError::Timeout(timeout));
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill(&mut child);
                    return Err(TorVersionError::Timeout(timeout));
                }
                std::thread::sleep(WAIT_POLL);
            }
            Err(e) => {
                kill(&mut child);
                return Err(TorVersionError::Io(e.kind()));
            }
        }
    }
    Ok(parse_version(&String::from_utf8_lossy(&out))?)
}

/// Kills and reaps the child (`Popen.kill()` + `communicate()` of `subprocess.run`). A failure
/// (the process already exited) changes nothing for the caller.
fn kill(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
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
