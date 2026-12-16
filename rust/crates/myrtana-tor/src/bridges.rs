//! Tor bridges (obfs4): `tor_bridges.py`. The values of `MYRTANA_BRIDGES` never reach an error
//! text or a `Debug` output: errors name only the line number, the paths only `…\<file name>`.
//!
//! - `MYRTANA_BRIDGES`: bridge lines separated by ';' or a line break;
//! - `MYRTANA_OBFS4_PATH`: the obfs4 client executable (obfs4proxy, lyrebird.exe).
//!
//! The Windows 8.3 short name (`GetShortPathNameW`) of `_win_short_path` is
//! [`myrtana_memlock::short_path`] (the unsafe FFI stays in that crate). Task 232, owner's
//! decision of 2026-12-09: it is used by [`torrc_dir`] (a non-ASCII %TEMP%, a Cyrillic profile
//! name), as in Python. Not used for the obfs4 client (`_plugin_exec`): a path that has a space or
//! a non-ASCII character takes the fallback Python takes when there is no short name — the client
//! is written by its file name with tor's working directory set to its folder.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::error::TorError;
use crate::path::{py_is_space, py_strip};

pub use crate::redact::scrub_log;

/// `ENV_BRIDGES`.
pub const ENV_BRIDGES: &str = "MYRTANA_BRIDGES";
/// `ENV_OBFS4_PATH`.
pub const ENV_OBFS4_PATH: &str = "MYRTANA_OBFS4_PATH";

const BAD_CHARS: [char; 2] = ['#', '"'];

/// `_SAFE_RE` (`^[\x21-\x7e]+(?: [\x21-\x7e]+)*$`) and no '#' / '"'. Unlike `re.match` with `$`,
/// a trailing '\n' is refused too (Python would let one through into the torrc).
fn safe_ok(s: &str) -> bool {
    !s.is_empty()
        && s.split(' ')
            .all(|t| !t.is_empty() && t.bytes().all(|b| (0x21..=0x7e).contains(&b)))
        && !s.contains(BAD_CHARS)
}

/// `_torrc_token_ok`: `safe_ok` and no space.
fn torrc_token_ok(s: &str) -> bool {
    !s.contains(' ') && safe_ok(s)
}

/// `BridgeConfig`: `text` — the torrc lines (each ending with '\n'); `cwd` — tor's working
/// directory or `None`; `bridges` — the bridge lines (only for [`scrub_log`]). `Debug` is the
/// Python `repr`: `BridgeConfig(bridges=<n>, cwd=set|None)`.
pub struct BridgeConfig {
    pub text: String,
    pub cwd: Option<PathBuf>,
    pub bridges: Vec<String>,
}

impl BridgeConfig {
    /// `count`.
    pub fn count(&self) -> usize {
        self.bridges.len()
    }
}

impl fmt::Debug for BridgeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BridgeConfig(bridges={}, cwd={})",
            self.count(),
            if self.cwd.is_some() { "set" } else { "None" }
        )
    }
}

fn is_sep(c: char) -> bool {
    c == '/' || (cfg!(windows) && c == '\\')
}

/// `os.path.basename` (host syntax; on Windows a drive `X:` is dropped).
fn basename(p: &str) -> &str {
    let p = if cfg!(windows) && p.chars().nth(1) == Some(':') {
        &p[p.char_indices().nth(2).map_or(p.len(), |(i, _)| i)..]
    } else {
        p
    };
    match p.rfind(is_sep) {
        Some(i) => &p[i + 1..],
        None => p,
    }
}

/// `os.path.dirname` of an absolute path (host syntax): everything before the last separator,
/// trailing separators removed unless that leaves only the root.
fn dirname(p: &Path) -> PathBuf {
    p.parent()
        .map_or_else(|| p.to_path_buf(), Path::to_path_buf)
}

/// `_short_name(path)`: `…\<file name>` for messages (never the user's directory), `…` if empty.
fn short_name(path: &str) -> String {
    if path.is_empty() {
        "…".to_owned()
    } else {
        format!("…\\{}", basename(path.trim_end_matches(['\\', '/'])))
    }
}

/// `os.path.abspath`: `std::path::absolute` (Windows: `GetFullPathNameW`, as Python; POSIX: '..'
/// is kept, Python `normpath` would collapse it).
fn abspath(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// The case-insensitive `^bridge(?:\s+|$)` of `_BRIDGE_PREFIX_RE` on a space-collapsed line:
/// the rest after the prefix and its space, or `None`. `re.IGNORECASE` also lets U+0130 / U+0131
/// stand for 'i'.
fn strip_bridge_prefix(line: &str) -> Option<&str> {
    let mut it = line.char_indices();
    for want in "bridge".chars() {
        let (_, c) = it.next()?;
        let ok =
            c.to_ascii_lowercase() == want || (want == 'i' && matches!(c, '\u{130}' | '\u{131}'));
        if !ok {
            return None;
        }
    }
    match it.next() {
        None => Some(""),
        Some((i, c)) if py_is_space(c) => Some(&line[i + c.len_utf8()..]),
        Some(_) => None,
    }
}

/// `parse_bridges(raw)`: split at ';' / CR / LF, collapse the whitespace of each part, skip empty
/// parts, drop one leading `Bridge ` (any case). Errors name only the line number.
pub fn parse_bridges(raw: &str) -> Result<Vec<String>, TorError> {
    let mut out = Vec::new();
    let mut n = 0;
    for part in raw.split([';', '\r', '\n']) {
        let line = part
            .split(py_is_space)
            .filter(|t| !t.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        if line.is_empty() {
            continue;
        }
        n += 1;
        let line = strip_bridge_prefix(&line).map_or(line.as_str(), |r| r);
        if line.is_empty() {
            return Err(TorError::owned(format!(
                "{ENV_BRIDGES}: line No. {n} is empty after the Bridge prefix"
            )));
        }
        if !safe_ok(line) {
            return Err(TorError::owned(format!(
                "{ENV_BRIDGES}: bridge line No. {n} contains invalid characters"
            )));
        }
        out.push(line.to_owned());
    }
    Ok(out)
}

fn env_string(environ: &dyn Fn(&str) -> Option<OsString>, key: &str) -> String {
    environ(key).map_or_else(String::new, |v| v.to_string_lossy().into_owned())
}

/// `bridges_requested()`: `MYRTANA_BRIDGES` gives at least one bridge line (a malformed value is
/// the `parse_bridges` error, as in Python).
pub fn bridges_requested_with(
    environ: &dyn Fn(&str) -> Option<OsString>,
) -> Result<bool, TorError> {
    Ok(!parse_bridges(&env_string(environ, ENV_BRIDGES))?.is_empty())
}

/// `bridges_requested()` over the process environment.
pub fn bridges_requested() -> Result<bool, TorError> {
    bridges_requested_with(&|k| std::env::var_os(k))
}

/// `torrc_dir(path)`: the absolute path for DataDirectory / Log / -f in the ASCII torrc. An ASCII
/// path is returned as is (spaces allowed); otherwise the 8.3 short name of the same directory
/// (`GetShortPathNameW`, Windows only; the directory must exist) if it passes the same check;
/// otherwise the Python error with `…\<directory name>`.
///
/// As in Python, the short name is tried for every path that fails the check (a non-ASCII
/// character, but also '#', '"', a double space), not only for a non-ASCII one.
pub fn torrc_dir(path: &Path) -> Result<PathBuf, TorError> {
    let full = abspath(path);
    let text = full.to_string_lossy();
    if full.to_str().is_some_and(safe_ok) {
        return Ok(full);
    }
    if let Ok(short) = myrtana_memlock::short_path(&full)
        && short.to_str().is_some_and(safe_ok)
    {
        return Ok(short);
    }
    Err(TorError::owned(format!(
        "the temporary directory for tor has non-ASCII characters in its path and no 8.3 short \
         name ({}): set TEMP/TMP to a directory with an ASCII path",
        short_name(&text)
    )))
}

/// `_plugin_exec(path)`: (the value for `exec`, tor's working directory or `None`).
fn plugin_exec(path: &Path) -> Result<(String, Option<PathBuf>), TorError> {
    let full = abspath(path);
    let text = full.to_string_lossy().into_owned();
    if full.to_str().is_some_and(torrc_token_ok) {
        return Ok((text, None));
    }
    let name = basename(&text);
    let rel = if cfg!(windows) {
        name.to_owned()
    } else {
        format!("./{name}")
    };
    if torrc_token_ok(&rel) {
        return Ok((rel, Some(dirname(&full))));
    }
    Err(TorError::owned(format!(
        "{ENV_OBFS4_PATH}: the path to the obfs4 client cannot be written to the torrc ({}): \
         rename the file without spaces and non-ASCII characters",
        short_name(&text)
    )))
}

/// `bridge_config()` with an injected environment: `None` without bridges; otherwise the torrc
/// lines `UseBridges 1`, `ClientTransportPlugin obfs4 exec <client>`, `Bridge <line>` ...
pub fn bridge_config_with(
    environ: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Option<BridgeConfig>, TorError> {
    bridge_config_near(None, environ)
}

/// `bridge_config_with` with the directory of the running executable (task 303): without
/// `MYRTANA_OBFS4_PATH` the bundled lyrebird is used when it is there.
pub fn bridge_config_near(
    exe_dir: Option<&Path>,
    environ: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Option<BridgeConfig>, TorError> {
    let bridges = parse_bridges(&env_string(environ, ENV_BRIDGES))?;
    if bridges.is_empty() {
        return Ok(None);
    }
    let raw_path = env_string(environ, ENV_OBFS4_PATH);
    let stripped = py_strip(&raw_path).trim_matches('"').to_string();
    let path_owned: String = if stripped.is_empty() {
        match exe_dir.and_then(bundled_lyrebird) {
            Some(p) => p.to_string_lossy().into_owned(),
            None => stripped,
        }
    } else {
        stripped
    };
    let path = path_owned.as_str();
    if path.is_empty() {
        return Err(TorError::owned(format!(
            "{ENV_BRIDGES} is set, but {ENV_OBFS4_PATH} is not: give the path to the obfs4 client"
        )));
    }
    if !std::fs::metadata(path)
        .map(|m| m.is_file())
        .unwrap_or(false)
    {
        return Err(TorError::owned(format!(
            "{ENV_OBFS4_PATH} points to a file that does not exist ({})",
            short_name(path)
        )));
    }
    let (exec_value, cwd) = plugin_exec(Path::new(path))?;
    let mut text = String::from("UseBridges 1\nClientTransportPlugin obfs4 exec ");
    text.push_str(&exec_value);
    for b in &bridges {
        text.push_str("\nBridge ");
        text.push_str(b);
    }
    text.push('\n');
    Ok(Some(BridgeConfig { text, cwd, bridges }))
}

/// `bridge_config()` over the process environment.
pub fn bridge_config() -> Result<Option<BridgeConfig>, TorError> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf));
    bridge_config_near(exe_dir.as_deref(), &|k| std::env::var_os(k))
}

/// Task 303: the bundled lyrebird `<exe_dir>/tor/pluggable_transports/lyrebird.exe` (`lyrebird` on
/// Linux), where the installer puts it. `None` if the file is not there.
pub fn bundled_lyrebird(exe_dir: &Path) -> Option<PathBuf> {
    let name = if cfg!(windows) {
        "lyrebird.exe"
    } else {
        "lyrebird"
    };
    let p = exe_dir.join("tor").join("pluggable_transports").join(name);
    p.is_file().then_some(p)
}
