//! `tor_control.find_in_path` / `tor_path` (pre-audit L10): the tor executable is searched only
//! in the ABSOLUTE PATH entries, never in the current directory.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::error::{TorError, texts};

/// `ENV_TOR_PATH`.
pub const ENV_TOR_PATH: &str = "MYRTANA_TOR_PATH";
/// `TOR_EXE_NAME`.
pub const TOR_EXE_NAME: &str = "tor";
/// `DEFAULT_PATHEXT`: the executable extensions tried on Windows when PATHEXT is not set.
pub const DEFAULT_PATHEXT: &str = ".COM;.EXE;.BAT;.CMD";

/// The `platform` argument of `find_in_path` (`sys.platform == "win32"` or not). It selects the
/// PATHEXT handling and the execute-bit check; the path syntax (separators, `os.pathsep`,
/// `isabs`) is always that of the host, as in Python (`os.path`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Win32,
    Other,
}

impl Platform {
    /// `sys.platform` of the running process.
    pub fn host() -> Self {
        if cfg!(windows) {
            Platform::Win32
        } else {
            Platform::Other
        }
    }
}

/// Python `str.isspace` (the separators of `str.strip()`): Unicode White_Space plus
/// U+001C..U+001F (the same set as `myrtana_crypto::py_unicode::is_space`).
pub(crate) fn py_is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Python `str.strip()`.
pub(crate) fn py_strip(s: &str) -> &str {
    s.trim_matches(py_is_space)
}

fn is_sep(c: char) -> bool {
    c == '/' || (cfg!(windows) && c == '\\')
}

/// `os.path.dirname(name)` is not empty (host syntax; on Windows a drive `X:` counts).
fn has_dirname(name: &str) -> bool {
    if name.chars().any(is_sep) {
        return true;
    }
    cfg!(windows) && name.chars().nth(1) == Some(':')
}

/// `os.path.isabs` of Python 3.14 (host syntax). Windows (`ntpath.isabs`): the first three
/// characters with '/' read as '\', then `[1:3] == ":\\"` or a leading `\\`. POSIX: a leading '/'.
pub(crate) fn py_isabs(s: &str) -> bool {
    if cfg!(windows) {
        let head: Vec<char> = s
            .chars()
            .take(3)
            .map(|c| if c == '/' { '\\' } else { c })
            .collect();
        (head.len() >= 3 && head[1] == ':' && head[2] == '\\')
            || (head.len() >= 2 && head[0] == '\\' && head[1] == '\\')
    } else {
        s.starts_with('/')
    }
}

/// `os.path.join(a, b)` for a relative `b` without a drive (host syntax).
fn py_join(a: &str, b: &str) -> String {
    if a.is_empty() || a.ends_with(is_sep) {
        format!("{a}{b}")
    } else {
        format!("{a}{}{b}", std::path::MAIN_SEPARATOR)
    }
}

/// `os.path.splitext(name)[1]` for a bare name: from the last '.', leading dots ignored.
fn splitext_ext(name: &str) -> &str {
    match name.rfind('.') {
        Some(dot) if name[..dot].chars().any(|c| c != '.') => &name[dot..],
        _ => "",
    }
}

/// `os.path.isfile(p)` (follows links) and, outside Windows, `os.access(p, os.X_OK)`.
fn is_candidate(full: &str, platform: Platform) -> bool {
    let Ok(meta) = std::fs::metadata(full) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    platform == Platform::Win32 || executable(&meta)
}

/// `os.access(X_OK)` without `libc` (no unsafe code): any execute bit of the mode. This is what
/// `access` answers for root; for another user it may accept a file executable only by its owner
/// or group (then starting it fails instead of being skipped).
#[cfg(unix)]
fn executable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn executable(_meta: &std::fs::Metadata) -> bool {
    true
}

/// `find_in_path(name, environ, platform)`: the executable `name` from the PATH entries that are
/// absolute directories, in PATH order; `None` if not found.
///
/// `environ` answers an environment lookup (`env.get(key)`); [`find_in_path`] uses the process
/// environment. A bare name only (`os.path.dirname(name)` empty). Each entry is `strip()`-ed and
/// then stripped of '"'; empty and relative entries ("", ".", "bin") are skipped. On Win32 the
/// PATHEXT extensions are tried (`DEFAULT_PATHEXT` if PATHEXT is unset or empty); a name that
/// already has one of them is tried as is.
///
/// A PATH entry that is not valid Unicode is skipped (Python would try it on POSIX).
pub fn find_in_path_with(
    name: &str,
    environ: &dyn Fn(&str) -> Option<OsString>,
    platform: Platform,
) -> Option<PathBuf> {
    if has_dirname(name) {
        return None;
    }
    let candidates: Vec<String> = if platform == Platform::Win32 {
        let raw = environ("PATHEXT").map(|v| v.to_string_lossy().into_owned());
        let raw = match raw.as_deref() {
            Some(v) if !v.is_empty() => v.to_owned(),
            _ => DEFAULT_PATHEXT.to_owned(),
        };
        let exts: Vec<&str> = raw.split(';').filter(|e| !e.is_empty()).collect();
        let ext = splitext_ext(name).to_uppercase();
        if exts.iter().any(|e| e.to_uppercase() == ext) {
            vec![name.to_owned()]
        } else {
            exts.iter().map(|e| format!("{name}{e}")).collect()
        }
    } else {
        vec![name.to_owned()]
    };
    let path = environ("PATH").unwrap_or_default();
    let pathsep = if cfg!(windows) { b';' } else { b':' };
    for raw_entry in path.as_encoded_bytes().split(|&b| b == pathsep) {
        let Ok(entry) = std::str::from_utf8(raw_entry) else {
            continue;
        };
        let entry = py_strip(entry).trim_matches('"');
        if entry.is_empty() || !py_isabs(entry) {
            continue;
        }
        for cand in &candidates {
            let full = py_join(entry, cand);
            if is_candidate(&full, platform) {
                return Some(PathBuf::from(full));
            }
        }
    }
    None
}

/// `find_in_path(name)` over the process environment and the host platform.
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    find_in_path_with(name, &|k| std::env::var_os(k), Platform::host())
}

/// Task 303: the bundled executable `<exe_dir>/tor/tor.exe` (`tor` on Linux), where the installer puts
/// Tor. `None` if the file is not there.
pub fn bundled_tor(exe_dir: &std::path::Path, platform: Platform) -> Option<PathBuf> {
    let name = if platform == Platform::Win32 {
        "tor.exe"
    } else {
        "tor"
    };
    let p = exe_dir.join("tor").join(name);
    p.is_file().then_some(p)
}

/// `tor_path()` with an injected environment: `MYRTANA_TOR_PATH` (stripped) if set — it must be an
/// existing file — otherwise the bundled `tor` next to the executable (`exe_dir`, task 303), otherwise
/// `find_in_path("tor")`. Errors are the Python texts (no path).
///
/// A `MYRTANA_TOR_PATH` that is not valid Unicode is used without stripping.
pub fn tor_path_with(
    environ: &dyn Fn(&str) -> Option<OsString>,
    platform: Platform,
) -> Result<PathBuf, TorError> {
    tor_path_near(None, environ, platform)
}

/// `tor_path_with` with the directory of the running executable (task 303).
pub fn tor_path_near(
    exe_dir: Option<&std::path::Path>,
    environ: &dyn Fn(&str) -> Option<OsString>,
    platform: Platform,
) -> Result<PathBuf, TorError> {
    let raw = environ(ENV_TOR_PATH).unwrap_or_default();
    let value: OsString = match raw.to_str() {
        Some(s) => OsString::from(py_strip(s)),
        None => raw,
    };
    if !value.is_empty() {
        let p = PathBuf::from(value);
        if !std::fs::metadata(&p).map(|m| m.is_file()).unwrap_or(false) {
            return Err(TorError::fixed(texts::TOR_PATH_MISSING_FILE));
        }
        return Ok(p);
    }
    if let Some(p) = exe_dir.and_then(|d| bundled_tor(d, platform)) {
        return Ok(p);
    }
    find_in_path_with(TOR_EXE_NAME, environ, platform)
        .ok_or_else(|| TorError::fixed(texts::TOR_NOT_FOUND))
}

/// `tor_path()` over the process environment: the bundled `tor` next to the running executable
/// comes before PATH (task 303).
pub fn tor_path() -> Result<PathBuf, TorError> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|p| p.to_path_buf()));
    tor_path_near(
        exe_dir.as_deref(),
        &|k| std::env::var_os(k),
        Platform::host(),
    )
}
