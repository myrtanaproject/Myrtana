//! Task 284 (SEC-03): the owner of a listening TCP port read from `/proc` (Linux).
//!
//! `listener_pids` has no table outside Windows (`None`, the Python behaviour), so between
//! `free_port()` and the bind of tor a local process could take the SOCKS port unseen. Here the
//! listening sockets of the port are read from `<proc>/net/tcp` and `<proc>/net/tcp6` (only the
//! addresses a connection to 127.0.0.1 reaches: 127.0.0.1, 0.0.0.0, `::`, `::ffff:127.0.0.1`) and
//! their inodes are compared with the socket inodes in `<proc>/<pid>/fd` of the tor process we
//! started and of its descendants. Anything else, or anything unreadable, is a refusal.
//!
//! Standard library only (no `unsafe`, no new crate). The proc root is a parameter so that the
//! verdict can be tested on a synthetic tree. Nothing is printed; neither addresses, ports nor
//! PIDs leave this module except as the verdict.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

use crate::error::{TorError, texts};

/// The real proc file system.
pub const PROC_ROOT: &str = "/proc";

/// `TCP_LISTEN` in the `st` column of `/proc/net/tcp`.
const TCP_LISTEN: &str = "0A";

/// The local addresses (as written in the tables) a connection to 127.0.0.1 can reach.
const LOOPBACK_V4: [&str; 2] = ["0100007F", "00000000"];
const LOOPBACK_V6: [&str; 2] = [
    "00000000000000000000000000000000",
    "0000000000000000FFFF00000100007F",
];

/// The verdict on the owner of a listening port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortOwner {
    /// Every listening socket of the port belongs to the given process or its descendants.
    Ours,
    /// A readable process outside that family holds a listening socket of the port.
    Foreign,
    /// The owner could not be determined (no table, no listener, an unreadable `fd` folder, a
    /// malformed row, a socket found in no readable process).
    Unknown,
}

/// The inodes of the sockets listening on `port` in one table text (`/proc/net/tcp` format)
/// whose local address is one of `addrs`; `None` if a row is malformed.
pub fn listening_inodes(table: &str, port: u16, addrs: &[&str]) -> Option<BTreeSet<u64>> {
    let mut out = BTreeSet::new();
    for line in table.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.is_empty() {
            continue;
        }
        if f.len() < 10 {
            return None;
        }
        let (addr, p) = f[1].split_once(':')?;
        let p = u16::from_str_radix(p, 16).ok()?;
        if p != port || f[3] != TCP_LISTEN {
            continue;
        }
        if !addrs.iter().any(|a| a.eq_ignore_ascii_case(addr)) {
            continue;
        }
        let inode: u64 = f[9].parse().ok()?;
        if inode == 0 {
            return None;
        }
        out.insert(inode);
    }
    Some(out)
}

/// The listening inodes of `port` in `<root>/net/tcp` (required) and `<root>/net/tcp6` (absent
/// when IPv6 is off).
fn port_listeners(root: &Path, port: u16) -> Option<BTreeSet<u64>> {
    let net = root.join("net");
    let v4 = std::fs::read_to_string(net.join("tcp")).ok()?;
    let mut out = listening_inodes(&v4, port, &LOOPBACK_V4)?;
    match std::fs::read_to_string(net.join("tcp6")) {
        Ok(v6) => out.extend(listening_inodes(&v6, port, &LOOPBACK_V6)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    Some(out)
}

/// The PIDs listed in `<root>` (the numeric folder names).
fn all_pids(root: &Path) -> Option<Vec<u32>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(root).ok()? {
        let Ok(entry) = entry else { continue };
        if let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse().ok()) {
            out.push(pid);
        }
    }
    Some(out)
}

/// The parent PID from the text of `<root>/<pid>/stat` (the field after the `)` of the name).
fn stat_ppid(stat: &str) -> Option<u32> {
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// `pid` and all its descendants (a process that vanishes during the walk is skipped).
fn family(root: &Path, pid: u32) -> Option<BTreeSet<u32>> {
    let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for p in all_pids(root)? {
        let Ok(stat) = std::fs::read_to_string(root.join(p.to_string()).join("stat")) else {
            continue;
        };
        if let Some(pp) = stat_ppid(&stat) {
            children.entry(pp).or_default().push(p);
        }
    }
    let mut out = BTreeSet::from([pid]);
    let mut todo = vec![pid];
    while let Some(p) = todo.pop() {
        for &c in children.get(&p).into_iter().flatten() {
            if out.insert(c) {
                todo.push(c);
            }
        }
    }
    Some(out)
}

/// The socket inodes in `<root>/<pid>/fd` (`socket:[N]` links); `None` if the folder cannot be
/// read.
fn socket_inodes(root: &Path, pid: u32) -> Option<BTreeSet<u64>> {
    let mut out = BTreeSet::new();
    for entry in std::fs::read_dir(root.join(pid.to_string()).join("fd")).ok()? {
        let Ok(entry) = entry else { continue };
        let Ok(link) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let inode = link
            .to_str()
            .and_then(|s| s.strip_prefix("socket:["))
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|s| s.parse().ok());
        if let Some(i) = inode {
            out.insert(i);
        }
    }
    Some(out)
}

/// The verdict on the owner of `port` with the proc file system at `root`: [`PortOwner::Ours`]
/// only if the port has a listener and every listener belongs to `pid` or a descendant of it.
pub fn port_owner_in(root: &Path, port: u16, pid: u32) -> PortOwner {
    let Some(listeners) = port_listeners(root, port) else {
        return PortOwner::Unknown;
    };
    if listeners.is_empty() {
        return PortOwner::Unknown;
    }
    let Some(fam) = family(root, pid) else {
        return PortOwner::Unknown;
    };
    // the fd folder of the process itself must be readable; a descendant may have exited
    let Some(mut ours) = socket_inodes(root, pid) else {
        return PortOwner::Unknown;
    };
    for &p in fam.iter().filter(|&&p| p != pid) {
        if let Some(s) = socket_inodes(root, p) {
            ours.extend(s);
        }
    }
    let rest: BTreeSet<u64> = listeners.difference(&ours).copied().collect();
    if rest.is_empty() {
        return PortOwner::Ours;
    }
    // a listener outside the family: foreign if a readable process holds it
    let others = all_pids(root).unwrap_or_default();
    for p in others.into_iter().filter(|p| !fam.contains(p)) {
        if socket_inodes(root, p).is_some_and(|s| !s.is_disjoint(&rest)) {
            return PortOwner::Foreign;
        }
    }
    PortOwner::Unknown
}

/// [`port_owner_in`] on the real `/proc`.
pub fn port_owner(port: u16, pid: u32) -> PortOwner {
    port_owner_in(Path::new(PROC_ROOT), port, pid)
}

/// `check_port_owner` from `/proc` at `root`: `Ok` only for [`PortOwner::Ours`];
/// `TOR_PORT_FOREIGN` / `TOR_PORT_OWNER_UNKNOWN` otherwise.
pub fn check_port_owner_in(root: &Path, port: u16, pid: u32) -> Result<(), TorError> {
    match port_owner_in(root, port, pid) {
        PortOwner::Ours => Ok(()),
        PortOwner::Foreign => Err(TorError::fixed(texts::TOR_PORT_FOREIGN)),
        PortOwner::Unknown => Err(TorError::fixed(texts::TOR_PORT_OWNER_UNKNOWN)),
    }
}
