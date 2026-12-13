//! The owner of a listening TCP port (task 233, step 6.3): `tor_control._listener_pids`
//! (`GetExtendedTcpTable`, `TCP_TABLE_OWNER_PID_LISTENER`, IPv4 only).
//!
//! [`listener_pids`] returns the PIDs of the processes listening on TCP `127.0.0.1:port` or
//! `0.0.0.0:port`. `None` means "unknown" (any failure of the OS call, a malformed table, or a
//! platform other than Windows), exactly as the Python reference, which returns `None` there and
//! never raises: the caller then does not check the owner of the port.
//!
//! Nothing is printed or logged; neither PIDs nor addresses leave this function except as its
//! result.

use std::collections::BTreeSet;

/// `_listener_pids(port)`: the PIDs listening on TCP 127.0.0.1:port / 0.0.0.0:port (IPv4), an
/// empty set if none, `None` when unknown (not Windows, or the table could not be read).
pub fn listener_pids(port: u16) -> Option<BTreeSet<u32>> {
    sys::listener_pids(port)
}

/// The PIDs of the rows of a `MIB_TCPTABLE_OWNER_PID` (as DWORDs in memory order) whose local
/// port is `port` and whose local address is 127.0.0.1 or 0.0.0.0. `None` if the row count does
/// not fit in the table.
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_table(words: &[u32], port: u16) -> Option<BTreeSet<u32>> {
    /// DWORDs of one `MIB_TCPROW_OWNER_PID`: state, local address, local port, remote address,
    /// remote port, PID.
    const ROW: usize = 6;
    let (&count, rows) = words.split_first()?;
    let count = usize::try_from(count).ok()?;
    let rows = rows.get(..count.checked_mul(ROW)?)?;
    let mut pids = BTreeSet::new();
    // `rows` holds exactly `count` rows: the remainder is empty
    let (rows, _) = rows.as_chunks::<ROW>();
    for &[_state, laddr, lport, _raddr, _rport, pid] in rows {
        // the port is in network byte order in the first two bytes of the DWORD
        let lp = lport.to_ne_bytes();
        if u16::from_be_bytes([lp[0], lp[1]]) != port {
            continue;
        }
        // the address is in network byte order: its bytes in memory are the dotted quad
        let a = laddr.to_ne_bytes();
        if a == [127, 0, 0, 1] || a == [0, 0, 0, 0] {
            pids.insert(pid);
        }
    }
    Some(pids)
}

#[cfg(windows)]
mod sys {
    use std::collections::BTreeSet;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, TCP_TABLE_OWNER_PID_LISTENER,
    };

    use super::parse_table;

    /// `socket.AF_INET` (the value of `AF_INET` in `ws2def.h`); a literal so that the
    /// `Win32_Networking_WinSock` feature is not needed for one constant.
    const AF_INET: u32 = 2;
    /// `for _ in range(8)` of the Python reference: the table may grow between two calls.
    const ATTEMPTS: usize = 8;

    pub(super) fn listener_pids(port: u16) -> Option<BTreeSet<u32>> {
        let mut size: u32 = 0;
        // SAFETY: the table pointer is NULL and `*pdwsize` is 0, which the API allows: it writes
        // only the required size in bytes to `size` (a live local `u32`) and returns
        // ERROR_INSUFFICIENT_BUFFER. It keeps no pointer after it returns.
        let rc = unsafe {
            GetExtendedTcpTable(
                null_mut(),
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if rc != NO_ERROR && rc != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        for _ in 0..ATTEMPTS {
            // DWORD-aligned buffer (the table is an array of DWORDs) of at least `size` bytes
            let words = usize::try_from(size).ok()?.div_ceil(4).max(1);
            let mut buf = vec![0u32; words];
            let cap = u32::try_from(words.checked_mul(4)?).ok()?;
            size = cap;
            // SAFETY: `buf` is a writable, 4-byte-aligned buffer of exactly `cap` bytes that lives
            // for the whole call, and `size` (a live local) holds `cap`, so the API writes at most
            // `cap` bytes into it (or, if too small, only the new required size into `size`).
            // It keeps no pointer after it returns.
            let rc = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr().cast(),
                    &mut size,
                    0,
                    AF_INET,
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            };
            if rc == NO_ERROR {
                return parse_table(&buf, port);
            }
            if rc != ERROR_INSUFFICIENT_BUFFER {
                return None;
            }
        }
        None
    }
}

#[cfg(not(windows))]
mod sys {
    use std::collections::BTreeSet;

    pub(super) fn listener_pids(_port: u16) -> Option<BTreeSet<u32>> {
        None
    }
}
