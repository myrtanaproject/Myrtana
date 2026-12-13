//! Step 6.3: `OnionSender` of `onion_transport.py`: a frame to an onion address through the
//! SOCKS5 port of Tor (by hand, RFC 1928: no authentication, CONNECT by domain name), then the
//! wait for the reply frame or the closing; everything within one timeout (`L_MAX`). No error
//! text contains the address.

use std::fmt;
use std::io::{self, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use crate::control::{ReadStage, recv_exact};
use crate::error::{TransportError, ValueError, texts};
use crate::frame::{L_MAX, encode_frame, read_frame};
use crate::onion::VIRTUAL_PORT;
use crate::transport::Transport;

/// `_SOCKS_REPLY`: the text of a SOCKS5 reply code (RFC 1928 and the Tor extended codes of the
/// onion services); `None` for another code (Python: `"unknown code"`).
pub fn socks_reply_text(code: u8) -> Option<&'static str> {
    Some(match code {
        0x01 => "general SOCKS failure",
        0x02 => "connection not allowed by the rules",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        0xF0 => "onion service descriptor not found",
        0xF1 => "onion service descriptor is invalid",
        0xF2 => "could not reach the onion service rendezvous point",
        0xF3 => "onion service rendezvous point failure",
        0xF4 => "onion service client authorization required",
        0xF5 => "onion service client authorization is wrong",
        0xF6 => "invalid onion service address",
        0xF7 => "onion service introduction timeout",
        _ => return None,
    })
}

/// `TransportError(f"SOCKS: CONNECT refused (0x{code:02x}: {text})")`: the refusal of a CONNECT
/// with a non-zero reply code (also used by the synthetic loopback for an unknown address).
pub fn socks_refused(code: u8) -> TransportError {
    let text = socks_reply_text(code).unwrap_or(texts::SOCKS_UNKNOWN_CODE);
    TransportError::owned(format!("SOCKS: CONNECT refused (0x{code:02x}: {text})"))
}

/// `_ONION_RE.match`: `^[a-z2-7]{56}$`. As Python's `$`, one final `'\n'` is also accepted (it
/// can only remain in `"<56>\n.onion"`, the strip removes any other final whitespace).
fn is_onion_body(a: &str) -> bool {
    let core = a.strip_suffix('\n').unwrap_or(a);
    core.len() == 56
        && core
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

/// Python's `str.isspace` of one character: the Unicode White_Space set and U+001C..U+001F.
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// `_onion_host(address)`: strip, lowercase, drop a `.onion` suffix, check the v3 form; the host
/// `<56 chars>.onion` for CONNECT. A wrong form: `contact address: invalid onion v3 format`.
///
/// Python's `str.strip()` / `str.lower()` work on Unicode; the strip set is that of `isspace` and
/// the lowercase is Unicode too (the Kelvin sign becomes `k`, as in Python).
pub fn onion_host(address: &str) -> Result<String, TransportError> {
    let a = address.trim_matches(py_space).to_lowercase();
    let body = a.strip_suffix(".onion").unwrap_or(&a);
    if !is_onion_body(body) {
        return Err(TransportError::fixed(texts::CONTACT_ADDRESS_INVALID));
    }
    Ok(format!("{body}.onion"))
}

fn close(s: &TcpStream) {
    let _ = s.shutdown(Shutdown::Both);
}

fn left_until(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// `OnionSender._send(sock, data, deadline)`.
fn send_all(sock: &mut TcpStream, data: &[u8], deadline: Instant) -> Result<(), TransportError> {
    let left = left_until(deadline);
    if left.is_zero() {
        return Err(TransportError::fixed(texts::SEND_TIMEOUT));
    }
    sock.set_write_timeout(Some(left))
        .map_err(|_| TransportError::fixed(texts::CONNECTION_LOST_WHILE_SENDING))?;
    sock.write_all(data).map_err(|e| match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
            TransportError::fixed(texts::SEND_TIMEOUT)
        }
        _ => TransportError::fixed(texts::CONNECTION_LOST_WHILE_SENDING),
    })
}

/// `OnionSender(socks_port, socks_host="127.0.0.1", timeout=L_MAX)`.
pub struct OnionSender {
    host: Ipv4Addr,
    port: u16,
    timeout: Duration,
}

impl fmt::Debug for OnionSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OnionSender(socks_port={})", self.port)
    }
}

impl OnionSender {
    /// `OnionSender(socks_port, timeout=L_MAX)` on 127.0.0.1.
    pub fn new(socks_port: u16) -> Self {
        OnionSender {
            host: Ipv4Addr::LOCALHOST,
            port: socks_port,
            timeout: L_MAX,
        }
    }

    /// `OnionSender(socks_port, socks_host, timeout)`: a zero timeout is the Python `ValueError`.
    pub fn with_options(
        socks_port: u16,
        socks_host: Ipv4Addr,
        timeout: Duration,
    ) -> Result<Self, ValueError> {
        if timeout.is_zero() {
            return Err(ValueError(texts::TIMEOUT_POSITIVE));
        }
        Ok(OnionSender {
            host: socks_host,
            port: socks_port,
            timeout,
        })
    }

    /// The SOCKS port.
    pub fn socks_port(&self) -> u16 {
        self.port
    }

    /// `_socks_connect(host, port, deadline)`: the connected stream after a successful CONNECT.
    fn socks_connect(
        &self,
        host: &str,
        port: u16,
        deadline: Instant,
    ) -> Result<TcpStream, TransportError> {
        let left = left_until(deadline);
        if left.is_zero() {
            return Err(TransportError::fixed(texts::CONNECTION_TIMEOUT));
        }
        let addr = SocketAddr::from((self.host, self.port));
        let mut s = TcpStream::connect_timeout(&addr, left).map_err(|e| match e.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                TransportError::fixed(texts::SOCKS_CONNECT_TIMEOUT)
            }
            _ => TransportError::fixed(texts::SOCKS_PORT_UNAVAILABLE),
        })?;
        match socks_handshake(&mut s, host, port, deadline) {
            Ok(()) => Ok(s),
            Err(e) => {
                close(&s);
                Err(e)
            }
        }
    }

    /// `send(onion_address, packet, port=VIRTUAL_PORT)`.
    pub fn send_to_port(
        &self,
        onion_address: &str,
        packet: &[u8],
        port: u16,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let host = onion_host(onion_address)?;
        let frame = encode_frame(packet)?;
        let deadline = Instant::now() + self.timeout;
        let mut s = self.socks_connect(&host, port, deadline)?;
        // Without shutdown(Write): Tor does not keep half-closed streams (END would close the
        // reverse direction too, and the reply would be lost).
        let result = (|| {
            send_all(&mut s, &frame, deadline)?;
            let left = left_until(deadline);
            if left.is_zero() {
                return Err(TransportError::fixed(texts::REPLY_TIMEOUT));
            }
            read_frame(&mut s, Some(left))
        })();
        close(&s);
        result
    }

    /// `send(onion_address, packet)` to [`VIRTUAL_PORT`].
    pub fn send(
        &self,
        onion_address: &str,
        packet: &[u8],
    ) -> Result<Option<Vec<u8>>, TransportError> {
        self.send_to_port(onion_address, packet, VIRTUAL_PORT)
    }
}

impl Transport for OnionSender {
    fn send(&mut self, address: &str, packet: &[u8]) -> Result<Option<Vec<u8>>, TransportError> {
        OnionSender::send(self, address, packet)
    }
}

/// The greeting and the CONNECT of `_socks_connect` on a connected stream.
fn socks_handshake(
    s: &mut TcpStream,
    host: &str,
    port: u16,
    deadline: Instant,
) -> Result<(), TransportError> {
    send_all(s, b"\x05\x01\x00", deadline)?;
    let rep = read_exact_stage(s, 2, deadline, ReadStage::SocksGreeting)?;
    if rep[0] != 0x05 || rep[1] != 0x00 {
        return Err(TransportError::fixed(texts::SOCKS_NO_AUTH_REFUSED));
    }
    // host is `<56 chars>.onion` (62 bytes, checked by onion_host): its length fits one byte
    let mut req = Vec::with_capacity(7 + host.len());
    req.extend_from_slice(b"\x05\x01\x00\x03");
    req.push(host.len() as u8);
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    send_all(s, &req, deadline)?;
    let head = read_exact_stage(s, 4, deadline, ReadStage::SocksConnect)?;
    if head[0] != 0x05 {
        return Err(TransportError::fixed(texts::SOCKS_BAD_VERSION));
    }
    if head[1] != 0x00 {
        return Err(socks_refused(head[1]));
    }
    let skip = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => usize::from(read_exact_stage(s, 1, deadline, ReadStage::SocksConnect)?[0]),
        _ => return Err(TransportError::fixed(texts::SOCKS_BAD_ATYP)),
    };
    read_exact_stage(s, skip + 2, deadline, ReadStage::SocksConnect)?;
    Ok(())
}

/// `_recv_exact(sock, n, deadline, socks_stage=...)` without `allow_eof` (never `None`).
fn read_exact_stage(
    s: &mut TcpStream,
    n: usize,
    deadline: Instant,
    stage: ReadStage,
) -> Result<Vec<u8>, TransportError> {
    let got = recv_exact(s, n, Some(deadline), false, stage)?;
    // without allow_eof recv_exact returns Some(n bytes) or an error; an empty buffer of the
    // right length is never indexed out of range below (n >= 1 at every call site)
    Ok(got.unwrap_or_else(|| vec![0u8; n]))
}
