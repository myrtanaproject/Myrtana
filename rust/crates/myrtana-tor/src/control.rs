//! The thin blocking socket layer of the control port: loopback TCP only, read / write timeouts,
//! bounded lines ([`crate::reply`] limits). The protocol is in [`crate::safecookie`] and
//! [`crate::onion`]; this module only moves lines. It writes nothing to any log: no command and
//! no reply text leaves it except as the returned [`Reply`] (redacted `Debug`).

use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::SecretCommand;
use crate::error::{TorError, TransportError, texts};
use crate::onion::{AddOnionReply, parse_add_onion_response};
use crate::reply::{FrameError, MAX_LINE_LEN, Reply, ReplyFramer};
use crate::safecookie::{self, CookieRead, NONCE_LEN};

/// The pause between two looks for the cookie file (`time.sleep(0.25)`).
pub const COOKIE_POLL: Duration = Duration::from_millis(250);

/// A failure of the control connection (stem `ControllerError`: `SocketClosed` /
/// `ProtocolError`). The operations map it to their Python text; it carries no content.
#[derive(Debug)]
pub enum ControlIoError {
    Io(io::ErrorKind),
    Closed,
    Frame(FrameError),
    /// The command contains CR or LF (it would be two commands).
    BadCommand,
}

impl fmt::Display for ControlIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ControlIoError::Io(k) => write!(f, "control port I/O error ({k:?})"),
            ControlIoError::Closed => f.write_str("control port closed"),
            ControlIoError::Frame(e) => write!(f, "control port reply malformed ({e:?})"),
            ControlIoError::BadCommand => f.write_str("control command has a line break"),
        }
    }
}

impl std::error::Error for ControlIoError {}

/// One control connection. Generic over the stream so that the protocol can be driven over an
/// in-memory pair in tests; [`ControlConnection::connect_local`] gives the TCP one.
pub struct ControlConnection<S: Read + Write = TcpStream> {
    stream: BufReader<S>,
}

impl<S: Read + Write> fmt::Debug for ControlConnection<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ControlConnection")
    }
}

impl ControlConnection<TcpStream> {
    /// Connects to `127.0.0.1:port` within `timeout`; every later read and write has the same
    /// timeout. Only loopback: the control port is never reached over the network.
    pub fn connect_local(port: u16, timeout: Duration) -> io::Result<Self> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let stream = TcpStream::connect_timeout(&addr, timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        stream.set_nodelay(true)?;
        Ok(Self::from_stream(stream))
    }
}

impl<S: Read + Write> ControlConnection<S> {
    /// Wraps a connected stream (its timeouts are the caller's).
    pub fn from_stream(stream: S) -> Self {
        ControlConnection {
            stream: BufReader::new(stream),
        }
    }

    /// Sends `command` + CRLF.
    pub fn send_command(&mut self, command: &str) -> Result<(), ControlIoError> {
        if command.contains(['\r', '\n']) {
            return Err(ControlIoError::BadCommand);
        }
        let mut line = Zeroizing::new(Vec::with_capacity(command.len() + 2));
        line.extend_from_slice(command.as_bytes());
        line.extend_from_slice(b"\r\n");
        let w = self.stream.get_mut();
        w.write_all(&line)
            .map_err(|e| ControlIoError::Io(e.kind()))?;
        w.flush().map_err(|e| ControlIoError::Io(e.kind()))
    }

    /// Reads one raw line (up to and including '\n'), at most `MAX_LINE_LEN + 1` bytes.
    fn read_line(&mut self) -> Result<Zeroizing<Vec<u8>>, ControlIoError> {
        let mut buf = Zeroizing::new(Vec::new());
        let limit = (MAX_LINE_LEN + 1) as u64;
        let n = (&mut self.stream)
            .take(limit)
            .read_until(b'\n', &mut buf)
            .map_err(|e| ControlIoError::Io(e.kind()))?;
        if n == 0 {
            return Err(ControlIoError::Closed);
        }
        Ok(buf)
    }

    /// Reads one complete reply.
    pub fn recv_reply(&mut self) -> Result<Reply, ControlIoError> {
        let mut framer = ReplyFramer::new();
        loop {
            let line = self.read_line()?;
            if let Some(reply) = framer.push_line(&line).map_err(ControlIoError::Frame)? {
                return Ok(reply);
            }
        }
    }

    /// `msg(command)`: sends the command, reads its reply. (No SETEVENTS is ever sent, so tor
    /// sends no asynchronous 650 events on this connection.)
    pub fn request(&mut self, command: &str) -> Result<Reply, ControlIoError> {
        self.send_command(command)?;
        self.recv_reply()
    }
}

/// What [`recv_exact`] reads: a frame, or the reply of the Tor SOCKS port at one stage
/// (`socks_stage` of `onion_transport._recv_exact`). Only the error texts depend on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadStage {
    /// A frame (`socks_stage=None`).
    Frame,
    /// The reply to the SOCKS greeting (`_SOCKS_HELLO`).
    SocksGreeting,
    /// The reply to SOCKS CONNECT (`_SOCKS_CONNECT`).
    SocksConnect,
}

impl ReadStage {
    fn timeout_error(self) -> TransportError {
        match self.socks_stage() {
            None => TransportError::fixed(texts::FRAME_READ_TIMEOUT),
            Some(s) => TransportError::owned(format!("SOCKS: timeout {s}")),
        }
    }

    fn os_error(self) -> TransportError {
        match self.socks_stage() {
            None => TransportError::fixed(texts::FRAME_CONNECTION_LOST_WHILE_READING),
            Some(s) => TransportError::owned(format!("SOCKS: connection lost while reading {s}")),
        }
    }

    fn eof_error(self) -> TransportError {
        match self.socks_stage() {
            None => TransportError::fixed(texts::FRAME_CONNECTION_LOST_MID_FRAME),
            Some(s) => {
                TransportError::owned(format!("SOCKS: Tor closed the connection before {s}"))
            }
        }
    }

    fn socks_stage(self) -> Option<&'static str> {
        match self {
            ReadStage::Frame => None,
            ReadStage::SocksGreeting => Some(texts::SOCKS_STAGE_GREETING),
            ReadStage::SocksConnect => Some(texts::SOCKS_STAGE_CONNECT),
        }
    }
}

/// A stream whose read timeout can be set before each read (`socket.settimeout`).
pub trait ReadTimeout {
    /// Sets the timeout of the next reads (`None`: block).
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
}

impl ReadTimeout for TcpStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }
}

/// `onion_transport._recv_exact(sock, n, deadline, allow_eof, socks_stage)`: exactly `n` bytes
/// before `deadline` (`None`: no deadline, the stream's own timeout applies).
///
/// - `Ok(None)`: the peer closed the connection before the first byte and `allow_eof` is set;
/// - the deadline passed, or a read timed out (`TimedOut` / `WouldBlock`): `frame read timeout`
///   (`SOCKS: timeout <stage>`);
/// - another I/O error: `connection lost while reading` (`SOCKS: connection lost while reading
///   <stage>`);
/// - the peer closed the connection inside the `n` bytes: `connection lost in the middle of a
///   frame` (`SOCKS: Tor closed the connection before <stage>`).
///
/// Before each read the timeout of the stream is set to the time left (as Python). A failure to
/// set it is the "connection lost" text (Python lets that `OSError` through). An interrupted read
/// is retried (as Python's `recv` on EINTR).
pub fn recv_exact<S: Read + ReadTimeout>(
    sock: &mut S,
    n: usize,
    deadline: Option<Instant>,
    allow_eof: bool,
    stage: ReadStage,
) -> Result<Option<Vec<u8>>, TransportError> {
    let mut buf = vec![0u8; n];
    let mut got = 0;
    while got < n {
        if let Some(deadline) = deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(stage.timeout_error());
            }
            ReadTimeout::set_read_timeout(sock, Some(left)).map_err(|_| stage.os_error())?;
        }
        match sock.read(&mut buf[got..]) {
            Ok(0) => {
                if allow_eof && got == 0 {
                    return Ok(None);
                }
                return Err(stage.eof_error());
            }
            Ok(k) => got += k,
            Err(e) => match e.kind() {
                io::ErrorKind::Interrupted => {}
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                    return Err(stage.timeout_error());
                }
                _ => return Err(stage.os_error()),
            },
        }
    }
    Ok(Some(buf))
}

/// `TorError("Tor does not respond on the control port")`: for the caller's connect loop
/// (`TorNode.start` retries [`ControlConnection::connect_local`] until its deadline).
pub fn control_port_no_response() -> TorError {
    TorError::fixed(texts::CONTROL_PORT_NO_RESPONSE)
}

/// `tor_control.authenticate_safecookie(ctl, cookie_path, timeout)`: only SAFECOOKIE with the
/// cookie of our own DataDirectory. A missing / unreadable cookie is waited for (every
/// [`COOKIE_POLL`]) until `timeout`, then `... the authentication cookie did not appear`; any
/// other failure (wrong cookie size, a refused or malformed AUTHCHALLENGE, a wrong SERVERHASH,
/// a refused AUTHENTICATE, a connection error) is `... SAFECOOKIE authentication failed`.
///
/// `fill_nonce` fills the 32-byte client nonce from the caller's CSPRNG (the workspace has no
/// random source of its own); it is called once per exchange.
pub fn authenticate_safecookie<S: Read + Write>(
    conn: &mut ControlConnection<S>,
    cookie_path: &Path,
    timeout: Duration,
    fill_nonce: &mut dyn FnMut(&mut [u8; NONCE_LEN]),
) -> Result<(), TorError> {
    let failed = || TorError::fixed(texts::SAFECOOKIE_FAILED);
    let deadline = Instant::now() + timeout;
    let cookie = loop {
        match safecookie::read_cookie(cookie_path) {
            CookieRead::Ready(c) => break c,
            CookieRead::WrongSize => return Err(failed()),
            CookieRead::NotYet => {
                if Instant::now() > deadline {
                    return Err(TorError::fixed(texts::COOKIE_DID_NOT_APPEAR));
                }
                std::thread::sleep(COOKIE_POLL);
            }
        }
    };
    let mut client_nonce = Zeroizing::new([0u8; NONCE_LEN]);
    fill_nonce(&mut client_nonce);
    let reply = conn
        .request(&safecookie::authchallenge_command(&client_nonce))
        .map_err(|_| failed())?;
    let challenge = safecookie::parse_authchallenge(&reply)?;
    let command = safecookie::authenticate_command(&cookie, &client_nonce, &challenge)?;
    let reply = conn
        .request(command.expose_secret())
        .map_err(|_| failed())?;
    safecookie::check_authenticate_reply(&reply)
}

/// `TorNode.publish` without the process: sends the ADD_ONION command (a connection failure ->
/// `ADD_ONION failed on the control port`) and parses the reply (`parse_add_onion_response`).
/// The comparison of the ServiceID with the derived address is the caller's.
pub fn add_onion<S: Read + Write>(
    conn: &mut ControlConnection<S>,
    command: &SecretCommand,
) -> Result<AddOnionReply, TorError> {
    let reply = conn
        .request(command.expose_secret())
        .map_err(|_| TorError::fixed(texts::ADD_ONION_FAILED))?;
    parse_add_onion_response(&reply)
}
