//! `tor_control.TorError`: one error type, its text is the Python text word for word. No text
//! contains a key, a cookie, a nonce, a bridge line, an onion address or a full path.

use std::borrow::Cow;
use std::fmt;

/// The fixed texts of `tor_control.py` / `tor_bridges.py` (format 2).
pub mod texts {
    /// `tor_control.parse_version`.
    pub const VERSION_NOT_RECOGNIZED: &str = "Tor version not recognized";
    /// `TorNode.start` after `version_ok` is false.
    pub const VERSION_BELOW_MINIMUM: &str = "Tor version is below the minimum 0.4.9.16";
    /// `tor_control.tor_path`, `MYRTANA_TOR_PATH` set to a missing file.
    pub const TOR_PATH_MISSING_FILE: &str =
        "Tor not found: MYRTANA_TOR_PATH points to a file that does not exist";
    /// `tor_control.tor_path`, nothing found.
    pub const TOR_NOT_FOUND: &str = "Tor not found: set MYRTANA_TOR_PATH or add tor to PATH";
    /// `tor_control.authenticate_safecookie`, the cookie file did not appear before the deadline.
    pub const COOKIE_DID_NOT_APPEAR: &str =
        "Tor control port: the authentication cookie did not appear";
    /// `tor_control.authenticate_safecookie`, any other failure.
    pub const SAFECOOKIE_FAILED: &str = "Tor control port: SAFECOOKIE authentication failed";
    /// `TorNode.start`, the control port does not answer.
    pub const CONTROL_PORT_NO_RESPONSE: &str = "Tor does not respond on the control port";
    /// `TorNode.publish`, the control connection failed while sending ADD_ONION.
    pub const ADD_ONION_FAILED: &str = "ADD_ONION failed on the control port";
    /// `parse_add_onion_response`.
    pub const ADD_ONION_REPLY_INVALID: &str = "ADD_ONION reply is not valid";
    /// `parse_add_onion_response`.
    pub const ADD_ONION_NO_SERVICE_ID: &str = "ADD_ONION reply has no ServiceID";
    /// `build_add_onion_command`.
    pub const ADD_ONION_PORTS_EMPTY: &str = "ADD_ONION: ports must be a non-empty dict";
    /// `build_add_onion_command`.
    pub const ADD_ONION_BAD_VIRTUAL_PORT: &str = "ADD_ONION: the virtual port is not valid";
    /// `build_add_onion_command`.
    pub const ADD_ONION_BAD_TARGET: &str = "ADD_ONION: the port target is not valid";
    /// `build_add_onion_command`.
    pub const ADD_ONION_BAD_KEY: &str = "ADD_ONION: the key is not valid";
    /// `pow_add_onion_args`.
    pub const POW_BURST_BELOW_RATE: &str =
        "PoW setting is not valid: PoWQueueBurst must be >= PoWQueueRate";

    // `onion_transport._recv_exact` (`TransportError`, `test_onion_errtext.py`), task 232.
    /// A frame is not read before its deadline.
    pub const FRAME_READ_TIMEOUT: &str = "frame read timeout";
    /// An OS error while reading a frame.
    pub const FRAME_CONNECTION_LOST_WHILE_READING: &str = "connection lost while reading";
    /// The peer closed the connection inside a frame.
    pub const FRAME_CONNECTION_LOST_MID_FRAME: &str = "connection lost in the middle of a frame";
    /// `_SOCKS_HELLO`: the stage name of the reply to the SOCKS greeting.
    pub const SOCKS_STAGE_GREETING: &str = "greeting reply";
    /// `_SOCKS_CONNECT`: the stage name of the reply to SOCKS CONNECT.
    pub const SOCKS_STAGE_CONNECT: &str = "CONNECT reply";

    // `onion_transport.py` (task 233): the frame (`FrameError`).
    /// `_check_head`: the version or the type is not allowed (`transport.peek_type`).
    pub const FRAME_UNKNOWN_TYPE: &str = "frame: unknown packet version or type";
    /// `_check_head`: shorter than `MIN_LEN[type]`.
    pub const FRAME_SHORTER_THAN_TYPE_MIN: &str =
        "frame: packet shorter than the minimum for the type";
    /// `encode_frame`: the packet is longer than `MAX_PACKET`.
    pub const FRAME_PACKET_TOO_LARGE: &str = "frame: packet larger than the maximum";
    /// `encode_frame` / `read_frame`: fewer than 2 bytes.
    pub const FRAME_SHORTER_THAN_HEADER: &str = "frame: packet shorter than the header";
    /// `read_frame`: the length field is larger than `MAX_PACKET`.
    pub const FRAME_LENGTH_TOO_LARGE: &str = "frame: length larger than the maximum";

    // `OnionListener` (`TransportError`).
    /// `run_owner` / `_call_route` after the owning thread stopped.
    pub const OWNER_STOPPED: &str = "the listener's owning thread has stopped";
    /// `_route_owned` after `stop()`.
    pub const LISTENER_STOPPED: &str = "listener stopped";
    /// `_call_route`: `route_timeout` exceeded (`_RouteTimeout`).
    pub const ROUTE_TIMEOUT: &str = "packet processing did not finish in time";
    /// `_call_route`: the queued call was cancelled by `stop()`.
    pub const ROUTE_CANCELLED: &str = "packet processing cancelled on stop";
    /// `start` after `stop`.
    pub const LISTENER_STOPPED_FOR_GOOD: &str = "listener stopped for good; a new one is needed";
    /// `start` twice.
    pub const LISTENER_ALREADY_RUNNING: &str = "listener is already running";
    /// `start`: bind / listen failed.
    pub const LISTEN_PORT_FAILED: &str = "could not open the local listening port";
    /// `publish` before `start`.
    pub const LISTENER_NOT_RUNNING: &str = "listener is not running";
    /// `publish`: a failure that is not a `TorError`.
    pub const PUBLICATION_FAILED: &str = "onion service publication failed";
    /// `stop` from the owning thread.
    pub const STOP_FROM_OWNER: &str = "stop() must not be called from the owning thread";
    /// `_serve`: the reply would be sent after the connection lifetime.
    pub const CONN_LIFETIME_EXCEEDED: &str = "connection lifetime exceeded";

    // `OnionSender` (`TransportError`).
    /// `_onion_host`.
    pub const CONTACT_ADDRESS_INVALID: &str = "contact address: invalid onion v3 format";
    /// `_socks_connect`: the deadline passed before the connection.
    pub const CONNECTION_TIMEOUT: &str = "connection timeout";
    /// `_socks_connect`: `socket.timeout` on connect.
    pub const SOCKS_CONNECT_TIMEOUT: &str = "timeout connecting to the Tor SOCKS port";
    /// `_socks_connect`: another `OSError` on connect.
    pub const SOCKS_PORT_UNAVAILABLE: &str = "Tor SOCKS port unavailable";
    /// The greeting reply is not `05 00`.
    pub const SOCKS_NO_AUTH_REFUSED: &str =
        "SOCKS: the server did not accept the no-authentication method";
    /// The CONNECT reply version is not 5.
    pub const SOCKS_BAD_VERSION: &str = "SOCKS: invalid reply version";
    /// The CONNECT reply has an unknown address type.
    pub const SOCKS_BAD_ATYP: &str = "SOCKS: invalid address type in the reply";
    /// `_SOCKS_REPLY.get(code, "unknown code")`.
    pub const SOCKS_UNKNOWN_CODE: &str = "unknown code";
    /// `_send`: the deadline passed or the write timed out.
    pub const SEND_TIMEOUT: &str = "send timeout";
    /// `_send`: another `OSError`.
    pub const CONNECTION_LOST_WHILE_SENDING: &str = "connection lost while sending";
    /// `send`: no time left before reading the reply frame.
    pub const REPLY_TIMEOUT: &str = "timeout waiting for a reply";

    // `SocksTor` (`TransportError`).
    /// The SOCKS port did not open before the deadline.
    pub const SOCKS_PORT_NOT_OPENED: &str = "tor did not open the SOCKS port";
    /// `check_port_owner` failed for the SOCKS port.
    pub const SOCKS_PORT_FOREIGN: &str = "the SOCKS port is held by another process";
    /// Task 284 (Linux): the owner of the SOCKS port could not be read from `/proc`.
    pub const SOCKS_PORT_OWNER_UNKNOWN: &str =
        "the owner of the SOCKS port could not be determined";
    /// `check_port_owner` failed for the control port (`control=True`).
    pub const SOCKS_CONTROL_PORT_FOREIGN: &str = "the control port is held by another process";
    /// The control port did not open (`control=True`).
    pub const SOCKS_CONTROL_PORT_NOT_OPENED: &str = "tor did not open the control port";
    /// SAFECOOKIE failed (`control=True`); lowercase "tor", as in Python.
    pub const SOCKS_SAFECOOKIE_FAILED: &str = "tor control port: SAFECOOKIE authentication failed";
    /// `sender()` before `start()`.
    pub const CLIENT_TOR_NOT_RUNNING: &str = "client tor is not running";

    // `tor_control.TorNode` (`TorError`).
    /// `_rekey`: the seed gives another address.
    pub const SEED_DOES_NOT_MATCH: &str = "the given seed does not match the address of this node";
    /// `start` after `stop` without a seed.
    pub const KEYS_ERASED: &str = "node was stopped and its keys were erased: \
                                   pass master_seed= or onion_seed= to start() to start it again";
    /// `start` twice.
    pub const NODE_ALREADY_STARTED: &str = "node is already started";
    /// `publish` before `start` / after `stop`.
    pub const NODE_NOT_STARTED: &str = "node not started";
    /// `publish`: the ServiceID is not the derived address.
    pub const SERVICE_ADDRESS_MISMATCH: &str =
        "service address does not match the one derived from the mnemonic";
    /// `check_port_owner`.
    pub const TOR_PORT_FOREIGN: &str = "the tor port is held by another process";
    /// Task 284: `proc_owner::check_port_owner_in` could not determine the owner.
    pub const TOR_PORT_OWNER_UNKNOWN: &str = "the owner of the tor port could not be determined";

    // `ValueError` texts of the constructors.
    /// `OnionListener(read_timeout=...)`.
    pub const READ_TIMEOUT_POSITIVE: &str = "read_timeout: a positive number of seconds";
    /// `OnionListener(route_timeout=...)`.
    pub const ROUTE_TIMEOUT_RANGE: &str =
        "route_timeout: a positive number of seconds not greater than L_MAX";
    /// `OnionListener(max_conn_lifetime=...)`.
    pub const MAX_CONN_LIFETIME_POSITIVE: &str = "max_conn_lifetime: a positive number of seconds";
    /// `OnionListener(max_frames=...)`.
    pub const MAX_FRAMES_POSITIVE: &str = "max_frames: a positive integer";
    /// `OnionListener(idle_timeout=...)`.
    pub const IDLE_TIMEOUT_POSITIVE: &str = "idle_timeout: a positive number of seconds";
    /// `OnionSender(timeout=...)`.
    pub const TIMEOUT_POSITIVE: &str = "timeout: a positive number of seconds";
}

/// `onion_transport.TransportError`: a transport error (the timeouts and the connection breaks of
/// `_recv_exact`, the frame, the listener, SOCKS). `Display` gives the Python text; no text has an
/// address, a key or packet bytes. [`TransportError::is_frame_error`] is `isinstance(e,
/// FrameError)` (`FrameError` is a subclass of `TransportError` in Python).
#[derive(Clone, PartialEq, Eq)]
pub struct TransportError {
    text: Cow<'static, str>,
    frame: bool,
}

impl TransportError {
    pub(crate) const fn fixed(text: &'static str) -> Self {
        TransportError {
            text: Cow::Borrowed(text),
            frame: false,
        }
    }

    pub(crate) fn owned(text: String) -> Self {
        TransportError {
            text: Cow::Owned(text),
            frame: false,
        }
    }

    /// `FrameError(text)`.
    pub(crate) const fn frame(text: &'static str) -> Self {
        TransportError {
            text: Cow::Borrowed(text),
            frame: true,
        }
    }

    /// The text (the same as `Display`).
    pub fn text(&self) -> &str {
        &self.text
    }

    /// `isinstance(e, FrameError)`: the frame violates the restrictions.
    pub fn is_frame_error(&self) -> bool {
        self.frame
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl fmt::Debug for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.frame {
            write!(f, "FrameError({:?})", self.text)
        } else {
            write!(f, "TransportError({:?})", self.text)
        }
    }
}

impl std::error::Error for TransportError {}

/// A Python `ValueError` of a constructor argument (`OnionListener`, `OnionSender`). The text is
/// the Python text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValueError(pub &'static str);

impl fmt::Display for ValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ValueError {}

/// An operation of `onion_transport.py` that can raise either a `TorError` (`tor_path`, the
/// version, the bridges, `TorNode.publish`) or a `TransportError` (`SocksTor`, `OnionListener`),
/// or a `ValueError` of an argument. `Display` is the text of the inner error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnionError {
    Tor(TorError),
    Transport(TransportError),
    Value(ValueError),
}

impl fmt::Display for OnionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OnionError::Tor(e) => fmt::Display::fmt(e, f),
            OnionError::Transport(e) => fmt::Display::fmt(e, f),
            OnionError::Value(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for OnionError {}

impl From<TorError> for OnionError {
    fn from(e: TorError) -> Self {
        OnionError::Tor(e)
    }
}

impl From<TransportError> for OnionError {
    fn from(e: TransportError) -> Self {
        OnionError::Transport(e)
    }
}

impl From<ValueError> for OnionError {
    fn from(e: ValueError) -> Self {
        OnionError::Value(e)
    }
}

/// `tor_control.TorError`. `Display` gives the Python text.
#[derive(Clone, PartialEq, Eq)]
pub struct TorError(Cow<'static, str>);

impl TorError {
    pub(crate) const fn fixed(text: &'static str) -> Self {
        TorError(Cow::Borrowed(text))
    }

    pub(crate) fn owned(text: String) -> Self {
        TorError(Cow::Owned(text))
    }

    /// The text (the same as `Display`).
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for TorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TorError({:?})", self.0)
    }
}

impl std::error::Error for TorError {}
