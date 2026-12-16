//! Myrtana v2: control of a local Tor process (stage 6.1) and Tor bridges (stage 6.2).
//!
//! A port of `crypto\v2\tor_control.py` and `crypto\v2\tor_bridges.py` (format 2). The protocol
//! logic (version parsing, the SAFECOOKIE exchange, ADD_ONION, the reply framing, the bridge
//! lines, the log scrubbing) is pure and works on bytes and strings; [`control`] is a thin
//! blocking socket layer (loopback only, read / write timeouts) over it.
//!
//! - [`path`]: `find_in_path`, `tor_path` (never the current directory, only absolute PATH
//!   entries);
//! - [`version`]: `parse_version`, `version_ok`, `tor_version` (`tor --version`, 60 s timeout);
//! - [`reply`]: the control-port reply framing of stem's `recv_message`;
//! - [`control`]: the control connection and `recv_exact` (the timeout / connection-break texts
//!   of `onion_transport._recv_exact`, a [`TransportError`]);
//! - [`safecookie`]: `authenticate_safecookie` (AUTHCHALLENGE / AUTHENTICATE, HMAC-SHA256);
//! - [`onion`]: `pow_add_onion_args`, `build_add_onion_command`, `parse_add_onion_response`;
//! - [`redact`]: the analogue of `_StemTraceFilter`: no command or reply text is ever logged by
//!   this crate; [`redact::redact_control_line`] keeps only the verb;
//! - [`bridges`]: `MYRTANA_BRIDGES` / `MYRTANA_OBFS4_PATH`, the torrc lines, `scrub_log`.
//!
//! Task 233 (steps 6.3-6.5, `onion_transport.py`, `transport.py`):
//! - [`transport`]: `ALLOWED_TYPES`, `peek_type`, the traits [`transport::Transport`] (sending)
//!   and [`transport::Route`] (the handler of the listener);
//! - [`frame`]: `encode_frame`, `read_frame`, `MIN_LEN`, `MAX_PACKET`, `L_MAX`;
//! - [`listener`]: `OnionListener` (the owning thread, the per-connection limits, the frame log);
//! - [`sender`]: `OnionSender` (SOCKS5 by hand, the refusal texts of `_SOCKS_REPLY`);
//! - [`node`]: `TorNode` (the onion service through the control port, the stable address, the
//!   erasure of the keys on `stop()`) and `SocksTor` (the client tor).
//!
//! Task 240 (step 8.3): `TorNode::is_alive` / `SocksTor::is_alive` (the process of tor has not
//! exited, `core_entry._tor_available` / `_socks_available`; no protocol change).
//!
//! Task 284 (SEC-03): [`proc_owner`]: on Linux the owner of the SOCKS port of `SocksTor` is read
//! from `/proc` (the listening inode against the sockets of the tor process and its descendants).
//!
//! Every error is a [`TorError`] or a [`TransportError`] whose text is the Python text (the two
//! non-`TorError` cases of [`version::TorVersionError`] have their own texts: see there). Secrets (the cookie, the nonces,
//! the AUTHENTICATE response, the ADD_ONION command with the key) are erased on drop and have a
//! redacted `Debug`.

#![forbid(unsafe_code)]

mod b64;
pub mod bridges;
pub mod check;
pub mod control;
mod error;
pub mod frame;
mod hex;
pub mod listener;
pub mod node;
pub mod onion;
pub mod path;
pub mod proc_owner;
pub mod redact;
pub mod reply;
pub mod safecookie;
pub mod sender;
pub mod transport;
pub mod version;

pub use error::{OnionError, TorError, TransportError, ValueError, texts};

/// The secret-bearing control command (`AUTHENTICATE <hash>`, `ADD_ONION ED25519-V3:<key> ...`):
/// erased on drop, `Debug` shows only the verb.
pub struct SecretCommand(zeroize::Zeroizing<String>);

impl SecretCommand {
    pub(crate) fn new(text: String) -> Self {
        SecretCommand(zeroize::Zeroizing::new(text))
    }

    /// The command line without CRLF, to be sent on the control port. Never log it.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretCommand({})", redact::redact_control_line(&self.0))
    }
}
