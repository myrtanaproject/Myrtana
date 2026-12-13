//! SAFECOOKIE authentication (control-spec 3.24 AUTHCHALLENGE, 3.5 AUTHENTICATE), the exchange of
//! stem's `connection.authenticate_safecookie` as `tor_control.authenticate_safecookie` uses it:
//! only SAFECOOKIE, no PROTOCOLINFO, no fallback to NULL / HASHEDPASSWORD / COOKIE.
//!
//! 1. the cookie file (32 bytes) of our own DataDirectory is read ([`read_cookie`]);
//! 2. `AUTHCHALLENGE SAFECOOKIE <client nonce, 64 lowercase hex>` ([`authchallenge_command`]);
//! 3. the reply `250 AUTHCHALLENGE SERVERHASH=<64 hex> SERVERNONCE=<64 hex>` is parsed
//!    ([`parse_authchallenge`]) and SERVERHASH is checked in constant time against
//!    `HMAC-SHA256(SERVER_HASH_CONSTANT, cookie | client_nonce | server_nonce)` before anything
//!    derived from the cookie is sent: a foreign process on the port does not know the cookie;
//! 4. `AUTHENTICATE <HMAC-SHA256(CLIENT_HASH_CONSTANT, cookie | client_nonce | server_nonce)>`
//!    ([`authenticate_command`]); the reply must be OK ([`check_authenticate_reply`]).
//!
//! Every failure is `TorError("Tor control port: SAFECOOKIE authentication failed")`; a cookie
//! file that does not exist (or cannot be read) is [`CookieRead::NotYet`], which the caller waits
//! for (`... the authentication cookie did not appear` at the deadline).
//!
//! Where Python lets an exception other than `TorError` escape on a hostile reply (an empty
//! first line: `IndexError`; a 64-character SERVERHASH / SERVERNONCE that `int(x, 16)` accepts but
//! `unhexlify` refuses, such as `0x...` or `-...`: `binascii.Error`), this port gives the same
//! `SAFECOOKIE authentication failed`.

use std::fmt;
use std::path::Path;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::SecretCommand;
use crate::error::{TorError, texts};
use crate::hex;
use crate::path::py_is_space;
use crate::reply::Reply;

type HmacSha256 = Hmac<Sha256>;

/// stem `CLIENT_HASH_CONSTANT`.
pub const CLIENT_HASH_CONSTANT: &[u8] = b"Tor safe cookie authentication controller-to-server hash";
/// stem `SERVER_HASH_CONSTANT`.
pub const SERVER_HASH_CONSTANT: &[u8] = b"Tor safe cookie authentication server-to-controller hash";
/// `tor_control.COOKIE_FILE`: tor writes it into DataDirectory (CookieAuthentication 1).
pub const COOKIE_FILE: &str = "control_auth_cookie";
/// The cookie length (stem `_read_cookie`: any other size is refused).
pub const COOKIE_LEN: usize = 32;
/// The client and server nonce length.
pub const NONCE_LEN: usize = 32;

fn failed() -> TorError {
    TorError::fixed(texts::SAFECOOKIE_FAILED)
}

/// The 32-byte authentication cookie: erased on drop, redacted `Debug`.
pub struct Cookie(Zeroizing<[u8; COOKIE_LEN]>);

impl Cookie {
    /// The cookie from bytes (for fixed test data).
    pub fn from_bytes(bytes: [u8; COOKIE_LEN]) -> Self {
        Cookie(Zeroizing::new(bytes))
    }

    fn bytes(&self) -> &[u8; COOKIE_LEN] {
        &self.0
    }
}

impl fmt::Debug for Cookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Cookie([redacted])")
    }
}

/// The result of reading the cookie file (stem `_read_cookie`).
#[derive(Debug)]
pub enum CookieRead {
    Ready(Cookie),
    /// `UnreadableCookieFile`: the file does not exist or cannot be read — wait for it.
    NotYet,
    /// `IncorrectCookieSize`: the file is not 32 bytes — fail at once (stem never reads a file of
    /// another size: the port could name any file as its cookie).
    WrongSize,
}

/// stem `_read_cookie(cookie_path, True)`: existence, then the size from the metadata (must be
/// 32), then the content. A content that is not 32 bytes after all (the file changed between) is
/// `WrongSize` (Python would hash it and fail at the server hash).
pub fn read_cookie(path: &Path) -> CookieRead {
    let Ok(meta) = std::fs::metadata(path) else {
        return CookieRead::NotYet;
    };
    if meta.len() != COOKIE_LEN as u64 {
        return CookieRead::WrongSize;
    }
    let Ok(data) = std::fs::read(path) else {
        return CookieRead::NotYet;
    };
    let data = Zeroizing::new(data);
    let Ok(arr) = <[u8; COOKIE_LEN]>::try_from(data.as_slice()) else {
        return CookieRead::WrongSize;
    };
    CookieRead::Ready(Cookie::from_bytes(arr))
}

/// `AUTHCHALLENGE SAFECOOKIE <client nonce in lowercase hex>`.
pub fn authchallenge_command(client_nonce: &[u8; NONCE_LEN]) -> String {
    format!(
        "AUTHCHALLENGE SAFECOOKIE {}",
        hex::encode(client_nonce).as_str()
    )
}

/// The parsed AUTHCHALLENGE reply.
#[derive(Clone, PartialEq, Eq)]
pub struct Challenge {
    pub server_hash: [u8; 32],
    pub server_nonce: [u8; NONCE_LEN],
}

impl fmt::Debug for Challenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Challenge([redacted])")
    }
}

/// stem `ControlLine.pop_mapping` after `is_next_mapping(key)`: the key is what `^(\S+)=` gives
/// (the text before the LAST '=' of the leading non-space run), the value runs up to the next
/// ' '. Returns `(value, remainder)` when the key is `key`.
fn pop_mapping<'a>(rem: &'a str, key: &str) -> Option<(&'a str, &'a str)> {
    let run_end = rem.find(py_is_space).unwrap_or(rem.len());
    let eq = rem[..run_end].rfind('=')?;
    if eq == 0 || &rem[..eq] != key {
        return None;
    }
    let after = &rem[eq + 1..];
    Some(match after.split_once(' ') {
        Some((v, r)) => (v, r),
        None => (after, ""),
    })
}

/// stem `AuthChallengeResponse`: one line, code 250, `AUTHCHALLENGE SERVERHASH=<64 hex>
/// SERVERNONCE=<64 hex>` (anything after is ignored).
pub fn parse_authchallenge(reply: &Reply) -> Result<Challenge, TorError> {
    if !reply.is_ok() || reply.lines().len() > 1 {
        return Err(failed());
    }
    let content = reply.lines()[0].content_text();
    let rem: &str = &content;
    if rem.is_empty() {
        return Err(failed());
    }
    let (first, rem) = rem.split_once(' ').unwrap_or((rem, ""));
    if first != "AUTHCHALLENGE" {
        return Err(failed());
    }
    let (hash_hex, rem) = pop_mapping(rem, "SERVERHASH").ok_or_else(failed)?;
    let server_hash = hex::decode_exact::<32>(hash_hex).ok_or_else(failed)?;
    let (nonce_hex, _) = pop_mapping(rem, "SERVERNONCE").ok_or_else(failed)?;
    let server_nonce = hex::decode_exact::<NONCE_LEN>(nonce_hex).ok_or_else(failed)?;
    Ok(Challenge {
        server_hash,
        server_nonce,
    })
}

fn mac(
    constant: &[u8],
    cookie: &Cookie,
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
) -> HmacSha256 {
    let mut m = <HmacSha256 as Mac>::new_from_slice(constant).expect("HMAC takes any key length");
    m.update(cookie.bytes());
    m.update(client_nonce);
    m.update(server_nonce);
    m
}

/// `HMAC-SHA256(SERVER_HASH_CONSTANT, cookie | client_nonce | server_nonce)`: what tor must send.
pub fn expected_server_hash(
    cookie: &Cookie,
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
) -> [u8; 32] {
    mac(SERVER_HASH_CONSTANT, cookie, client_nonce, server_nonce)
        .finalize()
        .into_bytes()
        .into()
}

/// `HMAC-SHA256(CLIENT_HASH_CONSTANT, cookie | client_nonce | server_nonce)`: our response.
pub fn client_hash(
    cookie: &Cookie,
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(
        mac(CLIENT_HASH_CONSTANT, cookie, client_nonce, server_nonce)
            .finalize()
            .into_bytes()
            .into(),
    )
}

/// Checks SERVERHASH (constant time; stem compares two HMACs under a random key, the same
/// purpose), then gives `AUTHENTICATE <client hash in lowercase hex>`. A wrong server hash
/// (stem `AuthSecurityFailure`) -> `SAFECOOKIE authentication failed`, nothing is sent.
pub fn authenticate_command(
    cookie: &Cookie,
    client_nonce: &[u8; NONCE_LEN],
    challenge: &Challenge,
) -> Result<SecretCommand, TorError> {
    mac(
        SERVER_HASH_CONSTANT,
        cookie,
        client_nonce,
        &challenge.server_nonce,
    )
    .verify_slice(&challenge.server_hash)
    .map_err(|_| failed())?;
    let h = client_hash(cookie, client_nonce, &challenge.server_nonce);
    let hex = hex::encode(h.as_ref());
    // sized once: no reallocation leaves a copy of the response behind
    let mut cmd = String::with_capacity("AUTHENTICATE ".len() + hex.len());
    cmd.push_str("AUTHENTICATE ");
    cmd.push_str(&hex);
    Ok(SecretCommand::new(cmd))
}

/// The AUTHENTICATE reply: OK (any 250 line, stem `is_ok`) or `SAFECOOKIE authentication failed`.
pub fn check_authenticate_reply(reply: &Reply) -> Result<(), TorError> {
    if reply.is_ok() { Ok(()) } else { Err(failed()) }
}
