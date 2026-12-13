//! ADD_ONION with the ED25519-V3 key: `tor_control.pow_add_onion_args`,
//! `build_add_onion_command`, `parse_add_onion_response`. The key is only in the
//! [`SecretCommand`] (erased on drop, redacted `Debug`); no error text contains the key, the
//! port target or the reply text.

use std::fmt;

use zeroize::Zeroizing;

use crate::SecretCommand;
use crate::error::{TorError, texts};
use crate::reply::Reply;

/// `VIRTUAL_PORT`.
pub const VIRTUAL_PORT: u16 = 80;
/// `POW_DEFENSES_ENABLED`.
pub const POW_DEFENSES_ENABLED: bool = true;
/// `POW_QUEUE_RATE` (tor default).
pub const POW_QUEUE_RATE: i64 = 250;
/// `POW_QUEUE_BURST` (tor default).
pub const POW_QUEUE_BURST: i64 = 2500;
/// `POW_QUEUE_MAX`: 32-bit unsigned (tor 0.4.9.17 refuses 2**32 in ADD_ONION).
pub const POW_QUEUE_MAX: i64 = 0xFFFF_FFFF;

/// `pow_add_onion_args(enabled, rate, burst)`: `["PoWDefensesEnabled=1", "PoWQueueRate=<n>",
/// "PoWQueueBurst=<n>"]`, or `[]` when the defence is disabled. `None` means the constant.
/// (`enabled` is a `bool` by type, so the Python "must be a bool" refusal cannot happen.)
pub fn pow_add_onion_args(
    enabled: Option<bool>,
    rate: Option<i64>,
    burst: Option<i64>,
) -> Result<Vec<String>, TorError> {
    let enabled = enabled.unwrap_or(POW_DEFENSES_ENABLED);
    let rate = rate.unwrap_or(POW_QUEUE_RATE);
    let burst = burst.unwrap_or(POW_QUEUE_BURST);
    if !enabled {
        return Ok(Vec::new());
    }
    for (name, value) in [("PoWQueueRate", rate), ("PoWQueueBurst", burst)] {
        if !(1..=POW_QUEUE_MAX).contains(&value) {
            return Err(TorError::owned(format!(
                "PoW setting is not valid: {name} must be an integer in 1..{POW_QUEUE_MAX}"
            )));
        }
    }
    if burst < rate {
        return Err(TorError::fixed(texts::POW_BURST_BELOW_RATE));
    }
    Ok(vec![
        "PoWDefensesEnabled=1".to_owned(),
        format!("PoWQueueRate={rate}"),
        format!("PoWQueueBurst={burst}"),
    ])
}

/// `_ARG_RE.fullmatch`: one control-protocol argument, printable ASCII without space.
fn is_arg(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// `build_add_onion_command(key_b64, ports, pow_args)`:
/// `ADD_ONION ED25519-V3:<key> Flags=DiscardPK Port=<v>,<target> ... <pow args>`.
///
/// `ports` are the `{virtual_port: "127.0.0.1:local"}` entries in order; `pow_args` `None` means
/// `pow_add_onion_args(None, None, None)` (the PoW arguments are not checked here, as in Python).
/// The checks run in the Python order: ports empty, each virtual port (1..65535) then its target,
/// then the key. A Rust slice may repeat a virtual port (a Python dict cannot); it is sent as is.
pub fn build_add_onion_command(
    key_b64: &str,
    ports: &[(i64, &str)],
    pow_args: Option<&[String]>,
) -> Result<SecretCommand, TorError> {
    let pow_args: Vec<String> = match pow_args {
        Some(a) => a.to_vec(),
        None => pow_add_onion_args(None, None, None)?,
    };
    if ports.is_empty() {
        return Err(TorError::fixed(texts::ADD_ONION_PORTS_EMPTY));
    }
    let mut port_parts = Vec::with_capacity(ports.len());
    for &(virtual_port, target) in ports {
        if !(1..=65535).contains(&virtual_port) {
            return Err(TorError::fixed(texts::ADD_ONION_BAD_VIRTUAL_PORT));
        }
        if !is_arg(target) {
            return Err(TorError::fixed(texts::ADD_ONION_BAD_TARGET));
        }
        port_parts.push(format!("Port={virtual_port},{target}"));
    }
    if !is_arg(key_b64) {
        return Err(TorError::fixed(texts::ADD_ONION_BAD_KEY));
    }
    let head_len = "ADD_ONION ED25519-V3:".len() + key_b64.len();
    let tail: Vec<&str> = std::iter::once("Flags=DiscardPK")
        .chain(port_parts.iter().map(String::as_str))
        .chain(pow_args.iter().map(String::as_str))
        .collect();
    let total = head_len + tail.iter().map(|p| p.len() + 1).sum::<usize>();
    // sized once: no reallocation leaves a copy of the key behind
    let mut cmd = String::with_capacity(total);
    cmd.push_str("ADD_ONION ED25519-V3:");
    cmd.push_str(key_b64);
    for p in tail {
        cmd.push(' ');
        cmd.push_str(p);
    }
    Ok(SecretCommand::new(cmd))
}

/// The parsed ADD_ONION reply (stem `AddOnionResponse`). `Debug` shows neither the service id
/// (the onion address; owner's decision of 2026-12-09, task 232) nor the key: only the length of
/// the service id (56 for a v3 address) and whether a key is present.
pub struct AddOnionReply {
    /// ServiceID: the address without `.onion`.
    pub service_id: String,
    /// `PrivateKey=<type>:<key>` (absent with `Flags=DiscardPK`), erased on drop.
    pub private_key: Option<(String, Zeroizing<String>)>,
}

impl fmt::Debug for AddOnionReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AddOnionReply(service_id=[redacted, {} chars], private_key={})",
            self.service_id.chars().count(),
            if self.private_key.is_some() {
                "[redacted]"
            } else {
                "None"
            }
        )
    }
}

fn invalid() -> TorError {
    TorError::fixed(texts::ADD_ONION_REPLY_INVALID)
}

/// `parse_add_onion_response(reply)`:
/// - not OK -> `tor refused ADD_ONION (status <code of the first line>)` (no reply text);
/// - the first line must start with `ServiceID=`; every line with '=' is split at the first '=':
///   `ServiceID` (the last one wins), `PrivateKey` / `ClientAuth` need a ':' in the value,
///   otherwise `ADD_ONION reply is not valid`;
/// - an empty ServiceID -> `ADD_ONION reply has no ServiceID`.
pub fn parse_add_onion_response(reply: &Reply) -> Result<AddOnionReply, TorError> {
    if !reply.is_ok() {
        return Err(TorError::owned(format!(
            "tor refused ADD_ONION (status {})",
            reply.first_code()
        )));
    }
    let lines: Vec<Zeroizing<String>> = reply.lines().iter().map(|l| l.content_text()).collect();
    if !lines[0].starts_with("ServiceID=") {
        return Err(invalid());
    }
    let mut service_id: Option<String> = None;
    let mut private_key = None;
    for line in &lines {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "ServiceID" => service_id = Some(value.to_owned()),
            "PrivateKey" => {
                let (t, k) = value.split_once(':').ok_or_else(invalid)?;
                private_key = Some((t.to_owned(), Zeroizing::new(k.to_owned())));
            }
            "ClientAuth" => {
                value.split_once(':').ok_or_else(invalid)?;
            }
            _ => {}
        }
    }
    match service_id {
        Some(sid) if !sid.is_empty() => Ok(AddOnionReply {
            service_id: sid,
            private_key,
        }),
        _ => Err(TorError::fixed(texts::ADD_ONION_NO_SERVICE_ID)),
    }
}
