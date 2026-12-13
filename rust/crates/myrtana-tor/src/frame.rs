//! Step 6.3: the frame of `onion_transport.py`: the length of the packet (4 bytes BE), then the
//! packet. The length is at most [`MAX_PACKET`] and at least the minimum of the type
//! ([`min_len`]); a violation is a `FrameError` ([`TransportError::is_frame_error`]) and the rest
//! of the frame is not read.

use std::io::Read;
use std::time::{Duration, Instant};

use myrtana_wire::{
    ACK_LEN_NO_BLOCK, ENVELOPE_MIN_LEN, REQ_BUNDLE_LEN, REQ_CONTACT_LEN, RES_BUNDLE_LEN,
    RES_CONTACT_LEN, T_ACK_BUNDLE, T_DATA_ENVELOPE, T_ERR_EPOCH_EXCEEDED, T_ERR_EXPIRED,
    T_ERR_KEY_LOST, T_ERR_RATE_LIMITED, T_ERR_STALE_REQUEST, T_REQ_BUNDLE, T_REQ_CONTACT,
    T_RES_BUNDLE, T_RES_CONTACT, err_len,
};

use crate::control::{ReadStage, ReadTimeout, recv_exact};
use crate::error::{TransportError, texts};
use crate::transport::peek_type;

/// `L_MAX`: 120 s (`docs\protocol-v2.md`).
pub const L_MAX: Duration = Duration::from_secs(120);
/// `MAX_PACKET` = `wire.ACK_LEN_WITH_BLOCK` (3749).
pub const MAX_PACKET: usize = myrtana_wire::MAX_PACKET;
/// `HEADER_LEN`.
pub const HEADER_LEN: usize = 4;

/// `MIN_LEN[t]`: the minimum length of a packet of an allowed type; `None` for another type.
pub const fn min_len(ptype: u8) -> Option<usize> {
    match ptype {
        T_DATA_ENVELOPE => Some(ENVELOPE_MIN_LEN),
        T_REQ_BUNDLE => Some(REQ_BUNDLE_LEN),
        T_RES_BUNDLE => Some(RES_BUNDLE_LEN),
        T_ACK_BUNDLE => Some(ACK_LEN_NO_BLOCK),
        T_REQ_CONTACT => Some(REQ_CONTACT_LEN),
        T_RES_CONTACT => Some(RES_CONTACT_LEN),
        _ => err_len(ptype),
    }
}

/// `_type_name(packet)`: the name of the `wire.T_*` constant (`T_DATA_ENVELOPE` ...), `0x..` for
/// another type byte, `?` for a packet shorter than 2 bytes.
pub fn type_name(packet: &[u8]) -> String {
    let Some(&t) = packet.get(1) else {
        return "?".to_owned();
    };
    let name = match t {
        T_DATA_ENVELOPE => "T_DATA_ENVELOPE",
        T_REQ_BUNDLE => "T_REQ_BUNDLE",
        T_RES_BUNDLE => "T_RES_BUNDLE",
        T_ACK_BUNDLE => "T_ACK_BUNDLE",
        T_REQ_CONTACT => "T_REQ_CONTACT",
        T_RES_CONTACT => "T_RES_CONTACT",
        T_ERR_RATE_LIMITED => "T_ERR_RATE_LIMITED",
        T_ERR_STALE_REQUEST => "T_ERR_STALE_REQUEST",
        T_ERR_EPOCH_EXCEEDED => "T_ERR_EPOCH_EXCEEDED",
        T_ERR_KEY_LOST => "T_ERR_KEY_LOST",
        T_ERR_EXPIRED => "T_ERR_EXPIRED",
        other => return format!("0x{other:02x}"),
    };
    name.to_owned()
}

/// `_check_head(length, head)`: the version and the type, then the minimum of the type.
fn check_head(length: usize, head: &[u8]) -> Result<(), TransportError> {
    let t = peek_type(head).ok_or(TransportError::frame(texts::FRAME_UNKNOWN_TYPE))?;
    match min_len(t) {
        Some(min) if length >= min => Ok(()),
        _ => Err(TransportError::frame(texts::FRAME_SHORTER_THAN_TYPE_MIN)),
    }
}

/// `encode_frame(packet)`: 4 bytes of length BE + the packet; a packet outside the restrictions
/// is a `FrameError`.
pub fn encode_frame(packet: &[u8]) -> Result<Vec<u8>, TransportError> {
    let n = packet.len();
    if n > MAX_PACKET {
        return Err(TransportError::frame(texts::FRAME_PACKET_TOO_LARGE));
    }
    if n < 2 {
        return Err(TransportError::frame(texts::FRAME_SHORTER_THAN_HEADER));
    }
    check_head(n, &packet[..2])?;
    let mut out = Vec::with_capacity(HEADER_LEN + n);
    // n <= MAX_PACKET (3749) fits in u32
    out.extend_from_slice(&(n as u32).to_be_bytes());
    out.extend_from_slice(packet);
    Ok(out)
}

/// `read_frame(sock, timeout)`: one frame; `Ok(None)` when the peer closed the connection at the
/// frame boundary. `timeout` `None`: no deadline.
pub fn read_frame<S: Read + ReadTimeout>(
    sock: &mut S,
    timeout: Option<Duration>,
) -> Result<Option<Vec<u8>>, TransportError> {
    let deadline = timeout.map(|t| Instant::now() + t);
    read_frame_until(sock, deadline, deadline)
}

/// `_read_frame_until(sock, header_deadline, frame_deadline)`: `header_deadline` bounds the wait
/// for the 4-byte header, `frame_deadline` the whole frame. The checks and errors of
/// [`read_frame`].
pub fn read_frame_until<S: Read + ReadTimeout>(
    sock: &mut S,
    header_deadline: Option<Instant>,
    frame_deadline: Option<Instant>,
) -> Result<Option<Vec<u8>>, TransportError> {
    let Some(hdr) = recv_exact(sock, HEADER_LEN, header_deadline, true, ReadStage::Frame)? else {
        return Ok(None);
    };
    let mut len = [0u8; HEADER_LEN];
    len.copy_from_slice(&hdr);
    let n = u32::from_be_bytes(len) as usize;
    if n > MAX_PACKET {
        return Err(TransportError::frame(texts::FRAME_LENGTH_TOO_LARGE));
    }
    if n < 2 {
        return Err(TransportError::frame(texts::FRAME_SHORTER_THAN_HEADER));
    }
    let head = recv_exact(sock, 2, frame_deadline, false, ReadStage::Frame)?.unwrap_or_default();
    check_head(n, &head)?;
    let rest =
        recv_exact(sock, n - 2, frame_deadline, false, ReadStage::Frame)?.unwrap_or_default();
    let mut packet = head;
    packet.extend_from_slice(&rest);
    Ok(Some(packet))
}
