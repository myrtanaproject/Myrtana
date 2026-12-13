//! The binary parser and builder of the Myrtana v2 service packets (port of `crypto\v2\wire.py`).
//!
//! Layout: `docs\protocol-v2.md`, sections 2–9. Only bytes are parsed and assembled here: signature
//! checks, HPKE, HKDF, time windows, caches and cooldowns are elsewhere. For the signature check the
//! module gives the signed data (`signed_*`).
//!
//! Parity with Python: every check and its order is the same as in `wire.py`, and the text of
//! every [`ParseError`] (its `Display`) is byte-for-byte the text of the Python `ParseError`. Field
//! sizes that Python checks at run time (`"field size"`, `"envelope header: 77 bytes"`, the type
//! checks of `build_envelope_header`, `"error: packet length"`) are fixed-size arrays here, so those
//! errors cannot occur and have no variant.

use std::fmt;

pub const VER: u8 = 0x02;
/// 10 bytes of ASCII.
pub const DOMAIN: &[u8; 10] = b"MYRTANA-v2";

pub const T_DATA_ENVELOPE: u8 = 0x00;
pub const T_REQ_BUNDLE: u8 = 0x01;
pub const T_RES_BUNDLE: u8 = 0x02;
pub const T_ACK_BUNDLE: u8 = 0x03;
pub const T_REQ_CONTACT: u8 = 0x04;
pub const T_RES_CONTACT: u8 = 0x05;
pub const T_ERR_RATE_LIMITED: u8 = 0x10;
pub const T_ERR_STALE_REQUEST: u8 = 0x11;
pub const T_ERR_EPOCH_EXCEEDED: u8 = 0x12;
pub const T_ERR_KEY_LOST: u8 = 0x13;
pub const T_ERR_EXPIRED: u8 = 0x14;

pub const IK_LEN: usize = 32;
pub const NONCE_LEN: usize = 32;
pub const MSG_ID_LEN: usize = 16;
pub const EPOCH_ID_LEN: usize = 16;
pub const SIG_LEN: usize = 64;
/// Fixed (17.2).
pub const KEY_COUNT: u8 = 100;
/// `KEY_ID` (BE) || X25519 public.
pub const KEY_ENTRY_LEN: usize = 4 + 32;
pub const KEYS_LEN: usize = KEY_COUNT as usize * KEY_ENTRY_LEN; // 3600

pub const ENVELOPE_HEADER_LEN: usize = 77;
/// 157: payload >= MAC.
pub const ENVELOPE_MIN_LEN: usize = ENVELOPE_HEADER_LEN + 16 + SIG_LEN;
/// `KEY_ID` + HPKE encap + MAC.
pub const EPOCH_INIT_MIN_PAYLOAD: usize = 4 + 32 + 16;

/// `DATA_ENVELOPE`, bit 0.
pub const FLAG_EPOCH_INIT: u8 = 0x01;
/// `RES_BUNDLE`, bit 0.
pub const FLAG_RESET: u8 = 0x01;
/// `REQ_BUNDLE`, bit 0.
pub const FLAG_HARD_RESET: u8 = 0x01;
/// `ACK_BUNDLE`, bit 0.
pub const FLAG_BUNDLE_ATTACHED: u8 = 0x01;
/// `ACK_BUNDLE`, bit 1.
pub const FLAG_RESPONSE_TO_REQ: u8 = 0x02;

pub const ACK_LEN_NO_BLOCK: usize = 116;
/// The bundle block of `ACK_BUNDLE`: `nonce_A` || count || keys (not a named constant in Python).
pub const ACK_BLOCK_LEN: usize = NONCE_LEN + 1 + KEYS_LEN; // 3633
pub const ACK_LEN_WITH_BLOCK: usize = 52 + ACK_BLOCK_LEN + SIG_LEN; // 3749

pub const REQ_BUNDLE_LEN: usize = 171;
pub const RES_BUNDLE_LEN: usize = 68 + KEYS_LEN + SIG_LEN; // 3732
pub const REQ_CONTACT_LEN: usize = 138;
pub const RES_CONTACT_LEN: usize = 67 + KEYS_LEN + SIG_LEN; // 3731

/// The largest packet of the protocol (`onion_transport.MAX_PACKET` = `wire.ACK_LEN_WITH_BLOCK`).
/// As in Python, the parsers here do not apply it (`parse_envelope` has no upper bound): the frame
/// limit is enforced by the transport.
pub const MAX_PACKET: usize = ACK_LEN_WITH_BLOCK;

/// `ERR_LEN` of Python: the fixed length of a signed error, `None` for a non-error type.
pub const fn err_len(ptype: u8) -> Option<usize> {
    match ptype {
        T_ERR_RATE_LIMITED => Some(134),
        T_ERR_STALE_REQUEST => Some(130),
        T_ERR_EPOCH_EXCEEDED => Some(132),
        T_ERR_KEY_LOST => Some(134),
        T_ERR_EXPIRED => Some(114),
        _ => None,
    }
}

pub type Ik = [u8; IK_LEN];
pub type Nonce = [u8; NONCE_LEN];
pub type MsgId = [u8; MSG_ID_LEN];
pub type EpochId = [u8; EPOCH_ID_LEN];
pub type Sig = [u8; SIG_LEN];
pub type Keys = [u8; KEYS_LEN];
pub type EnvelopeHeader = [u8; ENVELOPE_HEADER_LEN];

/// The packet name used in the text of an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packet {
    DataEnvelope,
    ReqBundle,
    ResBundle,
    AckBundle,
    ResContact,
}

impl Packet {
    pub const fn name(self) -> &'static str {
        match self {
            Packet::DataEnvelope => "DATA_ENVELOPE",
            Packet::ReqBundle => "REQ_BUNDLE",
            Packet::ResBundle => "RES_BUNDLE",
            Packet::AckBundle => "ACK_BUNDLE",
            Packet::ResContact => "RES_CONTACT",
        }
    }
}

/// A packet that does not conform to the layout (Python `wire.ParseError`). The text is for the
/// log, not for the user; it carries only lengths, type bytes and flag bytes, never key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// `type 0x{ptype}: length {got}, expected {expected}` (fixed-length packets).
    Length {
        ptype: u8,
        got: usize,
        expected: usize,
    },
    /// `unknown version 0x{version}`.
    UnknownVersion { version: u8 },
    /// `type 0x{got}, expected 0x{expected}`.
    WrongType { got: u8, expected: u8 },
    /// `{packet}: non-zero reserved bits of flags 0x{flags}`.
    ReservedFlags { packet: Packet, flags: u8 },
    /// `{packet}: count {got}, expected 100`.
    Count { packet: Packet, got: u8 },
    /// `ACK_BUNDLE: version or type`.
    AckVersionOrType,
    /// `ACK_BUNDLE: shorter than the header`.
    AckShort,
    /// `ACK_BUNDLE: length {got}, expected {expected}`.
    AckLength { got: usize, expected: usize },
    /// `ACK_BUNDLE: ack_kind 0x{ack_kind}`.
    AckKind { ack_kind: u8 },
    /// `ACK_BUNDLE: flags 0x{flags}` (builder only; the parser reports [`ParseError::ReservedFlags`]).
    AckFlags { flags: u8 },
    /// `ACK_BUNDLE: the bundle block does not match flags` (builder only).
    AckBlockMismatch,
    /// `error: shorter than the header`.
    ErrorShort,
    /// `error: unknown type 0x{ptype}`.
    UnknownErrorType { ptype: u8 },
    /// `DATA_ENVELOPE: length {got} < 157`.
    EnvelopeLength { got: usize },
    /// `DATA_ENVELOPE: version 0x{version}`.
    EnvelopeVersion { version: u8 },
    /// `DATA_ENVELOPE: type 0x{ptype}`.
    EnvelopeType { ptype: u8 },
    /// `DATA_ENVELOPE: payload {got} < 52 with IS_EPOCH_INIT`.
    EpochInitPayload { got: usize },
    /// `build_envelope_header: flags` (builder only).
    HeaderFlags,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            ParseError::Length {
                ptype,
                got,
                expected,
            } => write!(f, "type 0x{ptype:02x}: length {got}, expected {expected}"),
            ParseError::UnknownVersion { version } => write!(f, "unknown version 0x{version:02x}"),
            ParseError::WrongType { got, expected } => {
                write!(f, "type 0x{got:02x}, expected 0x{expected:02x}")
            }
            ParseError::ReservedFlags { packet, flags } => write!(
                f,
                "{}: non-zero reserved bits of flags 0x{flags:02x}",
                packet.name()
            ),
            ParseError::Count { packet, got } => {
                write!(f, "{}: count {got}, expected {KEY_COUNT}", packet.name())
            }
            ParseError::AckVersionOrType => f.write_str("ACK_BUNDLE: version or type"),
            ParseError::AckShort => f.write_str("ACK_BUNDLE: shorter than the header"),
            ParseError::AckLength { got, expected } => {
                write!(f, "ACK_BUNDLE: length {got}, expected {expected}")
            }
            ParseError::AckKind { ack_kind } => write!(f, "ACK_BUNDLE: ack_kind 0x{ack_kind:02x}"),
            ParseError::AckFlags { flags } => write!(f, "ACK_BUNDLE: flags 0x{flags:02x}"),
            ParseError::AckBlockMismatch => {
                f.write_str("ACK_BUNDLE: the bundle block does not match flags")
            }
            ParseError::ErrorShort => f.write_str("error: shorter than the header"),
            ParseError::UnknownErrorType { ptype } => {
                write!(f, "error: unknown type 0x{ptype:02x}")
            }
            ParseError::EnvelopeLength { got } => {
                write!(f, "DATA_ENVELOPE: length {got} < {ENVELOPE_MIN_LEN}")
            }
            ParseError::EnvelopeVersion { version } => {
                write!(f, "DATA_ENVELOPE: version 0x{version:02x}")
            }
            ParseError::EnvelopeType { ptype } => write!(f, "DATA_ENVELOPE: type 0x{ptype:02x}"),
            ParseError::EpochInitPayload { got } => write!(
                f,
                "DATA_ENVELOPE: payload {got} < {EPOCH_INIT_MIN_PAYLOAD} with IS_EPOCH_INIT"
            ),
            ParseError::HeaderFlags => f.write_str("build_envelope_header: flags"),
        }
    }
}

impl std::error::Error for ParseError {}

// ---------------------------------------------------------------- common helpers

fn check_header(data: &[u8], ptype: u8, length: usize) -> Result<(), ParseError> {
    if data.len() != length {
        return Err(ParseError::Length {
            ptype,
            got: data.len(),
            expected: length,
        });
    }
    if data[0] != VER {
        return Err(ParseError::UnknownVersion { version: data[0] });
    }
    if data[1] != ptype {
        return Err(ParseError::WrongType {
            got: data[1],
            expected: ptype,
        });
    }
    Ok(())
}

/// A fixed-size copy of `data[at..at + N]`. Callers have checked the length beforehand.
fn arr<const N: usize>(data: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&data[at..at + N]);
    out
}

fn boxed_keys(data: &[u8], at: usize) -> Box<Keys> {
    let mut out = Box::new([0u8; KEYS_LEN]);
    out.copy_from_slice(&data[at..at + KEYS_LEN]);
    out
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

// ---------------------------------------------------------------- 0x01 REQ_BUNDLE

/// Layout (section 4): VER(1) || 0x01(1) || IK_A(32) @2 || IK_B(32) @34 || created_at(8, BE) @66 ||
/// nonce_A(32) @74 || flags(1) @106 || sig(64) @107 — 171 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReqBundle {
    /// The requester (signer).
    pub ik_a: Ik,
    /// The intended recipient (the issuer of the bundle), covered by the signature.
    pub ik_b: Ik,
    pub created_at: u64,
    pub nonce_a: Nonce,
    pub flags: u8,
    pub sig: Sig,
}

const RB_FLAGS: usize = 106;

pub fn parse_req_bundle(data: &[u8]) -> Result<ReqBundle, ParseError> {
    check_header(data, T_REQ_BUNDLE, REQ_BUNDLE_LEN)?;
    let flags = data[RB_FLAGS];
    if flags & !FLAG_HARD_RESET != 0 {
        return Err(ParseError::ReservedFlags {
            packet: Packet::ReqBundle,
            flags,
        });
    }
    Ok(ReqBundle {
        ik_a: arr(data, 2),
        ik_b: arr(data, 34),
        created_at: u64::from_be_bytes(arr(data, 66)),
        nonce_a: arr(data, 74),
        flags,
        sig: arr(data, 107),
    })
}

/// The assembly of REQ_BUNDLE (171 bytes). As in Python and as the parser, reserved bits of
/// `flags` are rejected ([`ParseError::ReservedFlags`]). The signature is over [`signed_req_bundle`].
pub fn build_req_bundle(
    ik_a: &Ik,
    ik_b: &Ik,
    created_at: u64,
    nonce_a: &Nonce,
    flags: u8,
    sig: &Sig,
) -> Result<Vec<u8>, ParseError> {
    if flags & !FLAG_HARD_RESET != 0 {
        return Err(ParseError::ReservedFlags {
            packet: Packet::ReqBundle,
            flags,
        });
    }
    Ok(cat(&[
        &[VER, T_REQ_BUNDLE],
        ik_a,
        ik_b,
        &created_at.to_be_bytes(),
        nonce_a,
        &[flags],
        sig,
    ]))
}

/// DOMAIN || 0x01 || IK_A || IK_B || created_at || nonce_A || flags — 116 bytes.
///
/// IK_B (the recipient) binds the request to one issuer (pre-audit item M1).
pub fn signed_req_bundle(
    ik_a: &Ik,
    ik_b: &Ik,
    created_at: u64,
    nonce_a: &Nonce,
    flags: u8,
) -> Vec<u8> {
    cat(&[
        DOMAIN,
        &[T_REQ_BUNDLE],
        ik_a,
        ik_b,
        &created_at.to_be_bytes(),
        nonce_a,
        &[flags],
    ])
}

// ---------------------------------------------------------------- 0x02 RES_BUNDLE

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResBundle {
    pub ik_b: Ik,
    pub nonce_a: Nonce,
    pub flags: u8,
    /// `KEY_COUNT * KEY_ENTRY_LEN` bytes.
    pub keys: Box<Keys>,
    pub sig: Sig,
}

pub fn parse_res_bundle(data: &[u8]) -> Result<ResBundle, ParseError> {
    check_header(data, T_RES_BUNDLE, RES_BUNDLE_LEN)?;
    let flags = data[66];
    if flags & !FLAG_RESET != 0 {
        return Err(ParseError::ReservedFlags {
            packet: Packet::ResBundle,
            flags,
        });
    }
    if data[67] != KEY_COUNT {
        return Err(ParseError::Count {
            packet: Packet::ResBundle,
            got: data[67],
        });
    }
    Ok(ResBundle {
        ik_b: arr(data, 2),
        nonce_a: arr(data, 34),
        flags,
        keys: boxed_keys(data, 68),
        sig: arr(data, 68 + KEYS_LEN),
    })
}

/// DOMAIN || 0x02 || IK_A || IK_B || nonce_A || flags || count || keys — 3709 bytes.
pub fn signed_res_bundle(ik_a: &Ik, ik_b: &Ik, nonce_a: &Nonce, flags: u8, keys: &Keys) -> Vec<u8> {
    cat(&[
        DOMAIN,
        &[T_RES_BUNDLE],
        ik_a,
        ik_b,
        nonce_a,
        &[flags, KEY_COUNT],
        keys,
    ])
}

/// The assembly of RES_BUNDLE (3732 bytes). The signature is over [`signed_res_bundle`].
pub fn build_res_bundle(
    ik_b: &Ik,
    nonce_a: &Nonce,
    flags: u8,
    keys: &Keys,
    sig: &Sig,
) -> Result<Vec<u8>, ParseError> {
    if flags & !FLAG_RESET != 0 {
        return Err(ParseError::ReservedFlags {
            packet: Packet::ResBundle,
            flags,
        });
    }
    Ok(cat(&[
        &[VER, T_RES_BUNDLE],
        ik_b,
        nonce_a,
        &[flags, KEY_COUNT],
        keys,
        sig,
    ]))
}

// ---------------------------------------------------------------- 0x03 ACK_BUNDLE

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckBundle {
    pub ik_b: Ik,
    pub msg_id: MsgId,
    /// 0x00 NEW, 0x01 DUPLICATE.
    pub ack_kind: u8,
    pub flags: u8,
    /// Empty if bit 0 is not set, otherwise nonce_A || count || keys (3633 bytes).
    pub block: Vec<u8>,
    pub sig: Sig,
}

const ACK_FLAGS_KNOWN: u8 = FLAG_BUNDLE_ATTACHED | FLAG_RESPONSE_TO_REQ;

pub fn parse_ack_bundle(data: &[u8]) -> Result<AckBundle, ParseError> {
    if !(data.len() >= 2 && data[0] == VER && data[1] == T_ACK_BUNDLE) {
        return Err(ParseError::AckVersionOrType);
    }
    if data.len() < 52 {
        return Err(ParseError::AckShort);
    }
    let flags = data[51];
    if flags & !ACK_FLAGS_KNOWN != 0 {
        return Err(ParseError::ReservedFlags {
            packet: Packet::AckBundle,
            flags,
        });
    }
    let has_block = flags & FLAG_BUNDLE_ATTACHED != 0;
    let expected = if has_block {
        ACK_LEN_WITH_BLOCK
    } else {
        ACK_LEN_NO_BLOCK
    };
    if data.len() != expected {
        return Err(ParseError::AckLength {
            got: data.len(),
            expected,
        });
    }
    let ack_kind = data[50];
    if ack_kind > 0x01 {
        return Err(ParseError::AckKind { ack_kind });
    }
    let mut block = Vec::new();
    if has_block {
        let b = &data[52..data.len() - SIG_LEN];
        if b[NONCE_LEN] != KEY_COUNT {
            return Err(ParseError::Count {
                packet: Packet::AckBundle,
                got: b[NONCE_LEN],
            });
        }
        block = b.to_vec();
    }
    Ok(AckBundle {
        ik_b: arr(data, 2),
        msg_id: arr(data, 34),
        ack_kind,
        flags,
        block,
        sig: arr(data, data.len() - SIG_LEN),
    })
}

/// DOMAIN || 0x03 || IK_A || IK_B || msg_id || ack_kind || flags || [block]. As in Python, the
/// block is taken as given (no length check).
pub fn signed_ack_bundle(
    ik_a: &Ik,
    ik_b: &Ik,
    msg_id: &MsgId,
    ack_kind: u8,
    flags: u8,
    block: &[u8],
) -> Vec<u8> {
    cat(&[
        DOMAIN,
        &[T_ACK_BUNDLE],
        ik_a,
        ik_b,
        msg_id,
        &[ack_kind, flags],
        block,
    ])
}

/// The assembly of ACK_BUNDLE without a bundle block (116 bytes) or with a block (3749 bytes).
/// The signature is over [`signed_ack_bundle`], where IK_A is the addressee of the packet.
pub fn build_ack_bundle(
    ik_b: &Ik,
    msg_id: &MsgId,
    ack_kind: u8,
    flags: u8,
    block: &[u8],
    sig: &Sig,
) -> Result<Vec<u8>, ParseError> {
    if ack_kind > 0x01 {
        return Err(ParseError::AckKind { ack_kind });
    }
    if flags & !ACK_FLAGS_KNOWN != 0 {
        return Err(ParseError::AckFlags { flags });
    }
    let has_block = flags & FLAG_BUNDLE_ATTACHED != 0;
    if block.len() != if has_block { ACK_BLOCK_LEN } else { 0 } {
        return Err(ParseError::AckBlockMismatch);
    }
    Ok(cat(&[
        &[VER, T_ACK_BUNDLE],
        ik_b,
        msg_id,
        &[ack_kind, flags],
        block,
        sig,
    ]))
}

// ---------------------------------------------------------------- 0x04 REQ_CONTACT

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReqContact {
    pub ik_a: Ik,
    pub created_at: u64,
    pub nonce_a: Nonce,
    pub sig: Sig,
}

pub fn parse_req_contact(data: &[u8]) -> Result<ReqContact, ParseError> {
    check_header(data, T_REQ_CONTACT, REQ_CONTACT_LEN)?;
    Ok(ReqContact {
        ik_a: arr(data, 2),
        created_at: u64::from_be_bytes(arr(data, 34)),
        nonce_a: arr(data, 42),
        sig: arr(data, 74),
    })
}

/// DOMAIN || 0x04 || IK_A || created_at || nonce_A — 83 bytes.
pub fn signed_req_contact(ik_a: &Ik, created_at: u64, nonce_a: &Nonce) -> Vec<u8> {
    cat(&[
        DOMAIN,
        &[T_REQ_CONTACT],
        ik_a,
        &created_at.to_be_bytes(),
        nonce_a,
    ])
}

/// The assembly of REQ_CONTACT (138 bytes). Not in `wire.py` (Python assembles it inline in the
/// protocol code); the layout is section 7.
pub fn build_req_contact(ik_a: &Ik, created_at: u64, nonce_a: &Nonce, sig: &Sig) -> Vec<u8> {
    cat(&[
        &[VER, T_REQ_CONTACT],
        ik_a,
        &created_at.to_be_bytes(),
        nonce_a,
        sig,
    ])
}

// ---------------------------------------------------------------- 0x05 RES_CONTACT

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResContact {
    pub ik_b: Ik,
    pub nonce_a: Nonce,
    pub keys: Box<Keys>,
    pub sig: Sig,
}

pub fn parse_res_contact(data: &[u8]) -> Result<ResContact, ParseError> {
    check_header(data, T_RES_CONTACT, RES_CONTACT_LEN)?;
    if data[66] != KEY_COUNT {
        return Err(ParseError::Count {
            packet: Packet::ResContact,
            got: data[66],
        });
    }
    Ok(ResContact {
        ik_b: arr(data, 2),
        nonce_a: arr(data, 34),
        keys: boxed_keys(data, 67),
        sig: arr(data, 67 + KEYS_LEN),
    })
}

/// DOMAIN || 0x05 || IK_A || IK_B || nonce_A || count || keys — 3708 bytes.
pub fn signed_res_contact(ik_a: &Ik, ik_b: &Ik, nonce_a: &Nonce, keys: &Keys) -> Vec<u8> {
    cat(&[
        DOMAIN,
        &[T_RES_CONTACT],
        ik_a,
        ik_b,
        nonce_a,
        &[KEY_COUNT],
        keys,
    ])
}

/// The assembly of RES_CONTACT (3731 bytes). Not in `wire.py` (Python assembles it inline in
/// `protocol_bob_contact.py`); the layout is section 8.
pub fn build_res_contact(ik_b: &Ik, nonce_a: &Nonce, keys: &Keys, sig: &Sig) -> Vec<u8> {
    cat(&[
        &[VER, T_RES_CONTACT],
        ik_b,
        nonce_a,
        &[KEY_COUNT],
        keys,
        sig,
    ])
}

// ---------------------------------------------------------------- 0x10–0x14 errors

/// The `ref` fields of a signed error, by type (the Python `ref` dict).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorRef {
    /// 0x10.
    RateLimited { nonce_a: Nonce, retry_after_s: u32 },
    /// 0x11.
    StaleRequest { nonce_a: Nonce },
    /// 0x12.
    EpochExceeded {
        msg_id: MsgId,
        epoch_id: EpochId,
        msg_index: u16,
    },
    /// 0x13.
    KeyLost {
        msg_id: MsgId,
        epoch_id: EpochId,
        key_id: u32,
    },
    /// 0x14.
    Expired { msg_id: MsgId },
}

impl ErrorRef {
    pub const fn ptype(&self) -> u8 {
        match self {
            ErrorRef::RateLimited { .. } => T_ERR_RATE_LIMITED,
            ErrorRef::StaleRequest { .. } => T_ERR_STALE_REQUEST,
            ErrorRef::EpochExceeded { .. } => T_ERR_EPOCH_EXCEEDED,
            ErrorRef::KeyLost { .. } => T_ERR_KEY_LOST,
            ErrorRef::Expired { .. } => T_ERR_EXPIRED,
        }
    }

    /// The `ref` bytes as they stand in the packet and at the end of the signed data.
    fn encode(&self) -> Vec<u8> {
        match self {
            ErrorRef::RateLimited {
                nonce_a,
                retry_after_s,
            } => cat(&[nonce_a, &retry_after_s.to_be_bytes()]),
            ErrorRef::StaleRequest { nonce_a } => nonce_a.to_vec(),
            ErrorRef::EpochExceeded {
                msg_id,
                epoch_id,
                msg_index,
            } => cat(&[msg_id, epoch_id, &msg_index.to_be_bytes()]),
            ErrorRef::KeyLost {
                msg_id,
                epoch_id,
                key_id,
            } => cat(&[msg_id, epoch_id, &key_id.to_be_bytes()]),
            ErrorRef::Expired { msg_id } => msg_id.to_vec(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedError {
    pub ptype: u8,
    /// The IK of the signer, a packet field at offset 2.
    pub signer: Ik,
    pub ref_: ErrorRef,
    pub sig: Sig,
}

pub fn parse_error(data: &[u8]) -> Result<SignedError, ParseError> {
    if data.len() < 2 {
        return Err(ParseError::ErrorShort);
    }
    let ptype = data[1];
    let Some(length) = err_len(ptype) else {
        return Err(ParseError::UnknownErrorType { ptype });
    };
    check_header(data, ptype, length)?;
    let ref_ = match ptype {
        T_ERR_RATE_LIMITED => ErrorRef::RateLimited {
            nonce_a: arr(data, 34),
            retry_after_s: u32::from_be_bytes(arr(data, 66)),
        },
        T_ERR_STALE_REQUEST => ErrorRef::StaleRequest {
            nonce_a: arr(data, 34),
        },
        T_ERR_EPOCH_EXCEEDED => ErrorRef::EpochExceeded {
            msg_id: arr(data, 34),
            epoch_id: arr(data, 50),
            msg_index: u16::from_be_bytes(arr(data, 66)),
        },
        T_ERR_KEY_LOST => ErrorRef::KeyLost {
            msg_id: arr(data, 34),
            epoch_id: arr(data, 50),
            key_id: u32::from_be_bytes(arr(data, 66)),
        },
        _ => ErrorRef::Expired {
            msg_id: arr(data, 34),
        },
    };
    Ok(SignedError {
        ptype,
        signer: arr(data, 2),
        ref_,
        sig: arr(data, data.len() - SIG_LEN),
    })
}

/// The signed data of an error.
///
/// Python `signed_error(ptype, ik_a, ik_b, ik_s, ik_r, ref)` takes four keys and uses two of them:
/// 0x10–0x11: DOMAIN || TYPE || IK_A (addressee) || IK_B (signer) || ref;
/// 0x12–0x14: DOMAIN || TYPE || IK_S (signer) || IK_R (addressee) || ref.
/// Here the two roles are named directly (`signer` = IK_B / IK_S, `addressee` = IK_A / IK_R);
/// the order of the keys follows the type, as set by section 9.
pub fn signed_error(r: &ErrorRef, signer: &Ik, addressee: &Ik) -> Vec<u8> {
    let (first, second) = match r {
        ErrorRef::RateLimited { .. } | ErrorRef::StaleRequest { .. } => (addressee, signer),
        _ => (signer, addressee),
    };
    cat(&[DOMAIN, &[r.ptype()], first, second, &r.encode()])
}

/// The assembly of a signed error 0x10–0x14 (section 9): VER || TYPE || IK_of_signer || ref || sig.
/// The type is that of `r`; the length is `err_len(type)` by construction.
pub fn build_error(signer: &Ik, r: &ErrorRef, sig: &Sig) -> Vec<u8> {
    cat(&[&[VER, r.ptype()], signer, &r.encode(), sig])
}

// ---------------------------------------------------------------- 0x00 DATA_ENVELOPE

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub ik_s: Ik,
    pub epoch_id: EpochId,
    pub msg_index: u16,
    pub msg_id: MsgId,
    pub created_at: u64,
    pub flags: u8,
    /// Bytes 0..76 — the same as the AAD.
    pub header: EnvelopeHeader,
    pub payload: Vec<u8>,
    pub sig: Sig,
    /// Only with IS_EPOCH_INIT.
    pub key_id: Option<u32>,
    pub hpke_encap: Option<[u8; 32]>,
    /// ciphertext || MAC (without the prefix KEY_ID and the encap).
    pub body: Vec<u8>,
}

pub fn parse_envelope(data: &[u8]) -> Result<Envelope, ParseError> {
    if data.len() < ENVELOPE_MIN_LEN {
        return Err(ParseError::EnvelopeLength { got: data.len() });
    }
    if data[0] != VER {
        return Err(ParseError::EnvelopeVersion { version: data[0] });
    }
    if data[1] != T_DATA_ENVELOPE {
        return Err(ParseError::EnvelopeType { ptype: data[1] });
    }
    let header: EnvelopeHeader = arr(data, 0);
    let payload = &data[ENVELOPE_HEADER_LEN..data.len() - SIG_LEN];
    let flags = header[76];
    if flags & !FLAG_EPOCH_INIT != 0 {
        return Err(ParseError::ReservedFlags {
            packet: Packet::DataEnvelope,
            flags,
        });
    }
    let mut key_id = None;
    let mut hpke_encap = None;
    let mut body = payload;
    if flags & FLAG_EPOCH_INIT != 0 {
        if payload.len() < EPOCH_INIT_MIN_PAYLOAD {
            return Err(ParseError::EpochInitPayload { got: payload.len() });
        }
        key_id = Some(u32::from_be_bytes(arr(payload, 0)));
        hpke_encap = Some(arr(payload, 4));
        body = &payload[36..];
    }
    Ok(Envelope {
        ik_s: arr(&header, 2),
        epoch_id: arr(&header, 34),
        msg_index: u16::from_be_bytes(arr(&header, 50)),
        msg_id: arr(&header, 52),
        created_at: u64::from_be_bytes(arr(&header, 68)),
        flags,
        header,
        payload: payload.to_vec(),
        sig: arr(data, data.len() - SIG_LEN),
        key_id,
        hpke_encap,
        body: body.to_vec(),
    })
}

/// DOMAIN || 0x00 || header[0..76] || payload. The header is 77 bytes.
pub fn signed_envelope(header: &EnvelopeHeader, payload: &[u8]) -> Vec<u8> {
    cat(&[DOMAIN, &[T_DATA_ENVELOPE], header, payload])
}

/// The header of DATA_ENVELOPE, 77 bytes (section 17.3, the same layout as [`parse_envelope`]):
/// VER(1) || type(1) || IK_S(32) || epoch_id(16) || msg_index(2, BE) || msg_id(16) ||
/// created_at(8, BE) || flags(1). The admissibility of msg_index 1..50 is checked by the sender of
/// the epochs (12.1), here only the 16-bit range (by the type).
pub fn build_envelope_header(
    ik_s: &Ik,
    epoch_id: &EpochId,
    msg_index: u16,
    msg_id: &MsgId,
    created_at: u64,
    flags: u8,
) -> Result<EnvelopeHeader, ParseError> {
    if flags & !FLAG_EPOCH_INIT != 0 {
        return Err(ParseError::HeaderFlags);
    }
    let v = cat(&[
        &[VER, T_DATA_ENVELOPE],
        ik_s,
        epoch_id,
        &msg_index.to_be_bytes(),
        msg_id,
        &created_at.to_be_bytes(),
        &[flags],
    ]);
    Ok(arr(&v, 0))
}

/// The assembly of DATA_ENVELOPE: header || payload || sig. Not in `wire.py` (Python concatenates
/// inline in `epoch_send.py`); the layout is section 3. The payload is not checked here.
pub fn build_envelope(header: &EnvelopeHeader, payload: &[u8], sig: &Sig) -> Vec<u8> {
    cat(&[header, payload, sig])
}
