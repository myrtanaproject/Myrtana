//! The sending side of epochs (`epoch_send.py` of format 2; sections 12.1, 17.3).
//!
//! Design rules (as in Python):
//! - the state of a sending epoch lives only in memory: after a restart — a new epoch;
//! - index 50 is used fully; the 51st message starts a new epoch;
//! - re-encryption ([`EpochSender::reencrypt`]) is always a new epoch, `msg_id` and
//!   `created_at` unchanged;
//! - Alice's pool key (the oldest `received_at_ms`) goes AVAILABLE → USED
//!   ([`WriteTx::alice_take_available`]) in ONE write transaction with building and signing the
//!   envelope of the new epoch; a failure before `COMMIT` — rollback, the memory state unchanged.
//!
//! The chain is the receiving side's: CK_0 = `chain_init(epoch_id, root)`, message i is sealed
//! from CK_{i-1}, CK_i = `chain_next(CK_{i-1}, i)`. HPKE info: `"myrtana-v2-epoch-init" || IK_S
//! (own) || IK_R (recipient) || epoch_id || KEY_ID`.
//!
//! Differences from Python, by the type system: `own_ik` / `peer_ik` are `[u8; 32]` and the
//! signature is `[u8; 64]`, so `ValueError("own_ik: 32 bytes")` / `("peer_ik: 32 bytes")` cannot
//! occur; a signer that fails returns `None` → [`SendError::Signature`] (`signature: 64 bytes`).
//! The Python object lock is `&mut self`. The workspace has no random source (no `getrandom`):
//! `epoch_id` and the HPKE ephemeral key come from the caller's [`EpochRandom`] (the OS CSPRNG in
//! production, `os.urandom` in Python).

use std::collections::HashMap;
use std::fmt;

use myrtana_crypto::{CryptoError, Key32, hpke};
use myrtana_store::StoreError;
use myrtana_store::write::{WriteStore, with_write_transaction};
use myrtana_wire::{
    EpochId, FLAG_EPOCH_INIT, Ik, MsgId, ParseError, Sig, build_envelope, build_envelope_header,
    signed_envelope,
};
use zeroize::Zeroizing;

use crate::epoch::{
    self, EpochError, KEY_ID_LEN, MAX_MSG_INDEX, chain_init, chain_next, epoch_init_info,
    epoch_root,
};

/// `epoch_send.py:264` (`PoolEmpty`).
pub const ERR_POOL_EMPTY: &str = "pool empty: no AVAILABLE key";
/// `epoch_send.py:293-295` (`_check_sig`).
pub const ERR_SIGNATURE: &str = "signature: 64 bytes";
/// `epoch_send.py:240-241` (`_next_in_epoch`).
pub const ERR_MSG_INDEX: &str = epoch::ERR_MSG_INDEX;
/// Internal: the text of the `StoreError` that rolls the transaction back when the envelope was
/// not built (the caller gets the original [`SendError`], never this value).
const ROLLBACK_TEXT: &str = "epoch envelope not built";

/// Errors of sending.
#[derive(Debug)]
#[non_exhaustive]
pub enum SendError {
    /// `PoolEmpty("pool empty: no AVAILABLE key")`: the contact has no AVAILABLE pool key.
    PoolEmpty,
    /// `ValueError("signature: 64 bytes")`: the signer failed.
    Signature,
    /// `epoch.EpochError` / `epoch.AeadError` (for example `msg_index: 1..50`).
    Epoch(EpochError),
    /// `hpke.HpkeError` of `setup_base_s` (for example `DH: invalid point`).
    Hpke(CryptoError),
    /// `wire.ParseError` of `build_envelope_header`.
    Wire(ParseError),
    /// A store error (transaction, row MAC, blob) — the original `StoreError`.
    Store(StoreError),
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SendError::PoolEmpty => f.write_str(ERR_POOL_EMPTY),
            SendError::Signature => f.write_str(ERR_SIGNATURE),
            SendError::Epoch(e) => fmt::Display::fmt(e, f),
            SendError::Hpke(e) => fmt::Display::fmt(e, f),
            SendError::Wire(e) => fmt::Display::fmt(e, f),
            SendError::Store(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for SendError {}

impl From<EpochError> for SendError {
    fn from(e: EpochError) -> Self {
        SendError::Epoch(e)
    }
}

impl From<ParseError> for SendError {
    fn from(e: ParseError) -> Self {
        SendError::Wire(e)
    }
}

/// The random source of `epoch_id` (16 B) and the HPKE ephemeral key (32 B). Every call must fill
/// the buffer with fresh bytes of a CSPRNG. A closure `FnMut(&mut [u8])` is a source.
pub trait EpochRandom {
    fn fill(&mut self, buf: &mut [u8]);
}

impl<F: FnMut(&mut [u8])> EpochRandom for F {
    fn fill(&mut self, buf: &mut [u8]) {
        self(buf)
    }
}

/// The signer of DATA_ENVELOPE with the own IK (`sign` of `EpochSender.__init__`). `None` — the
/// signature failed. A closure `FnMut(&[u8]) -> Option<[u8; 64]>` is a signer.
pub trait EnvelopeSigner {
    fn sign(&mut self, signed: &[u8]) -> Option<Sig>;
}

impl<F: FnMut(&[u8]) -> Option<Sig>> EnvelopeSigner for F {
    fn sign(&mut self, signed: &[u8]) -> Option<Sig> {
        self(signed)
    }
}

/// The in-memory state of one sending epoch: `(epoch_id, last_index, ck_last)` of Python `_state`.
struct SendState {
    epoch_id: EpochId,
    last: u16,
    ck: Key32,
}

/// `EpochSender` (`epoch_send.py:176-290`).
pub struct EpochSender<S, R> {
    own_ik: Ik,
    sign: S,
    rng: R,
    state: HashMap<Ik, SendState>,
}

impl<S: EnvelopeSigner, R: EpochRandom> EpochSender<S, R> {
    /// `EpochSender.__init__` (`epoch_send.py:181-188`).
    pub fn new(own_ik: Ik, sign: S, rng: R) -> Self {
        Self {
            own_ik,
            sign,
            rng,
            state: HashMap::new(),
        }
    }

    /// The own IK (the sender of the envelopes).
    pub fn own_ik(&self) -> &Ik {
        &self.own_ik
    }

    /// The public part of the sending state of the contact: `(epoch_id, last_index)`; `None` — no
    /// epoch (the next send starts one). The CK is not exposed.
    pub fn epoch_of(&self, peer_ik: &Ik) -> Option<(EpochId, u16)> {
        self.state.get(peer_ik).map(|s| (s.epoch_id, s.last))
    }

    /// `send` (`epoch_send.py:192-200`): DATA_ENVELOPE = header(77) || payload || sig. No state,
    /// or the last index is 50 — a new epoch (IS_EPOCH_INIT, index 1, a pool key through `store`);
    /// otherwise index last + 1 without the flag (the store is not touched).
    pub fn send(
        &mut self,
        store: &mut WriteStore,
        peer_ik: &Ik,
        msg_id: &MsgId,
        created_at: u64,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SendError> {
        match self.state.get(peer_ik) {
            Some(st) if st.last < MAX_MSG_INDEX => {
                self.next_in_epoch(peer_ik, msg_id, created_at, plaintext)
            }
            _ => self.new_epoch(store, peer_ik, msg_id, created_at, plaintext),
        }
    }

    /// `reencrypt` (`epoch_send.py:202-206`): always a new epoch, `msg_id` and `created_at`
    /// unchanged.
    pub fn reencrypt(
        &mut self,
        store: &mut WriteStore,
        peer_ik: &Ik,
        msg_id: &MsgId,
        created_at: u64,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SendError> {
        self.new_epoch(store, peer_ik, msg_id, created_at, plaintext)
    }

    /// `reset_peer` (`epoch_send.py:208-217`): the sending state of the contact is deleted, its CK
    /// erased (drop). The next send starts a new epoch. Memory only. No state — nothing.
    pub fn reset_peer(&mut self, peer_ik: &Ik) {
        self.state.remove(peer_ik);
    }

    /// `close` (`epoch_send.py:219-227`): erase the CK of all sending epochs and clear the state.
    /// Memory only; a repeated call — nothing.
    pub fn close(&mut self) {
        self.state.clear();
    }

    /// `_set_state` (`epoch_send.py:231-235`): the old CK is erased by drop.
    fn set_state(&mut self, peer_ik: &Ik, epoch_id: EpochId, last: u16, ck: Key32) {
        self.state
            .insert(*peer_ik, SendState { epoch_id, last, ck });
    }

    /// `_next_in_epoch` (`epoch_send.py:237-249`). The index is burned BEFORE signing: a signing
    /// failure does not allow the nonce to be reused.
    fn next_in_epoch(
        &mut self,
        peer_ik: &Ik,
        msg_id: &MsgId,
        created_at: u64,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SendError> {
        let (epoch_id, header, body, ck_i, i) = {
            let Some(st) = self.state.get(peer_ik) else {
                return Err(SendError::Epoch(EpochError::Input(ERR_MSG_INDEX)));
            };
            let i = st.last + 1;
            if !(1..=MAX_MSG_INDEX).contains(&i) {
                return Err(SendError::Epoch(EpochError::Input(ERR_MSG_INDEX)));
            }
            let header =
                build_envelope_header(&self.own_ik, &st.epoch_id, i, msg_id, created_at, 0)?;
            let body = epoch::seal(&st.ck, i, &header, plaintext)?;
            let ck_i = chain_next(&st.ck, i).map_err(|_| EpochError::Input(ERR_MSG_INDEX))?;
            (st.epoch_id, header, body, ck_i, i)
        };
        self.set_state(peer_ik, epoch_id, i, ck_i);
        let sig = self
            .sign
            .sign(&signed_envelope(&header, &body))
            .ok_or(SendError::Signature)?;
        Ok(build_envelope(&header, &body, &sig))
    }

    /// `_new_epoch` (`epoch_send.py:251-290`): in one write transaction — the pool key AVAILABLE →
    /// USED, a fresh `epoch_id` and ephemeral key, HPKE to the pool key, the root, CK_0, message 1,
    /// CK_1, the signature. After `COMMIT` the epoch is fixed in memory. Any failure — rollback
    /// (the pool key stays AVAILABLE), the state unchanged, the secrets erased (drop).
    fn new_epoch(
        &mut self,
        store: &mut WriteStore,
        peer_ik: &Ik,
        msg_id: &MsgId,
        created_at: u64,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SendError> {
        let own_ik = self.own_ik;
        let rng = &mut self.rng;
        let sign = &mut self.sign;
        let mut failure: Option<SendError> = None;
        let result = with_write_transaction(store, |tx| {
            let (key_id, public) = match tx.alice_take_available(peer_ik) {
                Ok(v) => v,
                Err(StoreError::KeyNotFound(t)) => {
                    failure = Some(SendError::PoolEmpty);
                    return Err(StoreError::KeyNotFound(t));
                }
                Err(e) => return Err(e),
            };
            let init = EpochInit {
                own_ik: &own_ik,
                peer_ik,
                key_id: &key_id,
                public: &public,
            };
            init.build(msg_id, created_at, plaintext, rng, sign)
                .map_err(|e| {
                    failure = Some(e);
                    StoreError::Storage(ROLLBACK_TEXT)
                })
        });
        match result {
            Ok((packet, epoch_id, ck1)) => {
                self.set_state(peer_ik, epoch_id, 1, ck1);
                Ok(packet)
            }
            Err(e) => Err(failure.unwrap_or(SendError::Store(e))),
        }
    }
}

/// The inputs of the first message of a new epoch.
struct EpochInit<'a> {
    own_ik: &'a Ik,
    peer_ik: &'a Ik,
    key_id: &'a [u8; KEY_ID_LEN],
    public: &'a [u8; 32],
}

impl EpochInit<'_> {
    /// `epoch_send.py:265-280`: returns (DATA_ENVELOPE, epoch_id, CK_1).
    fn build(
        &self,
        msg_id: &MsgId,
        created_at: u64,
        plaintext: &[u8],
        rng: &mut impl EpochRandom,
        sign: &mut impl EnvelopeSigner,
    ) -> Result<(Vec<u8>, EpochId, Key32), SendError> {
        let mut epoch_id: EpochId = [0u8; 16];
        rng.fill(&mut epoch_id);
        let mut sk_e = Zeroizing::new([0u8; 32]);
        rng.fill(&mut sk_e[..]);
        let info = epoch_init_info(self.own_ik, self.peer_ik, &epoch_id, self.key_id);
        let (enc, ctx) =
            hpke::setup_base_s(self.public, &info, &sk_e[..]).map_err(SendError::Hpke)?;
        drop(sk_e);
        let root = epoch_root(&ctx)?;
        drop(ctx);
        let ck0 = chain_init(&epoch_id, &root);
        drop(root);
        let header = build_envelope_header(
            self.own_ik,
            &epoch_id,
            1,
            msg_id,
            created_at,
            FLAG_EPOCH_INIT,
        )?;
        let body = epoch::seal(&ck0, 1, &header, plaintext)?;
        let ck1 = chain_next(&ck0, 1).map_err(|_| EpochError::Input(ERR_MSG_INDEX))?;
        drop(ck0);
        let mut payload = Vec::with_capacity(KEY_ID_LEN + enc.len() + body.len());
        payload.extend_from_slice(self.key_id);
        payload.extend_from_slice(&enc);
        payload.extend_from_slice(&body);
        let sig = sign
            .sign(&signed_envelope(&header, &payload))
            .ok_or(SendError::Signature)?;
        Ok((build_envelope(&header, &payload, &sig), epoch_id, ck1))
    }
}
