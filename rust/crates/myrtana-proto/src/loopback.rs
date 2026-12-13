//! Task 231 (step 5.8): the synthetic loopback transport and the scenario driver of the mixed
//! Python <-> Rust run.
//!
//! The specification of the frames is `tests/data/proto_231/frames_231.json`, its semantics
//! `tests/data/proto_231/frames_231.md`; both are shared with the Python driver. Here:
//!
//! - [`Loopback`]: two FIFO queues of frames in memory (toward A, toward B), no sockets; a frame
//!   moves only by an explicit step, so the order is deterministic. Frame labels `F<k>`, the hash
//!   is SHA3-256 of the bytes.
//! - [`Drbg`]: the deterministic random stream of a node (every draw of the protocol code goes
//!   through [`EpochRandom`]).
//! - [`LoopNode`]: one node as the driver sees it (an operation in, the result and the frames
//!   out, the state as a JSON object). [`RustNode`] is the Rust node: the existing
//!   [`Receiver`], [`EpochSender`], [`SendQueue`], `pending`, `contact`, `link` over a store in a
//!   folder given by the caller. Another implementation (a proxy to a Python node) can implement
//!   the trait.
//! - [`Spec`] / [`parse_spec`]: the JSON of the specification; [`run_scenario`] /
//!   [`run_steps`]: the driver, one journal line per step (the format of section 6 of the `.md`).
//!
//! Two pieces are a driver-level composition of existing functions, not a port of a Python
//! module: the opening of a REQ_CONTACT request (`ProtocolA.open_request`, `protocol_a.py:1190`)
//! and the check of ACK_BUNDLE without the bundle block (`ProtocolA.check_ack_bundle`,
//! `protocol_a.py:1583`); both use only existing store methods. The store is opened with the
//! test helpers of `myrtana_store` (the KEK instead of the password): synthetic data only.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_crypto::{Key32, aead, ed25519};
use myrtana_store::mac::{MessageDirection, MessageStatus, SendQueueStatus};
use myrtana_store::read::{__open_read_only_with_kek, ReadOnlyStore};
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, deliver_queued_message, outbound_insert,
    with_write_transaction,
};
use myrtana_store::{__create_keystore_with_kek_and_seeds, StoreError};
use myrtana_wire::verify::{CheckError, Ed25519Verifier, SignatureReason, VerifyError};
use myrtana_wire::{
    Ik, KEY_ENTRY_LEN, KEYS_LEN, Keys, Nonce, Sig, T_ACK_BUNDLE, T_DATA_ENVELOPE,
    T_ERR_EPOCH_EXCEEDED, T_ERR_EXPIRED, T_ERR_KEY_LOST, T_ERR_RATE_LIMITED, T_ERR_STALE_REQUEST,
    T_REQ_BUNDLE, T_REQ_CONTACT, T_RES_BUNDLE, T_RES_CONTACT, build_req_contact, parse_ack_bundle,
    parse_envelope, signed_req_contact, verify_ack_bundle,
};
use sha3::{Digest, Sha3_256};

use crate::card::onion_address_from_pubkey;
use crate::contact::{ContactIssue, advance, check_req_contact, issue_res_contact};
use crate::epoch_send::{EnvelopeSigner, EpochRandom, EpochSender, SendError};
use crate::incoming::{Action, Reason, W_MS};
use crate::link::{
    LinkDrop, PendingAdmit, ReqContactOutcome, ReqContactRateLimiter, envelope_gate, peek_type,
    req_contact_gate,
};
use crate::outbox::{QueueError, SendQueue};
use crate::pending::{
    KIND_REQ_CONTACT, PendingContacts, TofuQueue, confirm_known_res_contact, confirm_res_contact,
    reject_res_contact, route_res_contact_queued, tofu_pending,
};
use crate::receive::{AckSigner, Receiver};

/// The domain of the DRBG blocks (`frames_231.md`, section 2).
pub const DRBG_DOMAIN: &[u8] = b"myrtana-231-drbg";

/// `outbound_pending` statuses (`protocol_a.STATUS_*`).
const STATUS_OPEN: &str = "OPEN";
const STATUS_CLOSED: &str = "CLOSED";

// ------------------------------------------------------------------------------ errors

/// A failure of the driver or of a node outside the protocol decisions (a store error, a broken
/// specification). The text names the place; no key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopError(pub String);

impl fmt::Display for LoopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LoopError {}

fn err<E: fmt::Display>(place: &str) -> impl FnOnce(E) -> LoopError + '_ {
    move |e| LoopError(format!("{place}: {e}"))
}

fn fail(text: &str) -> LoopError {
    LoopError(text.to_owned())
}

// ------------------------------------------------------------------------------ hashes, hex

/// SHA3-256 of `data`, lowercase hex (the frame hash of the journal).
pub fn frame_hash(data: &[u8]) -> String {
    hex(&Sha3_256::digest(data))
}

fn hex(b: &[u8]) -> String {
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

fn unhex(s: &str) -> Result<Vec<u8>, LoopError> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return Err(fail("spec: bad hex"));
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| fail("spec: bad hex")))
        .collect()
}

fn unhex_n<const N: usize>(s: &str) -> Result<[u8; N], LoopError> {
    unhex(s)?
        .try_into()
        .map_err(|_| fail("spec: wrong hex length"))
}

/// The journal name of a frame type.
pub fn frame_type_name(data: &[u8]) -> String {
    let Some(&t) = data.get(1) else {
        return "SHORT".to_owned();
    };
    match t {
        T_DATA_ENVELOPE => "DATA_ENVELOPE",
        T_REQ_BUNDLE => "REQ_BUNDLE",
        T_RES_BUNDLE => "RES_BUNDLE",
        T_ACK_BUNDLE => "ACK_BUNDLE",
        T_REQ_CONTACT => "REQ_CONTACT",
        T_RES_CONTACT => "RES_CONTACT",
        T_ERR_RATE_LIMITED => "ERR_RATE_LIMITED",
        T_ERR_STALE_REQUEST => "ERR_STALE_REQUEST",
        T_ERR_EPOCH_EXCEEDED => "ERR_EPOCH_EXCEEDED",
        T_ERR_KEY_LOST => "ERR_KEY_LOST",
        T_ERR_EXPIRED => "ERR_EXPIRED",
        other => return format!("0x{other:02x}"),
    }
    .to_owned()
}

// ------------------------------------------------------------------------------ DRBG

/// The deterministic random stream of a node: `block_i = SHA3-256(DRBG_DOMAIN || name ||
/// BE64(i))`, the blocks concatenated, every draw takes the next bytes.
#[derive(Debug, Clone)]
pub struct Drbg {
    name: Vec<u8>,
    next_block: u64,
    block: [u8; 32],
    pos: usize,
}

impl Drbg {
    pub fn new(name: &str) -> Self {
        Drbg {
            name: name.as_bytes().to_vec(),
            next_block: 0,
            block: [0; 32],
            pos: 32,
        }
    }

    /// The number of bytes drawn so far.
    pub fn drawn(&self) -> u64 {
        self.next_block * 32 - (32 - self.pos as u64)
    }
}

impl EpochRandom for Drbg {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf {
            if self.pos == 32 {
                let mut h = Sha3_256::new();
                h.update(DRBG_DOMAIN);
                h.update(&self.name);
                h.update(self.next_block.to_be_bytes());
                self.block.copy_from_slice(&h.finalize());
                self.next_block += 1;
                self.pos = 0;
            }
            *b = self.block[self.pos];
            self.pos += 1;
        }
    }
}

/// One [`Drbg`] shared by the sender of the epochs and the other draws of a node; it survives a
/// restart of the node.
#[derive(Debug, Clone)]
struct SharedDrbg(Rc<RefCell<Drbg>>);

impl EpochRandom for SharedDrbg {
    fn fill(&mut self, buf: &mut [u8]) {
        self.0.borrow_mut().fill(buf);
    }
}

// ------------------------------------------------------------------------------ signatures

/// The strict Ed25519 check of `myrtana_crypto` as the verifier of the wire checks.
#[derive(Debug, Clone, Copy, Default)]
pub struct StrictVerifier;

impl Ed25519Verifier for StrictVerifier {
    fn check_signature(&self, pk: &Ik, message: &[u8], sig: &Sig) -> Result<(), CheckError> {
        ed25519::check_signature(pk, message, sig).map_err(|e| {
            SignatureReason::from_code(e.code())
                .map_or(CheckError::Unavailable, CheckError::Rejected)
        })
    }
}

/// The signer with the IK seed of the node (ACK_BUNDLE, DATA_ENVELOPE).
struct SeedSigner(Key32);

impl AckSigner for SeedSigner {
    fn sign(&mut self, signed: &[u8]) -> Option<Sig> {
        Some(ed25519::sign(&self.0, signed))
    }
}

impl EnvelopeSigner for SeedSigner {
    fn sign(&mut self, signed: &[u8]) -> Option<Sig> {
        Some(ed25519::sign(&self.0, signed))
    }
}

fn copy_key(k: &Key32) -> Key32 {
    Key32::from_array(*k.expose_secret())
}

// ------------------------------------------------------------------------------ the loopback

/// The two nodes of the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Side {
    A,
    B,
}

impl Side {
    pub fn name(self) -> &'static str {
        match self {
            Side::A => "A",
            Side::B => "B",
        }
    }

    pub fn other(self) -> Side {
        match self {
            Side::A => Side::B,
            Side::B => Side::A,
        }
    }

    fn parse(s: &str) -> Result<Side, LoopError> {
        match s {
            "A" => Ok(Side::A),
            "B" => Ok(Side::B),
            _ => Err(fail("spec: node is A or B")),
        }
    }

    fn index(self) -> usize {
        match self {
            Side::A => 0,
            Side::B => 1,
        }
    }
}

/// A frame on the loopback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub label: String,
    pub from: Side,
    pub to: Side,
    pub bytes: Vec<u8>,
}

impl Frame {
    /// The journal object of the frame (`frames_231.md`, section 6).
    pub fn journal(&self) -> String {
        format!(
            "{{\"f\":{},\"type\":{},\"from\":{},\"to\":{},\"len\":{},\"h\":{}}}",
            jstr(&self.label),
            jstr(&frame_type_name(&self.bytes)),
            jstr(self.from.name()),
            jstr(self.to.name()),
            self.bytes.len(),
            jstr(&frame_hash(&self.bytes))
        )
    }
}

/// Two FIFO queues in memory, one per addressee. Deterministic: nothing moves by itself.
#[derive(Debug, Default)]
pub struct Loopback {
    queues: [VecDeque<Frame>; 2],
    emitted: u64,
}

impl Loopback {
    pub fn new() -> Self {
        Self::default()
    }

    /// A new frame from `from` to `to`, appended to the queue of `to`; the next label.
    pub fn send(&mut self, from: Side, to: Side, bytes: Vec<u8>) -> Frame {
        self.emitted += 1;
        let f = Frame {
            label: format!("F{}", self.emitted),
            from,
            to,
            bytes,
        };
        self.queues[to.index()].push_back(f.clone());
        f
    }

    /// The head of the queue toward `to`, removed.
    pub fn take(&mut self, to: Side) -> Option<Frame> {
        self.queues[to.index()].pop_front()
    }

    /// A copy of the head of the queue toward `to` (a new label, the same bytes), inserted right
    /// after the head.
    pub fn duplicate_head(&mut self, to: Side) -> Option<Frame> {
        let head = self.queues[to.index()].front()?.clone();
        self.emitted += 1;
        let copy = Frame {
            label: format!("F{}", self.emitted),
            ..head
        };
        self.queues[to.index()].insert(1, copy.clone());
        Some(copy)
    }

    /// The number of frames waiting toward `to`.
    pub fn waiting(&self, to: Side) -> usize {
        self.queues[to.index()].len()
    }
}

// ------------------------------------------------------------------------------ the node

/// An operation of a node (`frames_231.md`, section 3); the peer is always the other node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeOp {
    ReqContact { nonce: Nonce },
    Deliver,
    AcceptContact { nonce: Nonce },
    TofuAnswer { accept: bool },
    ConfirmKnown,
    Pin { nonce: Nonce },
    Enqueue { msg_id: [u8; 16], text: String },
    Pump,
    Restart,
}

/// The outcome of a step of a node: the result string, the event codes, the frames to the peer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    pub res: String,
    pub events: Vec<String>,
    pub out: Vec<Vec<u8>>,
}

impl Outcome {
    fn res(res: impl Into<String>) -> Self {
        Outcome {
            res: res.into(),
            ..Self::default()
        }
    }
}

/// A node as the driver sees it. `incoming` is set only for [`NodeOp::Deliver`].
pub trait LoopNode {
    fn apply(
        &mut self,
        op: &NodeOp,
        system_time: u64,
        incoming: Option<&[u8]>,
    ) -> Result<Outcome, LoopError>;

    /// The state object of the journal (`frames_231.md`, section 6), compact JSON.
    fn state_json(&mut self) -> Result<String, LoopError>;
}

/// What a node knows from the specification: its seeds, the peer's card, the labels.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub side: Side,
    pub ik_seed: [u8; 32],
    pub onion_seed: [u8; 32],
    pub kek: [u8; 32],
    pub salt: [u8; SALT_LEN],
    pub seed_blob_nonce: [u8; aead::NONCE_LEN],
    /// IK of A and of B (for the peer names of the state).
    pub iks: [Ik; 2],
    pub peer_onion: String,
    pub peer_name: String,
    /// The nonce labels owned by this node, in the order of the specification.
    pub nonces: Vec<(String, Nonce)>,
    /// (label, msg_id) of all messages.
    pub msgs: Vec<(String, [u8; 16])>,
}

/// The state of an open Rust node; dropped as a whole on restart.
struct Open {
    ro: ReadOnlyStore,
    store: WriteStore,
    ik_seed: Key32,
    own_ik: Ik,
    receiver: Receiver<StrictVerifier, SeedSigner>,
    sender: EpochSender<SeedSigner, SharedDrbg>,
    tofu: TofuQueue,
    pc: PendingContacts,
    limiter: ReqContactRateLimiter,
    /// The envelope sent last for a msg_id (`Outgoing.envelopes`).
    envelopes: HashMap<[u8; 16], Vec<u8>>,
    /// The REQ_CONTACT bytes admitted, by nonce_A (for "Accept").
    reqs: HashMap<Nonce, Vec<u8>>,
    /// The keys of the RES_CONTACT accepted on this node, by nonce_A (for PIN).
    accepted: HashMap<Nonce, Box<Keys>>,
}

/// The Rust node over a store file in a folder of the caller.
pub struct RustNode {
    cfg: NodeConfig,
    path: PathBuf,
    drbg: SharedDrbg,
    opens: u64,
    open: Option<Open>,
}

impl fmt::Debug for RustNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RustNode")
            .field("side", &self.cfg.side)
            .field("open", &self.open.is_some())
            .finish_non_exhaustive()
    }
}

fn store_err(place: &'static str) -> impl FnOnce(StoreError) -> LoopError {
    err::<StoreError>(place)
}

fn queue_to_store(e: QueueError) -> StoreError {
    match e {
        QueueError::Store(s) => s,
        QueueError::Outbox(o) => StoreError::InvalidInput(o.message()),
    }
}

fn decision_code(action: Action, reason: Reason) -> String {
    format!("{}/{}", action.code(), reason.code())
}

fn key_entries(keys: &Keys) -> Vec<([u8; 4], [u8; 32])> {
    keys.as_chunks::<KEY_ENTRY_LEN>()
        .0
        .iter()
        .map(|c| {
            let mut id = [0u8; 4];
            let mut public = [0u8; 32];
            id.copy_from_slice(&c[..4]);
            public.copy_from_slice(&c[4..]);
            (id, public)
        })
        .collect()
}

impl RustNode {
    /// A new node: the store file `<dir>/node_<side>/keys.sqlite` created (with the node seeds;
    /// one folder per node: the store lock is per folder), then opened.
    pub fn create(cfg: NodeConfig, dir: &Path) -> Result<Self, LoopError> {
        let folder = dir.join(format!("node_{}", cfg.side.name()));
        std::fs::create_dir(&folder).map_err(err("create node folder"))?;
        let path = folder.join("keys.sqlite");
        __create_keystore_with_kek_and_seeds(
            &path,
            &Key32::from_array(cfg.kek),
            &cfg.salt,
            &Key32::from_array(cfg.ik_seed),
            &Key32::from_array(cfg.onion_seed),
            &cfg.seed_blob_nonce,
        )
        .map_err(store_err("create store"))?;
        let drbg = SharedDrbg(Rc::new(RefCell::new(Drbg::new(cfg.side.name()))));
        let mut node = RustNode {
            cfg,
            path,
            drbg,
            opens: 0,
            open: None,
        };
        node.reopen()?;
        Ok(node)
    }

    /// The store opened again; the in-memory state is new; the seeds are read from the store.
    fn reopen(&mut self) -> Result<(), LoopError> {
        self.open = None;
        self.opens += 1;
        let base = self.opens << 40;
        let mut n = 0u64;
        let nonces: Box<dyn NonceSource> = Box::new(move || {
            n += 1;
            let mut out = [0x5Au8; 12];
            out[..8].copy_from_slice(&(base | n).to_be_bytes());
            out
        });
        let store = __open_for_write_with_kek(&self.path, Key32::from_array(self.cfg.kek), nonces)
            .map_err(store_err("open store"))?;
        let ro = __open_read_only_with_kek(&self.path, Key32::from_array(self.cfg.kek))
            .map_err(store_err("open store (read)"))?;
        let (ik_seed, _onion_seed) = ro
            .node_seeds()
            .map_err(store_err("node seeds"))?
            .ok_or_else(|| fail("node seeds: absent"))?;
        let own_ik = ed25519::public_from_seed(&ik_seed);
        if own_ik != self.cfg.iks[self.cfg.side.index()] {
            return Err(fail("node seeds: not the IK of the specification"));
        }
        self.open = Some(Open {
            receiver: Receiver::new(own_ik, StrictVerifier, Some(SeedSigner(copy_key(&ik_seed)))),
            sender: EpochSender::new(own_ik, SeedSigner(copy_key(&ik_seed)), self.drbg.clone()),
            ro,
            store,
            ik_seed,
            own_ik,
            tofu: TofuQueue::new(),
            pc: PendingContacts::default(),
            limiter: ReqContactRateLimiter::default(),
            envelopes: HashMap::new(),
            reqs: HashMap::new(),
            accepted: HashMap::new(),
        });
        Ok(())
    }

    fn peer_ik(&self) -> Ik {
        self.cfg.iks[self.cfg.side.other().index()]
    }

    fn peer_label(&self, ik: &[u8]) -> String {
        if ik == self.cfg.iks[0] {
            "A".to_owned()
        } else if ik == self.cfg.iks[1] {
            "B".to_owned()
        } else {
            hex(ik)
        }
    }

    fn msg_label(&self, id: &[u8]) -> String {
        self.cfg
            .msgs
            .iter()
            .find(|(_, m)| m.as_slice() == id)
            .map_or_else(|| hex(id), |(l, _)| l.clone())
    }

    fn opened(&mut self) -> Result<&mut Open, LoopError> {
        self.open.as_mut().ok_or_else(|| fail("node is not open"))
    }

    // ---------------------------------------------------------------- the operations

    /// `ProtocolA.open_request(REQ_CONTACT, nonce, None, t)` and the REQ_CONTACT frame.
    fn req_contact(&mut self, nonce: &Nonce, t: u64) -> Result<Outcome, LoopError> {
        let o = self.opened()?;
        let own = o.own_ik;
        let now = advance(&mut o.store, &own, t)
            .map_err(err("open_request"))?
            .now();
        let opened = i64::try_from(now).map_err(err("open_request"))?;
        let expires = i64::try_from(now + W_MS).map_err(err("open_request"))?;
        with_write_transaction(&mut o.store, |tx| {
            tx.pending_insert(nonce, i64::from(KIND_REQ_CONTACT), None, opened, expires)
        })
        .map_err(store_err("pending_insert"))?;
        let sig = ed25519::sign(&o.ik_seed, &signed_req_contact(&own, t, nonce));
        Ok(Outcome {
            res: "OPEN".to_owned(),
            events: Vec::new(),
            out: vec![build_req_contact(&own, t, nonce, &sig)],
        })
    }

    fn is_known(o: &mut Open, ik: &Ik) -> Result<bool, LoopError> {
        let in_book =
            o.ro.address_book_has(ik)
                .map_err(store_err("address_book_has"))?
                .present;
        if in_book {
            return Ok(true);
        }
        with_write_transaction(&mut o.store, |tx| tx.has_contact(ik))
            .map_err(store_err("has_contact"))
    }

    fn deliver(&mut self, data: &[u8], t: u64) -> Result<Outcome, LoopError> {
        match peek_type(data) {
            Some(T_REQ_CONTACT) => self.deliver_req_contact(data, t),
            Some(T_RES_CONTACT) => self.deliver_res_contact(data, t),
            Some(T_DATA_ENVELOPE) => self.deliver_envelope(data, t),
            Some(T_ACK_BUNDLE) => self.deliver_ack(data, t),
            _ => Ok(Outcome::res(LinkDrop::Type.code())),
        }
    }

    /// `Link._req_contact`.
    fn deliver_req_contact(&mut self, data: &[u8], t: u64) -> Result<Outcome, LoopError> {
        let o = self.opened()?;
        let d = check_req_contact(&mut o.store, &o.ro, &StrictVerifier, data, t)
            .map_err(err("check_req_contact"))?;
        let known = match (&d.packet, d.accepted()) {
            (Some(p), true) => Self::is_known(o, &p.ik_a)?,
            _ => false,
        };
        let st = i64::try_from(t).map_err(err("system_time"))?;
        let pc = &mut o.pc;
        let outcome = req_contact_gate(
            &d,
            |_| known,
            &mut o.limiter,
            st,
            |p, rx| {
                pc.admit(&p.ik_a, &p.nonce_a, p.created_at, Some(rx))
                    .unwrap_or(PendingAdmit::Dropped)
            },
        )
        .map_err(|e| LoopError(format!("req_contact_gate: {}", e.message())))?;
        let res = match outcome {
            ReqContactOutcome::Admitted(a) => {
                if let Some(p) = &d.packet {
                    o.reqs.insert(p.nonce_a, data.to_vec());
                }
                format!("{}/{}", outcome.code(), a.code())
            }
            ReqContactOutcome::Dropped(_) => outcome.code().to_owned(),
        };
        Ok(Outcome {
            res,
            events: d.events.iter().map(|e| (*e).to_owned()).collect(),
            out: Vec::new(),
        })
    }

    /// `Link.route` 0x05 with `tofu_enqueue`.
    fn deliver_res_contact(&mut self, data: &[u8], t: u64) -> Result<Outcome, LoopError> {
        let mut rng = self.drbg.clone();
        let o = self.opened()?;
        let own = o.own_ik;
        let now = i64::try_from(t).map_err(err("system_time"))?;
        let d = route_res_contact_queued(
            &mut o.store,
            &o.ro,
            &StrictVerifier,
            &own,
            data,
            t,
            &mut o.tofu,
            &mut rng,
            Some(now),
        )
        .map_err(err("check_res_contact"))?;
        if let Some(p) = &d.packet
            && d.accepted()
        {
            o.accepted.insert(p.nonce_a, p.keys.clone());
        }
        Ok(Outcome {
            res: decision_code(d.action, d.reason),
            events: d.events.iter().map(|e| (*e).to_owned()).collect(),
            out: Vec::new(),
        })
    }

    /// `Link._envelope`, `receive_envelope`, the ACK back to the sender.
    fn deliver_envelope(&mut self, data: &[u8], t: u64) -> Result<Outcome, LoopError> {
        let o = self.opened()?;
        let known = match parse_envelope(data) {
            Ok(e) => Self::is_known(o, &e.ik_s)?,
            Err(_) => true, // receive_envelope gives DROP MALFORMED itself
        };
        if let Err(drop) = envelope_gate(data, |_| known) {
            return Ok(Outcome::res(drop.code()));
        }
        let d = o
            .receiver
            .receive_envelope(&mut o.store, data, t)
            .map_err(err("receive_envelope"))?;
        let mut res = decision_code(d.action, d.reason);
        if let Some(text) = &d.plaintext {
            res.push_str(" text=");
            res.push_str(&String::from_utf8_lossy(text));
        }
        Ok(Outcome {
            res,
            events: d.events.iter().map(|e| (*e).to_owned()).collect(),
            out: d.ack.clone().into_iter().collect(),
        })
    }

    /// `ProtocolA.check_ack_bundle` without the bundle block (driver-level, existing store
    /// methods only), then `core_entry._reply_in_node`: a CLOSED record and a queue row — the
    /// delivery (`deliver_queued_message`).
    fn deliver_ack(&mut self, data: &[u8], t: u64) -> Result<Outcome, LoopError> {
        let o = self.opened()?;
        let own = o.own_ik;
        let (action, reason, msg_id) = check_ack_bundle(o, &own, data, t)?;
        let mut sent = false;
        if let Some(msg_id) = msg_id
            && let Some(rec) =
                o.ro.outbound_get(&msg_id)
                    .map_err(store_err("outbound_get"))?
            && rec.status == STATUS_CLOSED
        {
            // As `core_entry._reply_in_node`: on CLOSED the row is deleted without checking the
            // result, the envelope forgotten and SEND_SENT returned unconditionally.
            deliver_queued_message(&mut o.store, &rec.peer_ik, &msg_id)
                .map_err(store_err("deliver_queued_message"))?;
            o.envelopes.remove(&msg_id);
            sent = true;
        }
        Ok(Outcome::res(format!(
            "{} sent={}",
            decision_code(action, reason),
            u8::from(sent)
        )))
    }

    /// The user "Accept" of a REQ_CONTACT: `issue_res_contact`.
    fn accept_contact(&mut self, nonce: &Nonce, t: u64) -> Result<Outcome, LoopError> {
        let mut rng = self.drbg.clone();
        let o = self.opened()?;
        let Some(req) = o.reqs.get(nonce).cloned() else {
            return Ok(Outcome::res("NO_REQUEST"));
        };
        let own = o.own_ik;
        let r = issue_res_contact(
            &mut o.store,
            &o.ro,
            &StrictVerifier,
            &mut rng,
            &own,
            &o.ik_seed,
            &req,
            t,
            None,
        )
        .map_err(err("issue_res_contact"))?;
        Ok(match r {
            ContactIssue::Refused(d) => Outcome::res(decision_code(d.action, d.reason)),
            ContactIssue::KnownContact => Outcome::res("DROP/KNOWN_CONTACT"),
            ContactIssue::Issued(i) => {
                o.pc.remove(nonce);
                o.reqs.remove(nonce);
                Outcome {
                    res: decision_code(Action::Accept, Reason::Ok),
                    events: Vec::new(),
                    out: vec![i.response],
                }
            }
        })
    }

    /// `tofu.pending()` and `_tofu_answer` (the body of `pending::tofu_answer`, with the packet
    /// kept for PIN).
    fn tofu_answer(&mut self, accept: bool, t: u64) -> Result<Outcome, LoopError> {
        let o = self.opened()?;
        let own = o.own_ik;
        let now = Some(i64::try_from(t).map_err(err("system_time"))?);
        let Some(req) = tofu_pending(&mut o.tofu, &mut o.store, now) else {
            return Ok(Outcome::res("NO_TOFU"));
        };
        let (taken, expired) = o.tofu.take(&req.id, now);
        for packet in expired {
            let _ = reject_res_contact(&mut o.store, &packet);
        }
        let (ik_b, packet) = taken.map_err(err("tofu take"))?;
        if !accept {
            reject_res_contact(&mut o.store, &packet).map_err(err("reject_res_contact"))?;
            return Ok(Outcome::res("false"));
        }
        let d = confirm_res_contact(
            &mut o.store,
            &o.ro,
            &StrictVerifier,
            &own,
            &packet,
            &ik_b,
            t,
        )
        .map_err(err("confirm_res_contact"))?;
        let ok = match d {
            Some(d) if d.accepted() => {
                if let Some(p) = d.packet {
                    o.accepted.insert(p.nonce_a, p.keys);
                }
                true
            }
            _ => false,
        };
        Ok(Outcome::res(ok.to_string()))
    }

    /// `ProtocolA.confirm_res_contact(peer, t)` (scenario B).
    fn confirm_known(&mut self, t: u64) -> Result<Outcome, LoopError> {
        let peer = self.peer_ik();
        let o = self.opened()?;
        let own = o.own_ik;
        let d = confirm_known_res_contact(&mut o.store, &StrictVerifier, &own, &peer, t)
            .map_err(err("confirm_res_contact"))?;
        if let Some(p) = &d.packet
            && d.accepted()
        {
            o.accepted.insert(p.nonce_a, p.keys.clone());
        }
        Ok(Outcome {
            res: decision_code(d.action, d.reason),
            events: d.events.iter().map(|e| (*e).to_owned()).collect(),
            out: Vec::new(),
        })
    }

    /// PIN: `address_book_add` and `alice_store_pool` of the accepted RES_CONTACT, one
    /// transaction.
    fn pin(&mut self, nonce: &Nonce, t: u64) -> Result<Outcome, LoopError> {
        let peer = self.peer_ik();
        let onion = self.cfg.peer_onion.clone();
        let name = self.cfg.peer_name.clone();
        let o = self.opened()?;
        let Some(keys) = o.accepted.get(nonce) else {
            return Ok(Outcome::res("NOT_ACCEPTED"));
        };
        let entries = key_entries(keys);
        if entries.len() * KEY_ENTRY_LEN != KEYS_LEN {
            return Err(fail("PIN: keys length"));
        }
        let st = i64::try_from(t).map_err(err("system_time"))?;
        with_write_transaction(&mut o.store, |tx| {
            tx.address_book_add(&peer, &onion, &name, st)?;
            tx.alice_store_pool(&peer, nonce, &entries, st)
        })
        .map_err(store_err("PIN"))?;
        Ok(Outcome::res("OK"))
    }

    /// `core_entry._enqueue_in_node`.
    fn enqueue(&mut self, msg_id: &[u8; 16], text: &str, t: u64) -> Result<Outcome, LoopError> {
        let peer = self.peer_ik();
        let o = self.opened()?;
        let present =
            o.ro.address_book_has(&peer)
                .map_err(store_err("address_book_has"))?
                .present;
        if !present {
            return Ok(Outcome::res("NOT_IN_CONTACTS"));
        }
        let st = i64::try_from(t).map_err(err("system_time"))?;
        with_write_transaction(&mut o.store, |tx| {
            SendQueue::new(tx)
                .enqueue(&peer, msg_id, st, text.as_bytes())
                .map_err(queue_to_store)?;
            tx.messages_put(
                &peer,
                msg_id,
                MessageDirection::Out,
                MessageStatus::Sent,
                st,
                text.as_bytes(),
            )
        })
        .map_err(store_err("enqueue"))?;
        Ok(Outcome::res("QUEUED"))
    }

    /// One `core_entry._next_in_node` (`frames_231.md`, section 5).
    fn pump(&mut self, t: u64) -> Result<Outcome, LoopError> {
        let peer = self.peer_ik();
        let st = i64::try_from(t).map_err(err("system_time"))?;
        let o = self.opened()?;
        let terminal = with_write_transaction(&mut o.store, |tx| {
            SendQueue::new(tx)
                .terminal(&peer, st)
                .map_err(queue_to_store)
        })
        .map_err(store_err("terminal"))?;
        if terminal {
            return Ok(Outcome::res("TERMINAL"));
        }
        let rows = with_write_transaction(&mut o.store, |tx| {
            tx.send_queue_list(&peer, Some(SendQueueStatus::WaitingKeys))
        })
        .map_err(store_err("send_queue_list"))?;
        let Some((msg_id, _, _)) = rows.first().copied() else {
            return Ok(Outcome::res("EMPTY"));
        };
        let rec =
            o.ro.outbound_get(&msg_id)
                .map_err(store_err("outbound_get"))?;
        let label = self_msg_label(&self.cfg, &msg_id);
        let o = self.opened()?;
        if let Some(rec) = &rec {
            if rec.status == STATUS_CLOSED {
                deliver_queued_message(&mut o.store, &peer, &msg_id)
                    .map_err(store_err("deliver_queued_message"))?;
                o.envelopes.remove(&msg_id);
                return Ok(Outcome::res(format!("SENT {label}")));
            }
            if rec.status != STATUS_OPEN {
                return Ok(Outcome::res(format!("SKIP {label}")));
            }
        }
        if let Some(env) = o.envelopes.get(&msg_id) {
            return Ok(Outcome {
                res: format!("SEND {label}"),
                events: Vec::new(),
                out: vec![env.clone()],
            });
        }
        let (_status, created, payload) =
            with_write_transaction(&mut o.store, |tx| tx.send_queue_get(&peer, &msg_id))
                .map_err(store_err("send_queue_get"))?;
        let Some(payload) = payload else {
            return Ok(Outcome::res("EMPTY"));
        };
        let created_u = u64::try_from(created).map_err(err("created_at"))?;
        let env = match o
            .sender
            .send(&mut o.store, &peer, &msg_id, created_u, &payload)
        {
            Ok(env) => env,
            Err(SendError::PoolEmpty) => return Ok(Outcome::res(format!("NO_KEYS {label}"))),
            Err(e) => return Err(LoopError(format!("EpochSender.send: {e}"))),
        };
        if rec.is_none() {
            outbound_insert(&mut o.store, &msg_id, &peer, created, STATUS_OPEN)
                .map_err(store_err("add_outbound"))?;
        }
        o.envelopes.insert(msg_id, env.clone());
        Ok(Outcome {
            res: format!("SEND {label}"),
            events: Vec::new(),
            out: vec![env],
        })
    }

    // ---------------------------------------------------------------- the state

    fn state(&mut self) -> Result<String, LoopError> {
        let peer = self.peer_ik();
        let o = self.open.as_ref().ok_or_else(|| fail("node is not open"))?;
        let conn = o.store.__connection();
        let count = |table: &str| -> Result<i64, LoopError> {
            conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .map_err(err(table))
        };
        let by_status = |table: &str, statuses: [&str; 3]| -> Result<String, LoopError> {
            let mut out = String::from("{");
            for (i, s) in statuses.iter().enumerate() {
                let n: i64 = conn
                    .query_row(
                        &format!("SELECT COUNT(*) FROM {table} WHERE status = ?"),
                        [s],
                        |r| r.get(0),
                    )
                    .map_err(err(table))?;
                if i > 0 {
                    out.push(',');
                }
                let _ = write!(out, "{}:{n}", jstr(s));
            }
            out.push('}');
            Ok(out)
        };
        let rows = |sql: &str, n: usize| -> Result<Vec<Vec<Value>>, LoopError> {
            let mut stmt = conn.prepare(sql).map_err(err(sql))?;
            let it = stmt
                .query_map([], |r| {
                    let mut v = Vec::with_capacity(n);
                    for i in 0..n {
                        let cell = match r.get::<_, Option<Vec<u8>>>(i) {
                            Ok(Some(b)) => Value::Blob(b),
                            Ok(None) => Value::Null,
                            Err(_) => match r.get::<_, i64>(i) {
                                Ok(x) => Value::Int(x),
                                Err(_) => Value::Text(r.get::<_, String>(i)?),
                            },
                        };
                        v.push(cell);
                    }
                    Ok(v)
                })
                .map_err(err(sql))?;
            it.collect::<Result<Vec<_>, _>>().map_err(err(sql))
        };

        let mut s = String::from("{");
        let _ = write!(s, "\"contacts\":{}", count("contacts")?);
        let _ = write!(
            s,
            ",\"prekeys\":{}",
            by_status("prekeys", ["ACTIVE", "DEPRECATED", "USED"])?
        );
        let _ = write!(
            s,
            ",\"pool\":{}",
            by_status("alice_pool", ["AVAILABLE", "DEPRECATED", "USED"])?
        );
        let rx = rows(
            "SELECT contact_id, epoch_id, last_msg_index FROM epoch_keys \
             ORDER BY contact_id, epoch_id",
            3,
        )?;
        s.push_str(",\"rx_epochs\":[");
        for (i, r) in rx.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(
                s,
                "[{},{},{}]",
                jstr(&self.peer_label(r[0].blob())),
                jstr(&hex(r[1].blob())),
                r[2].int()
            );
        }
        s.push(']');
        match o.sender.epoch_of(&peer) {
            Some((eid, last)) => {
                let _ = write!(s, ",\"tx_epoch\":[{},{last}]", jstr(&hex(&eid)));
            }
            None => s.push_str(",\"tx_epoch\":null"),
        }
        let msgs = rows(
            "SELECT contact_ik, msg_id, direction, status FROM messages ORDER BY contact_ik, msg_id",
            4,
        )?;
        s.push_str(",\"messages\":[");
        for (i, r) in msgs.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(
                s,
                "[{},{},{},{}]",
                jstr(&self.peer_label(r[0].blob())),
                jstr(&self.msg_label(r[1].blob())),
                jstr(r[2].text()),
                jstr(r[3].text())
            );
        }
        s.push(']');
        let queue = rows(
            "SELECT contact_id, msg_id, status FROM send_queue ORDER BY contact_id, msg_id",
            3,
        )?;
        s.push_str(",\"queue\":[");
        for (i, r) in queue.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(
                s,
                "[{},{},{}]",
                jstr(&self.peer_label(r[0].blob())),
                jstr(&self.msg_label(r[1].blob())),
                jstr(r[2].text())
            );
        }
        s.push(']');
        let outbound = rows(
            "SELECT msg_id, peer_ik, status FROM outbound_pending ORDER BY msg_id",
            3,
        )?;
        s.push_str(",\"outbound\":[");
        for (i, r) in outbound.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(
                s,
                "[{},{},{}]",
                jstr(&self.msg_label(r[0].blob())),
                jstr(&self.peer_label(r[1].blob())),
                jstr(r[2].text())
            );
        }
        s.push(']');
        s.push_str(",\"pending\":{");
        for (i, (label, nonce)) in self.cfg.nonces.iter().enumerate() {
            let open =
                o.ro.pending_get(nonce)
                    .map_err(store_err("pending_get"))?
                    .is_some();
            if i > 0 {
                s.push(',');
            }
            let _ = write!(s, "{}:{}", jstr(label), u8::from(open));
        }
        s.push('}');
        let _ = write!(
            s,
            ",\"phr\":{},\"nonce_cache\":{},\"rejected\":{},\"msg_ids\":{},\"tofu_q\":{},\"pc\":{}}}",
            count("pending_hard_reset")?,
            count("nonce_cache")?,
            count("rejected_contacts")?,
            count("msg_id_cache")?,
            o.tofu.len(),
            o.pc.len()
        );
        Ok(s)
    }
}

fn self_msg_label(cfg: &NodeConfig, id: &[u8]) -> String {
    cfg.msgs
        .iter()
        .find(|(_, m)| m.as_slice() == id)
        .map_or_else(|| hex(id), |(l, _)| l.clone())
}

/// A cell of a state query.
enum Value {
    Null,
    Int(i64),
    Text(String),
    Blob(Vec<u8>),
}

impl Value {
    fn blob(&self) -> &[u8] {
        match self {
            Value::Blob(b) => b,
            Value::Text(t) => t.as_bytes(),
            Value::Null | Value::Int(_) => &[],
        }
    }

    fn text(&self) -> &str {
        match self {
            Value::Text(t) => t,
            Value::Blob(b) => std::str::from_utf8(b).unwrap_or("?"),
            Value::Null | Value::Int(_) => "",
        }
    }

    fn int(&self) -> i64 {
        match self {
            Value::Int(x) => *x,
            _ => -1,
        }
    }
}

/// `check_ack_bundle` (`protocol_a.py:1583-1651`) for an ACK without the bundle block: parse
/// (`MALFORMED`) → the `outbound_pending` record (`NO_OUTBOUND`, `OUTBOUND_CLOSED`, the peer —
/// `SIGNER_MISMATCH`, before the signature) → the signature relative to the own IK
/// (`BAD_SIGNATURE` / `LIBRARY_UNAVAILABLE`) → the floor of IK_B → the record closed. The block
/// is not used (these scenarios never carry one). Returns the msg_id when the packet parsed.
fn check_ack_bundle(
    o: &mut Open,
    own: &Ik,
    data: &[u8],
    t: u64,
) -> Result<(Action, Reason, Option<[u8; 16]>), LoopError> {
    let Ok(p) = parse_ack_bundle(data) else {
        return Ok((Action::Drop, Reason::Malformed, None));
    };
    let id = Some(p.msg_id);
    let Some(rec) =
        o.ro.outbound_get(&p.msg_id)
            .map_err(store_err("outbound_get"))?
    else {
        return Ok((Action::Drop, Reason::NoOutbound, id));
    };
    if rec.status != STATUS_OPEN {
        return Ok((Action::Drop, Reason::OutboundClosed, id));
    }
    if rec.peer_ik != p.ik_b {
        return Ok((Action::Drop, Reason::SignerMismatch, id));
    }
    match verify_ack_bundle(&StrictVerifier, data, own) {
        Ok(_) => {}
        Err(VerifyError::LibraryUnavailable) => {
            return Ok((Action::Drop, Reason::LibraryUnavailable, id));
        }
        Err(_) => return Ok((Action::Drop, Reason::BadSignature, id)),
    }
    advance(&mut o.store, &p.ik_b, t).map_err(err("advance"))?;
    with_write_transaction(&mut o.store, |tx| {
        tx.outbound_close_if_open(&p.msg_id, STATUS_CLOSED, STATUS_OPEN)
    })
    .map_err(store_err("outbound_close_if_open"))?;
    Ok((Action::Accept, Reason::Ok, id))
}

impl LoopNode for RustNode {
    fn apply(
        &mut self,
        op: &NodeOp,
        system_time: u64,
        incoming: Option<&[u8]>,
    ) -> Result<Outcome, LoopError> {
        let t = system_time;
        match op {
            NodeOp::ReqContact { nonce } => self.req_contact(nonce, t),
            NodeOp::Deliver => match incoming {
                Some(data) => self.deliver(data, t),
                None => Ok(Outcome::res("NO_FRAME")),
            },
            NodeOp::AcceptContact { nonce } => self.accept_contact(nonce, t),
            NodeOp::TofuAnswer { accept } => self.tofu_answer(*accept, t),
            NodeOp::ConfirmKnown => self.confirm_known(t),
            NodeOp::Pin { nonce } => self.pin(nonce, t),
            NodeOp::Enqueue { msg_id, text } => self.enqueue(msg_id, text, t),
            NodeOp::Pump => self.pump(t),
            NodeOp::Restart => {
                self.reopen()?;
                Ok(Outcome::res("RESTARTED"))
            }
        }
    }

    fn state_json(&mut self) -> Result<String, LoopError> {
        self.state()
    }
}

// ------------------------------------------------------------------------------ JSON

/// A JSON string literal as Python `json.dumps(ensure_ascii=True)` writes it.
pub fn jstr(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{u:04x}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The parsed JSON of the specification (integers only; no floats are used).
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&mut self) -> Result<u8, LoopError> {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
        self.s
            .get(self.i)
            .copied()
            .ok_or_else(|| fail("spec JSON: unexpected end"))
    }

    fn eat(&mut self, c: u8) -> Result<(), LoopError> {
        if self.peek()? != c {
            return Err(LoopError(format!(
                "spec JSON: expected {:?} at {}",
                c as char, self.i
            )));
        }
        self.i += 1;
        Ok(())
    }

    fn lit(&mut self, word: &str, v: Json) -> Result<Json, LoopError> {
        if !self.s[self.i..].starts_with(word.as_bytes()) {
            return Err(LoopError(format!("spec JSON: literal at {}", self.i)));
        }
        self.i += word.len();
        Ok(v)
    }

    fn value(&mut self) -> Result<Json, LoopError> {
        match self.peek()? {
            b'n' => self.lit("null", Json::Null),
            b't' => self.lit("true", Json::Bool(true)),
            b'f' => self.lit("false", Json::Bool(false)),
            b'"' => Ok(Json::Str(self.string()?)),
            b'[' => {
                self.i += 1;
                let mut v = Vec::new();
                loop {
                    if self.peek()? == b']' {
                        self.i += 1;
                        return Ok(Json::Arr(v));
                    }
                    if !v.is_empty() {
                        self.eat(b',')?;
                    }
                    v.push(self.value()?);
                }
            }
            b'{' => {
                self.i += 1;
                let mut m = Vec::new();
                loop {
                    if self.peek()? == b'}' {
                        self.i += 1;
                        return Ok(Json::Obj(m));
                    }
                    if !m.is_empty() {
                        self.eat(b',')?;
                    }
                    self.peek()?;
                    let k = self.string()?;
                    self.eat(b':')?;
                    let v = self.value()?;
                    m.push((k, v));
                }
            }
            _ => {
                let st = self.i;
                while self.i < self.s.len()
                    && (self.s[self.i] == b'-' || self.s[self.i].is_ascii_digit())
                {
                    self.i += 1;
                }
                std::str::from_utf8(&self.s[st..self.i])
                    .ok()
                    .and_then(|t| t.parse().ok())
                    .map(Json::Num)
                    .ok_or_else(|| LoopError(format!("spec JSON: number at {st}")))
            }
        }
    }

    fn string(&mut self) -> Result<String, LoopError> {
        self.eat(b'"')?;
        let mut out = Vec::new();
        loop {
            let c = *self
                .s
                .get(self.i)
                .ok_or_else(|| fail("spec JSON: unterminated string"))?;
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).map_err(|_| fail("spec JSON: utf-8")),
                b'\\' => {
                    let e = *self
                        .s
                        .get(self.i)
                        .ok_or_else(|| fail("spec JSON: escape"))?;
                    self.i += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'"' | b'\\' | b'/' => out.push(e),
                        _ => return Err(fail("spec JSON: unsupported escape")),
                    }
                }
                _ => out.push(c),
            }
        }
    }
}

impl Json {
    fn find(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Result<&Json, LoopError> {
        self.find(key)
            .ok_or_else(|| LoopError(format!("spec: no key {key:?}")))
    }

    fn str(&self) -> Result<&str, LoopError> {
        match self {
            Json::Str(s) => Ok(s),
            _ => Err(fail("spec: expected a string")),
        }
    }

    fn opt_str(&self, key: &str) -> Result<Option<&str>, LoopError> {
        match self.find(key) {
            None | Some(Json::Null) => Ok(None),
            Some(v) => v.str().map(Some),
        }
    }

    fn num(&self) -> Result<i64, LoopError> {
        match self {
            Json::Num(n) => Ok(*n),
            _ => Err(fail("spec: expected a number")),
        }
    }

    fn arr(&self) -> Result<&[Json], LoopError> {
        match self {
            Json::Arr(a) => Ok(a),
            _ => Err(fail("spec: expected an array")),
        }
    }

    fn obj(&self) -> Result<&[(String, Json)], LoopError> {
        match self {
            Json::Obj(m) => Ok(m),
            _ => Err(fail("spec: expected an object")),
        }
    }
}

// ------------------------------------------------------------------------------ the spec

/// A node of the specification.
#[derive(Debug, Clone)]
pub struct NodeSpec {
    pub name: String,
    pub ik_seed: [u8; 32],
    pub onion_seed: [u8; 32],
}

/// The expectation of a step: the result, the events, the frames `(type, to, len)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expect {
    pub res: String,
    pub ev: Vec<String>,
    pub out: Vec<(String, String, usize)>,
}

/// A step of a scenario.
#[derive(Debug, Clone)]
pub struct StepSpec {
    pub op: String,
    pub node: Side,
    pub nonce: Option<String>,
    pub msg: Option<String>,
    pub accept: Option<bool>,
    pub t: u64,
    pub expect: Expect,
}

/// A scenario: its steps and the scenario run before them.
#[derive(Debug, Clone)]
pub struct ScenarioSpec {
    pub id: String,
    pub title: String,
    pub prelude: Option<String>,
    pub steps: Vec<StepSpec>,
}

/// `frames_231.json`.
#[derive(Debug, Clone)]
pub struct Spec {
    pub t0_ms: u64,
    pub kek: [u8; 32],
    pub salt: [u8; SALT_LEN],
    pub seed_blob_nonce: [u8; aead::NONCE_LEN],
    pub nodes: [NodeSpec; 2],
    /// (label, owner, nonce) in the order of the JSON.
    pub nonces: Vec<(String, Side, Nonce)>,
    /// (label, msg_id, text) in the order of the JSON.
    pub msgs: Vec<(String, [u8; 16], String)>,
    pub scenarios: Vec<ScenarioSpec>,
}

fn node_spec(v: &Json) -> Result<NodeSpec, LoopError> {
    Ok(NodeSpec {
        name: v.get("name")?.str()?.to_owned(),
        ik_seed: unhex_n(v.get("ik_seed")?.str()?)?,
        onion_seed: unhex_n(v.get("onion_seed")?.str()?)?,
    })
}

fn step_spec(v: &Json) -> Result<StepSpec, LoopError> {
    let e = v.get("expect")?;
    let mut out = Vec::new();
    for f in e.get("out")?.arr()? {
        let f = f.arr()?;
        let [ty, to, len] = f else {
            return Err(fail("spec: out is [type, to, len]"));
        };
        out.push((
            ty.str()?.to_owned(),
            to.str()?.to_owned(),
            usize::try_from(len.num()?).map_err(err("spec: len"))?,
        ));
    }
    Ok(StepSpec {
        op: v.get("op")?.str()?.to_owned(),
        node: Side::parse(v.get("node")?.str()?)?,
        nonce: v.opt_str("nonce")?.map(str::to_owned),
        msg: v.opt_str("msg")?.map(str::to_owned),
        accept: match v.find("accept") {
            Some(Json::Bool(b)) => Some(*b),
            _ => None,
        },
        t: u64::try_from(v.get("t")?.num()?).map_err(err("spec: t"))?,
        expect: Expect {
            res: e.get("res")?.str()?.to_owned(),
            ev: e
                .get("ev")?
                .arr()?
                .iter()
                .map(|x| x.str().map(str::to_owned))
                .collect::<Result<_, _>>()?,
            out,
        },
    })
}

/// Parses `frames_231.json`.
pub fn parse_spec(text: &str) -> Result<Spec, LoopError> {
    let doc = Parser {
        s: text.as_bytes(),
        i: 0,
    }
    .value()?;
    let store = doc.get("store")?;
    let nodes = doc.get("nodes")?;
    let mut nonces = Vec::new();
    for (label, v) in doc.get("nonces")?.obj()? {
        nonces.push((
            label.clone(),
            Side::parse(v.get("owner")?.str()?)?,
            unhex_n(v.get("hex")?.str()?)?,
        ));
    }
    let mut msgs = Vec::new();
    for (label, v) in doc.get("msgs")?.obj()? {
        msgs.push((
            label.clone(),
            unhex_n(v.get("id")?.str()?)?,
            v.get("text")?.str()?.to_owned(),
        ));
    }
    let mut scenarios = Vec::new();
    for sc in doc.get("scenarios")?.arr()? {
        scenarios.push(ScenarioSpec {
            id: sc.get("id")?.str()?.to_owned(),
            title: sc.get("title")?.str()?.to_owned(),
            prelude: sc.opt_str("prelude")?.map(str::to_owned),
            steps: sc
                .get("steps")?
                .arr()?
                .iter()
                .map(step_spec)
                .collect::<Result<_, _>>()?,
        });
    }
    Ok(Spec {
        t0_ms: u64::try_from(doc.get("t0_ms")?.num()?).map_err(err("spec: t0_ms"))?,
        kek: unhex_n(store.get("kek")?.str()?)?,
        salt: unhex_n(store.get("salt")?.str()?)?,
        seed_blob_nonce: unhex_n(store.get("seed_blob_nonce")?.str()?)?,
        nodes: [node_spec(nodes.get("A")?)?, node_spec(nodes.get("B")?)?],
        nonces,
        msgs,
        scenarios,
    })
}

impl Spec {
    /// The IK of a node (the Ed25519 public key of its seed).
    pub fn ik(&self, side: Side) -> Ik {
        ed25519::public_from_seed(&Key32::from_array(self.nodes[side.index()].ik_seed))
    }

    /// The onion address of a node (from its onion seed).
    pub fn onion(&self, side: Side) -> Result<String, LoopError> {
        let pk = ed25519::public_from_seed(&Key32::from_array(self.nodes[side.index()].onion_seed));
        onion_address_from_pubkey(&pk).map_err(|e| LoopError(format!("onion: {}", e.text())))
    }

    /// The configuration of the node `side`.
    pub fn node_config(&self, side: Side) -> Result<NodeConfig, LoopError> {
        let n = &self.nodes[side.index()];
        Ok(NodeConfig {
            side,
            ik_seed: n.ik_seed,
            onion_seed: n.onion_seed,
            kek: self.kek,
            salt: self.salt,
            seed_blob_nonce: self.seed_blob_nonce,
            iks: [self.ik(Side::A), self.ik(Side::B)],
            peer_onion: self.onion(side.other())?,
            peer_name: self.nodes[side.other().index()].name.clone(),
            nonces: self
                .nonces
                .iter()
                .filter(|(_, owner, _)| *owner == side)
                .map(|(l, _, n)| (l.clone(), *n))
                .collect(),
            msgs: self
                .msgs
                .iter()
                .map(|(l, id, _)| (l.clone(), *id))
                .collect(),
        })
    }

    fn scenario(&self, id: &str) -> Result<&ScenarioSpec, LoopError> {
        self.scenarios
            .iter()
            .find(|s| s.id == id)
            .ok_or_else(|| LoopError(format!("spec: no scenario {id:?}")))
    }

    /// The steps of a scenario with its preludes first.
    pub fn steps_of(&self, id: &str) -> Result<Vec<StepSpec>, LoopError> {
        let mut chain = Vec::new();
        let mut cur = Some(id.to_owned());
        while let Some(c) = cur {
            if chain.len() > self.scenarios.len() {
                return Err(fail("spec: a prelude cycle"));
            }
            let sc = self.scenario(&c)?;
            chain.push(sc);
            cur = sc.prelude.clone();
        }
        Ok(chain
            .iter()
            .rev()
            .flat_map(|sc| sc.steps.iter().cloned())
            .collect())
    }

    fn nonce(&self, label: Option<&str>) -> Result<Nonce, LoopError> {
        let label = label.ok_or_else(|| fail("spec: the step needs a nonce"))?;
        self.nonces
            .iter()
            .find(|(l, _, _)| l == label)
            .map(|(_, _, n)| *n)
            .ok_or_else(|| LoopError(format!("spec: no nonce {label:?}")))
    }

    fn msg(&self, label: Option<&str>) -> Result<([u8; 16], String), LoopError> {
        let label = label.ok_or_else(|| fail("spec: the step needs a msg"))?;
        self.msgs
            .iter()
            .find(|(l, _, _)| l == label)
            .map(|(_, id, text)| (*id, text.clone()))
            .ok_or_else(|| LoopError(format!("spec: no msg {label:?}")))
    }
}

// ------------------------------------------------------------------------------ the driver

/// The journal of a run and the differences from the `expect` of the specification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunResult {
    pub journal: Vec<String>,
    pub mismatches: Vec<String>,
}

/// A scenario on two new Rust nodes (store files in `dir`, which must exist and hold no node
/// files yet).
pub fn run_scenario(spec: &Spec, id: &str, dir: &Path) -> Result<RunResult, LoopError> {
    let steps = spec.steps_of(id)?;
    let mut a = RustNode::create(spec.node_config(Side::A)?, dir)?;
    let mut b = RustNode::create(spec.node_config(Side::B)?, dir)?;
    run_steps(spec, id, &steps, &mut a, &mut b)
}

fn check_expect(n: usize, step: &StepSpec, out: &Outcome, frames: &[Frame]) -> Vec<String> {
    let mut m = Vec::new();
    if out.res != step.expect.res {
        m.push(format!(
            "step {n} {}: res {:?}, expected {:?}",
            step.op, out.res, step.expect.res
        ));
    }
    if out.events != step.expect.ev {
        m.push(format!(
            "step {n} {}: ev {:?}, expected {:?}",
            step.op, out.events, step.expect.ev
        ));
    }
    let got: Vec<(String, String, usize)> = frames
        .iter()
        .map(|f| {
            (
                frame_type_name(&f.bytes),
                f.to.name().to_owned(),
                f.bytes.len(),
            )
        })
        .collect();
    if got != step.expect.out {
        m.push(format!(
            "step {n} {}: out {got:?}, expected {:?}",
            step.op, step.expect.out
        ));
    }
    m
}

/// Plays `steps` on the nodes `a` and `b` over a new [`Loopback`]; one journal line per step
/// (`frames_231.md`, section 6). `sc` is the scenario id written to the journal.
pub fn run_steps(
    spec: &Spec,
    sc: &str,
    steps: &[StepSpec],
    a: &mut dyn LoopNode,
    b: &mut dyn LoopNode,
) -> Result<RunResult, LoopError> {
    let mut wire = Loopback::new();
    let mut result = RunResult::default();
    for (i, step) in steps.iter().enumerate() {
        let n = i + 1;
        let side = step.node;
        let t = spec
            .t0_ms
            .checked_add(step.t)
            .ok_or_else(|| fail("spec: t overflows"))?;
        let mut incoming: Option<Frame> = None;
        let mut emitted: Vec<Frame> = Vec::new();
        let outcome = match step.op.as_str() {
            "DUPLICATE" => match wire.duplicate_head(side) {
                Some(f) => {
                    emitted.push(f);
                    Outcome::res("DUPLICATED")
                }
                None => Outcome::res("NO_FRAME"),
            },
            "LOSE" => match wire.take(side) {
                Some(f) => {
                    incoming = Some(f);
                    Outcome::res("LOST")
                }
                None => Outcome::res("NO_FRAME"),
            },
            op => {
                let node_op = match op {
                    "REQ_CONTACT" => NodeOp::ReqContact {
                        nonce: spec.nonce(step.nonce.as_deref())?,
                    },
                    "DELIVER" => {
                        incoming = wire.take(side);
                        NodeOp::Deliver
                    }
                    "ACCEPT_CONTACT" => NodeOp::AcceptContact {
                        nonce: spec.nonce(step.nonce.as_deref())?,
                    },
                    "TOFU_ANSWER" => NodeOp::TofuAnswer {
                        accept: step
                            .accept
                            .ok_or_else(|| fail("spec: TOFU_ANSWER needs accept"))?,
                    },
                    "CONFIRM_KNOWN" => NodeOp::ConfirmKnown,
                    "PIN" => NodeOp::Pin {
                        nonce: spec.nonce(step.nonce.as_deref())?,
                    },
                    "ENQUEUE" => {
                        let (msg_id, text) = spec.msg(step.msg.as_deref())?;
                        NodeOp::Enqueue { msg_id, text }
                    }
                    "PUMP" => NodeOp::Pump,
                    "RESTART" => NodeOp::Restart,
                    other => return Err(LoopError(format!("spec: unknown op {other:?}"))),
                };
                let node: &mut dyn LoopNode = match side {
                    Side::A => &mut *a,
                    Side::B => &mut *b,
                };
                let out = node.apply(&node_op, t, incoming.as_ref().map(|f| f.bytes.as_slice()))?;
                for bytes in &out.out {
                    emitted.push(wire.send(side, side.other(), bytes.clone()));
                }
                out
            }
        };
        result
            .mismatches
            .extend(check_expect(n, step, &outcome, &emitted));
        let mut line = String::new();
        let _ = write!(
            line,
            "{{\"sc\":{},\"n\":{n},\"op\":{},\"node\":{},\"t\":{},\"in\":{},\"res\":{},\"ev\":[",
            jstr(sc),
            jstr(&step.op),
            jstr(side.name()),
            step.t,
            incoming
                .as_ref()
                .map_or_else(|| "null".to_owned(), Frame::journal),
            jstr(&outcome.res)
        );
        for (k, e) in outcome.events.iter().enumerate() {
            if k > 0 {
                line.push(',');
            }
            line.push_str(&jstr(e));
        }
        line.push_str("],\"out\":[");
        for (k, f) in emitted.iter().enumerate() {
            if k > 0 {
                line.push(',');
            }
            line.push_str(&f.journal());
        }
        let _ = write!(
            line,
            "],\"wire\":{{\"A\":{},\"B\":{}}},\"A\":{},\"B\":{}}}",
            wire.waiting(Side::A),
            wire.waiting(Side::B),
            a.state_json()?,
            b.state_json()?
        );
        result.journal.push(line);
    }
    Ok(result)
}

// ------------------------------------------------------------------------------ the transport

/// Task 233 (step 6.4): the loopback as an implementation of the transport interface
/// ([`myrtana_tor::transport::Transport`]) for the tests. A packet sent by `from` to the onion
/// address of a known peer is checked as the onion sender checks it (the address form, the frame
/// restrictions), then appended to the queue of that peer; the reply of the peer travels later
/// as its own frame, so `send` returns `Ok(None)` (the connection closed without a reply). An
/// unknown address is refused with the text Tor gives for it (`SOCKS: CONNECT refused (0xf0:
/// onion service descriptor not found)`).
pub struct LoopbackPort<'a> {
    pub net: &'a mut Loopback,
    pub from: Side,
    /// (onion address with or without `.onion`, the node behind it).
    pub peers: Vec<(String, Side)>,
}

impl fmt::Debug for LoopbackPort<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "LoopbackPort(from={}, peers={})",
            self.from.name(),
            self.peers.len()
        )
    }
}

/// The SOCKS code of Tor for an onion service whose descriptor is not found.
const SOCKS_DESCRIPTOR_NOT_FOUND: u8 = 0xF0;

impl myrtana_tor::transport::Transport for LoopbackPort<'_> {
    fn send(
        &mut self,
        address: &str,
        packet: &[u8],
    ) -> Result<Option<Vec<u8>>, myrtana_tor::TransportError> {
        use myrtana_tor::sender::{onion_host, socks_refused};
        let host = onion_host(address)?;
        myrtana_tor::frame::encode_frame(packet)?;
        let to = self
            .peers
            .iter()
            .find(|(a, _)| onion_host(a).is_ok_and(|h| h == host))
            .map(|&(_, side)| side)
            .ok_or_else(|| socks_refused(SOCKS_DESCRIPTOR_NOT_FOUND))?;
        self.net.send(self.from, to, packet.to_vec());
        Ok(None)
    }
}
