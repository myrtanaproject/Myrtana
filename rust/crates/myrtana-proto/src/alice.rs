//! Task 240 (step 8.3): Alice's side of the replies of a peer (`protocol_a.py`): RES_BUNDLE
//! ([`check_res_bundle`], [`accept_res_bundle`], `:1254-1322`), ACK_BUNDLE ([`check_ack_bundle`],
//! `:1583-1651`), the signed errors 0x10-0x14 ([`check_error`], `:1505-1552`) and the
//! `outbound_pending` records ([`add_outbound`], [`get_outbound`], `:1556-1579`).
//!
//! The order of Python for every packet: the parse (DROP `MALFORMED`); the record the packet
//! answers and its addressee BEFORE the signature (the open REQ_BUNDLE request with this nonce_A
//! and the signer as its peer — `NO_PENDING`, `PENDING_EXPIRED`, `KIND_MISMATCH`,
//! `SIGNER_MISMATCH`; or the open `outbound_pending` record of the msg_id with the signer as its
//! peer — `NO_OUTBOUND`, `OUTBOUND_CLOSED`, `SIGNER_MISMATCH`); the signature relative to the own
//! IK (`BAD_SIGNATURE`; the library unavailable — `LIBRARY_UNAVAILABLE` with its event); the floor
//! of the signer raised; only then the body (the pool of 100 keys, the closing of the record, the
//! request cancelled). A refused packet changes nothing of the request / the record / the pool and
//! its decision carries no packet: only the action, the reason and the event codes.
//!
//! The store refusals of the write transactions are DROP `STORE_FAILED` (with the one event of a
//! damaged row or layout, `_drop_store_integrity` / `_drop_store_failed`); the refusals of the
//! reads before them are returned as errors (Python raises them).
//!
//! No text of an error carries a key, an IK, a nonce, a msg_id or a packet.

use myrtana_store::StoreError;
use myrtana_store::read::{OutboundPending, PendingRequest, ReadOnlyStore};
use myrtana_store::write::{WriteStore, WriteTx, outbound_insert, with_write_transaction};
use myrtana_wire::{
    AckBundle, Ed25519Verifier, ErrorRef, Ik, KEY_ENTRY_LEN, KEYS_LEN, MsgId, NONCE_LEN, Nonce,
    ResBundle, SignedError, VerifyError, parse_ack_bundle, parse_error, parse_res_bundle,
    verify_ack_bundle, verify_error, verify_res_bundle,
};

use crate::contact::{ContactError, KIND_REQ_BUNDLE, advance, contact_tx, integrity_event, peek};
use crate::incoming::{Action, Reason, TimeView, check_time};
use crate::receive::LIBRARY_UNAVAILABLE;

/// `protocol_a.STATUS_OPEN`.
pub const STATUS_OPEN: &str = "OPEN";
/// `protocol_a.STATUS_CLOSED`.
pub const STATUS_CLOSED: &str = "CLOSED";
/// `protocol_a.STATUS_EXPIRED_ON_RECIPIENT`.
pub const STATUS_EXPIRED_ON_RECIPIENT: &str = "EXPIRED_ON_RECIPIENT";
/// `NONCE_BLOCK_OFFSET`: the keys of the ACK_BUNDLE block follow nonce_A and the count.
pub const NONCE_BLOCK_OFFSET: usize = NONCE_LEN + 1;
/// The flags of an ACK_BUNDLE with a pool refill (`p.flags & 0x03 == 0x03`).
pub const ACK_REFILL_FLAGS: u8 = 0x03;

// ------------------------------------------------------------------------------ reads

/// The reads of this module that `WriteTx` does not have (`KeyStore.pending_get`,
/// `KeyStore.outbound_get`); implemented for [`ReadOnlyStore`].
pub trait AliceReads {
    fn pending_get(&self, nonce_a: &Nonce) -> Result<Option<PendingRequest>, StoreError>;
    fn outbound_get(&self, msg_id: &MsgId) -> Result<Option<OutboundPending>, StoreError>;
}

impl AliceReads for ReadOnlyStore {
    fn pending_get(&self, nonce_a: &Nonce) -> Result<Option<PendingRequest>, StoreError> {
        ReadOnlyStore::pending_get(self, nonce_a)
    }
    fn outbound_get(&self, msg_id: &MsgId) -> Result<Option<OutboundPending>, StoreError> {
        ReadOnlyStore::outbound_get(self, msg_id)
    }
}

// ------------------------------------------------------------------------------ decisions

/// The `Decision` of Python for the replies: the packet only on ACCEPT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliceDecision<P> {
    pub action: Action,
    pub reason: Reason,
    /// The verified packet: only on ACCEPT.
    pub packet: Option<P>,
    /// The log codes of this decision (`LIBRARY_UNAVAILABLE`, the integrity events), only codes.
    pub events: Vec<&'static str>,
}

impl<P> AliceDecision<P> {
    fn drop(reason: Reason) -> Self {
        AliceDecision {
            action: Action::Drop,
            reason,
            packet: None,
            events: Vec::new(),
        }
    }

    fn drop_with(reason: Reason, event: &'static str) -> Self {
        let mut d = Self::drop(reason);
        d.events.push(event);
        d
    }

    fn accept(p: P) -> Self {
        AliceDecision {
            action: Action::Accept,
            reason: Reason::Ok,
            packet: Some(p),
            events: Vec::new(),
        }
    }

    /// `Decision.accepted`.
    pub fn accepted(&self) -> bool {
        self.action == Action::Accept
    }

    /// `"ACTION/REASON"` of the reference records (`DROP/BAD_SIGNATURE`).
    pub fn label(&self) -> String {
        format!("{}/{}", self.action.code(), self.reason.code())
    }
}

/// `_drop_store_integrity` / `_drop_store_failed`: a store refusal of a write transaction is DROP
/// `STORE_FAILED` (with the event of a damaged row or layout); any other error stays an error.
fn drop_store<P>(e: ContactError) -> Result<AliceDecision<P>, ContactError> {
    match e {
        ContactError::Store(s) => Ok(match integrity_event(&s) {
            Some(code) => AliceDecision::drop_with(Reason::StoreFailed, code),
            None => AliceDecision::drop(Reason::StoreFailed),
        }),
        other => Err(other),
    }
}

/// The verification refusal: `LIBRARY_UNAVAILABLE` with its event, otherwise `BAD_SIGNATURE`
/// (a parse error of the verifier included, as Python's `except (ParseError, SignatureError)`).
fn verify_refusal<P>(e: &VerifyError) -> AliceDecision<P> {
    match e {
        VerifyError::LibraryUnavailable => {
            AliceDecision::drop_with(Reason::LibraryUnavailable, LIBRARY_UNAVAILABLE)
        }
        _ => AliceDecision::drop(Reason::BadSignature),
    }
}

// ------------------------------------------------------------------------------ helpers

/// `_local_view(system_time)` (`protocol_a.py:715-719`): the floor of the own IK raised, then the
/// view over all the floors.
fn local_view(
    store: &mut WriteStore,
    own_ik: &Ik,
    system_time: u64,
) -> Result<TimeView, ContactError> {
    advance(store, own_ik, system_time)?;
    peek(store, None, system_time)
}

/// `_pending_for` (`protocol_a.py:1235-1250`), before the signature.
fn pending_for<R: AliceReads + ?Sized>(
    reads: &R,
    nonce_a: &Nonce,
    kind: u8,
    signer: &Ik,
    view: &TimeView,
) -> Result<Option<Reason>, StoreError> {
    let Some(rec) = reads.pending_get(nonce_a)? else {
        return Ok(Some(Reason::NoPending));
    };
    if i128::from(view.now()) > i128::from(rec.expires_at_ms) {
        return Ok(Some(Reason::PendingExpired));
    }
    if rec.kind != i64::from(kind) {
        return Ok(Some(Reason::KindMismatch));
    }
    if matches!(&rec.peer_ik, Some(p) if p != signer) {
        return Ok(Some(Reason::SignerMismatch));
    }
    Ok(None)
}

/// `cancel_request` inside a transaction: `true` — the row existed.
fn cancel_tx(tx: &mut WriteTx<'_>, nonce_a: &Nonce) -> Result<bool, StoreError> {
    Ok(tx.pending_delete_nonce(nonce_a)? == 1)
}

/// The 100 entries `(Key_ID, public)` of a keys block (`KEYS_LEN` bytes).
fn key_entries(keys: &[u8]) -> Vec<([u8; 4], [u8; 32])> {
    keys.as_chunks::<KEY_ENTRY_LEN>()
        .0
        .iter()
        .map(|c| {
            let mut id = [0u8; 4];
            let mut public = [0u8; 32];
            id.copy_from_slice(&c[..4]);
            public.copy_from_slice(&c[4..KEY_ENTRY_LEN]);
            (id, public)
        })
        .collect()
}

/// The pool refill of 12.2 / 11.6 inside the transaction of the caller:
/// `alice_drop_expired_conflicts` → `alice_deprecate_available` → `alice_store_pool`.
fn store_pool(
    tx: &mut WriteTx<'_>,
    ik_b: &Ik,
    nonce_a: &Nonce,
    keys: &[u8],
    st: i64,
) -> Result<(), StoreError> {
    let entries = key_entries(keys);
    let ids: Vec<[u8; 4]> = entries.iter().map(|e| e.0).collect();
    tx.alice_drop_expired_conflicts(ik_b, &ids, st)?;
    tx.alice_deprecate_available(ik_b, st)?;
    tx.alice_store_pool(ik_b, nonce_a, &entries, st)
}

/// `system_time` as the `i64` of the store (checked `<= 2^62` first).
fn store_time(system_time: u64) -> Result<i64, ContactError> {
    let st = check_time(system_time, "system_time")?;
    Ok(i64::try_from(st).unwrap_or(i64::MAX))
}

// ------------------------------------------------------------------------------ outbound_pending

/// `ProtocolA.add_outbound` (`protocol_a.py:1556-1564`): an OPEN record of a sent unconfirmed
/// message (its own transaction, Python autocommit). A taken msg_id — the store refusal.
pub fn add_outbound(
    store: &mut WriteStore,
    msg_id: &MsgId,
    peer_ik: &Ik,
    created_at: u64,
) -> Result<(), ContactError> {
    let created = check_time(created_at, "created_at")?;
    let created = i64::try_from(created).unwrap_or(i64::MAX); // <= 2^62
    outbound_insert(store, msg_id, peer_ik, created, STATUS_OPEN)?;
    Ok(())
}

/// `ProtocolA.get_outbound` (`protocol_a.py:1566-1568`).
pub fn get_outbound<R: AliceReads + ?Sized>(
    reads: &R,
    msg_id: &MsgId,
) -> Result<Option<OutboundPending>, StoreError> {
    reads.outbound_get(msg_id)
}

// ------------------------------------------------------------------------------ RES_BUNDLE

/// `check_res_bundle` (`protocol_a.py:1254-1277`): parse (`MALFORMED`) → the local view → the open
/// REQ_BUNDLE request of nonce_A with IK_B as its peer (before the signature) → the signature of
/// IK_B relative to `own_ik` → the floor of IK_B raised → with `consume` the request is cancelled
/// (gone — `NO_PENDING`). ACCEPT with the packet. An invalid signature leaves the request.
#[allow(clippy::too_many_arguments)]
pub fn check_res_bundle<V, R>(
    store: &mut WriteStore,
    reads: &R,
    verifier: &V,
    own_ik: &Ik,
    data: &[u8],
    system_time: u64,
    consume: bool,
) -> Result<AliceDecision<ResBundle>, ContactError>
where
    V: Ed25519Verifier + ?Sized,
    R: AliceReads + ?Sized,
{
    let Ok(p) = parse_res_bundle(data) else {
        return Ok(AliceDecision::drop(Reason::Malformed));
    };
    let view = local_view(store, own_ik, system_time)?;
    if let Some(reason) = pending_for(reads, &p.nonce_a, KIND_REQ_BUNDLE, &p.ik_b, &view)? {
        return Ok(AliceDecision::drop(reason));
    }
    let p = match verify_res_bundle(verifier, data, own_ik) {
        Ok(p) => p,
        Err(e) => return Ok(verify_refusal(&e)),
    };
    advance(store, &p.ik_b, system_time)?; // the floor — after the signature
    if consume && !with_write_transaction(store, |tx| cancel_tx(tx, &p.nonce_a))? {
        return Ok(AliceDecision::drop(Reason::NoPending));
    }
    Ok(AliceDecision::accept(p))
}

/// `accept_res_bundle` (`protocol_a.py:1279-1322`): [`check_res_bundle`] without consuming, then
/// ONE transaction: the request cancelled (gone — `NO_PENDING`), `collect_all(system_time)`, the
/// expired conflicts of the Key_IDs dropped, the AVAILABLE keys of IK_B → DEPRECATED, the 100 keys
/// stored. Any store refusal rolls everything back: DROP `STORE_FAILED` (nonce_A not burned).
pub fn accept_res_bundle<V, R>(
    store: &mut WriteStore,
    reads: &R,
    verifier: &V,
    own_ik: &Ik,
    data: &[u8],
    system_time: u64,
) -> Result<AliceDecision<ResBundle>, ContactError>
where
    V: Ed25519Verifier + ?Sized,
    R: AliceReads + ?Sized,
{
    let d = check_res_bundle(store, reads, verifier, own_ik, data, system_time, false)?;
    let Some(p) = d.packet.as_ref().filter(|_| d.accepted()) else {
        return Ok(d);
    };
    let st = store_time(system_time)?;
    let r = contact_tx(store, |tx| {
        if !cancel_tx(tx, &p.nonce_a)? {
            return Ok(false); // nothing to roll back: there was no record
        }
        tx.collect_all(st)?; // 11.6: the collection first, in the transaction of the receipt
        store_pool(tx, &p.ik_b, &p.nonce_a, &p.keys[..], st)?;
        Ok(true)
    });
    match r {
        Ok(true) => Ok(d),
        Ok(false) => Ok(AliceDecision::drop(Reason::NoPending)),
        Err(e) => drop_store(e),
    }
}

// ------------------------------------------------------------------------------ ERR_*

/// The nonce_A of 0x10 / 0x11 or the msg_id of 0x12-0x14.
enum ErrorKey {
    Nonce(Nonce),
    Msg(MsgId),
}

fn error_key(r: &ErrorRef) -> ErrorKey {
    match r {
        ErrorRef::RateLimited { nonce_a, .. } | ErrorRef::StaleRequest { nonce_a } => {
            ErrorKey::Nonce(*nonce_a)
        }
        ErrorRef::EpochExceeded { msg_id, .. }
        | ErrorRef::KeyLost { msg_id, .. }
        | ErrorRef::Expired { msg_id } => ErrorKey::Msg(*msg_id),
    }
}

/// The msg_id of the `ref` of a signed error (0x12-0x14), `None` for 0x10 / 0x11.
pub fn error_msg_id(r: &ErrorRef) -> Option<MsgId> {
    match error_key(r) {
        ErrorKey::Msg(m) => Some(m),
        ErrorKey::Nonce(_) => None,
    }
}

/// The open `outbound_pending` record of `msg_id` with `signer` as its peer (before the
/// signature): `NO_OUTBOUND`, `OUTBOUND_CLOSED`, `SIGNER_MISMATCH` or `None`.
fn outbound_for<R: AliceReads + ?Sized>(
    reads: &R,
    msg_id: &MsgId,
    signer: &Ik,
) -> Result<Option<Reason>, StoreError> {
    let Some(rec) = reads.outbound_get(msg_id)? else {
        return Ok(Some(Reason::NoOutbound));
    };
    if rec.status != STATUS_OPEN {
        return Ok(Some(Reason::OutboundClosed));
    }
    if &rec.peer_ik != signer {
        return Ok(Some(Reason::SignerMismatch));
    }
    Ok(None)
}

/// `check_error` (`protocol_a.py:1505-1552`): parse (`MALFORMED`); 0x10 / 0x11 — the open
/// REQ_BUNDLE request of nonce_A with the signer as its peer (the local view); 0x12-0x14 — the open
/// `outbound_pending` record of the msg_id with the signer as its peer; all BEFORE the signature
/// (relative to `own_ik` as the addressee); the floor of the signer raised. ERR_RATE_LIMITED
/// changes nothing; ERR_STALE_REQUEST cancels the request; ERR_EXPIRED closes the record with
/// `EXPIRED_ON_RECIPIENT` (no longer open — `OUTBOUND_CLOSED`). ACCEPT with the packet.
pub fn check_error<V, R>(
    store: &mut WriteStore,
    reads: &R,
    verifier: &V,
    own_ik: &Ik,
    data: &[u8],
    system_time: u64,
) -> Result<AliceDecision<SignedError>, ContactError>
where
    V: Ed25519Verifier + ?Sized,
    R: AliceReads + ?Sized,
{
    let Ok(p) = parse_error(data) else {
        return Ok(AliceDecision::drop(Reason::Malformed));
    };
    let refusal = match error_key(&p.ref_) {
        ErrorKey::Nonce(nonce_a) => {
            let view = local_view(store, own_ik, system_time)?;
            pending_for(reads, &nonce_a, KIND_REQ_BUNDLE, &p.signer, &view)?
        }
        ErrorKey::Msg(msg_id) => outbound_for(reads, &msg_id, &p.signer)?,
    };
    if let Some(reason) = refusal {
        return Ok(AliceDecision::drop(reason));
    }
    let p = match verify_error(verifier, data, own_ik) {
        Ok(p) => p,
        Err(e) => return Ok(verify_refusal(&e)),
    };
    advance(store, &p.signer, system_time)?; // the floor — after the signature
    match &p.ref_ {
        ErrorRef::StaleRequest { nonce_a } => {
            // rule 6 of part B: the request is closed; the new request is the caller's
            with_write_transaction(store, |tx| cancel_tx(tx, nonce_a))?;
        }
        ErrorRef::Expired { msg_id } => {
            let closed = with_write_transaction(store, |tx| {
                tx.outbound_close_if_open(msg_id, STATUS_EXPIRED_ON_RECIPIENT, STATUS_OPEN)
            })?;
            if closed != 1 {
                return Ok(AliceDecision::drop(Reason::OutboundClosed));
            }
        }
        _ => {} // ERR_RATE_LIMITED: the request and nonce_A stay; 0x12 / 0x13: the caller's
    }
    Ok(AliceDecision::accept(p))
}

// ------------------------------------------------------------------------------ ACK_BUNDLE

/// `check_ack_bundle` (`protocol_a.py:1583-1651`): parse (`MALFORMED`) → the open
/// `outbound_pending` record of the msg_id with IK_B as its peer (before the signature) → the
/// signature of IK_B relative to `own_ik` → the floor of IK_B raised. The bundle block is a refill
/// only with `flags & 0x03 == 0x03` and a nonce_A of an open REQ_BUNDLE request of IK_B that fits
/// the local view; otherwise the block is ignored. ONE transaction: the record → CLOSED; with the
/// refill the request cancelled and the pool stored (the request already gone — no refill). A store
/// refusal — DROP `STORE_FAILED`, nothing changed. After the commit of a refill: `collect_all` in its
/// own transaction (a failure gives only its integrity event; the decision stays ACCEPT).
pub fn check_ack_bundle<V, R>(
    store: &mut WriteStore,
    reads: &R,
    verifier: &V,
    own_ik: &Ik,
    data: &[u8],
    system_time: u64,
) -> Result<AliceDecision<AckBundle>, ContactError>
where
    V: Ed25519Verifier + ?Sized,
    R: AliceReads + ?Sized,
{
    let Ok(p) = parse_ack_bundle(data) else {
        return Ok(AliceDecision::drop(Reason::Malformed));
    };
    if let Some(reason) = outbound_for(reads, &p.msg_id, &p.ik_b)? {
        return Ok(AliceDecision::drop(reason));
    }
    let p = match verify_ack_bundle(verifier, data, own_ik) {
        Ok(p) => p,
        Err(e) => return Ok(verify_refusal(&e)),
    };
    advance(store, &p.ik_b, system_time)?; // the floor of the contact — after the signature

    let mut pool_nonce: Option<Nonce> = None;
    if p.flags & ACK_REFILL_FLAGS == ACK_REFILL_FLAGS && p.block.len() >= NONCE_LEN {
        let mut nonce: Nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&p.block[..NONCE_LEN]);
        let req = reads.pending_get(&nonce)?;
        if let Some(req) = req
            && req.kind == i64::from(KIND_REQ_BUNDLE)
            && req.peer_ik == Some(p.ik_b)
        {
            let view = local_view(store, own_ik, system_time)?;
            if pending_for(reads, &nonce, KIND_REQ_BUNDLE, &p.ik_b, &view)?.is_none() {
                pool_nonce = Some(nonce);
            }
        }
    }
    let st = store_time(system_time)?;
    let r = contact_tx(store, |tx| {
        tx.outbound_close_if_open(&p.msg_id, STATUS_CLOSED, STATUS_OPEN)?;
        let keys = p
            .block
            .get(NONCE_BLOCK_OFFSET..NONCE_BLOCK_OFFSET + KEYS_LEN)
            .unwrap_or(&[]);
        // the pool is refilled only if the request was really closed
        let refill = match pool_nonce {
            Some(nonce) if keys.len() == KEYS_LEN => cancel_tx(tx, &nonce)?.then_some(nonce),
            _ => None,
        };
        match refill {
            Some(nonce) => {
                store_pool(tx, &p.ik_b, &nonce, keys, st)?;
                Ok(true)
            }
            None => Ok(false),
        }
    });
    let refilled = match r {
        Ok(v) => v,
        Err(e) => return drop_store(e),
    };
    let mut d = AliceDecision::accept(p);
    if refilled {
        collect_after_accept(store, st, &mut d.events);
    }
    Ok(d)
}

/// `_collect_after_accept` (`protocol_a.py:1324-1350`): `collect_all` in its own transaction after
/// the commit of a refill through ACK_BUNDLE; a failure is swallowed (a damaged row or layout gives
/// its event: `_store_integrity_raise_event`).
fn collect_after_accept(store: &mut WriteStore, st: i64, events: &mut Vec<&'static str>) {
    if let Err(e) = with_write_transaction(store, |tx| tx.collect_all(st))
        && let Some(code) = integrity_event(&e)
    {
        events.push(code);
    }
}
