//! Shared helpers of the task-240 tests of `myrtana-proto` (step 8.3, the messages of the node):
//! the strict reader of the Python reference `myrtana-core/tests/data/proto_240/py_msg_240.json`
//! (the same format and checks as `support_239` of `myrtana-core`; the file is read from the
//! sibling crate, there is ONE copy of the data) and a synthetic world: a store, an
//! [`OutgoingState`] of the own node, one contact (Bob) with a pool of 100 keys (or without),
//! and the builders of the signed replies of Bob (ACK_BUNDLE, RES_BUNDLE, ERR_*).
//!
//! Synthetic data only: the seeds are repeated bytes, the pool keys are derived from repeated
//! bytes, no packet, key or address is ever printed.
#![allow(dead_code)] // each test binary uses a subset

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_crypto::{Key32, derive, ed25519, hpke};
use myrtana_proto::alice::STATUS_OPEN;
use myrtana_proto::contact::BobIssuer;
use myrtana_proto::epoch_send::{EnvelopeSigner, EpochRandom};
use myrtana_proto::link::peek_type;
use myrtana_proto::outgoing::{OutEvents, OutgoingState, Step, Tick, queue_counts};
use myrtana_store::__create_keystore_with_kek;
use myrtana_store::read::{__open_read_only_with_kek, ReadOnlyStore};
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, with_write_transaction,
};
use myrtana_wire::{
    CheckError, Ed25519Verifier, ErrorRef, Ik, KEYS_LEN, Keys, MsgId, Nonce, Sig, SignatureReason,
    build_ack_bundle, build_error, build_res_bundle, parse_envelope, parse_req_bundle,
    signed_ack_bundle, signed_error, signed_res_bundle,
};

pub const FIELDS: [&str; 10] = ["id", "kind", "a", "b", "c", "d", "e", "f", "g", "h"];
/// The records of the reference by kind: `recv`, `queue`, `tor_alive`, `lock`, `seed`.
pub const KIND_COUNTS: [(&str, usize); 5] = [
    ("recv", 54),
    ("queue", 39),
    ("tor_alive", 15),
    ("lock", 2),
    ("seed", 3),
];
pub const TOTAL_RECORDS: usize = 113;
/// The clock of the synthetic world, ms.
pub const T0: i64 = 1_800_000_000_000;

// ------------------------------------------------------------------------------ the reference

/// One record of the reference: `a`..`h` are `None` (JSON null) or bytes (hex in the file).
pub struct Rec {
    pub id: String,
    pub kind: String,
    f: [Option<Vec<u8>>; 8],
}

impl Rec {
    pub fn text(&self, c: char) -> Option<String> {
        self.f[usize::from(c as u8 - b'a')]
            .as_ref()
            .map(|b| String::from_utf8(b.clone()).expect("a field of the reference is UTF-8 text"))
    }

    pub fn req_text(&self, c: char) -> String {
        self.text(c)
            .unwrap_or_else(|| panic!("{}: field {c} is null", self.id))
    }

    pub fn num(&self, c: char) -> u64 {
        self.req_text(c)
            .parse()
            .unwrap_or_else(|_| panic!("{}: field {c} is not a number", self.id))
    }

    /// The field as a flag `1` / `0`.
    pub fn flag(&self, c: char) -> bool {
        match self.req_text(c).as_str() {
            "1" => true,
            "0" => false,
            other => panic!("{}: field {c} is not a flag: {other}", self.id),
        }
    }
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex digits"))
        .collect()
}

fn data_path() -> PathBuf {
    [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "myrtana-core",
        "tests",
        "data",
        "proto_240",
        "py_msg_240.json",
    ]
    .iter()
    .collect()
}

/// All the records of the file, checked: the format, the unique ids, the number of records and
/// of each kind.
pub fn read_all() -> Vec<Rec> {
    let path = data_path();
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut out = Vec::new();
    let mut cur: Option<BTreeMap<String, Option<String>>> = None;
    for (n, raw) in text.lines().enumerate() {
        match raw.trim() {
            "[" | "]" => {}
            "{" => {
                assert!(cur.is_none(), "line {}: nested object", n + 1);
                cur = Some(BTreeMap::new());
            }
            "}" | "}," => {
                let m = cur.take().expect("a closing brace without an object");
                assert_eq!(m.len(), FIELDS.len(), "line {}: fields", n + 1);
                out.push(make_rec(&m));
            }
            line => {
                let m = cur.as_mut().expect("a field outside an object");
                let (k, v) = line
                    .split_once("\": ")
                    .unwrap_or_else(|| panic!("line {}: {line}", n + 1));
                let k = k.strip_prefix('"').expect("a quoted key");
                assert!(FIELDS.contains(&k), "line {}: field {k}", n + 1);
                let v = v.strip_suffix(',').unwrap_or(v);
                let v = if v == "null" {
                    None
                } else {
                    let t = v
                        .strip_prefix('"')
                        .and_then(|v| v.strip_suffix('"'))
                        .unwrap_or_else(|| panic!("line {}: not a string", n + 1));
                    let plain = k == "id" || k == "kind";
                    assert!(
                        t.bytes().all(|b| if plain {
                            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
                        } else {
                            b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                        }),
                        "line {}: bad characters",
                        n + 1
                    );
                    Some(t.to_owned())
                };
                assert!(m.insert(k.to_owned(), v).is_none(), "duplicate field {k}");
            }
        }
    }
    assert!(cur.is_none(), "an unterminated object");
    let mut ids = BTreeSet::new();
    for r in &out {
        assert!(ids.insert(r.id.clone()), "duplicate id {}", r.id);
    }
    assert_eq!(out.len(), TOTAL_RECORDS, "records of the reference");
    for (kind, n) in KIND_COUNTS {
        assert_eq!(
            out.iter().filter(|r| r.kind == kind).count(),
            n,
            "records of kind {kind}"
        );
    }
    out
}

fn make_rec(m: &BTreeMap<String, Option<String>>) -> Rec {
    let plain = |k: &str| {
        m[k].clone()
            .unwrap_or_else(|| panic!("{k} is plain text, not null"))
    };
    let mut f: [Option<Vec<u8>>; 8] = Default::default();
    for (i, slot) in f.iter_mut().enumerate() {
        let key = char::from(b'a' + u8::try_from(i).expect("index")).to_string();
        *slot = m[&key].as_deref().map(unhex);
    }
    Rec {
        id: plain("id"),
        kind: plain("kind"),
        f,
    }
}

/// The records of one kind, in the order of the file.
pub fn records(kind: &str) -> Vec<Rec> {
    read_all().into_iter().filter(|r| r.kind == kind).collect()
}

/// The record of `kind` whose field `a` equals `name` (unique).
pub fn case(kind: &str, name: &str) -> Rec {
    let mut found: Vec<Rec> = records(kind)
        .into_iter()
        .filter(|r| r.text('a').as_deref() == Some(name))
        .collect();
    assert_eq!(found.len(), 1, "reference case {kind}/{name}");
    found.remove(0)
}

// ------------------------------------------------------------------------------ crypto helpers

/// The Ed25519 verifier of the tests (the production one is the caller's).
#[derive(Clone, Copy)]
pub struct Verifier;

impl Ed25519Verifier for Verifier {
    fn check_signature(&self, pk: &Ik, message: &[u8], sig: &Sig) -> Result<(), CheckError> {
        ed25519::check_signature(pk, message, sig).map_err(|e| {
            CheckError::Rejected(
                SignatureReason::from_code(e.code()).expect("a wire reason for every code"),
            )
        })
    }
}

/// The signer of the envelopes of the own node.
pub struct SeedSigner(pub [u8; 32]);

impl EnvelopeSigner for SeedSigner {
    fn sign(&mut self, signed: &[u8]) -> Option<Sig> {
        Some(ed25519::sign(&Key32::from_array(self.0), signed))
    }
}

/// A deterministic non-repeating byte source (SplitMix64). Test only, not a CSPRNG.
pub struct Split(pub u64);

impl EpochRandom for Split {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *b = ((z ^ (z >> 31)) >> 24) as u8;
        }
    }
}

/// The seed of a synthetic identity: 32 equal bytes.
pub fn seed_of(b: u8) -> [u8; 32] {
    [b; 32]
}

/// The public IK of a synthetic identity.
pub fn ik_of(b: u8) -> Ik {
    ed25519::public_from_seed(&Key32::from_array(seed_of(b)))
}

pub const SEED_A: u8 = 0x11; // the own node (Alice)
pub const SEED_B: u8 = 0x22; // the contact (Bob)
pub const SEED_C: u8 = 0x33; // an other identity
pub const SEED_X: u8 = 0x44; // an identity that is nobody's addressee

/// The onion address of the synthetic contact (from an onion seed that is not its IK seed).
pub fn bob_onion() -> String {
    derive::onion_address(&ed25519::public_from_seed(&Key32::from_array([0x55; 32])))
}

/// `n` bytes of the packet replaced from `at`.
pub fn splice(data: &[u8], at: usize, with: &[u8]) -> Vec<u8> {
    let mut v = data.to_vec();
    v[at..at + with.len()].copy_from_slice(with);
    v
}

/// The last byte flipped.
pub fn flip_last(data: &[u8]) -> Vec<u8> {
    let mut v = data.to_vec();
    let last = v.last_mut().expect("a non-empty packet");
    *last ^= 1;
    v
}

// ------------------------------------------------------------------------------ the world

static DIR_COUNTER: AtomicU32 = AtomicU32::new(0);

/// A temporary folder removed on drop (declared last in [`World`]: the store closes first).
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new() -> Self {
        let n = DIR_COUNTER.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!("myrtana-proto-t240-{}-{n}", std::process::id()));
        fs::create_dir_all(&p).expect("create the temporary folder");
        Self(p)
    }
}

impl Default for TempDir {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn kek() -> Key32 {
    Key32::from_array([0x42; 32])
}

fn nonces() -> Box<dyn NonceSource> {
    let mut n = 0u64;
    Box::new(move || {
        n += 1;
        let mut out = [0xA5u8; 12];
        out[..8].copy_from_slice(&n.to_be_bytes());
        out
    })
}

/// The pool of Bob: 100 keys with the Key_IDs 1..=100 and public keys of real X25519 keys.
pub fn pool_entries() -> Vec<([u8; 4], [u8; 32])> {
    (1u8..=100)
        .map(|i| {
            let public =
                hpke::public_from_private(&[i; 32]).expect("a public key of a private one");
            (u32::from(i).to_be_bytes(), public)
        })
        .collect()
}

/// The three kinds of the signed errors on a message (0x12, 0x13, 0x14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrKind {
    KeyLost,
    EpochExceeded,
    Expired,
}

impl ErrKind {
    pub const ALL: [ErrKind; 3] = [ErrKind::KeyLost, ErrKind::EpochExceeded, ErrKind::Expired];

    /// The label of the reference (`err_key_lost`, ...).
    pub fn label(self) -> &'static str {
        match self {
            ErrKind::KeyLost => "err_key_lost",
            ErrKind::EpochExceeded => "err_epoch_exceeded",
            ErrKind::Expired => "err_expired",
        }
    }
}

/// The identity that signs a reply and the addressee it names.
#[derive(Clone, Copy)]
pub struct Signing {
    pub seed: u8,
    pub signer: Ik,
    pub addressee: Ik,
}

impl Signing {
    /// Bob signs for the own node: the correct reply.
    pub fn good() -> Self {
        Signing {
            seed: SEED_B,
            signer: ik_of(SEED_B),
            addressee: ik_of(SEED_A),
        }
    }
}

/// One node of a test: the store (both handles), the outgoing state and the contact Bob.
pub struct World {
    pub w: WriteStore,
    pub r: ReadOnlyStore,
    pub out: OutgoingState<SeedSigner, Split>,
    pub rng: Split,
    pub own: Ik,
    pub bob: Ik,
    seq: u8,
    _dir: TempDir,
}

impl World {
    /// The node with Bob in its address book; `pool` — Bob's pool of 100 keys is in the store.
    pub fn new(pool: bool) -> Self {
        let dir = TempDir::new();
        let path = dir.0.join("keys.sqlite");
        __create_keystore_with_kek(&path, &kek(), &[9; SALT_LEN])
            .expect("create the synthetic store");
        let mut w =
            __open_for_write_with_kek(&path, kek(), nonces()).expect("open the store for writing");
        let r = __open_read_only_with_kek(&path, kek()).expect("open the store read-only");
        let (own, bob) = (ik_of(SEED_A), ik_of(SEED_B));
        let onion = bob_onion();
        with_write_transaction(&mut w, |tx| {
            tx.address_book_add(&bob, &onion, "Bob", T0)?;
            if pool {
                tx.alice_store_pool(&bob, &[0x41; 32], &pool_entries(), T0)?;
            }
            Ok(())
        })
        .expect("write the contact and the pool");
        World {
            w,
            r,
            out: OutgoingState::new(own, SeedSigner(seed_of(SEED_A)), Split(240)),
            rng: Split(2400),
            own,
            bob,
            seq: 0xA0,
            _dir: dir,
        }
    }

    fn next_id(&mut self) -> MsgId {
        self.seq = self.seq.wrapping_add(1);
        [self.seq; 16]
    }

    /// `_enqueue_in_node`: the row and the chat row; the code of a blocked queue, or `None`.
    pub fn enqueue(&mut self, text: &[u8], created_ms: i64) -> (MsgId, Option<&'static str>) {
        let mid = self.next_id();
        let mut ev = OutEvents::default();
        let blocked = self
            .out
            .enqueue(
                &mut self.w,
                &self.r,
                &self.bob,
                &mid,
                created_ms,
                text,
                &mut ev,
            )
            .expect("enqueue a message of the synthetic contact");
        (mid, blocked)
    }

    /// `_next_in_node` for Bob at `now`.
    pub fn next(&mut self, now: i64) -> Step {
        let mut ev = OutEvents::default();
        self.out
            .next_step(&mut self.w, &self.r, &self.bob, now, &mut ev)
            .expect("a step of the queue pass")
    }

    /// `_reply_in_node`: the outcome code; the events of the step are returned too.
    pub fn reply_ev(
        &mut self,
        mid: &MsgId,
        reply: Option<&[u8]>,
        now: i64,
    ) -> (&'static str, OutEvents) {
        let mut ev = OutEvents::default();
        let code = self
            .out
            .on_reply(
                &mut self.w,
                &self.r,
                &Verifier,
                &self.bob,
                mid,
                reply,
                now,
                &mut ev,
            )
            .expect("the reply handler");
        (code, ev)
    }

    pub fn reply(&mut self, mid: &MsgId, reply: Option<&[u8]>, now: i64) -> &'static str {
        self.reply_ev(mid, reply, now).0
    }

    /// `_req_reply_in_node`.
    pub fn req_reply(&mut self, reply: Option<&[u8]>, now: i64) -> bool {
        let mut ev = OutEvents::default();
        self.out
            .on_req_reply(
                &mut self.w,
                &self.r,
                &Verifier,
                &self.bob,
                reply,
                now,
                &mut ev,
            )
            .expect("the reply handler of REQ_BUNDLE")
    }

    /// One tick of the timer with a real issuer of the own node.
    pub fn tick(&mut self, now: i64) -> Tick {
        let issuer = BobIssuer::new(self.own, Key32::from_array(seed_of(SEED_A)))
            .expect("the issuer of the own node");
        let mut ev = OutEvents::default();
        self.out
            .tick(
                &mut self.w,
                &self.r,
                now,
                &mut self.rng,
                Some(&issuer),
                &mut ev,
            )
            .expect("a tick of the timer")
    }

    /// The first attempt of a message that the network does not answer: the message is queued,
    /// the envelope sent (`Step::Send`) and `NETWORK_FAILURE` recorded at `T0`. The pair
    /// `(msg_id, envelope)`.
    pub fn queued_unanswered(&mut self, text: &[u8]) -> (MsgId, Vec<u8>) {
        let (mid, blocked) = self.enqueue(text, T0);
        assert_eq!(blocked, None, "a fresh queue is not blocked");
        let Step::Send {
            msg_id, envelope, ..
        } = self.next(T0)
        else {
            panic!("the first pass must send the envelope");
        };
        assert_eq!(msg_id, mid, "the head of the queue is the message");
        assert_eq!(
            self.reply(&mid, None, T0),
            "NETWORK_FAILURE",
            "no reply is a network failure"
        );
        (mid, envelope)
    }

    /// The status of the `outbound_pending` record (`-` — none).
    pub fn status(&self, mid: &MsgId) -> String {
        self.r
            .outbound_get(mid)
            .expect("read the outbound record")
            .map_or_else(|| "-".to_owned(), |r| r.status)
    }

    /// `queue_counts` as `waiting:expired`.
    pub fn counts(&mut self) -> String {
        let (w, e) = queue_counts(&mut self.w, &self.bob).expect("count the queue rows");
        format!("{w}:{e}")
    }

    /// The AVAILABLE and DEPRECATED keys of Bob as `available,deprecated`.
    pub fn pool(&self) -> String {
        let id: String = self.bob.iter().map(|b| format!("{b:02x}")).collect();
        let count = |status: &str| -> i64 {
            self.w
                .__connection()
                .query_row(
                    &format!(
                        "SELECT COUNT(*) FROM alice_pool WHERE contact_id = X'{id}' \
                         AND status = '{status}'"
                    ),
                    [],
                    |r| r.get(0),
                )
                .expect("count the pool rows")
        };
        format!("{},{}", count("AVAILABLE"), count("DEPRECATED"))
    }

    /// The `outbound_pending` status is OPEN.
    pub fn is_open(&self, mid: &MsgId) -> bool {
        self.status(mid) == STATUS_OPEN
    }

    // ---------------------------------------------------------------- the replies of Bob

    /// A valid ACK_BUNDLE (no pool block) for `mid`.
    pub fn ack(&self, mid: &MsgId, who: Signing) -> Vec<u8> {
        let signed = signed_ack_bundle(&who.addressee, &who.signer, mid, 0, 0, &[]);
        let sig = ed25519::sign(&Key32::from_array(seed_of(who.seed)), &signed);
        build_ack_bundle(&who.signer, mid, 0, 0, &[], &sig).expect("assemble ACK_BUNDLE")
    }

    /// A signed error 0x12 / 0x13 / 0x14 on `mid`, the epoch fields from the envelope.
    pub fn err(&self, kind: ErrKind, envelope: &[u8], mid: &MsgId, who: Signing) -> Vec<u8> {
        let env = parse_envelope(envelope).expect("our own envelope parses");
        let r = match kind {
            ErrKind::KeyLost => ErrorRef::KeyLost {
                msg_id: *mid,
                epoch_id: env.epoch_id,
                key_id: env.key_id.unwrap_or(0),
            },
            ErrKind::EpochExceeded => ErrorRef::EpochExceeded {
                msg_id: *mid,
                epoch_id: env.epoch_id,
                msg_index: 51,
            },
            ErrKind::Expired => ErrorRef::Expired { msg_id: *mid },
        };
        sign_error(&r, who)
    }
}

/// A signed error packet for any `ref`.
pub fn sign_error(r: &ErrorRef, who: Signing) -> Vec<u8> {
    let signed = signed_error(r, &who.signer, &who.addressee);
    let sig = ed25519::sign(&Key32::from_array(seed_of(who.seed)), &signed);
    build_error(&who.signer, r, &sig)
}

/// RES_BUNDLE of Bob for `nonce_a` with the pool of 100 keys, flags 0.
pub fn res_bundle(nonce_a: &Nonce, who: Signing) -> Vec<u8> {
    let mut keys: Keys = [0u8; KEYS_LEN];
    for (i, (id, public)) in pool_entries().iter().enumerate() {
        let off = i * 36;
        keys[off..off + 4].copy_from_slice(id);
        keys[off + 4..off + 36].copy_from_slice(public);
    }
    let signed = signed_res_bundle(&who.addressee, &who.signer, nonce_a, 0, &keys);
    let sig = ed25519::sign(&Key32::from_array(seed_of(who.seed)), &signed);
    build_res_bundle(&who.signer, nonce_a, 0, &keys, &sig).expect("assemble RES_BUNDLE")
}

/// The nonce_A of a REQ_BUNDLE packet.
pub fn nonce_of_req(req: &[u8]) -> Nonce {
    parse_req_bundle(req)
        .expect("our own REQ_BUNDLE parses")
        .nonce_a
}

/// The type byte of a reply as the node sees it (`None` — not a known packet).
pub fn type_of(reply: &[u8]) -> Option<u8> {
    peek_type(reply)
}
