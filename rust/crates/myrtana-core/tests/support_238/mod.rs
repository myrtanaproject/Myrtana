//! Shared helpers of the task-238 tests (stage 8, steps 8.1-8.2): the strict reader of the Python
//! reference `tests/data/proto_238/py_core_238.json` (same format and checks as `support_236`),
//! a SHA-256 (the reference stores keys, cards and Safety Numbers only as SHA-256), the synthetic
//! identities of the generator (`gen_core_238.py`), a test `StoreAccess` without Argon2id, a fake
//! network, and a node harness that calls the commands through the real `myrtana_ipc`
//! dispatcher. Synthetic data only.
#![allow(dead_code)] // each test binary uses a subset

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use myrtana_core::commands::{CoreState, TorFactory, TorHandle, TorStartError, dispatcher};
use myrtana_core::node::{NodeStores, StoreAccess};
use myrtana_crypto::Key32;
use myrtana_crypto::aead::NONCE_LEN;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_ipc::{Dispatcher, Json, Map, Peer};
use myrtana_store::__create_keystore_with_kek_and_seeds;
use myrtana_store::StoreError;
use myrtana_store::read::__open_read_only_with_kek;
use myrtana_store::write::{__open_for_write_with_kek, NonceSource};

pub const FIELDS: [&str; 10] = ["id", "kind", "a", "b", "c", "d", "e", "f", "g", "h"];
/// The password of the generator.
pub const PASSWORD: &str = "password-synthetic-238";
/// The password of a failing `open_node` in the generator.
pub const WRONG_PASSWORD: &str = "wrong-password-238";
/// The clock of the generator at the start.
pub const CLOCK_START: i64 = 1_000_000;

// ------------------------------------------------------------------------------ the reference

/// One record of the reference: `a`..`h` are `None` (JSON null) or bytes (hex in the file).
pub struct Rec {
    pub id: String,
    pub kind: String,
    f: [Option<Vec<u8>>; 8],
}

impl Rec {
    fn slot(&self, c: char) -> &Option<Vec<u8>> {
        &self.f[usize::from(c as u8 - b'a')]
    }

    pub fn bytes(&self, c: char) -> Option<&[u8]> {
        self.slot(c).as_deref()
    }

    pub fn text(&self, c: char) -> Option<String> {
        self.bytes(c)
            .map(|b| String::from_utf8(b.to_vec()).expect("UTF-8"))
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

    pub fn flag(&self, c: char) -> bool {
        match self.req_text(c).as_str() {
            "1" => true,
            "0" => false,
            other => panic!("{}: field {c} is not a flag: {other}", self.id),
        }
    }
}

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn data_path(name: &str) -> PathBuf {
    [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "data",
        "proto_238",
        name,
    ]
    .iter()
    .collect()
}

/// All records of the reference of the given kind, in file order.
pub fn records(kind: &str) -> Vec<Rec> {
    let out: Vec<Rec> = read_all().into_iter().filter(|r| r.kind == kind).collect();
    assert!(!out.is_empty(), "no records of kind {kind}");
    out
}

/// The record of the given id.
pub fn record(id: &str) -> Rec {
    read_all()
        .into_iter()
        .find(|r| r.id == id)
        .unwrap_or_else(|| panic!("no record {id}"))
}

/// The record of the given kind whose field `a` equals `case`.
pub fn case(kind: &str, case: &str) -> Rec {
    let mut found: Vec<Rec> = records(kind)
        .into_iter()
        .filter(|r| r.text('a').as_deref() == Some(case))
        .collect();
    assert_eq!(found.len(), 1, "{kind}: case {case}");
    found.remove(0)
}

/// The number of records of the whole file.
pub fn total_records() -> usize {
    read_all().len()
}

fn read_all() -> Vec<Rec> {
    let path = data_path("py_core_238.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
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
                let m = cur.take().expect("stray }");
                assert_eq!(m.len(), FIELDS.len(), "line {}", n + 1);
                out.push(make_rec(m));
            }
            line => {
                let m = cur.as_mut().expect("field outside an object");
                let (k, v) = line
                    .split_once("\": ")
                    .unwrap_or_else(|| panic!("line {}: {line}", n + 1));
                let k = k.strip_prefix('"').expect("quoted key");
                assert!(FIELDS.contains(&k), "line {}: field {k}", n + 1);
                let v = v.strip_suffix(',').unwrap_or(v);
                let v = if v == "null" {
                    None
                } else {
                    let s = v
                        .strip_prefix('"')
                        .and_then(|v| v.strip_suffix('"'))
                        .unwrap_or_else(|| panic!("line {}: not a string", n + 1));
                    let plain = k == "id" || k == "kind";
                    assert!(
                        s.bytes().all(|b| if plain {
                            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
                        } else {
                            b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                        }),
                        "line {}: bad characters",
                        n + 1
                    );
                    Some(s.to_string())
                };
                assert!(m.insert(k.to_string(), v).is_none(), "dup {k}");
            }
        }
    }
    assert!(cur.is_none(), "unterminated object");
    let mut ids = std::collections::BTreeSet::new();
    for r in &out {
        assert!(ids.insert(r.id.clone()), "duplicate id {}", r.id);
    }
    out
}

fn make_rec(m: BTreeMap<String, Option<String>>) -> Rec {
    let plain = |k: &str| m[k].clone().expect("id and kind are plain text");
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

// ------------------------------------------------------------------------------ SHA-256

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// SHA-256 (FIPS 180-4), written here because the crate has no SHA-256 dependency of its own.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 64];
        for (i, c) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [
                t1.wrapping_add(t2),
                v[0],
                v[1],
                v[2],
                v[3].wrapping_add(t1),
                v[4],
                v[5],
                v[6],
            ];
        }
        for (a, b) in h.iter_mut().zip(v) {
            *a = a.wrapping_add(b);
        }
    }
    let mut out = [0u8; 32];
    for (i, x) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Lowercase hex of SHA-256 of the UTF-8 text (the `sha()` of the generator).
pub fn sha_hex(text: &str) -> String {
    hex(&sha256(text.as_bytes()))
}

// ------------------------------------------------------------------------------ identities

/// The synthetic mnemonic of the generator: entropy = bytes 1..16.
pub fn fixed_mnemonic() -> String {
    let entropy: Vec<u8> = (1..=16).collect();
    myrtana_crypto::bip39::entropy_to_mnemonic(&entropy)
        .expect("12 words")
        .to_string()
}

/// A synthetic contact (`synth(i)` of the generator): seeds = SHA-256("synthetic-238-ik-<i>") /
/// SHA-256("synthetic-238-onion-<i>").
pub struct Synth {
    pub onion_pub: [u8; 32],
    pub ik_pub: [u8; 32],
    pub card: String,
}

pub fn synth(i: u32) -> Synth {
    let seed = |tag: &str| Key32::from_array(sha256(format!("synthetic-238-{tag}-{i}").as_bytes()));
    let ik_pub = myrtana_crypto::ed25519::public_from_seed(&seed("ik"));
    let onion_pub = myrtana_crypto::ed25519::public_from_seed(&seed("onion"));
    let card = myrtana_proto::card::encode_card(&onion_pub, &ik_pub).expect("card");
    Synth {
        onion_pub,
        ik_pub,
        card,
    }
}

/// `S[0..7]` of the generator (`synth(1)..synth(7)`).
pub fn synths() -> Vec<Synth> {
    (1..=7).map(synth).collect()
}

pub fn onion_of(s: &Synth) -> String {
    myrtana_proto::card::onion_address_from_pubkey(&s.onion_pub).expect("onion address")
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 Base32 without padding.
pub fn b32(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(B32[((acc >> bits) & 31) as usize]));
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(B32[((acc << (5 - bits)) & 31) as usize]));
    }
    out
}

/// `payload_card` of the generator: a card of the two keys with the right checksum, or with the
/// given one.
pub fn payload_card(onion: &[u8; 32], ik: &[u8; 32], checksum: Option<[u8; 2]>) -> String {
    let cs = checksum.unwrap_or_else(|| myrtana_proto::card::checksum(onion, ik));
    let mut payload = Vec::with_capacity(66);
    payload.extend_from_slice(onion);
    payload.extend_from_slice(ik);
    payload.extend_from_slice(&cs);
    format!("{}{}", myrtana_proto::card::CARD_PREFIX, b32(&payload))
}

/// The `norm()` of the generator for a prepare reply: the token and the Safety Number replaced
/// by their shape.
pub fn norm_prepare(reply: &str) -> String {
    let Some(Json::Obj(m)) = Json::parse(reply) else {
        panic!("reply is not an object");
    };
    let token = m.get("token").and_then(Json::as_str).expect("token");
    let sn = m.get("safety_number").and_then(Json::as_str).expect("sn");
    format!(
        "{{\"ok\":true,\"token\":\"<token:{}>\",\"safety_number\":\"<sha256:{}>\"}}",
        token.len(),
        sha_hex(sn)
    )
}

// ------------------------------------------------------------------------------ stores

/// The KEK of the test store: a fixed function of the password, no Argon2id.
fn test_kek(password: &str) -> Key32 {
    let mut data = b"synthetic-238-kek:".to_vec();
    data.extend_from_slice(password.as_bytes());
    Key32::from_array(sha256(&data))
}

/// A `StoreAccess` without Argon2id: the KEK is SHA-256 of the password, the rest of the open
/// and create paths is the working one (`__open_for_write_with_kek` and friends).
pub struct FastStores;

impl StoreAccess for FastStores {
    fn open(
        &self,
        path: &Path,
        password: &str,
        nonces: Box<dyn NonceSource>,
    ) -> Result<NodeStores, StoreError> {
        let write = __open_for_write_with_kek(path, test_kek(password), nonces)?;
        let read = __open_read_only_with_kek(path, test_kek(password))?;
        Ok(NodeStores { write, read })
    }

    fn create(
        &self,
        path: &Path,
        password: &str,
        ik_seed: &Key32,
        onion_seed: &Key32,
        salt: &[u8; SALT_LEN],
        nonce: &[u8; NONCE_LEN],
    ) -> Result<(), StoreError> {
        __create_keystore_with_kek_and_seeds(
            path,
            &test_kek(password),
            salt,
            ik_seed,
            onion_seed,
            nonce,
        )
    }
}

/// Creates a store without node seeds at `path` for the password (a store of an older layout).
pub fn create_seedless_store(path: &Path, password: &str) {
    myrtana_store::__create_keystore_with_kek(path, &test_kek(password), &[7u8; SALT_LEN])
        .expect("create a store without seeds");
}

// ------------------------------------------------------------------------------ network

/// What the fake network of a node did.
#[derive(Default)]
pub struct TorStats {
    pub starts: AtomicUsize,
    pub stops: AtomicUsize,
}

struct FakeTor {
    stats: Arc<TorStats>,
    fail: bool,
}

struct FakeHandle {
    stats: Arc<TorStats>,
}

impl TorHandle for FakeHandle {
    fn stop(&mut self) {
        self.stats.stops.fetch_add(1, Ordering::SeqCst);
    }
}

impl TorFactory for FakeTor {
    fn start(&self, _onion_seed: &Key32) -> Result<Box<dyn TorHandle>, TorStartError> {
        self.stats.starts.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err(TorStartError)
        } else {
            Ok(Box::new(FakeHandle {
                stats: Arc::clone(&self.stats),
            }))
        }
    }
}

/// A deterministic non-repeating byte source (SplitMix64). Test only, not a CSPRNG.
pub fn test_rng(seed: u64) -> Box<dyn myrtana_proto::epoch_send::EpochRandom + Send> {
    let mut state = seed;
    Box::new(move |buf: &mut [u8]| {
        for b in buf.iter_mut() {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *b = ((z ^ (z >> 31)) >> 24) as u8;
        }
    })
}

// ------------------------------------------------------------------------------ the node harness

static DIR_COUNTER: AtomicU32 = AtomicU32::new(0);

/// A temporary folder of the test, removed on drop (declared last in [`Node`]: the store is
/// closed before the files go).
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "myrt238-{}-{}",
            std::process::id(),
            DIR_COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&p).expect("create the temporary folder");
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
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The window peer.
pub fn window() -> Peer {
    Peer {
        role: Some("window".to_owned()),
        ..Peer::default()
    }
}

/// The peers of the role records: `core`, `other`, `empty` (role ""), `bare` (no role, no SID),
/// `none` (no peer at all).
pub fn peer_of_label(label: &str) -> Option<Peer> {
    let with_role = |r: &str| {
        Some(Peer {
            role: Some(r.to_owned()),
            ..Peer::default()
        })
    };
    match label {
        "core" => with_role("core"),
        "other" => with_role("other"),
        "empty" => with_role(""),
        "bare" => Some(Peer::default()),
        "none" => None,
        other => panic!("unknown peer label {other}"),
    }
}

pub fn s(text: &str) -> Json {
    Json::Str(text.to_owned())
}

/// `code(rep)` of the generator: `"ok"` or the code of the reply.
pub fn code_of(reply: &str) -> String {
    let Some(Json::Obj(m)) = Json::parse(reply) else {
        panic!("reply is not an object: {reply}");
    };
    match m.get("ok") {
        Some(Json::Bool(true)) => "ok".to_owned(),
        Some(Json::Bool(false)) => m
            .get("code")
            .and_then(Json::as_str)
            .expect("code of a refusal")
            .to_owned(),
        _ => panic!("no ok flag: {reply}"),
    }
}

pub fn obj(reply: &str) -> Map {
    match Json::parse(reply) {
        Some(Json::Obj(m)) => m,
        _ => panic!("reply is not an object: {reply}"),
    }
}

/// The sorted keys of an object, joined by commas (the `",".join(sorted(d))` of the generator).
pub fn sorted_keys(m: &Map) -> String {
    let mut k: Vec<&str> = m.keys().collect();
    k.sort_unstable();
    k.join(",")
}

/// One node of a test: the core state with the fake network, its dispatcher, the store path in
/// its own folder and a settable clock.
pub struct Node {
    pub state: Arc<CoreState>,
    disp: Dispatcher,
    pub path: PathBuf,
    pub now: Arc<AtomicI64>,
    pub tor: Arc<TorStats>,
    _dir: TempDir,
}

impl Node {
    /// The usual node: [`FastStores`], a network that starts.
    pub fn new() -> Self {
        Self::build(Arc::new(FastStores), false, TempDir::new(), "n.db")
    }

    /// A node whose network refuses to start.
    pub fn tor_fails() -> Self {
        Self::build(Arc::new(FastStores), true, TempDir::new(), "n.db")
    }

    /// A node with the working Argon2id store access (slow in a debug build).
    pub fn with_argon2id() -> Self {
        Self::build(
            Arc::new(myrtana_core::node::PasswordStores),
            false,
            TempDir::new(),
            "n.db",
        )
    }

    /// A second state on the folder of `other` (the same store file), with its own network.
    pub fn sibling(other: &Node, tor_fails: bool) -> Self {
        let mut n = Self::build(Arc::new(FastStores), tor_fails, TempDir::new(), "n.db");
        n.path = other.path.clone();
        n.state.set_store_path(Some(n.path.clone()));
        n
    }

    fn build(access: Arc<dyn StoreAccess>, fail: bool, dir: TempDir, name: &str) -> Self {
        let tor = Arc::new(TorStats::default());
        let factory = FakeTor {
            stats: Arc::clone(&tor),
            fail,
        };
        let seed = u64::from(DIR_COUNTER.fetch_add(1, Ordering::SeqCst)) + 1;
        let state = Arc::new(CoreState::with_stores(
            access,
            Box::new(factory),
            test_rng(seed),
        ));
        let path = dir.0.join(name);
        state.set_store_path(Some(path.clone()));
        let now = Arc::new(AtomicI64::new(CLOCK_START));
        let clock = Arc::clone(&now);
        state.set_clock(move || clock.load(Ordering::SeqCst));
        let disp = dispatcher(Arc::clone(&state));
        Self {
            state,
            disp,
            path,
            now,
            tor,
            _dir: dir,
        }
    }

    pub fn advance(&self, ms: i64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }

    pub fn clock(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }

    pub fn is_open(&self) -> bool {
        self.state.node().is_open()
    }

    pub fn file_exists(&self) -> bool {
        self.path.exists()
    }

    /// The request through the dispatcher with the given peer; the reply text as sent.
    pub fn call_as(&self, peer: Option<&Peer>, cmd: &str, args: &[(&str, Json)]) -> String {
        let mut m = Map::new();
        for (k, v) in args {
            m.insert(*k, v.clone());
        }
        m.insert("cmd", Json::Str(cmd.to_owned()));
        let data = Json::Obj(m).write().into_bytes();
        String::from_utf8(self.disp.handle(&data, peer)).expect("reply is UTF-8")
    }

    /// The request from the window.
    pub fn call(&self, cmd: &str, args: &[(&str, Json)]) -> String {
        self.call_as(Some(&window()), cmd, args)
    }

    /// `restore_node` with the fixed mnemonic and [`PASSWORD`]; the reply must be ok.
    pub fn restore_fixed(&self) {
        let rep = self.call(
            "restore_node",
            &[
                ("password", s(PASSWORD)),
                ("mnemonic", s(&fixed_mnemonic())),
            ],
        );
        assert_eq!(rep, r#"{"ok":true}"#, "restore_node of the fixed mnemonic");
    }

    /// A node restored from the fixed mnemonic and open.
    pub fn restored() -> Self {
        let n = Self::new();
        n.restore_fixed();
        n
    }

    pub fn own_card(&self) -> String {
        let rep = self.call("own_card", &[]);
        obj(&rep)
            .get("card")
            .and_then(Json::as_str)
            .unwrap_or_else(|| panic!("own_card: {rep}"))
            .to_owned()
    }

    pub fn prepare(&self, card: &str) -> String {
        self.call("card_import_prepare", &[("card", s(card))])
    }

    /// The token of a successful `card_import_prepare`.
    pub fn prepare_token(&self, card: &str) -> String {
        let rep = self.prepare(card);
        assert_eq!(code_of(&rep), "ok", "prepare: {rep}");
        obj(&rep)
            .get("token")
            .and_then(Json::as_str)
            .expect("token")
            .to_owned()
    }

    pub fn confirm(&self, token: &str, name: &str) -> String {
        self.call(
            "card_import_confirm",
            &[("token", s(token)), ("display_name", s(name))],
        )
    }

    /// The rows of `contacts_list`: `(ik hex, name, added_at_ms)`.
    pub fn contacts(&self) -> Vec<(String, String, i64)> {
        let rep = self.call("contacts_list", &[]);
        let m = obj(&rep);
        let Some(Json::Arr(list)) = m.get("contacts") else {
            panic!("contacts_list: {rep}");
        };
        list.iter()
            .map(|c| {
                let Json::Obj(c) = c else {
                    panic!("contact is not an object")
                };
                let Some(Json::Int(at)) = c.get("added_at_ms") else {
                    panic!("added_at_ms")
                };
                (
                    c.get("ik").and_then(Json::as_str).expect("ik").to_owned(),
                    c.get("name")
                        .and_then(Json::as_str)
                        .expect("name")
                        .to_owned(),
                    *at,
                )
            })
            .collect()
    }
}

impl Default for Node {
    fn default() -> Self {
        Self::new()
    }
}

/// The replay of the generator's card scenario up to the four contacts of `contacts_000`:
/// contact 1 at `TOKEN_TTL_MS - 1` after the start (clock 1 599 999), contact 2 at 2 200 009
/// (two tokens, the second is refused), contacts 3 and 4 with an empty name at 2 201 009 and
/// 2 202 009.
pub fn import_four_contacts(n: &Node) {
    let ttl = myrtana_core::imports::TOKEN_TTL_MS;
    let sy = synths();
    let t = n.prepare_token(&sy[0].card);
    n.advance(ttl - 1);
    assert_eq!(code_of(&n.confirm(&t, "Contact One")), "ok");
    n.advance(10);
    let late = n.prepare_token(&sy[1].card);
    n.advance(ttl);
    assert_eq!(code_of(&n.confirm(&late, "Late")), "TOKEN_EXPIRED");
    let t1 = n.prepare_token(&sy[1].card);
    let t2 = n.prepare_token(&sy[1].card);
    assert_eq!(code_of(&n.confirm(&t1, "Contact Two")), "ok");
    assert_eq!(code_of(&n.confirm(&t2, "Contact Two")), "CONTACT_EXISTS");
    n.advance(1000);
    let t3 = n.prepare_token(&sy[2].card);
    assert_eq!(code_of(&n.confirm(&t3, "")), "ok");
    n.advance(1000);
    let t4 = n.prepare_token(&sy[3].card);
    assert_eq!(code_of(&n.confirm(&t4, "  \t ")), "ok");
}

/// A structurally valid RES_CONTACT (the right length, header and key count; zero keys and
/// signature) from `ik_b` with the given `nonce_a`. The queue parses the packet but does not
/// verify the signature.
pub fn res_contact(ik_b: &[u8; 32], nonce_a: &[u8; 32], sig_byte: u8) -> Vec<u8> {
    let keys = [0u8; myrtana_wire::KEYS_LEN];
    let sig = [sig_byte; myrtana_wire::SIG_LEN];
    myrtana_wire::build_res_contact(ik_b, nonce_a, &keys, &sig)
}

/// Locks a mutex ignoring poison (helper for the tests that share a log).
pub fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
