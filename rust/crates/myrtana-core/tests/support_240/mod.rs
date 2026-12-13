//! Shared helpers of the task-240 tests of `myrtana-core` (step 8.3, the messages of the node):
//! the strict reader of the Python reference `tests/data/proto_240/py_msg_240.json` (the same
//! format and checks as `support_239`, other path and 113 records), a fake network whose
//! processes can "die" and whose start can be held, a fake packet sender, and a node harness
//! that opens a node through the real `myrtana_ipc` dispatcher with one contact (Bob) and a pool
//! of 100 keys. Synthetic data only.
//!
//! The test binary must declare `mod support_238;` and `mod support_240;` (this module reuses
//! the store access without Argon2id, the temporary folder and the random source of 238).
#![allow(dead_code)] // each test binary uses a subset

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use myrtana_core::commands::{
    CoreState, SocksHandle, TorFactory, TorHandle, TorStartError, dispatcher,
};
use myrtana_core::net::PacketSender;
use myrtana_core::node::{NodeStores, StoreAccess};
use myrtana_crypto::{Key32, derive, ed25519, hpke};
use myrtana_ipc::{Dispatcher, Json, Map};
use myrtana_store::write::with_write_transaction;

use super::support_238::{FastStores, TempDir, code_of, s, test_rng, window};

pub const FIELDS: [&str; 10] = ["id", "kind", "a", "b", "c", "d", "e", "f", "g", "h"];
pub const KIND_COUNTS: [(&str, usize); 5] = [
    ("recv", 54),
    ("queue", 39),
    ("tor_alive", 15),
    ("lock", 2),
    ("seed", 3),
];
pub const TOTAL_RECORDS: usize = 113;
/// The password of the harness.
pub const PASSWORD: &str = "password-synthetic-240";
/// The clock of the harness at the start, ms.
pub const T0: i64 = 1_800_000_000_000;

/// The IK seed of the node: 32 bytes of 0x11; the onion seed: 32 bytes of 0x66.
pub const IK_SEED: [u8; 32] = [0x11; 32];
pub const ONION_SEED: [u8; 32] = [0x66; 32];

/// The public IK of a synthetic identity of 32 equal bytes.
pub fn ik_of(b: u8) -> [u8; 32] {
    ed25519::public_from_seed(&Key32::from_array([b; 32]))
}

/// The onion address of a synthetic onion seed of 32 equal bytes.
pub fn onion_of(b: u8) -> String {
    derive::onion_address(&ed25519::public_from_seed(&Key32::from_array([b; 32])))
}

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
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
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

// ------------------------------------------------------------------------------ the gate

#[derive(Default)]
struct GateState {
    armed: bool,
    entered: bool,
    released: bool,
}

/// A point of the fake network where the start can be held: the fake stops there (after
/// `arm`) until the test calls `release` (at most 20 s, as the reference).
#[derive(Default)]
pub struct Gate {
    st: Mutex<GateState>,
    cv: Condvar,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Gate {
    pub fn arm(&self) {
        lock(&self.st).armed = true;
    }

    /// Called by the fake: held here when armed.
    pub fn pass(&self) {
        let mut g = lock(&self.st);
        if !g.armed {
            return;
        }
        g.entered = true;
        self.cv.notify_all();
        let deadline = Instant::now() + Duration::from_secs(20);
        while !g.released {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            g = match self.cv.wait_timeout(g, left) {
                Ok((g, _)) => g,
                Err(p) => p.into_inner().0,
            };
        }
    }

    /// The fake is held at the gate (within `timeout`).
    pub fn wait_entered(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut g = lock(&self.st);
        while !g.entered {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            g = match self.cv.wait_timeout(g, left) {
                Ok((g, _)) => g,
                Err(p) => p.into_inner().0,
            };
        }
        true
    }

    pub fn release(&self) {
        lock(&self.st).released = true;
        self.cv.notify_all();
    }
}

// ------------------------------------------------------------------------------ the fake network

/// What the fake network does and what it saw; shared with the test.
pub struct Shared {
    /// The node's tor "process" has not exited.
    pub tor_alive: AtomicBool,
    /// The second tor "process" has not exited.
    pub socks_alive: AtomicBool,
    pub socks_fail: AtomicBool,
    pub publish_fail: AtomicBool,
    pub tor_starts: AtomicUsize,
    pub tor_stops: AtomicUsize,
    pub socks_starts: AtomicUsize,
    pub socks_stops: AtomicUsize,
    pub publishes: AtomicUsize,
    /// Held inside `TorFactory::start` (the node's Tor start).
    pub start_gate: Gate,
    /// Held inside `TorHandle::publish`.
    pub publish_gate: Gate,
}

impl Default for Shared {
    fn default() -> Self {
        Shared {
            tor_alive: AtomicBool::new(true),
            socks_alive: AtomicBool::new(true),
            socks_fail: AtomicBool::new(false),
            publish_fail: AtomicBool::new(false),
            tor_starts: AtomicUsize::new(0),
            tor_stops: AtomicUsize::new(0),
            socks_starts: AtomicUsize::new(0),
            socks_stops: AtomicUsize::new(0),
            publishes: AtomicUsize::new(0),
            start_gate: Gate::default(),
            publish_gate: Gate::default(),
        }
    }
}

impl Shared {
    pub fn n(c: &AtomicUsize) -> usize {
        c.load(Ordering::SeqCst)
    }
}

struct FakeFactory {
    shared: Arc<Shared>,
    /// `TorFactory::start` refuses.
    tor_fail: bool,
}

struct FakeTor(Arc<Shared>);

struct FakeSocks {
    shared: Arc<Shared>,
    port: u16,
}

impl TorFactory for FakeFactory {
    fn start(&self, _onion_seed: &Key32) -> Result<Box<dyn TorHandle>, TorStartError> {
        let sh = &self.shared;
        sh.tor_starts.fetch_add(1, Ordering::SeqCst);
        sh.start_gate.pass();
        if self.tor_fail {
            return Err(TorStartError);
        }
        sh.tor_alive.store(true, Ordering::SeqCst);
        Ok(Box::new(FakeTor(Arc::clone(sh))))
    }

    fn start_socks(&self) -> Option<Result<Box<dyn SocksHandle>, TorStartError>> {
        let sh = &self.shared;
        let n = sh.socks_starts.fetch_add(1, Ordering::SeqCst);
        if sh.socks_fail.load(Ordering::SeqCst) {
            return Some(Err(TorStartError));
        }
        sh.socks_alive.store(true, Ordering::SeqCst);
        let port = 42000 + u16::try_from(n).expect("few socks");
        Some(Ok(Box::new(FakeSocks {
            shared: Arc::clone(sh),
            port,
        })))
    }
}

impl TorHandle for FakeTor {
    fn stop(&mut self) {
        self.0.tor_stops.fetch_add(1, Ordering::SeqCst);
    }

    fn publish(&mut self, _target_port: u16) -> Result<(), TorStartError> {
        self.0.publishes.fetch_add(1, Ordering::SeqCst);
        self.0.publish_gate.pass();
        if self.0.publish_fail.load(Ordering::SeqCst) {
            Err(TorStartError)
        } else {
            Ok(())
        }
    }

    fn is_alive(&mut self) -> bool {
        self.0.tor_alive.load(Ordering::SeqCst)
    }
}

impl SocksHandle for FakeSocks {
    fn port(&self) -> Option<u16> {
        Some(self.port)
    }

    fn is_alive(&mut self) -> bool {
        self.shared.socks_alive.load(Ordering::SeqCst)
    }

    fn stop(&mut self) {
        self.shared.socks_stops.fetch_add(1, Ordering::SeqCst);
    }
}

/// The answer of the fake peer to a packet (`None`: no answer).
type ReplyFn = Box<dyn Fn(&[u8]) -> Option<Vec<u8>> + Send>;

/// The fake sender: records `(onion, packet)` of every attempt, answers with `reply`.
#[derive(Default)]
pub struct FakeSender {
    pub sent: Mutex<Vec<(String, Vec<u8>)>>,
    reply: Mutex<Option<ReplyFn>>,
}

impl FakeSender {
    pub fn answer_with(&self, f: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static) {
        *lock(&self.reply) = Some(Box::new(f));
    }

    pub fn count(&self) -> usize {
        lock(&self.sent).len()
    }

    pub fn packets(&self) -> Vec<Vec<u8>> {
        lock(&self.sent).iter().map(|(_, p)| p.clone()).collect()
    }
}

impl PacketSender for FakeSender {
    fn send(&self, _socks_port: Option<u16>, onion: &str, packet: &[u8]) -> Option<Vec<u8>> {
        lock(&self.sent).push((onion.to_owned(), packet.to_vec()));
        lock(&self.reply).as_ref().and_then(|f| f(packet))
    }
}

/// Is something listening on the local port?
pub fn listener_up(port: u16) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok()
}

// ------------------------------------------------------------------------------ the harness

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

/// One node of a test: the core state over the fake network, its dispatcher, its store in its
/// own folder, a settable clock, the fake sender.
pub struct Harness {
    pub state: Arc<CoreState>,
    pub disp: Arc<Dispatcher>,
    pub path: PathBuf,
    pub now: Arc<AtomicI64>,
    pub shared: Arc<Shared>,
    pub sender: Arc<FakeSender>,
    pub bob: [u8; 32],
    _dir: TempDir,
}

impl Harness {
    /// The node with the node seeds, a network that starts, a sender that answers nothing.
    pub fn new() -> Self {
        Self::build(false, false, 240)
    }

    /// A network that refuses to start.
    pub fn tor_fails() -> Self {
        Self::build(true, false, 241)
    }

    /// A store without node seeds.
    pub fn seedless() -> Self {
        Self::build(false, true, 242)
    }

    fn build(tor_fail: bool, seedless: bool, rng: u64) -> Self {
        let shared = Arc::new(Shared::default());
        let factory = FakeFactory {
            shared: Arc::clone(&shared),
            tor_fail,
        };
        Self::build_with(Box::new(factory), shared, seedless, rng)
    }

    /// A node over the given network (`shared` is what the test sees of the default fake).
    pub fn with_factory(factory: Box<dyn TorFactory>) -> Self {
        Self::build_with(factory, Arc::new(Shared::default()), false, 243)
    }

    fn build_with(
        factory: Box<dyn TorFactory>,
        shared: Arc<Shared>,
        seedless: bool,
        rng: u64,
    ) -> Self {
        let dir = TempDir::new();
        let path = dir.0.join("n.db");
        if seedless {
            super::support_238::create_seedless_store(&path, PASSWORD);
        } else {
            FastStores
                .create(
                    &path,
                    PASSWORD,
                    &Key32::from_array(IK_SEED),
                    &Key32::from_array(ONION_SEED),
                    &[5u8; 16],
                    &[6u8; myrtana_crypto::aead::NONCE_LEN],
                )
                .expect("create the store with node seeds");
        }
        let state = Arc::new(CoreState::with_stores(
            Arc::new(FastStores),
            factory,
            test_rng(rng),
        ));
        state.set_store_path(Some(path.clone()));
        state.journal().set_sink(None);
        let now = Arc::new(AtomicI64::new(T0));
        let clock = Arc::clone(&now);
        state.set_clock(move || clock.load(Ordering::SeqCst));
        let sender = Arc::new(FakeSender::default());
        state.set_sender(Arc::clone(&sender) as Arc<dyn PacketSender>);
        state.set_send_wait(Duration::from_secs(10));
        let disp = Arc::new(dispatcher(Arc::clone(&state)));
        Self {
            state,
            disp,
            path,
            now,
            shared,
            sender,
            bob: ik_of(0x22),
            _dir: dir,
        }
    }

    pub fn set_time(&self, ms: i64) {
        self.now.store(ms, Ordering::SeqCst);
    }

    pub fn advance(&self, ms: i64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }

    /// The request from the window; the reply text as sent.
    pub fn call(&self, cmd: &str, args: &[(&str, Json)]) -> String {
        call_on(&self.disp, cmd, args)
    }

    pub fn open(&self) -> String {
        self.call("open_node", &[("password", s(PASSWORD))])
    }

    pub fn open_ok(&self) {
        let rep = self.open();
        assert_eq!(rep, r#"{"ok":true}"#, "open_node");
    }

    pub fn close(&self) -> String {
        self.call("close_node", &[])
    }

    /// Bob in the address book of the node and his pool of 100 keys in the store.
    pub fn add_bob(&self) {
        let (bob, onion) = (self.bob, onion_of(0x55));
        self.state
            .node()
            .run(move |st: &mut NodeStores| {
                with_write_transaction(&mut st.write, |tx| {
                    tx.address_book_add(&bob, &onion, "Bob", T0)?;
                    tx.alice_store_pool(&bob, &[0x41; 32], &pool_entries(), T0)
                })
            })
            .expect("the node thread is there")
            .expect("write the contact and the pool");
    }

    /// `queued:expired` rows of Bob and the delivery counter, as `queued:expired:delivered`.
    pub fn delivery(&self) -> String {
        let d = self.state.delivery(&self.bob).expect("delivery counts");
        format!("{}:{}:{}", d.queued, d.expired, d.delivered)
    }
}

impl Default for Harness {
    fn default() -> Self {
        Self::new()
    }
}

/// The request through a dispatcher as the window; the reply text as sent.
pub fn call_on(disp: &Dispatcher, cmd: &str, args: &[(&str, Json)]) -> String {
    let mut m = Map::new();
    for (k, v) in args {
        m.insert(*k, v.clone());
    }
    m.insert("cmd", Json::Str(cmd.to_owned()));
    let data = Json::Obj(m).write().into_bytes();
    String::from_utf8(disp.handle(&data, Some(&window()))).expect("reply is UTF-8")
}

/// `code(rep)` of the generator.
pub fn code(reply: &str) -> String {
    code_of(reply)
}
