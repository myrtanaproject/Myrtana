//! Shared helpers of the task-239 tests (stage 8, network assembly of the open node): the strict
//! reader of the Python reference `tests/data/proto_239/py_node_239.json` (the same format and
//! checks as `support_238`, other path), a fake network that records what the core starts and
//! stops (and probes the real listener of the core by a TCP connect), and a node harness that
//! calls the commands through the real `myrtana_ipc` dispatcher. Synthetic data only.
//!
//! The test binary must declare both `mod support_238;` and `mod support_239;` (this module
//! reuses the store access without Argon2id, the temporary folder and the random source of 238).
#![allow(dead_code)] // each test binary uses a subset

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use myrtana_core::commands::{
    CoreState, SocksHandle, TorFactory, TorHandle, TorStartError, dispatcher,
};
use myrtana_core::node::StoreAccess;
use myrtana_crypto::Key32;
use myrtana_ipc::{Dispatcher, Json, Map};

use super::support_238::{FastStores, TempDir, code_of, s, sha_hex, test_rng, unhex, window};

pub const FIELDS: [&str; 10] = ["id", "kind", "a", "b", "c", "d", "e", "f", "g", "h"];
/// The password of the generator.
pub const PASSWORD: &str = "password-synthetic-239";
/// The wrong password of the generator.
pub const WRONG: &str = "wrong-synthetic-239-xx";
/// The clock of the generator at the start.
pub const T0: i64 = 1_800_000_000_000;

/// The IK seed of the generator: bytes 0..32.
pub fn ik_seed() -> [u8; 32] {
    std::array::from_fn(|i| u8::try_from(i).expect("index"))
}

/// The onion seed of the generator: bytes 32..64.
pub fn onion_seed() -> [u8; 32] {
    std::array::from_fn(|i| u8::try_from(i + 32).expect("index"))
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
            .map(|b| String::from_utf8(b.clone()).expect("UTF-8"))
    }

    pub fn req_text(&self, c: char) -> String {
        self.text(c)
            .unwrap_or_else(|| panic!("{}: field {c} is null", self.id))
    }

    pub fn num(&self, c: char) -> usize {
        self.req_text(c)
            .parse()
            .unwrap_or_else(|_| panic!("{}: field {c} is not a number", self.id))
    }

    /// The flags `node_open,tor,listener,socks,outgoing,link`: the first five (the link is not
    /// visible from outside).
    pub fn flags5(&self, c: char) -> String {
        let t = self.req_text(c);
        let parts: Vec<&str> = t.split(',').collect();
        assert_eq!(parts.len(), 6, "{}: flags {t}", self.id);
        parts[..5].join(",")
    }

    /// The network events of the field `c` reduced to what the fake network can see (see
    /// [`NET_LABELS`]); `-` and empty give nothing.
    pub fn net_events(&self, c: char) -> Vec<String> {
        match self.text(c) {
            None => Vec::new(),
            Some(t) if t == "-" => Vec::new(),
            Some(t) => t
                .split(',')
                .filter(|l| NET_LABELS.contains(l))
                .map(str::to_owned)
                .collect(),
        }
    }
}

/// The labels of the reference that the fake network observes: the starts of both Tor processes,
/// the listener (a real one: probed by a TCP connect), the publication, the stops.
pub const NET_LABELS: [&str; 7] = [
    "tor.start",
    "socks.start",
    "listener.start",
    "listener.publish",
    "socks.stop",
    "listener.stop",
    "tor.stop",
];

fn data_path() -> PathBuf {
    [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "data",
        "proto_239",
        "py_node_239.json",
    ]
    .iter()
    .collect()
}

/// The record whose field `a` equals `name` (unique in the file).
pub fn case(name: &str) -> Rec {
    let mut found: Vec<Rec> = read_all()
        .into_iter()
        .filter(|r| r.text('a').as_deref() == Some(name))
        .collect();
    assert_eq!(found.len(), 1, "reference case {name}");
    found.remove(0)
}

/// The number of records of each kind: `(open, close, reopen, addr)`.
pub fn kind_counts() -> (usize, usize, usize, usize) {
    let all = read_all();
    let n = |k: &str| all.iter().filter(|r| r.kind == k).count();
    (n("open"), n("close"), n("reopen"), n("addr"))
}

fn read_all() -> Vec<Rec> {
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
                let m = cur.take().expect("stray }");
                assert_eq!(m.len(), FIELDS.len(), "line {}", n + 1);
                out.push(make_rec(&m));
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
                    Some(t.to_string())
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
    assert_eq!(out.len(), 50, "records of the reference");
    out
}

fn make_rec(m: &BTreeMap<String, Option<String>>) -> Rec {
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

// ------------------------------------------------------------------------------ the fake network

/// What the fake network does at the next start.
#[derive(Default)]
pub struct Plan {
    /// `TorFactory::start` refuses.
    pub tor_fail: AtomicBool,
    /// `TorFactory::start_socks` refuses.
    pub socks_fail: AtomicBool,
    /// The next this many publications are refused.
    pub publish_fail: AtomicU32,
}

/// The record of the fake network, shared with the test.
#[derive(Default)]
pub struct Shared {
    pub plan: Plan,
    log: Mutex<Vec<String>>,
    /// The onion seeds the factory was given.
    pub seeds: Mutex<Vec<[u8; 32]>>,
    /// The ports of the listener given to `publish`, and whether the stop is not yet logged.
    ports: Mutex<Vec<(u16, bool)>>,
    pub tor_starts: AtomicUsize,
    pub tor_stops: AtomicUsize,
    pub tor_publishes: AtomicUsize,
    pub socks_starts: AtomicUsize,
    pub socks_made: AtomicUsize,
    pub socks_stops: AtomicUsize,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Is something listening on the local port (a TCP connect is accepted)?
pub fn listener_up(port: u16) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok()
}

impl Shared {
    fn push(&self, label: &str) {
        lock(&self.log).push(label.to_owned());
    }

    /// The listener has no event of its own in the fake: a published port that no longer accepts
    /// connections gets `listener.stop` in the log, at the point where it was first noticed.
    fn reconcile(&self) {
        let mut ports = lock(&self.ports);
        for (port, live) in ports.iter_mut() {
            if *live && !listener_up(*port) {
                *live = false;
                self.push("listener.stop");
            }
        }
    }

    /// The events since the last call (after the last reconcile), oldest first.
    pub fn take_log(&self) -> Vec<String> {
        self.reconcile();
        std::mem::take(&mut *lock(&self.log))
    }

    /// The last published port, `None` if never.
    pub fn last_port(&self) -> Option<u16> {
        lock(&self.ports).last().map(|(p, _)| *p)
    }

    pub fn seeds(&self) -> Vec<[u8; 32]> {
        lock(&self.seeds).clone()
    }

    pub fn count(c: &AtomicUsize) -> usize {
        c.load(Ordering::SeqCst)
    }
}

struct FakeFactory {
    shared: Arc<Shared>,
}

struct FakeTor {
    shared: Arc<Shared>,
}

struct FakeSocks {
    shared: Arc<Shared>,
    port: u16,
}

impl TorFactory for FakeFactory {
    fn start(&self, onion_seed: &Key32) -> Result<Box<dyn TorHandle>, TorStartError> {
        let sh = &self.shared;
        sh.push("tor.start");
        sh.tor_starts.fetch_add(1, Ordering::SeqCst);
        lock(&sh.seeds).push(*onion_seed.expose_secret());
        if sh.plan.tor_fail.load(Ordering::SeqCst) {
            return Err(TorStartError);
        }
        Ok(Box::new(FakeTor {
            shared: Arc::clone(sh),
        }))
    }

    fn start_socks(&self) -> Option<Result<Box<dyn SocksHandle>, TorStartError>> {
        let sh = &self.shared;
        sh.push("socks.start");
        sh.socks_starts.fetch_add(1, Ordering::SeqCst);
        if sh.plan.socks_fail.load(Ordering::SeqCst) {
            return Some(Err(TorStartError));
        }
        let n = sh.socks_made.fetch_add(1, Ordering::SeqCst);
        let port = 41000 + u16::try_from(n).expect("few socks");
        Some(Ok(Box::new(FakeSocks {
            shared: Arc::clone(sh),
            port,
        })))
    }
}

impl TorHandle for FakeTor {
    fn stop(&mut self) {
        self.shared.reconcile();
        self.shared.push("tor.stop");
        self.shared.tor_stops.fetch_add(1, Ordering::SeqCst);
    }

    fn publish(&mut self, target_port: u16) -> Result<(), TorStartError> {
        let sh = &self.shared;
        sh.reconcile();
        // the listener must accept connections before the publication
        sh.push(if listener_up(target_port) {
            "listener.start"
        } else {
            "listener.NOT_LISTENING"
        });
        lock(&sh.ports).push((target_port, true));
        sh.push("listener.publish");
        sh.tor_publishes.fetch_add(1, Ordering::SeqCst);
        let left = sh.plan.publish_fail.load(Ordering::SeqCst);
        if left > 0 {
            sh.plan.publish_fail.store(left - 1, Ordering::SeqCst);
            return Err(TorStartError);
        }
        Ok(())
    }
}

impl SocksHandle for FakeSocks {
    fn port(&self) -> Option<u16> {
        Some(self.port)
    }

    fn stop(&mut self) {
        self.shared.reconcile();
        self.shared.push("socks.stop");
        self.shared.socks_stops.fetch_add(1, Ordering::SeqCst);
    }
}

// ------------------------------------------------------------------------------ the node harness

/// How the store of the node is prepared.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Store {
    /// A store with the node seeds of the generator.
    Seeded,
    /// A store without node seeds.
    Seedless,
    /// No file.
    Missing,
}

/// One node of a test: the core state over the fake network, its dispatcher, the store in its own
/// folder, the clock settable.
pub struct Net {
    pub state: Arc<CoreState>,
    disp: Dispatcher,
    pub path: PathBuf,
    pub now: Arc<AtomicI64>,
    pub shared: Arc<Shared>,
    pub dir: TempDir,
}

impl Net {
    pub fn new() -> Self {
        Self::with_store(Store::Seeded)
    }

    pub fn with_store(store: Store) -> Self {
        let dir = TempDir::new();
        let path = dir.0.join("n.db");
        match store {
            Store::Seeded => {
                let access = FastStores;
                access
                    .create(
                        &path,
                        PASSWORD,
                        &Key32::from_array(ik_seed()),
                        &Key32::from_array(onion_seed()),
                        &std::array::from_fn(|i| u8::try_from(i).expect("index")),
                        &[9u8; myrtana_crypto::aead::NONCE_LEN],
                    )
                    .expect("create the store with node seeds");
            }
            Store::Seedless => super::support_238::create_seedless_store(&path, PASSWORD),
            Store::Missing => {}
        }
        let shared = Arc::new(Shared::default());
        let factory = FakeFactory {
            shared: Arc::clone(&shared),
        };
        let state = Arc::new(CoreState::with_stores(
            Arc::new(FastStores),
            Box::new(factory),
            test_rng(239),
        ));
        state.set_store_path(Some(path.clone()));
        let now = Arc::new(AtomicI64::new(T0));
        let clock = Arc::clone(&now);
        state.set_clock(move || clock.load(Ordering::SeqCst));
        // the journal goes to memory only (no noise on the error stream)
        state.journal().set_sink(None);
        let disp = dispatcher(Arc::clone(&state));
        Self {
            state,
            disp,
            path,
            now,
            shared,
            dir,
        }
    }

    pub fn set_time(&self, ms: i64) {
        self.now.store(ms, Ordering::SeqCst);
    }

    /// The request from the window; the reply text as sent.
    pub fn call(&self, cmd: &str, args: &[(&str, Json)]) -> String {
        let mut m = Map::new();
        for (k, v) in args {
            m.insert(*k, v.clone());
        }
        m.insert("cmd", Json::Str(cmd.to_owned()));
        let data = Json::Obj(m).write().into_bytes();
        String::from_utf8(self.disp.handle(&data, Some(&window()))).expect("reply is UTF-8")
    }

    /// `open_node` with the given password; the reply text.
    pub fn open_with(&self, password: &str) -> String {
        self.call("open_node", &[("password", s(password))])
    }

    /// `open_node` with the right password; the reply text.
    pub fn open(&self) -> String {
        self.open_with(PASSWORD)
    }

    pub fn close(&self) -> String {
        self.call("close_node", &[])
    }

    /// The code of a command that needs an open node (`own_card`): `NODE_NOT_OPEN` when closed.
    pub fn probe_code(&self) -> String {
        code_of(&self.call("own_card", &[]))
    }

    /// `node_open,tor,listener,socks,outgoing` as `1`/`0` joined by commas.
    pub fn flags5(&self) -> String {
        let st = self.state.net_status();
        [
            self.state.node_open(),
            st.tor,
            st.listener,
            st.socks,
            st.outgoing,
        ]
        .iter()
        .map(|b| if *b { "1" } else { "0" })
        .collect::<Vec<_>>()
        .join(",")
    }

    pub fn events(&self) -> Vec<String> {
        self.shared.take_log()
    }
}

impl Default for Net {
    fn default() -> Self {
        Self::new()
    }
}

/// The onion address of the seed, as the node derives it (`derive.onion_address` of the public
/// key of the onion seed).
pub fn onion_address_of(seed: &[u8; 32]) -> String {
    let key = Key32::from_array(*seed);
    myrtana_crypto::derive::onion_address(&myrtana_crypto::ed25519::public_from_seed(&key))
}

/// Lowercase hex of SHA-256 of the seed bytes as the generator writes it (`sha(bytes)`).
pub fn sha_of_bytes(bytes: &[u8]) -> String {
    super::support_238::hex(&super::support_238::sha256(bytes))
}

/// `sha_hex` of a text (re-exported for the tests).
pub fn sha_text(t: &str) -> String {
    sha_hex(t)
}

pub fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}
