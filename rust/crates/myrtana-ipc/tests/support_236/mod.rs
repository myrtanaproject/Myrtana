//! Shared helpers of the task-236 tests (stage 7, steps 7.1-7.5): the strict reader of the Python
//! reference `tests/data/proto_236/py_ipc_236.json` (same format and checks as `support_233`), an
//! in-memory connection pair, a connection that never answers, the test command table
//! (`gen_ipc_236.py`, `d2`) and unique channel names. Synthetic data only (SIDs are the
//! synthetic ones of the reference).
#![allow(dead_code)] // each test binary uses a subset

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use myrtana_ipc::{
    CoreError, Dispatcher, Handler, IpcError, Json, LocalConnection, MAX_REQUEST, Map, no_args,
};

pub const FIELDS: [&str; 10] = ["id", "kind", "a", "b", "c", "d", "e", "f", "g", "h"];

/// The synthetic SIDs of the reference generator.
pub const SID_A: &str = "S-1-5-21-1-2-3-1001";
pub const SID_B: &str = "S-1-5-21-1-2-3-1002";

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

    pub fn req_bytes(&self, c: char) -> &[u8] {
        self.bytes(c)
            .unwrap_or_else(|| panic!("{}: field {c} is null", self.id))
    }

    /// A decimal text field as a number.
    pub fn num(&self, c: char) -> u64 {
        self.req_text(c)
            .parse()
            .unwrap_or_else(|_| panic!("{}: field {c} is not a number", self.id))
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
        "proto_236",
        name,
    ]
    .iter()
    .collect()
}

/// All records of the reference of the given kind, in file order (the file is checked as a whole:
/// every object has exactly the ten fields, ids are unique).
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

/// The number of records of the whole file.
pub fn total_records() -> usize {
    read_all().len()
}

fn read_all() -> Vec<Rec> {
    let path = data_path("py_ipc_236.json");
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
                    // id and kind are plain ASCII (letters, digits, '-', '_'); a..h are lowercase hex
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
        let key = char::from(b'a' + i as u8).to_string();
        *slot = m[&key].as_deref().map(unhex);
    }
    Rec {
        id: plain("id"),
        kind: plain("kind"),
        f,
    }
}

// ------------------------------------------------------------------------------ names

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A channel name unique to this process and call (`[A-Za-z0-9_.-]`, well under 128 characters).
pub fn unique_name(tag: &str) -> String {
    format!(
        "myrt236-{}-{}-{tag}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    )
}

// ------------------------------------------------------------------------------ connections

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An in-memory connection: whole messages over `mpsc`; `close` makes the peer's `recv_bytes`
/// fail with a channel error, and unblocks the own `recv_bytes`.
pub struct MemConn {
    rx: Mutex<Receiver<Vec<u8>>>,
    tx: Mutex<Option<Sender<Vec<u8>>>>,
    closed: AtomicBool,
    role: Option<String>,
    sid: Option<String>,
}

/// A connected pair `(client, server)`. The server end reports `role` / `sid` to `peer_of`.
pub fn mem_pair_with(role: Option<&str>, sid: Option<&str>) -> (MemConn, MemConn) {
    let (ctx, srx) = channel();
    let (stx, crx) = channel();
    let client = MemConn {
        rx: Mutex::new(crx),
        tx: Mutex::new(Some(ctx)),
        closed: AtomicBool::new(false),
        role: None,
        sid: None,
    };
    let server = MemConn {
        rx: Mutex::new(srx),
        tx: Mutex::new(Some(stx)),
        closed: AtomicBool::new(false),
        role: role.map(str::to_owned),
        sid: sid.map(str::to_owned),
    };
    (client, server)
}

/// A connected pair with an anonymous server end.
pub fn mem_pair() -> (MemConn, MemConn) {
    mem_pair_with(None, None)
}

impl LocalConnection for MemConn {
    fn recv_bytes(&self) -> Result<Vec<u8>, IpcError> {
        let rx = lock(&self.rx);
        loop {
            if self.closed.load(Ordering::SeqCst) {
                return Err(IpcError::channel("connection closed"));
            }
            match rx.recv_timeout(Duration::from_millis(20)) {
                Ok(v) => return Ok(v),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(IpcError::channel("connection closed"));
                }
            }
        }
    }

    fn send_bytes(&self, data: &[u8]) -> Result<(), IpcError> {
        match &*lock(&self.tx) {
            Some(tx) if !self.closed.load(Ordering::SeqCst) => tx
                .send(data.to_vec())
                .map_err(|_| IpcError::channel("connection closed")),
            _ => Err(IpcError::channel("connection closed")),
        }
    }

    fn peer_sid(&self) -> Option<String> {
        self.sid.clone()
    }

    fn role(&self) -> Option<String> {
        self.role.clone()
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        lock(&self.tx).take();
    }
}

/// A connection of a core that never answers: `send_bytes` succeeds, `recv_bytes` blocks until
/// `close`.
#[derive(Default)]
pub struct HangConn {
    closed: AtomicBool,
}

impl HangConn {
    pub fn new() -> Self {
        Self::default()
    }
}

impl LocalConnection for HangConn {
    fn recv_bytes(&self) -> Result<Vec<u8>, IpcError> {
        while !self.closed.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
        Err(IpcError::channel("connection closed"))
    }

    fn send_bytes(&self, _data: &[u8]) -> Result<(), IpcError> {
        Ok(())
    }

    fn peer_sid(&self) -> Option<String> {
        None
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

// ------------------------------------------------------------------------------ dispatcher

fn h(f: impl Fn(Map) -> Result<Map, CoreError> + Send + Sync + 'static) -> Handler {
    Box::new(move |_peer, args| f(args))
}

/// The command table `d2` of the generator: `ping`, `arg`, `coreerr`, `boom`, `big`, `none`.
pub fn test_dispatcher() -> Dispatcher {
    let mut d = Dispatcher::new(Vec::new());
    d.insert(
        "ping",
        h(|a| {
            no_args(&a)?;
            let mut m = Map::new();
            m.insert("pong", Json::Bool(true));
            Ok(m)
        }),
    );
    d.insert(
        "arg",
        h(|a| {
            let mut m = Map::new();
            match (a.len(), a.get("x")) {
                (1, Some(x)) => {
                    m.insert("x", x.clone());
                    Ok(m)
                }
                _ => Err(CoreError::new(myrtana_ipc::CODE_BAD_ARG)),
            }
        }),
    );
    d.insert("coreerr", h(|_| Err(CoreError::new("SOME_CODE"))));
    d.insert("boom", h(|_| panic!("synthetic handler failure")));
    d.insert(
        "big",
        h(|_| {
            let mut m = Map::new();
            m.insert("s", Json::Str("a".repeat(MAX_REQUEST)));
            Ok(m)
        }),
    );
    d.insert("none", h(|_| Ok(Map::new())));
    d
}

// ------------------------------------------------------------------------------ platform channel

use std::sync::Arc;

use myrtana_ipc::{LocalListener, connect_client, open_listener};

/// A connected pair on the real channel of the platform (named pipe / Unix socket), role `core`:
/// `(listener, client, server)`. The listener is open for further clients.
pub fn platform_pair(
    tag: &str,
) -> (
    Arc<dyn LocalListener>,
    Box<dyn LocalConnection>,
    Box<dyn LocalConnection>,
) {
    let name = unique_name(tag);
    let listener: Arc<dyn LocalListener> =
        Arc::from(open_listener(&name, "core").expect("open the channel"));
    let l2 = Arc::clone(&listener);
    let acceptor = std::thread::spawn(move || l2.accept());
    let client = connect_client(&name, "core").expect("connect to the channel");
    let server = acceptor
        .join()
        .expect("accept thread")
        .expect("the own account is allowed");
    (listener, client, server)
}
