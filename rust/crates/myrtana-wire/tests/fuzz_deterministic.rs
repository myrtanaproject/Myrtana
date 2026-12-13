//! Deterministic fuzzing of the parsers (`parse_*`) and the verifiers (`verify_*`), stage 3.10 of
//! the port; the Windows counterpart of `crypto\v2\fuzz_wire.py` (the `cargo-fuzz` harness for
//! Linux lives in `crates\myrtana-wire\fuzz\`).
//!
//! Parity with the Python script:
//! * `SEED = 180`, `INPUTS_PER_FUNCTION = 2000`, one generator per target seeded with `SEED`;
//! * the same eight input strategies, cycled by the index (`i % 8`): random bytes of a random
//!   length, truncation, oversize (up to 200 000 extra bytes), 1–3 bit flips, a random
//!   type / version / flags / count byte, the right header with a random body of the valid length,
//!   1–5 random body bytes, the valid packet itself;
//! * the peer key is the right one, with probability 0.15 a random 32-byte key;
//! * a call slower than `TIME_LIMIT = 1 s` is a failure; the memory held after the series must not
//!   exceed the memory after a warm-up of 50 inputs by more than 1 MiB (a counting allocator in
//!   place of `tracemalloc`).
//!
//! Differences (the generator is a SplitMix64, not Python's Mersenne Twister, so the inputs are
//! not byte-identical; the signatures of the valid packets are fixed bytes, not real Ed25519):
//! * every `ParseError` is expected for `parse_*`; `VerifyError::{Parse, Signature,
//!   LibraryUnavailable}` are expected for `verify_*`; `VerifyError::PeerKeyLength` is unexpected
//!   (the key is always 32 bytes, as in Python where `ValueError` is not allowed); a panic is a
//!   failure;
//! * each `verify_*` runs twice: with [`UnavailableVerifier`] (fails closed) and with a test
//!   verifier that rejects every signature with a reason code derived from the input;
//! * a real hang (not only a slow call) is caught by a watchdog: the series runs in a worker
//!   thread and the test fails if it does not finish within `TOTAL_BUDGET`.

use myrtana_wire::verify::{
    CheckError, Ed25519Verifier, SignatureReason, UnavailableVerifier, VerifyError,
};
use myrtana_wire::wire::{self, ErrorRef, Ik, Keys, MsgId, Nonce, ParseError, Sig};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

const SEED: u64 = 180;
const INPUTS_PER_FUNCTION: usize = 2000;
const TIME_LIMIT: Duration = Duration::from_secs(1);
const TOTAL_BUDGET: Duration = Duration::from_secs(120);
const GROWTH_LIMIT: usize = 1 << 20;
const WARMUP: usize = 50;

// ---- counting allocator (the tracemalloc of the Python script) ----

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded to the system allocator with the caller's layout.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            CURRENT.fetch_add(layout.size(), Ordering::Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` was returned by `alloc` above with the same layout.
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

// ---- deterministic generator ----

/// SplitMix64: small, well distributed, no external crates.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n` (`n > 0`); the modulo bias is negligible for the small `n` used here.
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn byte(&mut self) -> u8 {
        (self.next() >> 56) as u8
    }

    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

// ---- valid packets (the shapes of the helpers of test_wire_verify.py) ----

const IK_A: Ik = [0xA1; 32];
const IK_B: Ik = [0xB2; 32];
const NONCE: Nonce = {
    let mut a = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        a[i] = i as u8;
        i += 1;
    }
    a
};
const MSG_ID: MsgId = [0x22; 16];
const EPOCH: [u8; 16] = [0x33; 16];
const TS: u64 = 1_794_700_000;

fn sig(tag: u8) -> Sig {
    let mut s = [0u8; 64];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag.wrapping_add(i as u8);
    }
    s
}

fn keys() -> Box<Keys> {
    let mut k = Box::new([0u8; wire::KEYS_LEN]);
    for (i, b) in k.iter_mut().enumerate() {
        *b = ((i * 31) & 0xFF) as u8;
    }
    k
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    ReqBundle,
    ResBundle,
    AckBundle,
    ReqContact,
    ResContact,
    Error,
    Envelope,
}

impl Kind {
    /// The offset of the flags byte (Python `_FLAG_OFFSET`).
    fn flag_offset(self) -> Option<usize> {
        match self {
            Kind::ReqBundle => Some(106),
            Kind::ResBundle => Some(66),
            Kind::AckBundle => Some(51),
            Kind::Envelope => Some(76),
            _ => None,
        }
    }
}

fn valid_packets(kind: Kind) -> Vec<Vec<u8>> {
    let k = keys();
    match kind {
        Kind::ReqBundle => {
            vec![wire::build_req_bundle(&IK_A, &IK_B, TS, &NONCE, 0, &sig(1)).unwrap()]
        }
        Kind::ResBundle => vec![wire::build_res_bundle(&IK_B, &NONCE, 1, &k, &sig(2)).unwrap()],
        Kind::AckBundle => {
            let mut block = NONCE.to_vec();
            block.push(wire::KEY_COUNT);
            block.extend_from_slice(&*k);
            vec![
                wire::build_ack_bundle(&IK_B, &MSG_ID, 0, 0x00, &[], &sig(3)).unwrap(),
                wire::build_ack_bundle(&IK_B, &MSG_ID, 0, 0x03, &block, &sig(4)).unwrap(),
            ]
        }
        Kind::ReqContact => vec![wire::build_req_contact(&IK_A, TS, &NONCE, &sig(5))],
        Kind::ResContact => vec![wire::build_res_contact(&IK_B, &NONCE, &k, &sig(6))],
        Kind::Error => [
            ErrorRef::RateLimited {
                nonce_a: NONCE,
                retry_after_s: 60,
            },
            ErrorRef::StaleRequest { nonce_a: NONCE },
            ErrorRef::EpochExceeded {
                msg_id: MSG_ID,
                epoch_id: EPOCH,
                msg_index: 7,
            },
            ErrorRef::KeyLost {
                msg_id: MSG_ID,
                epoch_id: EPOCH,
                key_id: 9,
            },
            ErrorRef::Expired { msg_id: MSG_ID },
        ]
        .iter()
        .enumerate()
        .map(|(i, r)| wire::build_error(&IK_B, r, &sig(7 + i as u8)))
        .collect(),
        Kind::Envelope => [false, true]
            .into_iter()
            .map(|init| {
                let flags = if init { wire::FLAG_EPOCH_INIT } else { 0 };
                let h = wire::build_envelope_header(&IK_A, &EPOCH, 3, &MSG_ID, TS, flags).unwrap();
                let mut payload = Vec::new();
                if init {
                    payload.extend_from_slice(&5u32.to_be_bytes());
                    payload.extend_from_slice(&[0x11; 32]);
                }
                payload.extend_from_slice(&[0x22; 40]);
                wire::build_envelope(&h, &payload, &sig(12 + init as u8))
            })
            .collect(),
    }
}

// ---- mutations (Python `_mutate_header`, `_make_input`, `_make_extra`) ----

fn mutate_header(rng: &mut Rng, pkt: &[u8], kind: Kind) -> Vec<u8> {
    let mut out = pkt.to_vec();
    let choice = rng.below(4);
    if choice == 0 && out.len() > 1 {
        out[1] = rng.byte(); // random type byte
    } else if choice == 1 && !out.is_empty() {
        out[0] = rng.byte(); // random version
    } else if choice == 2 && kind.flag_offset().is_some_and(|o| out.len() > o) {
        let o = kind.flag_offset().unwrap();
        out[o] = rng.byte(); // random flags
    } else {
        for off in [50usize, 66, 67] {
            // count / ack_kind / sub-fields (length substitution)
            if off < out.len() && rng.unit() < 0.5 {
                out[off] = rng.byte();
            }
        }
    }
    out
}

fn make_input(rng: &mut Rng, i: usize, valid: &[Vec<u8>], kind: Kind) -> Vec<u8> {
    let pkt = rng.pick(valid).clone();
    match i % 8 {
        0 => {
            // random bytes, random length
            let a = rng.below(300);
            let b = rng.below(4000);
            let n = *rng.pick(&[0, 1, 2, 3, a, b]);
            rng.bytes(n)
        }
        1 => {
            // truncated valid packet
            let n = rng.below(pkt.len());
            pkt[..n].to_vec()
        }
        2 => {
            // oversize
            let extra = *rng.pick(&[1usize, 7, 64, 4096, 65536, 200_000]);
            let mut out = pkt;
            out.extend(rng.bytes(extra));
            out
        }
        3 => {
            // bit flips
            let mut out = pkt;
            for _ in 0..1 + rng.below(3) {
                let at = rng.below(out.len());
                out[at] ^= 1 << rng.below(8);
            }
            out
        }
        4 => mutate_header(rng, &pkt, kind),
        5 => {
            // right (VER, type), random body of the valid length
            let mut out = pkt[..2].to_vec();
            out.extend(rng.bytes(pkt.len() - 2));
            out
        }
        6 => {
            // right length and header, 1..5 random bytes after the header
            let mut out = pkt;
            for _ in 0..1 + rng.below(5) {
                let at = 2 + rng.below(out.len() - 2);
                out[at] = rng.byte();
            }
            out
        }
        _ => pkt,
    }
}

fn make_peer(rng: &mut Rng, peer: Option<Ik>) -> Option<Vec<u8>> {
    let peer = peer?;
    if rng.unit() < 0.15 {
        Some(rng.bytes(32))
    } else {
        Some(peer.to_vec())
    }
}

// ---- verifiers ----

/// Rejects every signature; the reason code depends on the inputs so that every Ed25519 code
/// passes through the error path.
struct RejectingVerifier;

impl Ed25519Verifier for RejectingVerifier {
    fn check_signature(&self, pk: &Ik, msg: &[u8], sig: &Sig) -> Result<(), CheckError> {
        let h = pk[0] ^ sig[0] ^ sig[63] ^ (msg.len() as u8);
        // ALL[0..9] are the Ed25519 codes; WRONG_RECIPIENT is not one of them.
        Err(CheckError::Rejected(SignatureReason::ALL[h as usize % 9]))
    }
}

// ---- targets ----

#[derive(Clone, Copy)]
enum Mode {
    Parse,
    VerifyUnavailable,
    VerifyRejecting,
}

fn parse_class(e: &ParseError) -> String {
    let d = format!("{e:?}");
    let end = d.find(|c: char| !c.is_alphanumeric()).unwrap_or(d.len());
    d[..end].to_string()
}

fn verify_class(e: &VerifyError) -> Result<String, String> {
    match e {
        VerifyError::Parse(p) => Ok(format!("Parse::{}", parse_class(p))),
        VerifyError::Signature(r) => Ok(format!("Signature::{}", r.code())),
        VerifyError::LibraryUnavailable => Ok("LibraryUnavailable".to_string()),
        VerifyError::PeerKeyLength => Err("unexpected PeerKeyLength".to_string()),
    }
}

fn run_one(kind: Kind, mode: Mode, data: &[u8], peer: Option<&[u8]>) -> Result<String, String> {
    fn p<T>(r: Result<T, ParseError>) -> Result<String, String> {
        Ok(match r {
            Ok(_) => "accepted".to_string(),
            Err(e) => parse_class(&e),
        })
    }
    fn v<T>(r: Result<T, VerifyError>) -> Result<String, String> {
        match r {
            Ok(_) => Ok("accepted".to_string()),
            Err(e) => verify_class(&e),
        }
    }
    fn verify<V: Ed25519Verifier>(
        vf: &V,
        kind: Kind,
        data: &[u8],
        peer: Option<&[u8]>,
    ) -> Result<String, String> {
        use myrtana_wire::verify as vr;
        match kind {
            Kind::ReqBundle => v(vr::verify_req_bundle(vf, data, peer.unwrap())),
            Kind::ResBundle => v(vr::verify_res_bundle(vf, data, peer.unwrap())),
            Kind::AckBundle => v(vr::verify_ack_bundle(vf, data, peer.unwrap())),
            Kind::ReqContact => v(vr::verify_req_contact(vf, data)),
            Kind::ResContact => v(vr::verify_res_contact(vf, data, peer.unwrap())),
            Kind::Error => v(vr::verify_error(vf, data, peer.unwrap())),
            Kind::Envelope => v(vr::verify_envelope(vf, data)),
        }
    }
    match mode {
        Mode::Parse => match kind {
            Kind::ReqBundle => p(wire::parse_req_bundle(data)),
            Kind::ResBundle => p(wire::parse_res_bundle(data)),
            Kind::AckBundle => p(wire::parse_ack_bundle(data)),
            Kind::ReqContact => p(wire::parse_req_contact(data)),
            Kind::ResContact => p(wire::parse_res_contact(data)),
            Kind::Error => p(wire::parse_error(data)),
            Kind::Envelope => p(wire::parse_envelope(data)),
        },
        Mode::VerifyUnavailable => verify(&UnavailableVerifier, kind, data, peer),
        Mode::VerifyRejecting => verify(&RejectingVerifier, kind, data, peer),
    }
}

struct Report {
    name: String,
    inputs: usize,
    outcomes: BTreeMap<String, usize>,
    unexpected: Vec<String>,
    panics: Vec<String>,
    slow: Vec<String>,
    max_call: Duration,
    growth: isize,
}

fn fuzz_target(name: &str, kind: Kind, mode: Mode, progress: &AtomicUsize) -> Report {
    // The peer key per target, as in the Python TARGETS table.
    let peer: Option<Ik> = match (mode, kind) {
        (Mode::Parse, _) | (_, Kind::ReqContact) | (_, Kind::Envelope) => None,
        (_, Kind::ReqBundle) => Some(IK_B),
        _ => Some(IK_A),
    };
    let valid = valid_packets(kind);
    let mut rng = Rng(SEED);
    let mut r = Report {
        name: name.to_string(),
        inputs: 0,
        outcomes: BTreeMap::new(),
        unexpected: Vec::new(),
        panics: Vec::new(),
        slow: Vec::new(),
        max_call: Duration::ZERO,
        growth: 0,
    };
    let mut base: Option<usize> = None;
    for i in 0..INPUTS_PER_FUNCTION {
        let data = make_input(&mut rng, i, &valid, kind);
        let pk = make_peer(&mut rng, peer);
        let head: String = data.iter().take(32).map(|b| format!("{b:02x}")).collect();
        let t0 = Instant::now();
        let res = panic::catch_unwind(AssertUnwindSafe(|| {
            run_one(kind, mode, &data, pk.as_deref())
        }));
        let dt = t0.elapsed();
        r.inputs += 1;
        r.max_call = r.max_call.max(dt);
        if dt > TIME_LIMIT {
            r.slow
                .push(format!("#{i} len={} {head}: {dt:?}", data.len()));
        }
        match res {
            Ok(Ok(class)) => *r.outcomes.entry(class).or_default() += 1,
            Ok(Err(what)) => r
                .unexpected
                .push(format!("#{i} len={} {head}: {what}", data.len())),
            Err(_) => r.panics.push(format!("#{i} len={} {head}", data.len())),
        }
        drop(data);
        drop(pk);
        if i == WARMUP - 1 {
            base = Some(CURRENT.load(Ordering::Relaxed));
        }
        progress.fetch_add(1, Ordering::Relaxed);
    }
    let now = CURRENT.load(Ordering::Relaxed);
    r.growth = now as isize - base.unwrap_or(now) as isize;
    r
}

fn all_targets() -> Vec<(String, Kind, Mode)> {
    let kinds = [
        ("req_bundle", Kind::ReqBundle),
        ("res_bundle", Kind::ResBundle),
        ("ack_bundle", Kind::AckBundle),
        ("req_contact", Kind::ReqContact),
        ("res_contact", Kind::ResContact),
        ("error", Kind::Error),
        ("envelope", Kind::Envelope),
    ];
    let mut out = Vec::new();
    for (mode, prefix, suffix) in [
        (Mode::Parse, "parse_", ""),
        (Mode::VerifyUnavailable, "verify_", " [unavailable]"),
        (Mode::VerifyRejecting, "verify_", " [rejecting]"),
    ] {
        for (n, k) in kinds {
            out.push((format!("{prefix}{n}{suffix}"), k, mode));
        }
    }
    out
}

#[test]
fn deterministic_fuzz_parse_and_verify() {
    let targets = all_targets();
    assert_eq!(targets.len(), 21);
    let progress = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = mpsc::channel();
    let worker_progress = Arc::clone(&progress);
    let started = Instant::now();
    let worker = std::thread::spawn(move || {
        // A panic is caught per input (the default hook still prints it) and reported below.
        let reports: Vec<Report> = targets
            .iter()
            .map(|(name, kind, mode)| fuzz_target(name, *kind, *mode, &worker_progress))
            .collect();
        let _ = tx.send(reports);
    });
    let reports = match rx.recv_timeout(TOTAL_BUDGET) {
        Ok(r) => r,
        Err(_) => panic!(
            "hang: the series did not finish within {TOTAL_BUDGET:?} (inputs done: {})",
            progress.load(Ordering::Relaxed)
        ),
    };
    worker.join().expect("worker thread");
    let elapsed = started.elapsed();

    println!(
        "seed={SEED} inputs_per_function={INPUTS_PER_FUNCTION} time_limit_per_input={TIME_LIMIT:?}"
    );
    let mut bad = Vec::new();
    let mut total = 0;
    for r in &reports {
        total += r.inputs;
        let accepted = r.outcomes.get("accepted").copied().unwrap_or(0);
        let rejected: Vec<String> = r
            .outcomes
            .iter()
            .filter(|(k, _)| k.as_str() != "accepted")
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        println!(
            "{}: inputs={} accepted={accepted} rejected[{}] unexpected={} panics={} slow={} max_call={:.1}ms mem_growth={}B",
            r.name,
            r.inputs,
            rejected.join(", "),
            r.unexpected.len(),
            r.panics.len(),
            r.slow.len(),
            r.max_call.as_secs_f64() * 1000.0,
            r.growth
        );
        bad.extend(
            r.unexpected
                .iter()
                .map(|u| format!("{}: unexpected {u}", r.name)),
        );
        bad.extend(r.panics.iter().map(|u| format!("{}: panic on {u}", r.name)));
        bad.extend(r.slow.iter().map(|u| format!("{}: slow {u}", r.name)));
        if r.growth > GROWTH_LIMIT as isize {
            bad.push(format!("{}: memory grew by {} bytes", r.name, r.growth));
        }
        if r.inputs != INPUTS_PER_FUNCTION {
            bad.push(format!("{}: only {} inputs", r.name, r.inputs));
        }
    }
    println!("total inputs={total} time={:.1}s", elapsed.as_secs_f64());
    for b in &bad {
        println!("FAIL: {b}");
    }
    assert_eq!(total, 21 * INPUTS_PER_FUNCTION);
    assert!(bad.is_empty(), "{} failures, first: {}", bad.len(), bad[0]);
}
