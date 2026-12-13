//! Task 221, step 5.1: `myrtana_proto::epoch` (`seal`, `open_at`) and `myrtana_proto::epoch_send`
//! (`EpochSender`) against the Python reference of format 2 (`epoch.py`, `epoch_send.py`).
//!
//! The reference is `tests/data/proto_221/py_ref_221.json`, made by `gen_proto_221.py` in the same
//! folder from the real Python modules (synthetic data only): 9 `seal` cases, 27 `open_at` cases
//! (successes and refusals with the exact texts), and 61 steps of a real Python `EpochSender` over
//! a real `KeyStore` with a deterministic random source and signer (byte-exact packets, the
//! switch to a new epoch after index 50, `reencrypt`, `reset_peer`, an empty pool, a failing
//! signer). Every test works in its own temporary folder (removed on drop).

use std::cell::Cell;
use std::fs;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::Key32;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_proto::epoch::{
    self, ERR_AEAD_OPEN, ERR_AEAD_SHORT, ERR_LAST_INDEX, ERR_MSG_INDEX, ERR_SKIP, EpochError,
    MAX_SKIP_STEPS, chain_init, chain_next, epoch_init_info, open_at, seal,
};
use myrtana_proto::epoch_send::{EpochSender, SendError};
use myrtana_store::__create_keystore_with_kek;
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, with_write_transaction,
};

const REF: &str = include_str!("data/proto_221/py_ref_221.json");

// ------------------------------------------------------------------------------ minimal JSON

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
    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) {
        self.ws();
        assert_eq!(
            self.s[self.i], c,
            "JSON: expected {:?} at {}",
            c as char, self.i
        );
        self.i += 1;
    }

    fn lit(&mut self, word: &str, v: Json) -> Json {
        assert!(
            self.s[self.i..].starts_with(word.as_bytes()),
            "JSON: literal at {}",
            self.i
        );
        self.i += word.len();
        v
    }

    fn value(&mut self) -> Json {
        self.ws();
        match self.s[self.i] {
            b'n' => self.lit("null", Json::Null),
            b't' => self.lit("true", Json::Bool(true)),
            b'f' => self.lit("false", Json::Bool(false)),
            b'"' => Json::Str(self.string()),
            b'[' => {
                self.i += 1;
                let mut v = Vec::new();
                loop {
                    self.ws();
                    if self.s[self.i] == b']' {
                        self.i += 1;
                        return Json::Arr(v);
                    }
                    if !v.is_empty() {
                        self.eat(b',');
                    }
                    v.push(self.value());
                }
            }
            b'{' => {
                self.i += 1;
                let mut m = Vec::new();
                loop {
                    self.ws();
                    if self.s[self.i] == b'}' {
                        self.i += 1;
                        return Json::Obj(m);
                    }
                    if !m.is_empty() {
                        self.eat(b',');
                        self.ws();
                    }
                    let k = self.string();
                    self.eat(b':');
                    let v = self.value();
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
                Json::Num(
                    std::str::from_utf8(&self.s[st..self.i])
                        .unwrap()
                        .parse()
                        .expect("JSON: integer"),
                )
            }
        }
    }

    fn string(&mut self) -> String {
        assert_eq!(self.s[self.i], b'"');
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let c = self.s[self.i];
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).expect("JSON: utf-8"),
                b'\\' => {
                    let e = self.s[self.i];
                    self.i += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'"' | b'\\' | b'/' => out.push(e),
                        _ => panic!("JSON: unsupported escape (the reference is ASCII)"),
                    }
                }
                _ => out.push(c),
            }
        }
    }
}

impl Json {
    fn get(&self, key: &str) -> &Json {
        match self {
            Json::Obj(m) => m
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v)
                .unwrap_or_else(|| panic!("JSON: no key {key:?}")),
            other => panic!("JSON: {key:?} on {other:?}"),
        }
    }

    fn has(&self, key: &str) -> bool {
        matches!(self, Json::Obj(m) if m.iter().any(|(k, _)| k == key))
    }

    fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("JSON: expected a string, got {other:?}"),
        }
    }

    fn num(&self) -> i64 {
        match self {
            Json::Num(n) => *n,
            other => panic!("JSON: expected a number, got {other:?}"),
        }
    }

    fn flag(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            other => panic!("JSON: expected a bool, got {other:?}"),
        }
    }

    fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            other => panic!("JSON: expected an array, got {other:?}"),
        }
    }

    fn hex(&self) -> Vec<u8> {
        unhex(self.str())
    }
}

fn reference() -> Json {
    let mut p = Parser {
        s: REF.as_bytes(),
        i: 0,
    };
    let v = p.value();
    p.ws();
    assert_eq!(p.i, REF.len(), "JSON: trailing data");
    v
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn arr32(v: &[u8]) -> [u8; 32] {
    v.try_into().expect("32 bytes")
}

fn key(v: &[u8]) -> Key32 {
    Key32::from_array(arr32(v))
}

/// The Python refusal (`err_class`, `err`) against the Rust [`EpochError`]: the class is the
/// variant, the text is the `Display` text.
fn assert_epoch_err(case: &Json, got: &EpochError, what: &str) {
    let class = case.get("err_class").str();
    let text = case.get("err").str();
    match (class, got) {
        ("EpochError", EpochError::Input(_)) | ("AeadError", EpochError::Aead(_)) => {}
        _ => panic!("{what}: Python {class}, Rust {got:?}"),
    }
    assert_eq!(got.to_string(), text, "{what}");
}

// ------------------------------------------------------------------------------ temp dir, store

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-proto-t221-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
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
    let mut n: u64 = 0;
    Box::new(move || {
        n += 1;
        let mut out = [0xA5u8; 12];
        out[..8].copy_from_slice(&n.to_be_bytes());
        out
    })
}

type Pool = Vec<([u8; 4], [u8; 32])>;

/// A fresh keystore with the given Alice pools: `(contact_ik, [(key_id, public)])`.
fn store_with_pools(dir: &TempDir, pools: &[([u8; 32], Pool)]) -> WriteStore {
    let path = dir.0.join("keys.sqlite");
    __create_keystore_with_kek(&path, &kek(), &[9; SALT_LEN]).unwrap();
    let mut w = __open_for_write_with_kek(&path, kek(), nonces()).unwrap();
    for (n, (contact, entries)) in pools.iter().enumerate() {
        with_write_transaction(&mut w, |tx| {
            tx.alice_store_pool(contact, &[0x41 + n as u8; 32], entries, 4000)
        })
        .unwrap();
    }
    w
}

/// The test signer of `gen_proto_221.py` (`sig_of`).
fn test_sig(signed: &[u8]) -> [u8; 64] {
    std::array::from_fn(|k| {
        let sum: u32 = signed.iter().skip(k).step_by(64).map(|&b| b as u32).sum();
        ((sum + k as u32) & 0xFF) as u8
    })
}

// ------------------------------------------------------------------------------ 5.1 epoch

#[test]
fn seal_matches_python() {
    let doc = reference();
    let cases = doc.get("epoch").get("seal").arr();
    assert_eq!(cases.len(), 9);
    for (n, c) in cases.iter().enumerate() {
        let ck = key(&c.get("ck_prev").hex());
        let i = c.get("i").num() as u16;
        let r = seal(&ck, i, &c.get("aad").hex(), &c.get("pt").hex());
        if c.has("ok") {
            assert_eq!(hex(&r.unwrap()), c.get("ok").str(), "seal case {n} (i={i})");
        } else {
            assert_epoch_err(c, &r.unwrap_err(), &format!("seal case {n} (i={i})"));
        }
    }
}

#[test]
fn open_at_matches_python() {
    let doc = reference();
    let cases = doc.get("epoch").get("open_at").arr();
    assert_eq!(cases.len(), 27);
    let mut ok = 0;
    let mut refused = 0;
    for c in cases {
        let name = c.get("name").str();
        let ck = key(&c.get("ck_last").hex());
        let before = *ck.expose_secret();
        let r = open_at(
            &ck,
            c.get("last").num() as u16,
            c.get("j").num() as u16,
            &c.get("aad").hex(),
            &c.get("body").hex(),
        );
        assert_eq!(
            *ck.expose_secret(),
            before,
            "{name}: ck_last is not touched"
        );
        if c.has("ok") {
            let (pt, ck_j) = r.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(hex(&pt), c.get("ok").get("pt").str(), "{name}: plaintext");
            assert_eq!(
                hex(ck_j.expose_secret()),
                c.get("ok").get("ck_j").str(),
                "{name}: CK_j"
            );
            ok += 1;
        } else {
            let e = r
                .err()
                .unwrap_or_else(|| panic!("{name}: Python refuses, Rust opens"));
            assert_epoch_err(c, &e, name);
            refused += 1;
        }
    }
    assert_eq!((ok, refused), (9, 18));
}

fn chain(epoch_id: &[u8; 16], root: &Key32, upto: u16) -> Vec<Key32> {
    let mut cks = vec![chain_init(epoch_id, root)];
    for i in 1..=upto {
        let next = chain_next(cks.last().unwrap(), i).unwrap();
        cks.push(next);
    }
    cks
}

#[test]
fn chain_matches_python() {
    let doc = reference();
    let e = doc.get("epoch");
    let id: [u8; 16] = e.get("epoch_id").hex().try_into().unwrap();
    let ck0 = chain_init(&id, &key(&e.get("root").hex()));
    assert_eq!(hex(ck0.expose_secret()), e.get("ck0").str());
    let mut ck = ck0;
    for i in 1..=50u16 {
        ck = chain_next(&ck, i).unwrap();
        if i == 1 {
            assert_eq!(hex(ck.expose_secret()), e.get("ck1").str());
        }
    }
    assert_eq!(hex(ck.expose_secret()), e.get("ck50").str());
}

#[test]
fn seal_open_round_trip_every_index() {
    let id: [u8; 16] = [7; 16];
    let root = Key32::from_array([0x33; 32]);
    let cks = chain(&id, &root, 50);
    let aad = [0xAB; 77];
    for i in 1..=50u16 {
        let pt = vec![i as u8; i as usize];
        let body = seal(&cks[i as usize - 1], i, &aad, &pt).unwrap();
        assert_eq!(body.len(), pt.len() + 16);
        // In order: state (CK_{i-1}, i-1).
        let (got, ck_i) = open_at(&cks[i as usize - 1], i - 1, i, &aad, &body).unwrap();
        assert_eq!(&got[..], &pt[..], "i={i}");
        assert_eq!(
            ck_i.expose_secret(),
            cks[i as usize].expose_secret(),
            "CK_{i}"
        );
        // From the start of the epoch: forward-skip from CK_0.
        let (got0, ck_i0) = open_at(&cks[0], 0, i, &aad, &body).unwrap();
        assert_eq!(&got0[..], &pt[..], "skip to i={i}");
        assert_eq!(ck_i0.expose_secret(), cks[i as usize].expose_secret());
    }
}

#[test]
fn forward_skip_up_to_49_steps_passes() {
    assert_eq!(MAX_SKIP_STEPS, 49);
    let id: [u8; 16] = [1; 16];
    let root = Key32::from_array([0x44; 32]);
    let cks = chain(&id, &root, 50);
    let aad = [1u8; 77];
    // 49 intermediate steps: last = 0, j = 50.
    let body = seal(&cks[49], 50, &aad, b"fifty").unwrap();
    let (pt, ck50) = open_at(&cks[0], 0, 50, &aad, &body).unwrap();
    assert_eq!(&pt[..], b"fifty");
    assert_eq!(ck50.expose_secret(), cks[50].expose_secret());
    // 48 and 1 intermediate steps.
    let body = seal(&cks[48], 49, &aad, b"x").unwrap();
    open_at(&cks[0], 0, 49, &aad, &body).unwrap();
    let body = seal(&cks[2], 3, &aad, b"x").unwrap();
    open_at(&cks[1], 1, 3, &aad, &body).unwrap();
}

#[test]
fn forward_skip_over_49_is_unreachable_inside_1_to_50() {
    // Python `open_at` checks `msg_index: 1..50` and `0 <= last < j` BEFORE the skip: with j <= 50
    // and last >= 0 the largest skip is 49, so "forward-skip: more than 49 intermediate steps" cannot
    // be produced by any input of either implementation (the check is dead code in Python too).
    assert_eq!(ERR_SKIP, "forward-skip: more than 49 intermediate steps");
    let ck = Key32::from_array([5; 32]);
    let body = vec![0u8; 20];
    for last in 0..=50u16 {
        for j in 0..=60u16 {
            if let Err(e) = open_at(&ck, last, j, &[], &body) {
                assert_ne!(e, EpochError::Input(ERR_SKIP), "last={last} j={j}");
            }
        }
    }
    // A would-be 50-step skip (last = 0, j = 51) is refused by the index check, with its text.
    let e = open_at(&ck, 0, 51, &[], &body).unwrap_err();
    assert_eq!(e, EpochError::Input(ERR_MSG_INDEX));
    assert_eq!(e.to_string(), "msg_index: 1..50");
}

#[test]
fn aad_substitution_is_refused() {
    let ck = Key32::from_array([6; 32]);
    let aad = [0x10u8; 77];
    let body = seal(&ck, 1, &aad, b"hello").unwrap();
    let mut bad = aad;
    bad[76] ^= 1;
    let e = open_at(&ck, 0, 1, &bad, &body).unwrap_err();
    assert_eq!(e, EpochError::Aead(ERR_AEAD_OPEN));
    assert_eq!(e.to_string(), "AEAD: message does not open");
    // The same message opens with the right AAD, with a shorter AAD it does not.
    open_at(&ck, 0, 1, &aad, &body).unwrap();
    assert_eq!(
        open_at(&ck, 0, 1, &aad[..76], &body).unwrap_err(),
        EpochError::Aead(ERR_AEAD_OPEN)
    );
}

#[test]
fn body_shorter_than_mac_is_refused() {
    let ck = Key32::from_array([6; 32]);
    for len in [0usize, 1, 15] {
        let e = open_at(&ck, 0, 1, &[], &vec![0u8; len]).unwrap_err();
        assert_eq!(e, EpochError::Aead(ERR_AEAD_SHORT), "len {len}");
        assert_eq!(e.to_string(), "AEAD: body shorter than MAC");
    }
    // 16 bytes is not "shorter": it reaches the AEAD and does not open.
    let e = open_at(&ck, 0, 1, &[], &[0u8; 16]).unwrap_err();
    assert_eq!(e, EpochError::Aead(ERR_AEAD_OPEN));
    // The empty plaintext seals to exactly 16 bytes and opens.
    let body = seal(&ck, 1, &[], b"").unwrap();
    assert_eq!(body.len(), 16);
    assert!(open_at(&ck, 0, 1, &[], &body).unwrap().0.is_empty());
}

#[test]
fn index_zero_and_fifty_one_are_refused() {
    let ck = Key32::from_array([8; 32]);
    let body = vec![0u8; 32];
    for i in [0u16, 51, 52, 255, 65535] {
        let e = seal(&ck, i, &[], b"x").unwrap_err();
        assert_eq!(e, EpochError::Input(ERR_MSG_INDEX), "seal i={i}");
        assert_eq!(e.to_string(), "msg_index: 1..50");
        let e = open_at(&ck, 0, i, &[], &body).unwrap_err();
        assert_eq!(e, EpochError::Input(ERR_MSG_INDEX), "open_at j={i}");
    }
    // Both ends of the allowed range seal.
    seal(&ck, 1, &[], b"x").unwrap();
    seal(&ck, 50, &[], b"x").unwrap();
}

#[test]
fn last_index_must_be_below_j() {
    let ck = Key32::from_array([8; 32]);
    let body = vec![0u8; 32];
    for (last, j) in [(5u16, 5u16), (7, 3), (50, 50), (1, 1)] {
        let e = open_at(&ck, last, j, &[], &body).unwrap_err();
        assert_eq!(e, EpochError::Input(ERR_LAST_INDEX), "last={last} j={j}");
        assert_eq!(e.to_string(), "last_msg_index: 0 <= last < j");
    }
    // The order of the checks (as in Python): index, last, skip, body length, AEAD.
    let e = open_at(&ck, 7, 7, &[], &[]).unwrap_err();
    assert_eq!(e, EpochError::Input(ERR_LAST_INDEX));
    let e = open_at(&ck, 60, 51, &[], &body).unwrap_err();
    assert_eq!(e, EpochError::Input(ERR_MSG_INDEX));
}

#[test]
fn wrong_chain_position_does_not_open() {
    let id: [u8; 16] = [2; 16];
    let root = Key32::from_array([0x55; 32]);
    let cks = chain(&id, &root, 10);
    let body = seal(&cks[6], 7, &[], b"m").unwrap();
    // The state says (CK_4, 5) while the real CK is CK_5: the skip arrives at another key.
    let e = open_at(&cks[4], 5, 7, &[], &body).unwrap_err();
    assert_eq!(e, EpochError::Aead(ERR_AEAD_OPEN));
    // A message of the past cannot be opened by the state: last >= j.
    assert_eq!(
        open_at(&cks[7], 7, 7, &[], &body).unwrap_err(),
        EpochError::Input(ERR_LAST_INDEX)
    );
}

#[test]
fn epoch_init_info_layout() {
    let ik_s = [1u8; 32];
    let ik_r = [2u8; 32];
    let id = [3u8; 16];
    let kid = [4u8; 4];
    let info = epoch_init_info(&ik_s, &ik_r, &id, &kid);
    let mut want = b"myrtana-v2-epoch-init".to_vec();
    want.extend_from_slice(&ik_s);
    want.extend_from_slice(&ik_r);
    want.extend_from_slice(&id);
    want.extend_from_slice(&kid);
    assert_eq!(info, want);
    assert_eq!(info.len(), 21 + 32 + 32 + 16 + 4);
    let _ = epoch::TAG_LEN;
}

// ------------------------------------------------------------------------------ 5.1 EpochSender

#[test]
fn epoch_sender_matches_python_byte_for_byte() {
    let doc = reference();
    let s = doc.get("sender");
    let own_ik = arr32(&s.get("own_ik").hex());
    let peers: Vec<[u8; 32]> = s
        .get("peers")
        .arr()
        .iter()
        .map(|p| arr32(&p.hex()))
        .collect();
    let pool_of = |p: &str| -> Vec<([u8; 4], [u8; 32])> {
        s.get("pools")
            .get(p)
            .arr()
            .iter()
            .map(|e| {
                let e = e.arr();
                (e[0].hex().try_into().unwrap(), arr32(&e[1].hex()))
            })
            .collect()
    };
    let dir = TempDir::new("sender");
    let mut store = store_with_pools(&dir, &[(peers[0], pool_of("0")), (peers[2], pool_of("2"))]);

    // The random source replays the Python urandom calls in order and checks their lengths.
    let fills: Vec<Vec<u8>> = s.get("fills").arr().iter().map(Json::hex).collect();
    let used = Rc::new(Cell::new(0usize));
    let rng_used = Rc::clone(&used);
    let rng = move |buf: &mut [u8]| {
        let f = &fills[rng_used.get()];
        assert_eq!(buf.len(), f.len(), "random call {}: length", rng_used.get());
        buf.copy_from_slice(f);
        rng_used.set(rng_used.get() + 1);
    };
    let fail = Rc::new(Cell::new(false));
    let sign_fail = Rc::clone(&fail);
    let signer = move |signed: &[u8]| {
        if sign_fail.get() {
            None
        } else {
            Some(test_sig(signed))
        }
    };
    let mut sender = EpochSender::new(own_ik, signer, rng);
    assert_eq!(sender.own_ik(), &own_ik);

    let steps = s.get("steps").arr();
    assert_eq!(steps.len(), 61);
    let (mut ok, mut refused, mut inits) = (0, 0, 0);
    for (n, st) in steps.iter().enumerate() {
        let op = st.get("op").str();
        let peer = peers[st.get("peer").num() as usize];
        let msg_id: [u8; 16] = st.get("msg_id").hex().try_into().unwrap();
        let created_at = st.get("created_at").num() as u64;
        let pt = st.get("pt").hex();
        fail.set(st.get("sign_fail").flag());
        let used_before = used.get();
        let r = match op {
            "send" => sender.send(&mut store, &peer, &msg_id, created_at, &pt),
            "reencrypt" => sender.reencrypt(&mut store, &peer, &msg_id, created_at, &pt),
            "reset" => {
                sender.reset_peer(&peer);
                assert!(sender.epoch_of(&peer).is_none(), "step {n}: reset");
                assert_eq!(used.get(), used_before);
                continue;
            }
            other => panic!("unknown op {other}"),
        };
        let consumed = used.get() - used_before;
        let want_fills = st.get("fills").arr().len();
        assert_eq!(consumed, want_fills, "step {n} ({op}): random calls");
        if st.has("ok") {
            let pkt = r.unwrap_or_else(|e| panic!("step {n} ({op}): {e}"));
            assert_eq!(hex(&pkt), st.get("ok").str(), "step {n} ({op}): packet");
            let idx = u16::from_be_bytes([pkt[50], pkt[51]]);
            let (_, last) = sender.epoch_of(&peer).expect("state");
            assert_eq!(last, idx, "step {n}: epoch_of");
            assert_eq!(
                pkt[76] & 1 == 1,
                idx == 1,
                "step {n}: IS_EPOCH_INIT only on index 1"
            );
            inits += usize::from(idx == 1);
            ok += 1;
        } else {
            let e = r
                .err()
                .unwrap_or_else(|| panic!("step {n} ({op}): Python refuses"));
            assert_eq!(e.to_string(), st.get("err").str(), "step {n} ({op})");
            match st.get("err").str() {
                "pool empty: no AVAILABLE key" => assert!(matches!(e, SendError::PoolEmpty)),
                "signature: 64 bytes" => assert!(matches!(e, SendError::Signature)),
                other => panic!("unexpected Python refusal {other:?}"),
            }
            refused += 1;
        }
    }
    assert_eq!(
        used.get(),
        s.get("fills").arr().len(),
        "every random call is consumed"
    );
    assert_eq!((ok, refused), (57, 3));
    // Epoch starts: peer 0 first send, the 51st message, reencrypt, send after reset; peer 2 retry;
    // the count is a regression guard of the Python steps.
    assert_eq!(inits, 5);
}

#[test]
fn epoch_sender_switches_epoch_after_index_50_and_consumes_pool_keys() {
    let dir = TempDir::new("switch");
    let peer = [0x77u8; 32];
    let pool: Vec<([u8; 4], [u8; 32])> = (0..100u8)
        .map(|i| {
            let sk = [i.wrapping_add(1); 32];
            (
                [0xB0, 0, 0, i],
                myrtana_crypto::hpke::public_from_private(&sk).unwrap(),
            )
        })
        .collect();
    let mut store = store_with_pools(&dir, &[(peer, pool)]);
    let mut counter = 0u8;
    let rng = move |buf: &mut [u8]| {
        counter = counter.wrapping_add(1);
        buf.fill(counter);
    };
    let mut sender = EpochSender::new([1; 32], |s: &[u8]| Some(test_sig(s)), rng);
    let mid = [9u8; 16];
    let mut first_key_ids = Vec::new();
    let mut epoch_ids = Vec::new();
    for k in 1..=101u32 {
        let pkt = sender.send(&mut store, &peer, &mid, 1000, b"x").unwrap();
        let idx = u16::from_be_bytes([pkt[50], pkt[51]]);
        assert_eq!(u32::from(idx), (k - 1) % 50 + 1, "message {k}");
        if idx == 1 {
            assert_eq!(pkt[76], 1);
            first_key_ids.push(pkt[77..81].to_vec());
            epoch_ids.push(pkt[34..50].to_vec());
        } else {
            assert_eq!(pkt[76], 0);
            assert_eq!(pkt[34..50], *epoch_ids.last().unwrap());
        }
    }
    // 101 messages = 3 epochs; the pool keys are taken in the order of key_id, each once.
    assert_eq!(
        first_key_ids,
        vec![
            vec![0xB0, 0, 0, 0],
            vec![0xB0, 0, 0, 1],
            vec![0xB0, 0, 0, 2]
        ]
    );
    assert_eq!(epoch_ids.len(), 3);
    assert!(epoch_ids[0] != epoch_ids[1] && epoch_ids[1] != epoch_ids[2]);
}

#[test]
fn epoch_sender_failed_new_epoch_keeps_pool_key_and_state() {
    let dir = TempDir::new("rollback");
    let peer = [0x78u8; 32];
    let pool: Vec<([u8; 4], [u8; 32])> = (0..100u8)
        .map(|i| {
            let sk = [i.wrapping_add(1); 32];
            (
                [0xC0, 0, 0, i],
                myrtana_crypto::hpke::public_from_private(&sk).unwrap(),
            )
        })
        .collect();
    let mut store = store_with_pools(&dir, &[(peer, pool)]);
    let fail = Rc::new(Cell::new(true));
    let f = Rc::clone(&fail);
    let rng = |buf: &mut [u8]| buf.fill(0x5C);
    let mut sender = EpochSender::new(
        [2; 32],
        move |s: &[u8]| if f.get() { None } else { Some(test_sig(s)) },
        rng,
    );
    let mid = [3u8; 16];
    let e = sender.send(&mut store, &peer, &mid, 1, b"a").unwrap_err();
    assert!(matches!(e, SendError::Signature));
    assert_eq!(e.to_string(), "signature: 64 bytes");
    assert!(
        sender.epoch_of(&peer).is_none(),
        "no state after a failed new epoch"
    );
    fail.set(false);
    let pkt = sender.send(&mut store, &peer, &mid, 1, b"a").unwrap();
    assert_eq!(
        pkt[77..81],
        [0xC0, 0, 0, 0],
        "the same (first) pool key is used again"
    );
    // close() forgets every epoch: the next send is a new epoch with the next key.
    sender.close();
    assert!(sender.epoch_of(&peer).is_none());
    let pkt = sender.send(&mut store, &peer, &mid, 1, b"a").unwrap();
    assert_eq!(pkt[77..81], [0xC0, 0, 0, 1]);
    assert_eq!(u16::from_be_bytes([pkt[50], pkt[51]]), 1);
}
