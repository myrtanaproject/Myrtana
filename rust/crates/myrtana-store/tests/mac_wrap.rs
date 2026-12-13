//! Stage 4.2 vectors: `src/mac.rs` against `vectors/mac_wrap_v2.json` (53 records produced by
//! `tests/data/gen_mac_wrap_vectors.py` from `storage.py`). Byte-for-byte equality, plus the
//! negative tests of the MAC comparison.
//!
//! The JSON is read with a minimal parser (no JSON crate in the dev-dependencies).
//!
//! The constant-time property of `mac_eq` is not measured here: it is a code property
//! (`subtle::ConstantTimeEq` in `src/mac.rs`); the tests check only the result.

use std::collections::BTreeMap;

use myrtana_crypto::Key32;
use myrtana_crypto::labels;
use myrtana_store::mac::{
    AlicePoolStatus, IntegrityMacKey, MAC_LEN, MetaMacKey, PrekeyStatus, SendQueueStatus,
    StatusMacKey, alice_pool_aad, alice_pool_row_mac, alice_pool_state_mac, contacts_row_mac,
    contacts_state_mac, epoch_keys_state_mac, epoch_row_mac, epoch_wrapper, mac_eq, meta_mac,
    pending_hard_reset_row_mac, pending_hard_reset_state_mac, prekey_aad, prekey_row_mac,
    prekey_wrapper, prekeys_state_mac, send_queue_aad, send_queue_row_mac, send_queue_state_mac,
    send_queue_wrapper,
};

const VECTORS: &str = include_str!("../../../vectors/mac_wrap_v2.json");

// ---------------------------------------------------------------- minimal JSON value + parser

#[derive(Debug, Clone, PartialEq)]
enum Val {
    Null,
    Num(i64),
    Str(String),
    Arr(Vec<Val>),
    Obj(BTreeMap<String, Val>),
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

    fn value(&mut self) -> Val {
        self.ws();
        match self.s[self.i] {
            b'n' => {
                assert!(self.s[self.i..].starts_with(b"null"), "JSON: bad literal");
                self.i += 4;
                Val::Null
            }
            b'"' => Val::Str(self.string()),
            b'[' => {
                self.i += 1;
                let mut v = Vec::new();
                self.ws();
                if self.s[self.i] == b']' {
                    self.i += 1;
                    return Val::Arr(v);
                }
                loop {
                    v.push(self.value());
                    self.ws();
                    if self.s[self.i] == b',' {
                        self.i += 1;
                    } else {
                        self.eat(b']');
                        return Val::Arr(v);
                    }
                }
            }
            b'{' => {
                self.i += 1;
                let mut m = BTreeMap::new();
                self.ws();
                if self.s[self.i] == b'}' {
                    self.i += 1;
                    return Val::Obj(m);
                }
                loop {
                    self.ws();
                    let k = self.string();
                    self.eat(b':');
                    let v = self.value();
                    m.insert(k, v);
                    self.ws();
                    if self.s[self.i] == b',' {
                        self.i += 1;
                    } else {
                        self.eat(b'}');
                        return Val::Obj(m);
                    }
                }
            }
            _ => {
                let st = self.i;
                while self.i < self.s.len()
                    && (self.s[self.i] == b'-' || self.s[self.i].is_ascii_digit())
                {
                    self.i += 1;
                }
                let t = std::str::from_utf8(&self.s[st..self.i]).unwrap();
                Val::Num(
                    t.parse()
                        .unwrap_or_else(|_| panic!("JSON: bad number {t:?}")),
                )
            }
        }
    }

    fn string(&mut self) -> String {
        self.eat(b'"');
        let mut out = Vec::new();
        loop {
            let c = self.s[self.i];
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).unwrap(),
                b'\\' => {
                    let e = self.s[self.i];
                    self.i += 1;
                    out.push(match e {
                        b'"' => b'"',
                        b'\\' => b'\\',
                        b'/' => b'/',
                        b'n' => b'\n',
                        b't' => b'\t',
                        other => panic!("JSON: unsupported escape {:?}", other as char),
                    });
                }
                _ => out.push(c),
            }
        }
    }
}

fn parse(s: &str) -> Val {
    let mut p = Parser {
        s: s.as_bytes(),
        i: 0,
    };
    let v = p.value();
    p.ws();
    assert_eq!(p.i, s.len(), "JSON: trailing data");
    v
}

impl Val {
    fn get(&self, k: &str) -> &Val {
        match self {
            Val::Obj(m) => m.get(k).unwrap_or_else(|| panic!("no key {k:?}")),
            other => panic!("not an object: {other:?}"),
        }
    }
    fn str(&self) -> &str {
        match self {
            Val::Str(s) => s,
            other => panic!("not a string: {other:?}"),
        }
    }
    fn int(&self) -> i64 {
        match self {
            Val::Num(n) => *n,
            other => panic!("not a number: {other:?}"),
        }
    }
    fn opt_int(&self) -> Option<i64> {
        match self {
            Val::Null => None,
            v => Some(v.int()),
        }
    }
    fn arr(&self) -> &[Val] {
        match self {
            Val::Arr(a) => a,
            other => panic!("not an array: {other:?}"),
        }
    }
    fn hex(&self) -> Vec<u8> {
        unhex(self.str())
    }
    fn array<const N: usize>(&self) -> [u8; N] {
        self.hex()
            .try_into()
            .unwrap_or_else(|v: Vec<u8>| panic!("expected {N} bytes, got {}", v.len()))
    }
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ------------------------------------------------------------------------------------ fixtures

struct Vector {
    name: String,
    inputs: Val,
    output: Vec<u8>,
}

fn doc() -> Val {
    parse(VECTORS)
}

fn vectors() -> Vec<Vector> {
    doc()
        .get("vectors")
        .arr()
        .iter()
        .map(|v| {
            let out = v.get("output").hex();
            assert_eq!(out.len() as i64, v.get("output_len").int());
            Vector {
                name: v.get("name").str().to_owned(),
                inputs: v.get("inputs").clone(),
                output: out,
            }
        })
        .collect()
}

fn vector(name: &str) -> Vector {
    vectors()
        .into_iter()
        .find(|v| v.name == name)
        .unwrap_or_else(|| panic!("no vector {name}"))
}

fn kek() -> Key32 {
    Key32::from_array(doc().get("fixed_inputs").get("kek").array())
}

fn status_key() -> StatusMacKey {
    StatusMacKey::derive(&kek())
}

fn integrity_key() -> IntegrityMacKey {
    IntegrityMacKey::derive(&kek())
}

fn check(name: &str, got: &[u8]) {
    let v = vector(name);
    assert_eq!(
        hex(got),
        hex(&v.output),
        "{name}: Rust output differs from the vector"
    );
}

// ------------------------------------------------------------------------- row-MAC dispatcher

/// Row MAC of the named vector, with `ver` shifted by `dver` (0 = as in the vector).
fn row(name: &str, dver: i64) -> [u8; MAC_LEN] {
    let v = vector(name);
    let i = &v.inputs;
    let ver = i.get("ver").int() + dver;
    let k = status_key();
    let mac = if name.starts_with("row_mac.prekeys.") {
        let st = match i.get("status").str() {
            "ACTIVE" => PrekeyStatus::Active,
            "DEPRECATED" => PrekeyStatus::Deprecated,
            "USED" => PrekeyStatus::Used,
            s => panic!("status {s}"),
        };
        prekey_row_mac(
            &k,
            &i.get("contact").array(),
            &i.get("key_id").array(),
            st,
            i.get("deprecated_at_ms").opt_int(),
            ver,
            i.get("used_at_ms").opt_int(),
        )
    } else if name.starts_with("row_mac.alice_pool.") {
        let st = match i.get("status").str() {
            "AVAILABLE" => AlicePoolStatus::Available,
            "USED" => AlicePoolStatus::Used,
            "DEPRECATED" => AlicePoolStatus::Deprecated,
            s => panic!("status {s}"),
        };
        alice_pool_row_mac(
            &k,
            &i.get("contact").array(),
            &i.get("key_id").array(),
            st,
            ver,
            i.get("received_at_ms").int(),
            i.get("deprecated_at_ms").opt_int(),
        )
    } else if name == "row_mac.epoch_keys" {
        epoch_row_mac(
            &k,
            &i.get("contact").array(),
            &i.get("epoch_id").array(),
            i.get("last_msg_index").int(),
            i.get("last_active_ms").int(),
            i.get("created_at_ms").int(),
            ver,
            &i.get("nonce").array(),
            &i.get("ciphertext").array(),
        )
    } else if name.starts_with("row_mac.send_queue.") {
        let st = match i.get("status").str() {
            "WAITING_KEYS" => SendQueueStatus::WaitingKeys,
            "EXPIRED" => SendQueueStatus::Expired,
            s => panic!("status {s}"),
        };
        let payload = match i.get("payload") {
            Val::Null => None,
            p => Some(p.hex()),
        };
        send_queue_row_mac(
            &k,
            &i.get("contact").array(),
            &i.get("msg_id").array(),
            st,
            i.get("created_at_ms").int(),
            ver,
            payload.as_deref(),
        )
    } else if name == "row_mac.contacts" {
        contacts_row_mac(
            &k,
            &i.get("ik").array(),
            &i.get("onion_index").array(),
            &i.get("onion_ct").array(),
            &i.get("name_ct").hex(),
            i.get("added_at_ms").int(),
            ver,
        )
    } else if name == "row_mac.pending_hard_reset" {
        pending_hard_reset_row_mac(
            &integrity_key(),
            ver,
            &i.get("ik_a").array(),
            &i.get("nonce_a").array(),
            i.get("created_at_ms").int(),
            i.get("received_at_ms").int(),
            i.get("expires_at_ms").int(),
            &i.get("request").hex(),
        )
    } else {
        panic!("not a row-MAC vector: {name}")
    };
    mac.unwrap_or_else(|e| panic!("{name}: {e}"))
}

const ROW_NAMES: [&str; 9] = [
    "row_mac.prekeys.active",
    "row_mac.prekeys.used",
    "row_mac.alice_pool.deprecated",
    "row_mac.alice_pool.available",
    "row_mac.epoch_keys",
    "row_mac.send_queue.waiting_keys",
    "row_mac.send_queue.expired",
    "row_mac.contacts",
    "row_mac.pending_hard_reset",
];

// ----------------------------------------------------------------------------- positive tests

#[test]
fn label_constants_match_the_vectors() {
    let table: [(&str, &[u8]); 22] = [
        ("WRAP_INFO_EPOCH", labels::WRAP_INFO_EPOCH),
        ("WRAP_INFO_QUEUE", labels::WRAP_INFO_QUEUE),
        ("LABEL_WRAP", labels::LABEL_WRAP),
        ("LABEL_MAC", labels::LABEL_MAC),
        ("INFO_STATUS_MAC", labels::INFO_STATUS_MAC),
        ("INFO_META_MAC", labels::INFO_META_MAC),
        ("INFO_INTEGRITY_MAC", labels::INFO_INTEGRITY_MAC),
        ("AAD_PREFIX", labels::AAD_PREFIX),
        ("ROW_MAC_PREFIX", labels::ROW_MAC_PREFIX),
        ("STATE_MAC_PREFIX", labels::STATE_MAC_PREFIX),
        ("ALICE_ROW_MAC_PREFIX", labels::ALICE_ROW_MAC_PREFIX),
        ("ALICE_STATE_MAC_PREFIX", labels::ALICE_STATE_MAC_PREFIX),
        ("EPOCH_ROW_MAC_PREFIX", labels::EPOCH_ROW_MAC_PREFIX),
        ("EPOCH_STATE_MAC_PREFIX", labels::EPOCH_STATE_MAC_PREFIX),
        (
            "SEND_QUEUE_ROW_MAC_PREFIX",
            labels::SEND_QUEUE_ROW_MAC_PREFIX,
        ),
        (
            "SEND_QUEUE_STATE_MAC_PREFIX",
            labels::SEND_QUEUE_STATE_MAC_PREFIX,
        ),
        ("CONTACTS_ROW_MAC_PREFIX", labels::CONTACTS_ROW_MAC_PREFIX),
        (
            "CONTACTS_STATE_MAC_PREFIX",
            labels::CONTACTS_STATE_MAC_PREFIX,
        ),
        ("META_MAC_PREFIX", labels::META_MAC_PREFIX),
        ("INTEGRITY_ROW_PREFIX", labels::INTEGRITY_ROW_PREFIX),
        ("INTEGRITY_STATE_PREFIX", labels::INTEGRITY_STATE_PREFIX),
        ("PHR_TAG", labels::PHR_TAG),
    ];
    for (name, value) in table {
        check(name, value);
    }
}

#[test]
fn derived_mac_keys() {
    let k = kek();
    check("status_mac_key", StatusMacKey::derive(&k).expose_secret());
    check("meta_mac_key", MetaMacKey::derive(&k).expose_secret());
    check(
        "integrity_mac_key",
        IntegrityMacKey::derive(&k).expose_secret(),
    );
}

#[test]
fn wrappers_by_key() {
    let k = kek();
    let v = vector("prekeys_wrapper");
    let w = prekey_wrapper(
        &k,
        &v.inputs.get("contact").array(),
        &v.inputs.get("key_id").array(),
    );
    check("prekeys_wrapper", w.expose_secret());

    for name in ["epoch_wrapper", "epoch_wrapper_same_id_as_queue"] {
        let v = vector(name);
        let w = epoch_wrapper(
            &k,
            &v.inputs.get("ik_s").array(),
            &v.inputs.get("epoch_id").array(),
        );
        check(name, w.expose_secret());
    }

    let v = vector("send_queue_wrapper");
    let w = send_queue_wrapper(
        &k,
        &v.inputs.get("contact").array(),
        &v.inputs.get("msg_id").array(),
    );
    check("send_queue_wrapper", w.expose_secret());

    // Domain separation: same 16 bytes as epoch_id and as msg_id give different keys.
    assert_ne!(
        vector("epoch_wrapper_same_id_as_queue").output,
        vector("send_queue_wrapper").output
    );
}

#[test]
fn aads() {
    let v = vector("send_queue_aad");
    check(
        "send_queue_aad",
        &send_queue_aad(&v.inputs.get("msg_id").array()),
    );
    let v = vector("prekeys_aad");
    let id: [u8; 4] = v.inputs.get("key_id").array();
    check("prekeys_aad", &prekey_aad(&id));
    // alice_pool blobs use the prekey AAD (documented finding).
    assert_eq!(alice_pool_aad(&id), prekey_aad(&id));
}

#[test]
fn meta_mac_vector() {
    let v = vector("meta_mac");
    let i = &v.inputs;
    assert_eq!(i.get("argon2_m_kib").int(), 65536);
    assert_eq!(i.get("argon2_t").int(), 3);
    assert_eq!(i.get("argon2_p").int(), 4);
    assert_eq!(i.get("argon2_version").int(), 19);
    assert_eq!(i.get("kek_len").int(), 32);
    let key = MetaMacKey::derive(&kek());
    assert_eq!(hex(key.expose_secret()), i.get("meta_mac_key").str());
    let mac = meta_mac(&key, &i.get("salt").array(), i.get("version").int() as u8);
    check("meta_mac", &mac);
}

#[test]
fn row_macs_prekeys() {
    for n in ["row_mac.prekeys.active", "row_mac.prekeys.used"] {
        check(n, &row(n, 0));
    }
}

#[test]
fn row_macs_alice_pool() {
    for n in [
        "row_mac.alice_pool.deprecated",
        "row_mac.alice_pool.available",
    ] {
        check(n, &row(n, 0));
    }
}

#[test]
fn row_mac_epoch_keys() {
    check("row_mac.epoch_keys", &row("row_mac.epoch_keys", 0));
}

#[test]
fn row_macs_send_queue() {
    for n in [
        "row_mac.send_queue.waiting_keys",
        "row_mac.send_queue.expired",
    ] {
        check(n, &row(n, 0));
    }
}

#[test]
fn row_mac_contacts() {
    check("row_mac.contacts", &row("row_mac.contacts", 0));
}

#[test]
fn row_mac_pending_hard_reset() {
    check(
        "row_mac.pending_hard_reset",
        &row("row_mac.pending_hard_reset", 0),
    );
}

fn row_macs_of(v: &Val) -> Vec<[u8; MAC_LEN]> {
    v.arr().iter().map(|m| m.array()).collect()
}

#[test]
fn state_macs_status_tables() {
    let k = status_key();
    type F = fn(&StatusMacKey, &[[u8; MAC_LEN]]) -> [u8; MAC_LEN];
    let tables: [(&str, F); 5] = [
        ("prekeys", prekeys_state_mac),
        ("alice_pool", alice_pool_state_mac),
        ("epoch_keys", epoch_keys_state_mac),
        ("send_queue", send_queue_state_mac),
        ("contacts", contacts_state_mac),
    ];
    for (table, f) in tables {
        for kind in ["empty", "one_row"] {
            let name = format!("state_mac.{table}.{kind}");
            let v = vector(&name);
            let macs = row_macs_of(v.inputs.get("row_macs"));
            assert_eq!(macs.len(), usize::from(kind == "one_row"), "{name}");
            check(&name, &f(&k, &macs));
        }
    }
}

#[test]
fn state_mac_one_row_uses_the_row_mac_vector() {
    // The one-row state vectors embed the row MACs of the row vectors; tie them together.
    let pairs = [
        ("state_mac.prekeys.one_row", "row_mac.prekeys.active"),
        (
            "state_mac.alice_pool.one_row",
            "row_mac.alice_pool.deprecated",
        ),
        ("state_mac.epoch_keys.one_row", "row_mac.epoch_keys"),
        (
            "state_mac.send_queue.one_row",
            "row_mac.send_queue.waiting_keys",
        ),
        ("state_mac.contacts.one_row", "row_mac.contacts"),
    ];
    for (state, rowname) in pairs {
        let macs = row_macs_of(vector(state).inputs.get("row_macs"));
        assert_eq!(macs[0].as_slice(), row(rowname, 0).as_slice(), "{state}");
    }
}

fn phr_rows(v: &Val) -> Vec<([u8; 32], [u8; MAC_LEN])> {
    v.get("rows")
        .arr()
        .iter()
        .map(|r| (r.get("pk").array(), r.get("row_mac").array()))
        .collect()
}

#[test]
fn state_macs_pending_hard_reset() {
    let k = integrity_key();
    for kind in ["empty", "one_row"] {
        let name = format!("state_mac.pending_hard_reset.{kind}");
        let v = vector(&name);
        assert_eq!(
            hex(k.expose_secret()),
            v.inputs.get("integrity_mac_key").str()
        );
        let rows = phr_rows(&v.inputs);
        assert_eq!(rows.len(), usize::from(kind == "one_row"), "{name}");
        check(&name, &pending_hard_reset_state_mac(&k, &rows));
    }
}

// ----------------------------------------------------------------------------- negative tests

#[test]
fn changed_ver_changes_every_row_mac_and_mac_eq_rejects_it() {
    for n in ROW_NAMES {
        let stored = vector(n).output;
        assert!(mac_eq(&stored, &row(n, 0)), "{n}: stored MAC must match");
        let tampered = row(n, 1);
        assert_ne!(
            tampered.as_slice(),
            stored.as_slice(),
            "{n}: ver+1 must change the MAC"
        );
        assert!(!mac_eq(&stored, &tampered), "{n}: mac_eq must reject ver+1");
    }
}

#[test]
fn changed_field_changes_the_mac() {
    // A field other than ver, per table (a byte of the contact / a timestamp).
    let k = status_key();
    let v = vector("row_mac.prekeys.used");
    let i = &v.inputs;
    let mut contact: [u8; 32] = i.get("contact").array();
    contact[31] ^= 1;
    let m = prekey_row_mac(
        &k,
        &contact,
        &i.get("key_id").array(),
        PrekeyStatus::Used,
        i.get("deprecated_at_ms").opt_int(),
        i.get("ver").int(),
        i.get("used_at_ms").opt_int(),
    )
    .unwrap();
    assert!(!mac_eq(&v.output, &m));

    let v = vector("row_mac.epoch_keys");
    let i = &v.inputs;
    let mut ct: [u8; 48] = i.get("ciphertext").array();
    ct[0] ^= 0x80;
    let m = epoch_row_mac(
        &k,
        &i.get("contact").array(),
        &i.get("epoch_id").array(),
        i.get("last_msg_index").int(),
        i.get("last_active_ms").int(),
        i.get("created_at_ms").int(),
        i.get("ver").int(),
        &i.get("nonce").array(),
        &ct,
    )
    .unwrap();
    assert!(!mac_eq(&v.output, &m));

    let v = vector("row_mac.send_queue.waiting_keys");
    let i = &v.inputs;
    let mut payload = i.get("payload").hex();
    let last = payload.len() - 1;
    payload[last] ^= 1;
    let m = send_queue_row_mac(
        &k,
        &i.get("contact").array(),
        &i.get("msg_id").array(),
        SendQueueStatus::WaitingKeys,
        i.get("created_at_ms").int(),
        i.get("ver").int(),
        Some(&payload),
    )
    .unwrap();
    assert!(!mac_eq(&v.output, &m));

    let v = vector("row_mac.pending_hard_reset");
    let i = &v.inputs;
    let mut req = i.get("request").hex();
    req[100] ^= 1;
    let m = pending_hard_reset_row_mac(
        &integrity_key(),
        i.get("ver").int(),
        &i.get("ik_a").array(),
        &i.get("nonce_a").array(),
        i.get("created_at_ms").int(),
        i.get("received_at_ms").int(),
        i.get("expires_at_ms").int(),
        &req,
    )
    .unwrap();
    assert!(!mac_eq(&v.output, &m));
}

#[test]
fn state_mac_changes_with_a_row_mac_and_with_the_count() {
    let k = status_key();
    let v = vector("state_mac.prekeys.one_row");
    let mut macs = row_macs_of(v.inputs.get("row_macs"));
    let stored = v.output.clone();
    assert!(mac_eq(&stored, &prekeys_state_mac(&k, &macs)));
    macs[0][0] ^= 1;
    assert!(!mac_eq(&stored, &prekeys_state_mac(&k, &macs)));
    assert!(!mac_eq(&stored, &prekeys_state_mac(&k, &[])));
}

#[test]
fn mac_eq_wrong_length_is_false() {
    let computed = row("row_mac.contacts", 0);
    let mut s31 = computed.to_vec();
    s31.pop();
    let mut s33 = computed.to_vec();
    s33.push(0);
    let mut s33_dup = computed.to_vec();
    s33_dup.push(computed[0]);
    assert!(mac_eq(&computed, &computed));
    assert!(!mac_eq(&s31, &computed), "31 bytes");
    assert!(!mac_eq(&s33, &computed), "33 bytes (zero appended)");
    assert!(!mac_eq(&s33_dup, &computed), "33 bytes");
    assert!(!mac_eq(&[], &computed), "empty");
    assert!(!mac_eq(&[0u8; 64], &computed), "64 bytes");
}

#[test]
fn mac_eq_equal_and_every_single_bit_flip() {
    let computed = row("row_mac.epoch_keys", 0);
    assert!(mac_eq(&computed, &computed));
    for bit in 0..(MAC_LEN * 8) {
        let mut stored = computed;
        stored[bit / 8] ^= 1 << (bit % 8);
        assert!(
            !mac_eq(&stored, &computed),
            "bit {bit} flipped must be rejected"
        );
    }
}

#[test]
fn mac_eq_uses_subtle_constant_time_eq() {
    // Timing is not measured. Only a source check of the implementation (see the report).
    let src = include_str!("../src/mac.rs");
    assert!(src.contains("use subtle::ConstantTimeEq;"));
    assert!(src.contains("stored.ct_eq(computed.as_slice())"));
}

#[test]
fn all_vectors_are_accounted_for() {
    // 58 records: 22 constants, 3 keys, 4 wrappers, 2 AADs, meta_mac, 9 row MACs, 12 state MACs,
    // and task 207b: row_mac.messages, epoch_aad, alice_pool_aad, aead.epoch_keys, aead.send_queue.
    let all = vectors();
    assert_eq!(all.len(), 58);
    let mut known = 22 + 3 + 4 + 2 + 1;
    known += ROW_NAMES.len() + 12 + 5;
    assert_eq!(known, 58);
    for v in &all {
        let n = v.name.as_str();
        let covered = n.chars().next().is_some_and(|c| c.is_ascii_uppercase())
            || n.ends_with("_mac_key")
            || n.ends_with("_wrapper")
            || n == "epoch_wrapper_same_id_as_queue"
            || n.ends_with("_aad")
            || n == "meta_mac"
            || n.starts_with("row_mac.")
            || n.starts_with("state_mac.")
            || n.starts_with("aead.");
        assert!(covered, "vector {n} has no test");
    }
}
