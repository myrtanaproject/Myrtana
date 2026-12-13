//! Task 207b: `src/wrap.rs` (AEAD blobs of `epoch_keys` and `send_queue`) and the new records of
//! `vectors/mac_wrap_v2.json` (`row_mac.messages`, `epoch_aad`, `alice_pool_aad`,
//! `aead.epoch_keys`, `aead.send_queue`). Byte-for-byte equality, plus the refusals.
//!
//! The JSON is read with the same minimal parser as `tests/mac_wrap.rs`.

use std::collections::BTreeMap;

use myrtana_crypto::Key32;
use myrtana_store::mac::{
    MessageDirection, MessageStatus, StatusMacKey, alice_pool_aad, epoch_aad, epoch_wrapper,
    messages_row_mac, prekey_aad, send_queue_wrapper,
};
use myrtana_store::wrap::{
    WrapError, open_epoch_ck, open_send_queue_payload, seal_epoch_ck, seal_send_queue_payload,
};

const VECTORS: &str = include_str!("../../../vectors/mac_wrap_v2.json");

// ---------------------------------------------------------------- minimal JSON value + parser

#[derive(Debug, Clone, PartialEq)]
enum Val {
    Null,
    Bool(bool),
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
            b't' => {
                assert!(self.s[self.i..].starts_with(b"true"), "JSON: bad literal");
                self.i += 4;
                Val::Bool(true)
            }
            b'f' => {
                assert!(self.s[self.i..].starts_with(b"false"), "JSON: bad literal");
                self.i += 5;
                Val::Bool(false)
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

fn doc() -> Val {
    parse(VECTORS)
}

/// (inputs, output) of the named record; `ciphertext` and `tag` of `aead.*` are in `extra`.
fn record(name: &str) -> Val {
    doc()
        .get("vectors")
        .arr()
        .iter()
        .find(|v| v.get("name").str() == name)
        .unwrap_or_else(|| panic!("no vector {name}"))
        .clone()
}

fn kek() -> Key32 {
    Key32::from_array(doc().get("fixed_inputs").get("kek").array())
}

fn check(name: &str, got: &[u8]) {
    let want = record(name).get("output").hex();
    assert_eq!(
        hex(got),
        hex(&want),
        "{name}: Rust output differs from the vector"
    );
}

/// Parameters of `aead.epoch_keys`.
struct Epoch {
    contact: [u8; 32],
    epoch_id: [u8; 16],
    idx: i64,
    active: i64,
    created: i64,
    nonce: [u8; 12],
    ck: [u8; 32],
    sealed: [u8; 48],
}

fn epoch() -> Epoch {
    let r = record("aead.epoch_keys");
    let i = r.get("inputs");
    Epoch {
        contact: i.get("contact_id").array(),
        epoch_id: i.get("epoch_id").array(),
        idx: record("epoch_aad")
            .get("inputs")
            .get("last_msg_index")
            .int(),
        active: record("epoch_aad")
            .get("inputs")
            .get("last_active_ms")
            .int(),
        created: record("epoch_aad").get("inputs").get("created_at_ms").int(),
        nonce: i.get("nonce").array(),
        ck: i.get("plaintext").array(),
        sealed: r.get("output").array(),
    }
}

fn seal_e(e: &Epoch) -> [u8; 48] {
    seal_epoch_ck(
        &kek(),
        &e.contact,
        &e.epoch_id,
        e.idx,
        e.active,
        e.created,
        &e.nonce,
        &Key32::from_array(e.ck),
    )
    .unwrap()
}

fn open_e(e: &Epoch, idx: i64, ct: &[u8; 48]) -> Result<Key32, WrapError> {
    open_epoch_ck(
        &kek(),
        &e.contact,
        &e.epoch_id,
        idx,
        e.active,
        e.created,
        &e.nonce,
        ct,
    )
}

struct Queue {
    contact: [u8; 32],
    msg_id: [u8; 16],
    nonce: [u8; 12],
    payload: Vec<u8>,
    ct_tag: Vec<u8>,
}

fn queue() -> Queue {
    let r = record("aead.send_queue");
    let i = r.get("inputs");
    Queue {
        contact: i.get("contact_id").array(),
        msg_id: i.get("msg_id").array(),
        nonce: i.get("nonce").array(),
        payload: i.get("plaintext").hex(),
        ct_tag: r.get("output").hex(),
    }
}

fn open_q(q: &Queue, blob: &[u8]) -> Result<Vec<u8>, WrapError> {
    open_send_queue_payload(&kek(), &q.contact, &q.msg_id, blob).map(|p| p.to_vec())
}

const EPOCH_TEXT: &str = "epoch blob cannot be decrypted (AAD or wrapper)";
const QUEUE_TEXT: &str = "send queue payload cannot be decrypted";

// ----------------------------------------------------------------------------- positive tests

#[test]
fn row_mac_messages_in_received() {
    let r = record("row_mac.messages");
    let i = r.get("inputs");
    let key_bytes: [u8; 32] = i.get("status_mac_key").array();
    let key = StatusMacKey::derive(&kek());
    assert_eq!(hex(key.expose_secret()), hex(&key_bytes));
    assert_eq!(i.get("direction").str(), "IN");
    assert_eq!(i.get("status").str(), "RECEIVED");
    let mac = messages_row_mac(
        &key,
        &i.get("contact_ik").array(),
        &i.get("msg_id").array(),
        MessageDirection::In,
        MessageStatus::Received,
        i.get("ts_ms").int(),
        &i.get("body").hex(),
    )
    .unwrap();
    check("row_mac.messages", &mac);
}

#[test]
fn epoch_aad_matches_vector() {
    let r = record("epoch_aad");
    let i = r.get("inputs");
    let aad = epoch_aad(
        &i.get("contact_id").array(),
        &i.get("epoch_id").array(),
        i.get("last_msg_index").int(),
        i.get("last_active_ms").int(),
        i.get("created_at_ms").int(),
    )
    .unwrap();
    assert_eq!(aad.len(), 66);
    check("epoch_aad", &aad);
    // The AAD field of aead.epoch_keys is the same value.
    assert_eq!(
        hex(&aad),
        record("aead.epoch_keys").get("inputs").get("aad").str()
    );
}

#[test]
fn alice_pool_aad_matches_vector_and_prekey_aad() {
    let r = record("alice_pool_aad");
    let i = r.get("inputs");
    assert_eq!(i.get("same_as").str(), "prekeys_aad");
    let id: [u8; 4] = i.get("key_id").array();
    let aad = alice_pool_aad(&id);
    assert_eq!(aad.len(), 29);
    check("alice_pool_aad", &aad);
    assert_eq!(aad, prekey_aad(&id));
    check("prekeys_aad", &prekey_aad(&id));
}

#[test]
fn aead_epoch_keys_seal_and_open() {
    let e = epoch();
    // The wrapper of the vector is the one the code derives.
    let r = record("aead.epoch_keys");
    let w = epoch_wrapper(&kek(), &e.contact, &e.epoch_id);
    assert_eq!(
        hex(w.expose_secret()),
        r.get("inputs").get("wrapper_key").str()
    );
    assert_eq!(hex(&e.sealed[32..]), r.get("tag").str());
    assert_eq!(hex(&e.sealed[..32]), r.get("ciphertext").str());

    let sealed = seal_e(&e);
    assert_eq!(hex(&sealed), hex(&e.sealed), "aead.epoch_keys: ct||tag");
    check("aead.epoch_keys", &sealed);

    let ck = open_e(&e, e.idx, &e.sealed).unwrap();
    assert_eq!(hex(ck.expose_secret()), hex(&e.ck));
}

#[test]
fn aead_send_queue_seal_and_open() {
    let q = queue();
    let r = record("aead.send_queue");
    let w = send_queue_wrapper(&kek(), &q.contact, &q.msg_id);
    assert_eq!(
        hex(w.expose_secret()),
        r.get("inputs").get("wrapper_key").str()
    );
    assert_eq!(hex(&q.ct_tag[q.ct_tag.len() - 16..]), r.get("tag").str());

    let blob =
        seal_send_queue_payload(&kek(), &q.contact, &q.msg_id, &q.nonce, &q.payload).unwrap();
    // payload column = nonce || ct || tag
    assert_eq!(blob.len(), 12 + q.payload.len() + 16);
    assert_eq!(&blob[..12], q.nonce.as_slice());
    assert_eq!(hex(&blob[12..]), hex(&q.ct_tag));
    check("aead.send_queue", &blob[12..]);

    assert_eq!(open_q(&q, &blob).unwrap(), q.payload);
}

// ----------------------------------------------------------------------------- negative tests

#[test]
fn epoch_tampered_ciphertext_is_refused() {
    let e = epoch();
    let want = WrapError::Open {
        table: "epoch_keys",
        text: EPOCH_TEXT,
    };
    for pos in [0usize, 31, 32, 47] {
        let mut ct = e.sealed;
        ct[pos] ^= 1;
        let err = open_e(&e, e.idx, &ct)
            .err()
            .unwrap_or_else(|| panic!("byte {pos} accepted"));
        assert_eq!(err, want, "byte {pos}");
        assert_eq!(err.to_string(), EPOCH_TEXT);
    }
}

#[test]
fn epoch_changed_last_msg_index_is_refused() {
    let e = epoch();
    let err = open_e(&e, e.idx + 1, &e.sealed).expect_err("accepted");
    assert!(matches!(
        err,
        WrapError::Open {
            table: "epoch_keys",
            ..
        }
    ));
}

#[test]
fn epoch_wrong_kek_nonce_contact_are_refused() {
    let e = epoch();
    let other = Key32::from_array([0x5a; 32]);
    assert!(matches!(
        open_epoch_ck(
            &other,
            &e.contact,
            &e.epoch_id,
            e.idx,
            e.active,
            e.created,
            &e.nonce,
            &e.sealed
        ),
        Err(WrapError::Open { .. })
    ));
    let mut nonce = e.nonce;
    nonce[0] ^= 1;
    assert!(matches!(
        open_epoch_ck(
            &kek(),
            &e.contact,
            &e.epoch_id,
            e.idx,
            e.active,
            e.created,
            &nonce,
            &e.sealed
        ),
        Err(WrapError::Open { .. })
    ));
    let mut contact = e.contact;
    contact[0] ^= 1;
    assert!(matches!(
        open_epoch_ck(
            &kek(),
            &contact,
            &e.epoch_id,
            e.idx,
            e.active,
            e.created,
            &e.nonce,
            &e.sealed
        ),
        Err(WrapError::Open { .. })
    ));
}

#[test]
fn send_queue_tampered_blob_is_refused() {
    let q = queue();
    let blob =
        seal_send_queue_payload(&kek(), &q.contact, &q.msg_id, &q.nonce, &q.payload).unwrap();
    let want = WrapError::Open {
        table: "send_queue",
        text: QUEUE_TEXT,
    };
    // nonce byte, ciphertext byte, tag byte
    for pos in [0usize, 12, blob.len() - 1] {
        let mut b = blob.clone();
        b[pos] ^= 1;
        let err = open_q(&q, &b)
            .err()
            .unwrap_or_else(|| panic!("byte {pos} accepted"));
        assert_eq!(err, want, "byte {pos}");
        assert_eq!(err.to_string(), QUEUE_TEXT);
    }
    // Another msg_id (AAD and wrapper) is refused too.
    let mut id = q.msg_id;
    id[0] ^= 1;
    assert_eq!(
        open_send_queue_payload(&kek(), &q.contact, &id, &blob).err(),
        Some(want)
    );
}

#[test]
fn send_queue_short_blobs_are_refused() {
    let q = queue();
    let want = WrapError::Open {
        table: "send_queue",
        text: QUEUE_TEXT,
    };
    let blob =
        seal_send_queue_payload(&kek(), &q.contact, &q.msg_id, &q.nonce, &q.payload).unwrap();
    for len in [0usize, 5, 11, 12, 27] {
        assert_eq!(open_q(&q, &blob[..len]).err(), Some(want), "len {len}");
    }
    // The 28-byte minimum is an empty plaintext: sealed it opens, a forged one does not.
    let empty = seal_send_queue_payload(&kek(), &q.contact, &q.msg_id, &q.nonce, &[]).unwrap();
    assert_eq!(empty.len(), 28);
    assert_eq!(open_q(&q, &empty).unwrap(), Vec::<u8>::new());
    assert_eq!(open_q(&q, &[0u8; 28]).err(), Some(want));
}

// ------------------------------------------------------------------------------------ roundtrip

#[test]
fn roundtrip_with_a_fixed_random_nonce() {
    let nonce: [u8; 12] = [
        0x8f, 0x13, 0xa7, 0x5c, 0xe2, 0x09, 0x41, 0xd6, 0x77, 0xb0, 0x3a, 0x6e,
    ];
    let e = epoch();
    let ck = Key32::from_array([0xc7; 32]);
    let ct = seal_epoch_ck(&kek(), &e.contact, &e.epoch_id, 3, 10, 5, &nonce, &ck).unwrap();
    let back = open_epoch_ck(&kek(), &e.contact, &e.epoch_id, 3, 10, 5, &nonce, &ct).unwrap();
    assert_eq!(back.expose_secret(), ck.expose_secret());

    let q = queue();
    for payload in [vec![], vec![0u8], (0..=255u8).cycle().take(1000).collect()] {
        let blob =
            seal_send_queue_payload(&kek(), &q.contact, &q.msg_id, &nonce, &payload).unwrap();
        assert_eq!(blob.len(), payload.len() + 28);
        assert_eq!(open_q(&q, &blob).unwrap(), payload);
    }
}
