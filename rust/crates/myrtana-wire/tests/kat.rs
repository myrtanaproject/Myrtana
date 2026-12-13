//! Known-answer tests of the packet encoding (port of `crypto\v2\test_wire_kat.py`) and of the
//! signed errors 0x10–0x14 (`vectors\errors_0x10_0x14.json`, as `test_b2_pkgE_kat.py`).
//!
//! As in Python: the inputs are synthetic (SHA-256 of labels `myrtana-kat116-<field>`, TEST
//! values); an independent encoder written here from the specification is compared with the
//! literal packets, then the builders and `signed_*` of the crate, then the parser. The signature
//! bytes are the literals of the Python test; their validity is taken from the recorded Python
//! oracle (Ed25519 itself is stage 3.6).

mod common;

use common::{RecordedOracle, hex, sha256, unhex};
use myrtana_wire::{self as w, ErrorRef, Ik, Keys, MsgId, Nonce, Sig, SignatureReason};

fn h(label: &str) -> [u8; 32] {
    sha256(format!("myrtana-kat116-{label}").as_bytes())
}

fn ik_a() -> Ik {
    unhex("283bd0506700e09fed207896e6ec02fd82c7411a7089b76159162d69cd592fd9")
        .try_into()
        .unwrap()
}

fn ik_b() -> Ik {
    unhex("c452434c4e60a4a528de10c9c1d07db4231a2f6eab24ec10182f7796fbcad938")
        .try_into()
        .unwrap()
}

fn nonce_a() -> Nonce {
    h("nonce_A")
}

fn msg_id() -> MsgId {
    h("msg_id")[..16].try_into().unwrap()
}

fn epoch_id() -> [u8; 16] {
    h("epoch_id")[..16].try_into().unwrap()
}

const CREATED_AT: u64 = 1700000000123;

/// 100 test records: KEY_ID (4 BE, 0x01000000+i) || SHA-256 of a label.
fn keys() -> Box<Keys> {
    let v: Vec<u8> = (0..100u32)
        .flat_map(|i| {
            let mut e = (0x01000000 + i).to_be_bytes().to_vec();
            e.extend_from_slice(&h(&format!("k-{i}")));
            e
        })
        .collect();
    v.into_boxed_slice().try_into().unwrap()
}

fn sig_of(pkt: &[u8]) -> Sig {
    pkt[pkt.len() - 64..].try_into().unwrap()
}

const DOMAIN: &[u8] = b"MYRTANA-v2";

const KAT_REQ_BUNDLE: &str = concat!(
    "0201283bd0506700e09fed207896e6ec02fd82c7411a7089b76159162d69cd592fd9",
    "c452434c4e60a4a528de10c9c1d07db4231a2f6eab24ec10182f7796fbcad938",
    "0000018bcfe5687b",
    "6393dcf1353bf168b5314893651b0d97078af0cce02aa7923b340db0a43f9c1b",
    "01",
    "c41782fef8c390ccba09565d0c75090405f72f7b821814650a2091fe2cc2dc561be90dd96cb5d5fba352a2f334dcd481863d384cafe94b41a016d3325b98180b"
);

const KAT_REQ_CONTACT: &str = concat!(
    "0204283bd0506700e09fed207896e6ec02fd82c7411a7089b76159162d69cd592fd9",
    "0000018bcfe5687b",
    "6393dcf1353bf168b5314893651b0d97078af0cce02aa7923b340db0a43f9c1b",
    "9e3938eff6d023a6982e9bcb112c80d396aa1b9d27e6e5e258857d024631685491e04e537effa5e8bcbb7dc10bc99201aa1cde582c298c668286dca277d40d08"
);

const KAT_ENV_INIT: &str = concat!(
    "0200283bd0506700e09fed207896e6ec02fd82c7411a7089b76159162d69cd592fd9",
    "b2867f67d292fb53ed9f68d862fe53a2",
    "0001",
    "8eaed60e09afefe2d12ede277a0ffcaa",
    "0000018bcfe5687b",
    "01",
    "0a0b0c0d",
    "97496a5ab792a643cf93d164836c83f2fd6c8c2f8309a799098dbb2ec0c7c7db",
    "78b1961514b5e9b5f27dcd32ec033f31f6076f89",
    "7c17b35a648d5403a02048d701357b1c",
    "9588edaba377b54f780b07c46944955c5c45210aee9a7cbf53f20e87b4bfb72e2ab7a8ed02415310570de2aa1c62c0f7171f5fd3be0e29e34d8a7cd8fc7f530b"
);

const KAT_ENV_PLAIN: &str = concat!(
    "0200283bd0506700e09fed207896e6ec02fd82c7411a7089b76159162d69cd592fd9",
    "b2867f67d292fb53ed9f68d862fe53a2",
    "0002",
    "8eaed60e09afefe2d12ede277a0ffcaa",
    "0000018bcfe5687b",
    "00",
    "78b1961514b5e9b5f27dcd32ec033f31f6076f89",
    "7c17b35a648d5403a02048d701357b1c",
    "7156257648a28a4dc8c06fa9ec534b2e2130900a0ff0c70939fe6e28a99dc8a14e4571f1c909bbbbc238bec41676a6606d1fa23dad83a9efb5530be19c1ab908"
);

const KAT_ACK_NO_BLOCK: &str = concat!(
    "0203c452434c4e60a4a528de10c9c1d07db4231a2f6eab24ec10182f7796fbcad938",
    "8eaed60e09afefe2d12ede277a0ffcaa",
    "00",
    "00",
    "913786f2375d5320b582803e6b19e703bfb85ddb991115ca733c375e797c337ad12e35d8e85b7365ce06c6ba38009ea688e19d9dcc9a0649727593522f2ef708"
);

/// Large packets: (header, signature, SHA-256 of the whole packet).
const KAT_RES_BUNDLE: (&str, &str, &str) = (
    "0202c452434c4e60a4a528de10c9c1d07db4231a2f6eab24ec10182f7796fbcad9386393dcf1353bf168b5314893651b0d97078af0cce02aa7923b340db0a43f9c1b0164",
    "e7b60d9f390defe139822ac02da780eac524b88a9001109730d215570ef28225823908f31699880563fe3caae6c2f55a2b09de0a847c41636f5408d314734607",
    "24768a9eeeee34e0b23c5d80c4818ffa015121b1cdc56f60db20903700148a15",
);
const KAT_RES_CONTACT: (&str, &str, &str) = (
    "0205c452434c4e60a4a528de10c9c1d07db4231a2f6eab24ec10182f7796fbcad9386393dcf1353bf168b5314893651b0d97078af0cce02aa7923b340db0a43f9c1b64",
    "d324f2e6a2bd7714ed0e890791260d11fc658e760aceaf48d602d35f5e05b94df6c0a438ba5fcb74f2b495b13f7b382114d11062aee2f7c876f5e034935afb05",
    "e0535be33b037299e0ad4f2810466e11d8880de376db2acb570684ebcfb57287",
);
const KAT_ACK_BLOCK: (&str, &str, &str) = (
    "0203c452434c4e60a4a528de10c9c1d07db4231a2f6eab24ec10182f7796fbcad9388eaed60e09afefe2d12ede277a0ffcaa0003",
    "0c8811aad5b0e4815c2351bb3172a659a8f535f5b40c5b7c6acdc94acc44119a7665788b860d880c541747e681f31f9e2be1116c97f38976210b077a3abcba06",
    "00cf010d7188da86edcb7b5d0854a8149d16bdca37743ca5a3226478b6e1c8c0",
);

// ---------------------------------------------------------------- independent encoders

fn enc_envelope(
    msg_index: u16,
    flags: u8,
    payload: &[u8],
    sig: &[u8],
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let header = [
        &[0x02u8, 0x00][..],
        &ik_a(),
        &epoch_id(),
        &msg_index.to_be_bytes(),
        &msg_id(),
        &CREATED_AT.to_be_bytes(),
        &[flags],
    ]
    .concat();
    let tbs = [DOMAIN, &[0x00], &header, payload].concat();
    let pkt = [&header[..], payload, sig].concat();
    (header, tbs, pkt)
}

#[test]
fn keys_block_size() {
    assert_eq!(keys().len(), 3600);
    assert_eq!(keys().len(), w::KEYS_LEN);
}

fn check_envelope(kat: &str, msg_index: u16, flags: u8, payload: &[u8], key_id: Option<u32>) {
    let kat = unhex(kat);
    let (header, tbs, pkt) = enc_envelope(msg_index, flags, payload, &kat[kat.len() - 64..]);
    assert_eq!(header.len(), 77);
    assert_eq!(pkt.len(), 77 + payload.len() + 64);
    assert_eq!(tbs.len(), 10 + 1 + 77 + payload.len());
    assert_eq!(pkt, kat, "independent encoder == literal");
    let built = w::build_envelope_header(
        &ik_a(),
        &epoch_id(),
        msg_index,
        &msg_id(),
        CREATED_AT,
        flags,
    )
    .unwrap();
    assert_eq!(&built[..], &header[..]);
    assert_eq!(w::signed_envelope(&built, payload), tbs);
    assert_eq!(w::build_envelope(&built, payload, &sig_of(&kat)), kat);
    let env = w::parse_envelope(&kat).unwrap();
    assert_eq!(env.ik_s, ik_a());
    assert_eq!(env.epoch_id, epoch_id());
    assert_eq!(env.msg_index, msg_index);
    assert_eq!(env.msg_id, msg_id());
    assert_eq!(env.created_at, CREATED_AT);
    assert_eq!(env.flags, flags);
    assert_eq!(&env.header[..], &header[..]);
    assert_eq!(env.payload, payload);
    assert_eq!(env.sig, sig_of(&kat));
    assert_eq!(env.key_id, key_id);
    if key_id.is_some() {
        assert_eq!(
            env.hpke_encap.as_ref().map(|e| &e[..]),
            Some(&payload[4..36])
        );
        assert_eq!(env.body, &payload[36..]);
    } else {
        assert_eq!(env.hpke_encap, None);
        assert_eq!(env.body, payload);
    }
    let v = w::verify_envelope(&RecordedOracle::load(), &kat).unwrap();
    assert_eq!(v, env);
}

#[test]
fn kat_envelope_epoch_init() {
    let p = [
        &0x0A0B0C0Du32.to_be_bytes()[..],
        &h("encap"),
        &h("ct")[..20],
        &h("mac")[..16],
    ]
    .concat();
    check_envelope(KAT_ENV_INIT, 1, 0x01, &p, Some(0x0A0B0C0D));
    assert_eq!(unhex(KAT_ENV_INIT).len(), 213);
}

#[test]
fn kat_envelope_plain() {
    let p = [&h("ct")[..20], &h("mac")[..16]].concat();
    check_envelope(KAT_ENV_PLAIN, 2, 0x00, &p, None);
    assert_eq!(unhex(KAT_ENV_PLAIN).len(), 177);
}

#[test]
fn min_lengths_from_spec() {
    assert_eq!(w::ENVELOPE_MIN_LEN, 77 + 16 + 64);
    assert_eq!(77 + w::EPOCH_INIT_MIN_PAYLOAD + 64, 193);
}

#[test]
fn kat_req_bundle() {
    let kat = unhex(KAT_REQ_BUNDLE);
    let body = [
        &ik_a()[..],
        &ik_b(),
        &CREATED_AT.to_be_bytes(),
        &nonce_a(),
        &[0x01],
    ]
    .concat();
    let tbs = [DOMAIN, &[0x01], &body].concat();
    let sig = sig_of(&kat);
    assert_eq!(tbs.len(), 116);
    assert_eq!([&[0x02u8, 0x01][..], &body, &sig].concat(), kat);
    assert_eq!(kat.len(), 171);
    assert_eq!(
        w::signed_req_bundle(&ik_a(), &ik_b(), CREATED_AT, &nonce_a(), 0x01),
        tbs
    );
    assert_eq!(
        w::build_req_bundle(&ik_a(), &ik_b(), CREATED_AT, &nonce_a(), 0x01, &sig).unwrap(),
        kat
    );
    let r = w::parse_req_bundle(&kat).unwrap();
    assert_eq!(
        (r.ik_a, r.ik_b, r.created_at, r.nonce_a, r.flags, r.sig),
        (ik_a(), ik_b(), CREATED_AT, nonce_a(), 0x01, sig)
    );
    let o = RecordedOracle::load();
    assert_eq!(w::verify_req_bundle(&o, &kat, &ik_b()).unwrap(), r);
    assert_eq!(
        w::verify_req_bundle(&o, &kat, &ik_a()),
        Err(w::VerifyError::Signature(SignatureReason::WrongRecipient))
    );
}

#[test]
fn kat_res_bundle() {
    let k = keys();
    let (head, sig, digest) = KAT_RES_BUNDLE;
    let sig: Sig = unhex(sig).try_into().unwrap();
    let tbs = [
        DOMAIN,
        &[0x02],
        &ik_a(),
        &ik_b(),
        &nonce_a(),
        &[0x01, 100],
        &k[..],
    ]
    .concat();
    let pkt = [
        &[0x02u8, 0x02][..],
        &ik_b(),
        &nonce_a(),
        &[0x01, 100],
        &k[..],
        &sig,
    ]
    .concat();
    assert_eq!(tbs.len(), 3709);
    assert_eq!(pkt.len(), 3732);
    assert_eq!(pkt[..68], unhex(head));
    assert_eq!(hex(&sha256(&pkt)), digest);
    assert_eq!(
        w::signed_res_bundle(&ik_a(), &ik_b(), &nonce_a(), 0x01, &k),
        tbs
    );
    assert_eq!(
        w::build_res_bundle(&ik_b(), &nonce_a(), 0x01, &k, &sig).unwrap(),
        pkt
    );
    let r = w::parse_res_bundle(&pkt).unwrap();
    assert_eq!(
        (r.ik_b, r.nonce_a, r.flags, &r.keys, r.sig),
        (ik_b(), nonce_a(), 0x01, &k, sig)
    );
    assert_eq!(
        w::verify_res_bundle(&RecordedOracle::load(), &pkt, &ik_a()).unwrap(),
        r
    );
}

#[test]
fn kat_ack_no_block() {
    let kat = unhex(KAT_ACK_NO_BLOCK);
    let sig = sig_of(&kat);
    let tbs = [DOMAIN, &[0x03], &ik_a(), &ik_b(), &msg_id(), &[0x00, 0x00]].concat();
    assert_eq!(
        [&[0x02u8, 0x03][..], &ik_b(), &msg_id(), &[0, 0], &sig].concat(),
        kat
    );
    assert_eq!(kat.len(), 116);
    assert_eq!(
        w::signed_ack_bundle(&ik_a(), &ik_b(), &msg_id(), 0, 0, &[]),
        tbs
    );
    assert_eq!(
        w::build_ack_bundle(&ik_b(), &msg_id(), 0, 0, &[], &sig).unwrap(),
        kat
    );
    let a = w::parse_ack_bundle(&kat).unwrap();
    assert_eq!(
        (a.ik_b, a.msg_id, a.ack_kind, a.flags, a.block.len(), a.sig),
        (ik_b(), msg_id(), 0, 0, 0, sig)
    );
    assert_eq!(
        w::verify_ack_bundle(&RecordedOracle::load(), &kat, &ik_a()).unwrap(),
        a
    );
}

#[test]
fn kat_ack_with_block() {
    let block = [&nonce_a()[..], &[100], &keys()[..]].concat();
    assert_eq!(block.len(), 3633);
    let (head, sig, digest) = KAT_ACK_BLOCK;
    let sig: Sig = unhex(sig).try_into().unwrap();
    let tbs = [
        DOMAIN,
        &[0x03],
        &ik_a(),
        &ik_b(),
        &msg_id(),
        &[0x00, 0x03],
        &block,
    ]
    .concat();
    let pkt = [
        &[0x02u8, 0x03][..],
        &ik_b(),
        &msg_id(),
        &[0x00, 0x03],
        &block,
        &sig,
    ]
    .concat();
    assert_eq!(pkt.len(), 3749);
    assert_eq!(pkt[..52], unhex(head));
    assert_eq!(hex(&sha256(&pkt)), digest);
    assert_eq!(
        w::signed_ack_bundle(&ik_a(), &ik_b(), &msg_id(), 0, 0x03, &block),
        tbs
    );
    assert_eq!(
        w::build_ack_bundle(&ik_b(), &msg_id(), 0, 0x03, &block, &sig).unwrap(),
        pkt
    );
    let a = w::parse_ack_bundle(&pkt).unwrap();
    assert_eq!(
        (a.ik_b, a.msg_id, a.ack_kind, a.flags, &a.block, a.sig),
        (ik_b(), msg_id(), 0, 0x03, &block, sig)
    );
    assert_eq!(
        w::verify_ack_bundle(&RecordedOracle::load(), &pkt, &ik_a()).unwrap(),
        a
    );
}

#[test]
fn kat_ack_kind_duplicate_byte() {
    let mut pkt = unhex(KAT_ACK_NO_BLOCK);
    pkt[50] = 0x01;
    assert_eq!(w::parse_ack_bundle(&pkt).unwrap().ack_kind, 0x01);
}

#[test]
fn kat_req_contact() {
    let kat = unhex(KAT_REQ_CONTACT);
    let sig = sig_of(&kat);
    let body = [&CREATED_AT.to_be_bytes()[..], &nonce_a()].concat();
    let tbs = [DOMAIN, &[0x04], &ik_a(), &body].concat();
    assert_eq!(tbs.len(), 83);
    assert_eq!([&[0x02u8, 0x04][..], &ik_a(), &body, &sig].concat(), kat);
    assert_eq!(kat.len(), 138);
    assert_eq!(w::signed_req_contact(&ik_a(), CREATED_AT, &nonce_a()), tbs);
    assert_eq!(
        w::build_req_contact(&ik_a(), CREATED_AT, &nonce_a(), &sig),
        kat
    );
    let r = w::parse_req_contact(&kat).unwrap();
    assert_eq!(
        (r.ik_a, r.created_at, r.nonce_a, r.sig),
        (ik_a(), CREATED_AT, nonce_a(), sig)
    );
    assert_eq!(
        w::verify_req_contact(&RecordedOracle::load(), &kat).unwrap(),
        r
    );
}

#[test]
fn kat_res_contact() {
    let k = keys();
    let (head, sig, digest) = KAT_RES_CONTACT;
    let sig: Sig = unhex(sig).try_into().unwrap();
    let tbs = [
        DOMAIN,
        &[0x05],
        &ik_a(),
        &ik_b(),
        &nonce_a(),
        &[100],
        &k[..],
    ]
    .concat();
    let pkt = [
        &[0x02u8, 0x05][..],
        &ik_b(),
        &nonce_a(),
        &[100],
        &k[..],
        &sig,
    ]
    .concat();
    assert_eq!(tbs.len(), 3708);
    assert_eq!(pkt.len(), 3731);
    assert_eq!(pkt[..67], unhex(head));
    assert_eq!(hex(&sha256(&pkt)), digest);
    assert_eq!(w::signed_res_contact(&ik_a(), &ik_b(), &nonce_a(), &k), tbs);
    assert_eq!(w::build_res_contact(&ik_b(), &nonce_a(), &k, &sig), pkt);
    let r = w::parse_res_contact(&pkt).unwrap();
    assert_eq!(
        (r.ik_b, r.nonce_a, &r.keys, r.sig),
        (ik_b(), nonce_a(), &k, sig)
    );
    assert_eq!(
        w::verify_res_contact(&RecordedOracle::load(), &pkt, &ik_a()).unwrap(),
        r
    );
}

// ---------------------------------------------------------------- errors_0x10_0x14.json

/// All values of `"key": "..."` or `"key": 123` in document order (a minimal reader for this
/// one flat-structured file; no JSON dependency).
fn json_values<'a>(text: &'a str, key: &str) -> Vec<&'a str> {
    let pat = format!("\"{key}\": ");
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find(&pat) {
        rest = &rest[i + pat.len()..];
        let v = if let Some(s) = rest.strip_prefix('"') {
            &s[..s.find('"').unwrap()]
        } else {
            let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap();
            &rest[..end]
        };
        out.push(v);
    }
    out
}

#[test]
fn errors_vector_file() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("vectors")
        .join("errors_0x10_0x14.json");
    let text = std::fs::read_to_string(&path).unwrap();
    let alice: Ik = unhex(json_values(&text, "alice_ik_hex")[0])
        .try_into()
        .unwrap();
    let bob: Ik = unhex(json_values(&text, "bob_ik_hex")[0])
        .try_into()
        .unwrap();
    let types = json_values(&text, "type");
    let lengths = json_values(&text, "length");
    let signed = json_values(&text, "signed_data_hex");
    let sigs = json_values(&text, "signature_hex");
    let packets = json_values(&text, "packet_hex");
    assert_eq!(types, ["0x10", "0x11", "0x12", "0x13", "0x14"]);
    assert_eq!(lengths, ["134", "130", "132", "134", "114"]);
    let mut nonces = json_values(&text, "nonce_a").into_iter();
    let mut msg_ids = json_values(&text, "msg_id").into_iter();
    let mut epochs = json_values(&text, "epoch_id").into_iter();
    let retry: u32 = json_values(&text, "retry_after_s")[0].parse().unwrap();
    let msg_index: u16 = json_values(&text, "msg_index")[0].parse().unwrap();
    let key_id: u32 = json_values(&text, "key_id")[0].parse().unwrap();
    let a32 = |it: &mut std::vec::IntoIter<&str>| -> [u8; 32] {
        unhex(it.next().unwrap()).try_into().unwrap()
    };
    let n = a32(&mut nonces);
    let refs = [
        ErrorRef::RateLimited {
            nonce_a: n,
            retry_after_s: retry,
        },
        ErrorRef::StaleRequest {
            nonce_a: a32(&mut nonces),
        },
        ErrorRef::EpochExceeded {
            msg_id: unhex(msg_ids.next().unwrap()).try_into().unwrap(),
            epoch_id: unhex(epochs.next().unwrap()).try_into().unwrap(),
            msg_index,
        },
        ErrorRef::KeyLost {
            msg_id: unhex(msg_ids.next().unwrap()).try_into().unwrap(),
            epoch_id: unhex(epochs.next().unwrap()).try_into().unwrap(),
            key_id,
        },
        ErrorRef::Expired {
            msg_id: unhex(msg_ids.next().unwrap()).try_into().unwrap(),
        },
    ];
    let o = RecordedOracle::load();
    for (i, r) in refs.iter().enumerate() {
        let t = r.ptype();
        assert_eq!(format!("0x{t:02x}"), types[i]);
        let pkt = unhex(packets[i]);
        assert_eq!(Some(pkt.len()), w::err_len(t));
        assert_eq!(hex(&w::signed_error(r, &bob, &alice)), signed[i]);
        let sig: Sig = unhex(sigs[i]).try_into().unwrap();
        assert_eq!(w::build_error(&bob, r, &sig), pkt);
        let p = w::parse_error(&pkt).unwrap();
        assert_eq!((p.ptype, p.signer, &p.ref_, p.sig), (t, bob, r, sig));
        assert_eq!(w::verify_error(&o, &pkt, &alice).unwrap(), p);
        assert_eq!(
            w::verify_error(&o, &pkt, &bob),
            Err(w::VerifyError::Signature(SignatureReason::BadSignature))
        );
        for bad in [&pkt[..pkt.len() - 1], &[&pkt[..], &[0]].concat()[..]] {
            assert_eq!(
                w::parse_error(bad).unwrap_err().to_string(),
                format!(
                    "type 0x{t:02x}: length {}, expected {}",
                    bad.len(),
                    pkt.len()
                )
            );
        }
    }
}

#[test]
fn verify_parses_before_checking_the_peer_key() {
    let kat = unhex(KAT_REQ_BUNDLE);
    let o = RecordedOracle::load();
    assert_eq!(
        w::verify_req_bundle(&o, &kat, &ik_b()[..31]),
        Err(w::VerifyError::PeerKeyLength)
    );
    assert!(matches!(
        w::verify_req_bundle(&o, &kat[..170], &ik_b()[..31]),
        Err(w::VerifyError::Parse(_))
    ));
}
