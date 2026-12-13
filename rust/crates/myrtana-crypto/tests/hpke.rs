//! HPKE (stage 3.7): `myrtana_crypto::hpke` against `vectors\hpke_vectors.json`, the output of
//! `crypto\v2\hpke.py` (generator `tests\data\gen_hpke_vectors.py`).
//!
//! Correspondence with the Python tests (one Rust test per Python test; the record ids are the
//! cases of that test):
//! - `test_epoch.HpkeSelf.test_sender_and_receiver_export_same_root` -> `self_roundtrip`
//! - `test_epoch.HpkeSelf.test_info_and_label_bind_the_export` -> `info_and_label_bind_the_export`
//! - `test_epoch.HpkeSelf.test_rfc9180_a2_1_vectors` -> `rfc9180_a2_1_vectors`
//! - `test_b2_35f.test_zero_enc_dropped_as_bad_mac_silently` -> `b2_35f_zero_enc_rejected`
//! - `test_b2_35f.test_small_order_enc_dropped_as_bad_mac` -> `b2_35f_one_enc_rejected`
//! - `test_b2_35f.test_prekey_not_consumed_then_valid_envelope_accepted` -> `b2_35f_valid_after_drop`
//! - `test_b2_35g.StdlibHpke.test_x25519_matches_project_public_keys` -> `b2_35g_public_keys`
//! - `test_b2_35g.InitVectorStdlib.test_init_chain_matches_protocol` (+ the vector document) ->
//!   `b2_35g_init_vector`
//! - `test_memory_hygiene.HpkeTests` / `test_t132_memory.HpkeTests` -> `memory_hygiene_cases`
//!   (the `"x" * 32` str case has no Rust counterpart: the API takes `&[u8]`)
//! - edge cases of `hpke.py` without a Python test -> `edge_*`
//!
//! `all_records` checks every record and the totals, so no record can be skipped.

mod common;

use common::{hex, unhex, vector_file};
use myrtana_crypto::CryptoError;
use myrtana_crypto::hpke;
use std::collections::BTreeMap;

const FIELDS: [&str; 21] = [
    "id",
    "source",
    "op",
    "sk_r",
    "pk_r",
    "sk_e",
    "enc",
    "info",
    "exp_ctx",
    "exp_len",
    "expect",
    "error",
    "out_pk",
    "out_enc",
    "out_export",
    "exporter_secret",
    "shared_secret",
    "key_schedule_context",
    "secret",
    "key",
    "base_nonce",
];

/// One record: field -> value (`None` = JSON null; integers kept as their text).
struct Rec(BTreeMap<String, Option<String>>);

impl Rec {
    fn s(&self, k: &str) -> Option<&str> {
        self.0[k].as_deref()
    }
    fn id(&self) -> &str {
        self.s("id").expect("id")
    }
    fn b(&self, k: &str) -> Vec<u8> {
        unhex(
            self.s(k)
                .unwrap_or_else(|| panic!("{}: {k} is null", self.id())),
        )
    }
    fn len(&self) -> usize {
        self.s("exp_len")
            .expect("exp_len")
            .parse()
            .expect("integer")
    }
}

/// A strict reader of the fixed layout written by `gen_hpke_vectors.render()`.
fn records() -> Vec<Rec> {
    let text = vector_file("hpke_vectors.json");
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
                assert_eq!(m.len(), FIELDS.len(), "line {}: {:?}", n + 1, m.keys());
                out.push(Rec(m));
            }
            line => {
                let m = cur.as_mut().expect("field outside an object");
                let (k, v) = line
                    .split_once("\": ")
                    .unwrap_or_else(|| panic!("line {}: {line}", n + 1));
                let k = k.strip_prefix('"').expect("quoted key");
                assert!(FIELDS.contains(&k), "line {}: unknown field {k}", n + 1);
                let v = v.strip_suffix(',').unwrap_or(v);
                let v = if v == "null" {
                    None
                } else if let Some(s) = v.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
                    assert!(!s.contains(['"', '\\']), "line {}: escapes", n + 1);
                    Some(s.to_string())
                } else {
                    assert!(v.bytes().all(|b| b.is_ascii_digit()), "line {}: {v}", n + 1);
                    Some(v.to_string())
                };
                assert!(
                    m.insert(k.to_string(), v).is_none(),
                    "line {}: dup {k}",
                    n + 1
                );
            }
        }
    }
    assert!(cur.is_none(), "unterminated object");
    out
}

/// The Rust error that corresponds to the Python exception `"<class>: <message>"`.
fn expected_error(py: &str) -> CryptoError {
    match py.split_once(": ").expect("<class>: <message>") {
        ("HpkeError", hpke::ERR_PUBLIC_LEN) => CryptoError::Hpke(hpke::ERR_PUBLIC_LEN),
        ("HpkeError", hpke::ERR_PRIVATE_LEN) => CryptoError::Hpke(hpke::ERR_PRIVATE_LEN),
        ("HpkeError", hpke::ERR_DH) => CryptoError::Hpke(hpke::ERR_DH),
        ("ValueError", "HKDF: invalid output length") => CryptoError::HkdfLength,
        ("OverflowError", "int too big to convert") => {
            CryptoError::BadInput(hpke::ERR_EXPORT_I2OSP)
        }
        _ => panic!("unknown Python error {py}"),
    }
}

fn err_eq(r: &Rec, got: CryptoError) -> Result<(), String> {
    let py = r.s("error").ok_or("Rust rejected, Python accepted")?;
    let want = expected_error(py);
    if got != want {
        return Err(format!("error {got:?} ({got}), Python {py}"));
    }
    if let CryptoError::Hpke(text) = got {
        // the HpkeError text is the Python text, byte for byte
        if format!("{got}") != py["HpkeError: ".len()..] {
            return Err(format!("text {text}"));
        }
    }
    Ok(())
}

fn eq(r: &Rec, field: &str, got: &[u8]) -> Result<(), String> {
    let want = r.s(field).ok_or(format!("{field}: Python has no value"))?;
    if hex(got) != want {
        return Err(format!("{field}: {} != Python {want}", hex(got)));
    }
    Ok(())
}

fn check_export(r: &Rec, ctx: &hpke::Context) -> Result<(), String> {
    match ctx.export(&r.b("exp_ctx"), r.len()) {
        Ok(out) => {
            if r.s("out_export").is_none() {
                return Err(format!("export accepted, Python {:?}", r.s("error")));
            }
            eq(r, "out_export", &out)
        }
        Err(e) => {
            if r.s("out_export").is_some() {
                return Err(format!("export rejected: {e}"));
            }
            err_eq(r, e)
        }
    }
}

/// Runs one record against the Rust implementation.
fn check(r: &Rec) -> Result<(), String> {
    let accept = match r.s("expect") {
        Some("accept") => true,
        Some("reject") => false,
        other => panic!("{}: expect {other:?}", r.id()),
    };
    assert_eq!(accept, r.s("error").is_none(), "{}: expect/error", r.id());
    match r.s("op").expect("op") {
        "public" => match hpke::public_from_private(&r.b("sk_r")) {
            Ok(pk) if accept => eq(r, "out_pk", &pk),
            Ok(pk) => Err(format!("accepted ({}), Python rejected", hex(&pk))),
            Err(e) => err_eq(r, e),
        },
        "sender" => match hpke::setup_base_s(&r.b("pk_r"), &r.b("info"), &r.b("sk_e")) {
            Ok((enc, ctx)) => {
                if r.s("out_enc").is_none() {
                    return Err(format!("setup accepted, Python {:?}", r.s("error")));
                }
                eq(r, "out_enc", &enc)?;
                eq(
                    r,
                    "exporter_secret",
                    ctx.test_exporter_secret().expect("sender context"),
                )?;
                check_export(r, &ctx)
            }
            Err(e) => {
                if r.s("out_enc").is_some() {
                    return Err(format!("setup rejected: {e}"));
                }
                err_eq(r, e)
            }
        },
        "receiver" => {
            let (enc, sk_r, info) = (r.b("enc"), r.b("sk_r"), r.b("info"));
            let setup = hpke::setup_base_r(&enc, &sk_r, &info);
            let mid = hpke::test_key_schedule(&enc, &sk_r, &info);
            match (setup, mid) {
                (Ok(ctx), Ok(mid)) => {
                    if r.s("exporter_secret").is_none() {
                        return Err(format!("setup accepted, Python {:?}", r.s("error")));
                    }
                    eq(r, "shared_secret", mid.shared_secret.expose_secret())?;
                    eq(r, "key_schedule_context", &mid.key_schedule_context)?;
                    eq(r, "secret", mid.secret.expose_secret())?;
                    eq(r, "key", mid.key.expose_secret())?;
                    eq(r, "base_nonce", mid.base_nonce.expose_secret())?;
                    eq(r, "exporter_secret", mid.exporter_secret.expose_secret())?;
                    // the library context does not expose its exporter secret
                    assert!(ctx.test_exporter_secret().is_none());
                    check_export(r, &ctx)
                }
                (Err(e), Err(e2)) => {
                    if r.s("exporter_secret").is_some() {
                        return Err(format!("setup rejected: {e}"));
                    }
                    if e != e2 {
                        return Err(format!("setup_base_r {e:?} != test_key_schedule {e2:?}"));
                    }
                    err_eq(r, e)
                }
                (a, b) => Err(format!(
                    "setup_base_r ok={} but test_key_schedule ok={}",
                    a.is_ok(),
                    b.is_ok()
                )),
            }
        }
        other => panic!("{}: op {other}", r.id()),
    }
}

/// Checks the records whose id starts with one of `prefixes`; returns (accepted, rejected).
/// Every record that disagrees with Python is listed in the failure message.
fn run(prefixes: &[&str], source: &str) -> (usize, usize) {
    let all = records();
    let picked: Vec<&Rec> = all
        .iter()
        .filter(|r| prefixes.iter().any(|p| r.id().starts_with(p)))
        .collect();
    assert!(!picked.is_empty(), "no records {prefixes:?}");
    for r in &picked {
        assert!(
            r.s("source").expect("source").starts_with(source),
            "{}: source {:?}",
            r.id(),
            r.s("source")
        );
    }
    let bad: Vec<String> = picked
        .iter()
        .filter_map(|r| check(r).err().map(|e| format!("{}: {e}", r.id())))
        .collect();
    assert!(bad.is_empty(), "Rust != Python:\n{}", bad.join("\n"));
    let acc = picked.iter().filter(|r| r.s("error").is_none()).count();
    (acc, picked.len() - acc)
}

#[test]
fn all_records() {
    let all = records();
    assert_eq!(all.len(), 91);
    let bad: Vec<String> = all
        .iter()
        .filter_map(|r| check(r).err().map(|e| format!("{}: {e}", r.id())))
        .collect();
    assert!(bad.is_empty(), "Rust != Python:\n{}", bad.join("\n"));
    let acc = all.iter().filter(|r| r.s("error").is_none()).count();
    assert_eq!((acc, all.len() - acc), (46, 45));
}

#[test]
fn suite_constants() {
    assert_eq!(
        (hpke::MODE_BASE, hpke::KEM_ID, hpke::KDF_ID, hpke::AEAD_ID),
        (0x00, 0x0020, 0x0001, 0x0003)
    );
    assert_eq!(hpke::KEM_SUITE_ID, *b"KEM\x00\x20");
    assert_eq!(hpke::SUITE_ID, *b"HPKE\x00\x20\x00\x01\x00\x03");
    assert_eq!((hpke::NSECRET, hpke::NH), (32, 32));
}

#[test]
fn self_roundtrip() {
    assert_eq!(
        run(
            &["self-roundtrip-"],
            "test_epoch.HpkeSelf.test_sender_and_receiver"
        ),
        (2, 0)
    );
    let all = records();
    let get = |id: &str| all.iter().find(|r| r.id() == id).expect(id);
    assert_eq!(
        get("self-roundtrip-s").s("out_export"),
        get("self-roundtrip-r").s("out_export")
    );
}

#[test]
fn info_and_label_bind_the_export() {
    assert_eq!(
        run(&["bind-"], "test_epoch.HpkeSelf.test_info_and_label_bind"),
        (4, 0)
    );
    let all = records();
    let exp = |id: &str| {
        all.iter()
            .find(|r| r.id() == id)
            .expect(id)
            .s("out_export")
            .expect("export")
            .to_string()
    };
    let base = exp("bind-base-s");
    assert_eq!(exp("bind-base-r"), base);
    assert_ne!(exp("bind-other-info-r"), base);
    assert_ne!(exp("bind-other-label-s"), base);
}

#[test]
fn rfc9180_a2_1_vectors() {
    assert_eq!(
        run(&["rfc9180-a21-"], "test_epoch.HpkeSelf.test_rfc9180_a2_1"),
        (8, 0)
    );
    // and directly against vectors-rfc.md (the published values, not the Python output)
    let v = common::rfc_section("RFC 9180");
    let h = |k: &str| unhex(&v[k]);
    assert_eq!(
        hex(&hpke::public_from_private(&h("skEm")).unwrap()),
        v["pkEm"]
    );
    assert_eq!(
        hex(&hpke::public_from_private(&h("skRm")).unwrap()),
        v["pkRm"]
    );
    let (enc, cs) = hpke::setup_base_s(&h("pkRm"), &h("info"), &h("skEm")).unwrap();
    assert_eq!(hex(&enc), v["enc"]);
    assert_eq!(
        hex(cs.test_exporter_secret().unwrap()),
        v["exporter_secret"]
    );
    let cr = hpke::setup_base_r(&h("enc"), &h("skRm"), &h("info")).unwrap();
    let mid = hpke::test_key_schedule(&h("enc"), &h("skRm"), &h("info")).unwrap();
    assert_eq!(hex(mid.shared_secret.expose_secret()), v["shared_secret"]);
    assert_eq!(hex(&mid.key_schedule_context), v["key_schedule_context"]);
    assert_eq!(hex(mid.secret.expose_secret()), v["secret"]);
    assert_eq!(hex(mid.key.expose_secret()), v["key"]);
    assert_eq!(hex(mid.base_nonce.expose_secret()), v["base_nonce"]);
    assert_eq!(
        hex(mid.exporter_secret.expose_secret()),
        v["exporter_secret"]
    );
    let text = vector_file("vectors-rfc.md");
    let exports: Vec<(Vec<u8>, usize, String)> = text
        .lines()
        .filter_map(|l| l.strip_prefix("- context: '"))
        .map(|l| {
            let (ctx, rest) = l.split_once("', L: ").unwrap();
            let (len, val) = rest.split_once(", value: ").unwrap();
            (unhex(ctx), len.parse().unwrap(), val.to_string())
        })
        .collect();
    assert_eq!(exports.len(), 3);
    for (ctx, len, val) in exports {
        assert_eq!(hex(&cs.export(&ctx, len).unwrap()), val);
        assert_eq!(hex(&cr.export(&ctx, len).unwrap()), val);
    }
}

#[test]
fn b2_35f_zero_enc_rejected() {
    assert_eq!(
        run(&["35f-zero-enc"], "test_b2_35f.InvalidEncDropped"),
        (0, 1)
    );
    assert_eq!(
        hpke::setup_base_r(&[0u8; 32], &[7u8; 32], b"x").unwrap_err(),
        CryptoError::Hpke("DH: invalid point")
    );
}

#[test]
fn b2_35f_one_enc_rejected() {
    // u = 1 (a small-order point) must be rejected by HPKE: test_b2_35f fails if it is accepted
    assert_eq!(
        run(&["35f-one-enc"], "test_b2_35f.InvalidEncDropped"),
        (0, 1)
    );
    let mut one = [0u8; 32];
    one[0] = 1;
    assert_eq!(
        hpke::setup_base_r(&one, &[7u8; 32], b"x").unwrap_err(),
        CryptoError::Hpke("DH: invalid point")
    );
}

#[test]
fn b2_35f_valid_after_drop() {
    assert_eq!(
        run(&["35f-valid-after-drop-"], "test_b2_35f.InvalidEncDropped"),
        (2, 0)
    );
}

#[test]
fn b2_35g_public_keys() {
    assert_eq!(run(&["35g-pub-"], "test_b2_35g.StdlibHpke"), (2, 0));
}

#[test]
fn b2_35g_init_vector() {
    assert_eq!(run(&["35g-init-"], "test_b2_35g.InitVectorStdlib"), (2, 0));
    let all = records();
    let s = all.iter().find(|r| r.id() == "35g-init-s").unwrap();
    let doc = vector_file("vectors-init-stdlib.md");
    assert!(doc.contains(s.s("out_enc").unwrap()));
    assert!(doc.contains(s.s("out_export").unwrap()));
}

#[test]
fn memory_hygiene_cases() {
    assert_eq!(run(&["mem-"], "test_memory_hygiene.HpkeTests"), (3, 1));
}

#[test]
fn edge_small_order_points() {
    // 7 small-order u (0, 1, two of order 8, p-1, p, p+1) at the recipient and the sender, and
    // the recipient's 7 with bit 255 set: 21 rejections with `DH: invalid point`
    assert_eq!(run(&["small-"], "hpke.py (edge case"), (0, 21));
}

#[test]
fn edge_non_canonical_u() {
    assert_eq!(run(&["noncanon-"], "hpke.py (edge case"), (5, 0));
}

#[test]
fn edge_key_lengths_and_check_order() {
    assert_eq!(run(&["len-", "pub-"], "hpke.py (edge case"), (2, 13));
}

#[test]
fn edge_clamped_private_keys() {
    assert_eq!(run(&["zero-sk-"], "hpke.py (edge case"), (2, 0));
}

#[test]
fn edge_export_lengths_and_info() {
    // L = 1, 32, 255, 8160 accepted; 0, 8161, 65535 (HKDF) and 65536 (I2OSP) rejected at the
    // export, on both sides; empty and 65531-byte info; a 1000-byte exporter context
    assert_eq!(
        run(&["export-len", "info-", "ctx-"], "hpke.py (edge case"),
        (14, 8)
    );
}
