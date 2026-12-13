//! Differential replay of the Python behaviour of `wire.py` / `wire_verify.py`.
//!
//! `tests\data\` was produced by `tests\data\gen_wire_corpus.py` with the Python project's
//! modules (copied, unchanged) under CPython 3.14.7 + cryptography 51.0.0. The generator wraps
//! every `parse_*` / `verify_*` entry point and `ed25519_lib.check_signature`, runs the Python
//! suites `test_wire`, `test_wire_boundaries_pytest`, `test_wire_kat`, `test_wire_verify`,
//! `test_b2_pkgE_kat` (all must pass), then 200 inputs per target from the `fuzz_wire.py`
//! generator (seed 180; inputs whose encoding exceeds 1500 characters are left out). Each top-level
//! call is one line of `cases.txt`:
//!
//! `fn \t peer-hex|- \t input \t outcome \t text \t describe`
//!
//! * input: `r:<hex>` or `b:<base>:<len>:<off=hex,...>:<append-hex>` (a patch of `bases.txt` line
//!   `<base>`, truncated or extended to `<len>`);
//! * outcome: `ok` (then `describe` must match), `parse` (the `ParseError` text must match
//!   byte-for-byte), `sig` (the `SignatureError.reason` code must match), `value` (the
//!   `ValueError` of a counterparty key that is not 32 bytes).
//!
//! `verify_*` run with [`common::RecordedOracle`]: the Ed25519 verdict for exactly the
//! (key, signed bytes, signature) triple that Python checked. A miss panics, so the test also
//! proves that the Rust signed data are byte-identical to Python's for every case.

mod common;

use common::{Describe, RecordedOracle, data_file, unhex};
use myrtana_wire::{self as w, ParseError, VerifyError};
use std::collections::BTreeMap;

fn decode_input(spec: &str, bases: &[Vec<u8>]) -> Vec<u8> {
    if let Some(h) = spec.strip_prefix("r:") {
        return unhex(h);
    }
    let rest = spec.strip_prefix("b:").expect("input spec");
    let f: Vec<&str> = rest.split(':').collect();
    assert_eq!(f.len(), 4, "input spec {spec}");
    let base = &bases[f[0].parse::<usize>().unwrap()];
    let len: usize = f[1].parse().unwrap();
    let mut out = base[..len.min(base.len())].to_vec();
    if !f[2].is_empty() {
        for p in f[2].split(',') {
            let (off, v) = p.split_once('=').unwrap();
            out[off.parse::<usize>().unwrap()] = u8::from_str_radix(v, 16).unwrap();
        }
    }
    out.extend_from_slice(&unhex(f[3]));
    assert_eq!(out.len(), len, "input spec {spec}");
    out
}

/// The outcome of one call in the corpus vocabulary.
enum Got {
    Ok(String),
    Parse(ParseError),
    Sig(&'static str),
    Value,
    Unavailable,
}

fn from_parse<T: Describe>(r: Result<T, ParseError>) -> Got {
    match r {
        Ok(v) => Got::Ok(v.describe()),
        Err(e) => Got::Parse(e),
    }
}

fn from_verify<T: Describe>(r: Result<T, VerifyError>) -> Got {
    match r {
        Ok(v) => Got::Ok(v.describe()),
        Err(VerifyError::Parse(e)) => Got::Parse(e),
        Err(VerifyError::Signature(s)) => Got::Sig(s.code()),
        Err(VerifyError::PeerKeyLength) => Got::Value,
        Err(VerifyError::LibraryUnavailable) => Got::Unavailable,
    }
}

fn run(fname: &str, data: &[u8], peer: &[u8], o: &RecordedOracle) -> Got {
    match fname {
        "parse_req_bundle" => from_parse(w::parse_req_bundle(data)),
        "parse_res_bundle" => from_parse(w::parse_res_bundle(data)),
        "parse_ack_bundle" => from_parse(w::parse_ack_bundle(data)),
        "parse_req_contact" => from_parse(w::parse_req_contact(data)),
        "parse_res_contact" => from_parse(w::parse_res_contact(data)),
        "parse_error" => from_parse(w::parse_error(data)),
        "parse_envelope" => from_parse(w::parse_envelope(data)),
        "verify_req_bundle" => from_verify(w::verify_req_bundle(o, data, peer)),
        "verify_res_bundle" => from_verify(w::verify_res_bundle(o, data, peer)),
        "verify_ack_bundle" => from_verify(w::verify_ack_bundle(o, data, peer)),
        "verify_req_contact" => from_verify(w::verify_req_contact(o, data)),
        "verify_res_contact" => from_verify(w::verify_res_contact(o, data, peer)),
        "verify_error" => from_verify(w::verify_error(o, data, peer)),
        "verify_envelope" => from_verify(w::verify_envelope(o, data)),
        other => panic!("unknown function {other}"),
    }
}

#[test]
fn replay_python_corpus() {
    let bases: Vec<Vec<u8>> = data_file("bases.txt").lines().map(unhex).collect();
    let oracle = RecordedOracle::load();
    let cases = data_file("cases.txt");
    let mut counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut failures = Vec::new();
    for (n, line) in cases.lines().enumerate() {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 6, "cases.txt line {}", n + 1);
        let (fname, peer, input, kind, text, desc) = (f[0], f[1], f[2], f[3], f[4], f[5]);
        let data = decode_input(input, &bases);
        let peer = if peer == "-" { Vec::new() } else { unhex(peer) };
        let got = run(fname, &data, &peer, &oracle);
        let ok = match (kind, &got) {
            ("ok", Got::Ok(d)) => d == desc,
            ("parse", Got::Parse(e)) => e.to_string() == text,
            ("sig", Got::Sig(code)) => *code == text,
            ("value", Got::Value) => text == "counterparty key: 32 bytes",
            _ => false,
        };
        if !ok {
            let got_s = match &got {
                Got::Ok(d) => format!("ok {d}"),
                Got::Parse(e) => format!("parse {e}"),
                Got::Sig(c) => format!("sig {c}"),
                Got::Value => "value".into(),
                Got::Unavailable => "unavailable".into(),
            };
            failures.push(format!(
                "line {}: {fname} len={}: expected {kind} {text}{desc}, got {got_s}",
                n + 1,
                data.len()
            ));
        }
        *counts
            .entry((fname.to_string(), kind.to_string()))
            .or_default() += 1;
    }
    assert!(
        failures.is_empty(),
        "{} mismatches:\n{}",
        failures.len(),
        failures.join("\n")
    );

    // The corpus is complete: a truncated data file fails here.
    let total: usize = counts.values().sum();
    assert_eq!(total, 2426, "{counts:?}");
    assert_eq!(bases.len(), 56);
    assert_eq!(oracle.len(), 688);
    // Every entry point has both accepted and rejected inputs.
    for fname in [
        "parse_req_bundle",
        "parse_res_bundle",
        "parse_ack_bundle",
        "parse_req_contact",
        "parse_res_contact",
        "parse_error",
        "parse_envelope",
        "verify_req_bundle",
        "verify_res_bundle",
        "verify_ack_bundle",
        "verify_req_contact",
        "verify_res_contact",
        "verify_error",
        "verify_envelope",
    ] {
        let key = |k: &str| counts.get(&(fname.to_string(), k.to_string())).copied();
        assert!(key("ok").unwrap_or(0) > 0, "{fname}: no accepted input");
        assert!(key("parse").unwrap_or(0) > 0, "{fname}: no ParseError");
        if fname.starts_with("verify_") {
            assert!(key("sig").unwrap_or(0) > 0, "{fname}: no SignatureError");
        }
    }
}

#[test]
fn corpus_covers_every_reachable_reason() {
    // Every ParseError variant reachable from a parser, and every signature reason that can come
    // out of verify_*, appears at least once in the corpus (bad_length cannot: lengths are fixed).
    let cases = data_file("cases.txt");
    let texts: Vec<(&str, &str)> = cases
        .lines()
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            (f[3], f[4])
        })
        .collect();
    let has = |kind: &str, prefix: &str| {
        texts
            .iter()
            .any(|(k, t)| *k == kind && t.starts_with(prefix))
    };
    for p in [
        "type 0x",
        "unknown version 0x",
        "REQ_BUNDLE: non-zero reserved bits",
        "RES_BUNDLE: non-zero reserved bits",
        "ACK_BUNDLE: non-zero reserved bits",
        "DATA_ENVELOPE: non-zero reserved bits",
        "RES_BUNDLE: count",
        "RES_CONTACT: count",
        "ACK_BUNDLE: count",
        "ACK_BUNDLE: version or type",
        "ACK_BUNDLE: shorter than the header",
        "ACK_BUNDLE: length",
        "ACK_BUNDLE: ack_kind",
        "error: shorter than the header",
        "error: unknown type",
        "DATA_ENVELOPE: length",
        "DATA_ENVELOPE: version",
        "DATA_ENVELOPE: type",
        "DATA_ENVELOPE: payload",
    ] {
        assert!(has("parse", p), "no ParseError starting with {p:?}");
    }
    assert!(
        texts
            .iter()
            .any(|(k, t)| *k == "parse" && t.contains(", expected 0x"))
    );
    for r in w::SignatureReason::ALL {
        if r != w::SignatureReason::BadLength {
            assert!(has("sig", r.code()), "no SignatureError {}", r.code());
        }
    }
}
