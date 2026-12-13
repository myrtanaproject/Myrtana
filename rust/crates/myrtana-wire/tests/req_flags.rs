//! Task 188, item 3: reserved bits of flags in the REQ_BUNDLE builder (port of
//! `crypto\v2\test_req_bundle_reserved_flags.py`).
//!
//! The builder rejects every flag bit except `FLAG_HARD_RESET` (0x01) with the same error as the
//! parser; 0x00 and 0x01 are assembled as before. The parser rejects a packet with a bad flag
//! assembled by hand, and the shared negative vector `vectors\req_bundle_reserved_flags.json`
//! (the Python test checks the same file).

use myrtana_wire::{
    FLAG_HARD_RESET, Ik, Nonce, Packet, ParseError, REQ_BUNDLE_LEN, Sig, build_req_bundle,
    parse_req_bundle,
};

const IK_A: Ik = {
    let mut a = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        a[i] = i as u8;
        i += 1;
    }
    a
};
const IK_B: Ik = {
    let mut a = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        a[i] = 32 + i as u8;
        i += 1;
    }
    a
};
const NONCE: Nonce = [0xA5; 32];
const SIG: Sig = [0x5A; 64];
const CREATED_AT: u64 = 0x0102030405060708;

fn err_text(flags: u8) -> String {
    format!("REQ_BUNDLE: non-zero reserved bits of flags 0x{flags:02x}")
}

fn reserved(flags: u8) -> ParseError {
    ParseError::ReservedFlags {
        packet: Packet::ReqBundle,
        flags,
    }
}

/// Section 4 layout, written here without the builder.
fn manual(flags: u8) -> Vec<u8> {
    let mut v = vec![0x02, 0x01];
    v.extend_from_slice(&IK_A);
    v.extend_from_slice(&IK_B);
    v.extend_from_slice(&CREATED_AT.to_be_bytes());
    v.extend_from_slice(&NONCE);
    v.push(flags);
    v.extend_from_slice(&SIG);
    v
}

#[test]
fn flag_constant() {
    assert_eq!(FLAG_HARD_RESET, 0x01);
}

#[test]
fn valid_flags_accepted() {
    for flags in [0x00u8, 0x01] {
        let pkt = build_req_bundle(&IK_A, &IK_B, CREATED_AT, &NONCE, flags, &SIG).unwrap();
        assert_eq!(pkt, manual(flags));
        assert_eq!(pkt.len(), REQ_BUNDLE_LEN);
        assert_eq!(parse_req_bundle(&pkt).unwrap().flags, flags);
    }
}

#[test]
fn every_reserved_flag_rejected() {
    for flags in 0x02u8..=0xFF {
        let e = build_req_bundle(&IK_A, &IK_B, CREATED_AT, &NONCE, flags, &SIG).unwrap_err();
        assert_eq!(e, reserved(flags));
        assert_eq!(e.to_string(), err_text(flags));
    }
}

#[test]
fn builder_error_equals_parser_error() {
    for flags in [0x02u8, 0x03, 0x04, 0x80, 0xFE, 0xFF] {
        let built = build_req_bundle(&IK_A, &IK_B, CREATED_AT, &NONCE, flags, &SIG).unwrap_err();
        let parsed = parse_req_bundle(&manual(flags)).unwrap_err();
        assert_eq!(built, parsed);
        assert_eq!(built.to_string(), parsed.to_string());
    }
}

#[test]
fn manual_packet_with_reserved_bit_rejected() {
    for flags in [0x02u8, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x03, 0xFF] {
        let e = parse_req_bundle(&manual(flags)).unwrap_err();
        assert_eq!(e, reserved(flags));
        assert_eq!(e.to_string(), err_text(flags));
    }
}

/// The value of `"key": "..."` or `"key": 123` (the vector file is flat, without nesting).
fn json_value<'a>(text: &'a str, key: &str) -> &'a str {
    let pat = format!("\"{key}\": ");
    let rest = &text[text.find(&pat).unwrap_or_else(|| panic!("no {key}")) + pat.len()..];
    if let Some(s) = rest.strip_prefix('"') {
        &s[..s.find('"').unwrap()]
    } else {
        &rest[..rest.find(|c: char| !c.is_ascii_digit()).unwrap()]
    }
}

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn negative_vector_file() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("vectors")
        .join("req_bundle_reserved_flags.json");
    let text = std::fs::read_to_string(&path).unwrap();
    let pkt = unhex(json_value(&text, "packet_hex"));
    assert_eq!(pkt.len(), 171);
    assert_eq!(json_value(&text, "length"), "171");
    assert_eq!(json_value(&text, "expected"), "reject");
    assert_eq!(&pkt[..2], &[0x02, 0x01]);
    assert_eq!(json_value(&text, "flags"), "0x02");
    assert_eq!(pkt[106], 0x02);
    let expected = json_value(&text, "expected_error");
    assert_eq!(expected, err_text(0x02));
    let e = parse_req_bundle(&pkt).unwrap_err();
    assert_eq!(e, reserved(0x02));
    assert_eq!(e.to_string(), expected);
    // the same packet with bit 1 cleared is accepted by the parser (only the flag is wrong)
    let mut fixed = pkt.clone();
    fixed[106] = 0x00;
    assert_eq!(parse_req_bundle(&fixed).unwrap().flags, 0x00);
}
