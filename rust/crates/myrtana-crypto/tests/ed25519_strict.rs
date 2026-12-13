//! Stage 3.6: strict Ed25519 — the cases of `test_ed25519_strict.py` and the `Prechecks` /
//! `NegativeZero` classes of `test_ed25519_lib.py`.
//!
//! References: `vectors\ed25519_negative_vectors.json` (57 vectors, the reason codes written by
//! the Python generator), the RFC 8032 section 7.1 vectors (`test_ed25519_strict.RFC8032`), the
//! small-order list `test_ed25519_strict.SMALL_ORDER`.

mod common;
mod ed25519_common;

use common::{unhex, unhex_n};
use ed25519_common::{SMALL_ORDER, negative_vectors, rfc8032};
use myrtana_crypto::Key32;
use myrtana_crypto::ed25519::{self, Ed25519Error, PointError};
use std::collections::{BTreeMap, BTreeSet};

/// L = 2^252 + 27742317777372353535851937790883648493, little-endian.
const L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// p = 2^255 - 19, little-endian.
fn p_plus(k: u8, sign: bool) -> [u8; 32] {
    let mut e = [0xffu8; 32];
    e[0] = 0xed + k; // k <= 18: no carry
    e[31] = 0x7f | if sign { 0x80 } else { 0 };
    e
}

fn le_add_small(mut x: [u8; 32], add: i16) -> [u8; 32] {
    // x + add for |add| <= 255 (x stays in 0..2^256)
    let mut carry = add;
    for b in x.iter_mut() {
        let v = i16::from(*b) + carry;
        *b = v.rem_euclid(256) as u8;
        carry = v.div_euclid(256);
        if carry == 0 {
            break;
        }
    }
    x
}

fn rfc(i: usize) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let v = &rfc8032()[i];
    (unhex(&v.public_key), unhex(&v.message), unhex(&v.signature))
}

fn reason(pk: &[u8], msg: &[u8], sig: &[u8]) -> Option<Ed25519Error> {
    ed25519::check_signature(pk, msg, sig).err()
}

// ---------------------------------------------------------------- Rfc8032Vectors

#[test]
fn rfc8032_public_key_from_seed() {
    for v in rfc8032() {
        let name = &v.id;
        let seed = Key32::from_array(unhex_n(&v.secret_key));
        assert_eq!(
            ed25519::public_from_seed(&seed).to_vec(),
            unhex(&v.public_key),
            "{name}"
        );
    }
}

#[test]
fn rfc8032_sign_matches() {
    for v in rfc8032() {
        let name = &v.id;
        let seed = Key32::from_array(unhex_n(&v.secret_key));
        assert_eq!(
            ed25519::sign(&seed, &unhex(&v.message)).to_vec(),
            unhex(&v.signature),
            "{name}"
        );
    }
}

#[test]
fn rfc8032_strict_verify_accepts() {
    for (i, v) in rfc8032().iter().enumerate() {
        let name = &v.id;
        let (pk, msg, sig) = rfc(i);
        assert_eq!(ed25519::check_signature(&pk, &msg, &sig), Ok(()), "{name}");
        assert!(ed25519::verify_strict(&pk, &msg, &sig), "{name}");
        assert_eq!(ed25519::precheck(&pk, &sig), Ok(()), "{name}");
        assert_eq!(ed25519::check_public_key(&pk), Ok(()), "{name}");
    }
}

#[test]
fn rejects_wrong_message_key_and_bitflips() {
    let (pk, msg, sig) = rfc(2);
    let mut longer = msg.clone();
    longer.push(0);
    assert!(!ed25519::verify_strict(&pk, &longer, &sig));
    assert!(!ed25519::verify_strict(&rfc(0).0, &msg, &sig));
    for i in 0..64 {
        let mut bad = sig.clone();
        bad[i] ^= 0x01;
        assert!(
            !ed25519::verify_strict(&pk, &msg, &bad),
            "signature byte {i}"
        );
    }
    for i in 0..32 {
        let mut bad = pk.clone();
        bad[i] ^= 0x01;
        assert!(!ed25519::verify_strict(&bad, &msg, &sig), "key byte {i}");
    }
}

#[test]
fn bad_lengths() {
    let (pk, msg, sig) = rfc(0);
    let pk_long = [pk.as_slice(), &[0]].concat();
    let sig_long = [sig.as_slice(), &[0]].concat();
    for (p, s) in [
        (&pk[..31], &sig[..]),
        (&pk_long[..], &sig[..]),
        (&pk[..], &sig[..63]),
        (&pk[..], &sig_long[..]),
        (&[][..], &[][..]),
    ] {
        assert_eq!(reason(p, &msg, s), Some(Ed25519Error::BadLength));
        assert_eq!(ed25519::precheck(p, s), Err(Ed25519Error::BadLength));
        assert!(!ed25519::verify_strict(p, &msg, s));
    }
    assert_eq!(
        ed25519::check_public_key(&pk[..31]),
        Err(Ed25519Error::BadLength)
    );
}

// ---------------------------------------------------------------- CurveConstants

#[test]
fn base_point_is_valid_key() {
    let b: [u8; 32] = unhex_n(&format!("58{}", "66".repeat(31)));
    assert_eq!(ed25519::check_public_key(&b), Ok(()));
}

#[test]
fn small_order_list() {
    for (enc, order) in SMALL_ORDER {
        let e = unhex(enc);
        // a canonical curve point ...
        assert_eq!(
            ed25519::check_point_encoding(&e),
            Ok(()),
            "{enc} (order {order})"
        );
        // ... rejected as a key and as R
        assert_eq!(
            ed25519::check_public_key(&e),
            Err(Ed25519Error::ASmallOrder),
            "{enc}"
        );
        let (pk, msg, sig) = rfc(0);
        assert_eq!(reason(&e, &msg, &sig), Some(Ed25519Error::ASmallOrder));
        let r_bad = [e.as_slice(), &sig[32..]].concat();
        assert_eq!(reason(&pk, &msg, &r_bad), Some(Ed25519Error::RSmallOrder));
    }
    let distinct: BTreeSet<_> = SMALL_ORDER.iter().map(|(e, _)| *e).collect();
    assert_eq!(distinct.len(), 8);
}

#[test]
fn decode_rejects_noncanonical_y() {
    // y = p + k, all 19 non-canonical values of y, both signs
    for k in 0..19u8 {
        for sign in [false, true] {
            let enc = p_plus(k, sign);
            let got = ed25519::check_point_encoding(&enc);
            assert_eq!(got, Err(PointError::Noncanonical), "k={k} sign={sign}");
            assert_eq!(
                ed25519::check_public_key(&enc),
                Err(Ed25519Error::ANoncanonical),
                "k={k} sign={sign}"
            );
        }
    }
}

#[test]
fn decode_rejects_negative_zero_x() {
    let one = {
        let mut e = [0u8; 32];
        e[0] = 1;
        e
    };
    let p_minus_1 = le_add_small(p_plus(0, false), -1);
    for y in [one, p_minus_1] {
        let mut enc = y;
        enc[31] |= 0x80;
        let err = ed25519::check_point_encoding(&enc).unwrap_err();
        assert_eq!(err.to_string(), "point_noncanonical");
        // the same y without the sign bit is a valid (small-order) point
        assert_eq!(ed25519::check_point_encoding(&y), Ok(()));
    }
}

#[test]
fn not_on_curve_text() {
    // y = 2: x^2 = 3 / (4d + 1) is not a square (Python `_recover_x` returns None)
    let mut e = [0u8; 32];
    e[0] = 2;
    assert_eq!(
        ed25519::check_point_encoding(&e).unwrap_err().to_string(),
        "point_not_on_curve"
    );
    assert_eq!(
        ed25519::check_public_key(&e),
        Err(Ed25519Error::ANotOnCurve)
    );
    assert_eq!(
        ed25519::check_point_encoding(&e[..31]),
        Err(PointError::Noncanonical)
    );
}

// ---------------------------------------------------------------- NegativeVectors

#[test]
fn negative_vectors_count_and_names() {
    let v = negative_vectors();
    assert_eq!(v.len(), 57, "test_ed25519_lib.Prechecks.test_vector_count");
    let names: BTreeSet<_> = v.iter().map(|x| x.name.as_str()).collect();
    assert_eq!(names.len(), v.len(), "names unique");
}

/// `NegativeVectors._run_class` minimums of `test_ed25519_strict.py`.
#[test]
fn negative_vectors_by_class() {
    let v = negative_vectors();
    let mut by_class: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for x in &v {
        let e = by_class.entry(x.class.as_str()).or_default();
        e.0 += 1;
        e.1 += usize::from(x.lenient_accepts);
    }
    for (class, min_count, min_forgeries) in [
        ("S_range", 6, 4),
        ("A_noncanonical", 16, 6),
        ("R_noncanonical", 16, 6),
        ("A_small_order", 8, 8),
        ("R_small_order", 9, 9),
        ("not_on_curve", 2, 0),
    ] {
        let (n, f) = by_class.get(class).copied().unwrap_or_default();
        assert!(n >= min_count, "{class}: {n} < {min_count}");
        assert!(f >= min_forgeries, "{class}: {f} < {min_forgeries}");
    }
    let small_a: BTreeSet<String> = v
        .iter()
        .filter(|x| x.class == "A_small_order")
        .map(|x| common::hex(&x.public))
        .collect();
    let small_r: BTreeSet<String> = v
        .iter()
        .filter(|x| x.class == "R_small_order")
        .map(|x| common::hex(&x.signature[..32]))
        .collect();
    let want: BTreeSet<String> = SMALL_ORDER.iter().map(|(e, _)| e.to_string()).collect();
    assert_eq!(small_a, want);
    assert_eq!(small_r, want);
}

/// Every vector: rejected, with the reason code of the file; [`ed25519::precheck`] already
/// rejects it with the same code (the library is never reached:
/// `test_negative_vectors_rejected_before_library_with_oracle_reason`).
#[test]
fn negative_vectors_rejected_with_python_reason() {
    for x in negative_vectors() {
        let want = Ed25519Error::from_code(&x.reason)
            .unwrap_or_else(|| panic!("{}: unknown reason {}", x.name, x.reason));
        assert_eq!(
            reason(&x.public, &x.message, &x.signature),
            Some(want),
            "{}",
            x.name
        );
        assert_eq!(
            ed25519::precheck(&x.public, &x.signature),
            Err(want),
            "{} (precheck)",
            x.name
        );
        assert!(!ed25519::verify_strict(&x.public, &x.message, &x.signature));
    }
}

#[test]
fn s_boundary() {
    let (pk, msg, sig) = rfc(0);
    let with_s = |s: [u8; 32]| [&sig[..32], &s[..]].concat();
    for (s, want) in [
        ([0u8; 32], Ed25519Error::BadSignature),
        (le_add_small(L_LE, -1), Ed25519Error::BadSignature),
        (L_LE, Ed25519Error::SNotCanonical),
        (le_add_small(L_LE, 1), Ed25519Error::SNotCanonical),
        ([0xff; 32], Ed25519Error::SNotCanonical),
    ] {
        assert_eq!(
            reason(&pk, &msg, &with_s(s)),
            Some(want),
            "S={}",
            common::hex(&s)
        );
    }
}

/// `test_bare_library_rejects_S_not_less_than_L`: ed25519-dalek alone rejects S >= L.
#[test]
fn bare_library_rejects_s_not_less_than_l() {
    let chosen: Vec<_> = negative_vectors()
        .into_iter()
        .filter(|x| x.class == "S_range")
        .collect();
    assert!(chosen.len() >= 6);
    for x in chosen {
        assert!(
            !ed25519::library_verify_raw(&x.public, &x.message, &x.signature),
            "{}",
            x.name
        );
    }
}

// ---------------------------------------------------------------- NegativeZero

#[test]
fn negative_zero_as_a_and_r() {
    let seed = Key32::from_array([7; 32]);
    let msg = b"negative zero";
    let pubk = ed25519::public_from_seed(&seed);
    let sig = ed25519::sign(&seed, msg);
    assert!(ed25519::verify_strict(&pubk, msg, &sig));
    let mut y1 = [0u8; 32];
    y1[0] = 1;
    for y in [y1, le_add_small(p_plus(0, false), -1)] {
        let mut enc = y;
        enc[31] |= 0x80;
        assert_eq!(
            ed25519::check_public_key(&enc),
            Err(Ed25519Error::ANoncanonical)
        );
        assert_eq!(reason(&enc, msg, &sig), Some(Ed25519Error::ANoncanonical));
        let r_bad = [&enc[..], &sig[32..]].concat();
        assert_eq!(
            reason(&pubk, msg, &r_bad),
            Some(Ed25519Error::RNoncanonical)
        );
        assert_eq!(
            ed25519::precheck(&pubk, &r_bad),
            Err(Ed25519Error::RNoncanonical)
        );
    }
}

#[test]
fn reason_codes_are_the_python_constants() {
    let codes: Vec<&str> = Ed25519Error::ALL.iter().map(|r| r.code()).collect();
    assert_eq!(
        codes,
        [
            "bad_length",
            "S_not_canonical",
            "A_noncanonical",
            "A_not_on_curve",
            "A_small_order",
            "R_noncanonical",
            "R_not_on_curve",
            "R_small_order",
            "bad_signature",
        ]
    );
    assert_eq!(PointError::Noncanonical.code(), "point_noncanonical");
    assert_eq!(PointError::NotOnCurve.code(), "point_not_on_curve");
}
