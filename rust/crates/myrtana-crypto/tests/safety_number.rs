//! Safety Number (stage 3.8): `myrtana_crypto::safety_number` against
//! - `vectors\vectors-safety-number.md` (the 9 OpenSSL/hashlib strings, read from the table);
//! - `vectors\safety_number_vectors.json`: positive and negative cases of
//!   `safety_number_digits`, `format_for_display` and `confirm_manually` written by
//!   `tests\data\gen_safety_number_vectors.py` from `safety_number.py` (Python 3.14), plus the
//!   Python `str.isdigit` ranges.
//!
//! Every record is checked; there is no skipped record.

mod flat_json;

use flat_json::{Rec, all_chars, hex, read_vector, records, unhex};
use myrtana_crypto::CryptoError;
use myrtana_crypto::py_unicode;
use myrtana_crypto::safety_number as sn;

const FIELDS: [&str; 10] = [
    "id", "source", "op", "ik_a", "ik_b", "expected", "input", "expect", "error", "output",
];

/// One row of the table of `vectors-safety-number.md`: (name, IK_A, IK_B, a_gt_b, digits).
type MdRow = (String, Vec<u8>, Vec<u8>, bool, String);

fn md_rows() -> Vec<MdRow> {
    let text = read_vector("vectors-safety-number.md");
    let mut out = Vec::new();
    for line in text.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        // | name | `a` | `b` | yes/no | `digits` |  -> 7 cells with the empty ends
        if cells.len() != 7 || !cells[2].starts_with('`') {
            continue;
        }
        let tick = |s: &str| s.trim_matches('`').to_string();
        out.push((
            cells[1].to_string(),
            unhex(&tick(cells[2])),
            unhex(&tick(cells[3])),
            match cells[4] {
                "yes" => true,
                "no" => false,
                x => panic!("a_gt_b {x}"),
            },
            tick(cells[5]),
        ));
    }
    out
}

#[test]
fn markdown_vectors_byte_for_byte() {
    let rows = md_rows();
    assert_eq!(rows.len(), 9);
    for (name, a, b, a_gt_b, digits) in &rows {
        assert_eq!(a > b, *a_gt_b, "{name}");
        assert_eq!(&sn::safety_number_digits(a, b).unwrap(), digits, "{name}");
        assert_eq!(
            &sn::safety_number_digits(b, a).unwrap(),
            digits,
            "{name}: symmetry"
        );
        let shown = sn::format_for_display(digits).unwrap();
        assert_eq!(shown.len(), 71);
        assert_eq!(shown.replace(' ', ""), *digits);
        assert_eq!(sn::confirm_manually(digits, &shown), Ok(true), "{name}");
    }
}

fn expected_error(py: &str) -> CryptoError {
    match py.split_once(": ").expect("<class>: <message>") {
        ("ValueError", sn::ERR_IK_LEN) => CryptoError::SafetyNumber(sn::ERR_IK_LEN),
        ("ValueError", sn::ERR_DIGITS) => CryptoError::SafetyNumber(sn::ERR_DIGITS),
        ("TypeError", sn::ERR_COMPARE_NON_ASCII) => {
            CryptoError::SafetyNumber(sn::ERR_COMPARE_NON_ASCII)
        }
        _ => panic!("unknown Python error {py}"),
    }
}

fn run(r: &Rec) -> Result<String, CryptoError> {
    match r.req("op") {
        "digits" => sn::safety_number_digits(&unhex(r.req("ik_a")), &unhex(r.req("ik_b"))),
        "format" => sn::format_for_display(&r.text("input")).map(|s| hex(s.as_bytes())),
        "confirm" => {
            sn::confirm_manually(&r.text("expected"), &r.text("input")).map(|b| b.to_string())
        }
        op => panic!("{}: unknown op {op}", r.id()),
    }
}

#[test]
fn json_vectors() {
    let recs = records("safety_number_vectors.json", &FIELDS);
    let md: Vec<_> = md_rows();
    let (mut ok, mut err, mut from_md) = (0, 0, 0);
    for r in recs.iter().filter(|r| r.req("op") != "py_isdigit") {
        let got = run(r);
        if r.req("source") == "vectors-safety-number.md" {
            from_md += 1;
            let name = r.id().strip_prefix("md-").expect("md- id");
            let row = md
                .iter()
                .find(|row| row.0 == name)
                .expect("row in the table");
            assert_eq!(r.req("output"), row.4, "{}: JSON = markdown", r.id());
        }
        match r.req("expect") {
            "ok" => {
                assert_eq!(got.as_deref(), Ok(r.req("output")), "{}", r.id());
                ok += 1;
            }
            "error" => {
                let want = expected_error(r.req("error"));
                assert_eq!(got, Err(want), "{}", r.id());
                assert_eq!(
                    want.to_string(),
                    r.req("error").split_once(": ").unwrap().1,
                    "{}",
                    r.id()
                );
                err += 1;
            }
            e => panic!("{}: expect {e}", r.id()),
        }
    }
    assert_eq!((ok, err, from_md), (41, 19, 9));
    assert_eq!(recs.len(), 61);
}

#[test]
fn python_isdigit_table() {
    let recs = records("safety_number_vectors.json", &FIELDS);
    let r = recs
        .iter()
        .find(|r| r.id() == "py-isdigit-ranges")
        .expect("py-isdigit-ranges");
    let ranges: Vec<(u32, u32)> = r
        .req("output")
        .split(',')
        .map(|p| {
            let (a, b) = p.split_once('-').unwrap();
            (
                u32::from_str_radix(a, 16).unwrap(),
                u32::from_str_radix(b, 16).unwrap(),
            )
        })
        .collect();
    assert_eq!(ranges.len(), 90);
    for c in all_chars() {
        let cp = u32::from(c);
        let py = ranges.iter().any(|&(a, b)| (a..=b).contains(&cp));
        assert_eq!(py_unicode::is_digit(c), py, "U+{cp:04X}");
    }
}
