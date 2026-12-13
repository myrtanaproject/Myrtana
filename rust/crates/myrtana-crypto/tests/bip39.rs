//! BIP-39 (stage 3.8): `myrtana_crypto::bip39` against
//! - `vectors\bip39_vectors.json` (the official trezor/python-mnemonic file, unchanged): all 24
//!   English entries, entropy <-> mnemonic and the master seed with the passphrase "TREZOR";
//! - `vectors\bip39_extra_vectors.json`: positive and negative cases written by
//!   `tests\data\gen_bip39_extra_vectors.py` from `bip39.py` / `derive.mnemonic_to_master_seed`
//!   (Python 3.14, unicodedata 16.0.0), plus the Python `str.isspace` table.
//!
//! Every record is checked; there is no skipped record.

mod flat_json;

use flat_json::{Rec, all_chars, hex, read_vector, records, unhex};
use myrtana_crypto::CryptoError;
use myrtana_crypto::bip39;
use myrtana_crypto::py_unicode;
use sha2::{Digest, Sha256};

const OFFICIAL_SHA256: &str = "fa3b937b7cff9c9b8ecd3aa011faeb8d6dd67993174b72326e83f4de8fdb30f8";

const FIELDS: [&str; 8] = [
    "id",
    "op",
    "input",
    "passphrase",
    "words",
    "expect",
    "error",
    "output",
];

/// The `english` entries of the official file: [entropy, mnemonic, seed, xprv].
fn official_english() -> Vec<[String; 4]> {
    let text = read_vector("bip39_vectors.json");
    assert_eq!(hex(&Sha256::digest(text.as_bytes())), OFFICIAL_SHA256);
    let mut strings = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        let t = line.trim();
        if t == "\"english\": [" {
            inside = true;
            continue;
        }
        if !inside {
            continue;
        }
        if line == "    ]," || line == "    ]" {
            break;
        }
        if let Some(s) = t.strip_prefix('"') {
            let s = s.strip_suffix(',').unwrap_or(s);
            let s = s.strip_suffix('"').expect("quoted string");
            assert!(!s.contains('\\'), "escape in the English section");
            strings.push(s.to_string());
        }
    }
    assert_eq!(strings.len() % 4, 0);
    strings
        .chunks(4)
        .map(|c| [c[0].clone(), c[1].clone(), c[2].clone(), c[3].clone()])
        .collect()
}

#[test]
fn official_english_vectors() {
    let entries = official_english();
    assert_eq!(entries.len(), 24);
    for [ent, mnemonic, seed, _xprv] in &entries {
        let ent = unhex(ent);
        assert_eq!(bip39::entropy_to_mnemonic(&ent).unwrap().as_str(), mnemonic);
        assert_eq!(
            bip39::mnemonic_to_entropy(mnemonic).unwrap().as_slice(),
            ent
        );
        let got = bip39::mnemonic_to_master_seed(mnemonic, "TREZOR").unwrap();
        assert_eq!(&hex(got.expose_secret()), seed);
    }
}

/// `test_bip39.EMPTY_PASSPHRASE_REGRESSION` (a regression of the Python code, not a reference).
#[test]
fn empty_passphrase_regression_of_test_bip39() {
    let seed = bip39::mnemonic_to_master_seed(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "",
    )
    .unwrap();
    assert_eq!(
        hex(seed.expose_secret()),
        "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1\
         9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
    );
}

#[test]
fn embedded_wordlist_is_the_python_file() {
    let file = include_bytes!("../src/bip39_english.txt");
    assert_eq!(hex(&Sha256::digest(file)), bip39::WORDLIST_SHA256);
    let words = bip39::load_wordlist().unwrap();
    assert_eq!(words.len(), 2048);
    let expected: Vec<&str> = std::str::from_utf8(file)
        .unwrap()
        .lines()
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(words, expected.as_slice());
}

/// The Rust error for the Python text `"ValueError: <message>"`.
fn expected_error(py: &str) -> CryptoError {
    let (class, msg) = py.split_once(": ").expect("<class>: <message>");
    assert_eq!(class, "ValueError");
    let known = [
        bip39::ERR_ENTROPY_LEN,
        bip39::ERR_WORD_COUNT,
        bip39::ERR_UNKNOWN_WORD,
        bip39::ERR_CHECKSUM,
        bip39::ERR_GEN_WORD_COUNT,
        bip39::ERR_EMPTY_MNEMONIC,
    ];
    let k = known
        .iter()
        .find(|k| **k == msg)
        .unwrap_or_else(|| panic!("unknown Python error {py}"));
    CryptoError::Bip39(k)
}

/// Runs one record; `Ok(output)` in the generator's encoding, or the error.
fn run(r: &Rec) -> Result<String, CryptoError> {
    match r.req("op") {
        "to_mnemonic" => {
            bip39::entropy_to_mnemonic(&unhex(r.req("input"))).map(|m| hex(m.as_bytes()))
        }
        "to_entropy" => bip39::mnemonic_to_entropy(&r.text("input")).map(|e| hex(&e)),
        "master_seed" => bip39::mnemonic_to_master_seed(&r.text("input"), &r.text("passphrase"))
            .map(|s| hex(s.expose_secret())),
        "generate" => bip39::generate_mnemonic_with(r.int("words"), |buf| {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = u8::try_from(i).unwrap();
            }
        })
        .map(|m| hex(m.as_bytes())),
        op => panic!("{}: unknown op {op}", r.id()),
    }
}

#[test]
fn extra_vectors() {
    let recs = records("bip39_extra_vectors.json", &FIELDS);
    let (mut ok, mut err, mut space) = (0, 0, 0);
    for r in &recs {
        if r.req("op") == "py_isspace" {
            space += 1;
            continue; // checked by `python_isspace_table`
        }
        let got = run(r);
        match r.req("expect") {
            "ok" => {
                assert_eq!(got.as_deref(), Ok(r.req("output")), "{}", r.id());
                assert!(r.get("error").is_none(), "{}", r.id());
                ok += 1;
            }
            "error" => {
                let want = expected_error(r.req("error"));
                assert_eq!(got, Err(want), "{}", r.id());
                let (_, msg) = r.req("error").split_once(": ").unwrap();
                assert_eq!(want.to_string(), msg, "{}: Display", r.id());
                assert!(r.get("output").is_none(), "{}", r.id());
                err += 1;
            }
            e => panic!("{}: expect {e}", r.id()),
        }
    }
    // 89 records: 48 + 1 (the py-isspace table) "ok", 40 "error".
    assert_eq!((ok, err, space), (48, 40, 1));
    assert_eq!(recs.len(), 89);
}

#[test]
fn python_isspace_table() {
    let recs = records("bip39_extra_vectors.json", &FIELDS);
    let r = recs
        .iter()
        .find(|r| r.id() == "py-isspace")
        .expect("py-isspace");
    let py: Vec<u32> = r
        .req("output")
        .split(',')
        .map(|h| u32::from_str_radix(h, 16).unwrap())
        .collect();
    assert_eq!(py.len(), 29);
    let rust: Vec<u32> = all_chars()
        .filter(|&c| py_unicode::is_space(c))
        .map(u32::from)
        .collect();
    assert_eq!(rust, py);
}

#[test]
fn errors_never_contain_the_input() {
    let secret_word = "zebrafish";
    let m = format!(
        "{secret_word} abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    );
    let e = bip39::mnemonic_to_entropy(&m).unwrap_err();
    assert!(!e.to_string().contains(secret_word));
    assert!(!format!("{e:?}").contains(secret_word));
}
