//! Node password policy (stage 3.8): `myrtana_crypto::password_policy` against
//! `vectors\password_policy_vectors.json`, written by `tests\data\gen_password_policy_vectors.py`
//! from `password_policy.py` (Python 3.14, unicodedata 16.0.0).
//!
//! Every record is checked; there is no skipped record. Not covered: the Python rejection of a
//! non-`str` argument (None, bytes, int): `check_password` takes `&str`.

mod flat_json;

use flat_json::records;
use myrtana_crypto::CryptoError;
use myrtana_crypto::password_policy::{MIN_CHARS, REJECT_TEXT, check_password};
use unicode_normalization::UnicodeNormalization;

const FIELDS: [&str; 6] = ["id", "input", "chars", "nfc_chars", "expect", "error"];

#[test]
fn vectors() {
    let recs = records("password_policy_vectors.json", &FIELDS);
    let (mut acc, mut rej) = (0, 0);
    for r in &recs {
        let pw = r.text("input");
        assert_eq!(pw.chars().count(), r.int("chars"), "{}", r.id());
        assert_eq!(pw.nfc().count(), r.int("nfc_chars"), "{}", r.id());
        let got = check_password(&pw);
        match r.req("expect") {
            "accept" => {
                assert_eq!(got, Ok(()), "{}", r.id());
                assert!(r.get("error").is_none());
                acc += 1;
            }
            "reject" => {
                assert_eq!(got, Err(CryptoError::PasswordPolicy), "{}", r.id());
                assert_eq!(
                    r.req("error"),
                    format!("PasswordPolicyError: {REJECT_TEXT}"),
                    "{}",
                    r.id()
                );
                assert_eq!(CryptoError::PasswordPolicy.to_string(), REJECT_TEXT);
                rej += 1;
            }
            e => panic!("{}: expect {e}", r.id()),
        }
    }
    assert_eq!((acc, rej), (20, 16));
}

#[test]
fn constants_match_python() {
    assert_eq!(MIN_CHARS, 12);
    assert_eq!(
        REJECT_TEXT,
        "The password must be at least 12 characters long."
    );
}
