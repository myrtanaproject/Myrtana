//! Task 285 (SEC-12): `Debug` of [`Json`] / [`Map`] never shows the value of a secret key (the
//! password, the mnemonic, a card, an import token, ...); other values are shown as before.
//! All values here are placeholders.

use myrtana_ipc::json::{MASKED, is_secret_key};
use myrtana_ipc::{Json, Map};

const PW: &str = "placeholder-pw-285";
const PW2: &str = "placeholder-pw-again-285";
const WORDS: &str = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima";
const CARD: &str = "placeholder-card-285";
const TOKEN: &str = "placeholder-token-285";

fn request() -> Map {
    let mut m = Map::new();
    m.insert("cmd", Json::Str("create_node".to_owned()));
    m.insert("password", Json::Str(PW.to_owned()));
    m.insert("password_again", Json::Str(PW2.to_owned()));
    m.insert("mnemonic", Json::Str(WORDS.to_owned()));
    m.insert("card", Json::Str(CARD.to_owned()));
    m.insert("token", Json::Str(TOKEN.to_owned()));
    m.insert("count", Json::Int(3));
    m
}

#[test]
fn debug_of_map_hides_secret_values() {
    let m = request();
    let text = format!("{m:?}");
    for secret in [PW, PW2, WORDS, "alpha bravo", CARD, TOKEN] {
        assert!(
            !text.contains(secret),
            "a secret value is in the Debug text"
        );
    }
    assert!(text.contains(MASKED));
    // the keys and the other values are shown as the derived Debug did
    assert!(text.starts_with("Map(["), "{text}");
    assert!(text.contains(r#"("cmd", Str("create_node"))"#), "{text}");
    assert!(text.contains(r#"("count", Int(3))"#), "{text}");
    assert!(text.contains(r#"("password", "***")"#), "{text}");
    assert!(text.contains(r#"("mnemonic", "***")"#), "{text}");
}

#[test]
fn debug_of_nested_values_hides_secret_values() {
    let mut inner = Map::new();
    inner.insert("password", Json::Str(PW.to_owned()));
    inner.insert("note", Json::Str("visible-285".to_owned()));
    let mut outer = Map::new();
    outer.insert("args", Json::Obj(inner));
    outer.insert(
        "list",
        Json::Arr(vec![Json::Obj(request()), Json::Bool(true)]),
    );
    // a secret key with a non-string value is hidden too
    outer.insert(
        "mnemonic",
        Json::Arr(vec![
            Json::Str("alpha".to_owned()),
            Json::Str("bravo".to_owned()),
        ]),
    );
    let json = Json::Obj(outer);
    for text in [format!("{json:?}"), format!("{json:#?}")] {
        for secret in [PW, PW2, WORDS, CARD, TOKEN, "alpha", "bravo"] {
            assert!(
                !text.contains(secret),
                "a secret value is in the Debug text"
            );
        }
        assert!(text.contains("visible-285"));
        assert!(text.contains("true"));
    }
}

#[test]
fn debug_of_scalars_is_unchanged() {
    assert_eq!(format!("{:?}", Json::Null), "Null");
    assert_eq!(format!("{:?}", Json::Bool(false)), "Bool(false)");
    assert_eq!(format!("{:?}", Json::Int(-5)), "Int(-5)");
    assert_eq!(format!("{:?}", Json::Float(1.5)), "Float(1.5)");
    assert_eq!(
        format!("{:?}", Json::Str("a\"b".to_owned())),
        r#"Str("a\"b")"#
    );
    assert_eq!(
        format!("{:?}", Json::Arr(vec![Json::Int(1), Json::Null])),
        "Arr([Int(1), Null])"
    );
    assert_eq!(format!("{:?}", Map::new()), "Map([])");
    let mut m = Map::new();
    m.insert("k", Json::Int(1));
    assert_eq!(
        format!("{:?}", Json::Obj(m)),
        r#"Obj(Map([("k", Int(1))]))"#
    );
}

#[test]
fn secret_key_table() {
    for k in [
        "password",
        "Password",
        "password_again",
        "old_password",
        "passphrase",
        "passwd",
        "pwd",
        "mnemonic",
        "recovery_phrase",
        "card",
        "own_card",
        "token",
        "secret",
        "seed",
        "kek",
        "private_key",
    ] {
        assert!(is_secret_key(k), "{k} must be secret");
    }
    for k in [
        "cmd", "count", "name", "id", "ok", "error", "text", "peer", "state",
    ] {
        assert!(!is_secret_key(k), "{k} must be shown");
    }
}
