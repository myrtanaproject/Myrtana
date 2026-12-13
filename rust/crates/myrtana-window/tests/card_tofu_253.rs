//! Task 253: the replies of `card_import_prepare`, `card_import_confirm`, `tofu_pending`,
//! `tofu_answer` and `close_node`; the texts are those of `ui_chat.py` / `ui_node_select.py`.

use myrtana_ipc::{ClientError, CoreError, Json, Map};
use myrtana_window::{
    CHAT_ERR_BAD_REPLY, ERR_CARD_EMPTY, ERR_CARD_NOT_RECOGNIZED, ERR_CHECK_AGAIN,
    ERR_CONTACT_EXISTS, ERR_IMPORT_QUEUE_FULL, ERR_NAME_LENGTH, ERR_NO_TOKEN, ERR_OWN_CARD,
    MSG_CONTACT_ADDED, MSG_NODE_CLOSED, MSG_OPEN_NODE_FIRST, card_error_text, close_status,
    parse_card_confirm, parse_card_prepare, parse_tofu_answer, parse_tofu_pending,
    prepare_card_text, prepare_confirm, validate_contact_name,
};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const SN: &str = "12345 67890 12345 67890 12345 67890";

fn map(pairs: Vec<(&str, Json)>) -> Map {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k, v);
    }
    m
}

fn core_err(code: &str) -> Result<Map, ClientError> {
    Err(ClientError::Core(CoreError::new(code)))
}

#[test]
fn texts_match_python() {
    // ui_chat.py:183-190, 179, 182; ui_node_select.py:95.
    assert_eq!(ERR_CARD_EMPTY, "Paste the contact card.");
    assert_eq!(ERR_CARD_NOT_RECOGNIZED, "Card not recognized");
    assert_eq!(ERR_CONTACT_EXISTS, "Contact already exists");
    assert_eq!(ERR_CHECK_AGAIN, "Check the card again");
    assert_eq!(ERR_NO_TOKEN, "Check the card first.");
    assert_eq!(ERR_NAME_LENGTH, "The name must be 1 to 64 characters.");
    assert_eq!(ERR_OWN_CARD, "This is your own card.");
    assert_eq!(
        ERR_IMPORT_QUEUE_FULL,
        "Too many cards are being checked. Try again later."
    );
    assert_eq!(MSG_OPEN_NODE_FIRST, "Open a node first.");
    assert_eq!(MSG_CONTACT_ADDED, "Contact added.");
    assert_eq!(
        MSG_NODE_CLOSED,
        "Node closed. You can remove the drive now."
    );
}

#[test]
fn empty_card_is_refused_without_a_call() {
    assert_eq!(prepare_card_text(""), Err(ERR_CARD_EMPTY));
    assert_eq!(prepare_card_text("  \n\t "), Err(ERR_CARD_EMPTY));
    assert_eq!(
        prepare_card_text("  myrtana:x \n").as_deref(),
        Ok("myrtana:x")
    );
}

#[test]
fn prepare_reply_ok() {
    let r = Ok(map(vec![
        ("token", Json::from(TOKEN)),
        ("safety_number", Json::from(SN)),
    ]));
    let Ok(c) = parse_card_prepare(&r) else {
        panic!("the reply is valid");
    };
    assert_eq!(c.token, TOKEN);
    assert_eq!(c.safety_number, SN);
}

#[test]
fn prepare_reply_bad() {
    for m in [
        map(vec![]),
        map(vec![
            ("token", Json::from("zz")),
            ("safety_number", Json::from(SN)),
        ]),
        map(vec![
            ("token", Json::from(TOKEN)),
            ("safety_number", Json::from("  ")),
        ]),
        map(vec![
            ("token", Json::from(TOKEN)),
            ("safety_number", Json::Int(1)),
        ]),
    ] {
        assert_eq!(
            parse_card_prepare(&Ok(m)).err().as_deref(),
            Some(CHAT_ERR_BAD_REPLY)
        );
    }
}

#[test]
fn prepare_reply_errors_by_code() {
    for (code, text) in [
        ("BAD_ARG", ERR_CARD_NOT_RECOGNIZED),
        ("NODE_NOT_OPEN", MSG_OPEN_NODE_FIRST),
        ("CONTACT_EXISTS", ERR_CONTACT_EXISTS),
        ("PIN_MISMATCH", ERR_CONTACT_EXISTS),
        ("TOKEN_EXPIRED", ERR_CHECK_AGAIN),
        ("OWN_CARD", ERR_OWN_CARD),
        ("QUEUE_FULL", ERR_IMPORT_QUEUE_FULL),
        // the common table of ui_chat.py:145
        (
            "STORAGE_ERROR",
            "Storage error: the record is damaged or unavailable.",
        ),
        ("SOMETHING", "Unknown core error."),
    ] {
        let r = core_err(code);
        assert_eq!(
            parse_card_prepare(&r).err().as_deref(),
            Some(text),
            "{code}"
        );
        assert_eq!(card_error_text(r.as_ref().unwrap_err()), text);
    }
}

#[test]
fn confirm_before_call() {
    let e = prepare_confirm(None, "Bob").unwrap_err();
    assert_eq!((e.text.as_str(), e.keep_token), (ERR_NO_TOKEN, false));
    let e = prepare_confirm(Some(TOKEN), "   ").unwrap_err();
    assert_eq!((e.text.as_str(), e.keep_token), (ERR_NAME_LENGTH, true));
    let long = "x".repeat(65);
    assert!(prepare_confirm(Some(TOKEN), &long).is_err());
    assert_eq!(validate_contact_name(&"я".repeat(64)), Ok(()));
    assert_eq!(
        prepare_confirm(Some(TOKEN), "  Bob ").unwrap(),
        (TOKEN.to_owned(), "Bob".to_owned())
    );
}

#[test]
fn confirm_reply() {
    let ok = Ok(map(vec![("added", Json::Bool(true))]));
    assert_eq!(parse_card_confirm(&ok), Ok(MSG_CONTACT_ADDED));
    let bad = parse_card_confirm(&Ok(map(vec![("added", Json::Bool(false))]))).unwrap_err();
    assert_eq!(
        (bad.text.as_str(), bad.keep_token),
        (CHAT_ERR_BAD_REPLY, false)
    );
    let closed = parse_card_confirm(&core_err("NODE_NOT_OPEN")).unwrap_err();
    assert_eq!(
        (closed.text.as_str(), closed.keep_token),
        (MSG_OPEN_NODE_FIRST, true)
    );
    let expired = parse_card_confirm(&core_err("TOKEN_EXPIRED")).unwrap_err();
    assert_eq!(
        (expired.text.as_str(), expired.keep_token),
        (ERR_CHECK_AGAIN, false)
    );
}

#[test]
fn tofu_pending_reply() {
    assert!(matches!(
        parse_tofu_pending(&map(vec![("request", Json::Null)])),
        Ok(None)
    ));
    let req = map(vec![
        ("id", Json::from(TOKEN)),
        ("safety_number", Json::from(SN)),
        ("fingerprint", Json::from("a1b2c3d4")),
    ]);
    let r = parse_tofu_pending(&map(vec![("request", Json::Obj(req))]))
        .ok()
        .flatten()
        .expect("request");
    assert_eq!(r.id, TOKEN);
    assert_eq!(r.safety_number, SN);
    assert_eq!(r.fingerprint, "a1b2c3d4");
    assert!(parse_tofu_pending(&map(vec![])).is_err());
    let no_fp = map(vec![
        ("id", Json::from(TOKEN)),
        ("safety_number", Json::from(SN)),
    ]);
    assert!(parse_tofu_pending(&map(vec![("request", Json::Obj(no_fp))])).is_err());
}

#[test]
fn tofu_answer_reply() {
    assert_eq!(
        parse_tofu_answer(&map(vec![("accepted", Json::Bool(true))])),
        Ok(true)
    );
    assert_eq!(
        parse_tofu_answer(&map(vec![("accepted", Json::Bool(false))])),
        Ok(false)
    );
    assert!(parse_tofu_answer(&map(vec![("accepted", Json::Int(1))])).is_err());
}

#[test]
fn close_node_reply() {
    // core_entry._close_node: the reply `{}`.
    assert_eq!(close_status(&Ok(Map::new())), Ok(MSG_NODE_CLOSED));
    assert_eq!(
        close_status(&core_err("NODE_BUSY")).unwrap_err(),
        "The node is busy. Try again later."
    );
    // NODE_NOT_OPEN has no text in the common table of ui_node.py: nothing is shown.
    assert_eq!(close_status(&core_err("NODE_NOT_OPEN")).unwrap_err(), "");
}
