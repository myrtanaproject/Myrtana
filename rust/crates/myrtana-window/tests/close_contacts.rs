use myrtana_ipc::{ClientError, Json, Map};
use myrtana_window::{CLOSE_BUTTON, CONTACTS_TITLE, close_error_text, parse_close_reply};

#[test]
fn texts_match_ui_chat_py() {
    // ui_chat.py:97 `CONTACTS_TITLE = "Contacts"`; ui_chat.py:1576 `text="Close"`.
    assert_eq!(CONTACTS_TITLE, "Contacts");
    assert_eq!(CLOSE_BUTTON, "Close");
}

#[test]
fn close_ok_is_success() {
    let mut m = Map::new();
    m.insert("ok", Json::Bool(true));
    assert_eq!(parse_close_reply(&Ok(m)), Ok(()));
}

#[test]
fn close_channel_failure_has_common_text() {
    let r = parse_close_reply(&Err(ClientError::Busy));
    assert_eq!(r, Err("No connection to the core.".to_owned()));
}

#[test]
fn close_codes_without_text_are_empty() {
    assert_eq!(close_error_text("NODE_NOT_OPEN"), "");
    assert_eq!(close_error_text("NO_STORE_FILE"), "");
    assert_eq!(
        close_error_text("NODE_BUSY"),
        "The node is busy. Try again later."
    );
}
