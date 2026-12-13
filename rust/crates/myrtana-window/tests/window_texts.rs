use myrtana_ipc::{ClientError, CoreError};
use myrtana_window::{ContactsReplyError, parse_contacts, parse_open_reply};

#[test]
fn texts_match_python() {
    let e = |c: &str| Err(ClientError::Core(CoreError::new(c)));
    for (code, text) in [
        (
            "PASSWORD_POLICY",
            "Password must be at least 12 characters.",
        ),
        (
            "NO_STORE_FILE",
            "Node store not found. Create a node first.",
        ),
        ("STORE_EXISTS", "The node store already exists."),
    ] {
        assert_eq!(parse_open_reply(&e(code)), Err(text.to_owned()));
    }
}

#[test]
fn bad_contacts_reply_has_no_text() {
    assert_eq!(
        parse_contacts(&myrtana_ipc::Map::new()),
        Err(ContactsReplyError)
    );
}
