//! Task 255: the restore screen logic (`ui_mnemonic.py`). The phrases here are fictitious
//! (not bip39 phrases of any node) and are never printed: the asserts compare only texts.

use myrtana_ipc::{ClientError, CoreError, Map};
use myrtana_window::{
    RESTORE_BUSY, RESTORE_BUTTON, RESTORE_DONE, RESTORE_ENTRY_BUTTON, RESTORE_ERR_EMPTY,
    RESTORE_ERR_PASSWORD_EMPTY, RESTORE_ERR_UNKNOWN, RESTORE_ERR_WORD_CHARS,
    RESTORE_ERR_WORD_COUNT, RESTORE_PASSWORD_LABEL, RESTORE_TITLE, RESTORE_WORDS_LABEL,
    normalize_restore_input, parse_restore_reply, prepare_restore, restore_error_text,
    validate_restore_input, wipe_text,
};

/// Twelve fictitious words.
const FAKE: &str = "aa bb cc dd ee ff gg hh ii jj kk ll";

#[test]
fn texts_from_ui_mnemonic() {
    assert_eq!(RESTORE_ENTRY_BUTTON, "Restore node\u{2026}");
    assert_eq!(RESTORE_TITLE, "Restore node");
    assert_eq!(
        RESTORE_WORDS_LABEL,
        "Recovery phrase (12 words separated by spaces):"
    );
    assert_eq!(RESTORE_PASSWORD_LABEL, "New password:");
    assert_eq!(RESTORE_BUTTON, "Restore");
    assert_eq!(RESTORE_BUSY, "Restoring\u{2026} Please wait.");
    assert_eq!(RESTORE_DONE, "Node restored.");
    assert_eq!(RESTORE_ERR_UNKNOWN, "Could not restore the node.");
}

#[test]
fn validate_empty() {
    assert_eq!(validate_restore_input(""), Err(RESTORE_ERR_EMPTY));
    assert_eq!(validate_restore_input("  \n\t "), Err(RESTORE_ERR_EMPTY));
}

#[test]
fn validate_word_count() {
    assert_eq!(
        validate_restore_input("aa bb cc"),
        Err(RESTORE_ERR_WORD_COUNT)
    );
    let thirteen = format!("{FAKE} mm");
    assert_eq!(
        validate_restore_input(&thirteen),
        Err(RESTORE_ERR_WORD_COUNT)
    );
    let eleven = FAKE.rsplit_once(' ').map(|(a, _)| a).unwrap_or_default();
    assert_eq!(validate_restore_input(eleven), Err(RESTORE_ERR_WORD_COUNT));
}

#[test]
fn validate_word_chars() {
    let digits = FAKE.replacen("aa", "a1", 1);
    assert_eq!(validate_restore_input(&digits), Err(RESTORE_ERR_WORD_CHARS));
    let cyr = FAKE.replacen("aa", "\u{430}\u{431}", 1);
    assert_eq!(validate_restore_input(&cyr), Err(RESTORE_ERR_WORD_CHARS));
}

#[test]
fn validate_ok_case_and_spaces() {
    assert_eq!(validate_restore_input(FAKE), Ok(()));
    let messy = format!("  {}\n\n", FAKE.to_uppercase().replace(' ', " \t "));
    assert_eq!(validate_restore_input(&messy), Ok(()));
}

#[test]
fn normalize() {
    let messy = format!("  {}\r\n", FAKE.to_uppercase().replace(' ', "\n  "));
    assert!(normalize_restore_input(&messy) == FAKE);
    assert!(normalize_restore_input("").is_empty());
}

#[test]
fn prepare_checks_password() {
    assert_eq!(
        prepare_restore(FAKE, "").err(),
        Some(RESTORE_ERR_PASSWORD_EMPTY)
    );
    assert_eq!(prepare_restore("", "pw").err(), Some(RESTORE_ERR_EMPTY));
    assert!(prepare_restore(FAKE, "pw").is_ok_and(|m| m == FAKE));
}

#[test]
fn error_texts_by_code() {
    let table = [
        (
            "BAD_MNEMONIC",
            "Invalid recovery phrase: check the words and their order.",
        ),
        (
            "PASSWORD_POLICY",
            "The password must be at least 12 characters long.",
        ),
        (
            "NODE_ALREADY_OPEN",
            "The node is already open. Close it before restoring.",
        ),
        (
            "STORE_EXISTS",
            "The node store already exists. Restore creates a new store and does not overwrite an existing one.",
        ),
        ("STORAGE_ERROR", "Could not create the node store."),
        (
            "TOR_START_FAILED",
            "Could not start Tor. The node is not open.",
        ),
        (
            "NODE_NEEDS_MNEMONIC",
            "Sign-in with the recovery phrase is required.",
        ),
        (
            "FORBIDDEN_ROLE",
            "This command is available only to the Myrtana window.",
        ),
        ("BAD_ARG", "Invalid request data."),
        ("NOT_CONNECTED", "No connection to the core."),
        ("INTERNAL", "Internal core error."),
    ];
    for (code, text) in table {
        assert_eq!(restore_error_text(code), text, "{code}");
    }
    assert_eq!(restore_error_text("SOMETHING_NEW"), RESTORE_ERR_UNKNOWN);
    assert_eq!(restore_error_text(""), RESTORE_ERR_UNKNOWN);
}

#[test]
fn reply_success() {
    assert_eq!(parse_restore_reply(&Ok(Map::new())), Ok(RESTORE_DONE));
}

#[test]
fn reply_errors() {
    let e = |c: &str| Err(ClientError::Core(CoreError::new(c)));
    assert_eq!(
        parse_restore_reply(&e("BAD_MNEMONIC")),
        Err("Invalid recovery phrase: check the words and their order.".to_owned())
    );
    assert_eq!(
        parse_restore_reply(&e("SOMETHING_NEW")),
        Err(RESTORE_ERR_UNKNOWN.to_owned())
    );
    // `ui_mnemonic._error_code`: an error without a code is INTERNAL.
    assert_eq!(
        parse_restore_reply(&Err(ClientError::Busy)),
        Err("Internal core error.".to_owned())
    );
}

#[test]
fn wipe_empties() {
    let mut s = FAKE.to_owned();
    wipe_text(&mut s);
    assert!(s.is_empty());
}

/// R54: NFKD as in Python (`unicodedata.normalize("NFKD", t).lower().split()`); the expected
/// value is computed by Python on this fictitious phrase.
#[test]
fn nfkd_compat_chars_like_python() {
    let text = "\u{ff21}\u{ff21}  \u{fb01} cc dd ee ff gg hh ii jj kk\u{3000}ll";
    assert_eq!(validate_restore_input(text), Ok(()));
    assert!(normalize_restore_input(text) == "aa fi cc dd ee ff gg hh ii jj kk ll");
    assert!(prepare_restore(text, "x").is_ok());
}
