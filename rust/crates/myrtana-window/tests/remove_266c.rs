//! Task 266 (R62): the removal of a contact from the chats screen (the confirmation, the reply of
//! `remove_contact`), "Add contact" only on the profile screen, and the grey profile icon with a
//! closed node. Pure logic and the source of the window, no window and no channel; synthetic
//! data only.

use myrtana_ipc::{ClientError, CoreError, Json, Map};
use myrtana_window::{
    ADD_CONTACT_BUTTON, CHAT_ERR_BAD_REPLY, NO_VALUE, ProfileIcon, REMOVE_CONTACT_BUTTON,
    REMOVE_CONTACT_CONFIRM, REMOVE_CONTACT_DONE, REMOVE_CONTACT_GONE, REMOVE_CONTACT_TITLE,
    parse_remove_reply, profile_icon, remove_contact_prompt,
};

const SRC: &str = include_str!("../src/main.rs");

/// The body of `fn <name>(` in the source of the window (up to the next method).
fn body_of(name: &str) -> &'static str {
    let start = SRC
        .find(&format!("fn {name}("))
        .unwrap_or_else(|| panic!("{name}"));
    let rest = &SRC[start..];
    let end = rest[1..].find("\n    fn ").map_or(rest.len(), |i| i + 1);
    &rest[..end]
}

// ------------------------------------------------------------------ the confirmation

#[test]
fn the_confirmation_warns_what_is_deleted() {
    let t = remove_contact_prompt("Alice");
    assert!(t.is_ascii(), "English text");
    assert!(t.starts_with("Remove Alice from your contacts?"));
    for part in [
        "the contact record",
        "the whole conversation",
        "the unsent messages",
        "the contact's keys",
        "It cannot be restored.",
        "Nothing changes for the other side",
        "their conversation and their contact entry stay",
    ] {
        assert!(t.contains(part), "the warning says: {part}");
    }
    // A blank name is never an empty gap; the name is trimmed as in the list.
    assert!(remove_contact_prompt("  ").starts_with(&format!("Remove {NO_VALUE} from")));
    assert_eq!(remove_contact_prompt(" Alice "), t);
}

#[test]
fn the_texts_are_english() {
    assert_eq!(REMOVE_CONTACT_BUTTON, "Remove");
    assert_eq!(REMOVE_CONTACT_TITLE, "Remove contact?");
    assert_eq!(REMOVE_CONTACT_CONFIRM, "Remove");
    assert_eq!(REMOVE_CONTACT_DONE, "Contact removed.");
    assert_eq!(
        REMOVE_CONTACT_GONE,
        "This contact is no longer in your contacts."
    );
    for t in [
        REMOVE_CONTACT_BUTTON,
        REMOVE_CONTACT_TITLE,
        REMOVE_CONTACT_CONFIRM,
        REMOVE_CONTACT_DONE,
        REMOVE_CONTACT_GONE,
    ] {
        assert!(t.is_ascii());
    }
}

// ------------------------------------------------------------------ the reply

#[test]
fn removed_true_is_contact_removed() {
    let mut m = Map::new();
    m.insert("removed", Json::Bool(true));
    assert_eq!(parse_remove_reply(&Ok(m)), Ok(REMOVE_CONTACT_DONE));
}

#[test]
fn a_wrong_reply_is_an_invalid_reply() {
    let bad = Err(CHAT_ERR_BAD_REPLY.to_owned());
    assert_eq!(parse_remove_reply(&Ok(Map::new())), bad);
    let mut no = Map::new();
    no.insert("removed", Json::Bool(false));
    assert_eq!(parse_remove_reply(&Ok(no)), bad);
    let mut wrong = Map::new();
    wrong.insert("removed", Json::Str("true".to_owned()));
    assert_eq!(parse_remove_reply(&Ok(wrong)), bad);
    let mut int = Map::new();
    int.insert("removed", Json::Int(1));
    assert_eq!(parse_remove_reply(&Ok(int)), bad);
}

#[test]
fn the_core_errors_have_their_texts() {
    let core = |c: &str| Err::<Map, ClientError>(ClientError::Core(CoreError::new(c)));
    assert_eq!(
        parse_remove_reply(&core("NOT_IN_CONTACTS")),
        Err(REMOVE_CONTACT_GONE.to_owned())
    );
    assert_eq!(
        parse_remove_reply(&core("NODE_NOT_OPEN")),
        Err("The node is closed. Open the node and try again.".to_owned())
    );
    assert_eq!(
        parse_remove_reply(&core("BAD_ARG")),
        Err("Invalid request data.".to_owned())
    );
    assert_eq!(
        parse_remove_reply(&core("STORAGE_ERROR")),
        Err("Storage error: the record is damaged or unavailable.".to_owned())
    );
    assert_eq!(
        parse_remove_reply(&Err(ClientError::Busy)),
        Err("Sending in progress. Try again when it finishes.".to_owned())
    );
}

// ------------------------------------------------------------------ the window source

#[test]
fn the_contact_list_has_remove_and_the_call_goes_to_the_worker() {
    let panel = body_of("contacts_panel");
    assert!(panel.contains("REMOVE_CONTACT_BUTTON"));
    assert!(panel.contains("confirm_remove_contact_dialog"));
    let dialog = body_of("confirm_remove_contact_dialog");
    assert!(dialog.contains("egui::Modal"));
    assert!(dialog.contains("remove_contact_prompt"));
    assert!(dialog.contains("REMOVE_CONTACT_CONFIRM"));
    assert!(dialog.contains("CANCEL_BUTTON"));
    assert!(
        dialog.contains(".fill(RED)"),
        "the confirming button is red"
    );
    assert!(dialog.contains("Request::RemoveContact"));
    let worker = body_of("worker");
    assert!(worker.contains("\"remove_contact\""));
    assert!(worker.contains("parse_remove_reply"));
}

#[test]
fn add_contact_is_only_on_the_profile_screen() {
    assert_eq!(ADD_CONTACT_BUTTON, "Add contact");
    for screen in ["contacts_panel", "chats_screen", "conversation"] {
        let body = body_of(screen);
        assert!(
            !body.contains("ADD_CONTACT_BUTTON"),
            "no \"Add contact\" in {screen}"
        );
        assert!(!body.contains("AddContact::default"), "{screen}");
    }
    assert!(body_of("profile_screen").contains("Button::new(ADD_CONTACT_BUTTON)"));
}

// ------------------------------------------------------------------ the profile icon

#[test]
fn the_profile_icon_is_grey_with_a_closed_node() {
    assert_eq!(profile_icon(false), ProfileIcon::Grey);
    assert_eq!(profile_icon(true), ProfileIcon::Color);
    // The strip takes the variant of `profile_icon` by the state of the node.
    let strip = body_of("strip");
    assert!(strip.contains("profile_icon(self.open)"));
    assert!(strip.contains("self.icons.profile_grey"));
    assert!(SRC.contains("icon!(ctx, \"profile-grey\")"));
}
