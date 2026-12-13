//! Task 266 (R58): the chats screen — the confirmation of "Delete chat", the reply of
//! `clear_messages`, the line "author · time" above a message, the message line of the layout
//! (a frame at least 56 high, a round send button 39 x 39 without a text, R60) and no close
//! button on the chats screen. Pure logic and the source of the window, no window and no channel;
//! synthetic data only.

use std::collections::HashMap;

use myrtana_ipc::{ClientError, CoreError, Json, Map};
use myrtana_window::{
    CHAT_ERR_BAD_REPLY, CHAT_INPUT_HEIGHT, CHAT_INPUT_MIN_WIDTH, DELETE_CHAT_BUTTON,
    DELETE_CHAT_CONFIRM, DELETE_CHAT_DONE, DELETE_CHAT_TITLE, MessageRow, NO_VALUE,
    SEND_BUTTON_SIZE, YOU_AUTHOR, author_line, composer_widths, delete_chat_prompt, layout_items,
    layout_items_named, parse_clear_reply,
};

const M1: &str = "11111111111111111111111111111111";
const M2: &str = "22222222222222222222222222222222";

fn rows() -> Vec<MessageRow> {
    vec![
        MessageRow {
            msg_id: M2.to_owned(),
            own: true,
            status: "DELIVERED".to_owned(),
            ts_ms: 60_000,
        },
        MessageRow {
            msg_id: M1.to_owned(),
            own: false,
            status: "RECEIVED".to_owned(),
            ts_ms: 0,
        },
    ]
}

// ------------------------------------------------------------------ the confirmation

#[test]
fn the_confirmation_names_the_contact_and_says_what_happens() {
    let t = delete_chat_prompt("Alice");
    assert_eq!(
        t,
        "Delete the message history with Alice from this device? It cannot be restored. \
         The contact stays in your contacts."
    );
    assert!(t.is_ascii(), "English text");
    // A blank name is never shown as an empty gap.
    assert!(delete_chat_prompt("  ").contains(&format!("with {NO_VALUE} from")));
    // The name is trimmed as in the list of contacts.
    assert_eq!(delete_chat_prompt(" Alice "), t);
}

#[test]
fn the_buttons_and_the_title_are_english() {
    assert_eq!(DELETE_CHAT_BUTTON, "Delete chat");
    assert_eq!(DELETE_CHAT_TITLE, "Delete chat?");
    assert_eq!(DELETE_CHAT_CONFIRM, "Delete");
    assert_eq!(DELETE_CHAT_DONE, "Chat history deleted.");
    for t in [
        DELETE_CHAT_BUTTON,
        DELETE_CHAT_TITLE,
        DELETE_CHAT_CONFIRM,
        DELETE_CHAT_DONE,
    ] {
        assert!(t.is_ascii());
    }
}

#[test]
fn the_reply_of_clear_messages() {
    let ok = |n: i64| {
        let mut m = Map::new();
        m.insert("deleted", Json::Int(n));
        Ok::<Map, ClientError>(m)
    };
    assert_eq!(parse_clear_reply(&ok(0)), Ok(DELETE_CHAT_DONE));
    assert_eq!(parse_clear_reply(&ok(42)), Ok(DELETE_CHAT_DONE));
    assert_eq!(
        parse_clear_reply(&ok(-1)),
        Err(CHAT_ERR_BAD_REPLY.to_owned())
    );
    assert_eq!(
        parse_clear_reply(&Ok(Map::new())),
        Err(CHAT_ERR_BAD_REPLY.to_owned())
    );
    let mut wrong = Map::new();
    wrong.insert("deleted", Json::Str("3".to_owned()));
    assert_eq!(
        parse_clear_reply(&Ok(wrong)),
        Err(CHAT_ERR_BAD_REPLY.to_owned())
    );
    let core = |c: &str| Err::<Map, ClientError>(ClientError::Core(CoreError::new(c)));
    assert_eq!(
        parse_clear_reply(&core("NOT_IN_CONTACTS")),
        Err("The contact is not in the address book. Add it using its card.".to_owned())
    );
    assert_eq!(
        parse_clear_reply(&core("FORBIDDEN_ROLE")),
        Err("This command is available only to the Myrtana window.".to_owned())
    );
    assert_eq!(
        parse_clear_reply(&core("BAD_ARG")),
        Err("Invalid request data.".to_owned())
    );
    assert_eq!(
        parse_clear_reply(&core("NODE_NOT_OPEN")),
        Err("The node is closed. Open the node and try again.".to_owned())
    );
}

// ------------------------------------------------------------------ the author line

#[test]
fn the_author_line_is_name_or_you_then_the_time() {
    assert_eq!(YOU_AUTHOR, "You");
    assert_eq!(
        author_line(false, "Alice", "01.01.1970 00:00"),
        "Alice \u{b7} 01.01.1970 00:00"
    );
    assert_eq!(
        author_line(true, "Alice", "01.01.1970 00:01"),
        "You \u{b7} 01.01.1970 00:01"
    );
    assert_eq!(
        author_line(false, "  ", "01.01.1970 00:00"),
        format!("{NO_VALUE} \u{b7} 01.01.1970 00:00")
    );
}

#[test]
fn every_message_has_its_author_line_above_the_text() {
    let mut texts = HashMap::new();
    texts.insert(M1.to_owned(), "synthetic".to_owned());
    let items = layout_items_named(&rows(), &texts, 0, "Alice");
    assert_eq!(items.len(), 2);
    // Oldest first: the incoming one, then the own one.
    assert!(!items[0].own);
    assert_eq!(items[0].header, "Alice \u{b7} 01.01.1970 00:00");
    assert_eq!(items[0].status, "");
    assert!(items[1].own);
    assert_eq!(items[1].header, "You \u{b7} 01.01.1970 00:01");
    assert_eq!(items[1].status, "Delivered");
    // The caption of task 244 is unchanged.
    assert_eq!(items[1].meta, "01.01.1970 00:01 \u{b7} Delivered");
    assert_eq!(items[0].meta, "01.01.1970 00:00");
    // `layout_items` gives the same items without a contact name.
    let plain = layout_items(&rows(), &texts, 0);
    assert_eq!(plain[1].header, items[1].header);
    assert_eq!(
        plain[0].header,
        format!("{NO_VALUE} \u{b7} 01.01.1970 00:00")
    );
}

// ------------------------------------------------------------------ the send button (R60)

#[test]
fn the_message_line_follows_the_layout() {
    // The layout `.compose { min-height: 56px }` and `.send { width: 39px; height: 39px }`.
    assert_eq!(CHAT_INPUT_HEIGHT, 56.0);
    assert_eq!(SEND_BUTTON_SIZE, 39.0);
    // The button fits in the frame.
    const { assert!(SEND_BUTTON_SIZE <= CHAT_INPUT_HEIGHT) };
}

#[test]
fn the_send_button_is_round_39_whatever_the_room() {
    let gap = 10.0;
    for available in [0.0, 20.0, 60.0, 96.0, 300.0, 1200.0] {
        let (field, button) = composer_widths(available, gap);
        assert_eq!(button, SEND_BUTTON_SIZE, "available {available}");
        assert!(field >= CHAT_INPUT_MIN_WIDTH);
        if available >= CHAT_INPUT_MIN_WIDTH + button + gap {
            assert_eq!(field + gap + button, available, "the line is filled");
        }
    }
    // A negative gap is taken as none.
    assert_eq!(
        composer_widths(300.0, -4.0),
        (300.0 - SEND_BUTTON_SIZE, 39.0)
    );
}

#[test]
fn the_send_button_has_no_text_and_the_chats_screen_no_close_button() {
    // The owner's decision (task 266, R60): the arrow is drawn, the text "Send" is not shown,
    // and the node is closed only from its row on the node screen. Checked in the source of
    // the window: no `SEND_BUTTON`, and `chats_screen` has no `CLOSE_BUTTON` nor `Request::Close`.
    let src = include_str!("../src/main.rs");
    assert!(!src.contains("SEND_BUTTON\n") && !src.contains("SEND_BUTTON,"));
    assert!(!src.contains("Button::new(SEND_BUTTON"));
    let start = src.find("fn chats_screen(").expect("chats_screen");
    let rest = &src[start..];
    let end = rest[1..].find("\n    fn ").map_or(rest.len(), |i| i + 1);
    let body = &rest[..end];
    assert!(
        !body.contains("CLOSE_BUTTON"),
        "no close button on the chats screen"
    );
    assert!(!body.contains("Request::Close"));
    // "Close" stays in the row of the open node on the node screen.
    let start = src.find("fn choose_screen(").expect("choose_screen");
    assert!(src[start..].contains("Button::new(CLOSE_BUTTON)"));
}
