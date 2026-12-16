//! Task 265: the "Profile" item of the strip, the profile screen (the own card) and
//! "Add contact" only with an open node. Texts: `ui_card.py` (CARD_TITLE, CARD_HINT),
//! `ui_chat.MSG_OPEN_NODE_FIRST`; "Profile" is deviation R57.

use myrtana_ipc::{Json, Map};
use myrtana_window::{
    ADD_CONTACT_BUTTON, CARD_HINT, CARD_TITLE, CONTACTS_TITLE, MSG_OPEN_NODE_FIRST, MenuItem,
    PROFILE_TITLE, menu_hint, menu_item_enabled, menu_items, parse_own_card, prepare_card_text,
    profile_add_enabled, profile_card_text,
};

const CARD: &str = "myrtana-card:v2:AAAAexample";

fn own_card_reply(card: Json) -> Map {
    let mut m = Map::new();
    m.insert("card", card);
    m
}

#[test]
fn profile_is_the_second_item_of_the_strip() {
    assert_eq!(
        menu_items(),
        [
            MenuItem::Node,
            MenuItem::Profile,
            MenuItem::Contacts,
            MenuItem::Tor,
            MenuItem::About
        ]
    );
    assert_eq!(menu_hint(MenuItem::Profile), Some(PROFILE_TITLE));
    assert_eq!(menu_hint(MenuItem::Contacts), Some(CONTACTS_TITLE));
    assert_eq!(menu_hint(MenuItem::Node), None);
    assert_eq!(PROFILE_TITLE, "Profile");
}

#[test]
fn profile_item_is_clickable_only_with_an_open_node() {
    assert!(menu_item_enabled(MenuItem::Profile, true, false));
    assert!(!menu_item_enabled(MenuItem::Profile, false, false));
    assert!(!menu_item_enabled(MenuItem::Profile, true, true));
    // The other items keep their rules.
    assert!(menu_item_enabled(MenuItem::Node, false, true));
    assert!(menu_item_enabled(MenuItem::Contacts, true, false));
    assert!(!menu_item_enabled(MenuItem::Contacts, false, false));
    assert!(!menu_item_enabled(MenuItem::Contacts, true, true));
}

#[test]
fn texts_match_ui_card() {
    // ui_card.py:20-22, ui_chat.py:179 (= ui_card.ERR_CARD_NOT_OPEN, ui_card.py:25).
    assert_eq!(CARD_TITLE, "My contact card");
    assert_eq!(
        CARD_HINT,
        "Give this card to your contact. It holds your node address and public key. \
         Your contact checks the safety number when importing it."
    );
    assert_eq!(MSG_OPEN_NODE_FIRST, "Open a node first.");
    assert_eq!(ADD_CONTACT_BUTTON, "Add contact");
}

#[test]
fn screen_shows_the_own_card() {
    let card = parse_own_card(&own_card_reply(Json::from(CARD)));
    assert_eq!(card.as_deref(), Some(CARD));
    assert_eq!(profile_card_text(true, card.as_deref()), Some(CARD));
    // The shown card is a card the import accepts as text (the same format as in 253).
    assert_eq!(prepare_card_text(CARD).ok().as_deref(), Some(CARD));
    // A broken reply gives no card: the screen shows nothing in its place.
    let none = parse_own_card(&own_card_reply(Json::from("")));
    assert_eq!(profile_card_text(true, none.as_deref()), None);
    assert_eq!(parse_own_card(&own_card_reply(Json::Int(1))), None);
}

#[test]
fn without_an_open_node_the_screen_asks_to_open_one() {
    assert_eq!(profile_card_text(false, None), Some(MSG_OPEN_NODE_FIRST));
    // A card left from a closed node is not shown.
    assert_eq!(
        profile_card_text(false, Some(CARD)),
        Some(MSG_OPEN_NODE_FIRST)
    );
}

#[test]
fn add_contact_only_with_an_open_node() {
    assert!(profile_add_enabled(true));
    assert!(!profile_add_enabled(false));
}
