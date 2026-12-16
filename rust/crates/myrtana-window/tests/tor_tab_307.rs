//! Task 307: the first tab «Tor» (layout of `ui\myrtana-connect-button.html`) and the «Get Bridges»
//! screen. The rules are checked without the network: the status texts, the hint, the enabled
//! button, the switch to the node entry on a green status.

use myrtana_window::{
    BRIDGES_TITLE, CONNECT_TOR_BUTTON, CONNECT_TOR_HEADING, MenuItem, TorState, enter_node_on,
    menu_hint, menu_items, tor_connect_enabled, tor_hint, tor_status_text,
};

#[test]
fn the_tor_tab_is_the_first_item_of_the_strip() {
    let items = menu_items();
    assert_eq!(
        items[3],
        MenuItem::Tor,
        "the Tor tab goes after the contacts"
    );
    assert_eq!(menu_hint(MenuItem::Tor), Some("Tor"));
    assert!(
        !items.contains(&MenuItem::Bridges),
        "Get Bridges is not in the strip"
    );
}

#[test]
fn the_status_texts_are_the_layout_texts() {
    assert_eq!(tor_status_text(TorState::Idle), "Tor not connected");
    assert_eq!(tor_status_text(TorState::NotConnected), "Tor not connected");
    assert_eq!(tor_status_text(TorState::Connected), "Tor connected");
    assert_eq!(tor_status_text(TorState::Checking), "Connecting...");
}

#[test]
fn the_heading_and_the_button_are_the_layout_texts() {
    assert_eq!(CONNECT_TOR_HEADING, "Connect to Tor");
    assert_eq!(CONNECT_TOR_BUTTON, "Check Tor");
    assert_eq!(BRIDGES_TITLE, "Set bridges");
}

#[test]
fn connect_is_not_active_while_it_connects() {
    assert!(tor_connect_enabled(false));
    assert!(!tor_connect_enabled(true));
}

#[test]
fn the_hint_follows_the_state() {
    assert_eq!(
        tor_hint(TorState::Idle),
        "Connect to continue to your node."
    );
    assert_eq!(
        tor_hint(TorState::NotConnected),
        "Connect to continue to your node."
    );
    assert_eq!(
        tor_hint(TorState::Checking),
        "Waiting for Tor to reach 100%."
    );
    assert_eq!(tor_hint(TorState::Connected), "Opening your node...");
}

#[test]
fn a_green_status_moves_to_the_node_entry_only() {
    assert!(enter_node_on(TorState::Connected));
    assert!(!enter_node_on(TorState::NotConnected));
    assert!(!enter_node_on(TorState::Checking));
    assert!(!enter_node_on(TorState::Idle));
}

#[test]
fn the_second_button_is_disconnect_only_when_connected() {
    use myrtana_window::{DISCONNECT_TOR_BUTTON, second_button_is_disconnect};
    assert!(second_button_is_disconnect(TorState::Connected));
    assert!(!second_button_is_disconnect(TorState::NotConnected));
    assert!(!second_button_is_disconnect(TorState::Idle));
    assert!(!second_button_is_disconnect(TorState::Checking));
    assert_eq!(DISCONNECT_TOR_BUTTON, "Disconnect");
}
