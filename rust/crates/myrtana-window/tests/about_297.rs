//! Task 297: the About item of the strip and its texts (English). The screen itself is checked
//! by eye (screenshot), as the other screens of the window.

use myrtana_window::{
    ABOUT_DESCRIPTION, ABOUT_LIMITS, ABOUT_LINKS, ABOUT_THIRD_PARTY, ABOUT_TITLE, ABOUT_VERSION,
    MenuItem, menu_hint, menu_item_enabled, menu_items,
};

fn is_english(text: &str) -> bool {
    text.chars().all(|c| c.is_ascii() || c == '\u{2019}')
}

#[test]
fn about_is_the_last_item_of_the_strip() {
    let items = menu_items();
    assert_eq!(items.last(), Some(&MenuItem::About));
    assert_eq!(items.iter().filter(|i| **i == MenuItem::About).count(), 1);
}

#[test]
fn about_has_its_title_and_is_always_enabled() {
    assert_eq!(menu_hint(MenuItem::About), Some(ABOUT_TITLE));
    assert_eq!(ABOUT_TITLE, "About");
    for (open, mnemonic_shown) in [(false, false), (true, false), (true, true)] {
        assert!(menu_item_enabled(MenuItem::About, open, mnemonic_shown));
    }
}

#[test]
fn version_is_the_package_version() {
    assert_eq!(ABOUT_VERSION, env!("CARGO_PKG_VERSION"));
    assert!(!ABOUT_VERSION.is_empty());
}

#[test]
fn all_about_texts_are_english() {
    assert!(is_english(ABOUT_TITLE));
    assert!(is_english(ABOUT_DESCRIPTION));
    for (caption, url) in ABOUT_LINKS {
        assert!(is_english(caption), "{caption}");
        assert!(is_english(url), "{url}");
    }
    for line in ABOUT_LIMITS {
        assert!(is_english(line), "{line}");
    }
    for (name, version, license) in ABOUT_THIRD_PARTY {
        assert!(is_english(name) && is_english(version) && is_english(license));
    }
}

#[test]
fn links_are_the_owner_addresses() {
    let urls: Vec<&str> = ABOUT_LINKS.iter().map(|(_, u)| *u).collect();
    assert!(urls.contains(&"https://myrtanaproject.blogspot.com/"));
    assert!(urls.contains(&"mailto:myrtanaproject@gmail.com"));
    assert!(urls.contains(&"https://github.com/myrtanaproject/Myrtana"));
}
