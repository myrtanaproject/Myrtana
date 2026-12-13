//! Task 279: the contacts message after a restore — the pure logic that decides its display.

use myrtana_window::{OpenedBy, RESTORE_CONTACTS_HINT, RESTORE_HINT_OK, RestoreHint};

#[test]
fn texts_are_the_owners_decision() {
    assert_eq!(
        RESTORE_CONTACTS_HINT,
        "Your node is restored. Contacts are not recovered from the recovery phrase: add each contact again with its card."
    );
    assert_eq!(RESTORE_HINT_OK, "OK");
}

#[test]
fn hidden_at_start() {
    let h = RestoreHint::default();
    assert!(!h.visible());
    assert_eq!(h.text(), None);
}

#[test]
fn shown_after_restore_until_ok() {
    let mut h = RestoreHint::default();
    h.on_entry(OpenedBy::Restored);
    assert!(h.visible());
    assert_eq!(h.text(), Some(RESTORE_CONTACTS_HINT));
    // Several frames: still shown until "OK".
    assert!(h.visible());
    h.dismiss();
    assert!(!h.visible());
    assert_eq!(h.text(), None);
}

#[test]
fn not_shown_after_open() {
    let mut h = RestoreHint::default();
    h.on_entry(OpenedBy::Opened);
    assert!(!h.visible());
}

#[test]
fn not_shown_after_create() {
    let mut h = RestoreHint::default();
    h.on_entry(OpenedBy::Created);
    assert!(!h.visible());
}

#[test]
fn not_shown_on_reopen_after_restore() {
    let mut h = RestoreHint::default();
    h.on_entry(OpenedBy::Restored);
    h.dismiss();
    // Close and open the same node again with the password.
    h.dismiss();
    h.on_entry(OpenedBy::Opened);
    assert!(!h.visible());
    h.on_entry(OpenedBy::Opened);
    assert!(!h.visible());
}

#[test]
fn close_drops_an_unconfirmed_hint() {
    let mut h = RestoreHint::default();
    h.on_entry(OpenedBy::Restored);
    // The node is closed before "OK".
    h.dismiss();
    h.on_entry(OpenedBy::Opened);
    assert!(!h.visible());
}
