//! Task 301: the Copy button of the contact card screen and its message (English).

use myrtana_window::{COPIED_DONE, COPY_BUTTON};

#[test]
fn copy_button_and_message_are_english() {
    assert_eq!(COPY_BUTTON, "Copy");
    assert!(COPIED_DONE.is_ascii());
    assert!(!COPIED_DONE.is_empty());
}
