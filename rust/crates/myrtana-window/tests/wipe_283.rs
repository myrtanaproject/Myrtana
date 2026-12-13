//! Task 283 (SEC-02): the secret fields of the window are wiped in their own buffers.
//!
//! - `zero_text_in_place` writes zeros over the text (the same buffer, the same length);
//! - `wipe_text` (`zeroize`) empties the field and keeps its buffer and capacity (no new
//!   allocation: the bytes were wiped where they were);
//! - `secret_field` reserves the field once; `take_secret` hands an exact copy away and wipes the
//!   field in place;
//! - `mnemonic_text` builds the recovery phrase screen text once and wipes the words;
//! - the restore normalization result is unchanged.
//!
//! The values are fictitious and never printed: the asserts compare only lengths, pointers and
//! texts.

use myrtana_window::{
    SECRET_FIELD_CAPACITY, mnemonic_text, normalize_restore_input, secret_field, take_secret,
    wipe_text, zero_text_in_place,
};

/// A fictitious password (not of any node).
const PW: &str = "fictitious-password-283";
/// Twelve fictitious words (not a bip39 phrase).
const WORDS: &str = "aa bb cc dd ee ff gg hh ii jj kk ll";

#[test]
fn zero_in_place_writes_zeros() {
    let mut s = PW.to_owned();
    let (ptr, len, cap) = (s.as_ptr(), s.len(), s.capacity());
    zero_text_in_place(&mut s);
    assert_eq!(s.as_ptr(), ptr);
    assert_eq!(s.len(), len);
    assert_eq!(s.capacity(), cap);
    assert!(s.bytes().all(|b| b == 0), "every byte of the text is zero");
}

#[test]
fn wipe_keeps_the_buffer() {
    let mut s = String::with_capacity(64);
    s.push_str(PW);
    let (ptr, cap) = (s.as_ptr(), s.capacity());
    wipe_text(&mut s);
    assert!(s.is_empty());
    assert_eq!(s.as_ptr(), ptr, "wiped where it was, not replaced");
    assert_eq!(s.capacity(), cap);
    // The field is reused for the next text without a new allocation.
    s.push_str(PW);
    assert_eq!(s.as_ptr(), ptr);
}

#[test]
fn secret_field_reserved_once() {
    let mut f = secret_field();
    assert!(f.is_empty());
    assert!(f.capacity() >= SECRET_FIELD_CAPACITY);
    let ptr = f.as_ptr();
    // Typing within the reserve does not move the text (no freed unwiped copies).
    for c in PW.chars().cycle().take(SECRET_FIELD_CAPACITY / 2) {
        f.push(c);
    }
    assert_eq!(f.as_ptr(), ptr);
}

#[test]
fn take_secret_copies_and_wipes_field() {
    let mut f = secret_field();
    f.push_str(PW);
    let (ptr, cap) = (f.as_ptr(), f.capacity());
    let taken = take_secret(&mut f);
    assert_eq!(taken.as_str(), PW);
    assert_ne!(taken.as_ptr(), ptr, "a separate buffer for the request");
    assert!(f.is_empty());
    assert_eq!(f.as_ptr(), ptr, "the field keeps its reserved buffer");
    assert_eq!(f.capacity(), cap);
}

#[test]
fn mnemonic_text_built_once_words_wiped() {
    let mut words: Vec<String> = WORDS.split(' ').map(str::to_owned).collect();
    let text = mnemonic_text(&mut words);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 12);
    assert_eq!(lines[0], "1. aa");
    assert_eq!(lines[9], "10. jj");
    assert_eq!(lines[11], "12. ll");
    assert_eq!(text.len(), text.capacity(), "reserved to its exact size");
    assert!(words.iter().all(String::is_empty), "the words are wiped");
}

#[test]
fn restore_normalization_unchanged() {
    let messy = format!("  {}\n\t", WORDS.to_uppercase().replace(' ', "   "));
    let n = normalize_restore_input(&messy);
    assert_eq!(n, WORDS);
    assert_eq!(n.len(), n.capacity(), "reserved to its exact size");
}
