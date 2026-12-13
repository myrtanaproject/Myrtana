//! Stage 3.9: the drop glue of `myrtana_crypto::SecretBytes` (`ZeroizeOnDrop`) erases the bytes
//! in place, as `storage._wipe` erases a bytearray in place.
//!
//! Reading a value after `drop` is not allowed in safe Rust, and reading a freed heap block is
//! undefined behaviour. Here the value sits in a `ManuallyDrop` slot on the stack: the destructor
//! runs through `ManuallyDrop::drop`, the slot's storage stays alive (it is never moved or
//! freed), and its bytes are then read through a raw pointer taken *after* the drop from the slot
//! itself (no reference to the dropped value is created). Those bytes are initialized `u8`s (the
//! destructor wrote zeros with volatile writes), so the read is defined. This needs `unsafe`, which
//! is why the test lives in `myrtana-memlock` and not in `myrtana-crypto` (`forbid(unsafe_code)`).
//!
//! What is NOT shown: copies made by moves before the value reached its final place (a
//! `[u8; N]` inside `SecretBytes` is copied by every move, and the old place is not erased).

use myrtana_crypto::derive::{Seeds, derive_seeds};
use myrtana_crypto::{Key32, SecretBytes, bip39};
use std::mem::{ManuallyDrop, size_of};

/// Runs the destructor of `slot`'s value and returns the `S` bytes of the slot afterwards.
/// `T` must consist of exactly `S` bytes of `u8` arrays (checked: `size_of::<T>() == S` and the
/// callers pass only `SecretBytes` / structs of `SecretBytes`).
fn bytes_after_drop<T, const S: usize>(slot: &mut ManuallyDrop<T>) -> [u8; S] {
    assert_eq!(size_of::<T>(), S);
    // SAFETY: the value in `slot` was never dropped before (each caller creates the slot and calls
    // this function once), and `slot` is not used as a `T` afterwards: only its raw bytes are read.
    unsafe { ManuallyDrop::drop(slot) };
    let p: *const [u8; S] = (&raw const *slot).cast();
    // SAFETY: `p` points to the storage of `slot`, which is borrowed for this whole function and
    // so is alive and not moved; `ManuallyDrop<T>` is `repr(transparent)`, and `T` is `S` bytes of
    // `u8` arrays with no padding (size checked above), so all `S` bytes are initialized `u8`s
    // (the destructor overwrote them with zeros). `[u8; S]` has alignment 1. `read_volatile` keeps
    // the compiler from assuming anything about the dropped value.
    unsafe { std::ptr::read_volatile(p) }
}

/// Control: the method sees bytes that the drop does NOT erase (a plain array), so the zeros in
/// the tests below come from the destructor, not from the way the bytes are read.
#[test]
fn control_plain_array_keeps_its_bytes_after_drop() {
    let mut slot = ManuallyDrop::new([0x5Au8; 32]);
    assert_eq!(bytes_after_drop::<_, 32>(&mut slot), [0x5A; 32]);
}

#[test]
fn key32_is_zero_after_drop() {
    let mut slot = ManuallyDrop::new(Key32::from_array([0x5A; 32]));
    assert_eq!(slot.expose_secret(), &[0x5A; 32]);
    assert_eq!(bytes_after_drop::<_, 32>(&mut slot), [0u8; 32]);
}

/// The 64-byte BIP-39 master seed (`derive.mnemonic_to_master_seed`, `core_entry._wipe(master)`).
#[test]
fn master_seed_is_zero_after_drop() {
    let m = bip39::entropy_to_mnemonic(&[0u8; 16]).unwrap();
    let seed: SecretBytes<64> = bip39::mnemonic_to_master_seed(&m, "").unwrap();
    assert_ne!(seed.expose_secret(), &[0u8; 64]);
    let mut slot = ManuallyDrop::new(seed);
    assert_eq!(bytes_after_drop::<_, 64>(&mut slot), [0u8; 64]);
}

/// `Seeds` (ik_seed, onion_seed; `core_entry._wipe(ik_seed)`, `_wipe(onion_seed)`): both fields
/// are erased. The field order of a Rust struct is not fixed, so all 64 bytes are checked.
#[test]
fn seeds_are_zero_after_drop() {
    let seeds: Seeds = derive_seeds(&[0x01; 64]).unwrap();
    assert_ne!(seeds.ik_seed.expose_secret(), &[0u8; 32]);
    assert_ne!(seeds.onion_seed.expose_secret(), &[0u8; 32]);
    let mut slot = ManuallyDrop::new(seeds);
    assert_eq!(bytes_after_drop::<_, 64>(&mut slot), [0u8; 64]);
}
