//! Stage 3.9: erasing of secret buffers (`storage._wipe`, `test_memory_hygiene.py`,
//! `test_t132_memory.py`) on the safe API of `SecretBytes`. No `unsafe` here (the drop glue is
//! checked in `crates\myrtana-memlock\tests\drop_zeroize.rs`).

use myrtana_crypto::derive::Seeds;
use myrtana_crypto::hpke::{self, ERR_PRIVATE_LEN};
use myrtana_crypto::{CryptoError, Key32, SecretBytes};
use std::mem::needs_drop;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

fn is_zeroize_on_drop<T: ZeroizeOnDrop>() {}

/// `test_storage.test_wipe_zeroes_bytearray_in_place`: `zeroize()` erases the visible buffer in
/// place (same storage, all bytes zero, length unchanged).
#[test]
fn zeroize_erases_in_place() {
    let mut k = Key32::from_array(std::array::from_fn(|i| i as u8 + 1));
    let before = k.expose_secret().as_ptr();
    k.zeroize();
    assert_eq!(k.expose_secret(), &[0u8; 32]);
    assert_eq!(k.expose_secret().as_ptr(), before);

    let mut s = SecretBytes::<64>::from_array([0xFF; 64]);
    s.zeroize();
    assert_eq!(s.expose_secret(), &[0u8; 64]);
}

/// A second erase does not fail (`BobIssuer.close` / `EpochSender.close`: "a repeat does not
/// fail").
#[test]
fn repeated_zeroize_is_harmless() {
    let mut k = Key32::from_array([7; 32]);
    k.zeroize();
    k.zeroize();
    assert_eq!(k.expose_secret(), &[0u8; 32]);
}

/// `EpochSenderTests.test_close_wipes_ck`: several chain keys held in a collection are all erased.
#[test]
fn every_key_of_a_collection_is_erased() {
    let mut cks: Vec<Key32> = (1..=3u8).map(|i| Key32::from_array([i; 32])).collect();
    for ck in &mut cks {
        ck.zeroize();
    }
    assert!(cks.iter().all(|ck| ck.expose_secret() == &[0u8; 32]));
}

/// The secret types erase themselves on drop (the `ZeroizeOnDrop` marker of the derive, and the
/// types have drop glue). The bytes after the drop are read in the memlock crate's test.
#[test]
fn secret_types_erase_on_drop() {
    is_zeroize_on_drop::<Key32>();
    is_zeroize_on_drop::<SecretBytes<64>>();
    is_zeroize_on_drop::<Zeroizing<Vec<u8>>>();
    assert!(needs_drop::<Key32>());
    assert!(needs_drop::<SecretBytes<64>>());
    assert!(needs_drop::<Seeds>());
}

/// `CheckKeyTests.test_bad_type_or_length`: a key of the wrong length is refused; a key of the
/// right length is copied unchanged (`test_returns_same_object`: in Rust a copy, not the object).
#[test]
fn key_length_is_checked() {
    for bad in [&[0u8; 31][..], &[0u8; 33][..], &[][..]] {
        assert!(Key32::from_slice(bad).is_none());
    }
    let src: [u8; 32] = std::array::from_fn(|i| i as u8);
    assert_eq!(Key32::from_slice(&src).unwrap().expose_secret(), &src);
}

/// `Debug` never shows key bytes (`memlock.py`: contents are neither printed nor logged).
#[test]
fn debug_is_redacted() {
    let k = Key32::from_array([0xAB; 32]);
    assert_eq!(format!("{k:?}"), "SecretBytes<32>(redacted)");
}

/// `HpkeTests.test_check_private`: a 31-byte private key is refused with the Python text.
#[test]
fn hpke_private_key_length_checked() {
    assert_eq!(
        hpke::public_from_private(&[1u8; 31]),
        Err(CryptoError::Hpke(ERR_PRIVATE_LEN))
    );
}

/// `HpkeTests.test_x25519_from_bytearray_same_as_bytes`: the private key from an erasable buffer
/// (`Zeroizing<Vec<u8>>`, the bytearray) gives the same results as from a plain array (bytes).
#[test]
fn hpke_erasable_buffer_same_as_plain() {
    let sk: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
    let ba = Zeroizing::new(sk.to_vec());
    assert_eq!(
        hpke::public_from_private(&ba).unwrap(),
        hpke::public_from_private(&sk).unwrap()
    );
    let pk_r = hpke::public_from_private(&[7u8; 32]).unwrap();
    let (enc1, _) = hpke::setup_base_s(&pk_r, b"info", &sk).unwrap();
    let (enc2, _) = hpke::setup_base_s(&pk_r, b"info", &ba).unwrap();
    assert_eq!(enc1, enc2);
}
