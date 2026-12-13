//! Task 202: the reason codes of `myrtana-crypto` and `myrtana-wire` agree. Every
//! [`Ed25519Error`] has a [`SignatureReason`] with the same code, and the adapter's
//! [`reason_of`] maps it there. A missing code fails the test with that code in the message.

use myrtana_core::ed25519::reason_of;
use myrtana_crypto::ed25519::Ed25519Error;
use myrtana_wire::SignatureReason;

#[test]
fn every_crypto_code_is_a_wire_code() {
    let missing: Vec<&str> = Ed25519Error::ALL
        .into_iter()
        .map(Ed25519Error::code)
        .filter(|c| SignatureReason::from_code(c).is_none())
        .collect();
    assert!(
        missing.is_empty(),
        "myrtana-crypto codes without a myrtana-wire SignatureReason: {missing:?}"
    );
    for e in Ed25519Error::ALL {
        let r = SignatureReason::from_code(e.code())
            .unwrap_or_else(|| panic!("no SignatureReason for code `{}`", e.code()));
        assert_eq!(r.code(), e.code(), "code of {e:?} differs from {r:?}");
    }
}

#[test]
fn reason_of_maps_every_crypto_code() {
    for e in Ed25519Error::ALL {
        match reason_of(e) {
            Ok(r) => assert_eq!(r.code(), e.code(), "reason_of({e:?}) = {r:?}"),
            Err(back) => panic!("reason_of: no SignatureReason for code `{}`", back.code()),
        }
    }
}
