//! Stage 3.4: Argon2id KEK (m = 65536 KiB, t = 3, p = 4, v = 0x13, salt 16 B, output 32 B).
//!
//! References: `test_argon2_kat.py` (the inputs of `Argon2idKek`, byte values recorded from
//! argon2-cffi in `vectors\crypto_kat.txt`; `Rfc9106Kat`: RFC 9106 section 5.3);
//! `test_storage_kat.KEK_HEX`.

mod common;

use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use common::{Kat, hex};
use myrtana_crypto::CryptoError;
use myrtana_crypto::argon2id::{self, KEK_LEN, M_KIB, P_LANES, SALT_LEN, T_COST, VERSION};

/// The KEK parameters of section 17.1 (`storage.ARGON2_*`, `test_argon2_kat` constants).
#[test]
fn parameters_are_the_specification_constants() {
    assert_eq!((M_KIB, T_COST, P_LANES, VERSION), (65536, 3, 4, 0x13));
    assert_eq!((SALT_LEN, KEK_LEN), (16, 32));
}

/// All `argon2.<n>` cases of `crypto_kat.txt`, byte for byte (each case is one 64 MiB run).
/// Case 5 is `test_storage_kat` (PASSWORD, SALT) -> KEK_HEX.
#[test]
fn kek_matches_argon2_cffi() {
    let kat = Kat::load();
    let n = kat.count("argon2", "kek");
    assert_eq!(n, 6);
    let mut keks = Vec::new();
    for i in 0..n {
        let salt: [u8; SALT_LEN] = kat.arr(&format!("argon2.{i}.salt"));
        let pw = String::from_utf8(kat.bytes(&format!("argon2.{i}.password"))).unwrap();
        if pw.is_empty() {
            // Case 4: the KEK path refuses an empty password, so the argon2-cffi value is checked
            // against the `argon2` crate called directly with the same parameters (no KEK path).
            assert_eq!(
                argon2id::derive_kek(&pw, &salt).err(),
                Some(CryptoError::Password("empty"))
            );
            let params = ParamsBuilder::new()
                .m_cost(65536)
                .t_cost(3)
                .p_cost(4)
                .output_len(32)
                .build()
                .unwrap();
            let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            let mut raw = [0u8; 32];
            argon.hash_password_into(&[], &salt, &mut raw).unwrap();
            assert_eq!(hex(&raw), kat.text(&format!("argon2.{i}.kek")), "case {i}");
            keks.push(hex(&raw));
            continue;
        }
        let kek = argon2id::derive_kek(&pw, &salt).unwrap();
        assert_eq!(
            hex(kek.expose_secret()),
            kat.text(&format!("argon2.{i}.kek")),
            "case {i}"
        );
        keks.push(hex(kek.expose_secret()));
    }
    assert_eq!(
        keks[5],
        "0e7e88193648781b10b324b43f13877d27406d429cae0cb629fad1f87187f113"
    );
    // test_salt_and_password_change_the_key: cases 1 (pw, 00..0f), 2 (pw, zeros), 3 (pW, 00..0f).
    assert_ne!(keks[1], keks[2]);
    assert_ne!(keks[1], keks[3]);
}

/// test_deterministic.
#[test]
fn kek_is_deterministic() {
    let salt: [u8; 16] = core::array::from_fn(|i| i as u8);
    let a = argon2id::derive_kek("pw", &salt).unwrap();
    let b = argon2id::derive_kek("pw", &salt).unwrap();
    assert_eq!(a.expose_secret(), b.expose_secret());
}

/// `Rfc9106Kat`: RFC 9106 section 5.3 (Argon2id v0x13, m = 32 KiB, t = 3, p = 4, password
/// 0x01*32, salt 0x02*16, secret 0x03*8, AD 0x04*12). Checks the `argon2` crate itself with
/// the secret and associated-data inputs that the KEK path does not use.
#[test]
fn rfc9106_argon2id_vector() {
    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .output_len(32)
        .data(AssociatedData::new(&[0x04; 12]).unwrap())
        .build()
        .unwrap();
    let argon =
        Argon2::new_with_secret(&[0x03; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0u8; 32];
    argon
        .hash_password_into(&[0x01; 32], &[0x02; 16], &mut out)
        .unwrap();
    assert_eq!(
        hex(&out),
        "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
    );
}
