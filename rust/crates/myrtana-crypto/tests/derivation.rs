//! Stage 3.5: key derivation (`derive.py`, `storage.py` subkeys, `contacts_file.py`,
//! `epoch.py`) and domain separation (format 2 wrapper type tags).
//!
//! References: `vectors\crypto_kat.txt` (generated from the Python modules), the literals of
//! `test_derive.py` and `test_storage_kat.py`, `vectors\vectors-epoch-chain.md`, the official
//! Tor v3 address of `test_hs_common.c` (`test_build_address`).

mod common;

use common::{Kat, hex, unhex, vector_file};
use hmac::{Hmac, Mac};
use myrtana_crypto::derive::{self, Seeds};
use myrtana_crypto::{CryptoError, Key32, epoch, keystore, labels};

/// HMAC-SHA256 straight from the `hmac` crate (not through `hkdf`), for the manual formula of
/// `test_derive.test_seeds_follow_the_spec_formula`.
fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).unwrap();
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn hmac_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, &[ikm])
}

/// T(1) = HMAC(PRK, info || 0x01): the whole 32-byte HKDF-Expand output.
fn hmac_sha256_expand1(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    hmac_sha256(prk, &[info, &[1]])
}

fn kek(kat: &Kat) -> Key32 {
    Key32::from_slice(&kat.bytes("store.kek")).unwrap()
}

// ---------------------------------------------------------------- derive.py

#[test]
fn labels_are_the_approved_constants() {
    assert_eq!(labels::SALT_MNEMONIC_ROOT, b"myrtana-v2-mnemonic-root");
    assert_eq!(labels::INFO_IDENTITY_KEY, b"myrtana-v2-identity-key-v1");
    assert_eq!(labels::INFO_TOR_ONION, b"myrtana-v2-tor-onion-v3-v1");
}

#[test]
fn seeds_match_python_for_all_master_seeds() {
    let kat = Kat::load();
    let n = kat.count("derive", "master_seed");
    assert_eq!(n, 6, "test_derive.MASTER_SEEDS");
    for i in 0..n {
        let ms = kat.bytes(&format!("derive.{i}.master_seed"));
        let Seeds {
            ik_seed,
            onion_seed,
        } = derive::derive_seeds(&ms).unwrap();
        assert_eq!(
            hex(ik_seed.expose_secret()),
            kat.text(&format!("derive.{i}.ik_seed"))
        );
        assert_eq!(
            hex(onion_seed.expose_secret()),
            kat.text(&format!("derive.{i}.onion_seed"))
        );
        // test_seeds_follow_the_spec_formula
        let prk = hmac_sha256_extract(b"myrtana-v2-mnemonic-root", &ms);
        assert_eq!(
            ik_seed.expose_secret(),
            &hmac_sha256_expand1(&prk, b"myrtana-v2-identity-key-v1")
        );
        assert_eq!(
            onion_seed.expose_secret(),
            &hmac_sha256_expand1(&prk, b"myrtana-v2-tor-onion-v3-v1")
        );
        // test_domain_separation_and_determinism
        assert_ne!(ik_seed.expose_secret(), onion_seed.expose_secret());
        let again = derive::derive_seeds(&ms).unwrap();
        assert_eq!(again.ik_seed.expose_secret(), ik_seed.expose_secret());

        // test_expanded_key_clamping_and_public_key (the clamping and the bytes; the public key
        // from the seed is checked in the Ed25519 tests of stage 3.6, `ed25519_keys.rs`)
        let e = derive::onion_expanded_secret(&onion_seed);
        let e = e.expose_secret();
        assert_eq!(
            hex(e),
            kat.text(&format!("derive.{i}.onion_expanded_secret"))
        );
        assert_eq!(e[0] & 0x07, 0);
        assert_eq!(e[31] & 0x80, 0);
        assert_eq!(e[31] & 0x40, 0x40);

        // The address from the recorded public key (Python: derive_from_master_seed).
        let pubkey: [u8; 32] = kat.arr(&format!("derive.{i}.onion_public"));
        let addr = kat.text(&format!("derive.{i}.onion_address"));
        assert_eq!(derive::onion_address(&pubkey), addr);
        assert_eq!(derive::onion_pubkey_from_address(addr).unwrap(), pubkey);
    }
}

/// `test_derive.REGRESSION` (onion addresses; the IK public keys are checked in `ed25519_keys.rs`).
#[test]
fn regression_addresses_are_in_the_kat() {
    let kat = Kat::load();
    assert_eq!(
        kat.text("derive.0.onion_address"),
        "qnoaxndcgogtgh3meln2odtki7n45p3p2hafxr3db2jfbt3trxj6idad.onion"
    );
    assert_eq!(
        kat.text("derive.0.ik_public"),
        "bbe9d16323749a3cd278be6626b5fc26ae96008e80e314888c627c26aaefee3c"
    );
    assert_eq!(
        kat.text("derive.1.onion_address"),
        "bihv7hkesajjzaoatbx33mg3444i4dpewldgxa73idan644e4ripwiqd.onion"
    );
    assert_eq!(
        kat.text("derive.1.ik_public"),
        "b5bed206b92882e48b0a999915f002d1256e97ab0ba4c062eadd0209489d6935"
    );
}

/// `test_derive.test_rejects_empty_master_seed`.
#[test]
fn rejects_empty_master_seed() {
    assert!(matches!(
        derive::derive_seeds(b""),
        Err(CryptoError::BadInput(_))
    ));
}

#[test]
fn seeds_debug_hides_secrets() {
    let s = derive::derive_seeds(&[0u8; 32]).unwrap();
    let text = format!("{s:?}");
    assert!(!text.contains(&hex(s.ik_seed.expose_secret())[..8]));
    assert_eq!(text, "Seeds(redacted)");
}

// ---------------------------------------------------------------- onion address

/// Official Tor v3 vector (`test_hs_common.c`, `test_build_address`; `hs_build_address.py`).
#[test]
fn tor_official_address_vector() {
    let pubkey: [u8; 32] =
        unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            .try_into()
            .unwrap();
    let addr = "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid.onion";
    assert_eq!(derive::onion_address(&pubkey), addr);
    assert_eq!(derive::onion_pubkey_from_address(addr).unwrap(), pubkey);
}

/// `test_derive.PUBLIC_ADDRESSES`: decode and re-encode.
#[test]
fn known_public_addresses_roundtrip() {
    for addr in [
        "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion",
        "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
    ] {
        let pk = derive::onion_pubkey_from_address(addr).unwrap();
        assert_eq!(derive::onion_address(&pk), addr);
    }
}

/// `test_derive.test_roundtrip_and_rejections`.
#[test]
fn address_rejections() {
    let zero = [0u8; 32];
    let good = derive::onion_address(&zero);
    assert_eq!(derive::onion_pubkey_from_address(&good).unwrap(), zero);
    let body = &good[..good.len() - ".onion".len()];
    let last = if body.ends_with('b') { "c" } else { "b" };
    let flipped = format!("{}{last}.onion", &body[..body.len() - 1]);
    for bad in [
        good.to_uppercase(),
        flipped,
        body.to_string(),
        format!("{body}.onio"),
        format!("{}.onion", "a".repeat(55)),
        format!("{}.onion", "a".repeat(57)),
        format!("{}1.onion", &body[..55]),
        String::new(),
    ] {
        assert!(
            derive::onion_pubkey_from_address(&bad).is_err(),
            "accepted {bad}"
        );
    }
    // Version byte other than 0x03: build the raw form by hand from a valid address.
    let wrong_version = {
        // The last base32 character carries the low 5 bits of the version byte.
        let mut s = body.to_string();
        let c = s.pop().unwrap();
        let alt = if c == 'd' { 'e' } else { 'd' };
        s.push(alt);
        s + ".onion"
    };
    assert!(derive::onion_pubkey_from_address(&wrong_version).is_err());
}

/// `test_derive.test_checksum_formula`: SHA3-256(".onion checksum" || pk || 0x03)[:2].
#[test]
fn checksum_formula() {
    use sha3::{Digest, Sha3_256};
    let pk = [0x42u8; 32];
    let mut h = Sha3_256::new();
    h.update(b".onion checksum");
    h.update(pk);
    h.update([3u8]);
    let d = h.finalize();
    assert_eq!(derive::onion_checksum(&pk), [d[0], d[1]]);
}

// ---------------------------------------------------------------- storage.py subkeys

/// `test_storage_kat.test_kek_and_derived_keys` and the other store subkeys.
#[test]
fn store_subkeys_match_python() {
    let kat = Kat::load();
    let kek = kek(&kat);
    let contact: [u8; 32] = kat.arr("store.contact");
    let key_id: [u8; 4] = kat.arr("store.key_id");
    let id16: [u8; 16] = kat.arr("store.id16");
    let check =
        |name: &str, k: &Key32| assert_eq!(hex(k.expose_secret()), kat.text(name), "{name}");

    check(
        "store.prekey_wrapper",
        &keystore::prekey_wrapper(&kek, &contact, &key_id),
    );
    check(
        "store.epoch_wrapper",
        &keystore::epoch_wrapper(&kek, &contact, &id16),
    );
    check(
        "store.queue_wrapper",
        &keystore::send_queue_wrapper(&kek, &contact, &id16),
    );
    let mac = keystore::mac_keys(&kek);
    check("store.status_mac_key", &mac.status);
    check("store.meta_mac_key", &mac.meta);
    check(
        "store.integrity_mac_key",
        &keystore::integrity_mac_key(&kek),
    );
    let ct = keystore::contacts_keys(&kek);
    check("store.contacts_field_key", &ct.field);
    check("store.contacts_blind_key", &ct.blind);
    check("store.messages_body_key", &keystore::messages_key(&kek));
    check("store.seed_wrapper", &keystore::seed_wrapper(&kek));
    let cf = keystore::contacts_file_keys(&kek);
    check("contacts_file.enc_key", &cf.enc);
    check("contacts_file.check_key", &cf.check);
}

/// The literals of `test_storage_kat.py` (independent of `crypto_kat.txt`).
#[test]
fn store_subkeys_match_test_storage_kat_literals() {
    let kek = Key32::from_slice(&unhex(
        "0e7e88193648781b10b324b43f13877d27406d429cae0cb629fad1f87187f113",
    ))
    .unwrap();
    let contact: [u8; 32] = core::array::from_fn(|i| 0x20 + i as u8);
    let msg_id: [u8; 16] = core::array::from_fn(|i| 0x70 + i as u8);
    let w = keystore::prekey_wrapper(&kek, &contact, &[0, 0, 0, 7]);
    assert_eq!(
        hex(w.expose_secret()),
        "8adaeeb9d7c5b08845c2ef62d12f483572f25143e44a2b2c081578827a7872c3"
    );
    let mac = keystore::mac_keys(&kek);
    assert_eq!(
        hex(mac.status.expose_secret()),
        "80c4100b04bdb34d0111ddf5a9ffa10f68a71ad8d9f22c097030951467a2183e"
    );
    assert_eq!(
        hex(mac.meta.expose_secret()),
        "cd8b63d777f8b285852fc186d350b3d2d9e45b4a06351dcb6b7f9e1113b7a2ff"
    );
    assert_eq!(
        hex(keystore::send_queue_wrapper(&kek, &contact, &msg_id).expose_secret()),
        "373d58b249c197e1be87fe161946acb75096130e5f3bd2ce4df44b651849a456"
    );
    assert_eq!(
        hex(keystore::epoch_wrapper(&kek, &contact, &msg_id).expose_secret()),
        "0756914f3139e656499dacd2fa5a941ea3c107510a43fb8be500b19bf25671ab"
    );
}

/// `test_storage_kat.test_epoch_and_queue_wrappers_separated_by_type_tag` (format 2): for one
/// contact and an equal 16-byte id the epoch and queue wrappers differ, and neither equals the
/// untagged format 1 value.
#[test]
fn epoch_and_queue_wrappers_separated_by_type_tag() {
    let kat = Kat::load();
    let kek = kek(&kat);
    let contact: [u8; 32] = kat.arr("store.contact");
    let id16: [u8; 16] = kat.arr("store.id16");
    let ew = keystore::epoch_wrapper(&kek, &contact, &id16);
    let qw = keystore::send_queue_wrapper(&kek, &contact, &id16);
    assert_ne!(ew.expose_secret(), qw.expose_secret());

    let untagged = kat.text("store.untagged_wrapper_format1");
    assert_eq!(
        untagged,
        "e77fb1d2c50abfeaf69727bda635d6ddb36f35a036a3750cdc26a1fba1373d1e"
    );
    // The format 1 layout (no tag), recomputed with the generic HKDF: matches the literal.
    let prk = myrtana_crypto::hkdf::extract(labels::LABEL_WRAP, kek.expose_secret());
    let mut f1 = [0u8; 32];
    prk.expand_into(&[&contact, &id16], &mut f1).unwrap();
    assert_eq!(hex(&f1), untagged);
    assert_ne!(hex(ew.expose_secret()), untagged);
    assert_ne!(hex(qw.expose_secret()), untagged);

    assert_eq!(labels::WRAP_INFO_EPOCH, b"epoch-wrap\x00");
    assert_eq!(labels::WRAP_INFO_QUEUE, b"queue-wrap\x00");
    assert_eq!(keystore::FORMAT_VERSION, 2);
    // The info layouts: 11 + 32 + 16 = 59 B for both tagged wrappers, 36 B for the prekey one;
    // the tags have equal length and differ in content.
    assert_eq!(labels::WRAP_INFO_EPOCH.len(), labels::WRAP_INFO_QUEUE.len());
    assert_ne!(labels::WRAP_INFO_EPOCH, labels::WRAP_INFO_QUEUE);
    assert_eq!(labels::WRAP_INFO_EPOCH.len() + 32 + 16, 59);
}

/// The roots of different groups are independent: the same KEK gives different keys.
#[test]
fn subkeys_are_pairwise_distinct() {
    let kat = Kat::load();
    let kek = kek(&kat);
    let contact: [u8; 32] = kat.arr("store.contact");
    let id16: [u8; 16] = kat.arr("store.id16");
    let mac = keystore::mac_keys(&kek);
    let ct = keystore::contacts_keys(&kek);
    let cf = keystore::contacts_file_keys(&kek);
    let all = [
        keystore::prekey_wrapper(&kek, &contact, &[0, 0, 0, 7]),
        keystore::epoch_wrapper(&kek, &contact, &id16),
        keystore::send_queue_wrapper(&kek, &contact, &id16),
        keystore::integrity_mac_key(&kek),
        keystore::messages_key(&kek),
        keystore::seed_wrapper(&kek),
    ];
    let mut seen: Vec<[u8; 32]> = all.iter().map(|k| *k.expose_secret()).collect();
    for k in [
        &mac.status,
        &mac.meta,
        &ct.field,
        &ct.blind,
        &cf.enc,
        &cf.check,
    ] {
        seen.push(*k.expose_secret());
    }
    seen.push(*kek.expose_secret());
    let n = seen.len();
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), n);
}

// ---------------------------------------------------------------- epoch.py

/// `vectors\vectors-epoch-chain.md` (CK_0, MK/nonce/CK for i = 1..3) and `crypto_kat.txt`
/// (also i = 50).
#[test]
fn epoch_chain_matches_vectors() {
    let doc = vector_file("vectors-epoch-chain.md");
    let doc_value = |name: &str| -> String {
        let needle = format!("`{name}` = `");
        let start = doc.find(&needle).unwrap_or_else(|| panic!("{name}")) + needle.len();
        doc[start..start + doc[start..].find('`').unwrap()].to_string()
    };
    let kat = Kat::load();
    assert_eq!(
        hex(&kat.bytes("epoch.epoch_id")),
        "000102030405060708090a0b0c0d0e0f"
    );
    let root = Key32::from_slice(&kat.bytes("epoch.epoch_root")).unwrap();
    let mut ck = epoch::chain_init(&kat.arr("epoch.epoch_id"), &root);
    assert_eq!(hex(ck.expose_secret()), doc_value("CK_0"));
    assert_eq!(hex(ck.expose_secret()), kat.text("epoch.ck0"));
    for i in 1..=50u16 {
        let mk = epoch::message_key(&ck, i).unwrap();
        let nonce = epoch::message_nonce(&mk);
        let next = epoch::chain_next(&ck, i).unwrap();
        if i <= 3 {
            assert_eq!(hex(mk.expose_secret()), doc_value(&format!("MK_{i}")));
            assert_eq!(hex(&nonce), doc_value(&format!("nonce_{i}")));
            assert_eq!(hex(next.expose_secret()), doc_value(&format!("CK_{i}")));
        }
        if [1, 2, 3, 50].contains(&i) {
            assert_eq!(hex(mk.expose_secret()), kat.text(&format!("epoch.{i}.mk")));
            assert_eq!(hex(&nonce), kat.text(&format!("epoch.{i}.nonce")));
            assert_eq!(
                hex(next.expose_secret()),
                kat.text(&format!("epoch.{i}.ck"))
            );
        }
        ck = next;
    }
}

#[test]
fn epoch_index_bounds() {
    let ck = Key32::from_array([7u8; 32]);
    for bad in [0u16, 51, u16::MAX] {
        assert_eq!(
            epoch::message_key(&ck, bad).err(),
            Some(CryptoError::MsgIndex)
        );
        assert_eq!(
            epoch::chain_next(&ck, bad).err(),
            Some(CryptoError::MsgIndex)
        );
    }
    assert!(epoch::message_key(&ck, 1).is_ok());
    assert!(epoch::chain_next(&ck, 50).is_ok());
}

#[test]
fn error_texts_carry_no_input() {
    let err = derive::onion_pubkey_from_address("secretsecret.onion").unwrap_err();
    assert!(!err.to_string().contains("secret"), "{err}");
}
