//! Stage 3.3: ChaCha20-Poly1305 and HKDF-SHA256.
//!
//! References: RFC 8439 section 2.8.2 and RFC 5869 appendix A.1-A.3 (`vectors\vectors-rfc.md`);
//! `test_derive.HkdfRfc5869` (cases 1, 3, length limits); the blob literals of
//! `test_storage_kat.py` (prekey, node seed, send queue); the epoch seal values of
//! `vectors\crypto_kat.txt` (generated from `epoch.seal`).

mod common;

use common::{Kat, hex, rfc_section, unhex, unhex_n};
use myrtana_crypto::hkdf::{self, MAX_OKM_LEN};
use myrtana_crypto::{CryptoError, Key32, aead, epoch, keystore};

fn key(hex32: &str) -> Key32 {
    Key32::from_slice(&unhex(hex32)).expect("32 bytes")
}

// ---------------------------------------------------------------- RFC 8439

#[test]
fn rfc8439_2_8_2_seal_and_open() {
    let v = rfc_section("RFC 8439, section 2.8.2");
    let k = key(&v["key"]);
    let nonce: [u8; 12] = unhex_n(&v["nonce (constant 07000000 || iv 4041424344454647)"]);
    let aad = unhex(&v["aad"]);
    let pt = v["plaintext (ASCII)"].as_bytes();
    assert_eq!(pt.len(), 114, "RFC 8439 2.8.2 plaintext is 114 bytes");
    let expected = format!("{}{}", v["ciphertext"], v["tag"]);

    let sealed = aead::seal(&k, &nonce, &aad, pt).unwrap();
    assert_eq!(hex(&sealed), expected);
    let opened = aead::open(&k, &nonce, &aad, &sealed).unwrap();
    assert_eq!(opened.as_slice(), pt);
}

#[test]
fn aead_rejects_any_change() {
    let v = rfc_section("RFC 8439, section 2.8.2");
    let k = key(&v["key"]);
    let nonce: [u8; 12] = unhex_n(&v["nonce (constant 07000000 || iv 4041424344454647)"]);
    let aad = unhex(&v["aad"]);
    let sealed = unhex(&format!("{}{}", v["ciphertext"], v["tag"]));

    for i in [0, sealed.len() / 2, sealed.len() - 1] {
        let mut bad = sealed.clone();
        bad[i] ^= 0x01;
        assert_eq!(
            aead::open(&k, &nonce, &aad, &bad),
            Err(CryptoError::AeadOpen)
        );
    }
    let mut bad_aad = aad.clone();
    bad_aad[0] ^= 0x80;
    assert_eq!(
        aead::open(&k, &nonce, &bad_aad, &sealed),
        Err(CryptoError::AeadOpen)
    );
    let mut bad_nonce = nonce;
    bad_nonce[11] ^= 1;
    assert_eq!(
        aead::open(&k, &bad_nonce, &aad, &sealed),
        Err(CryptoError::AeadOpen)
    );
    let mut other = *k.expose_secret();
    other[0] ^= 1;
    assert_eq!(
        aead::open(&Key32::from_array(other), &nonce, &aad, &sealed),
        Err(CryptoError::AeadOpen)
    );
    assert_eq!(
        aead::open(&k, &nonce, &aad, &sealed[..15]),
        Err(CryptoError::AeadOpen)
    );
    assert_eq!(
        aead::open(&k, &nonce, &aad, &[]),
        Err(CryptoError::AeadOpen)
    );
}

#[test]
fn aead_empty_plaintext_is_tag_only() {
    let k = key(&"00".repeat(32));
    let sealed = aead::seal(&k, &[0u8; 12], b"", b"").unwrap();
    assert_eq!(sealed.len(), aead::TAG_LEN);
    assert!(aead::open(&k, &[0u8; 12], b"", &sealed).unwrap().is_empty());
}

// ---------------------------------------------------------------- test_storage_kat.py blobs

const KEK_HEX: &str = "0e7e88193648781b10b324b43f13877d27406d429cae0cb629fad1f87187f113";

fn range(from: u8, to: u8) -> Vec<u8> {
    (from..to).collect()
}

/// `test_prekey_blob_layout_spec`: ChaCha20-Poly1305(wrapper, NONCE_PREKEY, PREKEY,
/// AAD = "myrtana-v2-keystore-blob" || 0x01 || KEY_ID).
#[test]
fn storage_kat_prekey_blob() {
    let kek = key(KEK_HEX);
    let contact: [u8; 32] = range(0x20, 0x40).try_into().unwrap();
    let key_id = [0u8, 0, 0, 7];
    let wrapper = keystore::prekey_wrapper(&kek, &contact, &key_id);
    let nonce: [u8; 12] = range(0x60, 0x6c).try_into().unwrap();
    let aad = [b"myrtana-v2-keystore-blob".as_slice(), &[1], &key_id].concat();
    let blob = aead::seal(&wrapper, &nonce, &aad, &range(0x40, 0x60)).unwrap();
    assert_eq!(
        hex(&blob),
        "2d9c3acdd8ca4636c73865f3de0c42d61503d90c2bd795f04270ec7378912b82\
         a67d77a3e9a971f8cc78ca44d42dacc9"
    );
    // A blob under another Key_ID's AAD does not open (test_kat_blob_rejected_with_wrong_aad_key_id).
    let other_aad = [b"myrtana-v2-keystore-blob".as_slice(), &[1], &[0, 0, 0, 8]].concat();
    assert_eq!(
        aead::open(&wrapper, &nonce, &other_aad, &blob),
        Err(CryptoError::AeadOpen)
    );
}

/// `test_node_seed_blob_spec`: nonce || ChaCha20-Poly1305(K_seed, nonce, ik_seed || onion_seed,
/// AAD = "myrtana-v2-node-seed" || BE64(1)), 92 B.
#[test]
fn storage_kat_node_seed_blob() {
    let kek = key(KEK_HEX);
    let nonce: [u8; 12] = range(0xc0, 0xcc).try_into().unwrap();
    let plain = [range(0x80, 0xa0), range(0xa0, 0xc0)].concat();
    let aad = [b"myrtana-v2-node-seed".as_slice(), &1u64.to_be_bytes()].concat();
    let ct = aead::seal(&keystore::seed_wrapper(&kek), &nonce, &aad, &plain).unwrap();
    let blob = [nonce.as_slice(), &ct].concat();
    assert_eq!(blob.len(), 92);
    assert_eq!(
        hex(&blob),
        "c0c1c2c3c4c5c6c7c8c9cacb\
         3d2e478d2899ecb50b1e59b0640885953b9a868c20e9cb9b261189e00c92b090\
         f7abe942f2a0803685f522cd9b8145a769c360d519921584bf018a1e5045136f\
         8b16ae34325e95904171775fde88d57a"
    );
}

/// `test_send_queue_blob_and_macs`: nonce || ChaCha20-Poly1305(queue wrapper (format 2),
/// nonce, "KAT payload 116", AAD = "myrtana-v2-keystore-blob" || 0x01 || msg_id).
#[test]
fn storage_kat_send_queue_blob() {
    let kek = key(KEK_HEX);
    let contact: [u8; 32] = range(0x20, 0x40).try_into().unwrap();
    let msg_id: [u8; 16] = range(0x70, 0x80).try_into().unwrap();
    let nonce: [u8; 12] = range(0xd0, 0xdc).try_into().unwrap();
    let aad = [b"myrtana-v2-keystore-blob".as_slice(), &[1], &msg_id].concat();
    let w = keystore::send_queue_wrapper(&kek, &contact, &msg_id);
    let ct = aead::seal(&w, &nonce, &aad, b"KAT payload 116").unwrap();
    assert_eq!(
        hex(&[nonce.as_slice(), &ct].concat()),
        "d0d1d2d3d4d5d6d7d8d9dadb\
         f67d1cb37fbfba292fd5d888b6d6f388812a23bec85f7a47ce4a96ff38493e"
    );
    assert_eq!(
        aead::open(&w, &nonce, &aad, &ct).unwrap().as_slice(),
        b"KAT payload 116"
    );
}

/// `epoch.seal` = ChaCha20-Poly1305(MK_i, nonce_i, aad, plaintext) for i = 1, 2, 3, 50.
#[test]
fn epoch_seal_kat() {
    let kat = Kat::load();
    let root = Key32::from_slice(&kat.bytes("epoch.epoch_root")).unwrap();
    let aad = kat.bytes("epoch.seal.aad");
    let pt = kat.bytes("epoch.seal.plaintext");
    let mut ck = epoch::chain_init(&kat.arr("epoch.epoch_id"), &root);
    for i in 1..=50u16 {
        let mk = epoch::message_key(&ck, i).unwrap();
        let nonce = epoch::message_nonce(&mk);
        if [1, 2, 3, 50].contains(&i) {
            let sealed = aead::seal(&mk, &nonce, &aad, &pt).unwrap();
            assert_eq!(
                hex(&sealed),
                kat.text(&format!("epoch.{i}.seal")),
                "i = {i}"
            );
            assert_eq!(
                aead::open(&mk, &nonce, &aad, &sealed).unwrap().as_slice(),
                pt
            );
        }
        ck = epoch::chain_next(&ck, i).unwrap();
    }
}

// ---------------------------------------------------------------- RFC 5869

fn rfc5869(heading: &str) {
    let v = rfc_section(heading);
    assert_eq!(v["hash"], "SHA-256");
    let (ikm, salt, info) = (unhex(&v["IKM"]), unhex(&v["salt"]), unhex(&v["info"]));
    let len: usize = v["L"].parse().unwrap();
    let prk = hkdf::extract(&salt, &ikm);
    assert_eq!(hex(prk.expose_secret()), v["PRK"], "{heading}: PRK");
    let mut okm = vec![0u8; len];
    prk.expand_into(&[&info], &mut okm).unwrap();
    assert_eq!(hex(&okm), v["OKM"], "{heading}: OKM");
    let mut one_shot = vec![0u8; len];
    hkdf::hkdf_sha256(&salt, &ikm, &info, &mut one_shot).unwrap();
    assert_eq!(okm, one_shot);
    // Split info gives the same output as the concatenation.
    if info.len() > 1 {
        let (a, b) = info.split_at(info.len() / 2);
        let mut split = vec![0u8; len];
        prk.expand_into(&[a, b], &mut split).unwrap();
        assert_eq!(okm, split);
    }
}

#[test]
fn rfc5869_case_1() {
    rfc5869("RFC 5869, Appendix A.1");
}

#[test]
fn rfc5869_case_2() {
    rfc5869("RFC 5869, Appendix A.2");
}

#[test]
fn rfc5869_case_3_empty_salt_and_info() {
    rfc5869("RFC 5869, Appendix A.3");
}

/// `test_derive.HkdfRfc5869` literals (cases 1 and 3), independent of `vectors-rfc.md`.
#[test]
fn test_derive_hkdf_literals() {
    let ikm = [0x0bu8; 22];
    let prk = hkdf::extract(&(0x00..0x0d).collect::<Vec<u8>>(), &ikm);
    assert_eq!(
        hex(prk.expose_secret()),
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    );
    let mut okm = [0u8; 42];
    prk.expand_into(&[&(0xf0..0xfa).collect::<Vec<u8>>()], &mut okm)
        .unwrap();
    assert_eq!(
        hex(&okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
    let prk3 = hkdf::extract(b"", &ikm);
    assert_eq!(
        hex(prk3.expose_secret()),
        "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
    );
    prk3.expand_into(&[b""], &mut okm).unwrap();
    assert_eq!(
        hex(&okm),
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
    );
}

/// An empty salt equals 32 zero bytes (`derive.hkdf_extract`, RFC 5869 section 2.2).
#[test]
fn empty_salt_is_32_zero_bytes() {
    let a = hkdf::extract(b"", b"ikm");
    let b = hkdf::extract(&[0u8; 32], b"ikm");
    assert_eq!(a.expose_secret(), b.expose_secret());
}

/// `test_derive.HkdfRfc5869.test_length_limits`.
#[test]
fn hkdf_length_limits() {
    let prk = hkdf::extract(b"s", b"k");
    assert_eq!(
        prk.expand_into(&[b""], &mut []),
        Err(CryptoError::HkdfLength)
    );
    let mut too_long = vec![0u8; MAX_OKM_LEN + 1];
    assert_eq!(
        prk.expand_into(&[b""], &mut too_long),
        Err(CryptoError::HkdfLength)
    );
    let mut max = vec![0u8; MAX_OKM_LEN];
    prk.expand_into(&[b""], &mut max).unwrap();
    assert_eq!(MAX_OKM_LEN, 255 * 32);
}

#[test]
fn debug_output_hides_key_material() {
    let k = key(KEK_HEX);
    let text = format!("{k:?} {:?}", hkdf::extract(b"s", k.expose_secret()));
    assert!(!text.contains("0e7e"), "{text}");
    assert!(text.contains("redacted"));
}
