//! Stage 3.6: Ed25519 public keys from seeds.
//!
//! - `vectors\crypto_kat.txt`: `derive.<n>.ik_public` / `derive.<n>.onion_public` from
//!   `ik_seed` / `onion_seed` (Python `derive_from_master_seed`, `ed25519_lib.public_from_seed`),
//!   and from the scalar of `onion_expanded_secret` (`ed25519_strict.public_from_scalar`);
//! - `vectors\ed25519_vectors.inc` (Tor): seed -> public, expanded -> public
//!   (`test_vectors_tor.SeedToExpandedToPublic`).

mod common;
mod ed25519_common;

use common::{Kat, hex};
use ed25519_common::inc_array;
use myrtana_crypto::ed25519;
use myrtana_crypto::{Key32, SecretBytes, derive};

fn scalar_of(expanded: &[u8]) -> SecretBytes<32> {
    SecretBytes::<32>::from_slice(&expanded[..32]).unwrap()
}

#[test]
fn kat_ik_and_onion_public_from_seeds() {
    let kat = Kat::load();
    let n = kat.count("derive", "master_seed");
    assert_eq!(n, 6);
    for i in 0..n {
        let ik_seed = Key32::from_array(kat.arr(&format!("derive.{i}.ik_seed")));
        let onion_seed = Key32::from_array(kat.arr(&format!("derive.{i}.onion_seed")));
        assert_eq!(
            hex(&ed25519::public_from_seed(&ik_seed)),
            kat.text(&format!("derive.{i}.ik_public")),
            "derive.{i}.ik_public"
        );
        let onion_public = ed25519::public_from_seed(&onion_seed);
        assert_eq!(
            hex(&onion_public),
            kat.text(&format!("derive.{i}.onion_public")),
            "derive.{i}.onion_public"
        );
        // the ED25519-V3 path: expanded secret -> scalar -> public
        let e = derive::onion_expanded_secret(&onion_seed);
        assert_eq!(
            ed25519::public_from_scalar(&scalar_of(e.expose_secret())),
            onion_public
        );
        assert_eq!(
            derive::onion_address(&onion_public),
            kat.text(&format!("derive.{i}.onion_address"))
        );
        // the keys are valid strict keys
        assert_eq!(ed25519::check_public_key(&onion_public), Ok(()));
    }
}

#[test]
fn kat_full_chain_from_master_seed() {
    let kat = Kat::load();
    for i in 0..kat.count("derive", "master_seed") {
        let seeds = derive::derive_seeds(&kat.bytes(&format!("derive.{i}.master_seed"))).unwrap();
        assert_eq!(
            hex(&ed25519::public_from_seed(&seeds.ik_seed)),
            kat.text(&format!("derive.{i}.ik_public"))
        );
        assert_eq!(
            hex(&ed25519::public_from_seed(&seeds.onion_seed)),
            kat.text(&format!("derive.{i}.onion_public"))
        );
    }
}

#[test]
fn tor_inc_seed_expanded_public() {
    let seeds = inc_array("ED25519_SECRET_KEYS");
    let expanded = inc_array("ED25519_EXPANDED_SECRET_KEYS");
    let public = inc_array("ED25519_PUBLIC_KEYS");
    assert_eq!((seeds.len(), expanded.len(), public.len()), (10, 10, 10));
    assert!(seeds.iter().all(|s| s.len() == 32));
    assert!(expanded.iter().all(|e| e.len() == 64));
    assert!(public.iter().all(|p| p.len() == 32));
    for i in 0..10 {
        let seed = Key32::from_slice(&seeds[i]).unwrap();
        assert_eq!(
            ed25519::public_from_seed(&seed).to_vec(),
            public[i],
            "seed {i}"
        );
        let ours = derive::onion_expanded_secret(&seed);
        assert_eq!(ours.expose_secret().to_vec(), expanded[i], "expanded {i}");
        // the expanded -> public link separately: the scalar is taken from the .inc
        assert_eq!(
            ed25519::public_from_scalar(&scalar_of(&expanded[i])).to_vec(),
            public[i],
            "scalar {i}"
        );
    }
}
