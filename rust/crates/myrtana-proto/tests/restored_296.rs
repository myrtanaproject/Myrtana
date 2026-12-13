//! Task 296: the first key issue to a contact is not subject to the 10-minute cooldown on a node
//! restored from the mnemonic (`bob_check_tx` / `bob_reserve` of `myrtana_proto::contact`).
//!
//! Checked through `BobIssuer::handle_req_bundle` over a real temporary store: an ordinary node
//! (the flag is not set) keeps the cooldown; a restored node issues the first time to every
//! contact without the cooldown (the marker is per contact, not global) and then applies the
//! cooldown; the marker survives reopening of the store.
//!
//! Synthetic data only: the seeds and nonces are repeated bytes, the KEK is a test constant.
//! `unwrap()` / `expect()` are used in the tests only: a failure is a failed test.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_crypto::{Key32, ed25519};
use myrtana_proto::contact::BobIssuer;
use myrtana_proto::incoming::{Action, Reason};
use myrtana_store::__create_keystore_with_kek;
use myrtana_store::read::{__open_read_only_with_kek, ReadOnlyStore};
use myrtana_store::write::{
    __open_for_write_with_kek, NonceSource, WriteStore, with_write_transaction,
};
use myrtana_wire::{CheckError, Ed25519Verifier, Ik, Sig, SignatureReason, signed_req_bundle};

const SALT: [u8; SALT_LEN] = [7; SALT_LEN];
const OWN_SEED: [u8; 32] = [0x11; 32];
const SEED_A: [u8; 32] = [0x21; 32];
const SEED_B: [u8; 32] = [0x22; 32];
const T0: u64 = 1_794_700_000_000;
const MINUTE: u64 = 60_000;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-proto-r296-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn kek() -> Key32 {
    Key32::from_array([0x42; 32])
}

fn nonces() -> Box<dyn NonceSource> {
    let mut n: u64 = 0;
    Box::new(move || {
        n += 1;
        let mut out = [0xA5u8; 12];
        out[..8].copy_from_slice(&n.to_be_bytes());
        out
    })
}

fn open_w(path: &Path) -> WriteStore {
    __open_for_write_with_kek(path, kek(), nonces()).unwrap()
}

fn open_r(path: &Path) -> ReadOnlyStore {
    __open_read_only_with_kek(path, kek()).unwrap()
}

#[derive(Clone, Copy)]
struct TestVerifier;

impl Ed25519Verifier for TestVerifier {
    fn check_signature(&self, pk: &Ik, message: &[u8], sig: &Sig) -> Result<(), CheckError> {
        ed25519::check_signature(pk, message, sig).map_err(|e| {
            CheckError::Rejected(
                SignatureReason::from_code(e.code()).expect("a wire reason for every code"),
            )
        })
    }
}

/// A node (Bob) with a store and an issuer; every request is a fresh signed REQ_BUNDLE.
struct Node {
    dir: TempDir,
    store: WriteStore,
    reads: ReadOnlyStore,
    issuer: BobIssuer,
    own: Ik,
    counter: u32,
}

fn ik_of(seed: [u8; 32]) -> Ik {
    ed25519::public_from_seed(&Key32::from_array(seed))
}

impl Node {
    fn new(tag: &str) -> Node {
        let dir = TempDir::new(tag);
        let path = dir.path("keys.sqlite");
        __create_keystore_with_kek(&path, &kek(), &SALT).unwrap();
        let store = open_w(&path);
        let reads = open_r(&path);
        let own = ik_of(OWN_SEED);
        let issuer = BobIssuer::new(own, Key32::from_array(OWN_SEED)).unwrap();
        Node {
            dir,
            store,
            reads,
            issuer,
            own,
            counter: 0,
        }
    }

    fn restored(tag: &str) -> Node {
        let mut n = Node::new(tag);
        with_write_transaction(&mut n.store, |tx| tx.restored_flag_set(true)).unwrap();
        n
    }

    /// Close and open both connections again on the same file.
    fn reopen(&mut self) {
        let path = self.dir.path("keys.sqlite");
        // the file lock: the old connections must be gone before the new write opening
        let tmp = TempDir::new("reopen-swap");
        let placeholder_path = tmp.path("keys.sqlite");
        __create_keystore_with_kek(&placeholder_path, &kek(), &SALT).unwrap();
        drop(std::mem::replace(
            &mut self.store,
            open_w(&placeholder_path),
        ));
        self.reads = open_r(&placeholder_path);
        self.store = open_w(&path);
        self.reads = open_r(&path);
    }

    /// One REQ_BUNDLE of the contact (by seed) at `now` ms (`created_at == now`, a new nonce_A).
    fn request(&mut self, seed: [u8; 32], now: u64) -> (Action, Reason) {
        self.counter += 1;
        let ik_a = ik_of(seed);
        let mut nonce = [0x50u8; 32];
        nonce[..4].copy_from_slice(&self.counter.to_be_bytes());
        let signed = signed_req_bundle(&ik_a, &self.own, now, &nonce, 0);
        let sig = ed25519::sign(&Key32::from_array(seed), &signed);
        let data = myrtana_wire::build_req_bundle(&ik_a, &self.own, now, &nonce, 0, &sig).unwrap();
        // distinct Key_IDs and keys over all issues of the node
        let mut draw = self.counter.wrapping_mul(1000);
        let mut rng = |buf: &mut [u8]| {
            draw += 1;
            if buf.len() == 4 {
                buf.copy_from_slice(&draw.to_be_bytes());
            } else {
                buf.fill((draw % 251) as u8 + 1);
            }
        };
        let d = self
            .issuer
            .handle_req_bundle(
                &mut self.store,
                &self.reads,
                &TestVerifier,
                &mut rng,
                &data,
                now,
                |_: &Ik| true,
            )
            .unwrap();
        (d.action, d.reason)
    }
}

const ISSUED: (Action, Reason) = (Action::Accept, Reason::Ok);
const LIMITED: (Action, Reason) = (Action::ReplyRateLimited, Reason::RateLimited);

#[test]
fn ordinary_node_keeps_the_cooldown() {
    let mut n = Node::new("ordinary");
    assert!(!n.reads.restored_flag_get().unwrap());
    assert_eq!(n.request(SEED_A, T0), ISSUED);
    assert_eq!(n.request(SEED_A, T0 + MINUTE), LIMITED, "within 10 minutes");
    assert_eq!(n.request(SEED_A, T0 + 11 * MINUTE), ISSUED, "after it");
    assert!(
        !n.reads.restored_free_used(&ik_of(SEED_A)).unwrap(),
        "no marker is written on an ordinary node"
    );
}

#[test]
fn restored_node_first_issue_free_then_cooldown() {
    let mut n = Node::restored("restored");
    assert!(n.reads.restored_flag_get().unwrap());
    let a = ik_of(SEED_A);
    assert!(!n.reads.restored_free_used(&a).unwrap());
    assert_eq!(n.request(SEED_A, T0), ISSUED);
    assert!(n.reads.restored_free_used(&a).unwrap(), "the marker is set");
    assert_eq!(n.request(SEED_A, T0 + MINUTE), LIMITED, "within 10 minutes");
    assert_eq!(n.request(SEED_A, T0 + 11 * MINUTE), ISSUED, "after it");
}

#[test]
fn restored_node_marker_is_per_contact() {
    let mut n = Node::restored("per-contact");
    assert_eq!(n.request(SEED_A, T0), ISSUED);
    // another contact, a moment later: its first issue is free too
    assert_eq!(n.request(SEED_B, T0 + 1000), ISSUED);
    assert!(n.reads.restored_free_used(&ik_of(SEED_A)).unwrap());
    assert!(n.reads.restored_free_used(&ik_of(SEED_B)).unwrap());
    // both are now under the cooldown
    assert_eq!(n.request(SEED_A, T0 + MINUTE), LIMITED);
    assert_eq!(n.request(SEED_B, T0 + MINUTE), LIMITED);
}

#[test]
fn restored_marker_survives_reopening() {
    let mut n = Node::restored("reopen");
    assert_eq!(n.request(SEED_A, T0), ISSUED);
    n.reopen();
    assert!(n.reads.restored_flag_get().unwrap());
    assert!(n.reads.restored_free_used(&ik_of(SEED_A)).unwrap());
    assert!(!n.reads.restored_free_used(&ik_of(SEED_B)).unwrap());
    assert_eq!(
        n.request(SEED_A, T0 + MINUTE),
        LIMITED,
        "the cooldown after reopening"
    );
    assert_eq!(
        n.request(SEED_B, T0 + 2 * MINUTE),
        ISSUED,
        "a contact not served before reopening is still free"
    );
}
