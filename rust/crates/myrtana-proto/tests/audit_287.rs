//! Task 287 (F1 of the second audit): the quota of REQ_CONTACT and `time_floor`.
//!
//! The core (`myrtana-core` `net::req_contact`) runs `check_req_contact_deferred` (the checks of
//! `check_req_contact` without the write of the floor), then `req_contact_gate` (the known
//! contact, the per-IK limit, the node quota L5, the buffer) and only then
//! `commit_req_contact_floor` when `ReqContactOutcome::raises_floor`. The same sequence is run
//! here on a real store with really signed requests: a signed request over the node quota (or
//! refused by the per-IK limit) leaves no `time_floor` row and does not raise an existing floor.
//! The old order (`check_req_contact`, the floor written right after the signature) is shown
//! for contrast. Synthetic keys only.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_crypto::{Key32, ed25519};
use myrtana_proto::contact::{
    check_req_contact, check_req_contact_deferred, commit_req_contact_floor,
};
use myrtana_proto::link::{
    LinkDrop, PendingAdmit, REQ_CONTACT_NODE_QUOTA, ReqContactOutcome, ReqContactRateLimiter,
    req_contact_gate,
};
use myrtana_proto::loopback::StrictVerifier;
use myrtana_store::__create_keystore_with_kek;
use myrtana_store::read::{__open_read_only_with_kek, ReadOnlyStore};
use myrtana_store::write::{__open_for_write_with_kek, NonceSource, WriteStore};
use myrtana_wire::{Ik, build_req_contact, signed_req_contact};

/// The system time of the requests (ms): a time of 2026.
const T0: u64 = 1_796_000_000_000;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-proto-a287-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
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
        let mut out = [0xA9u8; 12];
        out[..8].copy_from_slice(&n.to_be_bytes());
        out
    })
}

struct State {
    // dropped before the folder
    ro: ReadOnlyStore,
    store: WriteStore,
    _dir: TempDir,
}

impl State {
    fn new(tag: &str) -> Self {
        let dir = TempDir::new(tag);
        let path = dir.0.join("keys.sqlite");
        __create_keystore_with_kek(&path, &kek(), &[9; SALT_LEN]).unwrap();
        let store = __open_for_write_with_kek(&path, kek(), nonces()).unwrap();
        let ro = __open_read_only_with_kek(&path, kek()).unwrap();
        Self {
            ro,
            store,
            _dir: dir,
        }
    }

    fn floor_rows(&self) -> i64 {
        self.store
            .__connection()
            .query_row("SELECT COUNT(*) FROM time_floor", [], |r| r.get(0))
            .unwrap()
    }

    fn floor_of(&self, ik: &Ik) -> Option<i64> {
        self.store
            .__connection()
            .query_row(
                "SELECT max_observed_ms FROM time_floor WHERE contact_id = ?",
                [ik.as_slice()],
                |r| r.get(0),
            )
            .ok()
    }

    /// The sequence of the core after task 287; returns the outcome of the gate.
    fn route(
        &mut self,
        limiter: &mut ReqContactRateLimiter,
        data: &[u8],
        system_time: u64,
    ) -> ReqContactOutcome {
        let d = check_req_contact_deferred(
            &mut self.store,
            &self.ro,
            &StrictVerifier,
            data,
            system_time,
        )
        .unwrap();
        assert!(d.accepted(), "a valid signed request: {:?}", d.reason);
        let outcome = req_contact_gate(
            &d,
            |_| false,
            limiter,
            i64::try_from(system_time).unwrap(),
            |_, _| PendingAdmit::Added,
        )
        .unwrap();
        if outcome.raises_floor() {
            commit_req_contact_floor(&mut self.store, &d, system_time).unwrap();
        }
        outcome
    }
}

/// A signed REQ_CONTACT of the synthetic key number `i`: (IK_A, the packet).
fn request(i: u32, nonce_tag: u8, created_at: u64) -> (Ik, Vec<u8>) {
    let mut seed = [0x5Au8; 32];
    seed[..4].copy_from_slice(&i.to_be_bytes());
    let seed = Key32::from_array(seed);
    let ik: Ik = ed25519::public_from_seed(&seed);
    let mut nonce = [nonce_tag; 32];
    nonce[..4].copy_from_slice(&i.to_be_bytes());
    let sig = ed25519::sign(&seed, &signed_req_contact(&ik, created_at, &nonce));
    (ik, build_req_contact(&ik, created_at, &nonce, &sig))
}

#[test]
fn request_over_node_quota_leaves_no_time_floor_row() {
    let mut st = State::new("quota");
    let mut limiter = ReqContactRateLimiter::default();
    let quota = u32::try_from(REQ_CONTACT_NODE_QUOTA).unwrap();
    let extra = 5u32;
    let mut over = Vec::new();
    for i in 0..quota + extra {
        let t = T0 + u64::from(i);
        let (ik, data) = request(i, 0x01, t);
        let outcome = st.route(&mut limiter, &data, t);
        if i < quota {
            assert_eq!(outcome, ReqContactOutcome::Admitted(PendingAdmit::Added));
            assert_eq!(st.floor_of(&ik), Some(i64::try_from(t).unwrap()));
        } else {
            assert_eq!(outcome, ReqContactOutcome::Dropped(LinkDrop::NodeQuota));
            assert_eq!(
                st.floor_of(&ik),
                None,
                "request #{i} over the quota wrote a floor"
            );
            over.push(ik);
        }
    }
    assert_eq!(over.len(), 5);
    assert_eq!(
        st.floor_rows(),
        i64::from(quota),
        "only the admitted requests have a row"
    );
}

#[test]
fn request_refused_by_the_ik_limit_does_not_raise_the_floor() {
    let mut st = State::new("iklimit");
    let mut limiter = ReqContactRateLimiter::default();
    let (ik, first) = request(7, 0x01, T0);
    assert_eq!(
        st.route(&mut limiter, &first, T0),
        ReqContactOutcome::Admitted(PendingAdmit::Added)
    );
    assert_eq!(st.floor_of(&ik), Some(i64::try_from(T0).unwrap()));
    // the same IK, a new nonce, a minute later: DROP_RATE_LIMIT, the floor stays
    let t1 = T0 + 60_000;
    let (_, again) = request(7, 0x02, t1);
    assert_eq!(
        st.route(&mut limiter, &again, t1),
        ReqContactOutcome::Dropped(LinkDrop::RateLimit)
    );
    assert_eq!(st.floor_of(&ik), Some(i64::try_from(T0).unwrap()));
    assert_eq!(st.floor_rows(), 1);
}

#[test]
fn deferred_check_writes_nothing_and_decides_as_the_old_check() {
    // The decision is the same; only the old check writes the floor.
    let mut st = State::new("same");
    let (ik, data) = request(3, 0x01, T0);
    let d = check_req_contact_deferred(&mut st.store, &st.ro, &StrictVerifier, &data, T0).unwrap();
    assert_eq!(st.floor_rows(), 0, "the deferred check writes no floor");
    let old = check_req_contact(&mut st.store, &st.ro, &StrictVerifier, &data, T0).unwrap();
    assert_eq!(d, old);
    assert_eq!(st.floor_of(&ik), Some(i64::try_from(T0).unwrap()));
}

#[test]
fn old_order_writes_a_row_for_each_request_over_the_quota() {
    // Contrast (the finding F1): with the floor written right after the signature, every signed
    // request over the quota leaves its own `time_floor` row.
    let mut st = State::new("old");
    let mut limiter = ReqContactRateLimiter::default();
    let quota = u32::try_from(REQ_CONTACT_NODE_QUOTA).unwrap();
    for i in 0..quota + 5 {
        let t = T0 + u64::from(i);
        let (_, data) = request(i, 0x01, t);
        let d = check_req_contact(&mut st.store, &st.ro, &StrictVerifier, &data, t).unwrap();
        let _ = req_contact_gate(
            &d,
            |_| false,
            &mut limiter,
            i64::try_from(t).unwrap(),
            |_, _| PendingAdmit::Added,
        )
        .unwrap();
    }
    assert_eq!(st.floor_rows(), i64::from(quota + 5));
}

#[test]
fn raises_floor_by_outcome() {
    use ReqContactOutcome::{Admitted, Dropped};
    assert!(Dropped(LinkDrop::KnownContact).raises_floor());
    assert!(!Dropped(LinkDrop::RateLimit).raises_floor());
    assert!(!Dropped(LinkDrop::NodeQuota).raises_floor());
    assert!(!Dropped(LinkDrop::ContactRejected).raises_floor());
    assert!(Admitted(PendingAdmit::Added).raises_floor());
    assert!(Admitted(PendingAdmit::Duplicate).raises_floor());
    assert!(Admitted(PendingAdmit::Replaced).raises_floor());
    assert!(Admitted(PendingAdmit::Evicted).raises_floor());
    assert!(!Admitted(PendingAdmit::Dropped).raises_floor());
}
