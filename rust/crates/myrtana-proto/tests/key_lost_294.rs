//! Task 294, option «a» (owner's decision): on the second signed ERR_KEY_LOST for the same message
//! (`MAX_RETRIES = 1`) the sender does not skip the message any more. It drops the whole key pool of
//! the contact (AVAILABLE -> DEPRECATED), marks the contact as needing keys, and keeps the message
//! queued, so the automatic REQ_BUNDLE can deliver a new key set. Other contacts are not affected.

mod support_240;

use myrtana_proto::outgoing::SEND_QUEUED_NO_KEYS;
use support_240::{ErrKind, Signing, World};

#[test]
fn second_key_lost_drops_the_whole_pool_and_keeps_the_message_queued() {
    let mut w = World::new(true);
    let (mid, env) = w.queued_unanswered(b"hello");
    assert!(
        !w.pool().starts_with("0,"),
        "the contact has available keys: {}",
        w.pool()
    );
    assert!(
        !w.out.needs_keys(&w.bob),
        "no key request before the errors"
    );

    let e = w.err(ErrKind::KeyLost, &env, &mid, Signing::good());
    assert_eq!(
        w.reply(&mid, Some(&e), support_240::T0),
        "RESEND",
        "the first error re-encrypts"
    );
    assert_eq!(
        w.reply(&mid, Some(&e), support_240::T0),
        SEND_QUEUED_NO_KEYS,
        "the second error resets the pool and waits for keys"
    );

    assert!(
        w.pool().starts_with("0,"),
        "no AVAILABLE keys left: {}",
        w.pool()
    );
    assert!(w.out.needs_keys(&w.bob), "the contact needs a new key set");
    assert!(!w.out.is_skipped(&mid), "the message is not skipped");
    assert_eq!(w.status(&mid), "OPEN", "the message stays queued");
}
