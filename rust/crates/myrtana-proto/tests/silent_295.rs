//! Task 295 (owner's decision «1»): three silent failures in a row (no reply at all) mean the peer lost
//! its keys. The sender drops the whole key pool of the contact and waits for a new set (REQ_BUNDLE);
//! the message stays queued. Fewer silent failures change nothing.

mod support_240;

use myrtana_proto::outgoing::{SEND_NETWORK_FAILURE, SEND_QUEUED_NO_KEYS};
use support_240::World;

#[test]
fn three_silent_failures_drop_the_pool_and_keep_the_message_queued() {
    let mut w = World::new(true);
    let (mid, _env) = w.queued_unanswered(b"hello"); // the first silent failure
    assert!(!w.out.needs_keys(&w.bob), "two failures are not enough");
    assert_eq!(
        w.reply(&mid, None, support_240::T0),
        SEND_NETWORK_FAILURE,
        "the second"
    );
    assert!(
        !w.pool().starts_with("0,"),
        "the pool is kept after two: {}",
        w.pool()
    );

    assert_eq!(
        w.reply(&mid, None, support_240::T0),
        SEND_QUEUED_NO_KEYS,
        "the third silent failure"
    );
    assert!(
        w.pool().starts_with("0,"),
        "the pool is dropped: {}",
        w.pool()
    );
    assert!(w.out.needs_keys(&w.bob), "a new key set is requested");
    assert_eq!(w.status(&mid), "OPEN", "the message stays queued");
}
