//! Task 292 (owner's decision): after `ENVELOPE_MAX_ATTEMPTS` failures a message is not stopped; it
//! is repeated every `ENVELOPE_REPEAT_AFTER_EXHAUST_S` seconds, without growth, until the queue
//! expires it. The intervals before exhaustion stay as they were. Other messages are not affected.

mod support_240;

use myrtana_proto::outgoing::{ENVELOPE_MAX_ATTEMPTS, ENVELOPE_REPEAT_AFTER_EXHAUST_S};
use support_240::World;

const T0: i64 = 1_000_000;

fn step_ms() -> i64 {
    i64::try_from(ENVELOPE_REPEAT_AFTER_EXHAUST_S * 1000).expect("the step fits in i64")
}

#[test]
fn before_exhaustion_the_intervals_are_unchanged() {
    let mut w = World::new(false);
    let m = [0x11u8; 16];
    w.out.record_failure(&m, T0);
    assert_eq!(w.out.attempts(&m), 1);
    assert!(
        !w.out.due(&m, T0 + 9_999),
        "the first repeat is 10 s after the failure"
    );
    assert!(w.out.due(&m, T0 + 10_000));
}

#[test]
fn after_exhaustion_the_repeat_goes_on_every_two_minutes() {
    let mut w = World::new(false);
    let m = [0x11u8; 16];
    let step = step_ms();

    let mut last = T0;
    for i in 0..ENVELOPE_MAX_ATTEMPTS {
        last = T0 + i64::from(i) * 1_000;
        w.out.record_failure(&m, last);
    }
    assert_eq!(w.out.attempts(&m), ENVELOPE_MAX_ATTEMPTS);
    assert!(
        !w.out.due(&m, last + step - 1),
        "not before the 2-minute pause"
    );
    assert!(
        w.out.due(&m, last + step),
        "due after the 2-minute pause, not stopped"
    );

    // Each later failure again schedules the next repeat 2 minutes later (no growth, no stop).
    let mut t = last + step;
    for _ in 0..3 {
        w.out.record_failure(&m, t);
        assert!(!w.out.due(&m, t + step - 1));
        assert!(w.out.due(&m, t + step));
        t += step;
    }
    assert_eq!(w.out.attempts(&m), ENVELOPE_MAX_ATTEMPTS + 3);
}

#[test]
fn other_messages_are_not_affected() {
    let mut w = World::new(false);
    let m = [0x11u8; 16];
    let other = [0x22u8; 16];
    for i in 0..ENVELOPE_MAX_ATTEMPTS {
        w.out.record_failure(&m, T0 + i64::from(i) * 1_000);
    }
    assert_eq!(w.out.attempts(&other), 0);
    assert!(
        w.out.due(&other, T0),
        "a message without failures is due at once"
    );
}
