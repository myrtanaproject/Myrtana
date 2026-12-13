//! Task 240 (step 8.3), the send queue of the node: the envelope is built once and repeated
//! unchanged by the schedule 10 / 30 / 120 / 300 s (the windows are inclusive: one ms before — not
//! due, exactly on the mark — due), 5 attempts and then a stop until "Tor is available again",
//! the strict order of the messages of a contact, the delivery period 518400 s, the automatic
//! REQ_BUNDLE with its backoff and its limit, the counters of 12.2 / 12.4 -
//! `myrtana_proto::outgoing` and `myrtana_proto::outbox` against the 39 `queue` records of
//! `myrtana-core/tests/data/proto_240/py_msg_240.json`.
//!
//! The Python generator drives a real node with a fake network and a settable clock; here the
//! same clock is the `now` argument of every step. The network is a test double by construction:
//! the "answer" is whatever the test hands to `on_reply` (nothing — a network failure).
//!
//! Not covered here (the reason in each line):
//! - the constants and the records that exist only in `myrtana-core` (the wait of `send`, the
//!   sender timeout, the timer period, the retry windows of the Tor processes, the parameters of
//!   the listener, the delivery counter, the stop of the timer thread): `tor_alive_240.rs` and
//!   `live_240.rs` of `myrtana-core`; the list is `CORE_ONLY` below and is checked against the
//!   file;
//! - the Python type errors of `check_ms` (a float, a string) are unrepresentable in Rust (`i64`);
//! - the field of the record that the generator did not store (it writes `a`..`h` only).
mod support_240;

use std::collections::BTreeSet;

use myrtana_proto::outbox::{
    BACKOFF_CAP_MINUTES, BACKOFF_MINUTES, MAX_CONTACT_ERRORS, MAX_REQ_BUNDLE_RETRIES,
    MAX_RESET_ATTEMPTS, MAX_RETRIES, OutboxError, QUEUE_DAYS_MS, QUEUE_DAYS_S, QueueError,
    RetryCounters, SendQueue, backoff_ms, queue_expired,
};
use myrtana_proto::outgoing::{
    ENVELOPE_MAX_ATTEMPTS, ENVELOPE_RETRY_INTERVALS_S, OutEvents, SEND_MAX_TEXT_BYTES,
    SEND_NETWORK_FAILURE, SEND_QUEUED_NO_KEYS, SEND_QUEUED_TERMINAL, SEND_SENT, Step,
};
use myrtana_store::mac::SendQueueStatus;
use myrtana_store::write::with_write_transaction;
use myrtana_wire::{T_DATA_ENVELOPE, T_ERR_EPOCH_EXCEEDED, T_ERR_EXPIRED, T_ERR_KEY_LOST};
use support_240::{SEED_B, SEED_C, Signing, T0, World, bob_onion, ik_of, read_all, records};

/// The records of kind `queue` replayed in this file (field `a`).
const PROTO_NAMES: [&str; 33] = [
    "const:ENVELOPE_RETRY_INTERVALS_S",
    "const:ENVELOPE_MAX_ATTEMPTS",
    "const:SEND_MAX_TEXT_BYTES",
    "const:BACKOFF_MINUTES",
    "const:BACKOFF_CAP_MINUTES",
    "const:MAX_CONTACT_ERRORS",
    "const:MAX_RESET_ATTEMPTS",
    "const:MAX_RETRIES",
    "const:MAX_REQ_BUNDLE_RETRIES",
    "const:QUEUE_DAYS_S",
    "const:QUEUE_DAYS_MS",
    "backoff_ms",
    "backoff_ms_zero",
    "send_ok",
    "retry_schedule",
    "retry_exhausted_stays",
    "tor_back_new_series",
    "due_window",
    "strict_order",
    "no_keys_queued",
    "req_bundle_window",
    "req_bundle_limit",
    "retry_counters_req_bundle",
    "retry_counters_clear",
    "circuit_breaker",
    "counters_misc",
    "expiry_boundary",
    "check_ms_int_neg",
    "check_ms_float",
    "check_ms_str",
    "on_keys_received_order",
    "send_in_terminal",
    "close_stops_timer",
];

/// The records that only `myrtana-core` can replay.
const CORE_ONLY: [&str; 6] = [
    "const:QUEUE_DRAIN_INTERVAL_S",
    "const:SEND_WAIT_S",
    "const:SEND_SENDER_TIMEOUT_S",
    "const:PUBLISH_RETRY_MS",
    "const:SOCKS_RETRY_MS",
    "const:SOCKS_LISTENER_PARAMS",
];

/// The record of `queue` by name; the name must be one of [`PROTO_NAMES`].
fn q(name: &str) -> support_240::Rec {
    assert!(
        PROTO_NAMES.contains(&name),
        "{name} is not in the list of this file"
    );
    support_240::case("queue", name)
}

fn bit(b: bool) -> &'static str {
    if b { "1" } else { "0" }
}

fn join<T: ToString>(items: &[T]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[test]
fn every_queue_record_has_exactly_one_replay() {
    let all: BTreeSet<String> = records("queue").iter().map(|r| r.req_text('a')).collect();
    let mine: BTreeSet<String> = PROTO_NAMES.iter().map(|s| (*s).to_owned()).collect();
    let core: BTreeSet<String> = CORE_ONLY.iter().map(|s| (*s).to_owned()).collect();
    assert!(mine.is_disjoint(&core), "a record is in both lists");
    let union: BTreeSet<String> = mine.union(&core).cloned().collect();
    assert_eq!(union, all, "the lists cover the 39 queue records exactly");
    assert_eq!(read_all().len(), 113);
}

// ------------------------------------------------------------------------------ constants

#[test]
fn the_constants_are_those_of_python() {
    assert_eq!(
        join(&ENVELOPE_RETRY_INTERVALS_S),
        q("const:ENVELOPE_RETRY_INTERVALS_S").req_text('b')
    );
    assert_eq!(ENVELOPE_RETRY_INTERVALS_S, [10, 30, 120, 300]);
    assert_eq!(
        ENVELOPE_MAX_ATTEMPTS.to_string(),
        q("const:ENVELOPE_MAX_ATTEMPTS").req_text('b')
    );
    assert_eq!(ENVELOPE_MAX_ATTEMPTS, 5);
    assert_eq!(
        SEND_MAX_TEXT_BYTES.to_string(),
        q("const:SEND_MAX_TEXT_BYTES").req_text('b')
    );
    assert_eq!(SEND_MAX_TEXT_BYTES, 3556);
    assert_eq!(
        join(&BACKOFF_MINUTES),
        q("const:BACKOFF_MINUTES").req_text('b')
    );
    for (name, got) in [
        ("const:BACKOFF_CAP_MINUTES", BACKOFF_CAP_MINUTES),
        ("const:MAX_CONTACT_ERRORS", MAX_CONTACT_ERRORS),
        ("const:MAX_RESET_ATTEMPTS", MAX_RESET_ATTEMPTS),
        ("const:MAX_RETRIES", MAX_RETRIES),
        ("const:MAX_REQ_BUNDLE_RETRIES", MAX_REQ_BUNDLE_RETRIES),
        ("const:QUEUE_DAYS_S", QUEUE_DAYS_S),
        ("const:QUEUE_DAYS_MS", QUEUE_DAYS_MS),
    ] {
        assert_eq!(got, q(name).num('b'), "{name}");
    }
    assert_eq!(QUEUE_DAYS_S, 518_400);
}

#[test]
fn the_backoff_of_req_bundle_is_the_table_then_the_ceiling() {
    let got: Vec<u64> = (1..=12)
        .map(|n| backoff_ms(n).expect("backoff of a positive retry number"))
        .collect();
    assert_eq!(join(&got), q("backoff_ms").req_text('b'));
    assert_eq!(got[0], 60_000);
    assert_eq!(got[7], 43_200_000);
    assert_eq!(got[11], 43_200_000, "after the eighth: the ceiling");
    let err = backoff_ms(0).expect_err("retry number 0 is refused");
    assert!(matches!(err, OutboxError::Value(_)), "{err:?}");
    assert_eq!(q("backoff_ms_zero").req_text('b'), "ValueError");
    assert!(backoff_ms(-5).is_err());
}

// ------------------------------------------------------------------------------ one envelope

#[test]
fn a_message_is_sent_once_as_an_envelope_and_the_ack_removes_it() {
    let r = q("send_ok");
    let mut w = World::new(true);
    let (mid, blocked) = w.enqueue(b"hello", T0);
    assert_eq!(blocked, None);
    let Step::Send {
        msg_id,
        onion,
        envelope,
    } = w.next(T0)
    else {
        panic!("the first pass must send");
    };
    assert_eq!(msg_id, mid);
    assert_eq!(
        bit(onion == bob_onion()),
        r.req_text('h'),
        "the onion of the contact"
    );
    assert_eq!(envelope[1], T_DATA_ENVELOPE, "a DATA_ENVELOPE is sent");
    assert_eq!(envelope[1].to_string(), r.req_text('d'));
    assert_eq!(
        w.status(&mid),
        "OPEN",
        "the delivery record is open until the ACK"
    );
    let ack = w.ack(&mid, Signing::good());
    assert_eq!(w.reply(&mid, Some(&ack), T0), SEND_SENT);
    assert_eq!(SEND_SENT, r.req_text('b'));
    assert_eq!(w.counts(), r.req_text('e'), "the row is removed");
    assert_eq!(w.out.attempts_len().to_string(), r.req_text('g'));
    assert_eq!(w.next(T0), Step::Empty, "nothing is left to send");
    // the delivery counter (field f) is counted by the queue pass of myrtana-core
}

// ------------------------------------------------------------------------------ the windows

/// A world whose first attempt failed at `T0`; the message and the first envelope.
fn failed_once() -> (World, [u8; 16], Vec<u8>) {
    let mut w = World::new(true);
    let (mid, envelope) = w.queued_unanswered(b"hello");
    (w, mid, envelope)
}

/// The next pass at `now`: `Some(envelope)` if it sends, `None` if it stops on the schedule.
fn pass(w: &mut World, mid: &[u8; 16], now: i64) -> Option<Vec<u8>> {
    match w.next(now) {
        Step::Send {
            msg_id, envelope, ..
        } => {
            assert_eq!(&msg_id, mid);
            Some(envelope)
        }
        Step::Stop { code, msg_id } => {
            assert_eq!(code, SEND_NETWORK_FAILURE, "a stop on the schedule");
            assert_eq!(
                msg_id.as_ref(),
                Some(mid),
                "the head of the queue holds the pass"
            );
            None
        }
        other => panic!("unexpected step {other:?}"),
    }
}

#[test]
fn the_repeat_windows_are_10_30_120_300_seconds_one_ms_before_and_exactly() {
    let r = q("retry_schedule");
    let (mut w, mid, first) = failed_once();
    let mut now = T0;
    let (mut seqs, mut sends) = (Vec::new(), 1);
    for (n, interval) in ENVELOPE_RETRY_INTERVALS_S.iter().enumerate() {
        let n = n + 1;
        let due = w
            .out
            .next_due(&mid)
            .expect("a schedule record")
            .expect("not yet exhausted");
        let offset = due - now;
        assert_eq!(
            offset,
            i64::try_from(interval * 1000).expect("fits"),
            "window {n}"
        );
        assert!(
            !w.out.due(&mid, due - 1),
            "window {n}: one ms before is not due"
        );
        assert!(
            w.out.due(&mid, due),
            "window {n}: exactly on the mark is due"
        );
        // one ms before: nothing is sent
        assert_eq!(pass(&mut w, &mid, due - 1), None, "window {n}: early");
        // exactly: the SAME envelope again
        now = due;
        let again = pass(&mut w, &mid, now).unwrap_or_else(|| panic!("window {n}: due"));
        assert_eq!(again, first, "window {n}: the same envelope is repeated");
        sends += 1;
        assert_eq!(w.reply(&mid, Some(&[0xFF; 3]), now), SEND_NETWORK_FAILURE);
        seqs.push(format!("{n}:{offset}:0:1"));
    }
    assert_eq!(seqs.join("|"), r.req_text('c'));
    assert_eq!(sends.to_string(), r.req_text('d'));
    assert_eq!(w.out.attempts(&mid).to_string(), r.req_text('e'));
    assert_eq!(w.out.attempts(&mid), ENVELOPE_MAX_ATTEMPTS, "5 attempts");
    assert_eq!(
        w.out.next_due(&mid),
        Some(Some(now + 120_000)),
        "task 292 (R67): after exhaustion the repeat goes on every 120 s"
    );
    assert_eq!(r.req_text('f'), "-");
    assert_eq!(w.counts(), r.req_text('g'));
    assert_eq!(
        bit(w.out.envelope(&mid) == Some(first.as_slice())),
        r.req_text('h')
    );
}

#[test]
fn after_five_attempts_the_message_is_not_sent_until_tor_is_back() {
    let r = q("retry_exhausted_stays");
    let (mut w, mid, first) = failed_once();
    let mut now = T0;
    let mut sends = 1;
    for interval in ENVELOPE_RETRY_INTERVALS_S {
        now += i64::try_from(interval * 1000).expect("fits");
        assert!(pass(&mut w, &mid, now).is_some());
        sends += 1;
        assert_eq!(w.reply(&mid, Some(&[0xFF; 3]), now), SEND_NETWORK_FAILURE);
    }
    assert_eq!(sends, 5);
    // task 292 (R67): no stop. 900 s later the repeat is due and goes out again
    now += 900_000;
    assert!(
        pass(&mut w, &mid, now).is_some(),
        "the repeat goes on after exhaustion"
    );
    sends += 1;
    assert_eq!(w.reply(&mid, Some(&[0xFF; 3]), now), SEND_NETWORK_FAILURE);
    assert!(
        !w.out.due(&mid, now),
        "the next repeat is 120 s after this failure"
    );
    assert_eq!(w.counts(), r.req_text('d'));
    assert_eq!(
        w.out.attempts(&mid),
        ENVELOPE_MAX_ATTEMPTS + 1,
        "task 292 (R67): the sixth attempt counts"
    );
    assert_eq!(r.req_text('f'), "1", "the row is still queued");

    // "Tor is available again": a new series with the same envelope, delivered by the ACK
    let r = q("tor_back_new_series");
    let mut ev = OutEvents::default();
    let contacts = w.out.tor_back(&mut w.w, &w.r, &mut ev).expect("tor_back");
    assert_eq!(contacts, vec![w.bob], "the contact with rows is kicked");
    assert_eq!(w.out.attempts_len(), 0, "a new series");
    assert_eq!(w.out.next_due(&mid), None);
    let again = pass(&mut w, &mid, now).expect("a new series sends at once");
    sends += 1;
    assert_eq!(again, first, "the same envelope");
    let ack = w.ack(&mid, Signing::good());
    assert_eq!(w.reply(&mid, Some(&ack), now), SEND_SENT);
    assert_eq!("1", r.req_text('b'), "all delivered");
    assert_eq!(
        sends, 7,
        "task 292 (R67): the repeats before the Tor event count"
    );
    assert_eq!(w.counts(), "0:0");
    assert_eq!(w.out.attempts_len().to_string(), r.req_text('e'));
}

#[test]
fn due_is_true_for_the_first_attempt_and_from_the_mark_for_a_repeat() {
    let r = q("due_window");
    let (w, mid, _) = failed_once();
    assert_eq!(bit(w.out.due(&mid, T0 + 9_999)), r.req_text('b'));
    assert_eq!(bit(w.out.due(&mid, T0 + 10_000)), r.req_text('c'));
    assert_eq!(r.req_text('d'), "1", "one envelope sent so far");
    assert_eq!(
        bit(w.out.due(&[0x01; 16], T0)),
        r.req_text('e'),
        "no attempt yet: due"
    );
}

#[test]
fn a_failed_head_holds_the_following_messages_strict_order() {
    let r = q("strict_order");
    let mut w = World::new(true);
    let (first, _) = w.enqueue(b"first", T0);
    let (second, _) = w.enqueue(b"second", T0 + 1);
    let Step::Send { msg_id, .. } = w.next(T0 + 1) else {
        panic!("the head is sent first");
    };
    assert_eq!(msg_id, first, "the older message goes first");
    assert_eq!(w.reply(&first, None, T0 + 1), SEND_NETWORK_FAILURE);
    let mut sent = vec![first];
    // the head waits for its window: the second message must not overtake it
    assert_eq!(pass(&mut w, &first, T0 + 2), None);
    assert_eq!(pass(&mut w, &first, T0 + 9_999), None);
    assert_eq!(
        sent.len().to_string(),
        r.req_text('b'),
        "only the head was sent"
    );
    assert_eq!("2", r.req_text('c'), "two rows in the queue");
    // the window of the head: it goes first, then the second
    let now = T0 + 10_001;
    for expected in [first, second] {
        let Step::Send { msg_id, .. } = w.next(now) else {
            panic!("a message must be sent");
        };
        assert_eq!(msg_id, expected, "strict order");
        sent.push(expected);
        let ack = w.ack(&msg_id, Signing::good());
        assert_eq!(w.reply(&msg_id, Some(&ack), now), SEND_SENT);
    }
    assert_eq!(sent, vec![first, first, second]);
    assert_eq!(
        sent.len().to_string(),
        r.req_text('e'),
        "three sends in all"
    );
    assert_eq!(
        "1",
        r.req_text('d'),
        "the order of the sends equals the order of the queue"
    );
    assert_eq!(w.counts(), r.req_text('f'));
    assert_eq!(w.next(now), Step::Empty);
}

// ------------------------------------------------------------------------------ no keys, REQ_BUNDLE

#[test]
fn without_keys_the_message_waits_and_the_contact_needs_keys() {
    let r = q("no_keys_queued");
    let mut w = World::new(false);
    let (mid, blocked) = w.enqueue(b"hello", T0);
    assert_eq!(blocked, None);
    assert_eq!(
        w.next(T0),
        Step::Stop {
            code: SEND_QUEUED_NO_KEYS,
            msg_id: Some(mid)
        }
    );
    assert_eq!(SEND_QUEUED_NO_KEYS, r.req_text('b'));
    assert_eq!(r.req_text('c'), "0", "nothing was sent");
    assert_eq!(bit(w.out.needs_keys(&w.bob)), r.req_text('d'));
    assert_eq!(w.counts(), r.req_text('e'));
    assert_eq!(
        w.status(&mid),
        "-",
        "no delivery record without an envelope"
    );
}

fn no_keys_world() -> World {
    let mut w = World::new(false);
    let (mid, _) = w.enqueue(b"hello", T0);
    assert_eq!(
        w.next(T0),
        Step::Stop {
            code: SEND_QUEUED_NO_KEYS,
            msg_id: Some(mid)
        }
    );
    w
}

#[test]
fn req_bundle_repeats_by_the_backoff_one_ms_before_and_exactly_then_stops_at_the_limit() {
    let r = q("req_bundle_window");
    let mut w = no_keys_world();
    let b1 = i64::try_from(backoff_ms(1).expect("backoff 1")).expect("fits");
    let mut total = 0usize;
    let count = |w: &mut World, now: i64, total: &mut usize| {
        let t = w.tick(now);
        assert!(t.kicks.is_empty(), "no pass while there are no keys");
        *total += t.reqs.len();
        *total
    };
    let n1 = count(&mut w, T0, &mut total);
    let n2 = count(&mut w, T0, &mut total);
    let n3 = count(&mut w, T0 + b1 - 1, &mut total);
    let n4 = count(&mut w, T0 + b1, &mut total);
    assert_eq!(
        [n1, n2, n3, n4].map(|n| n.to_string()),
        [
            r.req_text('b'),
            r.req_text('c'),
            r.req_text('d'),
            r.req_text('e')
        ]
    );
    assert_eq!(
        [n1, n2, n3, n4],
        [1, 1, 1, 2],
        "first at once; repeat at the backoff, inclusive"
    );
    assert_eq!(
        w.out
            .retry()
            .req_bundle_retries(&w.bob)
            .expect("retries")
            .to_string(),
        r.req_text('f')
    );

    // the limit: 10 repeats and no more
    let r = q("req_bundle_limit");
    let mut now = T0 + b1;
    let step = i64::try_from(
        backoff_ms(i64::try_from(MAX_REQ_BUNDLE_RETRIES).expect("fits")).expect("backoff"),
    )
    .expect("fits")
        + 1;
    for _ in 0..MAX_REQ_BUNDLE_RETRIES + 3 {
        now += step;
        count(&mut w, now, &mut total);
    }
    assert_eq!(total.to_string(), r.req_text('b'));
    assert_eq!(total, 11, "the first request and 10 repeats");
    assert_eq!(
        w.out
            .retry()
            .req_bundle_retries(&w.bob)
            .expect("retries")
            .to_string(),
        r.req_text('c')
    );
    assert_eq!(
        bit(w
            .out
            .retry()
            .req_bundle_due(&w.bob, now + 1_000_000_000)
            .expect("due")),
        r.req_text('d')
    );
}

#[test]
fn the_retry_counters_of_req_bundle_follow_the_backoff_and_clear() {
    let r = q("retry_counters_req_bundle");
    let bob = ik_of(SEED_B);
    let mut rc = RetryCounters::new();
    let t0: i64 = 1_000_000;
    let mut seq = Vec::new();
    let first = rc
        .record_req_bundle_sent(&bob, t0)
        .expect("record")
        .expect("the first sending schedules a repeat");
    seq.push(format!(
        "first:{}",
        first - u64::try_from(t0).expect("fits")
    ));
    let mark = i64::try_from(first).expect("fits");
    seq.push(format!(
        "due_before:{}",
        bit(rc.req_bundle_due(&bob, mark - 1).expect("due"))
    ));
    seq.push(format!(
        "due_at:{}",
        bit(rc.req_bundle_due(&bob, mark).expect("due"))
    ));
    let mut now = first;
    for _ in 0..=MAX_REQ_BUNDLE_RETRIES {
        let next = rc
            .record_req_bundle_sent(&bob, i64::try_from(now).expect("fits"))
            .expect("record");
        let n = rc.req_bundle_retries(&bob).expect("retries");
        seq.push(format!(
            "r{n}:{}",
            next.map_or_else(|| "None".to_owned(), |x| (x - now).to_string())
        ));
        match next {
            Some(x) => now = x,
            None => break,
        }
    }
    assert_eq!(seq.join("|"), r.req_text('b'));
    assert_eq!(
        rc.req_bundle_retries(&bob).expect("retries").to_string(),
        r.req_text('c')
    );
    let far = i64::try_from(now).expect("fits") + 1_000_000_000_000;
    assert_eq!(
        bit(rc.req_bundle_due(&bob, far).expect("due")),
        r.req_text('d')
    );
    assert!(
        !rc.req_bundle_due(&bob, far).expect("due"),
        "the limit: never due"
    );

    let r = q("retry_counters_clear");
    rc.clear_req_bundle(&bob).expect("clear");
    assert_eq!(
        rc.req_bundle_retries(&bob).expect("retries").to_string(),
        r.req_text('b')
    );
    assert_eq!(
        bit(rc
            .req_bundle_due(&bob, i64::try_from(now).expect("fits"))
            .expect("due")),
        r.req_text('c')
    );
}

#[test]
fn the_circuit_breaker_freezes_after_three_errors_and_switches_the_automation_off() {
    let r = q("circuit_breaker");
    let bob = ik_of(SEED_B);
    let mut rc = RetryCounters::new();
    let seq: Vec<&str> = (0..MAX_CONTACT_ERRORS)
        .map(|_| {
            rc.record_crypto_error(&bob, T_ERR_KEY_LOST)
                .expect("a crypto error")
                .as_str()
        })
        .collect();
    assert_eq!(seq.join(","), r.req_text('b'));
    assert_eq!(seq, ["ERROR_COUNTED", "ERROR_COUNTED", "CONTACT_FROZEN"]);
    assert_eq!(bit(rc.is_frozen(&bob).expect("frozen")), r.req_text('c'));
    let rb1 = rc.begin_reset(&bob).expect("begin_reset");
    let rb2 = rc.begin_reset(&bob).expect("begin_reset");
    assert_eq!(format!("{},{}", bit(rb1), bit(rb2)), r.req_text('d'));
    rc.reset_failed(&bob).expect("reset_failed");
    assert_eq!(
        bit(!rc.automation_enabled(&bob).expect("automation")),
        r.req_text('e')
    );
    let after = rc
        .record_crypto_error(&bob, T_ERR_EPOCH_EXCEEDED)
        .expect("a crypto error")
        .as_str();
    assert_eq!(after, r.req_text('f'));
    rc.reset_succeeded(&bob).expect("reset_succeeded");
    assert_eq!(
        format!(
            "{},{},{}",
            bit(rc.is_frozen(&bob).expect("frozen")),
            bit(rc.automation_enabled(&bob).expect("automation")),
            rc.consecutive_errors(&bob).expect("errors")
        ),
        r.req_text('g')
    );
}

#[test]
fn a_success_zeroes_the_errors_the_wrong_type_is_refused_and_a_message_gets_one_retry() {
    let r = q("counters_misc");
    let bob = ik_of(SEED_B);
    let mut rc = RetryCounters::new();
    rc.record_crypto_error(&bob, T_ERR_KEY_LOST).expect("error");
    rc.record_success(&bob).expect("success");
    assert_eq!(
        rc.consecutive_errors(&bob).expect("errors").to_string(),
        r.req_text('b')
    );
    let refused = rc
        .record_crypto_error(&bob, T_ERR_EXPIRED)
        .expect_err("ERR_EXPIRED is not a crypto error of the breaker");
    assert!(matches!(refused, OutboxError::Value(_)), "{refused:?}");
    assert_eq!(r.req_text('c'), "ValueError");
    let m = [0x01; 16];
    let a = rc.record_message_error(&m).expect("message error").as_str();
    let b = rc.record_message_error(&m).expect("message error").as_str();
    rc.forget_message(&m).expect("forget");
    let c = rc.record_message_error(&m).expect("message error").as_str();
    assert_eq!(format!("{a},{b},{c}"), r.req_text('d'));
    assert_eq!([a, b, c], ["RETRY", "FATAL", "RETRY"]);
}

// ------------------------------------------------------------------------------ the delivery period

/// The calls of one `SendQueue` in one write transaction; the results are returned as they are.
fn sq<R>(w: &mut World, f: impl FnOnce(&mut SendQueue<'_, '_>) -> R) -> R {
    let mut out = None;
    with_write_transaction(&mut w.w, |tx| {
        let mut q = SendQueue::new(tx);
        out = Some(f(&mut q));
        Ok(())
    })
    .expect("a transaction over the send queue");
    out.expect("the closure ran")
}

#[test]
fn the_delivery_period_is_518400_seconds_inclusive_and_the_payload_is_nulled() {
    let r = q("expiry_boundary");
    let bob = ik_of(SEED_B);
    let mut w = World::new(false);
    let d = i64::try_from(QUEUE_DAYS_MS).expect("fits");
    let (old, newer) = ([1u8; 16], [2u8; 16]);
    let (dup, s1, s2) = sq(&mut w, |q| {
        q.enqueue(&bob, &old, T0, b"old")
            .expect("enqueue the old row");
        q.enqueue(&bob, &newer, T0 + 5, b"newer")
            .expect("enqueue the newer row");
        let dup = q.enqueue(&bob, &old, T0, b"dup");
        let s1 = q
            .terminal(&bob, T0 + d - 1)
            .expect("terminal one ms before");
        let s2 = q.terminal(&bob, T0 + d).expect("terminal exactly");
        (dup, s1, s2)
    });
    assert!(
        matches!(dup, Err(QueueError::Outbox(OutboxError::KeyExists))),
        "a taken (contact, msg_id): {dup:?}"
    );
    assert_eq!(r.req_text('c'), "KeyExistsError");
    assert!(!s1, "one ms before the period: not terminal");
    assert!(s2, "exactly 518400 s after created_at: terminal");
    let get = |w: &mut World, id: &[u8; 16]| {
        with_write_transaction(&mut w.w, |tx| tx.send_queue_get(&bob, id))
            .expect("read a queue row")
    };
    let (status1, _, payload1) = get(&mut w, &old);
    assert_eq!(status1, SendQueueStatus::Expired, "the old row expired");
    assert!(
        payload1.is_none(),
        "the payload of an expired row is nulled"
    );
    let (status2, _, payload2) = get(&mut w, &newer);
    assert_eq!(
        status2,
        SendQueueStatus::WaitingKeys,
        "5 ms younger: still waiting"
    );
    assert!(payload2.is_some(), "its payload is intact");
    assert_eq!(
        (
            format!("{},{}", status1.as_str(), bit(payload1.is_none())),
            format!("{},{}", status2.as_str(), bit(payload2.is_none()))
        ),
        (r.req_text('d'), r.req_text('e'))
    );
    let (s3, can_send, auto, restarted, left) = sq(&mut w, |q| {
        let s3 = q.terminal(&bob, T0 + d + 5).expect("terminal");
        let can = q.can_send(&bob, T0 + d + 5).expect("can_send");
        let auto = q.auto_req_bundle_allowed(&bob, T0 + d + 5).expect("auto");
        let n = q.restart_with_new_nonce(&bob).expect("restart");
        let left = q.pending(&bob).expect("pending");
        (s3, can, auto, n, left)
    });
    assert_eq!(
        format!("{},{},{}", bit(s1), bit(s2), bit(s3)),
        r.req_text('b')
    );
    assert!(
        !can_send && !auto,
        "in the terminal: no sending, no automatic REQ_BUNDLE"
    );
    assert_eq!(bit(can_send), r.req_text('f'));
    assert_eq!(bit(auto), r.req_text('g'));
    assert_eq!(
        restarted.to_string(),
        r.req_text('h'),
        "both expired rows are deleted"
    );
    assert!(left.is_empty(), "nothing is left: {left:?}");
}

#[test]
fn the_period_ends_exactly_518400_seconds_after_created_at_for_the_node_too() {
    let mut w = World::new(true);
    let (mid, blocked) = w.enqueue(b"hello", T0);
    assert_eq!(blocked, None);
    let bob = w.bob;
    let d = i64::try_from(QUEUE_DAYS_MS).expect("fits");
    assert_eq!(
        w.out
            .blocked_code(&mut w.w, &bob, T0 + d - 1)
            .expect("blocked_code"),
        None,
        "518399.999 s: still sendable"
    );
    assert_eq!(w.counts(), "1:0");
    assert_eq!(
        w.out
            .blocked_code(&mut w.w, &bob, T0 + d)
            .expect("blocked_code"),
        Some(SEND_QUEUED_TERMINAL),
        "exactly 518400 s: the terminal"
    );
    assert_eq!(w.counts(), "0:1", "the row is EXPIRED");
    assert_eq!(
        w.next(T0 + d),
        Step::Stop {
            code: SEND_QUEUED_TERMINAL,
            msg_id: None
        }
    );
    assert_eq!(w.status(&mid), "-", "it was never sent");
    assert!(queue_expired(T0, T0 + d).expect("queue_expired"));
    assert!(!queue_expired(T0, T0 + d - 1).expect("queue_expired"));
}

#[test]
fn a_negative_time_is_refused() {
    let r = q("check_ms_int_neg");
    let err = queue_expired(0, -1).expect_err("a negative ms");
    assert!(matches!(err, OutboxError::Value(_)), "{err:?}");
    assert_eq!(r.req_text('b'), "ValueError");
    assert!(queue_expired(-1, 0).is_err(), "a negative created_at too");
    // a float and a string are the other two records: Python types, unrepresentable in Rust
    assert_eq!(q("check_ms_float").req_text('b'), "ValueError");
    assert_eq!(q("check_ms_str").req_text('b'), "ValueError");
}

#[test]
fn on_keys_received_sends_the_rows_in_the_order_of_the_queue_and_deletes_them() {
    let r = q("on_keys_received_order");
    let carol = ik_of(SEED_C);
    let mut w = World::new(false);
    let mut sent: Vec<u8> = Vec::new();
    let (ids, left) = sq(&mut w, |q| {
        q.enqueue(&carol, &[3u8; 16], T0, b"a").expect("enqueue a");
        q.enqueue(&carol, &[4u8; 16], T0 + 1, b"b")
            .expect("enqueue b");
        let ids = q
            .on_keys_received(&carol, T0 + 2, |_m, p| -> Result<(), ()> {
                sent.extend_from_slice(p);
                Ok(())
            })
            .expect("on_keys_received");
        (ids, q.pending(&carol).expect("pending"))
    });
    assert_eq!(String::from_utf8(sent).expect("ASCII"), r.req_text('b'));
    assert_eq!(ids.len().to_string(), r.req_text('c'));
    assert_eq!(left.len().to_string(), r.req_text('d'));
    assert_eq!(ids, vec![[3u8; 16], [4u8; 16]], "the order of the queue");
}

#[test]
fn a_new_message_behind_an_expired_one_is_queued_as_terminal_and_nothing_is_sent() {
    let r = q("send_in_terminal");
    let mut w = World::new(true);
    let old_created = T0 - i64::try_from(QUEUE_DAYS_MS).expect("fits") - 1_000;
    let (_, blocked_old) = w.enqueue(b"old", old_created);
    assert_eq!(blocked_old, None, "at its own time the old row is fine");
    let (new_id, blocked) = w.enqueue(b"new", T0);
    assert_eq!(blocked, Some(SEND_QUEUED_TERMINAL));
    assert_eq!(SEND_QUEUED_TERMINAL, r.req_text('b'));
    assert_eq!(
        w.counts(),
        r.req_text('d'),
        "the old row EXPIRED, the new one waits"
    );
    assert_eq!(
        w.next(T0),
        Step::Stop {
            code: SEND_QUEUED_TERMINAL,
            msg_id: None
        },
        "no envelope is sent"
    );
    assert_eq!(r.req_text('c'), "0", "the reference sent nothing");
    assert_eq!(w.status(&new_id), "-");
    let bob = w.bob;
    assert_eq!(
        bit(w
            .out
            .blocked_code(&mut w.w, &bob, T0)
            .expect("blocked_code")
            .is_some()),
        r.req_text('e'),
        "can_send is false"
    );
}

#[test]
fn closing_drops_the_ready_envelopes_and_a_second_close_is_harmless() {
    let r = q("close_stops_timer");
    let (mut w, mid, _) = failed_once();
    assert_eq!(
        w.out.envelopes_len(),
        1,
        "the ready envelope is kept for the repeats"
    );
    assert!(w.out.envelope(&mid).is_some());
    assert!(!w.out.is_closed());
    w.out.close();
    assert_eq!(bit(w.out.is_closed()), r.req_text('b'));
    assert_eq!(bit(w.out.envelopes_len() == 0), r.req_text('e'));
    w.out.close();
    assert!(
        w.out.is_closed() && w.out.envelopes_len() == 0,
        "a repeated close does nothing more"
    );
    // the stop of the timer thread and the delivery counter are checked in myrtana-core
}
