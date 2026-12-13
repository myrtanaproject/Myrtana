//! Task 240 (step 8.3), the replies of a peer received by the node: ACK_BUNDLE, ERR_KEY_LOST,
//! ERR_EPOCH_EXCEEDED, ERR_EXPIRED (the replies to an envelope, `core_entry._reply_in_node`) and
//! RES_BUNDLE, ERR_RATE_LIMITED, ERR_STALE_REQUEST (the replies to an automatic REQ_BUNDLE,
//! `core_entry._req_reply_in_node`), through `myrtana_proto::outgoing` over
//! `myrtana_proto::alice`, against the 54 `recv` records of
//! `myrtana-core/tests/data/proto_240/py_msg_240.json`.
//!
//! The Python generator replays the reply in a real node with a real Bob; here Bob is a set of
//! builders that sign synthetic replies with synthetic keys (`support_240`). Every case is run in
//! two identical worlds: the node handler (`on_reply` / `on_req_reply`: the outcome code, the
//! record, the counters) in one, the protocol check itself (`check_ack_bundle`, `check_error`,
//! `accept_res_bundle`: the decision `ACTION/REASON`) in the other, because a decision is not
//! visible through the handler.
//!
//! Compared with the reference (field of the record in brackets): the outcome code [b], the
//! decision [c], the status of the `outbound_pending` record or the pool `available,deprecated`
//! [d], the queue counts `waiting:expired` [e], `attempts,consecutive errors` [f], for the errors
//! `skipped,new envelope` [g] and `frozen,needs_keys` [h]; for REQ_BUNDLE `request type ok,
//! request still open` [f], the repeat `accepted/decision` [g], `req_started,needs_keys` [h].
//!
//! Not covered (the reason in each line):
//! - field [h] of the `ack:*` records (the delivery counter of the contact): it is counted by the
//!   queue pass of `myrtana-core` (`drain_contact`), not by the reply handler; see `live_240.rs`;
//! - the 9th value of the generator (`len(h.sent)`, `mid in out.skipped` of the `ack:*` records,
//!   `req_bundle_retries` of the `req:*` records) is not stored in the file (a..h only);
//! - the Python type errors (a non-bytes reply) are unrepresentable in Rust.
mod support_240;

use myrtana_proto::alice::{
    AliceDecision, STATUS_EXPIRED_ON_RECIPIENT, STATUS_OPEN, accept_res_bundle, check_ack_bundle,
    check_error,
};
use myrtana_proto::outgoing::Step;
use myrtana_wire::{
    ErrorRef, MsgId, Nonce, T_ACK_BUNDLE, T_ERR_EPOCH_EXCEEDED, T_ERR_EXPIRED, T_ERR_KEY_LOST,
    T_ERR_RATE_LIMITED, T_ERR_STALE_REQUEST, T_REQ_BUNDLE, T_RES_BUNDLE,
};
use support_240::{
    ErrKind, Rec, SEED_C, SEED_X, Signing, T0, Verifier, World, case, flip_last, ik_of,
    nonce_of_req, records, res_bundle, sign_error, splice, type_of,
};

const NOW: u64 = 1_800_000_000_000;

type ReqBuilder = Box<dyn Fn(&Nonce) -> Vec<u8>>;
type Builder = Box<dyn Fn(&World, &MsgId, &[u8]) -> Vec<u8>>;

/// What one reply did to the node.
struct Got {
    code: String,
    dec: String,
    status: String,
    counts: String,
    attempts: u32,
    consec: u64,
    skipped: bool,
    new_env: bool,
    frozen: bool,
    needs_keys: bool,
    /// The second delivery of the same reply: `code/decision`, `-` — not repeated.
    extra: String,
}

fn label<P>(d: &AliceDecision<P>) -> String {
    assert_eq!(
        d.packet.is_some(),
        d.accepted(),
        "the packet is returned only on ACCEPT"
    );
    assert!(
        d.events.is_empty(),
        "a refusal here has no event: {:?}",
        d.events
    );
    d.label()
}

/// The decision of the protocol check for a reply to an envelope (`-` — no check is run).
fn decide_msg(w: &mut World, reply: &[u8]) -> String {
    let own = w.own;
    match type_of(reply) {
        Some(T_ACK_BUNDLE) => label(
            &check_ack_bundle(&mut w.w, &w.r, &Verifier, &own, reply, NOW)
                .expect("check_ack_bundle"),
        ),
        Some(T_ERR_EPOCH_EXCEEDED | T_ERR_KEY_LOST | T_ERR_EXPIRED) => {
            label(&check_error(&mut w.w, &w.r, &Verifier, &own, reply, NOW).expect("check_error"))
        }
        _ => "-".to_owned(),
    }
}

/// The decision of the protocol check for a reply to REQ_BUNDLE (`-` — no check is run).
fn decide_req(w: &mut World, reply: &[u8]) -> String {
    let own = w.own;
    match type_of(reply) {
        Some(T_RES_BUNDLE) => label(
            &accept_res_bundle(&mut w.w, &w.r, &Verifier, &own, reply, NOW)
                .expect("accept_res_bundle"),
        ),
        Some(T_ERR_RATE_LIMITED | T_ERR_STALE_REQUEST) => {
            label(&check_error(&mut w.w, &w.r, &Verifier, &own, reply, NOW).expect("check_error"))
        }
        _ => "-".to_owned(),
    }
}

/// Runs one reply to an envelope: in `target_other` mode the reply is handed in as the answer to
/// another msg_id; `repeat` delivers the same reply twice.
fn run_msg(build: &Builder, target_other: bool, repeat: bool) -> Got {
    let mut a = World::new(true);
    let (mid, env) = a.queued_unanswered(b"hello");
    let old_env = a.out.envelope(&mid).map(<[u8]>::to_vec);
    let reply = build(&a, &mid, &env);
    let target: MsgId = if target_other { [0x09; 16] } else { mid };

    let code = a.reply(&target, Some(&reply), T0).to_owned();
    let mut code2 = None;
    if repeat {
        code2 = Some(a.reply(&target, Some(&reply), T0));
    }
    // the same world once more for the decisions
    let mut b = World::new(true);
    let (mid_b, env_b) = b.queued_unanswered(b"hello");
    assert_eq!(mid_b, mid, "the twin world has the same msg_id");
    assert_eq!(env_b, env, "the twin world has the same envelope");
    let dec = decide_msg(&mut b, &reply);
    let extra = match code2 {
        Some(c2) => format!("{c2}/{}", decide_msg(&mut b, &reply)),
        None => "-".to_owned(),
    };
    let new_env = a
        .out
        .envelope(&mid)
        .is_some_and(|e| Some(e) != old_env.as_deref());
    Got {
        code,
        dec,
        status: a.status(&mid),
        counts: a.counts(),
        attempts: a.out.attempts(&mid),
        consec: a
            .out
            .retry()
            .consecutive_errors(&a.bob)
            .expect("consecutive errors"),
        skipped: a.out.is_skipped(&mid),
        new_env,
        frozen: a.out.retry().is_frozen(&a.bob).expect("is_frozen"),
        needs_keys: a.out.needs_keys(&a.bob),
        extra,
    }
}

fn ack_builder(variant: &str) -> (Builder, bool, bool) {
    let good = |w: &World, mid: &MsgId| w.ack(mid, Signing::good());
    let b: Builder = match variant {
        "valid" | "valid_then_repeat" | "valid_for_other_msg_id" => {
            Box::new(move |w, mid, _| good(w, mid))
        }
        "bad_signature" => Box::new(move |w, mid, _| flip_last(&good(w, mid))),
        "signer_mismatch" => Box::new(move |w, mid, _| splice(&good(w, mid), 2, &ik_of(SEED_C))),
        "unknown_msg_id" => Box::new(move |w, mid, _| splice(&good(w, mid), 34, &[7; 16])),
        "truncated" => Box::new(move |w, mid, _| {
            let mut a = good(w, mid);
            a.pop();
            a
        }),
        "extended" => Box::new(move |w, mid, _| {
            let mut a = good(w, mid);
            a.push(0);
            a
        }),
        "empty" => Box::new(|_, _, _| Vec::new()),
        "wrong_type" => Box::new(move |w, mid, _| splice(&good(w, mid), 1, &[T_RES_BUNDLE])),
        "reserved_flags" => Box::new(move |w, mid, _| splice(&good(w, mid), 51, &[0x04])),
        other => panic!("unknown ack variant {other}"),
    };
    (
        b,
        variant == "valid_for_other_msg_id",
        variant == "valid_then_repeat",
    )
}

fn err_builder(kind: ErrKind, variant: &str) -> Builder {
    let by = move |w: &World, mid: &MsgId, env: &[u8], who: Signing| w.err(kind, env, mid, who);
    match variant {
        "valid" => Box::new(move |w, mid, env| by(w, mid, env, Signing::good())),
        "bad_signature" => {
            Box::new(move |w, mid, env| flip_last(&by(w, mid, env, Signing::good())))
        }
        "signed_by_other_key" => Box::new(move |w, mid, env| {
            by(
                w,
                mid,
                env,
                Signing {
                    seed: SEED_C,
                    ..Signing::good()
                },
            )
        }),
        "signer_mismatch" => Box::new(move |w, mid, env| {
            by(
                w,
                mid,
                env,
                Signing {
                    seed: SEED_C,
                    signer: ik_of(SEED_C),
                    ..Signing::good()
                },
            )
        }),
        "wrong_addressee" => Box::new(move |w, mid, env| {
            by(
                w,
                mid,
                env,
                Signing {
                    addressee: ik_of(SEED_X),
                    ..Signing::good()
                },
            )
        }),
        "unknown_msg_id" => Box::new(move |w, _mid, env| by(w, &[7; 16], env, Signing::good())),
        "truncated" => Box::new(move |w, mid, env| {
            let mut e = by(w, mid, env, Signing::good());
            e.pop();
            e
        }),
        "garbage_type" => Box::new(|_, _, _| {
            let mut g = vec![0x01, 0x7f];
            g.extend_from_slice(&[0u8; 40]);
            g
        }),
        other => panic!("unknown err variant {other}"),
    }
}

fn kind_of(label: &str) -> ErrKind {
    ErrKind::ALL
        .into_iter()
        .find(|k| k.label() == label)
        .unwrap_or_else(|| panic!("unknown error family {label}"))
}

/// A case of the reference by its name (`ack:valid`, `err_key_lost:bad_signature`, ...).
fn msg_case(name: &str) -> Got {
    let (fam, variant) = name.split_once(':').expect("family:variant");
    if fam == "ack" {
        let (b, other, repeat) = ack_builder(variant);
        run_msg(&b, other, repeat)
    } else {
        run_msg(&err_builder(kind_of(fam), variant), false, false)
    }
}

// ------------------------------------------------------------------------------ the checks

fn bit(b: bool) -> &'static str {
    if b { "1" } else { "0" }
}

/// The comparison of one `ack:*` / `err_*:*` record with what happened.
fn compare_msg(r: &Rec, g: &Got) {
    let id = &r.id;
    assert_eq!(g.code, r.req_text('b'), "{id}: the outcome code");
    assert_eq!(g.dec, r.req_text('c'), "{id}: the decision");
    assert_eq!(g.status, r.req_text('d'), "{id}: the outbound record");
    assert_eq!(g.counts, r.req_text('e'), "{id}: the queue counts");
    let name = r.req_text('a');
    if name.starts_with("ack:") {
        let want_f = r.req_text('f');
        let got_f = if name == "ack:valid_for_other_msg_id" {
            format!("{}", g.attempts)
        } else {
            format!("{},{}", g.attempts, g.consec)
        };
        assert_eq!(got_f, want_f, "{id}: attempts,consecutive errors");
        if name != "ack:valid_for_other_msg_id" {
            assert_eq!(g.extra, r.req_text('g'), "{id}: the repeated reply");
        } else {
            assert_eq!(g.extra, "-", "{id}: not repeated");
        }
    } else {
        assert_eq!(
            format!("{},{}", g.attempts, g.consec),
            r.req_text('f'),
            "{id}: attempts,consecutive errors"
        );
        assert_eq!(
            format!("{},{}", bit(g.skipped), bit(g.new_env)),
            r.req_text('g'),
            "{id}: skipped,new envelope"
        );
        assert_eq!(
            format!("{},{}", bit(g.frozen), bit(g.needs_keys)),
            r.req_text('h'),
            "{id}: frozen,needs_keys"
        );
    }
}

/// A case with literal expectations: the reference record must say the same.
fn literal(name: &str, code: &str, dec: &str, status: &str, attempts: u32) -> Got {
    let g = msg_case(name);
    assert_eq!(g.code, code, "{name}: the outcome code");
    assert_eq!(g.dec, dec, "{name}: the decision");
    assert_eq!(g.status, status, "{name}: the outbound record");
    assert_eq!(g.attempts, attempts, "{name}: attempts");
    compare_msg(&case("recv", name), &g);
    g
}

const FAIL: &str = "NETWORK_FAILURE";

#[test]
fn a_valid_ack_closes_the_record_and_removes_nothing_else() {
    let g = literal("ack:valid", "SENT", "ACCEPT/OK", "CLOSED", 0);
    assert_eq!(g.counts, "0:0", "the queue row is removed");
    assert_eq!(g.consec, 0);
}

#[test]
fn a_repeated_ack_is_outbound_closed_but_the_row_stays_delivered() {
    let g = literal("ack:valid_then_repeat", "SENT", "ACCEPT/OK", "CLOSED", 0);
    assert_eq!(g.extra, "SENT/DROP/OUTBOUND_CLOSED");
}

#[test]
fn replies_signed_with_a_wrong_key_are_bad_signature_for_every_kind() {
    literal(
        "ack:bad_signature",
        FAIL,
        "DROP/BAD_SIGNATURE",
        STATUS_OPEN,
        2,
    );
    for k in ErrKind::ALL {
        for v in ["bad_signature", "signed_by_other_key"] {
            let name = format!("{}:{v}", k.label());
            let g = literal(&name, FAIL, "DROP/BAD_SIGNATURE", STATUS_OPEN, 2);
            assert_eq!(g.counts, "1:0", "{name}: the row stays");
            assert_eq!(g.consec, 0, "{name}: not counted as a crypto error");
            assert!(!g.new_env && !g.skipped, "{name}: nothing changed");
        }
    }
}

#[test]
fn a_foreign_signer_is_signer_mismatch_before_the_signature_is_checked() {
    literal(
        "ack:signer_mismatch",
        FAIL,
        "DROP/SIGNER_MISMATCH",
        STATUS_OPEN,
        2,
    );
    for k in ErrKind::ALL {
        // signed by its own key (the signature itself is valid): refused by the record first
        let name = format!("{}:signer_mismatch", k.label());
        literal(&name, FAIL, "DROP/SIGNER_MISMATCH", STATUS_OPEN, 2);
    }
    // an ACK of another identity with a VALID signature of that identity
    let by_c = Signing {
        seed: SEED_C,
        signer: ik_of(SEED_C),
        ..Signing::good()
    };
    let b: Builder = Box::new(move |w, mid, _| w.ack(mid, by_c));
    let g = run_msg(&b, false, false);
    assert_eq!(g.dec, "DROP/SIGNER_MISMATCH");
    assert_eq!(g.code, FAIL);
    assert_eq!(g.status, STATUS_OPEN);
}

#[test]
fn a_reply_for_a_foreign_addressee_is_bad_signature() {
    for k in ErrKind::ALL {
        let name = format!("{}:wrong_addressee", k.label());
        literal(&name, FAIL, "DROP/BAD_SIGNATURE", STATUS_OPEN, 2);
    }
    let to_x = Signing {
        addressee: ik_of(SEED_X),
        ..Signing::good()
    };
    let b: Builder = Box::new(move |w, mid, _| w.ack(mid, to_x));
    let g = run_msg(&b, false, false);
    assert_eq!(g.dec, "DROP/BAD_SIGNATURE", "an ACK for another addressee");
    assert_eq!(g.status, STATUS_OPEN);
}

#[test]
fn a_cut_extended_or_empty_reply_is_malformed_or_ignored() {
    literal("ack:truncated", FAIL, "DROP/MALFORMED", STATUS_OPEN, 2);
    literal("ack:extended", FAIL, "DROP/MALFORMED", STATUS_OPEN, 2);
    literal("ack:reserved_flags", FAIL, "DROP/MALFORMED", STATUS_OPEN, 2);
    // empty and another type: no check is run at all
    literal("ack:empty", FAIL, "-", STATUS_OPEN, 2);
    literal("ack:wrong_type", FAIL, "-", STATUS_OPEN, 2);
    for k in ErrKind::ALL {
        literal(
            &format!("{}:truncated", k.label()),
            FAIL,
            "DROP/MALFORMED",
            STATUS_OPEN,
            2,
        );
        literal(
            &format!("{}:garbage_type", k.label()),
            FAIL,
            "-",
            STATUS_OPEN,
            2,
        );
    }
}

#[test]
fn a_reply_for_an_unknown_message_is_no_outbound() {
    literal(
        "ack:unknown_msg_id",
        FAIL,
        "DROP/NO_OUTBOUND",
        STATUS_OPEN,
        2,
    );
    for k in ErrKind::ALL {
        literal(
            &format!("{}:unknown_msg_id", k.label()),
            FAIL,
            "DROP/NO_OUTBOUND",
            STATUS_OPEN,
            2,
        );
    }
}

#[test]
fn a_valid_ack_for_another_msg_id_does_not_deliver_that_one() {
    let g = literal("ack:valid_for_other_msg_id", FAIL, "ACCEPT/OK", "CLOSED", 1);
    assert_eq!(
        g.counts, "1:0",
        "the row of the real message stays until its own pass"
    );
}

#[test]
fn a_valid_key_lost_and_epoch_exceeded_re_encrypt_and_resend() {
    for k in [ErrKind::KeyLost, ErrKind::EpochExceeded] {
        let g = literal(
            &format!("{}:valid", k.label()),
            "RESEND",
            "ACCEPT/OK",
            STATUS_OPEN,
            0,
        );
        assert_eq!(g.consec, 1, "counted for the circuit breaker");
        assert!(g.new_env, "a new envelope was made");
        assert!(!g.skipped && !g.frozen && !g.needs_keys);
    }
}

#[test]
fn a_valid_expired_closes_the_record_and_skips_the_message() {
    let g = literal(
        "err_expired:valid",
        "SKIP",
        "ACCEPT/OK",
        STATUS_EXPIRED_ON_RECIPIENT,
        0,
    );
    assert!(g.skipped, "no longer sent automatically");
    assert!(!g.new_env, "no new envelope");
    assert_eq!(g.consec, 0, "ERR_EXPIRED is not a crypto error");
    assert_eq!(g.counts, "1:0", "the row stays in the queue");
}

#[test]
fn a_second_expired_for_a_closed_record_is_outbound_closed() {
    let mut w = World::new(true);
    let (mid, env) = w.queued_unanswered(b"hello");
    let e = w.err(ErrKind::Expired, &env, &mid, Signing::good());
    assert_eq!(w.reply(&mid, Some(&e), T0), "SKIP");
    assert_eq!(w.status(&mid), STATUS_EXPIRED_ON_RECIPIENT);
    let own = w.own;
    let d = check_error(&mut w.w, &w.r, &Verifier, &own, &e, NOW).expect("check_error");
    assert_eq!(d.label(), "DROP/OUTBOUND_CLOSED");
    assert!(d.packet.is_none());
}

#[test]
fn repeated_key_lost_resend_skip_then_terminal() {
    let mut w = World::new(true);
    let (mid, env) = w.queued_unanswered(b"hello");
    let e = w.err(ErrKind::KeyLost, &env, &mid, Signing::good());
    let codes: Vec<&str> = (0..4).map(|_| w.reply(&mid, Some(&e), T0)).collect();
    let r = case("recv", "err_key_lost:repeated_codes");
    assert_eq!(
        codes,
        [
            "RESEND",
            "QUEUED_NO_KEYS",
            "QUEUED_TERMINAL",
            "QUEUED_TERMINAL"
        ]
    );
    // task 294 (R67-294, option «a»): the second error resets the pool, the message stays queued
    assert_eq!(
        codes.join(","),
        "RESEND,QUEUED_NO_KEYS,QUEUED_TERMINAL,QUEUED_TERMINAL"
    );
    assert_eq!(w.status(&mid), r.req_text('d'));
    assert_eq!(w.counts(), r.req_text('e'));
    assert_eq!(
        w.out
            .retry()
            .consecutive_errors(&w.bob)
            .expect("consecutive errors")
            .to_string(),
        r.req_text('f')
    );
    let frozen = w.out.retry().is_frozen(&w.bob).expect("is_frozen");
    // task 294 (R67-294): frozen, and the message is not skipped (it stays queued)
    assert_eq!(
        format!("{},{}", bit(frozen), bit(w.out.is_skipped(&mid))),
        "1,0"
    );
    assert!(frozen, "three crypto errors freeze the contact");
    // the decisions of the same four deliveries
    let mut b = World::new(true);
    let (mid_b, env_b) = b.queued_unanswered(b"hello");
    assert_eq!((mid_b, &env_b), (mid, &env));
    let own = b.own;
    let decs: Vec<String> = (0..4)
        .map(|_| {
            label(&check_error(&mut b.w, &b.r, &Verifier, &own, &e, NOW).expect("check_error"))
        })
        .collect();
    assert_eq!(decs.join(","), r.req_text('c'));
}

#[test]
fn after_expired_the_timer_does_not_send_the_message_again() {
    let mut w = World::new(true);
    let (mid, env) = w.queued_unanswered(b"hello");
    let e = w.err(ErrKind::Expired, &env, &mid, Signing::good());
    assert_eq!(w.reply(&mid, Some(&e), T0), "SKIP");
    // an hour later: the head is skipped, nothing to send
    let later = T0 + 3_600_000;
    let t = w.tick(later);
    assert!(
        t.kicks.is_empty() && t.reqs.is_empty(),
        "no pass, no REQ_BUNDLE"
    );
    assert_eq!(w.next(later), Step::Empty);
    // far beyond the delivery period: the terminal, nothing is sent either
    let far = T0 + 1_000_000_000;
    let t = w.tick(far);
    assert!(t.kicks.is_empty() && t.reqs.is_empty());
    assert_eq!(
        w.next(far),
        Step::Stop {
            code: "QUEUED_TERMINAL",
            msg_id: None
        }
    );
    let r = case("recv", "err_expired:then_timer_does_not_resend");
    assert_eq!(w.status(&mid), r.req_text('d'));
    assert_eq!(w.counts(), r.req_text('e'));
    assert!(r.flag('f'), "the reference sent the message once");
    assert_eq!(bit(w.out.is_skipped(&mid)), r.req_text('g'));
}

// ------------------------------------------------------------------------------ REQ_BUNDLE

struct ReqGot {
    accepted: bool,
    dec: String,
    pool: String,
    counts: String,
    request_ok: bool,
    pending: bool,
    extra: String,
    started: bool,
    needs_keys: bool,
}

fn req_world() -> (World, Vec<u8>, Nonce) {
    let mut w = World::new(false);
    let (mid, blocked) = w.enqueue(b"hello", T0);
    assert_eq!(blocked, None);
    assert_eq!(
        w.next(T0),
        Step::Stop {
            code: "QUEUED_NO_KEYS",
            msg_id: Some(mid)
        },
        "no keys: the message waits"
    );
    assert!(w.out.needs_keys(&w.bob));
    let mut t = w.tick(T0);
    assert_eq!(t.reqs.len(), 1, "one automatic REQ_BUNDLE");
    let (ik, onion, req) = t.reqs.remove(0);
    assert_eq!(ik, w.bob);
    assert_eq!(onion, support_240::bob_onion());
    let nonce = nonce_of_req(&req);
    (w, req, nonce)
}

fn run_req(make: &dyn Fn(&Nonce) -> Vec<u8>, repeat: bool) -> ReqGot {
    let (mut a, req, nonce) = req_world();
    let reply = make(&nonce);
    let accepted = a.req_reply(Some(&reply), T0);
    let mut second = None;
    if repeat {
        second = Some(a.req_reply(Some(&reply), T0));
    }
    let (mut b, _, nonce_b) = req_world();
    assert_eq!(nonce_b, nonce, "the twin world has the same nonce_A");
    let dec = decide_req(&mut b, &reply);
    let extra = match second {
        Some(s) => format!("{}/{}", u8::from(s), decide_req(&mut b, &reply)),
        None => "-".to_owned(),
    };
    ReqGot {
        accepted,
        dec,
        pool: a.pool(),
        counts: a.counts(),
        request_ok: req[1] == T_REQ_BUNDLE,
        pending: a.r.pending_get(&nonce).expect("read the request").is_some(),
        extra,
        started: a.out.req_started(&a.bob),
        needs_keys: a.out.needs_keys(&a.bob),
    }
}

fn req_builder(variant: &str) -> (ReqBuilder, bool) {
    let good = Signing::good();
    let res = move |n: &Nonce| res_bundle(n, good);
    let err = |rate: bool, who: Signing| -> ReqBuilder {
        Box::new(move |n: &Nonce| {
            let r = if rate {
                ErrorRef::RateLimited {
                    nonce_a: *n,
                    retry_after_s: 600,
                }
            } else {
                ErrorRef::StaleRequest { nonce_a: *n }
            };
            sign_error(&r, who)
        })
    };
    let b: ReqBuilder = match variant {
        "res_valid" | "res_valid_replayed" => Box::new(res),
        "res_bad_signature" => Box::new(move |n| flip_last(&res(n))),
        "res_signer_mismatch" => Box::new(move |n| splice(&res(n), 2, &ik_of(SEED_C))),
        "res_wrong_nonce" => Box::new(move |n| splice(&res(n), 34, &[5; 32])),
        "res_truncated" => Box::new(move |n| {
            let mut r = res(n);
            r.pop();
            r
        }),
        "res_wrong_type" => Box::new(move |n| splice(&res(n), 1, &[T_ACK_BUNDLE])),
        "res_reserved_flags" => Box::new(move |n| splice(&res(n), 66, &[0x80])),
        "res_empty" => Box::new(|_| Vec::new()),
        v => {
            let (rate, rest) = if let Some(r) = v.strip_prefix("err_rate_limited_") {
                (true, r)
            } else if let Some(r) = v.strip_prefix("err_stale_request_") {
                (false, r)
            } else {
                panic!("unknown req variant {v}")
            };
            let other_key = Signing {
                seed: SEED_C,
                ..good
            };
            let other_signer = Signing {
                seed: SEED_C,
                signer: ik_of(SEED_C),
                ..good
            };
            let other_addressee = Signing {
                addressee: ik_of(SEED_X),
                ..good
            };
            match rest {
                "valid" => err(rate, good),
                "bad_signature_other_key" => err(rate, other_key),
                "signer_mismatch" => err(rate, other_signer),
                "wrong_addressee" => err(rate, other_addressee),
                other => panic!("unknown req error variant {other}"),
            }
        }
    };
    (b, variant == "res_valid_replayed")
}

fn req_case(variant: &str) -> ReqGot {
    let (b, repeat) = req_builder(variant);
    run_req(&*b, repeat)
}

fn compare_req(r: &Rec, g: &ReqGot) {
    let id = &r.id;
    assert_eq!(
        if g.accepted { "accepted" } else { "rejected" },
        r.req_text('b'),
        "{id}: the handler result"
    );
    assert_eq!(g.dec, r.req_text('c'), "{id}: the decision");
    assert_eq!(g.pool, r.req_text('d'), "{id}: the pool");
    assert_eq!(g.counts, r.req_text('e'), "{id}: the queue counts");
    assert_eq!(
        format!("{},{}", bit(g.request_ok), bit(g.pending)),
        r.req_text('f'),
        "{id}: request ok, request open"
    );
    assert_eq!(g.extra, r.req_text('g'), "{id}: the repeated reply");
    assert_eq!(
        format!("{},{}", bit(g.started), bit(g.needs_keys)),
        r.req_text('h'),
        "{id}: req_started,needs_keys"
    );
}

fn req_literal(variant: &str, accepted: bool, dec: &str, pool: &str) -> ReqGot {
    let g = req_case(variant);
    assert_eq!(g.accepted, accepted, "{variant}: the handler result");
    assert_eq!(g.dec, dec, "{variant}: the decision");
    assert_eq!(g.pool, pool, "{variant}: the pool");
    compare_req(&case("recv", &format!("req:{variant}")), &g);
    g
}

#[test]
fn a_valid_res_bundle_fills_the_pool_and_closes_the_request() {
    let g = req_literal("res_valid", true, "ACCEPT/OK", "100,0");
    assert!(!g.pending, "the request is closed");
    assert!(!g.started && !g.needs_keys, "the cycle is over");
    assert!(g.request_ok);
}

#[test]
fn a_replayed_res_bundle_is_no_pending_and_changes_nothing() {
    let g = req_literal("res_valid_replayed", true, "ACCEPT/OK", "100,0");
    assert_eq!(g.extra, "0/DROP/NO_PENDING");
}

#[test]
fn bad_res_bundles_leave_the_request_open() {
    for (v, dec) in [
        ("res_bad_signature", "DROP/BAD_SIGNATURE"),
        ("res_signer_mismatch", "DROP/SIGNER_MISMATCH"),
        ("res_wrong_nonce", "DROP/NO_PENDING"),
        ("res_truncated", "DROP/MALFORMED"),
        ("res_reserved_flags", "DROP/MALFORMED"),
        ("res_wrong_type", "-"),
        ("res_empty", "-"),
    ] {
        let g = req_literal(v, false, dec, "0,0");
        assert!(g.pending, "{v}: the request stays open");
        assert!(g.started && g.needs_keys, "{v}: still waiting for keys");
    }
}

#[test]
fn the_errors_of_req_bundle_are_checked_but_never_accepted_by_the_handler() {
    for fam in ["err_rate_limited", "err_stale_request"] {
        let valid = req_literal(&format!("{fam}_valid"), false, "ACCEPT/OK", "0,0");
        // ERR_STALE_REQUEST cancels the request, ERR_RATE_LIMITED changes nothing
        assert_eq!(
            valid.pending,
            fam == "err_rate_limited",
            "{fam}: the request"
        );
        req_literal(
            &format!("{fam}_bad_signature_other_key"),
            false,
            "DROP/BAD_SIGNATURE",
            "0,0",
        );
        req_literal(
            &format!("{fam}_signer_mismatch"),
            false,
            "DROP/SIGNER_MISMATCH",
            "0,0",
        );
        req_literal(
            &format!("{fam}_wrong_addressee"),
            false,
            "DROP/BAD_SIGNATURE",
            "0,0",
        );
    }
}

// ------------------------------------------------------------------------------ all the records

#[test]
fn every_recv_record_of_the_reference_is_replayed_and_equal() {
    let (mut ack, mut err, mut req, mut special) = (0, 0, 0, 0);
    for r in records("recv") {
        let name = r.req_text('a');
        match name.as_str() {
            "err_key_lost:repeated_codes" | "err_expired:then_timer_does_not_resend" => {
                special += 1; // replayed by the two tests above
            }
            n if n.starts_with("ack:") => {
                compare_msg(&r, &msg_case(n));
                ack += 1;
            }
            n if n.starts_with("err_") => {
                compare_msg(&r, &msg_case(n));
                err += 1;
            }
            n if n.starts_with("req:") => {
                compare_req(&r, &req_case(&n["req:".len()..]));
                req += 1;
            }
            other => panic!("{}: a record that has no replay: {other}", r.id),
        }
    }
    assert_eq!(
        (ack, err, req, special),
        (11, 24, 17, 2),
        "records by family"
    );
    assert_eq!(ack + err + req + special, 54);
}
