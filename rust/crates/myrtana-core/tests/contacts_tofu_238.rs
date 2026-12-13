//! Task 238, step 8.2 (contacts and TOFU): `contacts_list`, `tofu_pending`, `tofu_answer`,
//! checked against the Python reference `py_core_238.json` (kinds `contacts` and `tofu`,
//! constants 011-012).
//!
//! The queue is filled with `CoreState::tofu_request` (Python's `tofu_enqueue` of the link) with
//! structurally valid RES_CONTACT packets (`wire::build_res_contact`: zero keys, filler
//! signature). The reference generator replaced the nonce parser by `packet[:16]`; here the real
//! `parse_res_contact` is used, so the nonce_A is bytes 34..66 of the packet and the duplicate of
//! the reference (`q2`) is a packet with the same nonce_A and another signature byte.
//!
//! "No link" of the reference (the node is open but has no link) is a node that is not open in
//! Rust: `open_node` always starts the network, and the link exists while the node is open.
//! `answer_reject_no_link` therefore runs on a closed node, and `accept = false` with a link has
//! its own test.
//!
//! Not covered (the reason in each line):
//! - `tofu_answer` with `accept = true` and a real RES_CONTACT: it needs a signed packet of a real
//!   contact exchange (the wire packet of the peer, its keys and signature, and the pending slot
//!   of the request in the store). The queue-only packets here carry no valid signature. Only the
//!   refusal of such a packet is tested (the reply is `accepted: false`, nothing is added);
//! - the log record of an expired request (Python logs, Rust returns the packets: the slot closing
//!   is exercised by the expiry tests only through "no error").
mod support_238;

use support_238::{
    Node, PASSWORD, WRONG_PASSWORD, code_of, hex, import_four_contacts, obj, onion_of, record,
    res_contact, s, sha_hex, sorted_keys, synths,
};

use myrtana_core::imports::TOKEN_TTL_MS;
use myrtana_ipc::Json;
use myrtana_proto::pending::{TOFU_PENDING_TTL_MS, TOFU_QUEUE_MAX};

const BAD_ARG: &str = r#"{"ok":false,"code":"BAD_ARG"}"#;
const SN: &str = "12345 12345 12345 12345 12345 12345 12345 12345 12345 12345 12345 12345";

fn nonce(n: u8) -> [u8; 32] {
    [n; 32]
}

fn request(node: &Node, ik: &[u8; 32], n: u8, sig: u8) -> bool {
    node.state
        .tofu_request(ik, SN, &res_contact(ik, &nonce(n), sig))
}

#[test]
fn constants_match_the_reference() {
    let c = |id: &str| record(id).req_text('b');
    assert_eq!(TOFU_QUEUE_MAX.to_string(), c("const_011"));
    assert_eq!(TOFU_PENDING_TTL_MS.to_string(), c("const_012"));
    assert_eq!(TOFU_PENDING_TTL_MS, 7 * 24 * 3600 * 1000);
    assert_eq!(TOKEN_TTL_MS.to_string(), c("const_010"));
}

// ------------------------------------------------------------------------------ contacts

fn reference_rows() -> Vec<String> {
    let r = record("contacts_000");
    ['e', 'f', 'g', 'h']
        .iter()
        .map(|c| r.req_text(*c))
        .collect()
}

#[test]
fn list_of_four_contacts_in_order() {
    let n = Node::restored();
    import_four_contacts(&n);
    let rep = n.call("contacts_list", &[]);
    let r = record("contacts_000");
    assert_eq!(r.req_text('a'), "list_four");
    assert_eq!(code_of(&rep), "ok");
    let m = obj(&rep);
    assert_eq!(sorted_keys(&m), r.req_text('c'));
    let Some(Json::Arr(list)) = m.get("contacts") else {
        panic!("contacts is not an array: {rep}")
    };
    assert_eq!(list.len() as u64, r.num('b'));
    let Json::Obj(first) = &list[0] else {
        panic!("a contact is not an object")
    };
    assert_eq!(
        sorted_keys(first),
        r.req_text('d'),
        "a contact has no onion address"
    );

    let sy = synths();
    let onions: Vec<String> = sy.iter().map(onion_of).collect();
    let rows: Vec<String> = n
        .contacts()
        .iter()
        .map(|(ik, name, at)| {
            let shown = if onions.contains(name) {
                "<onion>"
            } else {
                name
            };
            format!("{}|{shown}|{at}", sha_hex(ik))
        })
        .collect();
    assert_eq!(rows, reference_rows());
    // the reference clocks: 1 599 999, 2 200 009, 2 201 009, 2 202 009
    let times: Vec<i64> = n.contacts().iter().map(|c| c.2).collect();
    assert_eq!(times, vec![1_599_999, 2_200_009, 2_201_009, 2_202_009]);
}

#[test]
fn list_is_sorted_by_time_then_ik_and_ik_is_64_hex() {
    let n = Node::restored();
    import_four_contacts(&n);
    let rows = n.contacts();
    let r = record("contacts_001");
    assert_eq!(r.req_text('a'), "list_sorted_by_added_then_ik");
    let mut sorted = rows.clone();
    sorted.sort_by(|a, b| (a.2, &a.0).cmp(&(b.2, &b.0)));
    assert_eq!(sorted == rows, r.flag('b'));
    let r = record("contacts_002");
    assert_eq!(r.req_text('a'), "list_ik_hex_len");
    let lens: Vec<String> = rows.iter().map(|c| c.0.len().to_string()).collect();
    assert_eq!(lens.join(","), r.req_text('b'));
    assert!(rows.iter().all(|c| c.0 == c.0.to_lowercase()));
}

#[test]
fn list_ties_are_ordered_by_ik() {
    let n = Node::restored();
    let sy = synths();
    // the same clock for both: equal added_at_ms
    for i in [5usize, 6] {
        let t = n.prepare_token(&sy[i].card);
        assert_eq!(code_of(&n.confirm(&t, &format!("Tie {i}"))), "ok");
    }
    let rows = n.contacts();
    let r = record("contacts_003");
    assert_eq!(r.req_text('a'), "list_tie_ordered_by_ik");
    assert_eq!(rows.len() as u64, r.num('b'));
    assert_eq!(rows[0].2 == rows[1].2, r.flag('c'));
    assert_eq!(rows[0].0 < rows[1].0, r.flag('d'));
    assert_eq!(sha_hex(&rows[0].0), r.req_text('e'));
    assert_eq!(sha_hex(&rows[1].0), r.req_text('f'));
    assert_eq!(
        rows.iter()
            .map(|c| c.1.as_str())
            .collect::<Vec<_>>()
            .join("|"),
        r.req_text('g')
    );
    // and the order does not follow the insertion order: contact 6 was added second
    assert_eq!(rows[0].0, hex(&sy[5].ik_pub));
}

#[test]
fn list_empty_extra_arg_and_closed() {
    let n = Node::restored();
    let rep = n.call("contacts_list", &[]);
    let r = record("contacts_004");
    assert_eq!(r.req_text('a'), "list_empty");
    assert_eq!(rep, r.req_text('c'));
    assert_eq!(rep, r#"{"ok":true,"contacts":[]}"#);
    let rep = n.call("contacts_list", &[("extra", Json::Int(1))]);
    assert_eq!(rep, record("contacts_005").req_text('c'));
    assert_eq!(rep, BAD_ARG);
    let closed = Node::new();
    let rep = closed.call("contacts_list", &[]);
    assert_eq!(rep, record("contacts_006").req_text('c'));
    assert_eq!(rep, r#"{"ok":false,"code":"NODE_NOT_OPEN"}"#);
}

#[test]
fn list_survives_close_and_reopen() {
    let n = Node::restored();
    import_four_contacts(&n);
    let before = n.contacts();
    n.call("close_node", &[]);
    assert_eq!(
        n.call("contacts_list", &[]),
        r#"{"ok":false,"code":"NODE_NOT_OPEN"}"#
    );
    assert_eq!(
        n.call("open_node", &[("password", s(WRONG_PASSWORD))]),
        r#"{"ok":false,"code":"WRONG_PASSWORD"}"#
    );
    assert_eq!(
        n.call("open_node", &[("password", s(PASSWORD))]),
        r#"{"ok":true}"#
    );
    assert_eq!(n.contacts(), before);
    assert_eq!(
        n.state.take_integrity_events().len(),
        0,
        "no integrity events on a clean store"
    );
}

// ------------------------------------------------------------------------------ tofu

fn pending_request(rep: &str) -> Option<(String, String, String)> {
    let m = obj(rep);
    match m.get("request") {
        Some(Json::Null) => None,
        Some(Json::Obj(r)) => {
            assert_eq!(sorted_keys(r), "fingerprint,id,safety_number", "{rep}");
            let g = |k: &str| {
                r.get(k)
                    .and_then(Json::as_str)
                    .expect("string field")
                    .to_owned()
            };
            Some((g("id"), g("safety_number"), g("fingerprint")))
        }
        _ => panic!("no request field: {rep}"),
    }
}

#[test]
fn pending_is_empty_and_answer_argument_errors() {
    let n = Node::restored();
    let rep = n.call("tofu_pending", &[]);
    let r = record("tofu_000");
    assert_eq!(r.req_text('a'), "pending_empty");
    assert_eq!(rep, r.req_text('b'));
    assert_eq!(rep, r#"{"ok":true,"request":null}"#);

    let zeros = "0".repeat(32);
    let rep = n.call(
        "tofu_answer",
        &[("id", s(&zeros)), ("accept", Json::Bool(true))],
    );
    let r = record("tofu_001");
    assert_eq!(r.req_text('a'), "answer_unknown_id");
    assert_eq!(rep, r.req_text('c'));
    assert_eq!(rep, BAD_ARG);
    let rep = n.call(
        "tofu_answer",
        &[("id", Json::Int(5)), ("accept", Json::Bool(true))],
    );
    assert_eq!(record("tofu_002").req_text('a'), "answer_id_not_str");
    assert_eq!(rep, record("tofu_002").req_text('c'));
    let rep = n.call("tofu_answer", &[("id", s(&zeros)), ("accept", s("yes"))]);
    assert_eq!(record("tofu_003").req_text('a'), "answer_accept_not_bool");
    assert_eq!(rep, record("tofu_003").req_text('c'));
    let rep = n.call("tofu_answer", &[("id", s(&zeros))]);
    assert_eq!(record("tofu_004").req_text('a'), "answer_missing_accept");
    assert_eq!(rep, record("tofu_004").req_text('c'));
    // no reference: an extra key, and extra arguments of tofu_pending
    let rep = n.call(
        "tofu_answer",
        &[
            ("id", s(&zeros)),
            ("accept", Json::Bool(true)),
            ("x", Json::Int(1)),
        ],
    );
    assert_eq!(rep, BAD_ARG);
    assert_eq!(n.call("tofu_pending", &[("x", Json::Int(1))]), BAD_ARG);
}

/// The reference sequence of `tofu_005..tofu_008` on a node that has no link (not open).
#[test]
fn fifo_duplicate_and_answer_without_a_link() {
    let n = Node::new();
    let sy = synths();
    // q1 and q2 have the same nonce_A (a duplicate), q3 another one
    let q1 = request(&n, &sy[5].ik_pub, 0x41, 1);
    let q2 = request(&n, &sy[5].ik_pub, 0x41, 2);
    let q3 = request(&n, &sy[6].ik_pub, 0x42, 1);
    let r = record("tofu_005");
    assert_eq!(r.req_text('a'), "pending_first_fifo");
    assert_eq!(
        [q1, q2, q3],
        [r.flag('c'), r.flag('d'), r.flag('e')],
        "enqueue results"
    );
    assert_eq!(n.state.tofu_len(), 2, "the duplicate was not queued twice");

    let rep = n.call("tofu_pending", &[]);
    let (id, sn, fp) = pending_request(&rep).expect("a request");
    assert_eq!(id.len() as u64, r.num('f'));
    assert_eq!(fp.len() as u64, r.num('g'));
    assert_eq!(sha_hex(&fp), r.req_text('h'));
    assert_eq!(
        fp,
        hex(&sy[5].ik_pub[..4]),
        "the fingerprint is the first 4 bytes of IK_B"
    );
    let norm = format!(
        r#"{{"ok":true,"request":{{"id":"<id:{}>","safety_number":"<sha256:{}>","fingerprint":"<sha256:{}>"}}}}"#,
        id.len(),
        sha_hex(&sn),
        sha_hex(&fp)
    );
    assert_eq!(norm, r.req_text('b'));
    assert_eq!(sn, SN);
    // the first request again: pending does not remove it
    assert_eq!(
        pending_request(&n.call("tofu_pending", &[]))
            .expect("still there")
            .0,
        id
    );

    // answer_reject_no_link: the node has no link, accept=false is answered and removed
    let rep = n.call(
        "tofu_answer",
        &[("id", s(&id)), ("accept", Json::Bool(false))],
    );
    let r = record("tofu_006");
    assert_eq!(r.req_text('a'), "answer_reject_no_link");
    assert_eq!(rep, r#"{"ok":true,"accepted":false}"#);
    assert_eq!(code_of(&rep), r.req_text('b'));
    // the answered id is gone
    let rep = n.call(
        "tofu_answer",
        &[("id", s(&id)), ("accept", Json::Bool(false))],
    );
    assert_eq!(record("tofu_007").req_text('a'), "answer_repeat_unknown");
    assert_eq!(rep, record("tofu_007").req_text('c'));
    // the second request is now first
    let rep = n.call("tofu_pending", &[]);
    let r = record("tofu_008");
    assert_eq!(r.req_text('a'), "pending_second_after_first");
    let (id2, sn2, fp2) = pending_request(&rep).expect("the second request");
    assert!(r.flag('b'));
    assert_eq!(sn2 == SN, r.flag('c'));
    assert_ne!(id2, id);
    assert_eq!(fp2, hex(&sy[6].ik_pub[..4]));
}

#[test]
fn queue_holds_eight_and_refuses_the_rest() {
    let n = Node::new();
    let sy = synths();
    assert!(request(&n, &sy[5].ik_pub, 1, 1));
    // the reference: one request in the queue, ten more: seven accepted, three refused
    let results: Vec<String> = (10u8..20)
        .map(|i| {
            let ik = &sy[usize::from(i) % 7].ik_pub;
            if request(&n, ik, i, 1) { "1" } else { "0" }.to_owned()
        })
        .collect();
    assert_eq!(results.join(","), record("tofu_009").req_text('b'));
    assert_eq!(record("tofu_009").req_text('a'), "queue_full");
    assert_eq!(n.state.tofu_len(), TOFU_QUEUE_MAX);
    // a duplicate of a queued request is still answered true when the queue is full
    assert!(request(&n, &sy[5].ik_pub, 1, 9));
    assert_eq!(n.state.tofu_len(), TOFU_QUEUE_MAX);
}

#[test]
fn queue_order_is_fifo_across_answers() {
    let n = Node::new();
    let sy = synths();
    for i in 0u8..3 {
        assert!(request(&n, &sy[usize::from(i)].ik_pub, 0x50 + i, 1));
    }
    let mut seen = Vec::new();
    for _ in 0..3 {
        let (id, _, fp) = pending_request(&n.call("tofu_pending", &[])).expect("request");
        seen.push(fp);
        let rep = n.call(
            "tofu_answer",
            &[("id", s(&id)), ("accept", Json::Bool(false))],
        );
        assert_eq!(rep, r#"{"ok":true,"accepted":false}"#);
    }
    let want: Vec<String> = (0..3).map(|i| hex(&sy[i].ik_pub[..4])).collect();
    assert_eq!(seen, want);
    assert_eq!(n.call("tofu_pending", &[]), r#"{"ok":true,"request":null}"#);
}

#[test]
fn unknown_id_keeps_the_queue() {
    let n = Node::new();
    let sy = synths();
    assert!(request(&n, &sy[0].ik_pub, 1, 1));
    assert!(request(&n, &sy[1].ik_pub, 2, 1));
    let zeros = "0".repeat(32);
    assert_eq!(
        n.call(
            "tofu_answer",
            &[("id", s(&zeros)), ("accept", Json::Bool(false))]
        ),
        BAD_ARG
    );
    assert_eq!(n.state.tofu_len(), 2, "an unknown id removes nothing");
}

#[test]
fn pending_ttl_is_seven_days() {
    let n = Node::restored();
    let sy = synths();
    assert!(request(&n, &sy[5].ik_pub, 1, 1));
    // the first expires exactly at TTL, the second (1000 ms later) one second after
    n.advance(1000);
    assert!(request(&n, &sy[6].ik_pub, 2, 1));
    n.advance(TOFU_PENDING_TTL_MS - 1000 - 1);
    let first = pending_request(&n.call("tofu_pending", &[])).expect("not expired yet");
    assert_eq!(first.2, hex(&sy[5].ik_pub[..4]));
    n.advance(1);
    let (_, _, fp) = pending_request(&n.call("tofu_pending", &[])).expect("the second remains");
    assert_eq!(
        fp,
        hex(&sy[6].ik_pub[..4]),
        "the first expired at exactly the TTL"
    );
    assert_eq!(n.state.tofu_len(), 1);
    n.advance(1000);
    let rep = n.call("tofu_pending", &[]);
    let r = record("tofu_010");
    assert_eq!(r.req_text('a'), "pending_after_ttl");
    assert_eq!(rep, r.req_text('b'));
    assert_eq!(n.state.tofu_len(), 0);
}

#[test]
fn expired_id_is_unknown_and_stale_nonce_is_not_queued_again() {
    let n = Node::restored();
    let sy = synths();
    assert!(request(&n, &sy[5].ik_pub, 1, 1));
    let (id, _, _) = pending_request(&n.call("tofu_pending", &[])).expect("request");
    n.advance(TOFU_PENDING_TTL_MS);
    let rep = n.call(
        "tofu_answer",
        &[("id", s(&id)), ("accept", Json::Bool(false))],
    );
    assert_eq!(rep, BAD_ARG, "an expired request cannot be answered");
    // no reference: the same nonce_A that has just expired is refused
    assert!(request(&n, &sy[5].ik_pub, 3, 1));
    n.advance(TOFU_PENDING_TTL_MS);
    assert!(
        !request(&n, &sy[5].ik_pub, 3, 1),
        "a request that has just expired is not queued again"
    );
    assert!(request(&n, &sy[5].ik_pub, 3, 1), "...but a later one is");
}

#[test]
fn tofu_request_refuses_bad_input() {
    // no reference (the Python checks of `TofuQueue.request`): IK_B not 32 bytes, a packet that is
    // not a RES_CONTACT, a packet with another count
    let n = Node::new();
    let sy = synths();
    let good = res_contact(&sy[0].ik_pub, &nonce(1), 1);
    assert!(!n.state.tofu_request(&sy[0].ik_pub[..31], SN, &good));
    assert!(
        !n.state
            .tofu_request(&sy[0].ik_pub, SN, &good[..good.len() - 1])
    );
    assert!(!n.state.tofu_request(&sy[0].ik_pub, SN, &[]));
    let mut other_type = good.clone();
    other_type[1] = 0x04;
    assert!(!n.state.tofu_request(&sy[0].ik_pub, SN, &other_type));
    assert_eq!(n.state.tofu_len(), 0);
    assert!(n.state.tofu_request(&sy[0].ik_pub, SN, &good));
    assert_eq!(n.state.tofu_len(), 1);
}

#[test]
fn close_clears_the_queue_and_the_card_imports() {
    let n = Node::restored();
    let sy = synths();
    assert!(request(&n, &sy[5].ik_pub, 1, 1));
    n.prepare_token(&sy[0].card);
    assert_eq!(n.state.tofu_len(), 1);
    assert_eq!(n.state.card_imports_pending(), 1);
    let rep = n.call("close_node", &[]);
    let r = record("tofu_011");
    assert_eq!(r.req_text('a'), "close_clears_queue");
    assert_eq!(code_of(&rep), r.req_text('b'));
    assert_eq!(n.call("tofu_pending", &[]), r.req_text('c'));
    assert!(r.flag('d'));
    assert_eq!(n.state.tofu_len(), 0);
    let r = record("tofu_012");
    assert_eq!(r.req_text('a'), "close_clears_card_imports");
    assert_eq!(
        format!("{:?}", myrtana_core::imports::CardImports::new()),
        r.req_text('b'),
        "the repr of an empty import list"
    );
    assert_eq!(n.state.card_imports_pending(), 0);
    assert_eq!(
        format!("CardImports(pending={})", n.state.card_imports_pending()),
        r.req_text('b')
    );
}

// ---- no reference: the node has a link (open, network started) ----

#[test]
fn reject_with_a_link_removes_the_request() {
    let n = Node::restored();
    let sy = synths();
    assert!(
        n.state.tor_running(),
        "an open node has its network, hence a link"
    );
    assert!(request(&n, &sy[5].ik_pub, 1, 1));
    let (id, _, _) = pending_request(&n.call("tofu_pending", &[])).expect("request");
    let rep = n.call(
        "tofu_answer",
        &[("id", s(&id)), ("accept", Json::Bool(false))],
    );
    assert_eq!(rep, r#"{"ok":true,"accepted":false}"#);
    assert_eq!(n.state.tofu_len(), 0);
    assert!(n.contacts().is_empty());
}

#[test]
fn accept_of_a_packet_without_a_valid_signature_adds_nothing() {
    // Only the refusal side of accept=true: the queue packet is structural, not a real signed
    // RES_CONTACT, so the full check refuses it. The accepted path is not covered (module docs).
    let n = Node::restored();
    let sy = synths();
    assert!(request(&n, &sy[5].ik_pub, 1, 1));
    let (id, _, _) = pending_request(&n.call("tofu_pending", &[])).expect("request");
    let rep = n.call(
        "tofu_answer",
        &[("id", s(&id)), ("accept", Json::Bool(true))],
    );
    assert_eq!(code_of(&rep), "ok", "{rep}");
    assert_eq!(obj(&rep).get("accepted"), Some(&Json::Bool(false)), "{rep}");
    assert_eq!(n.state.tofu_len(), 0, "the request is consumed");
    assert!(
        n.contacts().is_empty(),
        "no contact from an unverified packet"
    );
}
