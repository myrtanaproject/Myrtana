//! Task 238, step 8.2 (card): `own_card`, `card_import_prepare`, `card_import_confirm`, checked
//! against the Python reference `py_core_238.json` (kind `card`, constants 004-012).
//!
//! The reference holds keys, cards and Safety Numbers only as SHA-256; the synthetic identities
//! are rebuilt here from the same seeds (`synthetic-238-ik-<i>`, `synthetic-238-onion-<i>`) and
//! the node identity from the fixed mnemonic, so the hashes are compared, not copied.
//!
//! Not covered (the reason in each line):
//! - the texts of the two `decode:` records for a non-string card (`not_a_string`, `none`): the
//!   Rust `decode_card` takes `&str`, the case is not representable; the dispatcher reply
//!   (`BAD_ARG`) is checked;
//! - the Python error texts reach the window only as the code `BAD_ARG` (the reply has no text):
//!   the texts of `ERR_CARD` / `ERR_CARD_IK` are checked on `myrtana_proto::card::decode_card`,
//!   the same function `card_import_prepare` calls;
//! - `tofu_answer` with `accept = true` (see `contacts_tofu_238.rs`).
//!
//! Cases without a reference record are marked "no reference": own_card / prepare without node
//! seeds (`NODE_NEEDS_MNEMONIC`) and the display-name limit of `card_import_confirm`.
mod support_238;

use std::sync::{Arc, Mutex};

use support_238::{
    FastStores, Node, PASSWORD, case, code_of, create_seedless_store, norm_prepare, obj, onion_of,
    payload_card, record, records, s, sha_hex, sorted_keys, synths, test_rng,
};

use myrtana_core::imports::{
    CARD_IMPORT_MAX, CODE_QUEUE_FULL, CODE_TOKEN_EXPIRED, CardImports, TOKEN_TTL_MS,
};
use myrtana_ipc::Json;
use myrtana_proto::card::{CARD_PREFIX, ERR_CARD, ERR_CARD_IK, decode_card};
use zeroize::Zeroizing;

const BAD_ARG: &str = r#"{"ok":false,"code":"BAD_ARG"}"#;

#[test]
fn constants_match_the_reference() {
    let c = |id: &str| record(id).req_text('b');
    assert_eq!(CARD_PREFIX, c("const_004"));
    assert_eq!(
        myrtana_proto::card::CARD_B32_LEN.to_string(),
        c("const_005")
    );
    assert_eq!(
        std::str::from_utf8(myrtana_proto::card::CARD_CHECKSUM_DOMAIN).expect("ASCII"),
        c("const_006")
    );
    assert_eq!(ERR_CARD, c("const_007"));
    assert_eq!(ERR_CARD_IK, c("const_008"));
    assert_eq!(CARD_IMPORT_MAX.to_string(), c("const_009"));
    assert_eq!(TOKEN_TTL_MS.to_string(), c("const_010"));
    assert_eq!(CODE_QUEUE_FULL, "QUEUE_FULL");
    assert_eq!(CODE_TOKEN_EXPIRED, "TOKEN_EXPIRED");
}

#[test]
fn own_card_on_a_closed_node() {
    let n = Node::new();
    let rep = n.call("own_card", &[]);
    let r = record("card_000");
    assert_eq!(r.req_text('a'), "own_card_closed");
    assert_eq!(rep, r.req_text('c'));
    assert_eq!(rep, r#"{"ok":false,"code":"NODE_NOT_OPEN"}"#);
}

#[test]
fn own_card_of_the_fixed_identity() {
    let n = Node::restored();
    let rep = n.call("own_card", &[]);
    let r = record("card_001");
    assert_eq!(r.req_text('a'), "own_card");
    assert_eq!(code_of(&rep), r.req_text('b'));
    let m = obj(&rep);
    assert_eq!(sorted_keys(&m), r.req_text('c'));
    let card = m.get("card").and_then(Json::as_str).expect("card");
    assert_eq!(&card[..8], r.req_text('d'));
    assert_eq!(card.len() as u64, r.num('e'));
    assert_eq!(sha_hex(card), r.req_text('f'));
    let (onion_pub, ik_pub) = decode_card(card).expect("the own card decodes");
    assert_eq!(
        sha_hex(&myrtana_proto::card::onion_address_from_pubkey(&onion_pub).expect("onion")),
        r.req_text('g')
    );
    assert_eq!(sha_hex(&support_238::hex(&ik_pub)), r.req_text('h'));
    // the reply is stable
    assert_eq!(n.call("own_card", &[]), rep);
}

#[test]
fn own_card_with_extra_argument_is_bad_arg() {
    let n = Node::restored();
    assert_eq!(n.call("own_card", &[("x", Json::Int(1))]), BAD_ARG);
}

/// The texts of the generator's `decode_cases`, in its order: (name, the `card` argument).
fn decode_cases() -> Vec<(&'static str, Json)> {
    let sy = synths();
    let good = sy[0].card.clone();
    let good_b = good[CARD_PREFIX.len()..].to_owned();
    let alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let last = good_b.chars().last().expect("body");
    let idx = |c: char| alpha.find(c).expect("alphabet");
    let alt_last = alpha
        .chars()
        .find(|&c| c != last && idx(c) >> 2 == idx(last) >> 2)
        .expect("a character with other trailing bits");
    let real = myrtana_proto::card::checksum(&sy[0].onion_pub, &sy[0].ik_pub);
    let bad_cs = if real == [0, 0] { [1, 1] } else { [0, 0] };
    let mut small_order = [0u8; 32];
    small_order[0] = 1;
    let noncanon = [255u8; 32];
    let t = |x: String| Json::Str(x);
    vec![
        ("not_a_string", Json::Int(5)),
        ("none", Json::Null),
        ("empty", t(String::new())),
        ("no_prefix", t(good_b.clone())),
        ("wrong_prefix", t(format!("myrtana1:{good_b}"))),
        ("body_short", t(good[..good.len() - 1].to_owned())),
        ("body_long", t(format!("{good}A"))),
        (
            "char_outside_alphabet",
            t(format!("{}1", &good[..good.len() - 1])),
        ),
        ("padding_chars", t(format!("{}==", &good[..good.len() - 2]))),
        (
            "trailing_bits_not_zero",
            t(format!("{}{alt_last}", &good[..good.len() - 1])),
        ),
        (
            "checksum_wrong",
            t(payload_card(&sy[0].onion_pub, &sy[0].ik_pub, Some(bad_cs))),
        ),
        (
            "onion_not_canonical",
            t(payload_card(&noncanon, &sy[0].ik_pub, None)),
        ),
        (
            "ik_not_canonical",
            t(payload_card(&sy[0].onion_pub, &noncanon, None)),
        ),
        (
            "ik_small_order",
            t(payload_card(&sy[0].onion_pub, &small_order, None)),
        ),
        (
            "ik_small_order_and_onion_bad",
            t(payload_card(&noncanon, &small_order, None)),
        ),
        ("lowercase_accepted", t(good.to_lowercase())),
        ("spaces_trimmed_accepted", t(format!("  {good} \n"))),
        ("prefix_case_accepted", t(format!("MYRTANA:{good_b}"))),
    ]
}

#[test]
fn decode_cases_match_the_reference_texts_and_codes() {
    let n = Node::restored();
    let cases = decode_cases();
    let recs: Vec<_> = records("card")
        .into_iter()
        .filter(|r| r.req_text('a').starts_with("decode:"))
        .collect();
    assert_eq!(recs.len(), cases.len());
    let good = &synths()[0];
    for (r, (name, text)) in recs.iter().zip(&cases) {
        assert_eq!(r.req_text('a'), format!("decode:{name}"), "{}", r.id);
        let expected = r.req_text('b');
        match text {
            Json::Str(card) if expected == "ok" => {
                let (onion, ik) = decode_card(card).expect("an accepted card");
                assert_eq!(
                    (onion, ik),
                    (good.onion_pub, good.ik_pub),
                    "{} {name}",
                    r.id
                );
            }
            Json::Str(card) => {
                let e = decode_card(card).expect_err("a refused card");
                assert_eq!(e.text(), expected, "{} {name}: the text", r.id);
                // the window sees BAD_ARG only
                assert_eq!(n.prepare(card), r.req_text('c'), "{} {name}: reply", r.id);
                assert_eq!(n.prepare(card), BAD_ARG, "{} {name}", r.id);
            }
            other => {
                // a card that is not a string: the reference text is ERR_CARD, the reply BAD_ARG
                assert_eq!(expected, ERR_CARD, "{} {name}", r.id);
                let rep = n.call("card_import_prepare", &[("card", other.clone())]);
                assert_eq!(rep, r.req_text('c'), "{} {name}", r.id);
            }
        }
    }
    assert_eq!(
        n.state.card_imports_pending(),
        0,
        "no refused card left a token"
    );
}

#[test]
fn the_two_card_texts_are_verbatim() {
    let ik = case("card", "decode:ik_small_order");
    assert_eq!(ik.req_text('b'), "contact card: invalid identity key");
    let fmt = case("card", "decode:empty");
    assert_eq!(fmt.req_text('b'), "contact card: invalid format");
    let sy = synths();
    let mut small = [0u8; 32];
    small[0] = 1;
    assert_eq!(
        decode_card(&payload_card(&sy[0].onion_pub, &small, None))
            .expect_err("small order")
            .text(),
        "contact card: invalid identity key"
    );
    assert_eq!(
        decode_card("myrtana:").expect_err("empty body").text(),
        "contact card: invalid format"
    );
    // the order of the checks: a bad onion key and a small-order IK is the format error
    let noncanon = [255u8; 32];
    assert_eq!(
        decode_card(&payload_card(&noncanon, &small, None))
            .expect_err("two faults")
            .text(),
        "contact card: invalid format"
    );
}

#[test]
fn accepted_card_forms_import_the_same_contact() {
    for (name, text) in decode_cases() {
        if !name.ends_with("_accepted") {
            continue;
        }
        let Json::Str(card) = text else {
            panic!("{name} is a string")
        };
        let n = Node::restored();
        let rep = n.prepare(&card);
        assert_eq!(code_of(&rep), "ok", "{name}: {rep}");
    }
}

#[test]
fn prepare_argument_errors() {
    let n = Node::restored();
    let sy = synths();
    let rep = n.call("card_import_prepare", &[]);
    assert_eq!(rep, record("card_020").req_text('c'));
    assert_eq!(record("card_020").req_text('a'), "prepare_missing_card");
    let rep = n.call("card_import_prepare", &[("card", Json::Int(5))]);
    assert_eq!(rep, record("card_021").req_text('c'));
    let rep = n.call(
        "card_import_prepare",
        &[("card", s(&sy[0].card)), ("extra", Json::Int(1))],
    );
    assert_eq!(rep, record("card_022").req_text('c'));
    assert_eq!(n.state.card_imports_pending(), 0);
}

#[test]
fn prepare_own_card_is_refused() {
    let n = Node::restored();
    let rep = n.prepare(&n.own_card());
    let r = record("card_023");
    assert_eq!(r.req_text('a'), "prepare_own_card");
    assert_eq!(rep, r.req_text('c'));
    assert_eq!(code_of(&rep), "OWN_CARD");
    assert_eq!(n.state.card_imports_pending(), 0);
}

#[test]
fn prepare_ok_reply_and_safety_number() {
    let n = Node::restored();
    let sy = synths();
    let rep = n.prepare(&sy[0].card);
    let r = record("card_024");
    assert_eq!(r.req_text('a'), "prepare_ok");
    assert_eq!(code_of(&rep), r.req_text('b'));
    let m = obj(&rep);
    assert_eq!(sorted_keys(&m), r.req_text('c'));
    let token = m.get("token").and_then(Json::as_str).expect("token");
    assert_eq!(token.len() as u64, r.num('d'));
    assert!(
        token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    let sn = m.get("safety_number").and_then(Json::as_str).expect("sn");
    let shape: String = sn
        .chars()
        .map(|c| if c.is_ascii_digit() { 'd' } else { c })
        .collect();
    assert_eq!(shape, r.req_text('e'));
    assert_eq!(sha_hex(sn), r.req_text('f'));
    assert_eq!(sha_hex(&sn.replace(' ', "")), r.req_text('g'));
    assert_eq!(norm_prepare(&rep), r.req_text('h'));
    // nothing is written by prepare
    assert!(n.contacts().is_empty());
    assert_eq!(n.state.card_imports_pending(), 1);
    // two prepares of the same card give two different tokens
    let t2 = n.prepare_token(&sy[0].card);
    assert_ne!(t2, token);
}

#[test]
fn confirm_token_errors() {
    let n = Node::restored();
    let sy = synths();
    let zeros = "0".repeat(32);
    let tok = n.prepare_token(&sy[0].card);
    let rep = n.confirm(&zeros, "X");
    assert_eq!(rep, record("card_025").req_text('c'));
    let rep = n.call(
        "card_import_confirm",
        &[("token", Json::Int(5)), ("display_name", s("X"))],
    );
    assert_eq!(rep, record("card_026").req_text('c'));
    assert_eq!(
        n.state.card_imports_pending(),
        1,
        "a bad token touches no other request"
    );
    // a name that is not a string: BAD_ARG, and the token is consumed
    let rep = n.call(
        "card_import_confirm",
        &[("token", s(&tok)), ("display_name", Json::Int(5))],
    );
    assert_eq!(rep, record("card_027").req_text('c'));
    assert_eq!(n.state.card_imports_pending(), 0);
    let rep = n.confirm(&tok, "Contact One");
    assert_eq!(rep, record("card_028").req_text('c'));
    assert!(n.contacts().is_empty());
}

#[test]
fn confirm_at_the_ttl_boundary() {
    let n = Node::restored();
    let sy = synths();
    let tok = n.prepare_token(&sy[0].card);
    n.advance(TOKEN_TTL_MS - 1);
    let rep = n.confirm(&tok, "Contact One");
    assert_eq!(rep, record("card_029").req_text('c'));
    assert_eq!(rep, r#"{"ok":true,"added":true}"#);
    assert_eq!(n.contacts().len(), 1);

    n.advance(10);
    let tok = n.prepare_token(&sy[1].card);
    n.advance(TOKEN_TTL_MS);
    let rep = n.confirm(&tok, "Late");
    assert_eq!(rep, record("card_030").req_text('c'));
    assert_eq!(rep, r#"{"ok":false,"code":"TOKEN_EXPIRED"}"#);
    let rep = n.confirm(&tok, "Late");
    assert_eq!(rep, record("card_031").req_text('c'));
    assert_eq!(n.contacts().len(), 1, "the late import wrote nothing");
    assert_eq!(n.state.card_imports_pending(), 0);
}

#[test]
fn ttl_is_exactly_600000_ms_of_the_clock() {
    let n = Node::restored();
    let sy = synths();
    assert_eq!(TOKEN_TTL_MS, 600_000);
    let at = n.clock();
    let tok = n.prepare_token(&sy[0].card);
    n.advance(600_000 - 1);
    assert_eq!(n.clock(), at + 599_999);
    assert_eq!(code_of(&n.confirm(&tok, "A")), "ok");
    let tok = n.prepare_token(&sy[1].card);
    n.advance(600_000);
    assert_eq!(code_of(&n.confirm(&tok, "B")), "TOKEN_EXPIRED");
}

#[test]
fn conflicts_with_the_book() {
    let n = Node::restored();
    let sy = synths();
    let tok = n.prepare_token(&sy[0].card);
    assert_eq!(code_of(&n.confirm(&tok, "Contact One")), "ok");

    let rep = n.prepare(&sy[0].card);
    assert_eq!(rep, record("card_032").req_text('c'));
    assert_eq!(code_of(&rep), "CONTACT_EXISTS");
    // the address of contact 1 with the IK of contact 3
    let pm = payload_card(&sy[0].onion_pub, &sy[2].ik_pub, None);
    let rep = n.prepare(&pm);
    assert_eq!(rep, record("card_033").req_text('c'));
    assert_eq!(code_of(&rep), "PIN_MISMATCH");
    // the IK of contact 1 under another address
    let dup = payload_card(&sy[3].onion_pub, &sy[0].ik_pub, None);
    let rep = n.prepare(&dup);
    assert_eq!(rep, record("card_034").req_text('c'));
    assert_eq!(code_of(&rep), "CONTACT_EXISTS");
    assert_eq!(
        n.state.card_imports_pending(),
        0,
        "a refusal leaves no token"
    );
}

#[test]
fn confirm_ok_then_duplicate() {
    let n = Node::restored();
    let sy = synths();
    let t1 = n.prepare_token(&sy[1].card);
    let t2 = n.prepare_token(&sy[1].card);
    let r1 = n.confirm(&t1, "Contact Two");
    let r2 = n.confirm(&t2, "Contact Two");
    let r = record("card_035");
    assert_eq!(r.req_text('a'), "confirm_ok_then_duplicate");
    assert_eq!(code_of(&r1), r.req_text('b'));
    assert_eq!(r1, r.req_text('c'));
    assert_eq!(code_of(&r2), r.req_text('d'));
    assert_eq!(r2, r.req_text('e'));
    let rows = n.contacts();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1, "Contact Two");
    assert_eq!(rows[0].0, support_238::hex(&sy[1].ik_pub));
}

#[test]
fn confirm_empty_name_uses_the_onion_address() {
    let n = Node::restored();
    let sy = synths();
    let t3 = n.prepare_token(&sy[2].card);
    let r3 = n.confirm(&t3, "");
    n.advance(1000);
    let t4 = n.prepare_token(&sy[3].card);
    let r4 = n.confirm(&t4, "  \t ");
    let r = record("card_036");
    assert_eq!(r.req_text('a'), "confirm_empty_name_uses_onion");
    assert_eq!(code_of(&r3), r.req_text('b'));
    assert_eq!(r3, r.req_text('c'));
    assert_eq!(code_of(&r4), r.req_text('d'));
    assert_eq!(r4, r.req_text('e'));
    let rows = n.contacts();
    assert_eq!(rows.len(), 2);
    let names: Vec<&str> = rows.iter().map(|r| r.1.as_str()).collect();
    assert!(names.contains(&onion_of(&sy[2]).as_str()), "{names:?}");
    assert!(names.contains(&onion_of(&sy[3]).as_str()), "{names:?}");
}

#[test]
fn name_that_is_too_long_is_bad_arg() {
    // no reference record: the store refuses a name over 64 characters (`ValueError` -> BAD_ARG)
    let n = Node::restored();
    let sy = synths();
    let tok = n.prepare_token(&sy[0].card);
    let rep = n.confirm(&tok, &"x".repeat(65));
    assert_eq!(rep, BAD_ARG);
    assert!(n.contacts().is_empty());
    let tok = n.prepare_token(&sy[0].card);
    assert_eq!(code_of(&n.confirm(&tok, &"x".repeat(64))), "ok");
}

#[test]
fn queue_limit_and_expiry_of_the_queue() {
    let n = Node::restored();
    let sy = synths();
    let mut fills = Vec::new();
    for _ in 0..CARD_IMPORT_MAX {
        fills.push(code_of(&n.prepare(&sy[4].card)));
    }
    let rep = n.prepare(&sy[4].card);
    let r = record("card_037");
    assert_eq!(r.req_text('a'), "prepare_queue_full");
    assert_eq!(code_of(&rep), r.req_text('b'));
    assert_eq!(rep, r.req_text('c'));
    fills.sort();
    fills.dedup();
    assert_eq!(fills.join(","), r.req_text('d'));
    assert_eq!(CARD_IMPORT_MAX as u64, r.num('e'));
    assert_eq!(n.state.card_imports_pending(), 8);

    n.advance(TOKEN_TTL_MS);
    let rep = n.prepare(&sy[4].card);
    let r = record("card_038");
    assert_eq!(r.req_text('a'), "prepare_after_expiry_clears_queue");
    assert_eq!(code_of(&rep), r.req_text('b'));
    assert_eq!(
        n.state.card_imports_pending(),
        1,
        "the 8 expired requests are gone"
    );
}

#[test]
fn queue_full_comes_after_the_conflict_checks() {
    // the queue limit is checked after the node-thread checks (as in Python): with 8 requests
    // pending an own card is still OWN_CARD, not QUEUE_FULL
    let n = Node::restored();
    let sy = synths();
    for _ in 0..CARD_IMPORT_MAX {
        n.prepare_token(&sy[4].card);
    }
    assert_eq!(code_of(&n.prepare(&n.own_card())), "OWN_CARD");
    assert_eq!(code_of(&n.prepare(&sy[4].card)), "QUEUE_FULL");
}

#[test]
fn card_imports_unit_behaviour() {
    // the type itself: tokens, TTL and Debug without secrets
    let mut imports = CardImports::new();
    let mut counter = 0u8;
    let mut fill = |b: &mut [u8]| {
        counter += 1;
        b.fill(counter);
    };
    let t = imports
        .add([9u8; 32], "x.onion".to_owned(), 100, Some(100), &mut fill)
        .expect("added");
    assert_eq!(t, "01".repeat(16));
    assert_eq!(format!("{imports:?}"), "CardImports(pending=1)");
    assert_eq!(format!("{imports}"), "CardImports(pending=1)");
    assert!(!format!("{imports:?}").contains(&t));
    let item = imports
        .take(&t, Some(100 + TOKEN_TTL_MS - 1))
        .expect("not expired");
    assert_eq!(item.created, 100);
    assert_eq!(imports.len(), 0);
    assert_eq!(format!("{item:?}"), "CardImport(..)");
    let t = imports
        .add([9u8; 32], "x.onion".to_owned(), 100, Some(100), &mut fill)
        .expect("added");
    assert_eq!(
        imports
            .take(&t, Some(100 + TOKEN_TTL_MS))
            .expect_err("expired")
            .code,
        "TOKEN_EXPIRED"
    );
    assert_eq!(imports.take(&t, Some(1)).expect_err("gone").code, "BAD_ARG");
    // an unavailable clock: nothing expires
    let t = imports
        .add([9u8; 32], "x.onion".to_owned(), 0, None, &mut fill)
        .expect("added");
    assert!(imports.take(&t, None).is_ok());
}

// ---- no reference: a store without node seeds (opened through the node layer) ----

fn seedless_node() -> Node {
    let n = Node::new();
    create_seedless_store(&n.path, PASSWORD);
    let rng: myrtana_core::node::SharedRandom = Arc::new(Mutex::new(test_rng(77)));
    n.state
        .node()
        .open(
            &n.path,
            Zeroizing::new(PASSWORD.to_owned()),
            Arc::new(FastStores),
            rng,
        )
        .expect("open the store without seeds through the node layer");
    n
}

#[test]
fn own_card_and_prepare_without_node_seeds() {
    let n = seedless_node();
    assert!(n.is_open());
    assert_eq!(
        n.call("own_card", &[]),
        r#"{"ok":false,"code":"NODE_NEEDS_MNEMONIC"}"#
    );
    assert_eq!(
        n.prepare(&synths()[0].card),
        r#"{"ok":false,"code":"NODE_NEEDS_MNEMONIC"}"#
    );
    assert_eq!(n.state.card_imports_pending(), 0);
}
