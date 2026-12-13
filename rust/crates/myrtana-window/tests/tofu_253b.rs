//! Task 253b: the TOFU request dialog of the window: the replies of `tofu_pending` /
//! `tofu_answer`, the texts (R51) and the "shown once" rule.

use myrtana_ipc::{Json, Map};
use myrtana_window::{
    TOFU_ACCEPT_BUTTON, TOFU_REJECT_BUTTON, TOFU_TITLE, TofuDialog, TofuRequest, parse_tofu_answer,
    parse_tofu_pending,
};

const ID: &str = "0123456789abcdef0123456789abcdef";
const ID2: &str = "fedcba9876543210fedcba9876543210";
const SN: &str = "11111 22222 33333 44444 55555 66666";

fn map(pairs: Vec<(&str, Json)>) -> Map {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k, v);
    }
    m
}

fn pending(id: &str) -> Map {
    let req = map(vec![
        ("id", Json::from(id)),
        ("safety_number", Json::from(SN)),
        ("fingerprint", Json::from("a1b2c3d4")),
    ]);
    map(vec![("request", Json::Obj(req))])
}

fn request(id: &str) -> TofuRequest {
    match parse_tofu_pending(&pending(id)) {
        Ok(Some(r)) => r,
        _ => panic!("the reply is valid"),
    }
}

#[test]
fn texts_by_owner_decision() {
    // R51: English by the owner's decision; the title is `ui_chat.REQUESTS_TITLE`.
    assert_eq!(TOFU_TITLE, "Contact requests");
    assert_eq!(TOFU_ACCEPT_BUTTON, "Accept");
    assert_eq!(TOFU_REJECT_BUTTON, "Reject");
}

#[test]
fn pending_with_safety_number() {
    let r = request(ID);
    assert_eq!(r.id, ID);
    assert_eq!(r.safety_number, SN);
    assert_eq!(r.fingerprint, "a1b2c3d4");
}

#[test]
fn pending_null_and_bad() {
    assert!(matches!(
        parse_tofu_pending(&map(vec![("request", Json::Null)])),
        Ok(None)
    ));
    // id not 32 hex, request not an object, safety number not a string.
    assert!(parse_tofu_pending(&pending("xyz")).is_err());
    assert!(parse_tofu_pending(&map(vec![("request", Json::from("x"))])).is_err());
    let bad = map(vec![
        ("id", Json::from(ID)),
        ("safety_number", Json::Int(1)),
        ("fingerprint", Json::from("a1")),
    ]);
    assert!(parse_tofu_pending(&map(vec![("request", Json::Obj(bad))])).is_err());
}

#[test]
fn answer_true_false_and_bad() {
    assert_eq!(
        parse_tofu_answer(&map(vec![("accepted", Json::Bool(true))])),
        Ok(true)
    );
    assert_eq!(
        parse_tofu_answer(&map(vec![("accepted", Json::Bool(false))])),
        Ok(false)
    );
    assert!(parse_tofu_answer(&Map::new()).is_err());
    assert!(parse_tofu_answer(&map(vec![("accepted", Json::Null)])).is_err());
}

#[test]
fn dialog_shows_a_request_once() {
    let mut d = TofuDialog::default();
    assert!(!d.offer(None));
    assert!(d.current().is_none());
    assert!(d.offer(Some(request(ID))));
    assert_eq!(d.current().map(|r| r.safety_number.as_str()), Some(SN));
    // The same request polled again while shown: nothing.
    assert!(!d.offer(Some(request(ID))));
    // Another request while one is shown: nothing.
    assert!(!d.offer(Some(request(ID2))));
    assert_eq!(d.current().map(|r| r.id.as_str()), Some(ID));
    // Answered: the arguments of `tofu_answer`, then no second answer.
    assert_eq!(d.answer(true), Some((ID.to_owned(), true)));
    assert!(d.busy());
    assert_eq!(d.answer(false), None);
    d.finish(true);
    assert!(d.current().is_none());
    assert!(!d.busy());
    // The same id after the answer: not shown twice; a new id is shown.
    assert!(!d.offer(Some(request(ID))));
    assert!(d.offer(Some(request(ID2))));
    assert_eq!(d.answer(false), Some((ID2.to_owned(), false)));
}

#[test]
fn dialog_answer_not_delivered_or_node_closed() {
    let mut d = TofuDialog::default();
    assert_eq!(d.answer(true), None);
    assert!(d.offer(Some(request(ID))));
    assert!(d.answer(false).is_some());
    // The reply was not parsed: the request, if still pending, is shown again later.
    d.finish(false);
    assert!(d.current().is_none());
    assert!(d.offer(Some(request(ID))));
    // The node is closed: nothing shown, nothing remembered.
    d.clear();
    assert!(d.current().is_none());
    assert!(d.offer(Some(request(ID))));
}
