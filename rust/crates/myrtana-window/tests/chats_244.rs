use std::collections::HashMap;

use myrtana_ipc::{ClientError, CoreError, Json, Map};
use myrtana_window::{
    ChatReplyError, ERR_NO_CONTACT, ERR_SEND_BAD_REPLY, ERR_TEXT_EMPTY, TEXT_UNAVAILABLE,
    format_ts, last_time, layout_items, parse_contact_rows, parse_message_text, parse_messages,
    parse_queue_counts, parse_send_reply, prepare_send_text, short_ik,
};

const IK1: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
const IK2: &str = "bb00000000000000000000000000000000000000000000000000000000000002";
const M1: &str = "11111111111111111111111111111111";
const M2: &str = "22222222222222222222222222222222";

fn obj(pairs: Vec<(&str, Json)>) -> Json {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k, v);
    }
    Json::Obj(m)
}

fn reply(key: &str, items: Vec<Json>) -> Map {
    let mut m = Map::new();
    m.insert(key, Json::Arr(items));
    m
}

fn contact(ik: &str, name: &str) -> Json {
    obj(vec![
        ("ik", Json::from(ik)),
        ("name", Json::from(name)),
        ("added_at_ms", Json::Int(5)),
    ])
}

fn message(id: &str, dir: &str, status: &str, ts: i64) -> Json {
    obj(vec![
        ("msg_id", Json::from(id)),
        ("direction", Json::from(dir)),
        ("status", Json::from(status)),
        ("ts_ms", Json::Int(ts)),
    ])
}

#[test]
fn empty_contacts_is_empty() {
    assert_eq!(parse_contact_rows(&reply("contacts", vec![])), Ok(vec![]));
}

#[test]
fn contacts_rows_and_labels() {
    let r = reply("contacts", vec![contact(IK1, " Anna "), contact(IK2, "  ")]);
    let rows = parse_contact_rows(&r).unwrap();
    assert_eq!(rows[0].ik, IK1);
    assert_eq!(rows[0].label, "Anna");
    assert_eq!(rows[1].label, short_ik(IK2));
    assert_eq!(
        rows[1].label,
        format!("{}\u{2026}{}", &IK2[..8], &IK2[56..])
    );
}

#[test]
fn bad_contacts_reply() {
    assert_eq!(parse_contact_rows(&Map::new()), Err(ChatReplyError));
    let dup = reply("contacts", vec![contact(IK1, "a"), contact(IK1, "b")]);
    assert_eq!(parse_contact_rows(&dup), Err(ChatReplyError));
    let short = reply("contacts", vec![contact("abcd", "a")]);
    assert_eq!(parse_contact_rows(&short), Err(ChatReplyError));
}

#[test]
fn messages_reply_to_rows_and_items() {
    let r = reply(
        "messages",
        vec![
            message(M2, "IN", "RECEIVED", 2_000),
            message(M1, "OUT", "DELIVERED", 1_000),
        ],
    );
    let rows = parse_messages(&r).unwrap();
    assert_eq!(rows.len(), 2);
    assert!(!rows[0].own && rows[1].own);
    let mut texts = HashMap::new();
    texts.insert(M1.to_owned(), "hi".to_owned());
    let items = layout_items(&rows, &texts, 0);
    // Oldest first.
    assert_eq!(items[0].msg_id, M1);
    assert_eq!(items[0].text, "hi");
    assert_eq!(items[0].meta, "01.01.1970 00:00 \u{b7} Delivered");
    // An incoming message has no status; a missing text is marked.
    assert_eq!(items[1].text, TEXT_UNAVAILABLE);
    assert!(!items[1].has_text);
    assert_eq!(items[1].meta, "01.01.1970 00:00");
}

#[test]
fn bad_messages_reply() {
    assert_eq!(parse_messages(&Map::new()), Err(ChatReplyError));
    let wrong = reply("messages", vec![message(M1, "IN", "SENT", 1)]);
    assert_eq!(parse_messages(&wrong), Err(ChatReplyError));
    let neg = reply("messages", vec![message(M1, "OUT", "SENT", -1)]);
    assert_eq!(parse_messages(&neg), Err(ChatReplyError));
    let id = reply("messages", vec![message("zz", "OUT", "SENT", 1)]);
    assert_eq!(parse_messages(&id), Err(ChatReplyError));
}

#[test]
fn empty_messages_give_empty_last_time() {
    let rows = parse_messages(&reply("messages", vec![])).unwrap();
    assert!(rows.is_empty());
    assert_eq!(last_time(&rows, 0), "");
    assert!(layout_items(&rows, &HashMap::new(), 0).is_empty());
}

#[test]
fn message_get_reply() {
    let mut m = Map::new();
    m.insert("text", Json::from("abc"));
    assert_eq!(parse_message_text(&m), Some("abc".to_owned()));
    assert_eq!(parse_message_text(&Map::new()), None);
}

#[test]
fn queue_counts_reply() {
    let mut counts = Map::new();
    counts.insert("WAITING_KEYS", Json::Int(2));
    counts.insert("EXPIRED", Json::Int(0));
    let mut m = Map::new();
    m.insert("counts", Json::Obj(counts));
    assert_eq!(parse_queue_counts(&m), Some((2, 0)));
    assert_eq!(parse_queue_counts(&Map::new()), None);
}

#[test]
fn empty_send_is_refused() {
    assert_eq!(prepare_send_text(""), Err(ERR_TEXT_EMPTY.to_owned()));
    assert_eq!(prepare_send_text(" \n\t "), Err(ERR_TEXT_EMPTY.to_owned()));
    assert_eq!(prepare_send_text("hi \n"), Ok("hi".to_owned()));
    assert_eq!(ERR_TEXT_EMPTY, "Enter the message text.");
    assert_eq!(ERR_NO_CONTACT, "No contact selected.");
}

#[test]
fn too_long_send_is_refused() {
    let t = "a".repeat(4097);
    assert_eq!(
        prepare_send_text(&t),
        Err("The message is longer than 4096 UTF-8 bytes (now 4097).".to_owned())
    );
}

#[test]
fn send_reply_texts() {
    let mut ok = Map::new();
    ok.insert("status", Json::from("SENT"));
    ok.insert("text", Json::from("x"));
    ok.insert("msg_id", Json::from(M1));
    assert_eq!(parse_send_reply(&Ok(ok), 3), Ok("Sent.".to_owned()));
    let mut bad = Map::new();
    bad.insert("status", Json::from("NOPE"));
    bad.insert("msg_id", Json::from(M1));
    assert_eq!(
        parse_send_reply(&Ok(bad), 3),
        Err(ERR_SEND_BAD_REPLY.to_owned())
    );
    let e = Err(ClientError::Core(CoreError::new("NOT_IN_CONTACTS")));
    assert_eq!(
        parse_send_reply(&e, 3),
        Err("The contact is not in the address book. Add it using its card.".to_owned())
    );
    let e = Err(ClientError::Core(CoreError::new("BAD_ARG")));
    assert!(
        parse_send_reply(&e, 4000)
            .unwrap_err()
            .starts_with("The core accepts messages up to 3556")
    );
    assert_eq!(
        parse_send_reply(&e, 10),
        Err("Invalid request data.".to_owned())
    );
}

#[test]
fn time_format() {
    assert_eq!(format_ts(0, 0), "01.01.1970 00:00");
    // 2026-12-10 13:05:59 UTC.
    assert_eq!(format_ts(1_796_907_959_000, 0), "10.12.2026 13:05");
    assert_eq!(format_ts(1_796_907_959_000, 180), "10.12.2026 16:05");
    assert_eq!(format_ts(-1, 0), "\u{2014}");
}
