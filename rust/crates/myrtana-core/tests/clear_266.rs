//! Task 266 (R58): `clear_messages` deletes the message history of one contact.
//!
//! No Python counterpart. Checked: after the command the contact has no messages and no rows of
//! the send queue (R59), the queue of another contact stays; the contact
//! stays in the address book; the messages of another contact stay; an unknown contact is
//! `NOT_IN_CONTACTS`, a bad key `BAD_ARG`, a closed node `NODE_NOT_OPEN`; any peer that is not
//! the window gets `FORBIDDEN_ROLE` before the arguments and nothing is deleted.
//!
//! Synthetic data only (the fake Tor and `FastStores` of `support_238`, the temporary profiles
//! under `std::env::temp_dir()`); no message text is printed.
mod support_238;

use std::sync::Arc;

use myrtana_core::commands::{
    CONTACTS_FILE_COMMANDS, HISTORY_WINDOW_ONLY_COMMANDS, MESSAGES_OPEN_COMMANDS,
    MESSAGES_WINDOW_ONLY_COMMANDS, OPEN_COMMANDS, WINDOW_ONLY_COMMANDS, contacts_file_handlers,
    emergency_handlers, handlers, history_handlers, messages_handlers,
};
use myrtana_core::node::NodeStores;
use myrtana_ipc::{Json, Peer};
use myrtana_store::mac::{MessageDirection, MessageStatus};
use myrtana_store::write::with_write_transaction;
use support_238::{Node, code_of, obj, peer_of_label, s, synths};

const FORBIDDEN: &str = r#"{"ok":false,"code":"FORBIDDEN_ROLE"}"#;
const NON_WINDOW: [&str; 5] = ["none", "core", "other", "empty", "bare"];

fn peers() -> Vec<(&'static str, Option<Peer>)> {
    NON_WINDOW.iter().map(|l| (*l, peer_of_label(l))).collect()
}

fn unhex32(h: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).expect("hex");
    }
    out
}

/// A restored node with two contacts ("Alice", "Bob"); returns the node and the two IKs (hex).
fn node_with_two_contacts() -> (Node, String, String) {
    let n = Node::restored();
    let sy = synths();
    let t = n.prepare_token(&sy[0].card);
    assert_eq!(code_of(&n.confirm(&t, "Alice")), "ok");
    let t = n.prepare_token(&sy[1].card);
    assert_eq!(code_of(&n.confirm(&t, "Bob")), "ok");
    let rows = n.contacts();
    assert_eq!(rows.len(), 2);
    let ik_of = |name: &str| {
        rows.iter()
            .find(|r| r.1 == name)
            .map(|r| r.0.clone())
            .expect("contact")
    };
    let (a, b) = (ik_of("Alice"), ik_of("Bob"));
    (n, a, b)
}

/// Writes `count` synthetic messages of the contact straight into the store of the open node
/// (alternately incoming and outgoing); `tag` keeps the msg_ids of the contacts apart.
fn put_messages(n: &Node, ik_hex: &str, count: u8, tag: u8) {
    let ik = unhex32(ik_hex);
    let r = n
        .state
        .node()
        .run(move |s: &mut NodeStores| {
            with_write_transaction(&mut s.write, |tx| {
                for i in 0..count {
                    let mut msg_id = [tag; 16];
                    msg_id[15] = i;
                    let (dir, st) = if i % 2 == 0 {
                        (MessageDirection::In, MessageStatus::Received)
                    } else {
                        (MessageDirection::Out, MessageStatus::Sent)
                    };
                    tx.messages_put(&ik, &msg_id, dir, st, 1_000 + i64::from(i), b"synthetic")?;
                }
                Ok(())
            })
        })
        .expect("node open");
    assert!(r.is_ok(), "messages_put");
}

fn message_count(n: &Node, ik_hex: &str) -> usize {
    let rep = n.call(
        "messages_list",
        &[("contact", s(ik_hex)), ("limit", Json::Int(100))],
    );
    match obj(&rep).get("messages") {
        Some(Json::Arr(a)) => a.len(),
        _ => panic!("messages_list: {}", code_of(&rep)),
    }
}

fn clear(n: &Node, ik_hex: &str) -> String {
    n.call("clear_messages", &[("contact", s(ik_hex))])
}

/// Task 266 (R59): writes `count` synthetic rows of the send queue of the contact straight into
/// the store of the open node; with `expire_first` the first row is made EXPIRED.
fn put_queue(n: &Node, ik_hex: &str, count: u8, tag: u8, expire_first: bool) {
    let ik = unhex32(ik_hex);
    let r = n
        .state
        .node()
        .run(move |s: &mut NodeStores| {
            with_write_transaction(&mut s.write, |tx| {
                for i in 0..count {
                    let mut msg_id = [tag; 16];
                    msg_id[15] = i;
                    tx.send_queue_insert(&ik, &msg_id, 2_000 + i64::from(i), b"synthetic")?;
                }
                if expire_first && count > 0 {
                    let mut msg_id = [tag; 16];
                    msg_id[15] = 0;
                    tx.send_queue_expire(&ik, &msg_id)?;
                }
                Ok(())
            })
        })
        .expect("node open");
    assert!(r.is_ok(), "send_queue_insert");
}

/// The rows of the send queue of the contact, read in a write transaction (the row MACs and the
/// state MAC of the table are checked by `send_queue_list`).
fn queue_rows(n: &Node, ik_hex: &str) -> usize {
    let ik = unhex32(ik_hex);
    let r = n
        .state
        .node()
        .run(move |s: &mut NodeStores| {
            with_write_transaction(&mut s.write, |tx| tx.send_queue_list(&ik, None))
        })
        .expect("node open");
    r.expect("send_queue_list").len()
}

/// The `queue` command: (WAITING_KEYS, EXPIRED).
fn queue_counts(n: &Node, ik_hex: &str) -> (i64, i64) {
    let rep = n.call("queue", &[("contact", s(ik_hex))]);
    let Some(Json::Obj(c)) = obj(&rep).get("counts").cloned() else {
        panic!("queue: {}", code_of(&rep));
    };
    let int = |k: &str| match c.get(k) {
        Some(Json::Int(v)) => *v,
        _ => panic!("queue: {k}"),
    };
    (int("WAITING_KEYS"), int("EXPIRED"))
}

// ------------------------------------------------------------------ the deletion

#[test]
fn clear_deletes_only_the_messages_of_that_contact_and_keeps_the_contact() {
    let (n, a, b) = node_with_two_contacts();
    put_messages(&n, &a, 3, 0xa1);
    put_messages(&n, &b, 2, 0xb2);
    assert_eq!(message_count(&n, &a), 3);
    assert_eq!(message_count(&n, &b), 2);
    let contacts_before = n.contacts();

    assert_eq!(clear(&n, &a), r#"{"ok":true,"deleted":3}"#);

    assert_eq!(message_count(&n, &a), 0, "the contact has no messages");
    assert_eq!(
        message_count(&n, &b),
        2,
        "the other contact keeps its messages"
    );
    assert_eq!(n.contacts(), contacts_before, "the contacts are unchanged");
    // A deleted message is gone for message_get as well.
    let mut first = [0xa1u8; 16];
    first[15] = 0;
    let id: String = first.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        code_of(&n.call("message_get", &[("contact", s(&a)), ("msg_id", s(&id))])),
        "NOT_FOUND"
    );
    // The other contact's text is still readable.
    let mut other = [0xb2u8; 16];
    other[15] = 0;
    let id: String = other.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        code_of(&n.call("message_get", &[("contact", s(&b)), ("msg_id", s(&id))])),
        "ok"
    );
    // A second clear finds nothing; new messages of the contact can be written again.
    assert_eq!(clear(&n, &a), r#"{"ok":true,"deleted":0}"#);
    put_messages(&n, &a, 1, 0xa1);
    assert_eq!(message_count(&n, &a), 1);
    assert!(n.is_open());
}

#[test]
fn clear_of_a_contact_without_messages_is_zero_and_the_contact_stays() {
    let (n, a, b) = node_with_two_contacts();
    put_messages(&n, &b, 2, 0xb2);
    assert_eq!(clear(&n, &a), r#"{"ok":true,"deleted":0}"#);
    assert_eq!(n.contacts().len(), 2);
    assert_eq!(message_count(&n, &b), 2);
}

// ------------------------------------------------------------------ the send queue (R59)

#[test]
fn clear_deletes_the_send_queue_of_that_contact_and_keeps_the_other_queue() {
    let (n, a, b) = node_with_two_contacts();
    put_messages(&n, &a, 2, 0xa1);
    put_messages(&n, &b, 2, 0xb2);
    put_queue(&n, &a, 3, 0xa3, true);
    put_queue(&n, &b, 2, 0xb4, false);
    assert_eq!(queue_counts(&n, &a), (2, 1));
    assert_eq!(queue_counts(&n, &b), (2, 0));
    let contacts_before = n.contacts();

    // The reply counts the deleted messages only (unchanged).
    assert_eq!(clear(&n, &a), r#"{"ok":true,"deleted":2}"#);

    assert_eq!(queue_rows(&n, &a), 0, "the queue of the contact is empty");
    assert_eq!(queue_counts(&n, &a), (0, 0));
    assert_eq!(queue_rows(&n, &b), 2, "the other queue stays");
    assert_eq!(queue_counts(&n, &b), (2, 0));
    assert_eq!(message_count(&n, &b), 2);
    assert_eq!(n.contacts(), contacts_before, "the contacts are unchanged");
    // The table stays consistent: new rows of the contact can be queued again.
    put_queue(&n, &a, 1, 0xa3, false);
    assert_eq!(queue_counts(&n, &a), (1, 0));
    assert!(n.is_open());
}

#[test]
fn clear_with_an_empty_history_still_empties_the_queue() {
    let (n, a, b) = node_with_two_contacts();
    put_queue(&n, &a, 2, 0xa5, false);
    put_queue(&n, &b, 1, 0xb6, false);
    assert_eq!(clear(&n, &a), r#"{"ok":true,"deleted":0}"#);
    assert_eq!(queue_rows(&n, &a), 0);
    assert_eq!(queue_rows(&n, &b), 1);
}

#[test]
fn a_refused_clear_keeps_the_queue() {
    let (n, a, _b) = node_with_two_contacts();
    put_queue(&n, &a, 2, 0xa7, false);
    assert_eq!(
        clear(&n, &"ab".repeat(32)),
        r#"{"ok":false,"code":"NOT_IN_CONTACTS"}"#
    );
    assert_eq!(
        code_of(&n.call("clear_messages", &[("contact", s("ab"))])),
        "BAD_ARG"
    );
    for (_label, peer) in peers() {
        let rep = n.call_as(peer.as_ref(), "clear_messages", &[("contact", s(&a))]);
        assert_eq!(rep, FORBIDDEN);
    }
    assert_eq!(queue_rows(&n, &a), 2, "nothing was deleted");
}

// ------------------------------------------------------------------ the errors

#[test]
fn an_unknown_contact_is_not_in_contacts_and_nothing_is_deleted() {
    let (n, a, b) = node_with_two_contacts();
    put_messages(&n, &a, 2, 0xa1);
    put_messages(&n, &b, 2, 0xb2);
    let unknown = "ab".repeat(32);
    assert_eq!(
        clear(&n, &unknown),
        r#"{"ok":false,"code":"NOT_IN_CONTACTS"}"#
    );
    assert_eq!(message_count(&n, &a), 2);
    assert_eq!(message_count(&n, &b), 2);
}

#[test]
fn a_bad_key_is_bad_arg_and_nothing_is_deleted() {
    let (n, a, _b) = node_with_two_contacts();
    put_messages(&n, &a, 2, 0xa1);
    let bad: [Vec<(&str, Json)>; 8] = [
        vec![],
        vec![("contact", s("ab"))],
        vec![("contact", s(&"zz".repeat(32)))],
        vec![("contact", s(&"ab".repeat(33)))],
        vec![("contact", Json::Int(1))],
        vec![("contact", Json::Null)],
        vec![("contact", s(&a)), ("zz", Json::Int(1))],
        vec![("ik", s(&a))],
    ];
    for args in &bad {
        assert_eq!(
            n.call("clear_messages", args),
            r#"{"ok":false,"code":"BAD_ARG"}"#,
            "{} args",
            args.len()
        );
    }
    assert_eq!(message_count(&n, &a), 2);
    // An upper-case key is the same contact (as `messages_list`).
    assert_eq!(
        clear(&n, &a.to_ascii_uppercase()),
        r#"{"ok":true,"deleted":2}"#
    );
}

#[test]
fn a_closed_node_is_node_not_open_after_the_argument_check() {
    let n = Node::new();
    assert_eq!(
        clear(&n, &"ab".repeat(32)),
        r#"{"ok":false,"code":"NODE_NOT_OPEN"}"#
    );
    assert_eq!(code_of(&clear(&n, "ab")), "BAD_ARG");
    assert!(!n.file_exists(), "nothing was created");
}

// ------------------------------------------------------------------ the role

#[test]
fn clear_messages_refuses_every_non_window_peer_before_the_arguments() {
    let (n, a, _b) = node_with_two_contacts();
    put_messages(&n, &a, 2, 0xa1);
    let arg_sets = [
        vec![("contact", s(&a))],
        vec![],
        vec![("zz", Json::Int(1))],
        vec![("peer", s("window"))],
    ];
    for (label, peer) in peers() {
        for args in &arg_sets {
            let rep = n.call_as(peer.as_ref(), "clear_messages", args);
            assert_eq!(rep, FORBIDDEN, "clear_messages as {label}");
        }
    }
    assert_eq!(message_count(&n, &a), 2, "nothing was deleted");
    // The window passes the gate: an unknown argument is the command's own BAD_ARG.
    assert_eq!(
        code_of(&n.call("clear_messages", &[("zz", Json::Int(1))])),
        "BAD_ARG"
    );
}

#[test]
fn the_history_table_has_exactly_clear_messages_and_no_other_table_has_it() {
    let n = Node::new();
    let got: Vec<String> = history_handlers(Arc::clone(&n.state))
        .into_iter()
        .map(|(x, _)| x)
        .collect();
    assert_eq!(got, HISTORY_WINDOW_ONLY_COMMANDS.to_vec());
    let mut others: Vec<String> = Vec::new();
    others.extend(handlers(Arc::clone(&n.state)).into_iter().map(|(x, _)| x));
    others.extend(
        contacts_file_handlers(Arc::clone(&n.state))
            .into_iter()
            .map(|(x, _)| x),
    );
    others.extend(
        emergency_handlers(Arc::clone(&n.state))
            .into_iter()
            .map(|(x, _)| x),
    );
    others.extend(
        messages_handlers(Arc::clone(&n.state))
            .into_iter()
            .map(|(x, _)| x),
    );
    for name in &got {
        assert!(!others.contains(name), "{name} is in two tables");
        for list in [
            &OPEN_COMMANDS[..],
            &WINDOW_ONLY_COMMANDS[..],
            &CONTACTS_FILE_COMMANDS[..],
            &MESSAGES_OPEN_COMMANDS[..],
            &MESSAGES_WINDOW_ONLY_COMMANDS[..],
        ] {
            assert!(!list.contains(&name.as_str()));
        }
    }
    // Registered in the dispatcher: the window never gets UNKNOWN_CMD.
    assert_ne!(code_of(&n.call("clear_messages", &[])), "UNKNOWN_CMD");
}
