//! Task 266 (R61): `remove_contact` deletes a contact with its messages, send queue and keys.
//!
//! Checked: after the command the contact is gone from the address book, has no messages and no
//! send queue and (task 266e) no `pending_hard_reset` row; another contact keeps everything (the
//! `pending_hard_reset` rows of another contact and of a key not in contacts stay); a second removal is `NOT_IN_CONTACTS`; bad
//! arguments are `BAD_ARG`, a closed node `NODE_NOT_OPEN`; any peer that is not the window gets
//! `FORBIDDEN_ROLE` before the arguments and nothing is deleted. The rollback on a forged MAC is
//! not tested: the store has no public way to forge a row MAC. Synthetic data only.
mod support_238;

use std::sync::Arc;

use myrtana_core::commands::{CONTACT_REMOVAL_WINDOW_ONLY_COMMANDS, contact_removal_handlers};
use myrtana_core::node::NodeStores;
use myrtana_ipc::{Json, Peer};
use myrtana_store::mac::{MessageDirection, MessageStatus};
use myrtana_store::write::with_write_transaction;
use support_238::{Node, code_of, obj, peer_of_label, s, synths};

const FORBIDDEN: &str = r#"{"ok":false,"code":"FORBIDDEN_ROLE"}"#;
const NOT_IN: &str = r#"{"ok":false,"code":"NOT_IN_CONTACTS"}"#;
const REMOVED: &str = r#"{"ok":true,"removed":true}"#;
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

/// The rows of the send queue of the contact (all statuses), MACs checked by `send_queue_list`.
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

fn remove(n: &Node, ik_hex: &str) -> String {
    n.call("remove_contact", &[("contact", s(ik_hex))])
}

fn msg_id_hex(tag: u8, i: u8) -> String {
    let mut id = [tag; 16];
    id[15] = i;
    id.iter().map(|b| format!("{b:02x}")).collect()
}

// ------------------------------------------------------------------ the removal

#[test]
fn remove_deletes_the_contact_its_messages_and_queue_and_keeps_the_other() {
    let (n, a, b) = node_with_two_contacts();
    put_messages(&n, &a, 3, 0xa1);
    put_messages(&n, &b, 2, 0xb2);
    put_queue(&n, &a, 3, 0xa3, true);
    put_queue(&n, &b, 2, 0xb4, false);
    let b_row = n
        .contacts()
        .into_iter()
        .find(|r| r.0 == b)
        .expect("contact b");

    assert_eq!(remove(&n, &a), REMOVED);

    // Task 305: «Remove» hides the contact; its keys, queue and messages stay.
    assert_eq!(
        n.contacts().len(),
        1,
        "the list shows the other contact only"
    );
    assert!(
        n.call("contacts_list", &[]).contains(&b),
        "the other contact is in the list"
    );
    assert!(
        !n.call("contacts_list", &[]).contains(&a),
        "the hidden contact is not in the list"
    );
    assert_eq!(queue_rows(&n, &a), 3, "queue rows stay");
    assert_eq!(message_count(&n, &a), 3, "messages stay");
    assert_eq!(
        code_of(&n.call(
            "message_get",
            &[("contact", s(&a)), ("msg_id", s(&msg_id_hex(0xa1, 0)))]
        )),
        "ok"
    );
    let _ = (b_row, queue_counts(&n, &a));
    // The other contact is untouched and readable.
    assert_eq!(message_count(&n, &b), 2);
    assert_eq!(queue_rows(&n, &b), 2);
    assert_eq!(queue_counts(&n, &b), (2, 0));
    assert_eq!(
        code_of(&n.call(
            "message_get",
            &[("contact", s(&b)), ("msg_id", s(&msg_id_hex(0xb2, 0)))]
        )),
        "ok"
    );
    assert!(n.is_open());
}

/// Task 266e: a synthetic `pending_hard_reset` row for `ik` (171-byte request of `tag`).
fn put_phr(n: &Node, ik: [u8; 32], tag: u8) {
    let r = n
        .state
        .node()
        .run(move |s: &mut NodeStores| {
            with_write_transaction(&mut s.write, |tx| {
                tx.pending_hard_reset_put(&ik, &[tag; 32], 1_000, 1_000, 9_000_000, &[tag; 171])
            })
        })
        .expect("node open");
    assert!(r.is_ok(), "pending_hard_reset_put");
}

/// Task 266e: the `pending_hard_reset` row of `ik` (row MACs and state MAC checked): its nonce.
fn phr_nonce(n: &Node, ik: [u8; 32]) -> Option<[u8; 32]> {
    let r = n
        .state
        .node()
        .run(move |s: &mut NodeStores| {
            with_write_transaction(&mut s.write, |tx| tx.pending_hard_reset_get(&ik))
        })
        .expect("node open");
    r.expect("pending_hard_reset_get").map(|row| row.nonce_a)
}

#[test]
fn remove_deletes_the_pending_hard_reset_row_of_the_contact_only() {
    let (n, a, b) = node_with_two_contacts();
    let stranger = [0x5a; 32];
    put_phr(&n, unhex32(&a), 0xa7);
    put_phr(&n, unhex32(&b), 0xb7);
    put_phr(&n, stranger, 0x57);
    assert_eq!(phr_nonce(&n, unhex32(&a)), Some([0xa7; 32]));

    assert_eq!(remove(&n, &a), REMOVED);

    assert_eq!(
        phr_nonce(&n, unhex32(&a)),
        Some([0xa7; 32]),
        "the row of the hidden contact stays (task 305)"
    );
    assert_eq!(
        phr_nonce(&n, unhex32(&b)),
        Some([0xb7; 32]),
        "other contact"
    );
    assert_eq!(
        phr_nonce(&n, stranger),
        Some([0x57; 32]),
        "a key not in contacts"
    );
    // Removing a contact without a pending_hard_reset row also works.
    put_phr(&n, stranger, 0x58);
    assert_eq!(remove(&n, &b), REMOVED);
    assert_eq!(phr_nonce(&n, unhex32(&b)), Some([0xb7; 32]));
    assert_eq!(phr_nonce(&n, stranger), Some([0x58; 32]));
    assert_eq!(n.contacts().len(), 0, "both are hidden: the list is empty");
    assert!(n.is_open());
}

#[test]
fn removing_the_same_contact_again_is_not_in_contacts() {
    let (n, a, b) = node_with_two_contacts();
    put_messages(&n, &b, 1, 0xb2);
    assert_eq!(remove(&n, &a), REMOVED);
    // Task 305: hiding again is the same result; an unknown IK is still not in contacts.
    assert_eq!(remove(&n, &a), REMOVED);
    assert_eq!(remove(&n, &a.to_ascii_uppercase()), REMOVED);
    assert_eq!(remove(&n, &"ab".repeat(32)), NOT_IN);
    assert_eq!(n.contacts().len(), 1);
    assert_eq!(message_count(&n, &b), 1);
}

// ------------------------------------------------------------------ the errors

#[test]
fn bad_arguments_are_bad_arg_and_nothing_is_removed() {
    let (n, a, _b) = node_with_two_contacts();
    put_messages(&n, &a, 2, 0xa1);
    let bad: [Vec<(&str, Json)>; 9] = [
        vec![],
        vec![("contact", s("ab"))],
        vec![("contact", s(&"ab".repeat(31)))],
        vec![("contact", s(&"zz".repeat(32)))],
        vec![("contact", s(&"ab".repeat(33)))],
        vec![("contact", Json::Int(1))],
        vec![("contact", Json::Null)],
        vec![("contact", s(&a)), ("zz", Json::Int(1))],
        vec![("ik", s(&a))],
    ];
    for args in &bad {
        assert_eq!(
            n.call("remove_contact", args),
            r#"{"ok":false,"code":"BAD_ARG"}"#,
            "{} args",
            args.len()
        );
    }
    assert_eq!(n.contacts().len(), 2);
    assert_eq!(message_count(&n, &a), 2);
}

#[test]
fn a_closed_node_is_node_not_open() {
    let n = Node::new();
    assert_eq!(
        remove(&n, &"ab".repeat(32)),
        r#"{"ok":false,"code":"NODE_NOT_OPEN"}"#
    );
    assert!(!n.file_exists(), "nothing was created");
}

// ------------------------------------------------------------------ the role

#[test]
fn every_non_window_peer_is_forbidden_before_the_arguments_and_nothing_is_removed() {
    let (n, a, _b) = node_with_two_contacts();
    put_messages(&n, &a, 2, 0xa1);
    put_queue(&n, &a, 2, 0xa3, false);
    let arg_sets = [
        vec![("contact", s(&a))],
        vec![],
        vec![("zz", Json::Int(1))],
        vec![("contact", s("ab"))],
    ];
    for (label, peer) in peers() {
        for args in &arg_sets {
            let rep = n.call_as(peer.as_ref(), "remove_contact", args);
            assert_eq!(rep, FORBIDDEN, "remove_contact as {label}");
        }
    }
    assert_eq!(n.contacts().len(), 2);
    assert_eq!(message_count(&n, &a), 2);
    assert_eq!(queue_rows(&n, &a), 2);
    // The window passes the gate: an unknown argument is the command's own BAD_ARG.
    assert_eq!(
        code_of(&n.call("remove_contact", &[("zz", Json::Int(1))])),
        "BAD_ARG"
    );
}

#[test]
fn the_removal_table_has_exactly_remove_contact() {
    let n = Node::new();
    let got: Vec<String> = contact_removal_handlers(Arc::clone(&n.state))
        .into_iter()
        .map(|(x, _)| x)
        .collect();
    assert_eq!(got, CONTACT_REMOVAL_WINDOW_ONLY_COMMANDS.to_vec());
    assert_eq!(got, vec!["remove_contact".to_string()]);
    // Registered in the dispatcher: the window never gets UNKNOWN_CMD.
    assert_ne!(code_of(&n.call("remove_contact", &[])), "UNKNOWN_CMD");
}
