//! Task 244, step 1: the message commands in the dispatcher ([`messages_handlers`]).
//!
//! The reference is Python's `handlers()` (`crypto/v2/core_entry.py:2393-2445`): `queue_state`
//! (`:2404`), `queue` (`:2408`), `send` (`:2409`) have no `_window_only`; `delivery` (`:2424`),
//! `messages_list` (`:2440`), `message_get` (`:2441`) are only for the window (`FORBIDDEN_ROLE`
//! before the arguments). The argument checks come in the Python order (`_send`: open, then the
//! contact, then the text; the others: the arguments, then open).
//!
//! Synthetic data only; the fake Tor and `FastStores` of `support_238`; the temporary profiles
//! are under `std::env::temp_dir()`. No reply with a message text is printed.
mod support_238;

use std::sync::Arc;

use myrtana_core::commands::{
    CONTACTS_FILE_COMMANDS, MESSAGES_OPEN_COMMANDS, MESSAGES_WINDOW_ONLY_COMMANDS, OPEN_COMMANDS,
    TEXT_DELIVERY_EXPIRED, TEXT_WAIT_BUNDLE, WINDOW_ONLY_COMMANDS, contacts_file_handlers,
    emergency_handlers, handlers, messages_handlers,
};
use myrtana_ipc::{Json, Peer};
use support_238::{Node, code_of, obj, peer_of_label, s};

const FORBIDDEN: &str = r#"{"ok":false,"code":"FORBIDDEN_ROLE"}"#;
const NON_WINDOW: [&str; 5] = ["none", "core", "other", "empty", "bare"];

/// A synthetic contact IK (64 hex) that is in no address book.
fn contact() -> Json {
    s(&"ab".repeat(32))
}

/// A synthetic msg_id (32 hex).
fn msg_id() -> Json {
    s(&"cd".repeat(16))
}

fn plausible_args(cmd: &str) -> Vec<(&'static str, Json)> {
    match cmd {
        "delivery" | "queue" | "messages_list" => vec![("contact", contact())],
        "message_get" => vec![("contact", contact()), ("msg_id", msg_id())],
        "send" => vec![("contact", contact()), ("text", s("x"))],
        "queue_state" => vec![("status", s("WAITING_KEYS"))],
        other => panic!("no arguments for {other}"),
    }
}

fn peers() -> Vec<(&'static str, Option<Peer>)> {
    NON_WINDOW.iter().map(|l| (*l, peer_of_label(l))).collect()
}

// ------------------------------------------------------------------ the table

#[test]
fn the_messages_table_has_exactly_the_six_commands_and_no_other_table_has_them() {
    let n = Node::new();
    let mut got: Vec<String> = messages_handlers(Arc::clone(&n.state))
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    got.sort_unstable();
    let mut expected: Vec<&str> = Vec::new();
    expected.extend(MESSAGES_OPEN_COMMANDS);
    expected.extend(MESSAGES_WINDOW_ONLY_COMMANDS);
    expected.sort_unstable();
    assert_eq!(got, expected);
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
    for name in &got {
        assert!(!others.contains(name), "{name} is in two tables");
        assert!(!OPEN_COMMANDS.contains(&name.as_str()));
        assert!(!WINDOW_ONLY_COMMANDS.contains(&name.as_str()));
        assert!(!CONTACTS_FILE_COMMANDS.contains(&name.as_str()));
    }
    // Not ported in this step (not needed by the window): never registered.
    for cmd in [
        "ping",
        "texts",
        "safety_number",
        "hard_reset_check",
        "pending_hard_reset",
    ] {
        assert_eq!(
            code_of(&n.call(cmd, &[])),
            "UNKNOWN_CMD",
            "{cmd} is not registered"
        );
    }
}

// ------------------------------------------------------------------ (1) the roles

#[test]
fn window_only_message_commands_refuse_every_non_window_peer_before_the_arguments() {
    let n = Node::restored();
    for cmd in MESSAGES_WINDOW_ONLY_COMMANDS {
        let arg_sets = [
            plausible_args(cmd),
            vec![],
            vec![("zz", Json::Int(1))],
            vec![("peer", s("window"))],
        ];
        for (label, peer) in peers() {
            for args in &arg_sets {
                let rep = n.call_as(peer.as_ref(), cmd, args);
                assert_eq!(rep, FORBIDDEN, "{cmd} as {label} with {} args", args.len());
            }
        }
        // The window passes the gate: an unknown argument is the command's own BAD_ARG.
        assert_eq!(code_of(&n.call(cmd, &[("zz", Json::Int(1))])), "BAD_ARG");
    }
    assert!(n.is_open());
}

#[test]
fn open_message_commands_answer_a_non_window_peer_with_their_own_code() {
    let n = Node::new();
    for (label, peer) in peers() {
        let p = peer.as_ref();
        let rep = n.call_as(p, "send", &plausible_args("send"));
        assert_eq!(code_of(&rep), "NODE_NOT_OPEN", "send as {label}");
        let rep = n.call_as(p, "queue", &plausible_args("queue"));
        assert_eq!(code_of(&rep), "NODE_NOT_OPEN", "queue as {label}");
        let rep = n.call_as(p, "queue_state", &plausible_args("queue_state"));
        assert_eq!(code_of(&rep), "ok", "queue_state as {label}");
    }
    assert!(!n.file_exists(), "nothing was created");
}

// ------------------------------------------------------------------ (2) the empty state

#[test]
fn every_message_command_on_a_closed_node_from_the_window() {
    let n = Node::new();
    for cmd in ["send", "queue", "delivery", "messages_list", "message_get"] {
        let rep = n.call(cmd, &plausible_args(cmd));
        assert_eq!(rep, r#"{"ok":false,"code":"NODE_NOT_OPEN"}"#, "{cmd}");
    }
    assert_eq!(
        obj(&n.call("queue_state", &[("status", s("WAITING_KEYS"))]))
            .get("text")
            .and_then(Json::as_str),
        Some(TEXT_WAIT_BUNDLE)
    );
    assert_eq!(
        obj(&n.call("queue_state", &[("status", s("EXPIRED"))]))
            .get("text")
            .and_then(Json::as_str),
        Some(TEXT_DELIVERY_EXPIRED)
    );
    assert!(!n.file_exists(), "nothing was created");
}

#[test]
fn argument_checks_come_in_the_python_order_on_a_closed_node() {
    let n = Node::new();
    // The arguments are checked before the node (`_ik`, `_msg_id_arg`, limit, before_ts).
    let bad: [(&str, Vec<(&str, Json)>); 13] = [
        ("delivery", vec![("contact", s("ab"))]),
        ("delivery", vec![]),
        ("queue", vec![("contact", Json::Int(1))]),
        ("messages_list", vec![]),
        ("messages_list", vec![("contact", s(&"zz".repeat(32)))]),
        (
            "messages_list",
            vec![("contact", contact()), ("limit", Json::Int(0))],
        ),
        (
            "messages_list",
            vec![("contact", contact()), ("limit", Json::Int(101))],
        ),
        (
            "messages_list",
            vec![("contact", contact()), ("limit", Json::Bool(true))],
        ),
        (
            "messages_list",
            vec![("contact", contact()), ("before_ts", Json::Int(-1))],
        ),
        ("message_get", vec![("contact", contact())]),
        (
            "message_get",
            vec![("contact", contact()), ("msg_id", s("cd"))],
        ),
        ("queue_state", vec![("status", s("SENT"))]),
        ("send", vec![("contact", contact()), ("zz", Json::Int(1))]),
    ];
    for (cmd, args) in &bad {
        assert_eq!(code_of(&n.call(cmd, args)), "BAD_ARG", "{cmd} {args:?}");
    }
    // The good forms reach the node check.
    for args in [
        vec![("contact", contact()), ("limit", Json::Int(100))],
        vec![("contact", contact()), ("before_ts", Json::Null)],
        vec![
            ("contact", s(&"AB".repeat(32))),
            ("before_ts", Json::Int(0)),
        ],
    ] {
        assert_eq!(code_of(&n.call("messages_list", &args)), "NODE_NOT_OPEN");
    }
    // `_send` checks the node first: a bad contact or an empty text on a closed node.
    for args in [
        vec![],
        vec![("contact", s("ab")), ("text", s(""))],
        vec![("contact", contact()), ("text", s(""))],
    ] {
        assert_eq!(code_of(&n.call("send", &args)), "NODE_NOT_OPEN");
    }
}

#[test]
fn every_message_command_on_an_open_node_without_messages() {
    let n = Node::restored();
    assert_eq!(
        n.call("queue", &plausible_args("queue")),
        r#"{"ok":true,"counts":{"WAITING_KEYS":0,"EXPIRED":0}}"#
    );
    assert_eq!(
        n.call("delivery", &plausible_args("delivery")),
        r#"{"ok":true,"queued":0,"delivered":0,"decrypted":0}"#
    );
    assert_eq!(
        n.call("messages_list", &plausible_args("messages_list")),
        r#"{"ok":true,"messages":[]}"#
    );
    assert_eq!(
        n.call("message_get", &plausible_args("message_get")),
        r#"{"ok":false,"code":"NOT_FOUND"}"#
    );
    assert!(n.is_open());
}

// ------------------------------------------------------------------ (3) send of an empty text

#[test]
fn send_of_an_empty_or_missing_text_is_bad_arg_and_queues_nothing() {
    let n = Node::restored();
    for args in [
        vec![("contact", contact()), ("text", s(""))],
        vec![("contact", contact())],
        vec![("contact", contact()), ("text", Json::Null)],
        vec![("contact", contact()), ("text", Json::Int(1))],
        vec![("contact", s("ab")), ("text", s("x"))],
        vec![("text", s("x"))],
    ] {
        let rep = n.call("send", &args);
        assert_eq!(rep, r#"{"ok":false,"code":"BAD_ARG"}"#);
    }
    // A text to a contact outside the address book: NOT_IN_CONTACTS, nothing queued.
    assert_eq!(
        code_of(&n.call("send", &plausible_args("send"))),
        "NOT_IN_CONTACTS"
    );
    assert_eq!(
        n.call("queue", &plausible_args("queue")),
        r#"{"ok":true,"counts":{"WAITING_KEYS":0,"EXPIRED":0}}"#
    );
    assert!(n.is_open());
}
