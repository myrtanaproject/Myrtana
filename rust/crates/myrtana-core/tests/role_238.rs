//! Task 238, steps 8.1-8.2: the roles of the window commands, checked against the Python
//! reference `py_core_238.json` (kind `role`, 47 records).
//!
//! The reference table says: `restore_node`, `own_card`, `card_import_prepare`,
//! `card_import_confirm`, `contacts_list`, `tofu_pending`, `tofu_answer` are window-only
//! (`FORBIDDEN_ROLE`, checked before the arguments); `open_node`, `create_node`, `close_node` are
//! not role-checked. Cross-platform: the peer without a role and without a SID ("bare") is
//! refused on every platform.
//!
//! Not covered here (see the other files): the network start of `open_node` (the crate supplies
//! no working `TorFactory`, the tests use a fake one), and `tofu_answer` with `accept = true` on a
//! real signed RES_CONTACT (needs a wire packet of a real contact exchange).
mod support_238;

use support_238::{
    Node, PASSWORD, code_of, fixed_mnemonic, obj, peer_of_label, record, records, s, synths,
    total_records, window,
};

use myrtana_core::commands::{OPEN_COMMANDS, WINDOW_ONLY_COMMANDS, handlers};
use myrtana_ipc::Json;

const FORBIDDEN: &str = r#"{"ok":false,"code":"FORBIDDEN_ROLE"}"#;

fn args_of(cmd: &str) -> Vec<(&'static str, Json)> {
    let zeros = "0".repeat(32);
    match cmd {
        "tofu_pending" | "own_card" | "contacts_list" => vec![],
        "tofu_answer" => vec![("id", s(&zeros)), ("accept", Json::Bool(true))],
        "card_import_prepare" => vec![("card", s(&synths()[0].card))],
        "card_import_confirm" => vec![("token", s(&zeros)), ("display_name", s("X"))],
        "restore_node" => vec![
            ("password", s(PASSWORD)),
            ("mnemonic", s(&fixed_mnemonic())),
        ],
        other => panic!("no arguments for {other}"),
    }
}

#[test]
fn reference_file_has_all_records() {
    assert_eq!(total_records(), 161);
    assert_eq!(records("role").len(), 47);
}

#[test]
fn role_table_matches_the_reference() {
    let table: Vec<_> = records("role")
        .into_iter()
        .filter(|r| r.req_text('b') == "table")
        .collect();
    assert_eq!(table.len(), 10);
    let names: Vec<String> = handlers(std::sync::Arc::clone(&Node::new().state))
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    assert_eq!(names.len(), 10, "the table has ten commands");
    for r in table {
        let cmd = r.req_text('a');
        assert!(
            names.contains(&cmd),
            "{}: {cmd} is in the command table",
            r.id
        );
        let window_only = r.flag('c');
        assert_eq!(
            WINDOW_ONLY_COMMANDS.contains(&cmd.as_str()),
            window_only,
            "{}: WINDOW_ONLY_COMMANDS for {cmd}",
            r.id
        );
        assert_eq!(
            OPEN_COMMANDS.contains(&cmd.as_str()),
            !window_only,
            "{}: OPEN_COMMANDS for {cmd}",
            r.id
        );
    }
    assert_eq!(WINDOW_ONLY_COMMANDS.len(), 7);
    assert_eq!(OPEN_COMMANDS.len(), 3);
}

#[test]
fn window_only_commands_refuse_every_other_role() {
    // the node is open: a refusal that came late would show as a different code or a changed state
    let n = Node::restored();
    let recs: Vec<_> = records("role")
        .into_iter()
        .filter(|r| r.req_text('b') != "table" && r.text('d').as_deref() == Some("code,ok"))
        .collect();
    assert_eq!(recs.len(), 35, "7 commands x 5 peers");
    for r in recs {
        let cmd = r.req_text('a');
        let label = r.req_text('b');
        let peer = peer_of_label(&label);
        let rep = n.call_as(peer.as_ref(), &cmd, &args_of(&cmd));
        assert_eq!(rep, r.req_text('c'), "{} ({cmd}, {label})", r.id);
        assert_eq!(rep, FORBIDDEN, "{} ({cmd}, {label})", r.id);
        assert_eq!(
            support_238::sorted_keys(&obj(&rep)),
            "code,ok",
            "{} reply keys",
            r.id
        );
    }
    // nothing happened to the node
    assert!(n.is_open());
    assert_eq!(n.state.card_imports_pending(), 0);
    assert_eq!(n.state.tofu_len(), 0);
    assert!(n.contacts().is_empty());
}

#[test]
fn role_is_checked_before_the_arguments() {
    let n = Node::new();
    for cmd in WINDOW_ONLY_COMMANDS {
        for label in ["core", "other", "empty", "bare", "none"] {
            let peer = peer_of_label(label);
            // no arguments, an unknown extra argument, and a node that is closed
            for args in [vec![], vec![("zz", Json::Int(1))]] {
                let rep = n.call_as(peer.as_ref(), cmd, &args);
                assert_eq!(rep, FORBIDDEN, "{cmd} as {label} with {} args", args.len());
            }
        }
    }
    assert!(!n.is_open());
    assert!(
        !n.file_exists(),
        "restore_node by a foreign role created no store"
    );
}

#[test]
fn window_role_is_not_refused() {
    let n = Node::restored();
    for cmd in ["own_card", "contacts_list", "tofu_pending"] {
        assert_eq!(
            code_of(&n.call_as(Some(&window()), cmd, &[])),
            "ok",
            "{cmd}"
        );
    }
    assert_eq!(
        code_of(&n.call_as(Some(&window()), "tofu_answer", &args_of("tofu_answer"))),
        "BAD_ARG"
    );
}

#[test]
fn open_create_close_have_no_role_check() {
    let table_flags: Vec<(String, bool)> = records("role")
        .into_iter()
        .filter(|r| r.req_text('b') == "table")
        .map(|r| (r.req_text('a'), r.flag('c')))
        .collect();
    for cmd in ["open_node", "create_node", "close_node"] {
        assert!(
            table_flags.contains(&(cmd.to_owned(), false)),
            "{cmd} is open in the reference"
        );
    }
    for label in ["core", "other", "empty", "bare", "none"] {
        let peer = peer_of_label(label);
        let n = Node::new();
        // each answers with the command's own code, never with FORBIDDEN_ROLE
        assert_eq!(
            n.call_as(peer.as_ref(), "close_node", &[]),
            r#"{"ok":false,"code":"NODE_NOT_OPEN"}"#,
            "close_node as {label}"
        );
        assert_eq!(
            n.call_as(peer.as_ref(), "open_node", &[("password", s(PASSWORD))]),
            r#"{"ok":false,"code":"NO_STORE_FILE"}"#,
            "open_node as {label}"
        );
        assert_eq!(
            n.call_as(peer.as_ref(), "create_node", &[("password", s("short"))]),
            r#"{"ok":false,"code":"PASSWORD_POLICY"}"#,
            "create_node as {label}"
        );
    }
}

#[test]
fn open_create_close_work_for_a_foreign_role_end_to_end() {
    // the whole cycle through a "core" peer: not role-checked
    let core = peer_of_label("core");
    let n = Node::new();
    let rep = n.call_as(core.as_ref(), "create_node", &[("password", s(PASSWORD))]);
    assert_eq!(code_of(&rep), "ok", "{rep}");
    assert!(n.is_open());
    assert_eq!(
        n.call_as(core.as_ref(), "close_node", &[]),
        r#"{"ok":true}"#
    );
    assert!(!n.is_open());
    assert_eq!(
        n.call_as(core.as_ref(), "open_node", &[("password", s(PASSWORD))]),
        r#"{"ok":true}"#
    );
    assert!(n.is_open());
    // ...but the same peer cannot read the card of the open node
    assert_eq!(n.call_as(core.as_ref(), "own_card", &[]), FORBIDDEN);
}

#[test]
fn refusal_leaks_no_card_and_peer_key_is_rejected() {
    let n = Node::restored();
    let r = record("role_045");
    assert_eq!(r.req_text('a'), "own_card_refusal_has_no_card");
    assert!(r.flag('b'));
    let rep = n.call_as(peer_of_label("core").as_ref(), "own_card", &[]);
    assert!(obj(&rep).get("card").is_none(), "{rep}");
    assert!(!rep.contains("myrtana:"), "{rep}");

    // role_046: a `peer` key in the request is an extra argument
    let r = record("role_046");
    assert_eq!(r.req_text('a'), "peer_in_request_rejected");
    let rep = n.call("own_card", &[("peer_key", s("x"))]);
    assert_eq!(code_of(&rep), r.req_text('b'));
    assert_eq!(rep, r.req_text('c'));
    let rep = n.call("own_card", &[("peer", s("window"))]);
    assert_eq!(rep, r.req_text('c'));
}

#[test]
fn reference_role_cases_are_all_covered() {
    // every window-only command has five refusal records, in the order of the generator
    for cmd in WINDOW_ONLY_COMMANDS {
        let n = records("role")
            .iter()
            .filter(|r| r.req_text('a') == cmd && r.req_text('b') != "table")
            .count();
        assert_eq!(n, 5, "{cmd}");
    }
}
