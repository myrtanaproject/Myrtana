//! Task 238, step 8.1: the state of the node (`create_node`, `open_node`, `close_node`,
//! `restore_node`) and the window commands on a closed node, checked against the Python
//! reference `py_core_238.json` (kinds `const` and `state`).
//!
//! The store access is `FastStores` (the KEK is SHA-256 of the password, no Argon2id) except in
//! `real_argon2id_cycle`, which runs the working `PasswordStores`. Replies are compared as the
//! exact text the dispatcher sends.
//!
//! Not covered (the reason in each line):
//! - the network of `open_node`: the crate supplies no working `TorFactory` (the product does not
//!   assemble the running node yet); the tests use a fake factory that counts starts and stops
//!   and only prove what `open_node` does with the factory's answer;
//! - the random mnemonic of `create_node` is checked by shape (12 valid words), as the generator
//!   never writes it.
mod support_238;

use std::sync::atomic::Ordering;

use support_238::{
    Node, PASSWORD, WRONG_PASSWORD, code_of, create_seedless_store, fixed_mnemonic, hex, obj,
    record, records, s, sha_hex, sorted_keys, test_rng,
};

use myrtana_core::commands::{
    CODE_NODE_NEEDS_MNEMONIC, MNEMONIC_WARNING, MNEMONIC_WORDS, canonical_mnemonic,
};
use myrtana_ipc::Json;

fn check_state(id: &str, name: &str, reply: &str) {
    let r = record(id);
    assert_eq!(r.req_text('a'), name, "{id}");
    assert_eq!(code_of(reply), r.req_text('b'), "{id}: code");
    if let Some(c) = r.text('c').filter(|c| c.starts_with('{')) {
        assert_eq!(reply, c, "{id}: reply text");
    }
}

#[test]
fn constants_match_the_reference() {
    let c = |id: &str| record(id).req_text('b');
    assert_eq!(MNEMONIC_WORDS.to_string(), c("const_000"));
    assert_eq!(
        myrtana_crypto::password_policy::MIN_CHARS.to_string(),
        c("const_001")
    );
    assert_eq!(myrtana_crypto::password_policy::REJECT_TEXT, c("const_002"));
    assert_eq!(MNEMONIC_WARNING, c("const_003"));
    assert_eq!(myrtana_ipc::DEFAULT_PIPE, c("const_013"));
    assert_eq!(PASSWORD, c("const_015"));
    // const_014: the entropy of the synthetic mnemonic is bytes 1..16
    assert_eq!(
        c("const_014"),
        "bytes 1..16 (hex 0102030405060708090a0b0c0d0e0f10)"
    );
    let entropy = myrtana_crypto::bip39::mnemonic_to_entropy(&fixed_mnemonic()).expect("entropy");
    assert_eq!(hex(&entropy), "0102030405060708090a0b0c0d0e0f10");
}

#[test]
fn password_policy_text_is_verbatim() {
    let err = myrtana_crypto::password_policy::check_password("short").expect_err("too short");
    assert_eq!(err.to_string(), record("const_002").req_text('b'));
    // 11 characters are refused, 12 are accepted (counted by characters, after NFC)
    assert!(myrtana_crypto::password_policy::check_password(&"a".repeat(11)).is_err());
    assert!(myrtana_crypto::password_policy::check_password(&"a".repeat(12)).is_ok());
    let n = Node::new();
    let rep = n.call("create_node", &[("password", s(&"a".repeat(11)))]);
    assert_eq!(rep, r#"{"ok":false,"code":"PASSWORD_POLICY"}"#);
    assert!(!n.file_exists());
    let rep = n.call("create_node", &[("password", s(&"я".repeat(12)))]);
    assert_eq!(
        code_of(&rep),
        "ok",
        "12 non-ASCII characters are enough: {rep}"
    );
}

#[test]
fn create_refusals_before_anything_is_written() {
    let n = Node::new();
    let rep = n.call("create_node", &[("password", s("short"))]);
    check_state("state_000", "create_short_password", &rep);
    let r = record("state_000");
    assert_eq!(n.is_open(), r.flag('d'));
    assert_eq!(n.file_exists(), r.flag('e'));
    let rep = n.call("create_node", &[("password", Json::Int(5))]);
    check_state("state_001", "create_password_not_str", &rep);
    assert!(!n.file_exists());
    assert_eq!(n.tor.starts.load(Ordering::SeqCst), 0);
}

#[test]
fn create_open_close_cycle_follows_the_reference() {
    let n = Node::new();
    let rep = n.call("create_node", &[("password", s(PASSWORD))]);
    let r = record("state_002");
    assert_eq!(r.req_text('a'), "create_ok");
    assert_eq!(code_of(&rep), r.req_text('b'));
    let m = obj(&rep);
    assert_eq!(sorted_keys(&m), r.req_text('c'));
    let mnemonic = m.get("mnemonic").and_then(Json::as_str).expect("mnemonic");
    assert_eq!(mnemonic.split(' ').count() as u64, r.num('d'));
    assert_eq!(
        m.get("warning").and_then(Json::as_str) == Some(MNEMONIC_WARNING),
        r.flag('e')
    );
    assert_eq!(n.is_open(), r.flag('f'));
    assert_eq!(n.file_exists(), r.flag('g'));
    // the mnemonic is a valid BIP-39 phrase of 12 words (checksum included)
    myrtana_crypto::bip39::mnemonic_to_entropy(mnemonic).expect("a valid BIP-39 mnemonic");
    assert_eq!(n.tor.starts.load(Ordering::SeqCst), 1);
    assert!(n.state.tor_running());

    // the card of the new node comes from the same mnemonic that the reply returned
    let words = mnemonic.to_owned();
    let card = n.own_card();

    let rep = n.call("create_node", &[("password", s(PASSWORD))]);
    check_state("state_003", "create_while_open", &rep);
    let rep = n.call("open_node", &[("password", s(PASSWORD))]);
    check_state("state_004", "open_while_open", &rep);
    assert_eq!(
        n.tor.starts.load(Ordering::SeqCst),
        1,
        "no second network start"
    );

    let rep = n.call("close_node", &[]);
    check_state("state_005", "close_open_node", &rep);
    assert_eq!(n.is_open(), record("state_005").flag('d'));
    assert_eq!(
        n.tor.stops.load(Ordering::SeqCst),
        1,
        "close_node stops the network"
    );
    assert!(!n.state.tor_running());
    let rep = n.call("close_node", &[]);
    check_state("state_006", "close_closed_node", &rep);
    assert_eq!(n.tor.stops.load(Ordering::SeqCst), 1);

    let rep = n.call("create_node", &[("password", s(PASSWORD))]);
    check_state("state_007", "create_store_exists", &rep);
    assert_eq!(n.is_open(), record("state_007").flag('d'));

    let rep = n.call("open_node", &[("password", s(WRONG_PASSWORD))]);
    check_state("state_008", "open_wrong_password", &rep);
    assert_eq!(n.is_open(), record("state_008").flag('d'));
    assert_eq!(
        n.tor.starts.load(Ordering::SeqCst),
        1,
        "no network on a wrong password"
    );

    let rep = n.call("open_node", &[("password", s(PASSWORD))]);
    check_state("state_009", "open_correct_password", &rep);
    assert_eq!(n.is_open(), record("state_009").flag('d'));
    assert_eq!(
        n.own_card(),
        card,
        "the reopened node has the same identity"
    );
    let rep = n.call("close_node", &[]);
    check_state("state_010", "close_after_open", &rep);
    assert_eq!(n.is_open(), record("state_010").flag('d'));

    // the mnemonic that create_node returned restores the same identity (own card)
    let m2 = Node::new();
    let rep = m2.call(
        "restore_node",
        &[("password", s(PASSWORD)), ("mnemonic", s(&words))],
    );
    assert_eq!(rep, r#"{"ok":true}"#);
    assert_eq!(m2.own_card(), card);
}

#[test]
fn open_and_close_argument_errors() {
    let n = Node::new();
    n.restore_fixed();
    n.call("close_node", &[]);
    let rep = n.call("open_node", &[("password", Json::Int(5))]);
    check_state("state_011", "open_password_not_str", &rep);
    assert_eq!(n.is_open(), record("state_011").flag('d'));
    let rep = n.call("open_node", &[]);
    check_state("state_012", "open_missing_password", &rep);
    let rep = n.call(
        "open_node",
        &[("password", s(PASSWORD)), ("extra", Json::Int(1))],
    );
    check_state("state_013", "open_extra_arg", &rep);
    let rep = n.call("close_node", &[("extra", Json::Int(1))]);
    check_state("state_014", "close_extra_arg", &rep);
    assert!(!n.is_open());
    assert_eq!(
        n.tor.starts.load(Ordering::SeqCst),
        1,
        "only the restore started the network"
    );
}

#[test]
fn open_without_a_store_file() {
    let n = Node::new();
    let rep = n.call("open_node", &[("password", s(PASSWORD))]);
    check_state("state_015", "open_no_store_file", &rep);
    assert_eq!(n.is_open(), record("state_015").flag('d'));
    assert!(!n.file_exists(), "open_node never creates the file");
}

#[test]
fn restore_with_a_network_that_refuses() {
    let n = Node::tor_fails();
    for _ in 0..2 {
        let rep = n.call(
            "restore_node",
            &[
                ("password", s(PASSWORD)),
                ("mnemonic", s(&fixed_mnemonic())),
            ],
        );
        check_state("state_016", "restore_tor_start_failed", &rep);
        let r = record("state_016");
        assert_eq!(n.is_open(), r.flag('d'));
        assert_eq!(
            n.file_exists(),
            r.flag('e'),
            "the files created by the command are removed"
        );
    }
    assert_eq!(n.tor.starts.load(Ordering::SeqCst), 2);
    assert!(!n.state.tor_running());
}

#[test]
fn open_with_a_network_that_refuses_closes_the_node() {
    // create the store with a good network, then open it with a state whose network refuses
    let first = Node::restored();
    first.call("close_node", &[]);
    let n = support_238::Node::sibling(&first, true);
    let rep = n.call("open_node", &[("password", s(PASSWORD))]);
    assert_eq!(rep, r#"{"ok":false,"code":"TOR_START_FAILED"}"#);
    assert!(
        !n.is_open(),
        "every refusal after the opening closes the node"
    );
    assert!(
        first.file_exists(),
        "the store is not removed by a failed open"
    );
    // and a working state can still open it
    let rep = first.call("open_node", &[("password", s(PASSWORD))]);
    assert_eq!(rep, r#"{"ok":true}"#);
}

fn bad_checksum_mnemonic() -> String {
    let words_s = fixed_mnemonic();
    let words: Vec<&str> = words_s.split(' ').collect();
    let list = myrtana_crypto::bip39::load_wordlist().expect("word list");
    for w in list {
        if *w == words[11] {
            continue;
        }
        let cand = format!("{} {w}", words[..11].join(" "));
        if myrtana_crypto::bip39::mnemonic_to_entropy(&cand).is_err() {
            return cand;
        }
    }
    panic!("no word breaks the checksum");
}

#[test]
fn restore_refuses_bad_mnemonics() {
    let fixed = fixed_mnemonic();
    let words: Vec<&str> = fixed.split(' ').collect();
    let cases: Vec<(&str, &str, String)> = vec![
        ("state_017", "restore_bad_checksum", bad_checksum_mnemonic()),
        ("state_018", "restore_words_11", words[..11].join(" ")),
        (
            "state_019",
            "restore_words_13",
            format!("{fixed} {}", words[0]),
        ),
        ("state_020", "restore_empty", String::new()),
        ("state_021", "restore_spaces_only", "   \t ".to_owned()),
        (
            "state_022",
            "restore_unknown_word",
            format!("{} zzzzzz", words[..11].join(" ")),
        ),
        (
            "state_023",
            "restore_non_latin_word",
            format!(
                "{} \u{441}\u{43b}\u{43e}\u{432}\u{43e}",
                words[..11].join(" ")
            ),
        ),
    ];
    for (id, name, mnemonic) in cases {
        let n = Node::new();
        let rep = n.call(
            "restore_node",
            &[("password", s(PASSWORD)), ("mnemonic", s(&mnemonic))],
        );
        check_state(id, name, &rep);
        let r = record(id);
        assert_eq!(n.is_open(), r.flag('d'), "{id}");
        assert_eq!(n.file_exists(), r.flag('e'), "{id}");
        assert_eq!(n.tor.starts.load(Ordering::SeqCst), 0, "{id}: no network");
        // the same text is refused by the canonical form itself, with the same code
        assert_eq!(
            canonical_mnemonic(&mnemonic).expect_err("refused").code,
            "BAD_MNEMONIC",
            "{id}"
        );
    }
}

#[test]
fn restore_argument_errors_and_policy() {
    let n = Node::new();
    let fixed = fixed_mnemonic();
    let rep = n.call(
        "restore_node",
        &[("password", s(PASSWORD)), ("mnemonic", Json::Int(123))],
    );
    check_state("state_024", "restore_mnemonic_not_str", &rep);
    let rep = n.call(
        "restore_node",
        &[("password", Json::Null), ("mnemonic", s(&fixed))],
    );
    check_state("state_025", "restore_password_not_str", &rep);
    let rep = n.call(
        "restore_node",
        &[("password", s("short")), ("mnemonic", s(&fixed))],
    );
    check_state("state_026", "restore_short_password", &rep);
    let r = record("state_026");
    assert_eq!(n.is_open(), r.flag('d'));
    assert_eq!(n.file_exists(), r.flag('e'));
    let rep = n.call("restore_node", &[("password", s(PASSWORD))]);
    check_state("state_027", "restore_missing_mnemonic", &rep);
    // the mnemonic is checked before the password policy: both bad is BAD_MNEMONIC
    let rep = n.call(
        "restore_node",
        &[("password", s("short")), ("mnemonic", s("not a mnemonic"))],
    );
    assert_eq!(rep, r#"{"ok":false,"code":"BAD_MNEMONIC"}"#);
}

#[test]
fn restore_over_an_existing_file() {
    let n = Node::new();
    std::fs::write(&n.path, b"existing").expect("write the file");
    let rep = n.call(
        "restore_node",
        &[
            ("password", s(PASSWORD)),
            ("mnemonic", s(&fixed_mnemonic())),
        ],
    );
    check_state("state_028", "restore_store_exists", &rep);
    let r = record("state_028");
    assert_eq!(n.is_open(), r.flag('d'));
    assert_eq!(
        std::fs::read(&n.path).expect("read the file") == b"existing",
        r.flag('e'),
        "the existing file is untouched"
    );
}

#[test]
fn restore_ok_and_identity() {
    let n = Node::new();
    let rep = n.call(
        "restore_node",
        &[
            ("password", s(PASSWORD)),
            ("mnemonic", s(&fixed_mnemonic())),
        ],
    );
    check_state("state_029", "restore_ok", &rep);
    let r = record("state_029");
    assert_eq!(n.is_open(), r.flag('d'));
    assert_eq!(n.file_exists(), r.flag('e'));
    let card = n.own_card();
    let r = record("state_030");
    assert_eq!(r.req_text('a'), "restore_ok_card");
    assert_eq!(sha_hex(&card), r.req_text('b'));
    assert_eq!(card.len() as u64, r.num('c'));
    let rep = n.call(
        "restore_node",
        &[
            ("password", s(PASSWORD)),
            ("mnemonic", s(&fixed_mnemonic())),
        ],
    );
    check_state("state_031", "restore_while_open", &rep);
    // the mnemonic does not come back
    assert!(!n.call("close_node", &[]).contains("mnemonic"));
}

fn messy(words: &[&str]) -> String {
    let cased: Vec<String> = words
        .iter()
        .enumerate()
        .map(|(i, w)| {
            if i % 2 == 1 {
                w.to_uppercase()
            } else {
                let mut c = w.chars();
                let first = c.next().expect("word").to_uppercase().to_string();
                format!("{first}{}", c.as_str().to_lowercase())
            }
        })
        .collect();
    format!("  {} \n\t", cased.join("   "))
}

#[test]
fn restore_normalizes_the_mnemonic() {
    let base = Node::restored();
    let base_card = base.own_card();
    let fixed = fixed_mnemonic();
    let words: Vec<&str> = fixed.split(' ').collect();
    let other = Node::new();
    let rep = other.call(
        "restore_node",
        &[
            ("password", s(&format!("{PASSWORD}-other"))),
            ("mnemonic", s(&messy(&words))),
        ],
    );
    let r = record("state_032");
    assert_eq!(r.req_text('a'), "restore_normalized_same_identity");
    assert_eq!(code_of(&rep), r.req_text('b'));
    let card = other.own_card();
    assert_eq!(card == base_card, r.flag('c'));
    assert_eq!(sha_hex(&card), r.req_text('d'));
    assert_eq!(
        canonical_mnemonic(&messy(&words))
            .expect("canonical")
            .as_str(),
        fixed
    );
}

#[test]
fn commands_on_a_closed_node() {
    let n = Node::new();
    let zeros = "0".repeat(32);
    let sy = support_238::synths();
    let calls: Vec<(&str, Vec<(&str, Json)>)> = vec![
        ("own_card", vec![]),
        ("contacts_list", vec![]),
        ("card_import_prepare", vec![("card", s(&sy[0].card))]),
        (
            "card_import_confirm",
            vec![("token", s(&zeros)), ("display_name", s("X"))],
        ),
        ("tofu_pending", vec![]),
        (
            "tofu_answer",
            vec![("id", s(&zeros)), ("accept", Json::Bool(true))],
        ),
    ];
    let recs: Vec<_> = records("state")
        .into_iter()
        .filter(|r| r.req_text('a').starts_with("closed_node:"))
        .collect();
    assert_eq!(recs.len(), 6);
    for (r, (cmd, args)) in recs.iter().zip(calls) {
        assert_eq!(r.req_text('a'), format!("closed_node:{cmd}"), "{}", r.id);
        let rep = n.call(cmd, &args);
        assert_eq!(rep, r.req_text('c'), "{} ({cmd})", r.id);
        assert_eq!(code_of(&rep), r.req_text('b'), "{} ({cmd})", r.id);
    }
    assert!(!n.file_exists());
}

#[test]
fn closing_clears_the_memory_of_the_node() {
    let n = Node::restored();
    let sy = support_238::synths();
    n.prepare_token(&sy[0].card);
    assert_eq!(n.state.card_imports_pending(), 1);
    n.call("close_node", &[]);
    assert_eq!(n.state.card_imports_pending(), 0);
    assert_eq!(n.state.tofu_len(), 0);
    // a token of the closed node is gone for good, also after reopening
    let rep = n.call("open_node", &[("password", s(PASSWORD))]);
    assert_eq!(rep, r#"{"ok":true}"#);
    assert_eq!(n.state.card_imports_pending(), 0);
}

#[test]
fn open_of_a_store_without_node_seeds_closes_the_node() {
    let n = Node::new();
    create_seedless_store(&n.path, PASSWORD);
    let rep = n.call("open_node", &[("password", s(PASSWORD))]);
    assert_eq!(
        rep,
        format!(r#"{{"ok":false,"code":"{CODE_NODE_NEEDS_MNEMONIC}"}}"#)
    );
    assert!(!n.is_open());
    assert_eq!(
        n.tor.starts.load(Ordering::SeqCst),
        0,
        "no network without the seeds"
    );
}

#[test]
fn a_foreign_file_is_a_storage_error_not_a_wrong_password() {
    let n = Node::new();
    std::fs::write(&n.path, b"this is not a store").expect("write the file");
    let rep = n.call("open_node", &[("password", s(PASSWORD))]);
    assert_eq!(rep, r#"{"ok":false,"code":"STORAGE_ERROR"}"#);
    assert!(!n.is_open());
}

#[test]
fn real_argon2id_cycle() {
    // the working PasswordStores: create, wrong password, right password (slow in a debug build)
    let n = Node::with_argon2id();
    let rep = n.call("create_node", &[("password", s(PASSWORD))]);
    assert_eq!(code_of(&rep), "ok", "{rep}");
    let card = n.own_card();
    assert_eq!(n.call("close_node", &[]), r#"{"ok":true}"#);
    let rep = n.call("open_node", &[("password", s(WRONG_PASSWORD))]);
    assert_eq!(rep, r#"{"ok":false,"code":"WRONG_PASSWORD"}"#);
    assert!(!n.is_open());
    let rep = n.call("open_node", &[("password", s(PASSWORD))]);
    assert_eq!(rep, r#"{"ok":true}"#);
    assert_eq!(n.own_card(), card);
}

#[test]
fn test_rng_is_not_constant() {
    // the harness source feeds tokens and ids: it must not repeat
    let mut r = test_rng(1);
    let (mut a, mut b) = ([0u8; 16], [0u8; 16]);
    r.fill(&mut a);
    r.fill(&mut b);
    assert_ne!(a, b);
}
