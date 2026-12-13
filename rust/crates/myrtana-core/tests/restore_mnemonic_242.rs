//! Task 242 (stage 8, step 8.4): restoring the node from the 12-word mnemonic (`restore_node`),
//! checked against the Python reference `core_entry._restore_node` / `_canonical_mnemonic` and
//! `test_core_restore_node_mnemonic.py`. Temporary profiles are created by the core itself; a fake
//! network, no Argon2id (`FastStores`). Synthetic mnemonic only; the mnemonic, the password and
//! the replies are never printed (the assert messages carry no secrets).
mod support_238;

use myrtana_ipc::Json;
use support_238::{Node, PASSWORD, code_of, fixed_mnemonic, peer_of_label, s, sha256};

const OK: &str = r#"{"ok":true}"#;

fn restore(n: &Node, mnemonic: &str, password: &str) -> String {
    n.call(
        "restore_node",
        &[("password", s(password)), ("mnemonic", s(mnemonic))],
    )
}

fn words() -> Vec<String> {
    fixed_mnemonic()
        .split(' ')
        .map(str::to_owned)
        .collect::<Vec<_>>()
}

/// The fixed mnemonic with the last word replaced so that the checksum fails (all words valid).
fn bad_checksum() -> String {
    let w = words();
    let list = myrtana_crypto::bip39::load_wordlist().expect("wordlist");
    list.iter()
        .filter(|cand| **cand != w[11])
        .map(|cand| format!("{} {cand}", w[..11].join(" ")))
        .find(|m| myrtana_crypto::bip39::mnemonic_to_entropy(m).is_err())
        .expect("a mnemonic with a bad checksum")
}

fn digest(n: &Node) -> [u8; 32] {
    sha256(&std::fs::read(&n.path).expect("read the store file"))
}

/// The secrets and the path that must not appear in any reply.
fn assert_clean(rep: &str, n: &Node, extra: &[&str]) {
    let path = n.path.to_str().expect("UTF-8 path");
    let dir = n
        .path
        .parent()
        .and_then(|p| p.to_str())
        .expect("UTF-8 folder");
    assert!(!rep.contains(&fixed_mnemonic()), "a reply has the mnemonic");
    assert!(!rep.contains(PASSWORD), "a reply has the password");
    assert!(!rep.contains(path), "a reply has the store path");
    assert!(!rep.contains(dir), "a reply has the store folder");
    for w in words() {
        if w.len() > 3 {
            assert!(!rep.contains(w.as_str()), "a reply has a mnemonic word");
        }
    }
    for x in extra.iter().filter(|x| !x.trim().is_empty()) {
        assert!(!rep.contains(x), "a reply has a secret");
    }
}

// Python core_entry.py:1065-1089, test A1/A9: a valid mnemonic -> {"ok":true}, the node open.
#[test]
fn restore_from_a_valid_mnemonic_creates_the_node_and_reopens_with_the_same_password() {
    let n = Node::new();
    assert!(!n.file_exists());
    let rep = restore(&n, &fixed_mnemonic(), PASSWORD);
    assert_eq!(rep, OK, "restore_node of a valid mnemonic");
    assert!(n.file_exists(), "the store file was created");
    assert!(n.state.node_open());
    let card = n.own_card();

    assert_eq!(code_of(&n.call("close_node", &[])), "ok");
    assert!(!n.state.node_open());
    let wrong = n.call("open_node", &[("password", s("another-password-242"))]);
    assert_ne!(code_of(&wrong), "ok", "another password does not open");
    assert!(!n.state.node_open());
    let rep = n.call("open_node", &[("password", s(PASSWORD))]);
    assert_eq!(code_of(&rep), "ok", "the same password opens");
    assert_eq!(n.own_card(), card, "the same identity after reopening");

    // A1: the same mnemonic in another profile gives the same identity.
    let m = Node::new();
    assert_eq!(restore(&m, &fixed_mnemonic(), PASSWORD), OK);
    assert_eq!(m.own_card(), card);
}

// Python core_entry.py:1052 (NFKD, lower case, split): the messy form gives the same identity (A7).
#[test]
fn restore_normalizes_case_and_spaces() {
    let a = Node::restored();
    let messy = format!(
        "  {} \n\t",
        words()
            .iter()
            .enumerate()
            .map(|(i, w)| if i % 2 == 1 {
                w.to_uppercase()
            } else {
                w.clone()
            })
            .collect::<Vec<_>>()
            .join("   ")
    );
    let b = Node::new();
    assert_eq!(restore(&b, &messy, PASSWORD), OK);
    assert_eq!(b.own_card(), a.own_card());
}

// Python core_entry.py:1053-1059, tests A2/A3: any bad mnemonic -> BAD_MNEMONIC, no store file.
#[test]
fn bad_mnemonic_is_refused_and_creates_no_store() {
    let w = words();
    let cases: Vec<(&str, String)> = vec![
        ("unknown word", format!("{} zzzzzz", w[..11].join(" "))),
        ("11 words", w[..11].join(" ")),
        ("13 words", format!("{} {}", w.join(" "), w[0])),
        ("empty", String::new()),
        ("spaces only", "   \t ".to_owned()),
        ("bad checksum", bad_checksum()),
        (
            "not Latin",
            format!(
                "{} \u{0441}\u{043b}\u{043e}\u{0432}\u{043e}",
                w[..11].join(" ")
            ),
        ),
    ];
    for (name, m) in &cases {
        let n = Node::new();
        let rep = restore(&n, m, PASSWORD);
        assert_eq!(code_of(&rep), "BAD_MNEMONIC", "case {name}");
        assert_eq!(rep, r#"{"ok":false,"code":"BAD_MNEMONIC"}"#, "case {name}");
        assert!(!n.file_exists(), "case {name}: no store file");
        assert!(!n.state.node_open(), "case {name}: the node is closed");
        assert_clean(&rep, &n, &[m.as_str()]);
    }
}

// Python core_entry.py:1069-1070: not a string -> BAD_ARG.
#[test]
fn non_string_arguments_are_bad_arg() {
    let n = Node::new();
    let rep = n.call(
        "restore_node",
        &[("password", s(PASSWORD)), ("mnemonic", Json::Int(123))],
    );
    assert_eq!(code_of(&rep), "BAD_ARG");
    let rep = n.call(
        "restore_node",
        &[("password", Json::Null), ("mnemonic", s(&fixed_mnemonic()))],
    );
    assert_eq!(code_of(&rep), "BAD_ARG");
    assert!(!n.file_exists());
}

// Python core_entry.py:1077-1080, test A4: the password policy after the mnemonic check.
#[test]
fn short_password_is_password_policy_and_creates_no_store() {
    let n = Node::new();
    let rep = restore(&n, &fixed_mnemonic(), "short");
    assert_eq!(code_of(&rep), "PASSWORD_POLICY");
    assert!(!n.file_exists());
    assert_clean(&rep, &n, &["short"]);
}

// Python core_entry.py:1081-1084, tests A5/A6: open -> NODE_ALREADY_OPEN; the store exists ->
// STORE_EXISTS, the file is not touched.
#[test]
fn repeated_restore_in_the_same_folder_is_store_exists_and_keeps_the_file() {
    let n = Node::restored();
    let rep = restore(&n, &fixed_mnemonic(), PASSWORD);
    assert_eq!(code_of(&rep), "NODE_ALREADY_OPEN", "the node is still open");
    assert_clean(&rep, &n, &[]);

    assert_eq!(code_of(&n.call("close_node", &[])), "ok");
    let before = digest(&n);
    let rep = restore(&n, &fixed_mnemonic(), PASSWORD);
    assert_eq!(rep, r#"{"ok":false,"code":"STORE_EXISTS"}"#);
    assert_eq!(digest(&n), before, "the store file is unchanged");
    assert!(!n.state.node_open());
    assert_clean(&rep, &n, &[]);

    // A6: a foreign file at the store path is not overwritten either.
    let m = Node::new();
    std::fs::write(&m.path, b"existing").expect("write a file");
    let rep = restore(&m, &fixed_mnemonic(), PASSWORD);
    assert_eq!(code_of(&rep), "STORE_EXISTS");
    assert_eq!(std::fs::read(&m.path).expect("read"), b"existing");
    assert!(!m.state.node_open());
}

// Python core_entry.py:2427-2428 (`_window_only`), test A8: only the window.
#[test]
fn restore_without_the_window_role_is_forbidden() {
    for label in ["none", "core", "other", "empty", "bare"] {
        let n = Node::new();
        let peer = peer_of_label(label);
        let rep = n.call_as(
            peer.as_ref(),
            "restore_node",
            &[
                ("password", s(PASSWORD)),
                ("mnemonic", s(&fixed_mnemonic())),
            ],
        );
        assert_eq!(
            rep, r#"{"ok":false,"code":"FORBIDDEN_ROLE"}"#,
            "peer {label}"
        );
        assert!(!n.file_exists(), "peer {label}: no store file");
        assert!(!n.state.node_open(), "peer {label}: the node is closed");
        // the role is checked before the arguments
        let rep = n.call_as(peer.as_ref(), "restore_node", &[]);
        assert_eq!(
            code_of(&rep),
            "FORBIDDEN_ROLE",
            "peer {label}: no arguments"
        );
    }
}

// Python test A9/A10: the replies carry no mnemonic, password or path.
#[test]
fn replies_never_contain_the_mnemonic_the_password_or_the_path() {
    let n = Node::new();
    let rep = restore(&n, &fixed_mnemonic(), PASSWORD);
    assert_eq!(rep, OK);
    assert_clean(&rep, &n, &[]);
    let replies = [
        restore(&n, &fixed_mnemonic(), PASSWORD),
        restore(&Node::new(), &words()[..11].join(" "), PASSWORD),
        restore(&Node::new(), &bad_checksum(), PASSWORD),
        restore(&Node::new(), &fixed_mnemonic(), "short"),
    ];
    for rep in &replies {
        assert_ne!(code_of(rep), "ok");
        assert_clean(rep, &n, &[]);
    }
}
