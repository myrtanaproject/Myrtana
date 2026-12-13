//! Task 242b (step 8.4): `export_contacts` / `import_contacts` (`core_entry.py:2230-2273`,
//! `contacts_file.py`; the scenarios of `test_contacts_export_import.py`). A fake Tor, the
//! stores without Argon2id (`FastStores`; the contacts file itself uses the real Argon2id), the
//! temporary profiles and files in `std::env::temp_dir()` (`TMP` / `TEMP`). Synthetic data only;
//! no reply, password, key or file content is printed.
mod support_238;

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use myrtana_core::contacts_file::{HEADER_LEN, MIN_FILE_SIZE};
use myrtana_ipc::Json;
use support_238::{
    Node, PASSWORD, TempDir, WRONG_PASSWORD, code_of, fixed_mnemonic, hex, obj, onion_of,
    peer_of_label, s, sha256, synths,
};

const NAMES: [&str; 3] = ["Alice-242", "Bob Test", "Carol 242"];
const PEERS: [&str; 5] = ["none", "core", "other", "empty", "bare"];
const CMDS: [&str; 2] = ["export_contacts", "import_contacts"];

/// A node restored from the fixed mnemonic with the three synthetic contacts of [`NAMES`].
fn node_with_contacts() -> Node {
    let a = Node::restored();
    for (sy, name) in synths().iter().zip(NAMES) {
        let t = a.prepare_token(&sy.card);
        assert_eq!(code_of(&a.confirm(&t, name)), "ok");
    }
    assert_eq!(a.contacts().len(), 3);
    a
}

/// A fresh open node with an empty address book (another profile).
fn fresh() -> Node {
    let b = Node::new();
    let rep = b.call("create_node", &[("password", s(PASSWORD))]);
    assert_eq!(code_of(&rep), "ok");
    assert!(b.contacts().is_empty());
    b
}

fn args(password: &str, path: &Path) -> Vec<(&'static str, Json)> {
    vec![
        ("password", s(password)),
        ("path", s(path.to_str().expect("UTF-8 path"))),
    ]
}

/// The reference export of [`node_with_contacts`]: the file bytes and the contacts `(ik, name)`.
struct Good {
    data: Vec<u8>,
    contacts: Vec<(String, String)>,
}

fn good() -> &'static Good {
    static GOOD: OnceLock<Good> = OnceLock::new();
    GOOD.get_or_init(|| {
        let a = node_with_contacts();
        let tmp = TempDir::new();
        let path = tmp.0.join("good-242.bin");
        assert_eq!(
            a.call("export_contacts", &args(PASSWORD, &path)),
            r#"{"ok":true}"#
        );
        let data = std::fs::read(&path).expect("read the export file");
        let mut contacts: Vec<(String, String)> =
            a.contacts().into_iter().map(|(ik, n, _)| (ik, n)).collect();
        contacts.sort();
        Good { data, contacts }
    })
}

fn rows(n: &Node) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = n
        .contacts()
        .into_iter()
        .map(|(ik, nm, _)| (ik, nm))
        .collect();
    v.sort();
    v
}

/// The file written to a temporary folder, imported into `b`; the reply.
fn import_bytes(b: &Node, tmp: &TempDir, name: &str, data: &[u8], password: &str) -> String {
    let path = tmp.0.join(name);
    std::fs::write(&path, data).expect("write the test file");
    b.call("import_contacts", &args(password, &path))
}

/// The body with one byte changed and the DIGEST recomputed (the outer check passes).
fn flipped_with_digest(data: &[u8], off: usize) -> Vec<u8> {
    let mut body = data[..data.len() - 32].to_vec();
    body[off] ^= 0x01;
    let d = sha256(&body);
    body.extend_from_slice(&d);
    body
}

// ------------------------------------------------------------------------------ 1. round trip

#[test]
fn export_then_import_into_another_profile_adds_the_contacts() {
    let g = good();
    assert_eq!(g.contacts.len(), 3);
    assert_eq!(&g.data[..16], b"MYRTANA-CONTACTS");
    assert!(g.data.len() >= MIN_FILE_SIZE);
    assert_eq!(
        sha256(&g.data[..g.data.len() - 32]),
        g.data[g.data.len() - 32..],
        "DIGEST"
    );
    let b = fresh();
    let tmp = TempDir::new();
    let rep = import_bytes(&b, &tmp, "in.bin", &g.data, PASSWORD);
    assert_eq!(rep, r#"{"ok":true,"added":3}"#);
    assert_eq!(rows(&b), g.contacts, "the same IKs and names");
    let mut names: Vec<String> = rows(&b).into_iter().map(|r| r.1).collect();
    names.sort();
    let mut want: Vec<String> = NAMES.iter().map(|n| (*n).to_owned()).collect();
    want.sort();
    assert_eq!(names, want);
    // a second import into a non-empty book: CONTACT_EXISTS, nothing changed
    let again = import_bytes(&b, &tmp, "in2.bin", &g.data, PASSWORD);
    assert_eq!(code_of(&again), "CONTACT_EXISTS");
    assert_eq!(rows(&b), g.contacts);
}

// ------------------------------------------------------------------------------ 2. damaged file

#[test]
fn a_changed_byte_anywhere_is_bad_file_and_nothing_is_written() {
    let g = good();
    let b = fresh();
    let tmp = TempDir::new();
    let n = g.data.len();
    for off in [0, 20, 40, 70, 100, n / 2, n - 40, n - 1] {
        let mut bad = g.data.clone();
        bad[off] ^= 0x01;
        let rep = import_bytes(&b, &tmp, &format!("flip-{off}.bin"), &bad, PASSWORD);
        assert_eq!(code_of(&rep), "BAD_FILE", "offset {off}");
    }
    assert!(b.contacts().is_empty(), "nothing was added");
}

#[test]
fn a_truncated_file_is_bad_file_and_nothing_is_written() {
    let g = good();
    let b = fresh();
    let tmp = TempDir::new();
    let n = g.data.len();
    for len in [
        0,
        1,
        16,
        HEADER_LEN - 1,
        HEADER_LEN,
        95,
        MIN_FILE_SIZE - 1,
        n / 2,
        n - 32,
        n - 1,
    ] {
        let rep = import_bytes(
            &b,
            &tmp,
            &format!("cut-{len}.bin"),
            &g.data[..len],
            PASSWORD,
        );
        assert_eq!(code_of(&rep), "BAD_FILE", "length {len}");
    }
    assert!(b.contacts().is_empty(), "nothing was added");
}

#[test]
fn header_fields_with_a_recomputed_digest_are_bad_file() {
    let g = good();
    let b = fresh();
    let tmp = TempDir::new();
    // MAGIC, the version, the Argon2 parameters, CT_LEN: refused before Argon2id
    for off in [0, 17, 20, 92] {
        let bad = flipped_with_digest(&g.data, off);
        let rep = import_bytes(&b, &tmp, &format!("hdr-{off}.bin"), &bad, PASSWORD);
        assert_eq!(code_of(&rep), "BAD_FILE", "offset {off}");
    }
    assert!(b.contacts().is_empty());
}

// ------------------------------------------------------------------------------ 3. authenticators

#[test]
fn a_wrong_check_or_aead_tag_is_refused_before_any_write() {
    let g = good();
    let b = fresh();
    let tmp = TempDir::new();
    // CHECK = HMAC-SHA256(K_check, header) wrong (the DIGEST matches): BAD_PASSWORD
    let bad_check = flipped_with_digest(&g.data, 70);
    let rep = import_bytes(&b, &tmp, "check.bin", &bad_check, PASSWORD);
    assert_eq!(code_of(&rep), "BAD_PASSWORD");
    // the AEAD tag / ciphertext changed with the right password (the DIGEST matches): BAD_FILE
    let n = g.data.len();
    let bad_tag = flipped_with_digest(&g.data, n - 32 - 1);
    let rep = import_bytes(&b, &tmp, "tag.bin", &bad_tag, PASSWORD);
    assert_eq!(code_of(&rep), "BAD_FILE");
    assert!(b.contacts().is_empty(), "nothing was added");
}

// ------------------------------------------------------------------------------ 4. role

#[test]
fn only_the_window_may_export_or_import() {
    let g = good();
    let b = fresh();
    let tmp = TempDir::new();
    let src = tmp.0.join("src.bin");
    std::fs::write(&src, &g.data).expect("write the test file");
    let out = tmp.0.join("out.bin");
    for label in PEERS {
        let peer = peer_of_label(label);
        let rep = b.call_as(peer.as_ref(), "export_contacts", &args(PASSWORD, &out));
        assert_eq!(code_of(&rep), "FORBIDDEN_ROLE", "export {label}");
        let rep = b.call_as(peer.as_ref(), "import_contacts", &args(PASSWORD, &src));
        assert_eq!(code_of(&rep), "FORBIDDEN_ROLE", "import {label}");
        // the role is checked before the arguments
        for cmd in CMDS {
            let rep = b.call_as(peer.as_ref(), cmd, &[]);
            assert_eq!(code_of(&rep), "FORBIDDEN_ROLE", "{cmd} {label} no args");
        }
    }
    assert!(!out.exists(), "no file was written");
    assert!(b.contacts().is_empty(), "nothing was imported");
    // the closed node: NODE_NOT_OPEN; the arguments: BAD_ARG
    let closed = Node::new();
    for cmd in CMDS {
        assert_eq!(
            code_of(&closed.call(cmd, &args(PASSWORD, &src))),
            "NODE_NOT_OPEN"
        );
        assert_eq!(
            code_of(&b.call(cmd, &[("password", s(PASSWORD))])),
            "BAD_ARG"
        );
        let rep = b.call(cmd, &[("password", Json::Int(5)), ("path", s("x"))]);
        assert_eq!(code_of(&rep), "BAD_ARG");
        let rep = b.call(cmd, &[("password", s(PASSWORD)), ("path", Json::Int(5))]);
        assert_eq!(code_of(&rep), "BAD_ARG");
        let rep = b.call(cmd, &[("password", s(PASSWORD)), ("path", s(""))]);
        assert_eq!(code_of(&rep), "BAD_ARG");
    }
}

// ------------------------------------------------------------------------------ 5. secrets

#[test]
fn replies_and_journal_carry_no_password_mnemonic_key_or_path() {
    let a = node_with_contacts();
    let b = fresh();
    let tmp = TempDir::new();
    let out = tmp.0.join("secret-export-242.bin");
    let bad = tmp.0.join("secret-bad-242.bin");
    let missing = tmp.0.join("secret-missing-242.bin");
    let inside = myrtana_core::contacts_file::repo_root().join("x242.bin");
    let short = "short-242";
    let mut replies = vec![
        a.call("export_contacts", &args(PASSWORD, &out)),
        a.call("export_contacts", &args(PASSWORD, &out)),
        a.call("export_contacts", &args(short, &tmp.0.join("s.bin"))),
        a.call("export_contacts", &args(PASSWORD, &inside)),
        a.call("export_contacts", &args(PASSWORD, &tmp.0)),
    ];
    assert!(!inside.exists());
    let data = std::fs::read(&out).expect("read the export file");
    std::fs::write(&bad, &data[..200]).expect("write the test file");
    replies.extend([
        b.call("import_contacts", &args(WRONG_PASSWORD, &out)),
        b.call("import_contacts", &args(PASSWORD, &bad)),
        b.call("import_contacts", &args(PASSWORD, &missing)),
        b.call("import_contacts", &args(PASSWORD, &out)),
    ]);
    let codes: Vec<String> = replies.iter().map(|r| code_of(r)).collect();
    assert_eq!(
        codes,
        [
            "ok",
            "FILE_EXISTS",
            "PASSWORD_POLICY",
            "BAD_ARG",
            "BAD_ARG",
            "BAD_PASSWORD",
            "BAD_FILE",
            "FILE_ERROR",
            "ok"
        ]
    );
    assert_eq!(obj(&replies[8]).get("added"), Some(&Json::Int(3)));
    assert_eq!(rows(&b).len(), 3);

    let mnemonic = fixed_mnemonic();
    let own_card = a.own_card();
    let mut needles: Vec<String> = vec![
        PASSWORD.into(),
        WRONG_PASSWORD.into(),
        short.into(),
        mnemonic.clone(),
        own_card.clone(),
        hex(&data[100..140]),
        "secret-export-242".into(),
        "secret-bad-242".into(),
        "secret-missing-242".into(),
        "x242".into(),
    ];
    for p in [&out, &bad, &missing, &tmp.0] {
        needles.push(p.to_string_lossy().into_owned());
        needles.push(p.to_string_lossy().replace('\\', "\\\\"));
    }
    for sy in synths().iter().take(3) {
        needles.push(hex(&sy.ik_pub));
        needles.push(onion_of(sy));
    }
    for n in NAMES {
        needles.push(n.into());
    }
    let journal: Vec<String> = [&a, &b]
        .iter()
        .flat_map(|n| n.state.journal().records())
        .map(|r| r.line())
        .collect();
    for text in replies.iter().chain(journal.iter()) {
        for needle in &needles {
            assert!(
                !text.contains(needle.as_str()),
                "a secret in a reply or the journal"
            );
        }
    }
    // the file is encrypted: no password, mnemonic, name or onion in it
    let plain_needles: Vec<String> = [PASSWORD.to_owned(), mnemonic]
        .into_iter()
        .chain(NAMES.iter().map(|n| (*n).to_owned()))
        .chain(synths().iter().take(3).map(onion_of))
        .collect();
    for needle in &plain_needles {
        assert!(
            !data.windows(needle.len()).any(|w| w == needle.as_bytes()),
            "plaintext in the file"
        );
    }
    for sy in synths().iter().take(3) {
        assert!(
            !data.windows(32).any(|w| w == sy.ik_pub),
            "an IK in the file"
        );
    }
}

#[test]
fn the_export_file_goes_only_where_asked_and_is_not_overwritten() {
    let tmp = TempDir::new();
    let existing: PathBuf = tmp.0.join("exists.bin");
    std::fs::write(&existing, b"previous-content").expect("write");
    let a = Node::restored();
    let rep = a.call("export_contacts", &args(PASSWORD, &existing));
    assert_eq!(code_of(&rep), "FILE_EXISTS");
    assert_eq!(std::fs::read(&existing).expect("read"), b"previous-content");
    let names: Vec<_> = std::fs::read_dir(&tmp.0)
        .expect("list")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(names.len(), 1, "no temporary file left behind");
}
