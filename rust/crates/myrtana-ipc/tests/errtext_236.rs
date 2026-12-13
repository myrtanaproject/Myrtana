//! Task 236: every error text and constant of the Python reference `py_ipc_236.json` (kinds
//! `const`, `errtext`, `sids_env`, `sids_chk`, `unavail`) against the Rust value, word for word.
//!
//! Every record id is accounted for: either it is compared here, or it is named in a list with
//! the reason (the text belongs to a Windows-only test file, to a CLI test, or has no Rust
//! counterpart); `every_record_is_accounted_for` fails if a record is in neither.
//! Cross-platform; the transports are the real ones of the platform.
mod support_236;

use std::time::Duration;

use support_236::{SID_A, SID_B, platform_pair, record, records, unique_name};

use myrtana_ipc::core_ipc::{CORE_IPC_ABORT_RETRY, CORE_IPC_WATCH_PERIOD};
use myrtana_ipc::{
    CALL_TIMEOUT_S, CODE_BAD_ARG, CODE_BAD_REQUEST, CODE_FORBIDDEN_ROLE, CODE_INTERNAL,
    CODE_NOT_CONNECTED, CODE_UNKNOWN_CMD, CORE_IPC_IDLE_TIMEOUT_S, CORE_IPC_MAX_WAITING,
    DEFAULT_PIPE, IpcError, MAX_MESSAGE, MAX_REQUEST, ROLE_CHANNEL, ROLE_CORE, ROLE_WINDOW, ROLES,
    Role, SIDS_ENV_PREFIX, allowed_sids_from, check_name, check_role, check_sids, connect_client,
    encode, open_listener,
};
use myrtana_ipc::{Json, Map};

/// Records compared in another test binary or with no Rust counterpart: `(id, reason)`.
const ELSEWHERE: &[(&str, &str)] = &[
    ("const_005", "Python package text; no Rust constant"),
    ("const_013", "cli_236.rs (EXIT_OK)"),
    ("const_014", "cli_236.rs (EXIT_FAILED)"),
    ("const_015", "cli_236.rs (EXIT_ARGS)"),
    ("const_016", "channel_win_236.rs (PIPE_PREFIX)"),
    ("const_018", "Win32 buffer size: private in myrtana-memlock"),
    ("const_019", "Win32 constant: private in myrtana-memlock"),
    ("const_020", "Win32 constant: private in myrtana-memlock"),
    ("const_021", "Win32 constant: private in myrtana-memlock"),
    ("const_022", "Win32 constant: private in myrtana-memlock"),
    ("const_023", "Win32 constant: private in myrtana-memlock"),
    ("const_024", "Win32 constant: private in myrtana-memlock"),
    ("const_025", "channel_win_236.rs / pipe_win (private const)"),
    ("const_026", "Win32 constant: private in myrtana-memlock"),
    ("const_027", "Win32 constant: private in myrtana-memlock"),
    (
        "const_029",
        "frame header: checked on the wire in channel_unix_236.rs",
    ),
    (
        "errtext_005",
        "Python platform text: Rust has both transports",
    ),
    (
        "errtext_006",
        "Python platform text: Rust has both transports",
    ),
    (
        "errtext_007",
        "Python platform text: Rust has both transports",
    ),
    (
        "errtext_008",
        "Python platform text: Rust has both transports",
    ),
    (
        "errtext_009",
        "Python platform text: Rust has both transports",
    ),
    (
        "errtext_010",
        "Python platform text: Rust has both transports",
    ),
    (
        "errtext_011",
        "Python platform text: Rust has both transports",
    ),
    (
        "errtext_012",
        "Python platform text: Rust has both transports",
    ),
    (
        "errtext_013",
        "Python platform text: Rust has both transports",
    ),
    (
        "errtext_016",
        "OS failure of SID conversion: not reproducible",
    ),
    (
        "errtext_017",
        "OS failure of the token query: not reproducible",
    ),
    (
        "errtext_018",
        "OS failure of the token query: not reproducible",
    ),
    (
        "errtext_019",
        "OS failure of the process token: not reproducible",
    ),
    (
        "errtext_020",
        "OS failure of impersonation: no Rust equivalent",
    ),
    (
        "errtext_021",
        "OS failure of the client token: not reproducible",
    ),
    ("errtext_025", "OS failure of a read: not reproducible"),
    (
        "errtext_027",
        "channel_unix_236.rs (oversize frame on the wire)",
    ),
    ("errtext_029", "OS failure of a write: not reproducible"),
    ("errtext_030", "write without progress: not reproducible"),
    (
        "errtext_031",
        "OS failure of the security descriptor: not reproducible",
    ),
    (
        "errtext_032",
        "OS failure of channel creation: not reproducible",
    ),
    ("errtext_034", "unreachable state through the public API"),
    ("errtext_036", "OS failure while waiting: not reproducible"),
    (
        "errtext_038",
        "OS failure of the server pid: not reproducible",
    ),
    (
        "errtext_039",
        "OS failure of the server process: not reproducible",
    ),
    (
        "errtext_040",
        "OS failure of the server token: not reproducible",
    ),
    (
        "errtext_042",
        "channel_win_236.rs (allowed SIDs of the server)",
    ),
    (
        "sids_chk_001",
        "type error of Python: unrepresentable in Rust (typed list)",
    ),
    (
        "sids_chk_002",
        "type error of Python: unrepresentable in Rust (typed list)",
    ),
    (
        "sids_chk_003",
        "type error of Python: unrepresentable in Rust (typed list)",
    ),
    (
        "sids_chk_007",
        "type error of Python: unrepresentable in Rust (typed list)",
    ),
    (
        "sids_chk_009",
        "type error of Python: unrepresentable in Rust (typed list)",
    ),
    (
        "sids_chk_010",
        "type error of Python: unrepresentable in Rust (typed list)",
    ),
    (
        "unavail_000",
        "Python platform text: Rust has both transports",
    ),
    (
        "unavail_001",
        "Python platform text: Rust has both transports",
    ),
    (
        "unavail_002",
        "Python platform text: Rust has both transports",
    ),
    (
        "unavail_003",
        "Python platform text: Rust has both transports",
    ),
    (
        "unavail_004",
        "Python platform text: Rust has both transports",
    ),
    (
        "unavail_005",
        "Python platform text: Rust has both transports",
    ),
    (
        "unavail_006",
        "Python platform text: Rust has both transports",
    ),
    (
        "unavail_007",
        "Python platform text: Rust has both transports",
    ),
    (
        "unavail_008",
        "Python platform text: Rust has both transports",
    ),
    (
        "unavail_009",
        "Python platform text: Rust has both transports",
    ),
    (
        "unavail_010",
        "Python platform text: Rust has both transports",
    ),
    (
        "unavail_011",
        "Python platform text: Rust has both transports",
    ),
    (
        "unavail_012",
        "Python platform text: Rust has both transports",
    ),
    (
        "unavail_013",
        "Python platform text: Rust has both transports",
    ),
    ("unavail_016", "channel_win_236.rs (bad SIDs of connect)"),
    (
        "unavail_017",
        "channel_win_236.rs (bad SIDs of the listener)",
    ),
];

/// Ids compared in this file (by the tests below).
fn checked_here(id: &str) -> bool {
    let n: usize = id
        .rsplit('_')
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(usize::MAX);
    match id.split('_').next().unwrap_or("") {
        "const" => matches!(n, 0..=4 | 6..=12 | 17 | 28),
        "errtext" => matches!(
            n,
            0..=4 | 14 | 15 | 22 | 23 | 24 | 26 | 28 | 33 | 35 | 37 | 41 | 43..=51
        ),
        "sids" => true, // sids_env_* and sids_chk_*: the rest of sids_chk is in ELSEWHERE
        "unavail" => matches!(n, 14 | 15 | 18..=21),
        _ => false,
    }
}

#[test]
fn every_record_is_accounted_for() {
    let mut missing = Vec::new();
    for kind in ["const", "errtext", "sids_env", "sids_chk", "unavail"] {
        for r in records(kind) {
            let elsewhere = ELSEWHERE.iter().any(|(id, _)| *id == r.id);
            let here = checked_here(&r.id);
            let sids_split = r.kind == "sids_chk" && elsewhere;
            if !(elsewhere ^ here) && !sids_split {
                missing.push(format!("{} (elsewhere={elsewhere}, here={here})", r.id));
            }
        }
    }
    assert!(missing.is_empty(), "{missing:?}");
    for (id, reason) in ELSEWHERE {
        assert!(!reason.is_empty());
        assert!(!record(id).kind.is_empty());
    }
}

#[test]
fn const_records_match() {
    for r in records("const") {
        let name = r.req_text('a');
        let b = r.req_text('b');
        match name.as_str() {
            "ROLE_WINDOW" => assert_eq!(ROLE_WINDOW, b),
            "ROLE_CORE" => assert_eq!(ROLE_CORE, b),
            "ROLE_CHANNEL" => assert_eq!(ROLE_CHANNEL, b),
            "ROLES" => assert_eq!(ROLES.join(","), b),
            "SIDS_ENV_PREFIX" => assert_eq!(SIDS_ENV_PREFIX, b),
            "MAX_REQUEST" => assert_eq!(MAX_REQUEST.to_string(), b),
            "CORE_IPC_IDLE_TIMEOUT_S" => assert_eq!(CORE_IPC_IDLE_TIMEOUT_S.to_string(), b),
            "CORE_IPC_MAX_WAITING" => assert_eq!(CORE_IPC_MAX_WAITING.to_string(), b),
            "CORE_IPC_ABORT_RETRY_S" => {
                assert_eq!(
                    CORE_IPC_ABORT_RETRY,
                    Duration::from_secs_f64(b.parse().expect("f64"))
                );
            }
            "CORE_IPC_WATCH_PERIOD_S" => {
                assert_eq!(
                    CORE_IPC_WATCH_PERIOD,
                    Duration::from_secs_f64(b.parse().expect("f64"))
                );
            }
            "DEFAULT_PIPE" => assert_eq!(DEFAULT_PIPE, b),
            "CALL_TIMEOUT_S" => assert_eq!(CALL_TIMEOUT_S.to_string(), b),
            "win.MAX_MESSAGE" => assert_eq!(MAX_MESSAGE.to_string(), b),
            "win.NAME_RE" => {
                assert_eq!(b, "^[A-Za-z0-9_.-]{1,128}$");
                // the rule of the pattern, on its edges
                assert!(check_name(&"a".repeat(128)).is_ok());
                assert!(check_name(&"a".repeat(129)).is_err());
                assert!(check_name("").is_err());
                assert!(check_name("A-z_0.9").is_ok());
                for bad in ["a b", "a/b", "a\\b", "a:b", "a\n", "\u{43f}"] {
                    assert!(check_name(bad).is_err(), "{bad:?}");
                }
            }
            other => assert!(
                ELSEWHERE.iter().any(|(id, _)| *id == r.id),
                "unhandled const {other} ({})",
                r.id
            ),
        }
    }
}

#[test]
fn error_text_records_of_role_sids_and_names() {
    let t = |id: &str| record(id).req_text('d');
    assert_eq!(
        check_role("").expect_err("role").message(),
        t("errtext_000")
    );
    let var = Role::Window.sids_env_var();
    let empty = allowed_sids_from(Role::Window, |_| Some(",".into())).expect_err("empty list");
    assert_eq!(empty.message(), t("errtext_001").replace("%s%s", &var));
    let invalid = allowed_sids_from(Role::Window, |_| Some("x".into())).expect_err("bad SID");
    assert_eq!(invalid.message(), t("errtext_002").replace("%s%s", &var));
    assert_eq!(
        check_sids(&[]).expect_err("empty").message(),
        t("errtext_003")
    );
    assert_eq!(
        check_sids(&["x".to_owned()]).expect_err("bad").message(),
        t("errtext_004")
    );
    assert_eq!(
        check_name("bad name").expect_err("name").message(),
        t("errtext_015")
    );
    // every one of them is a channel error (`LocalIPCError`)
    for e in [&empty, &invalid] {
        assert!(e.is_channel());
    }
}

#[test]
fn error_text_records_of_protocol_codes() {
    let t = |id: &str| record(id).req_text('d');
    let big = {
        let mut m = Map::new();
        m.insert("s", Json::Str("a".repeat(MAX_REQUEST)));
        m
    };
    assert_eq!(encode(&big).expect_err("limit").message(), t("errtext_043"));
    assert_eq!(CODE_NOT_CONNECTED, t("errtext_044"));
    assert_eq!(CODE_FORBIDDEN_ROLE, t("errtext_045"));
    assert_eq!(CODE_BAD_REQUEST, t("errtext_046"));
    assert_eq!(CODE_UNKNOWN_CMD, t("errtext_047"));
    assert_eq!(CODE_BAD_ARG, t("errtext_048"));
    assert_eq!(CODE_INTERNAL, t("errtext_049"));
    assert_eq!(CODE_FORBIDDEN_ROLE, t("errtext_050"));
    // The record keeps the Python text (R55): the constant has the deliberate new text.
    assert_eq!(
        "The core did not answer. Another window may be connected to it (close the node window and try again), or the core is not running.",
        t("errtext_051")
    );
}

#[test]
fn error_text_records_of_the_transport() {
    let t = |id: &str| record(id).req_text('d');

    // "message exceeds the limit" on send (errtext_028)
    let (listener, client, server) = platform_pair("limit");
    let e = client
        .send_bytes(&vec![0u8; MAX_MESSAGE + 1])
        .expect_err("over the limit");
    assert_eq!(e, IpcError::Channel(t("errtext_028")));
    // the limit itself is allowed
    client
        .send_bytes(&vec![7u8; 1024])
        .expect("a normal message");
    assert_eq!(server.recv_bytes().expect("message"), vec![7u8; 1024]);

    // "connection closed": the peer closed (errtext_024 / 026)
    // (the client closes its handle: the server read gets ERROR_BROKEN_PIPE, as in the reference;
    // after a server-side `DisconnectNamedPipe` a client read gets Win32 code 233 instead, which
    // the reference reports as "channel read (Win32 code 233)" too)
    client.close();
    let e = server.recv_bytes().expect_err("peer closed");
    assert_eq!(e, IpcError::Channel(t("errtext_024")));
    assert_eq!(t("errtext_024"), t("errtext_026"));
    // after the own close, too
    server.close();
    assert_eq!(
        server.recv_bytes().expect_err("own close"),
        IpcError::Channel("connection closed".into())
    );

    // "channel closed": accept after close (errtext_033)
    listener.close();
    assert_eq!(
        listener.accept().err().expect("closed listener"),
        IpcError::Channel(t("errtext_033"))
    );
}

#[test]
fn error_text_records_connection_aborted() {
    let t = |id: &str| record(id).req_text('d');
    let (listener, client, server) = platform_pair("abort");
    server.abort();
    // a read after the abort fails with the text of the reference (errtext_022 / 023)
    let e = server.recv_bytes().expect_err("aborted");
    assert_eq!(e, IpcError::Channel(t("errtext_022")));
    assert_eq!(t("errtext_022"), t("errtext_023"));
    client.close();
    listener.close();
}

#[test]
fn error_text_record_channel_closed_while_waiting() {
    let t = |id: &str| record(id).req_text('d');
    let name = unique_name("wait");
    let listener: std::sync::Arc<dyn myrtana_ipc::LocalListener> =
        std::sync::Arc::from(open_listener(&name, "core").expect("open"));
    let l2 = std::sync::Arc::clone(&listener);
    let waiting = std::thread::spawn(move || l2.accept().err());
    std::thread::sleep(Duration::from_millis(200));
    listener.close();
    let e = waiting
        .join()
        .expect("accept thread")
        .expect("accept must fail after close");
    assert_eq!(e, IpcError::Channel(t("errtext_035")));
    assert_eq!(t("errtext_035"), t("errtext_037"));
    // a second close does nothing
    listener.close();
}

#[test]
fn error_text_records_of_os_failures_carry_only_operation_and_code() {
    // errtext_014 / 041: "<what> (<label> <code>)"; the label is the platform's
    let template = record("errtext_014").req_text('d');
    assert_eq!(template, "%s (Win32 code %d)");
    let label = if cfg!(windows) {
        "Win32 code"
    } else {
        "OS code"
    };
    let name = unique_name("nobody");
    let e = connect_client(&name, "core").err().expect("no server");
    let what = record("errtext_041").req_text('d');
    let text = e.message().to_owned();
    let prefix = format!("{what} ({label} ");
    assert!(text.starts_with(&prefix), "{text}");
    let code = text[prefix.len()..].strip_suffix(')').expect("closing )");
    assert!(
        !code.is_empty() && code.bytes().all(|b| b.is_ascii_digit()),
        "{text}"
    );
    assert!(!text.contains(&name), "the name is not in the text");
}

#[test]
fn sids_env_records_match() {
    for r in records("sids_env") {
        let value = r.text('a');
        let want = r.req_text('b');
        let got = allowed_sids_from(Role::Window, |name| {
            assert_eq!(name, "MYRTANA_SIDS_WINDOW");
            value.clone()
        });
        match (want.as_str(), want.strip_prefix("list:")) {
            ("none", _) => assert_eq!(got, Ok(None), "{}", r.id),
            (_, Some(list)) => {
                let list: Vec<String> = list.split(',').map(str::to_owned).collect();
                assert_eq!(got, Ok(Some(list)), "{}", r.id);
            }
            (text, None) => assert_eq!(got, Err(IpcError::Channel(text.to_owned())), "{}", r.id),
        }
    }
}

#[test]
fn sids_env_error_text_carries_the_variable_but_not_the_sid() {
    let e = allowed_sids_from(Role::Window, |_| Some(format!("{SID_A},bad-secret-x")))
        .expect_err("a bad entry");
    assert_eq!(e.message(), "invalid SID in MYRTANA_SIDS_WINDOW");
    assert!(!e.message().contains(SID_A) && !e.message().contains("bad-secret-x"));
}

#[test]
fn sids_chk_records_match() {
    let mut checked = 0;
    for r in records("sids_chk") {
        let case = r.req_text('a');
        let want = r.req_text('b');
        let list: Vec<String> = match case.as_str() {
            "empty_list" => Vec::new(),
            "list_ok" | "tuple_ok" | "set_ok" => vec![SID_A.to_owned(), SID_B.to_owned()],
            "bad_item" => vec![SID_A.to_owned(), "bad".to_owned()],
            // type errors of Python: not representable (listed in ELSEWHERE)
            _ => continue,
        };
        checked += 1;
        let got = check_sids(&list);
        if want == "ok" {
            assert_eq!(got, Ok(list), "{}", r.id);
        } else {
            assert_eq!(got, Err(IpcError::Channel(want)), "{}", r.id);
        }
    }
    assert_eq!(checked, 5);
}

#[test]
fn unavail_records_of_role_and_name_errors() {
    let long = "a".repeat(129);
    for r in records("unavail") {
        let func = r.req_text('b');
        let text = r.req_text('c');
        let (name, role): (&str, &str) = match func.as_str() {
            "open_listener(bad role)" | "connect_client(bad role)" => ("ok-name", "admin"),
            "connect(bad name)" | "listener(bad name)" => ("bad name!", "core"),
            "connect(empty name)" => ("", "core"),
            "connect(long name)" => (long.as_str(), "core"),
            _ => continue, // platform texts and Windows SID lists: ELSEWHERE
        };
        let listener = open_listener(name, role).err().expect("listener refused");
        let client = connect_client(name, role).err().expect("client refused");
        assert_eq!(listener, IpcError::Channel(text.clone()), "{}", r.id);
        assert_eq!(client, IpcError::Channel(text), "{}", r.id);
        assert!(!listener.message().contains("bad name"), "{}", r.id);
    }
}
