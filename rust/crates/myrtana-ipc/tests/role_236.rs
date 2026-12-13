//! Task 236, step 7.1: the roles of the channel, the window-role rule (`FORBIDDEN_ROLE`) and the
//! dispatcher, checked against the Python reference `py_ipc_236.json` (kinds `role`, `forbidden`,
//! `dispatch`).
//!
//! Cross-platform. The records of `forbidden` where the peer has no role and only a SID are the
//! Windows rule (the SID against `MYRTANA_SIDS_WINDOW`, read from the process environment);
//! they run only on Windows (`#[cfg(windows)]`), each in a child process of this test binary
//! with its own environment (the test does not change the environment of the process). On Unix
//! the same rule is checked on the user id of the peer (`peer_uid`), which has no Python
//! reference.
mod support_236;

use support_236::{SID_A, SID_B, mem_pair_with, record, records, test_dispatcher, total_records};

use myrtana_ipc::{
    CODE_FORBIDDEN_ROLE, CoreError, DecodeError, Dispatcher, Handler, IpcError, Json, MAX_REQUEST,
    Map, Peer, ROLE_CHANNEL, ROLE_CORE, ROLE_WINDOW, ROLES, Role, allowed_sids_from, check_role,
    decode, encode, peer_is_window, peer_of, window_only,
};

const WINDOW_CMD: &[u8] = br#"{"cmd":"w"}"#;

fn window_dispatcher() -> Dispatcher {
    let w: Handler = window_only(Box::new(|_peer, _args| {
        let mut m = Map::new();
        m.insert("v", Json::Int(1));
        Ok(m)
    }));
    let ping: Handler = Box::new(|_peer, _args| {
        let mut m = Map::new();
        m.insert("pong", Json::Bool(true));
        Ok(m)
    });
    Dispatcher::new([("w".to_owned(), w), ("ping".to_owned(), ping)])
}

fn reply(d: &Dispatcher, peer: Option<&Peer>) -> String {
    String::from_utf8(d.handle(WINDOW_CMD, peer)).expect("reply is UTF-8")
}

fn peer(role: Option<&str>, sid: Option<&str>) -> Peer {
    Peer {
        role: role.map(str::to_owned),
        peer_sid: sid.map(str::to_owned),
        peer_uid: None,
    }
}

#[test]
fn reference_file_has_all_records() {
    assert_eq!(total_records(), 187);
}

#[test]
fn role_records_window_core_channel_are_accepted() {
    let recs = records("role");
    let ok: Vec<_> = recs.iter().filter(|r| r.req_text('b') == "ok").collect();
    assert_eq!(ok.len(), 3);
    for r in ok {
        let name = r.req_text('a');
        let role = check_role(&name).expect("an allowed role");
        assert_eq!(role.as_str(), name, "{}", r.id);
        assert_eq!(role.sids_env_var(), r.req_text('c'), "{}", r.id);
        // outcome "none": no variable -> the account of the process (None)
        assert_eq!(r.req_text('d'), "none", "{}", r.id);
        assert_eq!(allowed_sids_from(role, |_| None), Ok(None), "{}", r.id);
    }
}

#[test]
fn role_records_other_roles_are_rejected_without_the_value() {
    let bad: Vec<_> = records("role")
        .into_iter()
        .filter(|r| r.req_text('b') != "ok")
        .collect();
    assert_eq!(bad.len(), 6);
    for r in bad {
        let given = r.req_text('a');
        let err = check_role(&given).expect_err("role is not allowed");
        assert_eq!(err, IpcError::Channel(r.req_text('b')), "{}", r.id);
        assert_eq!(err.message(), "unknown channel role", "{}", r.id);
        if !given.trim().is_empty() {
            assert!(!err.message().contains(given.trim()), "{}", r.id);
        }
    }
}

#[test]
fn role_constants_and_list_match_the_reference() {
    assert_eq!(ROLE_WINDOW, "window");
    assert_eq!(ROLE_CORE, "core");
    assert_eq!(ROLE_CHANNEL, "channel");
    assert_eq!(ROLES.join(","), record("const_003").req_text('b'));
    assert_eq!(Role::Window.sids_env_var(), "MYRTANA_SIDS_WINDOW");
    assert_eq!(Role::Core.sids_env_var(), "MYRTANA_SIDS_CORE");
    assert_eq!(Role::Channel.sids_env_var(), "MYRTANA_SIDS_CHANNEL");
}

#[test]
fn forbidden_records_with_a_role_present_match_the_reference() {
    let mut n = 0;
    for r in records("forbidden") {
        let Some(role) = r.text('a') else { continue };
        if role.starts_with("peer_of:") {
            continue;
        }
        n += 1;
        // The role present decides (it wins over the SID); no environment is read.
        let p = peer(Some(&role), r.text('b').as_deref());
        let d = window_dispatcher();
        let allowed = r.req_text('d') == "1";
        assert_eq!(peer_is_window(Some(&p)), allowed, "{}", r.id);
        assert_eq!(peer_is_window(Some(&p)), role == ROLE_WINDOW, "{}", r.id);
        assert_eq!(reply(&d, Some(&p)), r.req_text('e'), "{}", r.id);
        assert_eq!(reply(&d, None), r.req_text('f'), "{}", r.id);
    }
    // window, core, channel, admin, "" and the two with a SID (window/B, core/A)
    assert_eq!(n, 7);
}

#[test]
fn forbidden_record_without_role_and_sid_is_refused() {
    let r = record("forbidden_005");
    assert!(r.text('a').is_none() && r.text('b').is_none());
    let d = window_dispatcher();
    let p = peer(None, None);
    assert!(!peer_is_window(Some(&p)));
    assert_eq!(reply(&d, Some(&p)), r.req_text('e'));
    assert_eq!(reply(&d, None), r.req_text('f'));
}

#[test]
fn window_only_command_outside_the_window_is_forbidden_role() {
    let d = window_dispatcher();
    let forbidden = format!(r#"{{"ok":false,"code":"{CODE_FORBIDDEN_ROLE}"}}"#);
    assert_eq!(CODE_FORBIDDEN_ROLE, record("errtext_050").req_text('d'));
    assert_eq!(forbidden, r#"{"ok":false,"code":"FORBIDDEN_ROLE"}"#);
    for role in [ROLE_CORE, ROLE_CHANNEL, "admin", ""] {
        let p = peer(Some(role), Some(SID_A));
        assert_eq!(reply(&d, Some(&p)), forbidden, "role {role:?}");
    }
    assert_eq!(reply(&d, None), forbidden, "no peer");
    // the role window: allowed, whatever its SID
    for sid in [None, Some(SID_A), Some(SID_B)] {
        let p = peer(Some(ROLE_WINDOW), sid);
        assert_eq!(reply(&d, Some(&p)), r#"{"ok":true,"v":1}"#, "sid {sid:?}");
    }
    // an ordinary command is open for every peer
    let ping = d.handle(br#"{"cmd":"ping"}"#, None);
    assert_eq!(ping, br#"{"ok":true,"pong":true}"#);
}

#[test]
fn forbidden_reply_has_no_sid_and_no_role_text() {
    let d = window_dispatcher();
    let p = peer(Some("admin"), Some(SID_B));
    let text = reply(&d, Some(&p));
    assert!(!text.contains(SID_B));
    assert!(!text.contains("admin"));
}

#[test]
fn peer_of_records_take_role_and_sid_of_the_connection() {
    let mut n = 0;
    for r in records("forbidden") {
        let Some(a) = r.text('a') else { continue };
        if !a.starts_with("peer_of:") {
            continue;
        }
        n += 1;
        let role = r.text('d');
        let sid = r.text('b');
        let (_client, server) = mem_pair_with(role.as_deref(), sid.as_deref());
        let p = peer_of(&server);
        assert_eq!(p.role, role, "{}", r.id);
        assert_eq!(p.peer_sid, sid, "{}", r.id);
        // repr of the reference: Peer(role=<known>, sid=<known>)
        let repr = r.req_text('e');
        assert_eq!(
            repr,
            format!(
                "Peer(role={}, sid={})",
                if p.role.is_some() { "True" } else { "False" },
                if p.peer_sid.is_some() {
                    "True"
                } else {
                    "False"
                }
            ),
            "{}",
            r.id
        );
        // Debug of the Rust Peer shows only which fields are known, never a value.
        let dbg = format!("{p:?}");
        assert!(!dbg.contains(SID_A) && !dbg.contains(SID_B), "{}", r.id);
    }
    assert_eq!(n, 4);
}

#[test]
fn dispatch_records_match_the_reference() {
    let d = test_dispatcher();
    let mut n = 0;
    for r in records("dispatch") {
        let a = r.req_bytes('a');
        let special = a.starts_with(b"encode-over") || a.starts_with(b"decode-over");
        if special || a == b"client-notconnected" {
            continue;
        }
        n += 1;
        // `x*65537` stands for a request of that many 'x'
        let req: Vec<u8> = if a == b"x*65537" {
            vec![b'x'; MAX_REQUEST + 1]
        } else {
            a.to_vec()
        };
        let got = String::from_utf8(d.handle(&req, None)).expect("reply is UTF-8");
        assert_eq!(got, r.req_text('b'), "{}", r.id);
    }
    assert_eq!(n, 18);
}

#[test]
fn dispatch_limits_records_encode_decode_and_not_connected() {
    let big = {
        let mut m = Map::new();
        m.insert("s", Json::Str("a".repeat(MAX_REQUEST)));
        m
    };
    let e = encode(&big).expect_err("over the limit");
    assert_eq!(e.message(), record("dispatch_018").req_text('b'));
    assert_eq!(
        record("dispatch_018").req_text('b'),
        "message exceeds the limit"
    );

    let e = decode(&vec![b'x'; MAX_REQUEST + 1]).expect_err("over the limit");
    assert_eq!(e, DecodeError::TooLarge);
    assert_eq!(e.to_string(), record("dispatch_019").req_text('b'));

    let c = myrtana_ipc::CoreClient::new("p");
    let e = c.call("ping", Map::new()).expect_err("not connected");
    assert_eq!(e.to_string(), record("dispatch_020").req_text('b'));
    assert_eq!(e.code(), Some("NOT_CONNECTED"));
    assert_eq!(
        e,
        myrtana_ipc::ClientError::Core(CoreError::new("NOT_CONNECTED"))
    );
}

#[test]
fn dispatch_error_codes_match_errtext_records() {
    assert_eq!(
        myrtana_ipc::CODE_BAD_REQUEST,
        record("errtext_046").req_text('d')
    );
    assert_eq!(
        myrtana_ipc::CODE_UNKNOWN_CMD,
        record("errtext_047").req_text('d')
    );
    assert_eq!(
        myrtana_ipc::CODE_BAD_ARG,
        record("errtext_048").req_text('d')
    );
    assert_eq!(
        myrtana_ipc::CODE_INTERNAL,
        record("errtext_049").req_text('d')
    );
    assert_eq!(CODE_FORBIDDEN_ROLE, record("errtext_050").req_text('d'));
}

// ---------------------------------------------------------------------------------- Unix

/// Unix, no Python reference: a peer without a role is the window if its user id is the
/// effective user of the process.
#[cfg(unix)]
#[test]
fn unix_peer_without_role_is_window_only_for_the_own_user() {
    let me = myrtana_memlock::current_euid();
    let d = window_dispatcher();
    let own = Peer {
        role: None,
        peer_sid: None,
        peer_uid: Some(me),
    };
    let other = Peer {
        peer_uid: Some(me.wrapping_add(1)),
        ..own.clone()
    };
    let unknown = Peer {
        peer_uid: None,
        ..own.clone()
    };
    assert!(peer_is_window(Some(&own)));
    assert_eq!(reply(&d, Some(&own)), r#"{"ok":true,"v":1}"#);
    assert!(!peer_is_window(Some(&other)));
    assert_eq!(
        reply(&d, Some(&other)),
        r#"{"ok":false,"code":"FORBIDDEN_ROLE"}"#
    );
    assert!(!peer_is_window(Some(&unknown)));
    assert_eq!(
        reply(&d, Some(&unknown)),
        r#"{"ok":false,"code":"FORBIDDEN_ROLE"}"#
    );
}

// -------------------------------------------------------------------------------- Windows

/// The ids of the `forbidden` records with a SID and no role (the Windows rule).
#[cfg(windows)]
fn sid_record_ids() -> Vec<String> {
    records("forbidden")
        .into_iter()
        .filter(|r| {
            r.text('a').is_none() && r.text('b').is_some() && r.id.starts_with("forbidden_")
        })
        .map(|r| r.id)
        .collect()
}

/// The records with a SID and no role, each in a child process with `MYRTANA_SIDS_WINDOW` of the
/// record (the process environment is read by `peer_is_window`). The same function is the body
/// of the child: it runs one record, named by `MYRT236_CASE`.
#[cfg(windows)]
#[test]
fn forbidden_sid_records_windows() {
    if let Ok(id) = std::env::var("MYRT236_CASE") {
        let r = record(&id);
        let p = peer(None, r.text('b').as_deref());
        let d = window_dispatcher();
        assert_eq!(
            peer_is_window(Some(&p)),
            r.req_text('d') == "1",
            "{} decision",
            r.id
        );
        assert_eq!(reply(&d, Some(&p)), r.req_text('e'), "{} reply", r.id);
        assert_eq!(reply(&d, None), r.req_text('f'), "{} reply 0", r.id);
        return;
    }
    let ids = sid_record_ids();
    assert_eq!(ids.len(), 8, "{ids:?}");
    let exe = std::env::current_exe().expect("test binary path");
    for id in ids {
        let r = record(&id);
        let mut cmd = std::process::Command::new(&exe);
        cmd.args(["--exact", "forbidden_sid_records_windows", "--nocapture"])
            .env("MYRT236_CASE", &id);
        match r.text('c') {
            Some(env) => cmd.env("MYRTANA_SIDS_WINDOW", env),
            None => cmd.env_remove("MYRTANA_SIDS_WINDOW"),
        };
        let out = cmd.output().expect("child test process");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "{id}: {stdout} {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// Windows: a peer of the own account is the window when no list is set; another SID is not.
/// The own SID is real; the other is the synthetic one. The body runs in a child process of this
/// test binary without the variable (`MYRT236_OWN=1`); the same function is the parent.
#[cfg(windows)]
#[test]
fn windows_own_account_is_window_without_list() {
    if std::env::var("MYRT236_OWN").as_deref() == Ok("1") {
        let own = myrtana_memlock::current_user_sid().expect("own SID");
        let d = window_dispatcher();
        let p_own = peer(None, Some(&own));
        assert!(peer_is_window(Some(&p_own)));
        assert_eq!(reply(&d, Some(&p_own)), r#"{"ok":true,"v":1}"#);
        let p_other = peer(None, Some(SID_A));
        assert!(!peer_is_window(Some(&p_other)));
        assert_eq!(
            reply(&d, Some(&p_other)),
            r#"{"ok":false,"code":"FORBIDDEN_ROLE"}"#
        );
        return;
    }
    let exe = std::env::current_exe().expect("test binary path");
    let out = std::process::Command::new(exe)
        .args([
            "--exact",
            "windows_own_account_is_window_without_list",
            "--nocapture",
        ])
        .env_remove("MYRTANA_SIDS_WINDOW")
        .env("MYRT236_OWN", "1")
        .output()
        .expect("child test process");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "{stdout} {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
