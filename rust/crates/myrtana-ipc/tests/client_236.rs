//! Task 236, step 7.5 (with 7.1): the core client over the channel. A command goes through the
//! real channel of the platform (named pipe / Unix socket) to a `serve` loop with the dispatcher
//! of the reference and comes back; a core error is `ClientError::Core` with its code; the
//! window-only command is allowed for the own account and refused by role over an in-memory
//! connection. Cross-platform.
mod support_236;

use std::sync::Arc;
use std::thread::JoinHandle;

use support_236::{mem_pair_with, record, records, test_dispatcher, unique_name};

use myrtana_ipc::{
    CODE_BAD_ARG, CODE_FORBIDDEN_ROLE, CODE_INTERNAL, CODE_UNKNOWN_CMD, ClientError, CoreClient,
    CoreClientConnection, CoreError, DecodeError, Dispatcher, Handler, IpcError, Json,
    LocalConnection, LocalListener, MAX_REQUEST, Map, open_listener, serve, serve_connection,
    window_only,
};

fn args(pairs: &[(&str, Json)]) -> Map {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(*k, v.clone());
    }
    m
}

fn dispatcher() -> Dispatcher {
    let mut d = test_dispatcher();
    let w: Handler = window_only(Box::new(|_peer, _a| {
        let mut m = Map::new();
        m.insert("v", Json::Int(1));
        Ok(m)
    }));
    d.insert("w", w);
    d
}

struct Core {
    name: String,
    listener: Arc<dyn LocalListener>,
    serving: JoinHandle<Result<(), IpcError>>,
}

fn start_core(tag: &str) -> Core {
    let name = unique_name(tag);
    let listener: Arc<dyn LocalListener> =
        Arc::from(open_listener(&name, "core").expect("open the channel"));
    let l2 = Arc::clone(&listener);
    let serving = std::thread::spawn(move || serve(l2, &dispatcher(), None, 4));
    Core {
        name,
        listener,
        serving,
    }
}

impl Core {
    fn stop(self) {
        self.listener.close();
        let r = self.serving.join().expect("serve thread");
        assert_eq!(r, Ok(()), "serve ends normally when the receiver is closed");
    }
}

#[test]
fn client_gets_the_answer_of_the_core_through_the_channel() {
    let core = start_core("answer");
    let mut c = CoreClient::new(core.name.clone());
    assert!(!c.is_connected());
    c.connect().expect("connect");
    assert!(c.is_connected());
    c.connect().expect("a connected client stays as it is");

    let r = c.call("ping", Map::new()).expect("ping");
    assert_eq!(r.get("ok"), Some(&Json::Bool(true)));
    assert_eq!(r.get("pong"), Some(&Json::Bool(true)));
    assert_eq!(r.len(), 2);

    let r = c
        .call("arg", args(&[("x", Json::from("\u{414}"))]))
        .expect("arg");
    assert_eq!(r.get("x"), Some(&Json::from("\u{414}")));

    let r = c.call("none", Map::new()).expect("none");
    assert_eq!(r.len(), 1);
    assert_eq!(r.get("ok"), Some(&Json::Bool(true)));

    // L8: the process of the core (this process) holds the channel
    assert_eq!(c.server_pid(), Some(std::process::id()));
    c.close();
    assert!(!c.is_connected());
    assert_eq!(c.server_pid(), None);
    core.stop();
}

#[test]
fn core_errors_are_client_errors_with_a_code() {
    let core = start_core("errors");
    let mut c = CoreClient::new(core.name.clone());
    c.connect().expect("connect");
    let cases: [(&str, Map, &str); 6] = [
        ("coreerr", Map::new(), "SOME_CODE"),
        ("nope", Map::new(), CODE_UNKNOWN_CMD),
        ("ping", args(&[("extra", Json::Int(1))]), CODE_BAD_ARG),
        ("arg", Map::new(), CODE_BAD_ARG),
        ("boom", Map::new(), CODE_INTERNAL),
        ("big", Map::new(), CODE_INTERNAL),
    ];
    for (cmd, a, code) in cases {
        let e = c.call(cmd, a).expect_err(cmd);
        assert_eq!(e, ClientError::Core(CoreError::new(code)), "{cmd}");
        assert_eq!(e.code(), Some(code), "{cmd}");
        assert_eq!(e.to_string(), code, "{cmd}");
    }
    // the connection still works after core errors
    assert!(c.call("ping", Map::new()).is_ok());
    c.close();
    core.stop();
}

#[test]
fn request_over_the_limit_fails_on_the_client_and_keeps_the_connection() {
    let core = start_core("limit");
    let mut c = CoreClient::new(core.name.clone());
    c.connect().expect("connect");
    let big = args(&[("x", Json::Str("a".repeat(MAX_REQUEST)))]);
    let e = c.call("arg", big).expect_err("over the limit");
    assert_eq!(
        e,
        ClientError::Channel(IpcError::Channel("message exceeds the limit".into()))
    );
    assert_eq!(e.code(), None);
    assert!(c.call("ping", Map::new()).is_ok());
    c.close();
    core.stop();
}

#[test]
fn clients_one_after_another_are_served() {
    let core = start_core("seq");
    for i in 0..3 {
        let mut c = CoreClient::new(core.name.clone());
        c.connect().expect("connect");
        let r = c.call("arg", args(&[("x", Json::Int(i))])).expect("arg");
        assert_eq!(r.get("x"), Some(&Json::Int(i)));
        c.close();
    }
    core.stop();
}

#[test]
fn window_only_command_is_allowed_for_the_own_account_on_the_real_channel() {
    // the peer has no role on the real channel: the own SID (Windows) / the own user (Unix) is
    // the window
    let core = start_core("window");
    let mut c = CoreClient::new(core.name.clone());
    c.connect().expect("connect");
    let r = c.call("w", Map::new()).expect("window-only command");
    assert_eq!(r.get("v"), Some(&Json::Int(1)));
    c.close();
    core.stop();
}

#[test]
fn connect_without_a_core_fails_with_a_channel_error() {
    let mut c = CoreClient::new(unique_name("absent"));
    let e = c.connect().expect_err("nobody listens");
    assert!(e.is_channel());
    assert!(!c.is_connected());
    assert_eq!(
        c.call("ping", Map::new())
            .expect_err("not connected")
            .code(),
        Some("NOT_CONNECTED")
    );
}

/// An in-memory connection to `serve_connection` with the given role of the peer.
fn mem_core(role: Option<&str>, with_w: bool) -> (CoreClient, JoinHandle<Result<(), IpcError>>) {
    let (client, server) = mem_pair_with(role, None);
    let serving = std::thread::spawn(move || {
        let conn: Arc<dyn LocalConnection> = Arc::new(server);
        let d = if with_w {
            dispatcher()
        } else {
            test_dispatcher()
        };
        serve_connection(conn, &d, None, None)
    });
    (
        CoreClient::with_connection("mem", Box::new(client)),
        serving,
    )
}

#[test]
fn window_only_command_by_role_over_a_connection() {
    for (role, allowed) in [
        (Some("window"), true),
        (Some("core"), false),
        (Some("channel"), false),
        (None, false),
    ] {
        let (mut c, serving) = mem_core(role, true);
        let r = c.call("w", Map::new());
        if allowed {
            assert_eq!(r.expect("window").get("v"), Some(&Json::Int(1)), "{role:?}");
        } else {
            let e = r.expect_err("not the window");
            assert_eq!(e.code(), Some(CODE_FORBIDDEN_ROLE), "{role:?}");
        }
        // an ordinary command is open for all
        assert!(c.call("ping", Map::new()).is_ok(), "{role:?}");
        c.close();
        assert_eq!(serving.join().expect("serve thread"), Ok(()), "{role:?}");
    }
}

#[test]
fn replies_that_are_not_ok_objects_are_client_errors() {
    // a scripted core: replies from the list, one per request
    let replies: [(&str, Result<&str, DecodeError>); 5] = [
        (r#"{"ok":false}"#, Ok(CODE_INTERNAL)),
        (r#"{"ok":false,"code":5}"#, Ok("5")),
        (r#"{"ok":false,"code":null}"#, Ok("None")),
        (r#"[1]"#, Err(DecodeError::NotObject)),
        (r#"not json"#, Err(DecodeError::Invalid)),
    ];
    for (text, want) in replies {
        let (client, server) = mem_pair_with(None, None);
        let t = std::thread::spawn(move || {
            server.recv_bytes().expect("request");
            server.send_bytes(text.as_bytes()).expect("reply");
        });
        let conn = CoreClientConnection::new(Box::new(client));
        let e = conn.call("x", Map::new()).expect_err(text);
        match want {
            Ok(code) => assert_eq!(e, ClientError::Core(CoreError::new(code)), "{text}"),
            Err(d) => assert_eq!(e, ClientError::BadReply(d), "{text}"),
        }
        t.join().expect("scripted core");
    }
}

#[test]
fn client_error_records_of_the_reference() {
    // dispatch_020: a client that is not connected
    let c = CoreClient::new("p");
    let e = c.call("ping", Map::new()).expect_err("not connected");
    assert_eq!(e.to_string(), record("dispatch_020").req_text('b'));
    // the codes of the dispatcher answers seen by the client
    let (mut c, serving) = mem_core(Some("window"), false);
    let mut n = 0;
    for r in records("dispatch") {
        let Ok(req) = String::from_utf8(r.req_bytes('a').to_vec()) else {
            continue; // not UTF-8: nothing to send as a request object
        };
        let Some(Json::Obj(mut obj)) = Json::parse(&req) else {
            continue;
        };
        let Some(Json::Str(cmd)) = obj.remove("cmd") else {
            continue;
        };
        let want = Json::parse(&r.req_text('b')).expect("reply is JSON");
        let Json::Obj(want) = want else {
            panic!("{}: reply is not an object", r.id)
        };
        n += 1;
        match c.call(&cmd, obj) {
            Ok(reply) => assert_eq!(Json::Obj(reply), Json::Obj(want), "{}", r.id),
            Err(e) => {
                let code = want.get("code").and_then(Json::as_str).expect("code");
                assert_eq!(e.code(), Some(code), "{}", r.id);
            }
        }
    }
    assert!(n >= 8, "{n}");
    c.close();
    assert_eq!(serving.join().expect("serve thread"), Ok(()));
}
