//! Task 236, step 7.3: the Windows named pipe and the SID check of the peer, on a REAL pipe,
//! against the records `peer_pipe`, `pipe_acc`, `unavail` (bad SIDs) and `const_016`. Windows
//! only (`#![cfg(windows)]`); on other platforms see `channel_unix_236.rs`.
//!
//! The pipe is created by this process, so the owner of the server process is the current user:
//! the server list `[own SID]` gives a connection, `[SID_A]` a refusal (synthetic SIDs of the
//! reference).
#![cfg(windows)]
mod support_236;

use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use support_236::{SID_A, SID_B, record, test_dispatcher, unique_name};

use myrtana_ipc::pipe_win::{
    CONNECT_TIMEOUT_MS, PIPE_PREFIX, PipeConnection, PipeListener, connect, current_user_sid,
};
use myrtana_ipc::{
    ClientError, CoreClient, CoreClientConnection, IpcError, Json, LocalConnection, LocalListener,
    Map, serve,
};

fn own_sid() -> String {
    current_user_sid().expect("own SID")
}

type Acceptor = std::thread::JoinHandle<Result<Box<dyn LocalConnection>, IpcError>>;

/// A listener with `allowed` client SIDs and a thread that accepts one connection.
fn listener_with_acceptor(
    tag: &str,
    allowed: Option<&[String]>,
) -> (String, Arc<PipeListener>, Acceptor) {
    let name = unique_name(tag);
    let l = Arc::new(PipeListener::new(&name, allowed).expect("create the pipe"));
    let l2 = Arc::clone(&l);
    let t = std::thread::spawn(move || l2.accept());
    (name, l, t)
}

fn connect_default(name: &str, sids: Option<&[String]>) -> Result<PipeConnection, IpcError> {
    connect(name, 10_000, sids)
}

#[test]
fn constants_match_the_reference() {
    assert_eq!(PIPE_PREFIX, record("const_016").req_text('b'));
    assert_eq!(PIPE_PREFIX, r"\\.\pipe\");
    assert_eq!(CONNECT_TIMEOUT_MS, 5000);
}

#[test]
fn own_sid_is_allowed_and_server_pid_is_own_pid() {
    // peer_pipe_000: same_user_default -> connected, server_pid equals own pid
    let r0 = record("peer_pipe_000");
    assert_eq!(r0.req_text('a'), "same_user_default");
    assert_eq!(r0.req_text('b'), "connected");
    assert_eq!(r0.req_text('c'), "1");
    let (name, l, t) = listener_with_acceptor("own", None);
    let client = connect_default(&name, None).expect("own account is allowed");
    let server = t.join().expect("accept thread").expect("server end");
    assert_eq!(client.server_pid(), Some(std::process::id()));
    // peer_pipe_001: the SID of the client seen by the server end is the current user
    let r1 = record("peer_pipe_001");
    assert_eq!(r1.req_text('b'), "same");
    assert_eq!(server.peer_sid(), Some(own_sid()));
    assert_eq!(server.server_pid(), None, "the server end does not know it");
    // messages go both ways
    client.send_bytes(b"ping-1").expect("send");
    assert_eq!(server.recv_bytes().expect("recv"), b"ping-1");
    server.send_bytes(b"pong-1").expect("send");
    assert_eq!(client.recv_bytes().expect("recv"), b"pong-1");
    client.close();
    server.close();
    l.close();
}

#[test]
fn peer_pipe_records_of_the_allowed_server_list() {
    let own = own_sid();
    for (id, list) in [
        ("peer_pipe_002", vec![own.clone()]),
        ("peer_pipe_003", vec![own.clone(), SID_B.to_owned()]),
        ("peer_pipe_004", vec![SID_A.to_owned()]),
        ("peer_pipe_005", vec![SID_A.to_owned(), SID_B.to_owned()]),
    ] {
        let r = record(id);
        let want = r.req_text('b');
        let (name, l, t) = listener_with_acceptor("list", None);
        let got = connect_default(&name, Some(&list));
        if want == "connected" {
            assert_eq!(r.req_text('c'), "1", "{id}");
            let c = got.unwrap_or_else(|e| panic!("{id}: {e}"));
            assert_eq!(c.server_pid(), Some(std::process::id()), "{id}");
            c.close();
        } else {
            let e = got.err().unwrap_or_else(|| panic!("{id}: must be refused"));
            assert_eq!(e, IpcError::Channel(want), "{id}");
            assert_eq!(
                e.message(),
                "channel server is not in the list of allowed SIDs"
            );
            assert!(!e.message().contains(SID_A) && !e.message().contains(&own));
        }
        l.close();
        // the acceptor ends: with a connection (the client had connected at pipe level) or
        // with "channel closed"
        t.join().expect("accept thread").ok();
    }
}

#[test]
fn listener_for_a_foreign_sid_only_gives_no_connection() {
    // pipe_acc_000: the listener of [SID_A] does not return a connection to the current user,
    // the client (own account, the server is own) connects at the pipe level
    let r = record("pipe_acc_000");
    assert_eq!(r.req_text('a'), "listener_foreign_sid_only");
    assert_eq!(r.req_text('b'), "refused (no connection returned)");
    assert_eq!(r.req_text('c'), "client connected (pipe level)");

    let name = unique_name("acc");
    let allowed = vec![SID_A.to_owned()];
    let l = Arc::new(PipeListener::new(&name, Some(&allowed)).expect("create the pipe"));
    let (tx, rx) = mpsc::channel();
    let l2 = Arc::clone(&l);
    let acceptor = std::thread::spawn(move || {
        let r = l2.accept();
        let _ = tx.send(r.is_ok());
        r.err()
    });
    let client = connect_default(&name, None).expect("the client connects at the pipe level");
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(1)),
        Err(mpsc::RecvTimeoutError::Timeout),
        "accept must not return a connection"
    );
    // the server dropped the client: it reads an end of the channel, not a message
    let e = client.recv_bytes().expect_err("server dropped the client");
    assert!(e.is_channel(), "{e}");
    l.close();
    let end = acceptor.join().expect("accept thread").expect("an error");
    assert_eq!(end, IpcError::Channel("channel closed".into()));
}

#[test]
fn bad_server_lists_and_names_are_refused_before_any_pipe_work() {
    let t = |id: &str| record(id).req_text('c');
    // unavail_016: connect with an empty list; unavail_017: listener with a bad SID
    assert_eq!(
        record("unavail_016").req_text('b'),
        "connect_client(bad sids)"
    );
    let empty: Vec<String> = Vec::new();
    let e = connect(&unique_name("x"), 100, Some(&empty)).expect_err("empty list");
    assert_eq!(e, IpcError::Channel(t("unavail_016")));
    assert_eq!(
        record("unavail_017").req_text('b'),
        "open_listener(bad sids)"
    );
    let bad = vec!["bad".to_owned()];
    let e = PipeListener::new(&unique_name("x"), Some(&bad)).expect_err("bad SID");
    assert_eq!(e, IpcError::Channel(t("unavail_017")));
    // the same list for the client
    let e = connect(&unique_name("x"), 100, Some(&bad)).expect_err("bad SID");
    assert_eq!(e, IpcError::Channel(t("unavail_017")));
    // names
    for name in ["", "bad name!", &"a".repeat(129)] {
        let e = connect(name, 100, None).expect_err("bad name");
        assert_eq!(e.message(), "invalid channel name");
        let e = PipeListener::new(name, None).expect_err("bad name");
        assert_eq!(e.message(), "invalid channel name");
    }
}

#[test]
fn second_listener_on_a_taken_name_is_refused() {
    // FILE_FLAG_FIRST_PIPE_INSTANCE: no joining someone else's pipe
    let name = unique_name("first");
    let first = PipeListener::new(&name, None).expect("first");
    let e = PipeListener::new(&name, None).expect_err("name is taken");
    assert!(
        e.message().starts_with("channel creation (Win32 code "),
        "{}",
        e.message()
    );
    assert!(!e.message().contains(&name));
    first.close();
}

#[test]
fn second_client_is_served_after_the_idle_first_one() {
    let name = unique_name("idle");
    let l: Arc<dyn LocalListener> =
        Arc::new(PipeListener::new(&name, None).expect("create the pipe"));
    let l2 = Arc::clone(&l);
    let serving = std::thread::spawn(move || {
        serve(l2, &test_dispatcher(), Some(Duration::from_millis(400)), 4)
    });

    let c1 = CoreClientConnection::new(Box::new(connect_default(&name, None).expect("client 1")));
    let r = c1.call("ping", Map::new()).expect("first call of client 1");
    assert_eq!(r.get("pong"), Some(&Json::Bool(true)));

    // client 1 is idle now and holds the channel; client 2 waits for its turn
    let c2 = CoreClientConnection::new(Box::new(connect_default(&name, None).expect("client 2")));
    let t0 = Instant::now();
    let r = c2.call("ping", Map::new()).expect("client 2 is served");
    assert_eq!(r.get("pong"), Some(&Json::Bool(true)));
    assert!(t0.elapsed() < Duration::from_secs(20), "{:?}", t0.elapsed());

    // client 1 was dropped by the idle watchdog
    let e = c1.call("ping", Map::new()).expect_err("dropped");
    assert!(matches!(e, ClientError::Channel(_)), "{e:?}");

    c2.close();
    l.close();
    assert_eq!(serving.join().expect("serve thread"), Ok(()));
}

#[test]
fn closing_the_listener_ends_serve() {
    let name = unique_name("end");
    let l: Arc<dyn LocalListener> =
        Arc::new(PipeListener::new(&name, None).expect("create the pipe"));
    let l2 = Arc::clone(&l);
    let serving = std::thread::spawn(move || serve(l2, &test_dispatcher(), None, 4));
    // one client is served first
    let mut c = CoreClient::new(name);
    c.connect().expect("connect");
    assert!(c.call("ping", Map::new()).is_ok());
    c.close();
    std::thread::sleep(Duration::from_millis(100));
    l.close();
    let t0 = Instant::now();
    assert_eq!(serving.join().expect("serve thread"), Ok(()));
    assert!(t0.elapsed() < Duration::from_secs(10));
    // after the close, accept says so
    assert_eq!(
        l.accept().map(|_| ()).expect_err("closed"),
        IpcError::Channel("channel closed".into())
    );
}

#[test]
fn pipe_debug_output_has_no_name_and_no_sid() {
    let name = unique_name("dbg");
    let (name2, l, t) = {
        let l = Arc::new(PipeListener::new(&name, None).expect("create"));
        let l2 = Arc::clone(&l);
        (name.clone(), l, std::thread::spawn(move || l2.accept()))
    };
    let own = own_sid();
    let c = connect_default(&name2, None).expect("connect");
    let s = t.join().expect("accept thread").expect("server end");
    for text in [format!("{l:?}"), format!("{c:?}")] {
        assert!(!text.contains(&name2) && !text.contains(&own), "{text}");
    }
    c.close();
    s.close();
    l.close();
}
