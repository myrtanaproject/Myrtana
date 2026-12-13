//! Task 287 (F8 of the second audit): the bound of writing a response in `core_ipc`.
//!
//! The real channel of the platform (Windows: the named pipe; Unix: the socket). The first
//! client sends a series of requests with large responses and never reads: the channel buffer
//! fills and the write of a response blocks. Before task 287 the core then served nobody else;
//! now the write is aborted after the send timeout, the connection is dropped (counted by
//! `send_timeouts`) and the second client, waiting for its turn, is answered. The serving ends
//! with `Ok` (the core keeps working). Synthetic data only.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use myrtana_ipc::{
    CORE_IPC_SEND_TIMEOUT, CoreClient, Dispatcher, Handler, Json, LocalListener, MAX_REQUEST, Map,
    connect_client, encode, no_args, open_listener, send_timeouts, serve_with_send_timeout,
};

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn unique_name(tag: &str) -> String {
    format!(
        "myrt287-{}-{}-{tag}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    )
}

fn h(f: impl Fn(Map) -> Result<Map, myrtana_ipc::CoreError> + Send + Sync + 'static) -> Handler {
    Box::new(move |_peer, args| f(args))
}

/// `ping`, and `big`: a response just under `MAX_REQUEST`.
fn dispatcher() -> Dispatcher {
    let mut d = Dispatcher::new(Vec::new());
    d.insert(
        "ping",
        h(|a| {
            no_args(&a)?;
            let mut m = Map::new();
            m.insert("pong", Json::Bool(true));
            Ok(m)
        }),
    );
    d.insert(
        "big",
        h(|_| {
            let mut m = Map::new();
            m.insert("x", Json::from("z".repeat(MAX_REQUEST - 64).as_str()));
            Ok(m)
        }),
    );
    d
}

fn request(cmd: &str) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("cmd", Json::from(cmd));
    encode(&m).unwrap()
}

#[test]
fn send_timeout_is_five_seconds() {
    assert_eq!(CORE_IPC_SEND_TIMEOUT, Duration::from_secs(5));
}

#[test]
fn client_that_does_not_read_does_not_block_the_next_one() {
    let name = unique_name("hang");
    let listener: Arc<dyn LocalListener> =
        Arc::from(open_listener(&name, "core").expect("open the channel"));
    let before = send_timeouts();
    let send_timeout = Duration::from_secs(1);

    let l2 = Arc::clone(&listener);
    let server = std::thread::spawn(move || {
        let d = dispatcher();
        serve_with_send_timeout(l2, &d, None, 4, Some(send_timeout))
    });

    // The first client: many requests with large responses, nothing read.
    let held = connect_client(&name, "core").expect("first connect");
    let big = request("big");
    for _ in 0..64 {
        if held.send_bytes(&big).is_err() {
            break; // the core already dropped the connection
        }
    }

    // The second client waits for its turn and must be answered.
    let t0 = Instant::now();
    let mut c = CoreClient::new(name);
    c.connect().expect("second connect");
    let reply = c
        .call_bounded("ping", Map::new(), Duration::from_secs(15))
        .expect("the second client is answered");
    let dt = t0.elapsed();
    assert_eq!(reply.get("pong"), Some(&Json::Bool(true)));
    assert!(dt < Duration::from_secs(10), "{dt:?}");
    assert!(send_timeouts() > before, "the timeout is recorded");

    c.close();
    held.close();
    listener.close();
    let r = server.join().expect("server thread");
    assert!(r.is_ok(), "{r:?}");
}
