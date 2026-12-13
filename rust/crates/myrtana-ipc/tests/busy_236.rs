//! Task 236, step 7.5: `ERR_CORE_BUSY` and the 15 s bound of a call (`CALL_TIMEOUT_S`), against
//! the record `busy` of `py_ipc_236.json`. A core that does not answer gives
//! `ClientError::Busy` with the text of the reference; the client is then no longer connected, and
//! the next call is `NOT_CONNECTED`. Cross-platform (an in-memory connection and the real
//! channel of the platform).
mod support_236;

use std::sync::Arc;
use std::time::{Duration, Instant};

use support_236::{HangConn, record, test_dispatcher, unique_name};

use myrtana_ipc::{
    CALL_TIMEOUT_S, ClientError, CoreClient, CoreError, ERR_CORE_BUSY, LocalConnection,
    LocalListener, Map, bounded_call, open_listener, serve_connection,
};

#[test]
fn busy_record_matches_constants() {
    let r = record("busy_000");
    assert_eq!(r.num('a'), CALL_TIMEOUT_S);
    assert_eq!(CALL_TIMEOUT_S, 15);
    // The record keeps the Python text; the constant has the deliberate new text (R55).
    assert_eq!(
        r.req_text('b'),
        "The core did not answer. Another window may be connected to it (close the node window and try again), or the core is not running."
    );
    assert_eq!(
        ERR_CORE_BUSY,
        "The core did not answer. It may be busy (for example, starting Tor) or another window may be connected. Try again in a few seconds."
    );
    // exit code of the reference on this error: EXIT_FAILED (the command line is in cli_236.rs)
    assert_eq!(r.num('c'), 1);
}

#[test]
fn busy_error_text_is_the_reference_text_and_has_no_code() {
    let e = ClientError::Busy;
    assert_eq!(e.to_string(), ERR_CORE_BUSY);
    assert_eq!(e.code(), None);
}

#[test]
fn silent_core_gives_busy_then_not_connected() {
    let mut c = CoreClient::with_connection("p", Box::new(HangConn::new()));
    assert!(c.is_connected());
    let t0 = Instant::now();
    let e = c
        .call_bounded("ping", Map::new(), Duration::from_millis(300))
        .expect_err("no answer");
    let dt = t0.elapsed();
    assert_eq!(e, ClientError::Busy);
    assert_eq!(e.to_string(), ERR_CORE_BUSY);
    assert!(dt >= Duration::from_millis(300), "{dt:?}");
    assert!(dt < Duration::from_secs(5), "{dt:?}");
    // the connection was dropped
    assert!(!c.is_connected());
    // a second call: NOT_CONNECTED (core error with a code), at once
    let t1 = Instant::now();
    let e = c
        .call_bounded("ping", Map::new(), Duration::from_millis(300))
        .expect_err("not connected");
    assert_eq!(e, ClientError::Core(CoreError::new("NOT_CONNECTED")));
    assert_eq!(e.code(), Some("NOT_CONNECTED"));
    assert!(t1.elapsed() < Duration::from_millis(250));
    // the unbounded call is NOT_CONNECTED as well
    assert_eq!(
        c.call("ping", Map::new()).expect_err("not connected"),
        ClientError::Core(CoreError::new("NOT_CONNECTED"))
    );
}

/// The real bound: `call_default` waits `CALL_TIMEOUT_S` = 15 s.
#[test]
fn call_default_waits_fifteen_seconds() {
    let mut c = CoreClient::with_connection("p", Box::new(HangConn::new()));
    let t0 = Instant::now();
    let e = c.call_default("ping", Map::new()).expect_err("no answer");
    let dt = t0.elapsed();
    assert_eq!(e, ClientError::Busy);
    assert!(dt >= Duration::from_secs(CALL_TIMEOUT_S), "{dt:?}");
    assert!(dt < Duration::from_secs(CALL_TIMEOUT_S + 10), "{dt:?}");
    assert!(!c.is_connected());
}

#[test]
fn bounded_call_result_timeout_and_panic() {
    assert_eq!(bounded_call(|| 41 + 1, Duration::from_secs(5)), Some(42));
    let t0 = Instant::now();
    let slow = bounded_call(
        || {
            std::thread::sleep(Duration::from_millis(600));
            1
        },
        Duration::from_millis(100),
    );
    assert_eq!(slow, None);
    assert!(t0.elapsed() < Duration::from_millis(500));
    // a panic of the function is passed on to the caller
    let r = std::panic::catch_unwind(|| {
        bounded_call(|| -> u8 { panic!("synthetic") }, Duration::from_secs(5))
    });
    assert!(r.is_err());
}

/// The real channel: the core accepts the connection and never reads. After `Busy` the client
/// connects again and a responsive core answers.
#[test]
fn real_channel_core_that_does_not_answer_then_recovery() {
    let name = unique_name("busy");
    let listener: Arc<dyn LocalListener> =
        Arc::from(open_listener(&name, "core").expect("open the channel"));
    let l2 = Arc::clone(&listener);
    let core = std::thread::spawn(move || {
        // the first client is held without a read
        let held = l2.accept().expect("first client");
        // the second one is served
        let second: Arc<dyn LocalConnection> = Arc::from(l2.accept().expect("second client"));
        let d = test_dispatcher();
        serve_connection(second, &d, None, None).expect("serve the second client");
        held.close();
    });

    let mut c = CoreClient::new(name);
    c.connect().expect("first connect");
    let e = c
        .call_bounded("ping", Map::new(), Duration::from_millis(400))
        .expect_err("no answer");
    assert_eq!(e, ClientError::Busy);
    assert!(!c.is_connected());
    assert_eq!(
        c.call_bounded("ping", Map::new(), Duration::from_millis(400))
            .expect_err("not connected")
            .code(),
        Some("NOT_CONNECTED")
    );

    c.connect().expect("second connect");
    let reply = c
        .call_bounded("ping", Map::new(), Duration::from_secs(10))
        .expect("answer of the responsive core");
    assert_eq!(reply.get("pong"), Some(&myrtana_ipc::Json::Bool(true)));
    c.close();
    core.join().expect("core thread");
    listener.close();
}
