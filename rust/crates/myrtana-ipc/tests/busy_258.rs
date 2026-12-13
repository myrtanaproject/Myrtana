//! Task 258: the text `ERR_CORE_BUSY` (deviation R55 from the Python text of `run_chat_ui.py`).
//! The core may be busy (for example, starting Tor), so the text says to try again later.
mod support_236;

use std::time::Duration;

use support_236::HangConn;

use myrtana_ipc::{ClientError, CoreClient, ERR_CORE_BUSY, Map};

#[test]
fn busy_text_is_the_new_text() {
    assert!(ERR_CORE_BUSY.contains("Try again in a few seconds."));
    assert!(!ERR_CORE_BUSY.contains("close the node window"));
    assert!(ERR_CORE_BUSY.contains("starting Tor"));
}

#[test]
fn busy_error_text_is_not_empty() {
    let text = ClientError::Busy.to_string();
    assert!(!text.is_empty());
    assert_eq!(text, ERR_CORE_BUSY);
}

/// The same way as in `busy_236.rs`: a connection that never answers.
#[test]
fn silent_core_returns_the_busy_text() {
    let mut c = CoreClient::with_connection("p", Box::new(HangConn::new()));
    let e = c
        .call_bounded("ping", Map::new(), Duration::from_millis(200))
        .expect_err("no answer");
    assert_eq!(e, ClientError::Busy);
    assert_eq!(e.to_string(), ERR_CORE_BUSY);
}
