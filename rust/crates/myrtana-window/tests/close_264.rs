//! Task 264: closing the window with a node open must close the node; with no node open, nothing is sent.

use myrtana_window::close_on_exit_needed;

#[test]
fn open_node_is_closed_on_exit() {
    assert!(close_on_exit_needed(true));
}

#[test]
fn no_open_node_means_nothing_to_close() {
    assert!(!close_on_exit_needed(false));
}
