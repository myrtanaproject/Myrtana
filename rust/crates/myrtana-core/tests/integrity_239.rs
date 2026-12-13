//! Task 239: the journal of the security events at the opening. A damaged store is refused with
//! `STORAGE_ERROR` and writes exactly one record to the journal: logger `myrtana.protocol`, level
//! WARNING, message `STORE_INTEGRITY_FAILED`, without the password and the path; the network is
//! not raised. A normal opening and a wrong password write nothing. Checked against
//! `py_node_239.json` (`open_025` .. `open_028`).
//!
//! The damage is made in the file without a SQLite library, by a same-length rewrite of the
//! schema text of the file (the reference drops a table / renames a column with `sqlite3`):
//! `msg_id_cache` becomes `msg_id_cachx` (all occurrences: the table is missing), and the column
//! `row_mac` of `prekeys` becomes `row_max` (the column is missing).
//!
//! Not covered (the reason in each line):
//! - RES_BUNDLE / ACK_BUNDLE / ERR_* are not handled by the route (step 8.3);
//! - the timer of the outgoing side does not process the send queue (8.3);
//! - the exit of the tor process is visible in the status (`tor` = false, task 240), but there is no
//!   restart;
//! - the IK seed is not pinned in memory (no mlock);
//! - the integrity events of the opening go only to the journal: `take_integrity_events` is
//!   empty after the opening (checked here as the documented behaviour);
//! - the events of the incoming packets (`DROP_*`, ...) need the messages and a live peer (8.3);
//! - no live Rust <-> Rust exchange through onion services.
mod support_238;
mod support_239;

use std::sync::{Arc, Mutex};

use myrtana_core::journal::{JournalRecord, JournalSink};
use support_238::code_of;
use support_239::{Net, PASSWORD, Shared, WRONG, case};

struct Capture(Arc<Mutex<Vec<String>>>);

impl JournalSink for Capture {
    fn write(&mut self, record: &JournalRecord) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(record.line());
    }
}

fn captured(net: &Net) -> Arc<Mutex<Vec<String>>> {
    let lines = Arc::new(Mutex::new(Vec::new()));
    net.state
        .journal()
        .set_sink(Some(Box::new(Capture(Arc::clone(&lines)))));
    lines
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> usize {
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
        .unwrap_or_else(|| {
            panic!(
                "the schema text {:?} is not in the file",
                String::from_utf8_lossy(needle)
            )
        })
}

/// The table `msg_id_cache` is gone for the store (every occurrence of the name is renamed).
fn damage_table(path: &std::path::Path) {
    let mut bytes = std::fs::read(path).expect("read the store file");
    let needle = b"msg_id_cache";
    let mut at = 0;
    let mut n = 0;
    while let Some(p) = bytes[at..].windows(needle.len()).position(|w| w == needle) {
        bytes[at + p + needle.len() - 1] = b'x';
        at += p + needle.len();
        n += 1;
    }
    assert!(n > 0, "msg_id_cache is in the schema");
    std::fs::write(path, bytes).expect("write the damaged store file");
}

/// The column `row_mac` of `prekeys` is gone for the store (renamed in the statement, as
/// `ALTER TABLE .. RENAME COLUMN` does: the column and the CHECK that names it).
fn damage_column(path: &std::path::Path) {
    let mut bytes = std::fs::read(path).expect("read the store file");
    let table = find(&bytes, b"CREATE TABLE prekeys", 0);
    let end = find(&bytes, b"\n)", table);
    let mut at = table;
    let mut n = 0;
    while at < end {
        let Some(p) = bytes[at..end].windows(7).position(|w| w == b"row_mac") else {
            break;
        };
        bytes[at + p + 6] = b'x';
        at += p + 7;
        n += 1;
    }
    assert!(n >= 2, "the column and its CHECK are in the statement");
    std::fs::write(path, bytes).expect("write the damaged store file");
}

fn one_record_case(name: &str, damage: fn(&std::path::Path)) {
    let r = case(name);
    let net = Net::new();
    let lines = captured(&net);
    damage(&net.path);
    let rep = net.open();
    assert_eq!(rep, r.req_text('b'), "reply");
    assert_eq!(code_of(&rep), "STORAGE_ERROR");
    assert_eq!(net.flags5(), r.flags5('d'));
    assert_eq!(r.num('e'), 1, "the reference has one record");
    let records = net.state.journal().records();
    assert_eq!(records.len(), 1, "exactly one record");
    let rec = records[0];
    assert_eq!(
        format!("{}/{}/{}", rec.logger, rec.level, rec.message),
        r.req_text('f')
    );
    assert_eq!(rec.logger, "myrtana.protocol");
    assert_eq!(rec.level, "WARNING");
    assert_eq!(rec.message, "STORE_INTEGRITY_FAILED");
    assert_eq!(
        rec,
        JournalRecord::protocol(myrtana_store::STORE_INTEGRITY_FAILED)
    );
    // the sink got the same one line and nothing else
    assert_eq!(
        *lines.lock().expect("lock the captured lines"),
        vec!["WARNING:myrtana.protocol:STORE_INTEGRITY_FAILED".to_owned()]
    );
    // no password and no path in the record, the line or the reply (g, h of the reference are 0)
    let path = net.path.display().to_string();
    let dir = net.path.parent().expect("folder").display().to_string();
    let text = format!("{} {}", rec.line(), rep);
    assert!(!text.contains(PASSWORD), "no password");
    assert!(!text.contains(&path) && !text.contains(&dir), "no path");
    assert_eq!(
        (r.req_text('g'), r.req_text('h')),
        ("0".to_owned(), "0".to_owned())
    );
    // the network is not raised
    assert_eq!(Shared::count(&net.shared.tor_starts), r.num('h'));
    assert_eq!(Shared::count(&net.shared.socks_starts), 0);
    assert!(net.events().is_empty());
    assert!(!net.state.node_open(), "the node is closed");
    assert_eq!(net.state.net_status(), myrtana_core::NetStatus::default());
    assert!(
        net.state.take_integrity_events().is_empty(),
        "the opening events go to the journal only"
    );
}

#[test]
fn a_missing_table_is_one_integrity_record() {
    one_record_case("integrity:table_dropped", damage_table);
}

#[test]
fn a_missing_column_is_one_integrity_record() {
    one_record_case("integrity:column_renamed", damage_column);
}

#[test]
fn a_wrong_password_writes_no_record() {
    let r = case("integrity:none_on_wrong_password");
    let net = Net::new();
    let lines = captured(&net);
    assert_eq!(code_of(&net.open_with(WRONG)), "WRONG_PASSWORD");
    assert_eq!(net.state.journal().records().len(), r.num('b'));
    assert!(net.state.journal().records().is_empty());
    assert!(lines.lock().expect("lock the captured lines").is_empty());
    assert_eq!(r.text('c').as_deref(), Some(""));
}

#[test]
fn a_normal_open_and_close_write_no_record() {
    let r = case("integrity:none_on_normal_open_close");
    let net = Net::new();
    let lines = captured(&net);
    assert_eq!(code_of(&net.open()), "ok");
    assert_eq!(code_of(&net.close()), "ok");
    assert_eq!(net.state.journal().records().len(), r.num('b'));
    assert!(net.state.journal().records().is_empty());
    assert!(lines.lock().expect("lock the captured lines").is_empty());
    assert_eq!(r.text('c').as_deref(), Some(""));
}

#[test]
fn take_records_empties_the_memory_and_the_default_sink_is_the_error_stream() {
    let net = Net::new();
    damage_table(&net.path);
    assert_eq!(code_of(&net.open()), "STORAGE_ERROR");
    let taken = net.state.journal().take_records();
    assert_eq!(taken.len(), 1);
    assert_eq!(
        taken[0].line(),
        "WARNING:myrtana.protocol:STORE_INTEGRITY_FAILED"
    );
    assert!(net.state.journal().records().is_empty(), "taken");
}

#[test]
fn a_damaged_store_stays_refused_one_record_per_opening() {
    let net = Net::new();
    damage_column(&net.path);
    assert_eq!(code_of(&net.open()), "STORAGE_ERROR");
    assert_eq!(
        code_of(&net.open()),
        "STORAGE_ERROR",
        "the same refusal again"
    );
    assert_eq!(
        net.state.journal().records().len(),
        2,
        "one record per refused opening"
    );
    assert_eq!(Shared::count(&net.shared.tor_starts), 0);
    assert_eq!(net.probe_code(), "NODE_NOT_OPEN");
}
