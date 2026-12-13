//! The journal of the core (task 239): the security events of Python's logger
//! `myrtana.protocol` (`protocol_a.security_event`, `storage.py` `_log.warning`): level WARNING,
//! the message is only the event code (`STORE_INTEGRITY_FAILED`, `DROP_TYPE`, ...).
//!
//! A record carries only `&'static str` codes: no password, key, path, address, IK, nonce,
//! msg_id or packet content can reach the journal by construction.
//!
//! The records go to the sink (by default [`StderrSink`]: one line per record, the Python
//! `logging.BASIC_FORMAT` `LEVEL:logger:message`) and the last [`JOURNAL_KEEP`] records stay in
//! memory ([`Journal::records`], [`Journal::take_records`]).

use std::collections::VecDeque;
use std::fmt;
use std::io::Write as _;
use std::sync::{Arc, Mutex};

use crate::node::lock;

/// The logger of the security events (`logging.getLogger("myrtana.protocol")`).
pub const LOGGER_PROTOCOL: &str = "myrtana.protocol";
/// The level of the security events (`_log.warning`).
pub const LEVEL_WARNING: &str = "WARNING";
/// The number of records kept in memory (the oldest go first).
pub const JOURNAL_KEEP: usize = 256;

/// One journal record: the logger, the level and the message (the event code only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalRecord {
    pub logger: &'static str,
    pub level: &'static str,
    pub message: &'static str,
}

impl JournalRecord {
    /// A WARNING record of `myrtana.protocol` with the event code `code`.
    pub fn protocol(code: &'static str) -> Self {
        JournalRecord {
            logger: LOGGER_PROTOCOL,
            level: LEVEL_WARNING,
            message: code,
        }
    }

    /// The line of the record: `WARNING:myrtana.protocol:STORE_INTEGRITY_FAILED`.
    pub fn line(&self) -> String {
        format!("{}:{}:{}", self.level, self.logger, self.message)
    }
}

impl fmt::Display for JournalRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.level, self.logger, self.message)
    }
}

/// Where the records go besides the memory.
pub trait JournalSink: Send {
    fn write(&mut self, record: &JournalRecord);
}

/// The default sink: [`JournalRecord::line`] to the standard error stream (errors ignored).
#[derive(Debug, Clone, Copy, Default)]
pub struct StderrSink;

impl JournalSink for StderrSink {
    fn write(&mut self, record: &JournalRecord) {
        let _ = writeln!(std::io::stderr().lock(), "{}", record.line());
    }
}

struct Inner {
    kept: Mutex<VecDeque<JournalRecord>>,
    sink: Mutex<Option<Box<dyn JournalSink>>>,
}

/// The journal of one core state; clones share the records and the sink.
#[derive(Clone)]
pub struct Journal {
    inner: Arc<Inner>,
}

impl fmt::Debug for Journal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Journal(records={})", lock(&self.inner.kept).len())
    }
}

impl Default for Journal {
    fn default() -> Self {
        Self::new()
    }
}

impl Journal {
    /// A journal with the [`StderrSink`].
    pub fn new() -> Self {
        Self::with_sink(Some(Box::new(StderrSink)))
    }

    /// A journal with the given sink (`None`: memory only).
    pub fn with_sink(sink: Option<Box<dyn JournalSink>>) -> Self {
        Journal {
            inner: Arc::new(Inner {
                kept: Mutex::new(VecDeque::new()),
                sink: Mutex::new(sink),
            }),
        }
    }

    /// Replaces the sink (`None`: memory only).
    pub fn set_sink(&self, sink: Option<Box<dyn JournalSink>>) {
        *lock(&self.inner.sink) = sink;
    }

    /// Writes one record.
    pub fn write(&self, record: JournalRecord) {
        {
            let mut kept = lock(&self.inner.kept);
            if kept.len() >= JOURNAL_KEEP {
                kept.pop_front();
            }
            kept.push_back(record);
        }
        if let Some(sink) = lock(&self.inner.sink).as_mut() {
            sink.write(&record);
        }
    }

    /// `security_event(code)`: a WARNING record of `myrtana.protocol`.
    pub fn event(&self, code: &'static str) {
        self.write(JournalRecord::protocol(code));
    }

    /// A copy of the records kept in memory, oldest first.
    pub fn records(&self) -> Vec<JournalRecord> {
        lock(&self.inner.kept).iter().copied().collect()
    }

    /// The records kept in memory, removed.
    pub fn take_records(&self) -> Vec<JournalRecord> {
        lock(&self.inner.kept).drain(..).collect()
    }
}
