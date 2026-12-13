//! DDL of `keys.sqlite` v2, byte for byte as in the Python reference.
//!
//! Source: `crypto/v2/storage.py`, `_SCHEMA` (lines 391-408: `meta`, `prekeys`) and
//! `PROTOCOL_A_SCHEMA` (lines 444-559: the other 14 tables and the index
//! `messages_by_contact_ts`); the same text is in `docs/keystore-format-v2.md`, section 1.2
//! (no difference between the document and Python was found). The texts are copied from the
//! Python literals by a script, whitespace and line breaks included: SQLite keeps them in
//! `sqlite_master.sql`, and the dump of a Rust database is compared with the dump of a Python one.
//! Do not reformat. The `IF NOT EXISTS` of the second script is kept as in Python (SQLite does
//! not store it in `sqlite_master`).
//!
//! Tables: 16. Four of them have a rowid (`alice_pool`, `epoch_keys`, `time_floor`,
//! `err_throttle`), twelve are `WITHOUT ROWID`. No foreign keys, triggers or views.

/// `storage.py` `_SCHEMA`: `meta` and `prekeys`.
pub(crate) const SCHEMA: &str = r#"
CREATE TABLE meta (
    name  TEXT PRIMARY KEY,
    value BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE prekeys (
    contact_id BLOB NOT NULL CHECK (length(contact_id) = 32),
    key_id     BLOB NOT NULL CHECK (length(key_id) = 4),
    nonce      BLOB NOT NULL CHECK (length(nonce) = 12),
    ciphertext BLOB NOT NULL CHECK (length(ciphertext) = 48),
    status     TEXT NOT NULL CHECK (status IN ('ACTIVE', 'DEPRECATED', 'USED')),
    row_mac    BLOB NOT NULL CHECK (length(row_mac) = 32),
    deprecated_at_ms INTEGER CHECK (deprecated_at_ms IS NULL OR deprecated_at_ms >= 0),
    ver        INTEGER NOT NULL CHECK (ver >= 1),
    used_at_ms INTEGER CHECK (used_at_ms IS NULL OR used_at_ms >= 0),
    PRIMARY KEY (contact_id, key_id)
) WITHOUT ROWID;
"#;

/// `storage.py` `PROTOCOL_A_SCHEMA`: the 14 protocol tables and one index.
pub(crate) const PROTOCOL_A_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS alice_pool (
    contact_id  BLOB NOT NULL CHECK (length(contact_id) = 32),
    key_id      BLOB NOT NULL CHECK (length(key_id) = 4),
    nonce_a     BLOB NOT NULL CHECK (length(nonce_a) = 32),
    nonce       BLOB NOT NULL CHECK (length(nonce) = 12),
    ciphertext  BLOB NOT NULL CHECK (length(ciphertext) = 48),
    status      TEXT NOT NULL CHECK (status IN ('AVAILABLE', 'USED', 'DEPRECATED')),
    row_mac     BLOB NOT NULL CHECK (length(row_mac) = 32),
    ver         INTEGER NOT NULL CHECK (ver >= 1),
    received_at_ms INTEGER NOT NULL CHECK (received_at_ms >= 0),
    deprecated_at_ms INTEGER CHECK (deprecated_at_ms IS NULL OR deprecated_at_ms >= 0),
    PRIMARY KEY (contact_id, key_id)
);
CREATE TABLE IF NOT EXISTS epoch_keys (
    contact_id      BLOB NOT NULL CHECK (length(contact_id) = 32),
    epoch_id        BLOB NOT NULL CHECK (length(epoch_id) = 16),
    last_msg_index  INTEGER NOT NULL CHECK (last_msg_index BETWEEN 0 AND 50),
    last_active_ms  INTEGER NOT NULL CHECK (last_active_ms >= 0),
    created_at_ms   INTEGER NOT NULL CHECK (created_at_ms >= 0),
    nonce           BLOB NOT NULL CHECK (length(nonce) = 12),
    ciphertext      BLOB NOT NULL CHECK (length(ciphertext) = 48),
    row_mac         BLOB NOT NULL CHECK (length(row_mac) = 32),
    ver             INTEGER NOT NULL CHECK (ver >= 1),
    PRIMARY KEY (contact_id, epoch_id)
);
CREATE TABLE IF NOT EXISTS time_floor (
    contact_id      BLOB PRIMARY KEY CHECK (length(contact_id) = 32),
    max_observed_ms INTEGER NOT NULL CHECK (max_observed_ms >= 0)
);
CREATE TABLE IF NOT EXISTS err_throttle (
    ik            BLOB PRIMARY KEY CHECK (length(ik) = 32),
    last_sent_ms  INTEGER NOT NULL CHECK (last_sent_ms >= 0)
);
CREATE TABLE IF NOT EXISTS nonce_cache (
    ik_a          BLOB NOT NULL CHECK (length(ik_a) = 32),
    nonce_a       BLOB NOT NULL CHECK (length(nonce_a) = 32),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (ik_a, nonce_a)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS rejected_contacts (
    ik_a          BLOB NOT NULL CHECK (length(ik_a) = 32),
    nonce_a       BLOB NOT NULL CHECK (length(nonce_a) = 32),
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (ik_a, nonce_a)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS bob_cooldown (
    ik_a          BLOB PRIMARY KEY CHECK (length(ik_a) = 32),
    started_at_ms INTEGER NOT NULL CHECK (started_at_ms >= 0)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS msg_id_cache (
    ik_s           BLOB NOT NULL CHECK (length(ik_s) = 32),
    msg_id         BLOB NOT NULL CHECK (length(msg_id) = 16),
    received_at_ms INTEGER NOT NULL CHECK (received_at_ms >= 0),
    created_at_ms  INTEGER NOT NULL CHECK (created_at_ms >= 0),
    ttl_base_ms    INTEGER NOT NULL,
    PRIMARY KEY (ik_s, msg_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS pending_requests (
    nonce_a       BLOB PRIMARY KEY CHECK (length(nonce_a) = 32),
    kind          INTEGER NOT NULL CHECK (kind IN (1, 4)),
    peer_ik       BLOB CHECK (peer_ik IS NULL OR length(peer_ik) = 32),
    opened_at_ms  INTEGER NOT NULL CHECK (opened_at_ms >= 0),
    expires_at_ms INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS outbound_pending (
    msg_id        BLOB PRIMARY KEY CHECK (length(msg_id) = 16),
    peer_ik       BLOB NOT NULL CHECK (length(peer_ik) = 32),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    status        TEXT NOT NULL
                  CHECK (status IN ('OPEN', 'CLOSED', 'EXPIRED_ON_RECIPIENT'))
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS pending_hard_reset (
    ik_a           BLOB PRIMARY KEY CHECK (length(ik_a) = 32),
    nonce_a        BLOB NOT NULL CHECK (length(nonce_a) = 32),
    created_at_ms  INTEGER NOT NULL CHECK (created_at_ms >= 0),
    received_at_ms INTEGER NOT NULL CHECK (received_at_ms >= 0),
    expires_at_ms  INTEGER NOT NULL,
    request        BLOB NOT NULL CHECK (length(request) IN (171, 3731)),
    ver            INTEGER NOT NULL CHECK (ver >= 1),
    row_mac        BLOB NOT NULL CHECK (length(row_mac) = 32)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS send_queue (
    contact_id    BLOB NOT NULL CHECK (length(contact_id) = 32),
    msg_id        BLOB NOT NULL CHECK (length(msg_id) = 16),
    status        TEXT NOT NULL CHECK (status IN ('WAITING_KEYS', 'EXPIRED')),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    payload       BLOB CHECK (payload IS NULL OR length(payload) >= 28),
    ver           INTEGER NOT NULL CHECK (ver >= 1),
    row_mac       BLOB NOT NULL CHECK (length(row_mac) = 32),
    CHECK ((status = 'WAITING_KEYS') = (payload IS NOT NULL)),
    PRIMARY KEY (contact_id, msg_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS contacts (
    ik            BLOB PRIMARY KEY CHECK (length(ik) = 32),
    onion_index   BLOB NOT NULL UNIQUE CHECK (length(onion_index) = 32),
    onion_address BLOB NOT NULL CHECK (length(onion_address) = 90),
    display_name  BLOB NOT NULL CHECK (length(display_name) BETWEEN 29 AND 284),
    added_at_ms   INTEGER NOT NULL CHECK (added_at_ms >= 0),
    ver           INTEGER NOT NULL CHECK (ver >= 1),
    row_mac       BLOB NOT NULL CHECK (length(row_mac) = 32)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS messages (
    contact_ik BLOB NOT NULL CHECK (length(contact_ik) = 32),
    msg_id     BLOB NOT NULL CHECK (length(msg_id) = 16),
    direction  TEXT NOT NULL CHECK (direction IN ('IN', 'OUT')),
    status     TEXT NOT NULL CHECK ((direction = 'IN' AND status = 'RECEIVED')
                                    OR (direction = 'OUT' AND status IN ('SENT', 'DELIVERED'))),
    ts_ms      INTEGER NOT NULL CHECK (ts_ms >= 0),
    body       BLOB NOT NULL CHECK (length(body) BETWEEN 29 AND 4124),
    row_mac    BLOB NOT NULL CHECK (length(row_mac) = 32),
    PRIMARY KEY (contact_ik, msg_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS messages_by_contact_ts ON messages (contact_ik, ts_ms);
"#;

/// The 16 tables created by [`SCHEMA`] and [`PROTOCOL_A_SCHEMA`], in creation order.
#[allow(dead_code)] // used by the layout check of stage 4.3 and by the tests
pub(crate) const TABLES: [&str; 16] = [
    "meta",
    "prekeys",
    "alice_pool",
    "epoch_keys",
    "time_floor",
    "err_throttle",
    "nonce_cache",
    "rejected_contacts",
    "bob_cooldown",
    "msg_id_cache",
    "pending_requests",
    "outbound_pending",
    "pending_hard_reset",
    "send_queue",
    "contacts",
    "messages",
];

/// `storage.py:245` `FORMAT_VERSION`; stored in `meta.format_version` as a one-byte BLOB.
pub(crate) const FORMAT_VERSION: u8 = 2;
