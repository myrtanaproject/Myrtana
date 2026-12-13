//! `keys.sqlite` v2: the key store of a node (`docs/keystore-format-v2.md`).
//!
//! Stage 4.1: the schema and the atomic creation of an empty file. Not here yet: the MAC rows of
//! `meta` (`kek_salt`, `meta_mac`, the six `*_state_mac`) and the field wrappers (stage 4.2),
//! opening and reading (4.3), writing (4.4), access rights (4.5), the writer lock (4.6).
//!
//! Stage 4.3 (task 208): read-only opening with the checks of `KeyStore.open` (module [`read`]).
//! No AEAD decryption yet (4.3-b). Task 209: the layout check at opening is the one of Python
//! (no stricter comparison), and the opening returns its [`IntegrityEvent`]s. Task 210: a refused
//! opening returns the events found before the refusal with the error
//! ([`StoreError::WithEvents`], [`StoreError::events`]).
//!
//! Task 207b: sealing and opening of the `epoch_keys` and `send_queue` blobs (module [`wrap`]).
//!
//! Task 212 (step 4.4, the core of writing): [`create_keystore`] creates a complete file format 2
//! (all `meta` rows); module [`write`] opens it for writing and runs the write transaction
//! ([`write::with_write_transaction`]) with the recomputation of the state MACs before `COMMIT`.
//! Task 212v: [`create_keystore_with_seeds`] (the `meta` row `node_seed_blob`), the garbage
//! collection and the tables without MAC in [`write`].
//!
//! Task 219 (step 4.9): the node marker `myrtana.id` and the search by it ([`node_marker`]), the
//! list of nodes `nodes.json` ([`node_list`]).

// Task 285 (SEC-13): `unsafe` only in `myrtana-memlock`.
#![forbid(unsafe_code)]

pub mod mac;
pub mod node_list;
pub mod node_marker;
pub mod read;
pub mod restored;
mod schema;
pub mod wrap;
pub mod write;

use std::fmt;
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags, TransactionBehavior};

/// Errors of the store.
#[derive(Debug)]
#[non_exhaustive]
pub enum StoreError {
    /// The target path already exists (`storage.py:1523`, `StorageError`).
    AlreadyExists,
    /// The path has no file name (for example, `..` or a root).
    InvalidPath,
    /// A file-system error (temporary file, `fsync`, hard link). The original `io::Error` is kept
    /// as is, except when the hard link fails because the file system does not support hard
    /// links: then the message says "creating the storage file requires hard links" (the kind is
    /// kept, the raw OS code is not). See [`hard_link_failure`].
    Io(io::Error),
    /// An SQLite error.
    Sqlite(rusqlite::Error),
    /// The file does not exist or is not a regular file (`storage.py:1602-1603`, `StorageError`).
    NotFound,
    /// The password was rejected before the file is touched (`normalize_password`,
    /// `storage.py:1601`, `ValueError`), or Argon2id rejected it. Display: the text of
    /// `myrtana_crypto::CryptoError` (`password: empty`, as Python).
    Crypto(myrtana_crypto::CryptoError),
    /// `CorruptedStoreError` with a constant Python text (for example `metadata cannot be read`,
    /// `metadata: invalid form`, `metadata: unknown format version`). Display: the text verbatim.
    Corrupted(&'static str),
    /// `StorageVersionError` (`storage.py:1618-1620`): `meta.format_version` is 1 (an earlier
    /// format). A subclass of `CorruptedStoreError` in Python.
    VersionChanged,
    /// `WrongPasswordError` (`storage.py:1627-1628`): `meta_mac` does not match (wrong password,
    /// substituted salt, version or MAC; not told apart).
    WrongPassword,
    /// `RowMacError(text, table=...)`: a row MAC or a state MAC does not match or is missing.
    /// `text` is the Python text verbatim (with `(rows: N)` where Python has it), `table` is
    /// `RowMacError.table`.
    RowMac { table: &'static str, text: String },
    /// The layout of the file does not match the format (`CorruptedStoreError`). `text` is a
    /// constant Python text. At opening: `protocol table is missing` or `protocol table column is
    /// missing` (`storage.py:1669`, `:1672`). `table layout does not match the format`
    /// (`storage.py:722`, `_layout_guard`) is reserved for the methods (4.4); the opening no
    /// longer produces it (task 209). `detail` names the table / column (Python has no detail);
    /// Display is `"{text}: {detail}"`.
    Layout { text: &'static str, detail: String },
    /// A refused opening together with the [`IntegrityEvent`]s that the opening found before the
    /// refusal (task 210): Python has already written them to the log at that point
    /// (`storage.py:3520-3522`, then the refusal). `source` is the refusal itself (never a
    /// `WithEvents`), `events` is never empty (an opening without events returns `source`
    /// unwrapped). Display, [`std::error::Error::source`] and
    /// [`is_integrity_failure`](Self::is_integrity_failure) are those of `source`; see
    /// [`events`](Self::events).
    WithEvents {
        source: Box<StoreError>,
        events: Vec<IntegrityEvent>,
    },
    /// `KeyNotFoundError(text)` of a write (task 212, [`write`]): the row is not there. The Python
    /// text verbatim (for example `pair (contact, Key_ID) not found`, `pool is empty: no AVAILABLE`).
    KeyNotFound(&'static str),
    /// `KeyExistsError(text)` of a write (task 212): the primary key is taken (an `IntegrityError` of
    /// the `INSERT`). The Python text verbatim (for example `send queue row is already written`).
    KeyExists(&'static str),
    /// A plain `StorageError(text)` of a write (task 212): for example `row version counter
    /// exhausted`, the pool limits of `alice_store_pool`. The Python text verbatim.
    Storage(&'static str),
    /// `ValueError(text)` of a write (task 212): an argument refused before the file is touched (or
    /// before the row is written). The Python text verbatim where Python has one.
    InvalidInput(&'static str),
    /// `cryptography.exceptions.InvalidTag` of a read inside a write (task 212: the pool blob of
    /// `alice_take_available`). Python has no text; Display is `invalid tag`.
    InvalidTag,
    /// Task 218 (step 4.8): the profile folder of the file is already open for writing in another
    /// process (or already in this process); the file was not opened. Python refuses in the UI
    /// layer (`ERR_NODE_OPEN_ELSEWHERE`, `node_lock`); there is no `storage.py` text.
    /// Display: `storage is already open in another window or process`.
    Locked,
}

/// `storage.py:631`: the code of the integrity event, the whole message of the Python log record
/// (logger `myrtana.protocol`, WARNING).
pub const STORE_INTEGRITY_FAILED: &str = "STORE_INTEGRITY_FAILED";

/// One `STORE_INTEGRITY_FAILED` event that an opening produced (Python writes it to the log at
/// `storage.py:3522`; this crate returns it, see [`read::ReadOnlyStore::events`] for a successful
/// opening and [`StoreError::events`] for a refused one, and writes nothing itself).
///
/// The fields follow `storage.py`: the Python record is only the code (`storage.py:623-626`: no
/// file path, no Contact_ID, no Key_ID, no exception text, no row content), and `table` is the
/// value Python keeps for the event code on `RowMacError.table` (`storage.py:594-597`, `:604-610`).
/// There is no row key (for `contacts` it would be the contact IK) and no reason (Python's
/// `_ct_row_ok`, `storage.py:3474-3485`, does not tell a bad form from a bad MAC). Display is the
/// code only, as the Python record.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IntegrityEvent {
    /// The table of the row (`read::TABLE_CONTACTS` at opening).
    pub table: &'static str,
}

impl IntegrityEvent {
    /// A row of `table` whose form or row MAC did not pass and which is skipped (not refused).
    /// Public for the callers that own the event of a `RowMac` refusal (task 229:
    /// `address_book_get_by_onion`, whose Python writes the event inside the store method).
    pub fn row_rejected(table: &'static str) -> Self {
        Self { table }
    }

    /// The event code, [`STORE_INTEGRITY_FAILED`].
    pub fn code(&self) -> &'static str {
        STORE_INTEGRITY_FAILED
    }
}

impl fmt::Display for IntegrityEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(STORE_INTEGRITY_FAILED)
    }
}

impl StoreError {
    /// True for the errors after which `KeyStore.open` writes one `STORE_INTEGRITY_FAILED` event
    /// (`storage.py:1590-1596`: `CorruptedStoreError`, its subclass `StorageVersionError`, and
    /// `RowMacError`). The event itself is the caller's (this crate has no log); it is not an
    /// item of [`read::ReadOnlyStore::events`] nor of [`events`](Self::events). For
    /// [`StoreError::WithEvents`] the answer is that of the wrapped error.
    pub fn is_integrity_failure(&self) -> bool {
        match self {
            Self::WithEvents { source, .. } => source.is_integrity_failure(),
            _ => matches!(
                self,
                Self::Corrupted(_)
                    | Self::VersionChanged
                    | Self::RowMac { .. }
                    | Self::Layout { .. }
            ),
        }
    }

    /// The [`IntegrityEvent`]s that a refused opening found before the refusal, in the order
    /// Python writes them (one per bad `contacts` row, `ORDER BY ik`). Non-empty only for
    /// [`StoreError::WithEvents`]; empty for every other error (a refusal before the rows of
    /// `contacts` were checked, or a clean `contacts` table).
    pub fn events(&self) -> &[IntegrityEvent] {
        match self {
            Self::WithEvents { events, .. } => events,
            _ => &[],
        }
    }

    /// Attaches the events found before the refusal: `self` unchanged when `events` is empty,
    /// otherwise [`StoreError::WithEvents`] (events of an already wrapped error come first).
    pub(crate) fn with_events(self, mut events: Vec<IntegrityEvent>) -> Self {
        if events.is_empty() {
            return self;
        }
        match self {
            Self::WithEvents {
                source,
                events: later,
            } => {
                events.extend(later);
                Self::WithEvents { source, events }
            }
            other => Self::WithEvents {
                source: Box::new(other),
                events,
            },
        }
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // Verbatim as in Python.
            Self::AlreadyExists => f.write_str("storage file already exists"),
            Self::InvalidPath => f.write_str("storage path has no file name"),
            Self::Io(e) => write!(f, "storage i/o error: {e}"),
            Self::Sqlite(e) => write!(f, "storage sqlite error: {e}"),
            Self::NotFound => f.write_str("storage file not found"),
            Self::Crypto(e) => write!(f, "{e}"),
            Self::Corrupted(text) => f.write_str(text),
            Self::VersionChanged => f.write_str("storage version changed, create a new node"),
            Self::WrongPassword => {
                f.write_str("password does not match or the metadata was changed")
            }
            Self::RowMac { text, .. } => f.write_str(text),
            Self::Layout { text, detail } => write!(f, "{text}: {detail}"),
            Self::WithEvents { source, .. } => fmt::Display::fmt(source, f),
            Self::KeyNotFound(text)
            | Self::KeyExists(text)
            | Self::Storage(text)
            | Self::InvalidInput(text) => f.write_str(text),
            Self::InvalidTag => f.write_str("invalid tag"),
            Self::Locked => f.write_str("storage is already open in another window or process"),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Sqlite(e) => Some(e),
            Self::Crypto(e) => Some(e),
            Self::WithEvents { source, .. } => source.source(),
            Self::AlreadyExists
            | Self::InvalidPath
            | Self::NotFound
            | Self::Corrupted(_)
            | Self::VersionChanged
            | Self::WrongPassword
            | Self::RowMac { .. }
            | Self::Layout { .. }
            | Self::KeyNotFound(_)
            | Self::KeyExists(_)
            | Self::Storage(_)
            | Self::InvalidInput(_)
            | Self::InvalidTag
            | Self::Locked => None,
        }
    }
}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

/// Creates a new `keys.sqlite` v2 at `path`: all 16 tables and the index of
/// `storage.py` `_SCHEMA` + `PROTOCOL_A_SCHEMA`, and the single `meta` row
/// `format_version` = BLOB `0x02`.
///
/// The file is built in a temporary file `<name>.tmp-<random>` in the same directory, synced
/// (`fsync`) and then published at `path` with a hard link (`std::fs::hard_link`: `link(2)` /
/// `CreateHardLinkW`), which never replaces an existing target. An existing `path` is an error
/// ([`StoreError::AlreadyExists`]), both at the first check and when the link finds a file that
/// another process created in the meantime; that file is left untouched. On any failure the
/// temporary file is removed and `path` does not appear.
///
/// Hard links are required: on a file system without them (FAT32/exFAT, some network shares)
/// creation fails with [`StoreError::Io`] whose message says so (other link errors, such as no
/// space or access denied, are returned unchanged); there is no fallback to
/// `rename`, which would overwrite. After a successful link the temporary name is removed; if
/// that removal fails, `path` is still complete and valid, the call succeeds and the leftover
/// temporary path is reported on stderr.
///
/// Only the schema and `format_version`: the file is not openable (Python and [`read`] refuse it
/// with `metadata: invalid form`). The complete file with the rows `kek_salt`, `meta_mac` and the
/// six `*_state_mac` is [`create_keystore`] (task 212). Not done: access rights (4.5), the writer
/// lock (4.6).
pub fn create_schema(path: &Path) -> Result<(), StoreError> {
    __create_schema_with_hook(path, || {})
}

/// Only for the race tests (`tests/create_race.rs`): [`create_schema`] with `before_link` called
/// after the temporary file is complete and synced, right before the hard link, so that a test
/// can create `path` "from another process" inside the window. Not a public API.
#[doc(hidden)]
pub fn __create_schema_with_hook(
    path: &Path,
    before_link: impl FnOnce(),
) -> Result<(), StoreError> {
    create_file(path, &[], before_link)
}

/// Task 212 (step 4.4, owner's decision Q11): creates a complete `keys.sqlite` format 2 at `path`,
/// openable by [`read::open_read_only`], [`write::open_for_write`] and Python `KeyStore.open`.
///
/// The same file as Python `KeyStore.create(path, password, salt=salt)` without `node_seeds`
/// (`storage.py:1509-1565`): the schema and the nine `meta` rows `format_version`, `kek_salt`,
/// `meta_mac` and the six state MACs of the empty tables (`prekeys_state_mac`,
/// `alice_pool_state_mac`, `epoch_keys_state_mac`, `send_queue_state_mac`, `contacts_state_mac`,
/// `state_mac.pending_hard_reset`), computed by [`mac`] from KEK = Argon2id(NFC(password), salt).
/// No `node_seed_blob` row (Python writes it only with `node_seeds`): the creation with the seeds
/// is [`create_keystore_with_seeds`] (task 212v).
///
/// Order of the checks as Python: the password (`password: empty`, [`StoreError::Crypto`]) before
/// the file is touched; an existing `path` — [`StoreError::AlreadyExists`]; then Argon2id.
///
/// Atomic (R1, Q11): everything is written in one transaction of a temporary file in the same
/// directory, which is then published with a hard link, as [`create_schema`]. Python is not atomic
/// (`docs/keystore-format-v2.md`, 6.1). `salt`: 16 fresh bytes from the OS CSPRNG in production
/// (Python `os.urandom(SALT_LEN)`); this crate has no random source, the caller passes it.
///
/// Not done here: access rights of the file and of the temporary file (step 4.5; the point is
/// marked in `create_file`), the writer lock (4.6). The store is not returned open: open it with
/// [`write::open_for_write`].
pub fn create_keystore(
    path: &Path,
    password: &str,
    salt: &[u8; myrtana_crypto::argon2id::SALT_LEN],
) -> Result<(), StoreError> {
    // storage.py:1519: `normalize_password` before anything else.
    myrtana_crypto::argon2id::normalize_password(password).map_err(StoreError::Crypto)?;
    // storage.py:1522: the existence check before the (slow) Argon2id; repeated by the hard link.
    if path.try_exists()? {
        return Err(StoreError::AlreadyExists);
    }
    let kek = myrtana_crypto::argon2id::derive_kek(password, salt).map_err(StoreError::Crypto)?;
    create_file(path, &keystore_meta_rows(&kek, salt), || {})
}

/// Only for the tests (Argon2id is slow in a debug build): [`create_keystore`] with the KEK given
/// instead of the password. The KEK must be the one of `salt` for Python to open the file.
/// Not a public API.
#[doc(hidden)]
pub fn __create_keystore_with_kek(
    path: &Path,
    kek: &myrtana_crypto::Key32,
    salt: &[u8; myrtana_crypto::argon2id::SALT_LEN],
) -> Result<(), StoreError> {
    create_file(path, &keystore_meta_rows(kek, salt), || {})
}

/// `storage.META_NODE_SEED` (`storage.py:382`): the `meta` row of the node seeds (outside
/// `meta_mac`).
pub const META_NODE_SEED: &str = "node_seed_blob";

/// Task 212v: Python `KeyStore.create(path, password, salt=salt, node_seeds=(ik_seed,
/// onion_seed))` (`storage.py:1509-1565`): [`create_keystore`] plus the `meta` row
/// `node_seed_blob` in the same transaction (`:1550-1555`), after the nine other rows. The blob is
/// `node_seed_blob_encode` (`storage.py:1420-1435`): `nonce` (12) ‖ ChaCha20-Poly1305(K_seed =
/// `seed_wrapper(KEK)`, `nonce`, `ik_seed ‖ onion_seed`, `"myrtana-v2-node-seed"` ‖ BE64(1)),
/// 92 bytes. `nonce`: 12 fresh bytes from the OS CSPRNG in production (Python
/// `os.urandom(NONCE_LEN)`); the crate has no random source, the caller passes it (as `salt`).
/// The lengths of the seeds (`_check_node_seeds`) are given by the types.
pub fn create_keystore_with_seeds(
    path: &Path,
    password: &str,
    salt: &[u8; myrtana_crypto::argon2id::SALT_LEN],
    ik_seed: &myrtana_crypto::Key32,
    onion_seed: &myrtana_crypto::Key32,
    nonce: &[u8; myrtana_crypto::aead::NONCE_LEN],
) -> Result<(), StoreError> {
    // storage.py:1519-1523: the password, the seeds (types), the existence, then Argon2id.
    myrtana_crypto::argon2id::normalize_password(password).map_err(StoreError::Crypto)?;
    if path.try_exists()? {
        return Err(StoreError::AlreadyExists);
    }
    let kek = myrtana_crypto::argon2id::derive_kek(password, salt).map_err(StoreError::Crypto)?;
    let mut rows = keystore_meta_rows(&kek, salt);
    rows.push((
        META_NODE_SEED,
        node_seed_blob(&kek, ik_seed, onion_seed, nonce)?,
    ));
    create_file(path, &rows, || {})
}

/// Only for the tests (Argon2id is slow in a debug build): [`create_keystore_with_seeds`] with
/// the KEK given instead of the password. Not a public API.
#[doc(hidden)]
pub fn __create_keystore_with_kek_and_seeds(
    path: &Path,
    kek: &myrtana_crypto::Key32,
    salt: &[u8; myrtana_crypto::argon2id::SALT_LEN],
    ik_seed: &myrtana_crypto::Key32,
    onion_seed: &myrtana_crypto::Key32,
    nonce: &[u8; myrtana_crypto::aead::NONCE_LEN],
) -> Result<(), StoreError> {
    let mut rows = keystore_meta_rows(kek, salt);
    rows.push((
        META_NODE_SEED,
        node_seed_blob(kek, ik_seed, onion_seed, nonce)?,
    ));
    create_file(path, &rows, || {})
}

/// The AAD of the node seed blob (task 213, shared by the writer and the reader): the label
/// `myrtana-v2-node-seed` and `BLOB_AAD_VERSION` = 1 as BE64 (`storage.seed_aad`, `:253`).
pub(crate) fn node_seed_aad() -> Vec<u8> {
    const BLOB_AAD_VERSION: u64 = 1;
    let mut aad = Vec::with_capacity(myrtana_crypto::labels::SEED_AAD_PREFIX.len() + 8);
    aad.extend_from_slice(myrtana_crypto::labels::SEED_AAD_PREFIX);
    aad.extend_from_slice(&BLOB_AAD_VERSION.to_be_bytes());
    aad
}

/// `storage.node_seed_blob_encode` (`storage.py:1420-1435`) with `format_version` =
/// `BLOB_AAD_VERSION` = 1 (`:253`). The concatenated plaintext is overwritten with zeros after
/// the encryption, as Python `_wipe(plain)` (best effort: the crate has no `zeroize`).
fn node_seed_blob(
    kek: &myrtana_crypto::Key32,
    ik_seed: &myrtana_crypto::Key32,
    onion_seed: &myrtana_crypto::Key32,
    nonce: &[u8; myrtana_crypto::aead::NONCE_LEN],
) -> Result<Vec<u8>, StoreError> {
    const SEED_LEN: usize = 32;
    let aad = node_seed_aad();
    let mut plain = [0u8; 2 * SEED_LEN];
    plain[..SEED_LEN].copy_from_slice(ik_seed.expose_secret());
    plain[SEED_LEN..].copy_from_slice(onion_seed.expose_secret());
    let sealed = myrtana_crypto::aead::seal(
        &myrtana_crypto::keystore::seed_wrapper(kek),
        nonce,
        &aad,
        &plain,
    );
    plain.fill(0);
    std::hint::black_box(&plain);
    let ct = sealed.map_err(StoreError::Crypto)?;
    let mut blob = Vec::with_capacity(nonce.len() + ct.len());
    blob.extend_from_slice(nonce);
    blob.extend_from_slice(&ct);
    Ok(blob)
}

/// The `meta` rows after `format_version`, in the order of `storage.py:1540-1549`. All of them are
/// public values of the file (salt and MACs), not secrets.
fn keystore_meta_rows(
    kek: &myrtana_crypto::Key32,
    salt: &[u8; myrtana_crypto::argon2id::SALT_LEN],
) -> Vec<(&'static str, Vec<u8>)> {
    let status = mac::StatusMacKey::derive(kek);
    let meta = mac::MetaMacKey::derive(kek);
    let integrity = mac::IntegrityMacKey::derive(kek);
    vec![
        ("kek_salt", salt.to_vec()),
        (
            "meta_mac",
            mac::meta_mac(&meta, salt, schema::FORMAT_VERSION).to_vec(),
        ),
        (
            read::META_PREKEYS_STATE,
            mac::prekeys_state_mac(&status, &[]).to_vec(),
        ),
        (
            read::META_ALICE_STATE,
            mac::alice_pool_state_mac(&status, &[]).to_vec(),
        ),
        (
            read::META_EPOCH_STATE,
            mac::epoch_keys_state_mac(&status, &[]).to_vec(),
        ),
        (
            read::META_SQ_STATE,
            mac::send_queue_state_mac(&status, &[]).to_vec(),
        ),
        (
            read::META_CT_STATE,
            mac::contacts_state_mac(&status, &[]).to_vec(),
        ),
        (
            read::META_PHR_STATE,
            mac::pending_hard_reset_state_mac(&integrity, &[]).to_vec(),
        ),
    ]
}

/// The common path of [`create_schema`] and [`create_keystore`]: the temporary file, the schema and
/// `format_version` plus `meta_rows` in one transaction, `fsync`, the hard link.
fn create_file(
    path: &Path,
    meta_rows: &[(&'static str, Vec<u8>)],
    before_link: impl FnOnce(),
) -> Result<(), StoreError> {
    // storage.py:1522 checks `os.path.exists` (follows symlinks) before anything else.
    if path.try_exists()? {
        return Err(StoreError::AlreadyExists);
    }
    let file_name = path.file_name().ok_or(StoreError::InvalidPath)?;
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    let tmp = TempFile::create(dir, file_name)?;
    // Q11 / task 215 (step 4.6): the access rights of the final file go on the temporary file
    // HERE, before any key material is written to it (Python: `storage.py:1533`, before the
    // schema). Windows: a protected DACL with one ACE for the current user; POSIX: 0600. The
    // hard link keeps them (same file). Owner's decision: a failure refuses the creation (Python
    // `storage.py:627-690` warns and goes on); `tmp` is dropped armed and removed.
    myrtana_memlock::acl::restrict_to_current_user(&tmp.path)?;
    build_schema(&tmp.path, meta_rows)?;
    OpenOptions::new().write(true).open(&tmp.path)?.sync_all()?;
    // Task 215b: the file is built with `journal_mode = OFF` (`build_schema`), so no
    // `<tmp>-journal` may exist here. If one does, refuse: `tmp` is dropped armed and removes the
    // temporary file and the journal.
    #[cfg(any(test, feature = "test-hooks"))]
    journal_hooks::run_before_journal_check(&tmp.path);
    if tmp.journal_path().try_exists()? {
        return Err(io::Error::other(
            "a rollback journal exists next to the temporary storage file",
        )
        .into());
    }

    before_link();

    // `hard_link` fails with `AlreadyExists` (EEXIST / ERROR_ALREADY_EXISTS) if anything exists
    // at `path`, a dangling symlink included, and never replaces it: the window between the
    // check above and this point no longer overwrites a file of another process. Other errors
    // are classified by `hard_link_failure` (no fallback to `rename` in any case); `tmp` is
    // dropped armed and the temporary file is removed.
    if let Err(e) = fs::hard_link(&tmp.path, path) {
        return Err(hard_link_failure(e));
    }
    // `path` is now complete and valid; failing to remove the temporary name is not an error.
    tmp.remove_after_link();
    sync_dir(dir);
    Ok(())
}

/// Only for the classification tests: maps an error of
/// `std::fs::hard_link` to a [`StoreError`]. Not a public API.
///
/// - `ErrorKind::AlreadyExists` → [`StoreError::AlreadyExists`].
/// - "The file system does not support hard links" (`links_unsupported`) → [`StoreError::Io`]
///   with the same kind and the message "creating the storage file requires hard links: ...".
/// - Anything else (no space, access denied, missing directory, an ambiguous code such as
///   POSIX `EPERM`, ...) → [`StoreError::Io`] with the original `io::Error`, untouched
///   (`raw_os_error()` is kept).
#[doc(hidden)]
pub fn hard_link_failure(e: io::Error) -> StoreError {
    if e.kind() == io::ErrorKind::AlreadyExists {
        return StoreError::AlreadyExists;
    }
    if links_unsupported(&e) {
        return StoreError::Io(io::Error::new(
            e.kind(),
            format!("creating the storage file requires hard links: {e}"),
        ));
    }
    StoreError::Io(e)
}

/// True only for errors that unconditionally mean "this file system cannot create hard links".
/// Codes that also have other causes are left out on purpose:
/// - `EPERM` (Linux link(2): also "oldpath is a directory", `protected_hardlinks`, immutable or
///   append-only files; https://man7.org/linux/man-pages/man2/link.2.html);
/// - `EXDEV` (different mounts, not a file system without links; the temporary file is in the
///   target directory, so it does not occur here in normal operation);
/// - Apple `EOPNOTSUPP` (102, "Operation not supported on socket" in xnu `bsd/sys/errno.h`, not
///   listed for link(2));
/// - other Unix systems (FreeBSD and the rest): not verified, no raw code is matched.
fn links_unsupported(e: &io::Error) -> bool {
    // The kind set by `std` (for example a platform without `hard_link`, or a code that `std`
    // itself decodes as "unsupported").
    if e.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    let Some(code) = e.raw_os_error() else {
        return false;
    };
    unsupported_link_code(code)
}

#[cfg(windows)]
fn unsupported_link_code(code: i32) -> bool {
    // CreateHardLinkW "is only supported on the NTFS file system"
    // (https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createhardlinkw).
    // A file system driver without the operation fails with one of these
    // (https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499-):
    matches!(
        code,
        // ERROR_INVALID_FUNCTION, "Incorrect function." (FAT32/exFAT: STATUS_INVALID_DEVICE_REQUEST).
        1
        // ERROR_NOT_SUPPORTED, "The request is not supported." (STATUS_NOT_SUPPORTED, network shares).
        | 50
    )
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn unsupported_link_code(code: i32) -> bool {
    // ENOTSUP == EOPNOTSUPP == 95 on Linux, "Operation not supported" (errno(3),
    // https://man7.org/linux/man-pages/man3/errno.3.html). Not listed in link(2), but it has no
    // other meaning for link(); the Linux "no hard links" case is EPERM, which is ambiguous.
    code == 95
}

#[cfg(target_vendor = "apple")]
fn unsupported_link_code(code: i32) -> bool {
    // ENOTSUP == 45 (xnu `bsd/sys/errno.h`); link(2) of xnu: "The underlying file system does
    // not support this call." (https://github.com/apple-oss-distributions/xnu,
    // bsd/man/man2/link.2).
    code == 45
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple"
)))]
fn unsupported_link_code(_code: i32) -> bool {
    false
}

/// Runs the DDL and writes `meta.format_version`, then `meta_rows`, in one transaction on the
/// temporary file.
fn build_schema(tmp: &Path, meta_rows: &[(&'static str, Vec<u8>)]) -> Result<(), StoreError> {
    // The temporary file exists already (empty, created exclusively): no SQLITE_OPEN_CREATE.
    let mut conn = Connection::open_with_flags(
        tmp,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    // storage.py:1506: on every connection; not stored in the file. page_size/encoding/
    // user_version/application_id stay at their defaults (1.1).
    // `synchronous = FULL` (Q17): set explicitly, not stored in the file either.
    conn.execute_batch("PRAGMA secure_delete = ON; PRAGMA synchronous = FULL;")?;
    // Task 215b (owner's decision): no rollback journal while the temporary file is built, so
    // that no `-journal` with key material ever appears next to it. Set on this connection
    // before BEGIN; OFF is not stored in the file (only WAL is persistent), later connections
    // see the default `delete`. The temporary file is invisible as `keys.sqlite` until the hard
    // link and is removed whole on any failure, so a transaction without a journal is enough.
    // The returned mode is checked: SQLite answers with the old mode if it refuses the change.
    let mode: String = conn.query_row("PRAGMA journal_mode = OFF", [], |r| r.get(0))?;
    #[cfg(any(test, feature = "test-hooks"))]
    let mode = journal_hooks::override_mode(mode);
    if !mode.eq_ignore_ascii_case("off") {
        return Err(
            io::Error::other("the temporary storage file could not disable its journal").into(),
        );
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(schema::SCHEMA)?;
    tx.execute_batch(schema::PROTOCOL_A_SCHEMA)?;
    tx.execute(
        "INSERT INTO meta (name, value) VALUES (?, ?)",
        ("format_version", &[schema::FORMAT_VERSION][..]),
    )?;
    for (name, value) in meta_rows {
        tx.execute(
            "INSERT INTO meta (name, value) VALUES (?, ?)",
            (name, value.as_slice()),
        )?;
    }
    tx.commit()?;
    #[cfg(any(test, feature = "test-hooks"))]
    {
        let current: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        journal_hooks::record_mode(current);
    }
    conn.close().map_err(|(_, e)| StoreError::Sqlite(e))?;
    Ok(())
}

/// Task 235: hooks around the journal of the temporary file, for the tests only (feature
/// `test-hooks`, off by default; also compiled under `cfg(test)`). Not a product API. All settings
/// are thread-local and off by default; a test resets them with [`journal_hooks::reset`].
#[cfg(any(test, feature = "test-hooks"))]
pub mod journal_hooks {
    use std::cell::{Cell, RefCell};
    use std::path::Path;

    thread_local! {
        static BEFORE_JOURNAL_CHECK: Cell<Option<fn(&Path)>> = const { Cell::new(None) };
        static MODE_OVERRIDE: Cell<Option<&'static str>> = const { Cell::new(None) };
        static LAST_MODE: RefCell<Option<String>> = const { RefCell::new(None) };
    }

    /// `hook` is called on THIS thread by the creation of a storage file (`create_schema`,
    /// `create_keystore`, ...) after the schema is built and `fsync`ed and right BEFORE the check
    /// that no `<tmp>-journal` exists. Its argument is the path of the temporary file (random
    /// name), so a test can create `<that path>-journal`. `None` turns it off.
    pub fn set_before_journal_check(hook: Option<fn(&Path)>) {
        BEFORE_JOURNAL_CHECK.with(|h| h.set(hook));
    }

    /// While `Some(mode)`, the answer of `PRAGMA journal_mode = OFF` on the temporary file is
    /// replaced by `mode` on THIS thread (for example `"delete"`, to reach the refusal "could not
    /// disable its journal"). `None` turns it off.
    pub fn set_journal_mode_override(mode: Option<&'static str>) {
        MODE_OVERRIDE.with(|m| m.set(mode));
    }

    /// The journal mode of the building connection on THIS thread, read with `PRAGMA
    /// journal_mode` after the schema transaction was committed (just before the connection is
    /// closed) by the last successful build of a temporary file; `None` if none since the last
    /// [`reset`].
    pub fn last_journal_mode() -> Option<String> {
        LAST_MODE.with(|m| m.borrow().clone())
    }

    /// Turns off both hooks and forgets [`last_journal_mode`] on this thread.
    pub fn reset() {
        set_before_journal_check(None);
        set_journal_mode_override(None);
        LAST_MODE.with(|m| *m.borrow_mut() = None);
    }

    pub(crate) fn run_before_journal_check(tmp: &Path) {
        if let Some(hook) = BEFORE_JOURNAL_CHECK.with(Cell::get) {
            hook(tmp);
        }
    }

    pub(crate) fn override_mode(mode: String) -> String {
        match MODE_OVERRIDE.with(Cell::get) {
            Some(m) => m.to_owned(),
            None => mode,
        }
    }

    pub(crate) fn record_mode(mode: String) {
        LAST_MODE.with(|m| *m.borrow_mut() = Some(mode));
    }
}

/// A temporary file in the target directory; removed on drop unless disarmed.
struct TempFile {
    path: PathBuf,
    armed: bool,
}

impl TempFile {
    /// Creates `<dir>/<name>.tmp-<16 hex>` exclusively (`create_new`): an existing file or link
    /// with that name is never opened.
    fn create(dir: &Path, name: &std::ffi::OsStr) -> Result<Self, StoreError> {
        const ATTEMPTS: u32 = 16;
        for attempt in 0..ATTEMPTS {
            let mut tmp_name = name.to_os_string();
            tmp_name.push(format!(".tmp-{:016x}", random_suffix(attempt)));
            let path = dir.join(tmp_name);
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => return Ok(Self { path, armed: true }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(io::Error::new(io::ErrorKind::AlreadyExists, "no free temporary file name").into())
    }

    /// `<tmp>-journal`, the rollback journal SQLite would put next to the temporary file.
    fn journal_path(&self) -> PathBuf {
        let mut journal = self.path.clone().into_os_string();
        journal.push("-journal");
        PathBuf::from(journal)
    }

    /// After a successful hard link: removes the temporary name (best effort). A failure leaves
    /// a second link to the finished file; the failure is reported on stderr (task 285, SEC-17:
    /// the OS code only, no path of the profile), the creation stands.
    fn remove_after_link(mut self) {
        self.armed = false;
        if let Err(e) = fs::remove_file(&self.path) {
            eprintln!("{}", temp_not_removed_text(&e));
        }
        let mut journal = self.path.clone().into_os_string();
        journal.push("-journal");
        let _ = fs::remove_file(journal);
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if self.armed {
            // Best effort: the rollback journal of SQLite (`-journal`) too, in case it survived.
            let _ = fs::remove_file(&self.path);
            let mut journal = self.path.clone().into_os_string();
            journal.push("-journal");
            let _ = fs::remove_file(journal);
        }
    }
}

/// Task 285 (SEC-17): the stderr line when the temporary name could not be removed after the
/// hard link: the kind and the OS code of the error, never the path (the profile folder).
fn temp_not_removed_text(e: &io::Error) -> String {
    match e.raw_os_error() {
        Some(code) => format!(
            "myrtana-store: storage file created, but its temporary file was not removed \
             (os error {code})"
        ),
        None => format!(
            "myrtana-store: storage file created, but its temporary file was not removed ({:?})",
            e.kind()
        ),
    }
}

/// A unique suffix for the temporary name. Uniqueness, not secrecy, is needed: `create_new`
/// guarantees that no existing file is used. `RandomState` is seeded from the OS RNG.
fn random_suffix(attempt: u32) -> u64 {
    let mut h = RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    h.write_u32(attempt);
    if let Ok(d) = SystemTime::now().duration_since(UNIX_EPOCH) {
        h.write_u128(d.as_nanos());
    }
    h.finish()
}

/// POSIX: `fsync` of the directory so that the new link survives a power loss. Best effort: the
/// file itself is already complete and synced. Windows has no directory `fsync` in `std`.
#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

#[cfg(test)]
mod tests {
    // The structure test of stage 4.1 is a separate step; this module keeps
    // `cargo test -p myrtana-store` building.

    use super::temp_not_removed_text;
    use std::io;

    /// Task 285 (SEC-17): the text has the OS code and no path, even when the error has one.
    #[test]
    fn temp_not_removed_text_has_no_path_285() {
        let t = temp_not_removed_text(&io::Error::from_raw_os_error(5));
        assert!(t.ends_with("(os error 5)"), "{t}");
        let with_path = io::Error::other("C:\\Users\\x\\Myrtana\\keys.tmp");
        let t = temp_not_removed_text(&with_path);
        assert!(!t.contains("Myrtana\\") && !t.contains("keys.tmp"), "{t}");
        assert!(t.ends_with("(Other)"), "{t}");
    }
}
