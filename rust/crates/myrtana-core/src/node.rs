//! The node layer (`node_layer.NodeLayer`, task 238): one open store of the node and its owner
//! thread.
//!
//! The store (`WriteStore` for the writes, `ReadOnlyStore` for the reads that `WriteTx` does not
//! have: the node seeds and the address book list) is opened, used and closed only in the owner
//! thread, as in Python (`ThreadPoolExecutor(max_workers=1)`). The other threads pass closures
//! with [`NodeLayer::run`]; the result comes back over a channel.
//!
//! Differences from Python:
//! - The store is opened twice (`open_for_write` and `open_read_only`, two Argon2id): the write
//!   store has no `node_seeds` / `address_book_list`, and the read store cannot be opened from
//!   the KEK outside the tests. Python opens one `KeyStore`.
//! - A call of [`NodeLayer::run`] or [`NodeLayer::close`] from the owner thread is `NODE_BUSY`
//!   (Python runs `run` at once there; no closure of this crate calls back into the layer).
//! - A closure that panics in the owner thread gives `INTERNAL`; the thread stays alive.
//! - The random source (the AEAD nonces of the writes) is supplied by the caller: the workspace
//!   has no OS CSPRNG (no `getrandom`).
//!
//! Neither the password, nor the path, nor a key goes into an error or `Debug`.

use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

use myrtana_crypto::Key32;
use myrtana_crypto::aead::NONCE_LEN;
use myrtana_crypto::argon2id::SALT_LEN;
use myrtana_proto::epoch_send::EpochRandom;
use myrtana_proto::node_layer::NodeErrorCode;
use myrtana_store::StoreError;
use myrtana_store::read::{ReadOnlyStore, open_read_only};
use myrtana_store::write::{NonceSource, WriteStore, open_for_write};
use zeroize::{Zeroize, Zeroizing};

/// The random source of the core shared by the threads: every call must fill the buffer with
/// fresh bytes of a CSPRNG (the OS CSPRNG in production; the caller supplies it).
pub type SharedRandom = Arc<Mutex<Box<dyn EpochRandom + Send>>>;

pub(crate) fn lock<T: ?Sized>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Fills `buf` from the shared random source.
pub(crate) fn fill_random(rng: &SharedRandom, buf: &mut [u8]) {
    lock(rng).fill(buf);
}

/// Task 240: the IK seed of the open node pinned in memory (`_take_onion_seed`: `memlock.lock` of
/// the seed buffer at the opening; `KeyStore.close`: erased, then `memlock.unlock`). The seed lives
/// on the heap (a stable address) for as long as the node is open; the signatures of the outgoing
/// side and of the replies use it. Dropping it erases the bytes first and unpins the page after
/// ("the page is never unpinned with the key"). A refusal of the OS to pin is not an error (the
/// node works, [`is_locked`](Self::is_locked) is `false`).
pub struct PinnedSeed {
    seed: Box<Key32>,
    locked: bool,
}

impl fmt::Debug for PinnedSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PinnedSeed(locked={})", self.locked)
    }
}

impl PinnedSeed {
    /// Moves `seed` to the heap and pins its page (`memlock.lock`).
    pub fn new(seed: Key32) -> Self {
        let seed = Box::new(seed);
        let locked = myrtana_memlock::lock(seed.expose_secret()).is_locked();
        PinnedSeed { seed, locked }
    }

    /// The OS pinned the page of the seed.
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// The seed (for a signature in this process; never copied into a buffer that is not erased).
    pub(crate) fn seed(&self) -> &Key32 {
        &self.seed
    }
}

impl Drop for PinnedSeed {
    fn drop(&mut self) {
        self.seed.zeroize();
        if self.locked {
            let _ = myrtana_memlock::unlock(self.seed.expose_secret());
        }
    }
}

/// The open store of the node: both handles of the same file. Lives only in the owner thread.
pub struct NodeStores {
    pub write: WriteStore,
    pub read: ReadOnlyStore,
}

impl fmt::Debug for NodeStores {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodeStores(..)")
    }
}

/// How the core creates and opens `keys.sqlite` (`storage.KeyStore.create` / `.open`).
/// [`PasswordStores`] is the working one; the tests may supply one that skips Argon2id.
pub trait StoreAccess: Send + Sync {
    /// Opens the store at `path` with `password` (runs in the owner thread). `nonces`: the
    /// source of the AEAD nonces of the writes.
    fn open(
        &self,
        path: &Path,
        password: &str,
        nonces: Box<dyn NonceSource>,
    ) -> Result<NodeStores, StoreError>;

    /// `KeyStore.create(path, password, node_seeds=(ik_seed, onion_seed))`; the store is not
    /// left open. `salt` and `nonce` are fresh random bytes.
    fn create(
        &self,
        path: &Path,
        password: &str,
        ik_seed: &Key32,
        onion_seed: &Key32,
        salt: &[u8; SALT_LEN],
        nonce: &[u8; NONCE_LEN],
    ) -> Result<(), StoreError>;
}

/// The working [`StoreAccess`]: Argon2id of the password (`open_for_write`, `open_read_only`,
/// `create_keystore_with_seeds`).
#[derive(Debug, Clone, Copy, Default)]
pub struct PasswordStores;

impl StoreAccess for PasswordStores {
    fn open(
        &self,
        path: &Path,
        password: &str,
        nonces: Box<dyn NonceSource>,
    ) -> Result<NodeStores, StoreError> {
        let write = open_for_write(path, password, nonces)?;
        let read = open_read_only(path, password)?;
        Ok(NodeStores { write, read })
    }

    fn create(
        &self,
        path: &Path,
        password: &str,
        ik_seed: &Key32,
        onion_seed: &Key32,
        salt: &[u8; SALT_LEN],
        nonce: &[u8; NONCE_LEN],
    ) -> Result<(), StoreError> {
        myrtana_store::create_keystore_with_seeds(path, password, salt, ik_seed, onion_seed, nonce)
    }
}

type Job = Box<dyn FnOnce(&mut NodeStores) + Send>;

struct Owner {
    tx: mpsc::Sender<Job>,
    thread: thread::JoinHandle<()>,
    ident: thread::ThreadId,
}

/// What the owner thread reports after the opening: the outcome and the integrity event codes
/// of the opening (Python writes them to the log inside `KeyStore.open`).
type Opened = (Result<(), NodeErrorCode>, Vec<&'static str>);

/// `NodeLayer`: the store of the node and its owner thread.
#[derive(Default)]
pub struct NodeLayer {
    owner: Mutex<Option<Owner>>,
    open_events: Mutex<Vec<&'static str>>,
}

impl fmt::Debug for NodeLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeLayer(open={})", self.is_open())
    }
}

impl NodeLayer {
    pub fn new() -> Self {
        Self::default()
    }

    /// `is_open()`.
    pub fn is_open(&self) -> bool {
        lock(&self.owner).is_some()
    }

    /// `open(path, password)`: not a regular file — `NO_STORE_FILE`; already open —
    /// `NODE_ALREADY_OPEN`; the refusal of the store as [`NodeErrorCode::of_open_error`]
    /// (`WRONG_PASSWORD`, `BAD_PASSWORD`, `STORAGE_ERROR`); a failure of the thread — `INTERNAL`.
    /// The password is moved into the owner thread and erased there after the opening.
    pub fn open(
        &self,
        path: &Path,
        password: Zeroizing<String>,
        access: Arc<dyn StoreAccess>,
        rng: SharedRandom,
    ) -> Result<(), NodeErrorCode> {
        if !path.is_file() {
            return Err(NodeErrorCode::NoStoreFile);
        }
        let mut guard = lock(&self.owner);
        if guard.is_some() {
            return Err(NodeErrorCode::NodeAlreadyOpen);
        }
        let (tx, rx) = mpsc::channel::<Job>();
        let (opened_tx, opened_rx) = mpsc::channel::<Opened>();
        let path: PathBuf = path.to_path_buf();
        let thread = thread::Builder::new()
            .name("myrtana-node".into())
            .spawn(move || owner_main(&path, password, access.as_ref(), rng, &rx, &opened_tx))
            .map_err(|_| NodeErrorCode::Internal)?;
        let ident = thread.thread().id();
        let opened = opened_rx.recv().map(|(result, events)| {
            lock(&self.open_events).extend(events);
            result
        });
        match opened {
            Ok(Ok(())) => {
                *guard = Some(Owner { tx, thread, ident });
                Ok(())
            }
            Ok(Err(code)) => {
                drop(tx);
                let _ = thread.join();
                Err(code)
            }
            Err(_) => {
                drop(tx);
                let _ = thread.join();
                Err(NodeErrorCode::Internal)
            }
        }
    }

    /// The `STORE_INTEGRITY_FAILED` codes of the openings since the last call (task 239): one per
    /// damaged `contacts` row found at the opening (`storage.py:3522`) and one for a refusal of
    /// the opening by `RowMacError` / `CorruptedStoreError` (`storage.py:1590-1596`). Only the
    /// codes: no path, no row content.
    pub fn take_open_events(&self) -> Vec<&'static str> {
        std::mem::take(&mut *lock(&self.open_events))
    }

    /// `close()`: the store is closed (dropped: the keys are erased, the profile lock is
    /// released) in its thread, and the thread is joined. A repeated call is safe. From the owner
    /// thread — `NODE_BUSY`, the store stays open.
    pub fn close(&self) -> Result<(), NodeErrorCode> {
        let owner = {
            let mut guard = lock(&self.owner);
            if guard
                .as_ref()
                .is_some_and(|o| o.ident == thread::current().id())
            {
                return Err(NodeErrorCode::NodeBusy);
            }
            guard.take()
        };
        if let Some(Owner { tx, thread, .. }) = owner {
            drop(tx);
            let _ = thread.join();
        }
        Ok(())
    }

    /// `run(fn)`: `f(stores)` in the owner thread, its result returned. Not open —
    /// `NODE_NOT_OPEN`; from the owner thread — `NODE_BUSY`; `f` panicked — `INTERNAL`. The store
    /// errors are returned by `f` itself (the caller maps them to `STORAGE_ERROR`, as
    /// `NodeLayer.run`).
    pub fn run<R, F>(&self, f: F) -> Result<R, NodeErrorCode>
    where
        R: Send + 'static,
        F: FnOnce(&mut NodeStores) -> R + Send + 'static,
    {
        let tx = {
            let guard = lock(&self.owner);
            match guard.as_ref() {
                None => return Err(NodeErrorCode::NodeNotOpen),
                Some(o) if o.ident == thread::current().id() => {
                    return Err(NodeErrorCode::NodeBusy);
                }
                Some(o) => o.tx.clone(),
            }
        };
        let (rtx, rrx) = mpsc::channel::<R>();
        tx.send(Box::new(move |stores: &mut NodeStores| {
            let _ = rtx.send(f(stores));
        }))
        .map_err(|_| NodeErrorCode::NodeNotOpen)?;
        drop(tx);
        rrx.recv().map_err(|_| NodeErrorCode::Internal)
    }
}

impl Drop for NodeLayer {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// The body of the owner thread: open, report, serve the jobs until every sender is gone, then
/// drop the store (in this thread).
fn owner_main(
    path: &Path,
    password: Zeroizing<String>,
    access: &dyn StoreAccess,
    rng: SharedRandom,
    rx: &mpsc::Receiver<Job>,
    opened: &mpsc::Sender<Opened>,
) {
    let nonces: Box<dyn NonceSource> = Box::new(move || {
        let mut n = [0u8; NONCE_LEN];
        fill_random(&rng, &mut n);
        n
    });
    let result = catch_unwind(AssertUnwindSafe(|| access.open(path, &password, nonces)));
    drop(password);
    let mut stores = match result {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let mut events: Vec<&'static str> = e.events().iter().map(|ev| ev.code()).collect();
            if e.is_integrity_failure() {
                events.push(myrtana_store::STORE_INTEGRITY_FAILED);
            }
            let _ = opened.send((Err(NodeErrorCode::of_open_error(&e)), events));
            return;
        }
        Err(_) => {
            let _ = opened.send((Err(NodeErrorCode::Internal), Vec::new()));
            return;
        }
    };
    let events: Vec<&'static str> = stores.read.events().iter().map(|ev| ev.code()).collect();
    if opened.send((Ok(()), events)).is_err() {
        return;
    }
    while let Ok(job) = rx.recv() {
        // A panicking job drops its reply sender: the caller gets INTERNAL.
        let _ = catch_unwind(AssertUnwindSafe(|| job(&mut stores)));
    }
    drop(stores);
}
