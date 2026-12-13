//! The encrypted contacts file (`contacts_file.py`; the window commands `export_contacts` /
//! `import_contacts` of `core_entry.py`, task 242b).
//!
//! The file holds only the address book: IK (32 bytes), the onion address (v3, 62 characters) and
//! the display name; no seeds, no keys of the store, no password. `added_at_ms` is not carried
//! (the import writes the time of the import).
//!
//! The cryptography is that of the store (`myrtana-crypto`), nothing new:
//! KEK = Argon2id(UTF-8(NFC(password)), salt), (K_enc, K_check) = HKDF of the KEK
//! (`keystore::contacts_file_keys`), CHECK = HMAC-SHA256(K_check, header) (the password check),
//! CT = ChaCha20-Poly1305(K_enc, nonce, plaintext, AAD = header), DIGEST = SHA-256 of all the
//! preceding bytes (the integrity check without a key).
//!
//! ```text
//! offset  length  field
//! 0         16    MAGIC = "MYRTANA-CONTACTS"
//! 16        2     FORMAT_VERSION = 1 (BE16)
//! 18        1     KDF_ID = 0x01 (Argon2id)
//! 19        1     ARGON2_VERSION = 0x13
//! 20        12    m KiB = 65536, t = 3, p = 4 (BE32 each)
//! 32        16    salt
//! 48        12    nonce                      (HEADER_LEN = 60)
//! 60        32    CHECK
//! 92        4     CT_LEN (BE32), >= 16
//! 96        CT_LEN CT
//! 96+CT_LEN 32    DIGEST
//! ```
//!
//! The plaintext: COUNT (BE32), then the records in ascending IK order:
//! `IK || BE32(len) || onion || BE32(len) || name`.
//!
//! The check order of the import (`decode_contacts_file`): the size, DIGEST, the header fields and
//! CT_LEN — `BAD_FILE`; the empty password — `BAD_PASSWORD`; CHECK — `BAD_PASSWORD`; the AEAD
//! tag — `BAD_FILE`; the plaintext — `BAD_FILE`. Nothing is written to the store before all of
//! them pass. The error texts are the codes only.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use myrtana_crypto::aead::{self, NONCE_LEN, TAG_LEN};
use myrtana_crypto::argon2id::{self, M_KIB, P_LANES, SALT_LEN, T_COST, VERSION};
use myrtana_crypto::hkdf;
use myrtana_crypto::keystore::contacts_file_keys;
use myrtana_crypto::labels::CONTACTS_FILE_MAGIC;
use myrtana_ipc::{CODE_BAD_ARG, CoreError};
use myrtana_store::StoreError;
use myrtana_store::mac::mac_eq;
use myrtana_store::write::{WriteStore, with_write_transaction};
use myrtana_store::{IntegrityEvent, read::ReadOnlyStore};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::imports::hex;
use crate::node::PinnedSeed;

// ------------------------------------------------------------------------------ constants

pub const FORMAT_VERSION: u16 = 1;
pub const KDF_ARGON2ID: u8 = 0x01;
pub const CHECK_LEN: usize = 32;
pub const DIGEST_LEN: usize = 32;
pub const IK_LEN: usize = 32;
pub const HEADER_LEN: usize = 16 + 2 + 1 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN; // 60
const CT_OFF: usize = HEADER_LEN + CHECK_LEN + 4; // 96
pub const MIN_FILE_SIZE: usize = CT_OFF + TAG_LEN + DIGEST_LEN; // 144
pub const MAX_FILE_SIZE: usize = 1024 * 1024;
pub const MAX_CONTACTS: usize = 2000;
/// `storage.CONTACT_ONION_LEN`.
const ONION_LEN: usize = 62;
/// `storage.CONTACT_NAME_MAX` (code points).
const NAME_MAX: usize = 64;

pub const CODE_BAD_FILE: &str = "BAD_FILE";
pub const CODE_BAD_PASSWORD: &str = "BAD_PASSWORD";
pub const CODE_CONTACT_EXISTS: &str = "CONTACT_EXISTS";
pub const CODE_TOO_MANY_CONTACTS: &str = "TOO_MANY_CONTACTS";
pub const CODE_FILE_EXISTS: &str = "FILE_EXISTS";
pub const CODE_FILE_ERROR: &str = "FILE_ERROR";
const CODE_STORAGE_ERROR: &str = "STORAGE_ERROR";

fn err(code: &str) -> CoreError {
    CoreError::new(code)
}

// ------------------------------------------------------------------------------ records

/// One contact of the file. `Debug` shows nothing of it.
#[derive(Clone, PartialEq, Eq)]
pub struct FileContact {
    pub ik: [u8; IK_LEN],
    pub onion: String,
    pub name: String,
}

impl std::fmt::Debug for FileContact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FileContact(..)")
    }
}

/// `_header(salt, nonce)`.
pub fn header(salt: &[u8; SALT_LEN], nonce: &[u8; NONCE_LEN]) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[..16].copy_from_slice(CONTACTS_FILE_MAGIC);
    h[16..18].copy_from_slice(&FORMAT_VERSION.to_be_bytes());
    h[18] = KDF_ARGON2ID;
    h[19] = u8::try_from(VERSION).unwrap_or(0x13);
    h[20..24].copy_from_slice(&M_KIB.to_be_bytes());
    h[24..28].copy_from_slice(&T_COST.to_be_bytes());
    h[28..32].copy_from_slice(&P_LANES.to_be_bytes());
    h[32..48].copy_from_slice(salt);
    h[48..60].copy_from_slice(nonce);
    h
}

/// `_check_entry`: the IK a strict Ed25519 public key, the onion a canonical v3 record, the name
/// NFC, 1..64 code points, no control characters. `false` — the shape is wrong.
fn entry_ok(c: &FileContact) -> bool {
    if myrtana_crypto::ed25519::check_public_key(&c.ik).is_err() {
        return false;
    }
    if myrtana_crypto::derive::onion_pubkey_from_address(&c.onion).is_err()
        || c.onion.chars().count() != ONION_LEN
        || !c.onion.ends_with(".onion")
    {
        return false;
    }
    let canon: String = c.name.nfc().collect();
    let n = canon.chars().count();
    canon == c.name && (1..=NAME_MAX).contains(&n) && !canon.chars().any(char::is_control)
}

fn push_be32(out: &mut Zeroizing<Vec<u8>>, raw: &[u8]) -> Option<()> {
    out.extend_from_slice(&u32::try_from(raw.len()).ok()?.to_be_bytes());
    out.extend_from_slice(raw);
    Some(())
}

/// `_pack`: sorted by IK; a wrong shape or a repeated IK / onion — `BAD_ARG`; more than
/// [`MAX_CONTACTS`] — `TOO_MANY_CONTACTS`.
fn pack(contacts: &[FileContact]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if !contacts.iter().all(entry_ok) {
        return Err(err(CODE_BAD_ARG));
    }
    let mut items: Vec<&FileContact> = contacts.iter().collect();
    items.sort_by_key(|c| c.ik);
    if items.len() > MAX_CONTACTS {
        return Err(err(CODE_TOO_MANY_CONTACTS));
    }
    let mut iks: Vec<&[u8; 32]> = items.iter().map(|c| &c.ik).collect();
    iks.dedup();
    let mut onions: Vec<&str> = items.iter().map(|c| c.onion.as_str()).collect();
    onions.sort_unstable();
    onions.dedup();
    if iks.len() != items.len() || onions.len() != items.len() {
        return Err(err(CODE_BAD_ARG));
    }
    let count = u32::try_from(items.len()).map_err(|_| err(CODE_BAD_ARG))?;
    let mut out = Zeroizing::new(Vec::new());
    out.extend_from_slice(&count.to_be_bytes());
    for c in items {
        out.extend_from_slice(&c.ik);
        push_be32(&mut out, c.onion.as_bytes()).ok_or_else(|| err(CODE_BAD_ARG))?;
        push_be32(&mut out, c.name.as_bytes()).ok_or_else(|| err(CODE_BAD_ARG))?;
    }
    Ok(out)
}

/// `_unpack`: any mismatch with the format — `BAD_FILE`.
fn unpack(plain: &[u8]) -> Result<Vec<FileContact>, CoreError> {
    unpack_inner(plain).ok_or_else(|| err(CODE_BAD_FILE))
}

fn unpack_inner(plain: &[u8]) -> Option<Vec<FileContact>> {
    let mut pos = 0usize;
    let mut take = |len: usize| -> Option<&[u8]> {
        let end = pos.checked_add(len)?;
        let chunk = plain.get(pos..end)?;
        pos = end;
        Some(chunk)
    };
    let be32 = |b: &[u8]| -> Option<usize> {
        usize::try_from(u32::from_be_bytes(b.try_into().ok()?)).ok()
    };
    let count = be32(take(4)?)?;
    if count > MAX_CONTACTS {
        return None;
    }
    let mut out: Vec<FileContact> = Vec::with_capacity(count);
    for _ in 0..count {
        let ik: [u8; IK_LEN] = take(IK_LEN)?.try_into().ok()?;
        let onion_len = be32(take(4)?)?;
        if onion_len != ONION_LEN {
            return None;
        }
        let onion = std::str::from_utf8(take(onion_len)?).ok()?.to_owned();
        let name_len = be32(take(4)?)?;
        if !(1..=4 * NAME_MAX).contains(&name_len) {
            return None;
        }
        let name = std::str::from_utf8(take(name_len)?).ok()?.to_owned();
        let c = FileContact { ik, onion, name };
        if !entry_ok(&c) {
            return None;
        }
        // strict order by IK (so no repeated IK); no repeated onion
        if out.last().is_some_and(|p| c.ik <= p.ik) || out.iter().any(|p| p.onion == c.onion) {
            return None;
        }
        out.push(c);
    }
    drop(take);
    (pos == plain.len()).then_some(out)
}

// ------------------------------------------------------------------------------ the file

/// `_kek`: the KEK of the file, pinned in memory (erased and unpinned on drop). An empty password
/// (or one Argon2id refuses) — `BAD_PASSWORD`.
fn file_kek(password: &str, salt: &[u8; SALT_LEN]) -> Result<PinnedSeed, CoreError> {
    argon2id::derive_kek(password, salt)
        .map(PinnedSeed::new)
        .map_err(|_| err(CODE_BAD_PASSWORD))
}

fn sha256(data: &[u8]) -> [u8; DIGEST_LEN] {
    Sha256::digest(data).into()
}

/// HMAC-SHA256(K_check, header): HKDF-Extract with the salt K_check is exactly this HMAC.
fn check_of(k_check: &myrtana_crypto::Key32, head: &[u8]) -> [u8; CHECK_LEN] {
    *hkdf::extract(k_check.expose_secret(), head).expose_secret()
}

/// `encode_contacts_file`: the contacts -> the content of the file. `fill` gives the salt and the
/// nonce (the CSPRNG of the core). The password policy is the caller's.
pub fn encode_contacts_file(
    password: &str,
    contacts: &[FileContact],
    mut fill: impl FnMut(&mut [u8]),
) -> Result<Vec<u8>, CoreError> {
    let plain = pack(contacts)?;
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    fill(&mut salt);
    fill(&mut nonce);
    let head = header(&salt, &nonce);
    let kek = file_kek(password, &salt)?;
    let keys = contacts_file_keys(kek.seed());
    drop(kek);
    let check = check_of(&keys.check, &head);
    let ct = aead::seal(&keys.enc, &nonce, &head, &plain).map_err(|_| err(CODE_BAD_ARG))?;
    drop(keys);
    drop(plain);
    let ct_len = u32::try_from(ct.len()).map_err(|_| err(CODE_TOO_MANY_CONTACTS))?;
    let mut body = Vec::with_capacity(CT_OFF + ct.len() + DIGEST_LEN);
    body.extend_from_slice(&head);
    body.extend_from_slice(&check);
    body.extend_from_slice(&ct_len.to_be_bytes());
    body.extend_from_slice(&ct);
    let digest = sha256(&body);
    body.extend_from_slice(&digest);
    Ok(body)
}

/// `_parse_outer`: (header, salt, nonce, check, ct) after the size, DIGEST and field checks;
/// otherwise `BAD_FILE`.
#[allow(clippy::type_complexity)]
fn parse_outer(
    data: &[u8],
) -> Result<
    (
        [u8; HEADER_LEN],
        [u8; SALT_LEN],
        [u8; NONCE_LEN],
        [u8; CHECK_LEN],
        &[u8],
    ),
    CoreError,
> {
    let bad = || err(CODE_BAD_FILE);
    if !(MIN_FILE_SIZE..=MAX_FILE_SIZE).contains(&data.len()) {
        return Err(bad());
    }
    let (body, digest) = data.split_at(data.len() - DIGEST_LEN);
    if !mac_eq(digest, &sha256(body)) {
        return Err(bad());
    }
    let salt: [u8; SALT_LEN] = body[32..48].try_into().map_err(|_| bad())?;
    let nonce: [u8; NONCE_LEN] = body[48..60].try_into().map_err(|_| bad())?;
    let head = header(&salt, &nonce);
    if body[..HEADER_LEN] != head {
        return Err(bad());
    }
    let check: [u8; CHECK_LEN] = body[HEADER_LEN..HEADER_LEN + CHECK_LEN]
        .try_into()
        .map_err(|_| bad())?;
    let ct_len_raw: [u8; 4] = body[HEADER_LEN + CHECK_LEN..CT_OFF]
        .try_into()
        .map_err(|_| bad())?;
    let ct_len = usize::try_from(u32::from_be_bytes(ct_len_raw)).map_err(|_| bad())?;
    if ct_len < TAG_LEN || CT_OFF.checked_add(ct_len) != Some(body.len()) {
        return Err(bad());
    }
    Ok((head, salt, nonce, check, &body[CT_OFF..]))
}

/// `decode_contacts_file`: the content of the file -> the contacts in ascending IK order. The
/// codes: module docs.
pub fn decode_contacts_file(password: &str, data: &[u8]) -> Result<Vec<FileContact>, CoreError> {
    let (head, salt, nonce, check, ct) = parse_outer(data)?;
    let kek = file_kek(password, &salt)?;
    let keys = contacts_file_keys(kek.seed());
    drop(kek);
    if !mac_eq(&check, &check_of(&keys.check, &head)) {
        return Err(err(CODE_BAD_PASSWORD));
    }
    let plain = aead::open(&keys.enc, &nonce, &head, ct).map_err(|_| err(CODE_BAD_FILE))?;
    drop(keys);
    unpack(&plain)
}

// ------------------------------------------------------------------------------ the store

/// `list_for_export` in the node thread: the whole address book. A damaged row or the state MAC
/// — `STORAGE_ERROR` (no incomplete file). The integrity events go back to the caller.
pub fn list_for_export(
    read: &ReadOnlyStore,
) -> (Result<Vec<FileContact>, CoreError>, Vec<IntegrityEvent>) {
    match read.address_book_list() {
        Ok(list) => {
            if !list.events.is_empty() {
                return (Err(err(CODE_STORAGE_ERROR)), list.events);
            }
            let items = list
                .items
                .into_iter()
                .map(|c| FileContact {
                    ik: c.ik,
                    onion: c.onion_address,
                    name: c.display_name,
                })
                .collect();
            (Ok(items), Vec::new())
        }
        Err(e) => (Err(err(CODE_STORAGE_ERROR)), e.events().to_vec()),
    }
}

/// `add_imported` in the node thread: the contacts into an empty address book in one transaction.
/// Not empty (a damaged row included) — `CONTACT_EXISTS`, nothing written; a refusal of any
/// contact rolls back all of them: a repeat or a wrong shape — `BAD_FILE`, a store failure —
/// `STORAGE_ERROR`. The number of records added.
pub fn add_imported(
    write: &mut WriteStore,
    contacts: &[FileContact],
    now_ms: i64,
) -> Result<usize, CoreError> {
    let r = with_write_transaction(write, |tx| {
        if tx.address_book_any_row()? {
            return Ok(Err(err(CODE_CONTACT_EXISTS)));
        }
        for c in contacts {
            tx.address_book_add(&c.ik, &c.onion, &c.name, now_ms)?;
        }
        Ok(Ok(contacts.len()))
    });
    match r {
        Ok(v) => v,
        Err(StoreError::KeyExists(_) | StoreError::InvalidInput(_)) => Err(err(CODE_BAD_FILE)),
        Err(_) => Err(err(CODE_STORAGE_ERROR)),
    }
}

// ------------------------------------------------------------------------------ paths and files

/// The repository root of this build (the workspace folder): the contacts file is not written
/// there and not read from there (`core_entry._REPO_ROOT`; Python takes the folder of its own
/// sources, the port takes the workspace of its build).
pub fn repo_root() -> PathBuf {
    let raw = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
    real_path(&raw).unwrap_or(raw)
}

/// `os.path.realpath(os.path.abspath(p))`: absolute, `.` and `..` removed lexically, then the
/// longest existing prefix resolved (links, junctions) and the rest appended.
fn real_path(p: &Path) -> Option<PathBuf> {
    let abs = std::path::absolute(p).ok()?;
    let mut norm = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                norm.pop();
            }
            other => norm.push(other),
        }
    }
    let mut existing = norm;
    let mut rest = Vec::new();
    loop {
        if let Ok(mut out) = fs::canonicalize(&existing) {
            for part in rest.iter().rev() {
                out.push(part);
            }
            return Some(out);
        }
        rest.push(existing.file_name()?.to_owned());
        if !existing.pop() {
            return None;
        }
    }
}

fn path_key(p: &Path) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(p.to_string_lossy().to_lowercase())
    } else {
        p.to_path_buf()
    }
}

/// `_contacts_path`: the checked absolute path of the contacts file. Empty, with NUL, a folder,
/// unresolvable or inside the repository — `BAD_ARG`. The path goes into no error.
pub fn contacts_path(path: &str) -> Result<PathBuf, CoreError> {
    let bad = || err(CODE_BAD_ARG);
    if path.is_empty() || path.contains('\0') {
        return Err(bad());
    }
    let full = real_path(Path::new(path)).ok_or_else(bad)?;
    if path_key(&full).starts_with(path_key(&repo_root())) || full.is_dir() {
        return Err(bad());
    }
    Ok(full)
}

/// `_read_limited`: at most [`MAX_FILE_SIZE`] bytes; larger — `BAD_FILE`; no file or an OS error
/// — `FILE_ERROR`.
pub fn read_limited(path: &Path) -> Result<Vec<u8>, CoreError> {
    let f = File::open(path).map_err(|_| err(CODE_FILE_ERROR))?;
    let mut data = Vec::new();
    f.take(MAX_FILE_SIZE as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| err(CODE_FILE_ERROR))?;
    if data.len() > MAX_FILE_SIZE {
        return Err(err(CODE_BAD_FILE));
    }
    Ok(data)
}

fn create_new(path: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

/// `_remove_reservation`: the empty placeholder removed only if it is still the same empty file.
fn remove_reservation(path: &Path, reserved: &fs::Metadata) {
    if let Ok(st) = fs::metadata(path)
        && st.len() == 0
        && st.modified().ok() == reserved.modified().ok()
    {
        let _ = fs::remove_file(path);
    }
}

/// `_write_atomic`: the target name reserved by an exclusive create, the data written to a
/// temporary file next to it (exclusive, fsync), then the rename over the placeholder. The target
/// exists — `FILE_EXISTS`; an OS error — `FILE_ERROR` (the temporary file and the placeholder
/// removed). `fill` gives the random part of the temporary name.
pub fn write_atomic(
    path: &Path,
    data: &[u8],
    mut fill: impl FnMut(&mut [u8]),
) -> Result<(), CoreError> {
    if path.exists() {
        return Err(err(CODE_FILE_EXISTS));
    }
    let reserved = match create_new(path) {
        Ok(f) => f.metadata().map_err(|_| err(CODE_FILE_ERROR))?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(err(CODE_FILE_EXISTS));
        }
        Err(_) => return Err(err(CODE_FILE_ERROR)),
    };
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
        remove_reservation(path, &reserved);
        return Err(err(CODE_FILE_ERROR));
    };
    let mut rnd = [0u8; 8];
    fill(&mut rnd);
    let tmp = folder.join(format!(".{}.{}.tmp", name.to_string_lossy(), hex(&rnd)));
    let written = (|| -> std::io::Result<()> {
        let mut f = create_new(&tmp)?;
        f.write_all(data)?;
        f.flush()?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if written.is_err() {
        if tmp.exists() {
            let _ = fs::remove_file(&tmp);
        }
        remove_reservation(path, &reserved);
        return Err(err(CODE_FILE_ERROR));
    }
    Ok(())
}
