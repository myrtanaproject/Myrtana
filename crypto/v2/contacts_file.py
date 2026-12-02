"""Export and import of the address book to an encrypted file (stage 3, contacts file).

The file contains only the contacts of the address book: IK (32 bytes), the onion address (v3, 62 characters) and
the display name. There are no other secrets (seeds, pre-keys, epoch keys, the queue) in the file;
added_at_ms is not carried over (on import it is the time of the import).

The cryptography is the primitives of storage.py; there are no new ones:
  * KEK = storage.derive_kek(password, salt) — Argon2id (UTF-8(NFC(password)), salt 16 bytes,
    m = 65536 KiB, t = 3, p = 4, version 0x13, 32 bytes); the parameters are the same as for the store;
  * PRK = HKDF-Extract(DOMAIN_LABEL, KEK), DOMAIN_LABEL = "myrtana-v2-contacts-file-v1";
    K_enc = HKDF-Expand(PRK, "contacts-enc", 32), K_check = HKDF-Expand(PRK, "contacts-check", 32);
  * encryption — ChaCha20-Poly1305 (the same AEAD as the blobs of storage.py), a random 12-byte nonce,
    AAD = the header (bytes 0..59, including the MAGIC label and the version).

File format (version 1). All integers are big-endian, without alignment:

    offset  length  field
    0         16    MAGIC = "MYRTANA-CONTACTS" (ASCII)
    16        2     FORMAT_VERSION = 1 (BE16)
    18        1     KDF_ID = 0x01 (Argon2id)
    19        1     ARGON2_VERSION = 0x13
    20        4     m, KiB = 65536 (BE32)
    24        4     t = 3 (BE32)
    28        4     p = 4 (BE32)
    32        16    Argon2id salt (random)
    48        12    ChaCha20-Poly1305 nonce (random)
    ---- end of header (HEADER_LEN = 60) ----
    60        32    CHECK = HMAC-SHA256(K_check, header) — password check
    92        4     CT_LEN (BE32), not less than 16
    96        CT_LEN CT = ChaCha20-Poly1305(K_enc, nonce, plaintext, AAD = header)
    96+CT_LEN 32    DIGEST = SHA-256(all preceding bytes of the file) — integrity check without a key

Plaintext:

    COUNT (BE32), then COUNT records in ascending IK order:
        IK (32) || BE32(length of the UTF-8 onion) || UTF-8(onion) || BE32(length of the UTF-8 name) || UTF-8(name)

    onion — a canonical onion v3 record (storage._check_contact_onion); the name is NFC, 1..64 characters
    without control characters (storage._check_contact_name). IK and onion are not repeated.
    Extra bytes after the last record are an error.

The Argon2 parameters in the header are not configurable: they are read and checked against the expected ones;
other values are BAD_FILE (a file must not be able to make the core run Argon2 with huge memory).

Parsing and error codes (core_ipc.CoreError, the exception text carries only the code):
  1. not bytes, shorter than 144 bytes or longer than MAX_FILE_SIZE — BAD_FILE;
  2. DIGEST does not match — BAD_FILE (any changed or lost byte of the file);
  3. MAGIC, version, Argon2 parameters, CT_LEN wrong — BAD_FILE;
  4. the password is not a string — BAD_ARG; empty or not encodable in UTF-8 — BAD_PASSWORD;
  5. CHECK does not match — BAD_PASSWORD (wrong password; DIGEST already matched, so the file is intact);
  6. CHECK matches, the AEAD tag does not — BAD_FILE (the password is right, the content was substituted);
  7. the plaintext does not parse or the fields have a wrong shape — BAD_FILE.
The user sees exactly one code: BAD_PASSWORD (wrong password) or BAD_FILE (the file is damaged or of another
format); there are no other distinctions outward.

Import is only into an empty address book: if there is at least one row of contacts (including a damaged one),
the result is CONTACT_EXISTS and nothing is written. The check and the write are one transaction,
store.transaction(): a failure on any contact rolls back all of them. Store errors are STORAGE_ERROR.

Secrets: the KEK is a bytearray, pinned by memlock.lock and erased by storage._wipe in a finally block;
the plaintext is assembled and decrypted in a bytearray and erased. The bytes copies (the password in UTF-8
inside derive_kek, K_enc and K_check from HKDF, the result of decrypt, the strings of names and addresses) are
not erased — a residual risk, as in storage.py. The password is not stored. The module keeps no log; the error
texts are constant, without the password, names, addresses or IKs.
"""

import hashlib
import hmac
import os
import sqlite3
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

import core_ipc
import ed25519_strict
import memlock
import storage
from derive import hkdf_expand, hkdf_extract

MAGIC = b"MYRTANA-CONTACTS"                     # 16 bytes
FORMAT_VERSION = 1
KDF_ARGON2ID = 0x01
DOMAIN_LABEL = b"myrtana-v2-contacts-file-v1"   # HKDF-Extract salt: an explicit domain label
INFO_ENC = b"contacts-enc"
INFO_CHECK = b"contacts-check"

SALT_LEN = storage.SALT_LEN                     # 16
NONCE_LEN = storage.NONCE_LEN                   # 12
TAG_LEN = storage.TAG_LEN                       # 16
CHECK_LEN = 32
DIGEST_LEN = 32
IK_LEN = storage.CONTACT_ID_LEN                 # 32

HEADER_LEN = 16 + 2 + 1 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN      # 60
_CT_OFF = HEADER_LEN + CHECK_LEN + 4                                # 96
MIN_FILE_SIZE = _CT_OFF + TAG_LEN + DIGEST_LEN                      # 144
MAX_FILE_SIZE = 1024 * 1024                                         # 1 MiB
MAX_CONTACTS = 2000          # at most 2000 records of 358 bytes each — less than MAX_FILE_SIZE

BAD_FILE = "BAD_FILE"
BAD_PASSWORD = "BAD_PASSWORD"
BAD_ARG = "BAD_ARG"
CONTACT_EXISTS = "CONTACT_EXISTS"
STORAGE_ERROR = "STORAGE_ERROR"
TOO_MANY_CONTACTS = "TOO_MANY_CONTACTS"


def _err(code):
    return core_ipc.CoreError(code)


def _header(salt: bytes, nonce: bytes) -> bytes:
    return (MAGIC + FORMAT_VERSION.to_bytes(2, "big") + bytes([KDF_ARGON2ID, storage.ARGON2_VERSION])
            + storage.ARGON2_M_KIB.to_bytes(4, "big") + storage.ARGON2_T.to_bytes(4, "big")
            + storage.ARGON2_P.to_bytes(4, "big") + salt + nonce)


def _kek(password, salt: bytes) -> bytearray:
    """The KEK of the file (a bytearray, pinned by memlock). A password that is not a string — BAD_ARG; empty or not
    encodable — BAD_PASSWORD. The caller erases the result (_drop_kek)."""
    if not isinstance(password, str):
        raise _err(BAD_ARG)
    try:
        kek = bytearray(storage.derive_kek(password, salt))
    except ValueError:
        raise _err(BAD_PASSWORD) from None
    memlock.lock(kek)
    return kek


def _drop_kek(kek) -> None:
    if kek is not None:
        storage._wipe(kek)
        memlock.unlock(kek)  # after the erasing: the page is never unpinned with the key


def _subkeys(kek: bytearray) -> tuple[bytes, bytes]:
    prk = hkdf_extract(DOMAIN_LABEL, storage._check_key(kek, storage.KEK_LEN, "KEK"))
    return hkdf_expand(prk, INFO_ENC, 32), hkdf_expand(prk, INFO_CHECK, 32)


# ------------------------------------------------------------ plaintext

def _be32_bytes(raw: bytes) -> bytes:
    return len(raw).to_bytes(4, "big") + raw


def _check_entry(ik, onion, name) -> tuple[bytes, str, str]:
    """The shape of one record (as when writing to the address book). Error — ValueError without values."""
    ik = storage._check_bytes(ik, IK_LEN, "IK")
    # I2: the IK must be a strict Ed25519 public key (canonical, on the curve, not of small order).
    try:
        ed25519_strict.check_public_key(ik)
    except Exception:  # noqa: BLE001 — the reason code is not shown with the value
        raise ValueError("IK: not a valid public key") from None
    onion = storage._check_contact_onion(onion)
    canon = storage._check_contact_name(name)
    if canon != name:                    # in the file the name is already in NFC
        raise ValueError("display_name: not NFC")
    return ik, onion, canon


def _pack(contacts) -> bytearray:
    """[(ik, onion, name)] -> plaintext (bytearray). Sorted by IK; a repeated IK or onion is a ValueError."""
    items = sorted((_check_entry(ik, onion, name) for ik, onion, name in contacts),
                   key=lambda e: e[0])
    if len(items) > MAX_CONTACTS:
        raise _err(TOO_MANY_CONTACTS)
    if len({e[0] for e in items}) != len(items) or len({e[1] for e in items}) != len(items):
        raise ValueError("duplicate IK or onion")
    out = bytearray(len(items).to_bytes(4, "big"))
    for ik, onion, name in items:
        out += ik
        out += _be32_bytes(onion.encode("utf-8"))
        out += _be32_bytes(name.encode("utf-8"))
    return out


def _unpack(plain) -> list:
    """Plaintext -> [(ik, onion, name)]. Any mismatch with the format is BAD_FILE."""
    try:
        view = memoryview(plain)
        try:
            n = len(view)
            if n < 4:
                raise ValueError
            count = int.from_bytes(view[0:4], "big")
            if count > MAX_CONTACTS:
                raise ValueError
            pos = 4
            out = []
            iks, onions = set(), set()
            prev_ik = None

            def take(length):
                nonlocal pos
                if length < 0 or pos + length > n:
                    raise ValueError
                chunk = bytes(view[pos:pos + length])
                pos += length
                return chunk

            for _ in range(count):
                ik = take(IK_LEN)
                onion_len = int.from_bytes(take(4), "big")
                if onion_len != storage.CONTACT_ONION_LEN:
                    raise ValueError
                onion = take(onion_len).decode("utf-8")
                name_len = int.from_bytes(take(4), "big")
                if not 1 <= name_len <= 4 * storage.CONTACT_NAME_MAX:
                    raise ValueError
                name = take(name_len).decode("utf-8")
                ik, onion, name = _check_entry(ik, onion, name)
                if prev_ik is not None and ik <= prev_ik:      # strict order by IK
                    raise ValueError
                if ik in iks or onion in onions:
                    raise ValueError
                prev_ik = ik
                iks.add(ik)
                onions.add(onion)
                out.append((ik, onion, name))
            if pos != n:
                raise ValueError
            return out
        finally:
            view.release()
    except (ValueError, TypeError, UnicodeError):
        raise _err(BAD_FILE) from None


# ------------------------------------------------------------ file without the store

def encode_contacts_file(password, contacts) -> bytes:
    """[(ik, onion, name)] -> the content of the file. A password that is not a string — BAD_ARG; empty — BAD_PASSWORD;
    a wrong shape of a contact or a repeat — BAD_ARG; more than MAX_CONTACTS — TOO_MANY_CONTACTS.
    The password length policy belongs to the caller (the core command)."""
    if not isinstance(password, str):
        raise _err(BAD_ARG)
    try:
        plain = _pack(contacts)
    except (ValueError, TypeError):
        raise _err(BAD_ARG) from None
    kek = None
    try:
        salt = os.urandom(SALT_LEN)
        nonce = os.urandom(NONCE_LEN)
        header = _header(salt, nonce)
        kek = _kek(password, salt)
        k_enc, k_check = _subkeys(kek)
        check = hmac.new(k_check, header, hashlib.sha256).digest()
        ct = ChaCha20Poly1305(k_enc).encrypt(nonce, plain, header)
        del k_enc, k_check
    finally:
        _drop_kek(kek)
        storage._wipe(plain)
    body = header + check + len(ct).to_bytes(4, "big") + ct
    return body + hashlib.sha256(body).digest()


def _parse_outer(data) -> tuple[bytes, bytes, bytes, bytes, bytes]:
    """(header, salt, nonce, check, ct) after the size, DIGEST and field checks. Otherwise BAD_FILE."""
    if not isinstance(data, (bytes, bytearray)):
        raise _err(BAD_FILE)
    if not MIN_FILE_SIZE <= len(data) <= MAX_FILE_SIZE:
        raise _err(BAD_FILE)
    data = bytes(data)
    body, digest = data[:-DIGEST_LEN], data[-DIGEST_LEN:]
    if not hmac.compare_digest(hashlib.sha256(body).digest(), digest):
        raise _err(BAD_FILE)
    header = body[:HEADER_LEN]
    salt = header[32:32 + SALT_LEN]
    nonce = header[48:48 + NONCE_LEN]
    if header != _header(salt, nonce):            # MAGIC, version, KDF and Argon2 parameters
        raise _err(BAD_FILE)
    check = body[HEADER_LEN:HEADER_LEN + CHECK_LEN]
    ct_len = int.from_bytes(body[HEADER_LEN + CHECK_LEN:_CT_OFF], "big")
    if ct_len < TAG_LEN or _CT_OFF + ct_len != len(body):
        raise _err(BAD_FILE)
    return header, salt, nonce, check, body[_CT_OFF:]


def decode_contacts_file(password, data) -> list:
    """The content of the file -> [(ik, onion, name)] in ascending IK order. The codes are in the module docstring:
    BAD_FILE (size, DIGEST, fields, AEAD tag with a correct password, plaintext), BAD_ARG (a password that is not
    a string), BAD_PASSWORD (empty or wrong password)."""
    if not isinstance(password, str):
        raise _err(BAD_ARG)
    header, salt, nonce, check, ct = _parse_outer(data)
    kek = None
    plain = None
    try:
        kek = _kek(password, salt)
        k_enc, k_check = _subkeys(kek)
        if not hmac.compare_digest(hmac.new(k_check, header, hashlib.sha256).digest(), check):
            raise _err(BAD_PASSWORD)
        try:
            plain = bytearray(ChaCha20Poly1305(k_enc).decrypt(nonce, ct, header))
        except InvalidTag:
            raise _err(BAD_FILE) from None
        del k_enc, k_check
        return _unpack(plain)
    finally:
        _drop_kek(kek)
        storage._wipe(plain)


# ------------------------------------------------------------ with the store

def list_for_export(store) -> list:
    """[(ik, onion, name)] of the whole address book. A damaged row (row_mac, shape) or the MAC of the state —
    STORAGE_ERROR: the export does not silently produce an incomplete file."""
    try:
        with store.transaction() as db:
            total = db.execute("SELECT COUNT(*) FROM contacts").fetchone()[0]
            rows = store.address_book_list()
        if len(rows) != total:
            raise _err(STORAGE_ERROR)
        return [(bytes(ik), onion, name) for ik, onion, name, _added in rows]
    except (storage.StorageError, sqlite3.Error):
        raise _err(STORAGE_ERROR) from None


def add_imported(store, contacts, now_ms: int | None = None) -> int:
    """Write the contacts into an empty address book in one transaction. If the book is not empty —
    CONTACT_EXISTS, nothing is written. A write refusal on any contact rolls back all of them: a repeat or
    a wrong shape — BAD_FILE, a store failure — STORAGE_ERROR. Returns the number of records added."""
    if now_ms is None:
        now_ms = int(time.time() * 1000)
    try:
        with store.transaction() as db:
            if db.execute("SELECT 1 FROM contacts LIMIT 1").fetchone() is not None:
                raise _err(CONTACT_EXISTS)
            for ik, onion, name in contacts:
                try:
                    store.address_book_add(ik, onion, name, now_ms)
                except (storage.KeyExistsError, ValueError):
                    raise _err(BAD_FILE) from None
        return len(contacts)
    except (storage.StorageError, sqlite3.Error):
        raise _err(STORAGE_ERROR) from None


def export_contacts(store, password) -> bytes:
    """The address book of an open store -> the content of the encrypted file (bytes)."""
    return encode_contacts_file(password, list_for_export(store))


def import_contacts(store, password, data, now_ms: int | None = None) -> int:
    """The content of the file -> contacts into an empty address book. First the file and the password (BAD_FILE,
    BAD_PASSWORD, BAD_ARG), then the book (CONTACT_EXISTS, STORAGE_ERROR). The number added."""
    return add_imported(store, decode_contacts_file(password, data), now_ms)
