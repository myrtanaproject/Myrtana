"""The keys.sqlite store, Scheme B (Myrtana v2, stage 2, layer 1).

Specification: docs\\protocol-v2.md, sections 11.6, 13.7 and 17.1; the formulas are in section 13.7.

    password   = UTF-8(NFC(string)); empty — ValueError                       (13.7 item 6)
    KEK        = Argon2id(password, salt 16 B; m=65536 KiB, t=3, p=4, v0x13) -> 32 B

    PRK        = HKDF-Extract(salt = "myrtana-v2-keystore-wrap-v1", IKM = KEK)
    wrapper    = HKDF-Expand(PRK, info = contact (32 B) || Key_ID (4 B), 32)
                                          # info — 36 B; in RAM only (item 2)
    blob       = ChaCha20-Poly1305(wrapper, nonce 12 B from CSPRNG, pre-key 32 B, AAD)
    AAD        = "myrtana-v2-keystore-blob" || BLOB_AAD_VERSION (1 B, 0x01) || Key_ID (4 B)
                                                                        (item 3)
    PRK_mac        = HKDF-Extract(salt = "myrtana-v2-keystore-mac-v1", IKM = KEK)
    STATUS_MAC_KEY = HKDF-Expand(PRK_mac, info = "status-mac-v1", 32)
    row_mac        = HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-keystore-row"
                                 || contact (32 B) || Key_ID (4 B) || status
                                 || mark (9 B) || ver (8 B, BE)
                                 || USED mark (9 B))
                     mark = 0x00 || 8 zero bytes, if deprecated_at_ms is absent,
                            otherwise 0x01 || deprecated_at_ms (8 B, BE)
                     USED mark = 0x00 || 8 zero bytes, if used_at_ms is absent,
                            otherwise 0x01 || used_at_ms (8 B, BE)     (item 48, 35d)
    state_mac      = HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-keystore-prekeys-state"
                                 || number of rows (8 B, BE)
                                 || row_mac of all rows of prekeys in ascending order
                                    (contact, Key_ID))      # meta.prekeys_state_mac
                                                                        (item 4)
    META_MAC_KEY   = HKDF-Expand(PRK_mac, info = "meta-mac-v1", 32)
    meta_mac       = HMAC-SHA256(META_MAC_KEY, "myrtana-v2-keystore-meta"
                                 || format version (1 B)
                                 || m || t || p || Argon2 version || KEK length
                                 || salt (16 B))        # numbers — 4 B each, BE (item 5)

A pre-key row is identified by the pair (contact, Key_ID); the contact is the IK of the contact,
32 bytes (item 1). On disk: the KEK salt, the format version, the MAC of the metadata and the rows
(contact_id, key_id, nonce, ciphertext, status, row_mac, deprecated_at_ms, ver, used_at_ms),
the MAC of the state of the prekeys table (meta.prekeys_state_mac). The password, the KEK, the wrappers
and the MAC keys are not written to disk.

On opening: a mismatch of meta_mac (a wrong password, a substituted salt or MAC) — WrongPasswordError, the
causes are not told apart; then the row_mac of all rows and the state_mac are checked; a mismatch —
RowMacError, the store is not opened.

Protection against rollback of a row (13.7 item 4, correction A3, 2026-11-17). ver is the version counter
of the row: 1 when written, +1 at each change of the status; it is covered by row_mac together with the
status and deprecated_at_ms. The counter by itself does not close a rollback: the previous row
(status, mark, ver, row_mac) is a valid pair. Therefore the row_mac values of all rows are linked by one
state_mac in meta: a return of one row to its previous state changes the list of row_mac, and state_mac does not
match. state_mac cannot be forged without the KEK; the earlier state_mac can be returned only together with ALL
rows of prekeys from that moment (a rollback of the whole table is a special case of a rollback of the file: an
accepted risk, item 8). Deletion and insertion of a row without the KEK are detected in the same way.
state_mac is checked: on opening; in get_prekey_meta (receipt of IS_EPOCH_INIT); before each write to
prekeys (otherwise recomputing state_mac would legitimize a rollback made while the store was open).
It is recomputed in the same transaction as the write; inside transaction() — once before COMMIT. The cost is a pass
over all row_mac of the table for the check and for the recomputation.

used_at_ms (item 48, subpackage 35d, 2026-11-18; 11.6 and 12.1) — the local time of the transition of a pre-key
to USED (Unix, ms): it is written by mark_prekey_used in the same UPDATE as the status, in the transaction of receipt
of msg_index = 1 (12.1). There are no other paths to USED: put_prekey and set_status do not accept the status USED,
and set_status does not lead out of USED. The rule "the status is USED if and only if the mark is set" is part of the
row check: USED without a mark (or another status with a mark) — RowMacError, the row is not deleted. Collection of
prekeys: DEPRECATED — by now > deprecated_at_ms + W + D; USED — by now > used_at_ms + W + D (the boundaries are
inclusive; the deprecated_at_ms mark of a USED row does not affect the period); ACTIVE is not deleted by period.
Format version 1, no migration: a database without the column used_at_ms does not open (CorruptedStoreError).

Alice's bundle pool (12.2) — the same pattern on the table alice_pool:
    alice_row_mac   = HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-alice-pool-row"
                                  || contact (32 B) || Key_ID (4 B) || status
                                  || ver (8 B, BE) || received_at_ms (8 B, BE)
                                  || DEPRECATED mark (9 B))
                                  # received_at_ms — the local time of the bundle receipt (11.6)
                                  # mark = 0x00 || 8 zero bytes, if deprecated_at_ms
                                  #   is NULL (status AVAILABLE or USED), otherwise
                                  #   0x01 || deprecated_at_ms (8 B, BE) (status DEPRECATED)
    alice_state_mac = HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-alice-pool-state"
                                  || number of rows (8 B, BE)
                                  || row_mac of all rows of alice_pool in ascending order
                                     (contact, Key_ID))   # meta.alice_pool_state_mac
ver is 1 when the row is written, +1 at each change of the status. alice_pool_state_mac is written to meta when the
store is created (an empty table) and is checked: on opening (together with the row_mac of all rows of the pool;
if the table does not exist yet, the pool is empty); in alice_get_key and alice_count; before each write to alice_pool.
It is recomputed in the same transaction as the write. The format version has not changed, there is no migration:
a database without the row alice_pool_state_mac, or with the table alice_pool without the column ver, does not open.
deprecated_at_ms (11.6, statement of 2026-11-17, item 2) — the local time of the transition of a row to DEPRECATED
(Unix, ms); NULL while the row is AVAILABLE or USED. The rule "the status is DEPRECATED if and only if the mark is set"
is part of the row check: a row DEPRECATED without a mark (or AVAILABLE/USED with a mark) does not have a valid row_mac —
RowMacError, as for a substitution (alice_row_mac is not computed for such a pair). A database whose table alice_pool has
no column deprecated_at_ms does not open (CorruptedStoreError; no migration, format — version 1).
Collection of the pool: DEPRECATED — by now > deprecated_at_ms + W + D; USED — by
now > received_at_ms + W + D (the boundaries are inclusive); AVAILABLE is not deleted by period.

The pending Hard Reset (12.6, B2; item 36 — 35a-fix) — the first table on the pattern of format 2
(integrity-layer-v1.md, sections 1 and 3):
    INTEGRITY_MAC_KEY = HKDF-Expand(PRK_mac, info = "integrity-mac-v2", 32)
    row_mac   = HMAC-SHA256(INTEGRITY_MAC_KEY, "myrtana-v2-row" || 0x02
                            || 0x12 || "pending_hard_reset" || BE64(ver)
                            || ik_a (32 B) || nonce_a (32 B) || I64(created_at_ms)
                            || I64(received_at_ms) || I64(expires_at_ms)
                            || request (171 B REQ_BUNDLE or 3731 B RES_CONTACT;))
    state_mac = HMAC-SHA256(INTEGRITY_MAC_KEY, "myrtana-v2-state" || 0x02
                            || 0x12 || "pending_hard_reset" || BE64(n)
                            || row_mac of the rows in ascending order of ik_a (byte by byte))
                                                 # meta."state_mac.pending_hard_reset"
I64 — 8 B BE, two's complement; 0x02 — the version of the format of the integrity layer (the constant
INTEGRITY_FORMAT_VERSION), 0x12 — the length of the label (18). ver is 1 on insertion, +1 at each replacement of the row.
Checks: on opening (row_mac of all rows, then state_mac); on each read (the list, "Accept", "Reject", the issue) and
before each write — row_mac of all rows and state_mac (the table has one row per contact, so the pass is cheap).
state_mac is recomputed in the same transaction as the write; inside transaction() — once before COMMIT. A refusal — RowMacError.
Residual risk: a rollback of the table together with the row of meta state_mac.pending_hard_reset without the KEK is
not detected — db_mac (section 3 of the document) is not introduced; it is closed by the global format 2.
The global transition of the integrity layer is a separate step (meta.format_version 2 is the wrapper type tag
format below, not the integrity layer). The transition — variant A: a database without
the row state_mac.pending_hard_reset, or with the table pending_hard_reset without row_mac/ver, does not open.

The state of epochs (17.3) — the same pattern on epoch_keys:
    epoch_row_mac   = HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-epoch-row" || IK_S (32 B)
                                  || epoch_id (16 B) || BE16(last_msg_index)
                                  || BE64(last_active_ms) || BE64(created_at_ms)
                                  || BE64(ver) || nonce (12 B) || ciphertext (48 B))
    epoch_state_mac = HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-epoch-state"
                                  || number of rows (8 B, BE)
                                  || row_mac of all rows of epoch_keys in ascending order
                                     (IK_S, epoch_id))    # meta.epoch_keys_state_mac
ver — 1 when the row is written, +1 at each change (in the same UPDATE). epoch_keys_state_mac is written to meta when the
store is created (an empty table) and is checked: on opening (after the row_mac of all rows; if the table does not exist yet, it is empty);
when a row is read (epoch_get, epoch_last_active, epoch_exists); before each write. It is recomputed in the same transaction as the
write; inside transaction() — once before COMMIT. The wrapper of the blob (format 2):
    epoch_wrapper = HKDF-Expand(HKDF-Extract("myrtana-v2-keystore-wrap-v1", KEK),
                                info = "epoch-wrap" 0x00 || IK_S (32 B) || epoch_id (16 B), 32)   # info — 59 B
There is no migration: a database without the row
epoch_keys_state_mac does not open (RowMacError), a table epoch_keys without the column ver — CorruptedStoreError.

The send queue send_queue (12.3 Option A, 11.5):
    wrapper  = HKDF-Expand(HKDF-Extract("myrtana-v2-keystore-wrap-v1", KEK),
                          info = "queue-wrap" 0x00 || contact (32 B) || msg_id (16 B), 32)
                                                        # info — 59 B (format 2)
    payload  = nonce (12 B CSPRNG) || ChaCha20-Poly1305(wrapper, nonce, plaintext, AAD)
    AAD      = "myrtana-v2-keystore-blob" || BLOB_AAD_VERSION (1 B, 0x01) || msg_id (16 B)
               (the implementer's decision: the structure of the AAD of the pre-keys with msg_id instead of Key_ID)
    row_mac  = HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-send-queue-row" || contact (32 B)
                           || msg_id (16 B) || status (ASCII) || BE64(created_at_ms)
                           || BE64(ver) || (0x00 | 0x01 || payload))
    sq_state_mac = HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-send-queue-state"
                               || number of rows (8 B, BE)
                               || row_mac of all rows of send_queue in ascending order
                                  (contact, msg_id))   # meta.send_queue_state_mac
Statuses WAITING_KEYS (payload set) and EXPIRED (payload NULL); a sent row is deleted.
ver — 1 on insertion, +1 on expiry. send_queue_state_mac
is written to meta when the store is created (an empty table), is checked on opening
(after the row_mac of all rows), on reading (send_queue_get, send_queue_list — after the row_mac of the
selected rows,) and before each write to send_queue; it is recomputed in the same
transaction as the write (inside transaction() — once before COMMIT). A mismatch — RowMacError.
There is no migration: a database without the table send_queue does not open
(CorruptedStoreError); without the row meta send_queue_state_mac — RowMacError.

The address book contacts:
    ik (32 B, PK, open) | onion_index (32 B, UNIQUE — a blind index,)
    | onion_address (blob 90 B) | display_name (blob 29..284 B) | added_at_ms | ver | row_mac
 (CONTACTS_FORMAT 2; the table version did not change FORMAT_VERSION): the values of the fields — the onion v3 (62 characters,
    canonical form) and the name (NFC, 1..64 code points, without Cc) — are stored only as ciphertext:
    PRK_ct  = HKDF-Extract("myrtana-v2-contacts-v1", KEK)
    K_field = HKDF-Expand(PRK_ct, "contacts-field", 32)
    K_blind = HKDF-Expand(PRK_ct, "contacts-blind-onion", 32)
    blob    = nonce (12, CSPRNG) || ChaCha20-Poly1305(K_field, nonce, UTF-8(value),
              AAD = "myrtana-v2-contacts-field" || field (0x01 onion | 0x02 name) || ik)
    onion_index = HMAC-SHA256(K_blind, "myrtana-v2-contacts-blind-onion" || canonical address)
    row_mac  = HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-contacts-row" || ik (32 B)
                           || onion_index (32 B) || blob onion (90 B)
                           || BE32(len) || blob name
                           || BE64(added_at_ms) || BE64(ver))
    ct_state_mac = HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-contacts-state"
                               || number of rows (8 B, BE)
                               || row_mac of all rows of contacts in ascending order of ik)
                                                       # meta.contacts_state_mac
ver — 1 on addition, +1 on renaming. contacts_state_mac is written to meta when the store is created
(an empty table), is checked on opening (after the row_mac of all rows), on reading
(address_book_get, address_book_list) and before each write; it is recomputed in the same
transaction as the write (inside transaction() — once before COMMIT). A mismatch, or a missing row of meta — RowMacError(table="contacts").
There is no migration: a database without the table contacts, and a database with a table contacts of version 1 (fields
in plaintext; the mark is the layout of the table: no column onion_index) do not open (CorruptedStoreError). One onion address
belongs to no more than one contact (UNIQUE on onion_index,; a repeat — KeyExistsError). The table does not
affect the introduction (has_contact — by prekeys and epoch_keys); address_book_remove does not touch prekeys and epoch_keys.
The IK, the onion address and the name get neither into the logs nor into the exception texts.

The chat messages:
    contact_ik (32) | msg_id (16) | direction ('IN'|'OUT') | status (IN: 'RECEIVED';
    OUT: 'SENT'|'DELIVERED') | ts_ms | body | row_mac;  PK (contact_ik, msg_id),
    index (contact_ik, ts_ms)
    K_body  = HKDF-Expand(HKDF-Extract("myrtana-v2-messages-v1", KEK), "messages-body", 32)
    body    = nonce (12, CSPRNG) || ChaCha20-Poly1305(K_body, nonce, UTF-8 of the text 1..4096 B,
              AAD = contact_ik || msg_id || ASCII(direction))
    row_mac = HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-messages-row" || contact_ik || msg_id
                          || BE8(len) || direction || BE8(len) || status || BE64(ts_ms)
                          || BE32(len(body)) || body)
There is no MAC of the state of the table. The version is by the layout of the table: a database without the table messages
(before), or with a different layout, gives CorruptedStoreError on opening ("messages: unsupported table format version"),
there is no migration. The text of the messages gets neither into the logs nor into the exception texts.

Implementation decisions (they are not in section 13.7):
  - the password is accepted only as str; bytes/bytearray — ValueError;
  - the "status" in row_mac is the ASCII bytes of the status string ("ACTIVE"/"DEPRECATED"/"USED");
    the status is followed by 26 bytes of fixed length (the mark, ver and the USED mark — item 48),
    so the parsing of the body is unambiguous with a variable length of the status;
  - the layout of the body of meta_mac (the prefix, the order of the fields, 4 B BE per number);
  - Key_ID is passed as 4 bytes in network order (as in the packets), and it enters the info and the
    AAD without conversion;
  - FORMAT_VERSION is 2: the HKDF info of the epoch and send queue wrappers starts with a type tag
    ("epoch-wrap" 0x00, "queue-wrap" 0x00); without it equal epoch_id and msg_id under one contact gave
    one key. There is no migration: a database with meta.format_version 1 does not open
    (StorageVersionError, "storage version changed, create a new node"). meta_mac covers the new byte;
    the version byte inside the blob AADs (prekeys, send_queue, node seeds) is BLOB_AAD_VERSION = 1, unchanged.

The wrapper depends on the KEK, the contact and Key_ID (item 2): two contacts with the same Key_ID have different wrappers,
and a blob (nonce and ciphertext) moved into the row of another contact is not decrypted — get_prekey gives
cryptography.exceptions.InvalidTag (item 3). The AAD does not include the contact (item 3): the binding of the blob to the
contact goes through the wrapper. row_mac does not cover nonce and ciphertext (item 3).

Limitations: the KEK, the subkeys of KeyStore and the node seeds are kept in bytearrays; close() erases them
in place and unpins the pinned ones (memlock). Intermediate values in bytes (the output of derive_kek, the wrappers
from derive_wrapper, HKDF outputs) are immutable and cannot be reliably erased from memory. Deleting a row does not guarantee physical erasure (section 11.5, residual risk). Changing
the password is not implemented (13.7 item 7). The module keeps no logs.
"""

import contextlib
import ctypes
import functools
import hashlib
import hmac
import logging
import os
import re
import sqlite3
import struct
import subprocess
import unicodedata

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from derive import ONION_SUFFIX, hkdf_expand, hkdf_extract, onion_pubkey_from_address
import memlock   # VirtualLock for the KEK (where possible, without exceptions)

FORMAT_VERSION = 2

# Format 2: the HKDF info of the epoch and send queue wrappers starts with a type tag (WRAP_INFO_EPOCH,
# WRAP_INFO_QUEUE), so equal epoch_id and msg_id no longer give the same key. There is no migration:
# a database of an earlier format (meta.format_version below FORMAT_VERSION) does not open
# (StorageVersionError, STORAGE_VERSION_CHANGED). The version byte inside the blob AADs of prekeys,
# send_queue and the node seeds is BLOB_AAD_VERSION and stays 1: the AAD bytes are unchanged.
STORAGE_VERSION_CHANGED = "storage version changed, create a new node"
BLOB_AAD_VERSION = 1

# (narrowing): the version is raised only for the table
# contacts. FORMAT_VERSION, meta_mac and the AAD of the blobs of prekeys/send_queue/seed are not changed.
# The version mark of contacts is the layout of the table (meta is not touched): the column onion_index is present —
# version 2 (fields encrypted, blind index); no onion_index but onion_address present — version 1
# (fields in plaintext). A table of version 1 at opening — CorruptedStoreError (no migration).
CONTACTS_FORMAT = 2

# the chat — the table messages (by the pattern of the version only for the table).
# FORMAT_VERSION, meta_mac and the AAD of the blobs of prekeys/send_queue/seed/meta are not changed. The version mark —
# the layout of the table (meta is not touched): the table messages is present and contains all the columns
# MESSAGES_COLUMNS — version 1 (MESSAGES_FORMAT); no table (a database before) — None;
# a table of another layout — 0. Everything except MESSAGES_FORMAT is CorruptedStoreError at opening
# ("chat: unsupported table format version"); there is no migration.
MESSAGES_FORMAT = 1

# Argon2id, section 17.1 of the specification.
ARGON2_M_KIB = 65536
ARGON2_T = 3
ARGON2_P = 4
ARGON2_VERSION = 0x13
KEK_LEN = 32
SALT_LEN = 16

CONTACT_ID_LEN = 32  # IK of the contact (section 13.7)
KEY_ID_LEN = 4       # KEY_ID: 4 bytes (section 3 of the specification)
MSG_ID_LEN = 16      # msg_id: 16 bytes (the msg_id cache, 11.4;)
PREKEY_LEN = 32      # private key of X25519
NONCE_LEN = 12
_NONCE_A_LEN = 32    # nonce_A of the protocol (wire.NONCE_LEN), not the AEAD nonce above
TAG_LEN = 16
MAC_LEN = 32

LABEL_WRAP = b"myrtana-v2-keystore-wrap-v1"
# Type tags of the HKDF info under LABEL_WRAP (format 2). Equal length, different bytes: the info of the
# epoch and queue wrappers differ in the first 11 bytes; the prekey info (36 B) differs from both (59 B) in length.
WRAP_INFO_EPOCH = b"epoch-wrap\x00"
WRAP_INFO_QUEUE = b"queue-wrap\x00"
LABEL_MAC = b"myrtana-v2-keystore-mac-v1"
INFO_STATUS_MAC = b"status-mac-v1"
INFO_META_MAC = b"meta-mac-v1"
AAD_PREFIX = b"myrtana-v2-keystore-blob"
ROW_MAC_PREFIX = b"myrtana-v2-keystore-row"
STATE_MAC_PREFIX = b"myrtana-v2-keystore-prekeys-state"   # 13.7 item 4: the MAC of the state of prekeys
META_STATE_MAC = "prekeys_state_mac"                       # the name of the row in meta
MAX_SQL_INT = 2 ** 63 - 1                                  # INTEGER SQLite
ALICE_ROW_MAC_PREFIX = b"myrtana-v2-alice-pool-row"   # 12.2: the MAC of the status of Alice's pool
ALICE_STATE_MAC_PREFIX = b"myrtana-v2-alice-pool-state"   # 12.2: the MAC of the state of alice_pool
META_ALICE_STATE_MAC = "alice_pool_state_mac"             # the name of the row in meta
EPOCH_ROW_MAC_PREFIX = b"myrtana-v2-epoch-row"           # 17.3: row_mac of a row of epoch_keys
EPOCH_STATE_MAC_PREFIX = b"myrtana-v2-epoch-state"       # 17.3: the MAC of the state of epoch_keys
META_EPOCH_STATE_MAC = "epoch_keys_state_mac"            # the name of the row in meta
EPOCH_CK_BLOB_LEN = 48                                   # CK (32) + the tag of ChaCha20-Poly1305 (16)
SEND_QUEUE_ROW_MAC_PREFIX = b"myrtana-v2-send-queue-row"  # row_mac of a row of send_queue
SEND_QUEUE_STATE_MAC_PREFIX = b"myrtana-v2-send-queue-state"  # the MAC of the state of send_queue
META_SEND_QUEUE_STATE_MAC = "send_queue_state_mac"            # the name of the row in meta
CONTACTS_ROW_MAC_PREFIX = b"myrtana-v2-contacts-row"      # row_mac of a row of contacts
CONTACTS_STATE_MAC_PREFIX = b"myrtana-v2-contacts-state"  # the MAC of the state of contacts
META_CONTACTS_STATE_MAC = "contacts_state_mac"            # the name of the row in meta
CONTACT_ONION_LEN = 62                                    # onion v3: 56 base32 characters plus ".onion"
CONTACT_NAME_MAX = 64                                     # display_name: 1..64 characters (code points)
# encryption of the fields of contacts. PRK_ct = HKDF-Extract(LABEL_CONTACTS, KEK);
# K_field = HKDF-Expand(PRK_ct, "contacts-field", 32) — ChaCha20-Poly1305 of the fields onion_address and
# display_name; K_blind = HKDF-Expand(PRK_ct, "contacts-blind-onion", 32) — HMAC-SHA256 of the blind
# index onion_index (UNIQUE). The blob of a field: nonce (12, CSPRNG) || ciphertext || tag (16).
# AAD = CONTACTS_AAD_PREFIX || the field mark (1 B) || ik (32 B).
LABEL_CONTACTS = b"myrtana-v2-contacts-v1"
INFO_CONTACTS_FIELD = b"contacts-field"
INFO_CONTACTS_BLIND_ONION = b"contacts-blind-onion"
CONTACTS_AAD_PREFIX = b"myrtana-v2-contacts-field"
CONTACTS_BLIND_PREFIX = b"myrtana-v2-contacts-blind-onion"
CT_FIELD_ONION = 0x01
CT_FIELD_NAME = 0x02
CONTACT_ONION_CT_LEN = NONCE_LEN + CONTACT_ONION_LEN + TAG_LEN           # 90: the address in ASCII, 62 B
CONTACT_NAME_CT_MIN = NONCE_LEN + 1 + TAG_LEN                            # 29
CONTACT_NAME_CT_MAX = NONCE_LEN + 4 * CONTACT_NAME_MAX + TAG_LEN         # 284: up to 4 B of UTF-8 per character
CONTACT_INDEX_LEN = 32                                                   # HMAC-SHA256
# the chat (the table messages). K_body = HKDF-Expand(HKDF-Extract(LABEL_MESSAGES,
# KEK), "messages-body", 32); body = nonce (12, CSPRNG) || ChaCha20-Poly1305(K_body, nonce,
# UTF-8 of the text, AAD = contact_ik (32) || msg_id (16) || ASCII(direction)) — the ciphertext with the tag (16).
LABEL_MESSAGES = b"myrtana-v2-messages-v1"
INFO_MESSAGES_BODY = b"messages-body"
MESSAGES_ROW_MAC_PREFIX = b"myrtana-v2-messages-row"
MSG_DIR_IN = "IN"
MSG_DIR_OUT = "OUT"
MSG_DIRECTIONS = (MSG_DIR_IN, MSG_DIR_OUT)
MSG_STATUS_RECEIVED = "RECEIVED"          # for IN this is always the value
MSG_STATUS_SENT = "SENT"                  # OUT: queued for sending, no ACK yet
MSG_STATUS_DELIVERED = "DELIVERED"        # OUT: ACK_BUNDLE received (the queue row is deleted)
MSG_STATUSES = {MSG_DIR_IN: (MSG_STATUS_RECEIVED,),
                MSG_DIR_OUT: (MSG_STATUS_SENT, MSG_STATUS_DELIVERED)}
MESSAGE_TEXT_MIN = 1                      # bytes of UTF-8
MESSAGE_TEXT_MAX = 4096                   # bytes of UTF-8
MESSAGE_BODY_MIN = NONCE_LEN + MESSAGE_TEXT_MIN + TAG_LEN                # 29
MESSAGE_BODY_MAX = NONCE_LEN + MESSAGE_TEXT_MAX + TAG_LEN                # 4124
MESSAGES_LIST_MAX = 100                   # the limit in messages_list
SQ_WAITING_KEYS = "WAITING_KEYS"                          # 12.3: waiting for keys
SQ_EXPIRED = "EXPIRED"                                    # 11.5: the delivery period has expired, payload NULL
SQ_STATUSES = (SQ_WAITING_KEYS, SQ_EXPIRED)
SQ_BLOB_MIN_LEN = NONCE_LEN + 16                          # nonce (12) + tag (16), an empty payload
ALICE_POOL_SIZE = 100                                # KEY_COUNT of RES_BUNDLE
ALICE_NONCE_A_LEN = 32
ALICE_STATUSES = ("AVAILABLE", "USED", "DEPRECATED")
ALICE_TRANSITIONS = frozenset({("AVAILABLE", "USED"),         # USED — a final status (66)
                               ("AVAILABLE", "DEPRECATED")})
META_MAC_PREFIX = b"myrtana-v2-keystore-meta"

# The integrity layer, format 2 (integrity-layer-v1.md, sections 1 and 3; item 36). For now, by the pattern,
# only pending_hard_reset is protected; meta.format_version of the file stays FORMAT_VERSION.
INTEGRITY_FORMAT_VERSION = 2
INFO_INTEGRITY_MAC = b"integrity-mac-v2"
INTEGRITY_ROW_PREFIX = b"myrtana-v2-row"           # 14 B, without a terminator
INTEGRITY_STATE_PREFIX = b"myrtana-v2-state"
PHR_TAG = b"pending_hard_reset"                    # table label No. 12
META_PHR_STATE_MAC = "state_mac.pending_hard_reset"  # the name of the row in meta
PHR_REQUEST_LEN = 171                              # REQ_BUNDLE (wire.REQ_BUNDLE_LEN)
PHR_RES_CONTACT_LEN = 3731                         # RES_CONTACT (wire.RES_CONTACT_LEN)
# (CHECK): the waiting state holds the full packet
# REQ_BUNDLE (171) or RES_CONTACT (3731). The layout of the row, row_mac and state_mac are as before:
# request — the last field of row_mac; its length is set uniquely by one of the two values.
PHR_REQUEST_LENS = (PHR_REQUEST_LEN, PHR_RES_CONTACT_LEN)
PHR_NONCE_A_LEN = 32
MIN_SQL_INT = -(2 ** 63)

# The seeds of the node (13.7 item 9): ik_seed || onion_seed under a key derived from the KEK; the row of meta is outside meta_mac.
LABEL_SEED_WRAP = b"myrtana-v2-node-seed-wrap-v1"
INFO_SEED_WRAP = b"node-seeds"
SEED_AAD_PREFIX = b"myrtana-v2-node-seed"
META_NODE_SEED = "node_seed_blob"                  # the name of the row in meta
SEED_LEN = 32
SEED_BLOB_LEN = 92                                 # nonce (12) || ciphertext (64) || tag (16)

STATUS_ACTIVE = "ACTIVE"
STATUS_DEPRECATED = "DEPRECATED"
STATUS_USED = "USED"              # the pre-key is spent on IS_EPOCH_INIT (12.1)
STATUSES = (STATUS_ACTIVE, STATUS_DEPRECATED, STATUS_USED)

_SCHEMA = """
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
"""

# The tables of layer 2, part A (protocol_a.py; specification: 11.1–11.4, 12.2, 9).
# created once in KeyStore.create() together with prekeys/meta; KeyStore.open()
# checks the presence of each table and of all its columns (_protocol_a_verify_layout); an absence —
# CorruptedStoreError. protocol_a_db() creates no tables: a deleted table (msg_id_cache,
# time_floor, and others) is not re-created empty. Time — Unix, milliseconds.
# The rows of alice_pool are covered by the MAC of the status with the version counter and the MAC of the state of the table
# (12.2, by the pattern of prekeys); the rows of epoch_keys are covered by row_mac with the version counter ver,
# the MAC of the state of the table (meta.epoch_keys_state_mac) under STATUS_MAC_KEY (17.3), and
# additionally by AEAD; the other tables are not covered by MAC. The logic and the description
# of the columns — in protocol_a.py.
# pending_hard_reset (12.6, B2, item 35a; the Hard Reset design document) — the pending
# request of Hard Reset awaiting confirmation, one row per contact. It is covered by row_mac and state_mac by the
# pattern of format 2 (integrity-layer-v1.md; item 36, table No. 12):
# ver — the version counter of the row, row_mac — 32 B. It is written and read only through the methods
# KeyStore.pending_hard_reset_*. FORMAT_VERSION is not changed here (the global transition is
# a separate step).
# send_queue (12.3 Option A, 11.5) — outgoing messages
# waiting for the bundle of the contact. Statuses WAITING_KEYS and EXPIRED; a sent row is deleted (the accounting —
# in outbound_pending). payload — nonce (12 B) || ciphertext with the tag under the wrapper
# derive_send_queue_wrapper; for EXPIRED — NULL (11.5). The row is covered by row_mac (send_queue_row_mac,
# STATUS_MAC_KEY) and by the MAC of the state of the table (meta.send_queue_state_mac,). It is written and
# read only through KeyStore.send_queue_*.
# contacts — the address book: the IK of
# the correspondent, the onion address v3, the display name, the date of addition. Covered by row_mac
# (contacts_row_mac, STATUS_MAC_KEY) and by the MAC of the state of the table (meta.contacts_state_mac). It does not
# affect the introduction (has_contact: prekeys/epoch_keys). onion_address and
# display_name — blobs of ChaCha20-Poly1305 (nonce || ciphertext || tag) under K_field, the AAD with ik;
# onion_index — a blind index HMAC-SHA256(K_blind, the normalized address), UNIQUE (instead of UNIQUE
# on onion_address,). It is written and read only through KeyStore.address_book_*.
# messages — the chat, one row per message: contact_ik, msg_id, direction, status,
# ts_ms — open; body — the ciphertext of ChaCha20-Poly1305 under K_body (derive_messages_key), AAD
# contact_ik || msg_id || direction; row_mac (messages_row_mac, STATUS_MAC_KEY) covers all
# fields, including body. There is no MAC of the state of the table (no rows are added to meta). The version of the layout —
# MESSAGES_FORMAT (by the columns of the table). It is written and read only through KeyStore.messages_*.
PROTOCOL_A_SCHEMA = """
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
"""


def _protocol_a_layout() -> dict:
    """the expected layout PROTOCOL_A_SCHEMA {table: set of columns} —
    by the definition of the schema itself (it is run in an in-memory database), without a second list."""
    mem = sqlite3.connect(":memory:")
    try:
        mem.executescript(PROTOCOL_A_SCHEMA)
        names = [r[0] for r in mem.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")]
        return {n: frozenset(r[1] for r in mem.execute(f'PRAGMA table_info("{n}")'))
                for n in names}
    finally:
        mem.close()


PROTOCOL_A_LAYOUT = _protocol_a_layout()
MESSAGES_COLUMNS = PROTOCOL_A_LAYOUT["messages"]    # the layout MESSAGES_FORMAT


class StorageError(Exception):
    """The base error of the store."""


class WrongPasswordError(StorageError):
    """The password does not fit, or the metadata (salt, version, MAC) was changed."""


class RowMacError(StorageError):
    """The MAC of a row or the MAC of the state of a table (prekeys, alice_pool, pending_hard_reset,
    epoch_keys, send_queue, contacts) does not match:
    the contact, Key_ID, status, time mark, version, last_msg_index, nonce or blob has been changed,
    or the row has been rolled back, deleted or inserted.

    table — the name of the table where the MAC did not match (TABLE_PREKEYS, TABLE_EPOCH_KEYS,
    TABLE_ALICE_POOL, TABLE_PENDING_HARD_RESET, TABLE_SEND_QUEUE, TABLE_CONTACTS,
    TABLE_MESSAGES — the row_mac of a row or the tag of body) or None. Only for the code of the security event
    (item 43); there is no contact, Key_ID or content of the row in it."""

    def __init__(self, *args, table: str | None = None):
        super().__init__(*args)
        self.table = table


TABLE_PREKEYS = "prekeys"
TABLE_EPOCH_KEYS = "epoch_keys"
TABLE_ALICE_POOL = "alice_pool"
TABLE_PENDING_HARD_RESET = "pending_hard_reset"
TABLE_SEND_QUEUE = "send_queue"     #: the row_mac of a row and the state_mac of the send queue
TABLE_CONTACTS = "contacts"         # the row_mac of a row and the state_mac of the address book
TABLE_MESSAGES = "messages"         # the row_mac of a row of the chat (and the tag of body)


class CorruptedStoreError(StorageError):
    """The structure of the database does not match the format."""


class StorageVersionError(CorruptedStoreError):
    """The database was created in an earlier format (meta.format_version below FORMAT_VERSION).
    There is no migration; the text is STORAGE_VERSION_CHANGED. A subclass of CorruptedStoreError,
    so the existing handlers of a refused opening keep working."""


# a security event on a refusal of KeyStore.open (CorruptedStoreError, RowMacError).
# The same logger and level as protocol_a.security_event; the message is only the event code
# (on opening the code is common, without a distinction by table, as before in protocol_a.open_store).
# There is no file path, no Contact_ID, no Key_ID, no exception text and no row content in the record.
# The flag _EVENT_WRITTEN on the exception means the event is already written; the handlers of protocol_a
# write no second one (protocol_a._EVENT_WRITTEN is the same line).
_log = logging.getLogger("myrtana.protocol")
_EVENT_WRITTEN = "_myrtana_integrity_event_written"
STORE_INTEGRITY_FAILED = "STORE_INTEGRITY_FAILED"

# a new keys.sqlite is restricted to the current user (Windows ACL via icacls):
# inherited entries are removed and only the current user's SID gets full control. Only
# KeyStore.create calls this; existing files are never touched. Failure (no icacls, a file
# system without ACLs such as FAT32/exFAT, timeout) does not fail creation: one warning is
# logged, without the file path and without exception text.
STORE_ACL_FAILED = "Could not restrict the new key store file to the current user"
_ACL_TIMEOUT_S = 30
_SID_RE = re.compile(rb"S-1-[0-9]+(?:-[0-9]+)+")


def _system32_exe(name: str) -> str:
    """Full path of a System32 tool (no PATH or current-folder lookup)."""
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    return os.path.join(root, "System32", name)


@functools.lru_cache(maxsize=1)
def _current_user_sid() -> str | None:
    """String SID of the user running this process (whoami /user), or None."""
    try:
        res = subprocess.run(
            [_system32_exe("whoami.exe"), "/user", "/fo", "csv", "/nh"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=_ACL_TIMEOUT_S, creationflags=subprocess.CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    found = _SID_RE.findall(res.stdout)
    return found[-1].decode("ascii") if found else None


def _restrict_to_current_user(path) -> bool:
    """leave only the current user (full control) in the ACL of a new file.

    Windows only (elsewhere — True, nothing is done). Never raises; on failure logs
    STORE_ACL_FAILED once and returns False."""
    if os.name != "nt":
        return True
    ok = False
    try:
        sid = _current_user_sid()
        if sid is not None:
            res = subprocess.run(
                [_system32_exe("icacls.exe"), os.fspath(path),
                 "/inheritance:r", "/grant:r", f"*{sid}:(F)"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=_ACL_TIMEOUT_S,
                creationflags=subprocess.CREATE_NO_WINDOW)
            ok = res.returncode == 0
    except Exception:   # never fail store creation because of the ACL step
        ok = False
    if not ok:
        _log.warning(STORE_ACL_FAILED)
    return ok


# Item 49 (b): SQLite errors caused by a damaged layout of the tables (a renamed or missing
# column, a missing table, a damaged file) when the methods of KeyStore access the tables
# prekeys, epoch_keys, alice_pool, pending_hard_reset and meta — CorruptedStoreError (as on
# opening). They are not wrapped: sqlite3.IntegrityError (a violation of CHECK/NOT NULL/UNIQUE —
# the data, not the layout; put_prekey and alice_store_pool convert it themselves), OperationalError
# without a layout mark ("database is locked", "disk I/O error" and the like — a failure of the environment, not of the
# format), ProgrammingError/InterfaceError (an error of the calling code, a closed connection).
_LAYOUT_MARKERS = ("no such table", "no such column", "has no column named",
                   "values were supplied")


def _is_layout_error(exc: BaseException) -> bool:
    if isinstance(exc, sqlite3.IntegrityError):
        return False
    if isinstance(exc, sqlite3.OperationalError):
        text = str(exc).lower()
        return any(m in text for m in _LAYOUT_MARKERS)
    # «file is not a database», «database disk image is malformed» (SQLITE_NOTADB/CORRUPT)
    return type(exc) is sqlite3.DatabaseError


def _layout_guard(fn):
    """The decorator of the methods of KeyStore (item 49 (b)): a layout error → CorruptedStoreError with a constant text
    (without SQL, column names and values); the original is in __cause__.
    Nested calls are safe: CorruptedStoreError is not sqlite3.DatabaseError and passes through unchanged.
    The method signature does not change (functools.wraps)."""
    @functools.wraps(fn)
    def guarded(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except sqlite3.DatabaseError as e:
            if _is_layout_error(e):
                raise CorruptedStoreError("table layout does not match the format") from e
            raise
    return guarded


class KeyNotFoundError(StorageError):
    """There is no row with such a pair (contact, Key_ID)."""


class KeyExistsError(StorageError):
    """A row with such a pair (contact, Key_ID) already exists."""


# ------------------------------------------------------------ key derivation

def _check_bytes(value, length, name):
    if not isinstance(value, (bytes, bytearray)) or len(value) != length:
        raise ValueError(f"{name}: expected {length} bytes")
    return bytes(value)


def _check_key(value, length, name):
    """A check of the secret key (KEK, CK, private key): the type bytes or bytearray and the length.
    Returns the value as it is, without a bytes() copy: the bytearray of the caller remains the only copy
    and is erased by its owner."""
    if not isinstance(value, (bytes, bytearray)) or len(value) != length:
        raise ValueError(f"{name}: expected {length} bytes")
    return value


def _check_phr_request(value) -> bytes:
    """The request of a pending_hard_reset row: 171 (REQ_BUNDLE) or 3731 (RES_CONTACT) bytes."""
    if not isinstance(value, (bytes, bytearray)) or len(value) not in PHR_REQUEST_LENS:
        raise ValueError("request: expected 171 or 3731 bytes")
    return bytes(value)


def _wipe(buf) -> None:
    """Erase a bytearray in place (ctypes.memset). bytes are not erased: they are immutable objects,
    their copies remain in memory until the garbage collection (a residual risk, section 5 of the plan)."""
    if isinstance(buf, bytearray) and len(buf):
        view = (ctypes.c_char * len(buf)).from_buffer(buf)
        ctypes.memset(ctypes.addressof(view), 0, len(buf))
        del view


def _check_status(status):
    if status not in STATUSES:
        raise ValueError("status: ACTIVE, DEPRECATED or USED")
    return status


def normalize_password(password: str) -> bytes:
    """Password -> bytes: NFC, then UTF-8 (13.7 item 6).

    Only str is accepted. bytes/bytearray and other types — ValueError: otherwise the normalization is bypassed
    and equivalent strings give different KEKs. A string that is empty after normalization — ValueError.
"""
    if not isinstance(password, str):
        raise ValueError("password: expected a str, not bytes")
    normalized = unicodedata.normalize("NFC", password)
    if not normalized:
        raise ValueError("password: empty")
    try:
        return normalized.encode("utf-8")
    except UnicodeEncodeError:
        # single surrogates; the original exception would carry a fragment of the password
        raise ValueError("password: cannot be encoded as UTF-8") from None


def derive_kek(password: str, salt: bytes) -> bytes:
    """KEK = Argon2id(UTF-8(NFC(password)), salt), the parameters of section 17.1."""
    secret = normalize_password(password)
    salt = _check_bytes(salt, SALT_LEN, "salt")
    return hash_secret_raw(
        secret=secret, salt=salt, time_cost=ARGON2_T,
        memory_cost=ARGON2_M_KIB, parallelism=ARGON2_P, hash_len=KEK_LEN,
        type=Type.ID, version=ARGON2_VERSION)


def derive_wrapper(kek: bytes, contact_id: bytes, key_id: bytes) -> bytes:
    """Wrapper = HKDF-Expand(HKDF-Extract(label, KEK), info, 32) (13.7 item 2).

    info = contact (IK, 32 B) || Key_ID (4 B, BE) — 36 bytes.
"""
    kek = _check_key(kek, KEK_LEN, "KEK")
    contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
    key_id = _check_bytes(key_id, KEY_ID_LEN, "Key_ID")
    return hkdf_expand(hkdf_extract(LABEL_WRAP, kek), contact_id + key_id, 32)


def derive_mac_keys(kek: bytes) -> tuple[bytes, bytes]:
    """(STATUS_MAC_KEY, META_MAC_KEY) — 32 bytes each (13.7 items 4–5)."""
    kek = _check_key(kek, KEK_LEN, "KEK")
    prk_mac = hkdf_extract(LABEL_MAC, kek)
    return (hkdf_expand(prk_mac, INFO_STATUS_MAC, 32),
            hkdf_expand(prk_mac, INFO_META_MAC, 32))


def _sql_int(value, low: int) -> bool:
    return type(value) is int and low <= value <= MAX_SQL_INT


def row_mac(status_mac_key: bytes, contact_id: bytes, key_id: bytes, status: str,
            deprecated_at_ms: int | None, ver: int, used_at_ms: int | None = None) -> bytes:
    """HMAC-SHA256(STATUS_MAC_KEY, label || contact || Key_ID || status || mark || ver
    || USED mark) (13.7 item 4; item 48). The marks are 9 bytes each: 0x00 and 8 zeros if the
    value is None, otherwise 0x01 and the value (8 B, BE). ver — 8 B, BE, not less than 1.
    The rule "USED if and only if used_at_ms is set" is checked by KeyStore
    (_prekey_row_ok): here only the formula."""
    contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
    key_id = _check_bytes(key_id, KEY_ID_LEN, "Key_ID")
    if deprecated_at_ms is None:
        dep = bytes(9)
    elif _sql_int(deprecated_at_ms, 0):
        dep = b"\x01" + deprecated_at_ms.to_bytes(8, "big")
    else:
        raise ValueError("deprecated_at_ms: None or an integer 0..2^63-1")
    if used_at_ms is None:
        used = bytes(9)
    elif _sql_int(used_at_ms, 0):
        used = b"\x01" + used_at_ms.to_bytes(8, "big")
    else:
        raise ValueError("used_at_ms: None or an integer 0..2^63-1")
    if not _sql_int(ver, 1):
        raise ValueError("ver: an integer 1..2^63-1")
    body = (ROW_MAC_PREFIX + contact_id + key_id + _check_status(status).encode("ascii")
            + dep + ver.to_bytes(8, "big") + used)
    return hmac.new(status_mac_key, body, hashlib.sha256).digest()


def state_mac(status_mac_key: bytes, row_macs, prefix: bytes = STATE_MAC_PREFIX) -> bytes:
    """The MAC of the state of the prekeys table (13.7 item 4, protection against the rollback of a row).

    HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-keystore-prekeys-state" || number of rows (8 B, BE)
    || row_mac of the rows). row_macs — the row_mac of all rows in ascending order (contact, Key_ID).
    prefix — the label of the table: for alice_pool — ALICE_STATE_MAC_PREFIX (see alice_state_mac).
"""
    row_macs = list(row_macs)
    h = hmac.new(status_mac_key, prefix + len(row_macs).to_bytes(8, "big"),
                 hashlib.sha256)
    for mac in row_macs:
        if not isinstance(mac, bytes) or len(mac) != MAC_LEN:
            raise ValueError("row_mac: expected 32 bytes")
        h.update(mac)
    return h.digest()


def epoch_wrapper(kek: bytes, contact_id: bytes, epoch_id: bytes) -> bytes:
    """The wrapper of epoch_keys (format 2):
    HKDF-Expand(HKDF-Extract(LABEL_WRAP, KEK), "epoch-wrap" 0x00 || IK_S || epoch_id, 32); info is 59 B.
    The type tag separates it from the send queue wrapper with an equal msg_id."""
    kek = _check_key(kek, KEK_LEN, "KEK")
    contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
    epoch_id = _check_bytes(epoch_id, 16, "epoch_id")
    return hkdf_expand(hkdf_extract(LABEL_WRAP, kek), WRAP_INFO_EPOCH + contact_id + epoch_id, 32)


def epoch_row_mac(status_mac_key: bytes, contact_id: bytes, epoch_id: bytes, last: int,
                  last_active_ms: int, created_at_ms: int, ver: int, nonce: bytes,
                  ciphertext: bytes) -> bytes:
    """row_mac of a row of epoch_keys (17.3, 11.6; by the pattern of row_mac of prekeys and alice_pool, 13.7 item 4):
    HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-epoch-row" || contact_id || epoch_id
                || BE16(last_msg_index) || BE64(last_active_ms) || BE64(created_at_ms)
                || BE64(ver) || nonce || ciphertext),
    where contact_id is 32 B, epoch_id is 16 B, nonce is 12 B, ciphertext is 48 B (CK + tag);
    ver — the version counter of the row (1..2^63-1;). It covers all the columns of the row, except
    row_mac itself; a substitution of the nonce or ciphertext without recomputing row_mac is detected before the AEAD."""
    contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
    epoch_id = _check_bytes(epoch_id, 16, "epoch_id")
    nonce = _check_bytes(nonce, NONCE_LEN, "nonce")
    ciphertext = _check_bytes(ciphertext, EPOCH_CK_BLOB_LEN, "ciphertext")
    if type(last) is not int or not 0 <= last <= 50:
        raise ValueError("last_msg_index: 0..50")
    if not _sql_int(last_active_ms, 0):
        raise ValueError("last_active_ms: an integer 0..2^63-1")
    if not _sql_int(created_at_ms, 0):
        raise ValueError("created_at_ms: an integer 0..2^63-1")
    if not _sql_int(ver, 1):
        raise ValueError("ver: an integer 1..2^63-1")
    body = (EPOCH_ROW_MAC_PREFIX + contact_id + epoch_id + last.to_bytes(2, "big")
            + last_active_ms.to_bytes(8, "big") + created_at_ms.to_bytes(8, "big")
            + ver.to_bytes(8, "big") + nonce + ciphertext)
    return hmac.new(status_mac_key, body, hashlib.sha256).digest()


def epoch_state_mac(status_mac_key: bytes, row_macs) -> bytes:
    """The MAC of the state of the epoch_keys table (17.3): state_mac with the label EPOCH_STATE_MAC_PREFIX
    ("myrtana-v2-epoch-state"). row_macs — the row_mac of all rows in ascending order (IK_S, epoch_id)."""
    return state_mac(status_mac_key, row_macs, EPOCH_STATE_MAC_PREFIX)


def alice_row_mac(status_mac_key: bytes, contact_id: bytes, key_id: bytes, status: str,
                  ver: int, received_at_ms: int, deprecated_at_ms: int | None) -> bytes:
    """The MAC of a row of Alice's pool (12.2, 11.6) by the row_mac scheme (13.7 item 4):
    HMAC-SHA256(STATUS_MAC_KEY, ALICE_ROW_MAC_PREFIX || contact || Key_ID || status || ver
                || received_at_ms || mark)."""
    contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
    key_id = _check_bytes(key_id, KEY_ID_LEN, "Key_ID")
    if status not in ALICE_STATUSES:
        raise ValueError("pool status: AVAILABLE, USED or DEPRECATED")
    if not _sql_int(ver, 1):
        raise ValueError("ver: an integer 1..2^63-1")
    if not _sql_int(received_at_ms, 0):
        raise ValueError("received_at_ms: an integer 0..2^63-1")
    if status == STATUS_DEPRECATED:
        if deprecated_at_ms is None:
            raise ValueError("DEPRECATED in the pool requires deprecated_at_ms")
        if not _sql_int(deprecated_at_ms, 0):
            raise ValueError("deprecated_at_ms: an integer 0..2^63-1")
        dep = b"\x01" + deprecated_at_ms.to_bytes(8, "big")
    elif deprecated_at_ms is not None:
        raise ValueError("deprecated_at_ms is set only for DEPRECATED")
    else:
        dep = b"\x00" * 9
    body = (ALICE_ROW_MAC_PREFIX + contact_id + key_id + status.encode("ascii")
            + ver.to_bytes(8, "big") + received_at_ms.to_bytes(8, "big") + dep)
    return hmac.new(status_mac_key, body, hashlib.sha256).digest()


def alice_state_mac(status_mac_key: bytes, row_macs) -> bytes:
    """The MAC of the state of the alice_pool table (12.2): state_mac with the label ALICE_STATE_MAC_PREFIX.
    row_macs — the row_mac of all rows of the pool in ascending order (contact, Key_ID)."""
    return state_mac(status_mac_key, row_macs, ALICE_STATE_MAC_PREFIX)


def meta_mac(meta_mac_key: bytes, salt: bytes, version: int) -> bytes:
    """The MAC of the format version, the Argon2id parameters and the salt (13.7 item 5)."""
    body = (META_MAC_PREFIX + bytes([version])
            + struct.pack(">IIIII", ARGON2_M_KIB, ARGON2_T, ARGON2_P,
                          ARGON2_VERSION, KEK_LEN)
            + salt)
    return hmac.new(meta_mac_key, body, hashlib.sha256).digest()


# ------------------------------------------------------------ integrity layer, format 2

def derive_integrity_mac_key(kek: bytes) -> bytes:
    """INTEGRITY_MAC_KEY = HKDF-Expand(PRK_mac, "integrity-mac-v2", 32) (integrity-layer-v1.md,
    section 1); PRK_mac is the same as for STATUS_MAC_KEY and META_MAC_KEY (13.7, item 4)."""
    kek = _check_key(kek, KEK_LEN, "KEK")
    return hkdf_expand(hkdf_extract(LABEL_MAC, kek), INFO_INTEGRITY_MAC, 32)


def _i64(value, name: str) -> bytes:
    """I64 of the template: 8 B BE, two's complement (integrity-layer-v1.md, section 1)."""
    if type(value) is not int or not MIN_SQL_INT <= value <= MAX_SQL_INT:
        raise ValueError(f"{name}: an integer -2^63..2^63-1")
    return value.to_bytes(8, "big", signed=True)


def _tag_bytes(tag: bytes) -> bytes:
    if not isinstance(tag, bytes) or not 1 <= len(tag) <= 255:
        raise ValueError("table label: 1..255 bytes")
    return bytes([len(tag)]) + tag


def integrity_row_mac(integrity_mac_key: bytes, tag: bytes, ver: int, fields: bytes) -> bytes:
    """row_mac of format 2: HMAC-SHA256(INTEGRITY_MAC_KEY, "myrtana-v2-row" || 0x02
    || len(tag) || tag || BE64(ver) || fields). fields — the already encoded fields of fixed length,
    in the order of the table of section 1."""
    if not _sql_int(ver, 1):
        raise ValueError("ver: an integer 1..2^63-1")
    body = (INTEGRITY_ROW_PREFIX + bytes([INTEGRITY_FORMAT_VERSION]) + _tag_bytes(tag)
            + ver.to_bytes(8, "big") + fields)
    return hmac.new(integrity_mac_key, body, hashlib.sha256).digest()


def integrity_state_mac(integrity_mac_key: bytes, tag: bytes, rows) -> bytes:
    """state_mac of format 2 (section 3): HMAC-SHA256(INTEGRITY_MAC_KEY, "myrtana-v2-state"
    || 0x02 || len(tag) || tag || BE64(n) || row_mac_1 || … || row_mac_n).
    rows — pairs (encoded primary key, row_mac); they are sorted here by key byte by byte,
    so the order does not depend on the SQLite sorting."""
    rows = sorted(rows, key=lambda r: r[0])
    h = hmac.new(integrity_mac_key,
                 INTEGRITY_STATE_PREFIX + bytes([INTEGRITY_FORMAT_VERSION]) + _tag_bytes(tag)
                 + len(rows).to_bytes(8, "big"), hashlib.sha256)
    for _pk, mac in rows:
        if not isinstance(mac, bytes) or len(mac) != MAC_LEN:
            raise ValueError("row_mac: expected 32 bytes")
        h.update(mac)
    return h.digest()


def pending_hard_reset_row_mac(integrity_mac_key: bytes, ver: int, ik_a: bytes, nonce_a: bytes,
                               created_at_ms: int, received_at_ms: int, expires_at_ms: int,
                               request: bytes) -> bytes:
    """row_mac of a row of pending_hard_reset (table No. 12 of format 2): the fields after ver —
    ik_a B32, nonce_a B32, created_at_ms I64, received_at_ms I64, expires_at_ms I64,
    request B171 (REQ_BUNDLE) or B3731 (RES_CONTACT;, the formula is unchanged).
    The lengths are checked before the MAC (ValueError)."""
    fields = (_check_bytes(ik_a, CONTACT_ID_LEN, "ik_a")
              + _check_bytes(nonce_a, PHR_NONCE_A_LEN, "nonce_a")
              + _i64(created_at_ms, "created_at_ms")
              + _i64(received_at_ms, "received_at_ms")
              + _i64(expires_at_ms, "expires_at_ms")
              + _check_phr_request(request))
    return integrity_row_mac(integrity_mac_key, PHR_TAG, ver, fields)


def pending_hard_reset_state_mac(integrity_mac_key: bytes, rows) -> bytes:
    """state_mac of the table pending_hard_reset; rows — pairs (ik_a, row_mac)."""
    return integrity_state_mac(integrity_mac_key, PHR_TAG, rows)


def _aad(key_id: bytes) -> bytes:
    return AAD_PREFIX + bytes([BLOB_AAD_VERSION]) + key_id


# ------------------------------------------------------------ send queue

def derive_send_queue_wrapper(kek: bytes, contact_id: bytes, msg_id: bytes) -> bytes:
    """The wrapper of the payload of a row of send_queue (format 2):
    HKDF-Expand(HKDF-Extract("myrtana-v2-keystore-wrap-v1", KEK),
                info = "queue-wrap" 0x00 || contact_id || msg_id, 32).
    contact_id is the IK of the contact (32 B), msg_id is 16 B; info is 59 B. In RAM only.
    The type tag separates it from the epoch wrapper with an equal epoch_id.
    derive_wrapper is not used: it takes Key_ID of exactly 4 bytes."""
    kek = _check_key(kek, KEK_LEN, "KEK")
    contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
    msg_id = _check_bytes(msg_id, MSG_ID_LEN, "msg_id")
    return hkdf_expand(hkdf_extract(LABEL_WRAP, kek), WRAP_INFO_QUEUE + contact_id + msg_id, 32)


def _send_queue_aad(msg_id: bytes) -> bytes:
    """The AAD of the payload of send_queue — the structure of the AAD of the pre-keys (13.7 item 3) with msg_id instead of Key_ID:
    "myrtana-v2-keystore-blob" || BLOB_AAD_VERSION (1 B, 0x01) || msg_id (16 B). The implementer's decision
: literally "the same AAD" is impossible — a row has no Key_ID."""
    return AAD_PREFIX + bytes([BLOB_AAD_VERSION]) + msg_id


def send_queue_row_mac(status_mac_key: bytes, contact_id: bytes, msg_id: bytes, status: str,
                       created_at_ms: int, ver: int, payload: bytes | None) -> bytes:
    """row_mac of a row of send_queue (variant A; the pattern of 13.7 item 4):

        HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-send-queue-row"   (25 B)
                    || contact_id (32 B) || msg_id (16 B)
                    || status (ASCII: "WAITING_KEYS" 12 B | "EXPIRED" 7 B)
                    || BE64(created_at_ms) || BE64(ver)
                    || mark of the payload)
        mark of the payload = 0x00, if the payload is NULL;
                              0x01 || payload — the stored blob as a whole (nonce 12 B || ciphertext with the tag).

    The parsing of the body is unambiguous: the set of statuses is prefix-free, the status is followed by 16 B of fixed
    length, and the mark of the payload is the last field. The payload is included in the MAC:
    a substitution of the blob without the KEK gives a mismatch of row_mac. ver — 1 on insertion, +1 at each change.
    The rule "WAITING_KEYS if and only if the payload is set" is also here: otherwise ValueError
    (the MAC of such a row is not computed)."""
    contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
    msg_id = _check_bytes(msg_id, MSG_ID_LEN, "msg_id")
    if status not in SQ_STATUSES:
        raise ValueError("queue status: WAITING_KEYS or EXPIRED")
    if not _sql_int(created_at_ms, 0):
        raise ValueError("created_at_ms: an integer 0..2^63-1")
    if not _sql_int(ver, 1):
        raise ValueError("ver: an integer 1..2^63-1")
    if payload is None:
        if status == SQ_WAITING_KEYS:
            raise ValueError("WAITING_KEYS requires payload")
        mark = b"\x00"
    else:
        if status != SQ_WAITING_KEYS:
            raise ValueError("payload is set only for WAITING_KEYS")
        if not isinstance(payload, bytes) or len(payload) < SQ_BLOB_MIN_LEN:
            raise ValueError("payload: blob shorter than 28 bytes")
        mark = b"\x01" + payload
    body = (SEND_QUEUE_ROW_MAC_PREFIX + contact_id + msg_id + status.encode("ascii")
            + created_at_ms.to_bytes(8, "big") + ver.to_bytes(8, "big") + mark)
    return hmac.new(status_mac_key, body, hashlib.sha256).digest()


def send_queue_state_mac(status_mac_key: bytes, row_macs) -> bytes:
    """The MAC of the state of the table send_queue: state_mac with the label
    SEND_QUEUE_STATE_MAC_PREFIX ("myrtana-v2-send-queue-state"). row_macs — the row_mac of all rows
    in ascending order (contact_id, msg_id) — a byte-by-byte comparison of BLOBs in SQLite; the key has a fixed
    length (32 + 16 B), so the order is unambiguous."""
    return state_mac(status_mac_key, row_macs, SEND_QUEUE_STATE_MAC_PREFIX)


def _contact_onion_shape_ok(value) -> bool:
    """The form of onion_address of a row of contacts (as the CHECK of the table): str, 62 characters, suffix .onion,
    encoded in UTF-8. The checksum and the version are checked only on writing (_check_contact_onion)."""
    if not isinstance(value, str) or len(value) != CONTACT_ONION_LEN:
        return False
    if not value.endswith(ONION_SUFFIX):
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _check_contact_onion(value) -> str:
    """onion_address for writing: the canonical v3 record (derive.onion_pubkey_from_address —
    lower case, 56 base32 characters, ".onion", version 0x03, checksum). The error text is constant:
    the address does not get into the exception."""
    if not isinstance(value, str):
        raise ValueError("onion_address: expected a str")
    try:
        onion_pubkey_from_address(value)
    except (ValueError, TypeError, UnicodeError):
        raise ValueError("onion_address: not an onion v3 address") from None
    if not _contact_onion_shape_ok(value):
        raise ValueError("onion_address: not an onion v3 address")
    return value


def _contact_name_shape_ok(value) -> bool:
    """The form of display_name (as the CHECK of the table and _check_contact_name): str, 1..64 code points,
    without control characters (Unicode Cc: NUL, a line break and the like), encoded in UTF-8."""
    if not isinstance(value, str) or not 1 <= len(value) <= CONTACT_NAME_MAX:
        return False
    if any(unicodedata.category(c) == "Cc" for c in value):
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _check_contact_name(value) -> str:
    """display_name for writing: NFC, then the form _contact_name_shape_ok. The length is in code points
    after NFC (length() of SQLite for TEXT counts the same way). The error text is constant: the name
    does not get into the exception."""
    if not isinstance(value, str):
        raise ValueError("display_name: expected a str")
    value = unicodedata.normalize("NFC", value)
    if not _contact_name_shape_ok(value):
        raise ValueError("display_name: 1..64 characters, no control characters, UTF-8")
    return value


def derive_contacts_keys(kek) -> tuple[bytes, bytes]:
    """(K_field, K_blind) — 32 bytes each:
    PRK_ct  = HKDF-Extract("myrtana-v2-contacts-v1", KEK);
    K_field = HKDF-Expand(PRK_ct, "contacts-field", 32)        — the AEAD of the fields of contacts;
    K_blind = HKDF-Expand(PRK_ct, "contacts-blind-onion", 32)  — the HMAC of the blind onion index.
    The scheme is the same as for the wrappers and the MAC keys of the store (Extract with the label, Expand with info)."""
    kek = _check_key(kek, KEK_LEN, "KEK")
    prk = hkdf_extract(LABEL_CONTACTS, kek)
    return (hkdf_expand(prk, INFO_CONTACTS_FIELD, 32),
            hkdf_expand(prk, INFO_CONTACTS_BLIND_ONION, 32))


def normalize_contact_onion(value) -> str:
    """Normalization of the onion address for the blind index: the canonical v3 record
    (_check_contact_onion: lower case, 56 base32 characters, ".onion", version, checksum). A non-canonical record
    (upper case, spaces, no suffix) — ValueError, as on writing before the same pair (key, address) has exactly
    one spelling, so UNIQUE on the index is equivalent to UNIQUE on the address."""
    return _check_contact_onion(value)


def contacts_blind_index(blind_key, onion_address: str) -> bytes:
    """The blind index of onion_address:
    HMAC-SHA256(K_blind, "myrtana-v2-contacts-blind-onion" || UTF-8(normalized address)).
    32 bytes; the column contacts.onion_index is UNIQUE. A wrong address — ValueError."""
    return _contacts_blind_index_canonical(blind_key, normalize_contact_onion(onion_address))


def _contacts_blind_index_canonical(blind_key, onion: str) -> bytes:
    """contacts_blind_index for an address that has already passed _check_contact_onion (without a repeated
    checksum check)."""
    blind_key = _check_key(blind_key, 32, "K_blind")
    return hmac.new(blind_key, CONTACTS_BLIND_PREFIX + onion.encode("ascii"),
                    hashlib.sha256).digest()


def contacts_field_aad(ik: bytes, field: int) -> bytes:
    """The AAD of a field of contacts: "myrtana-v2-contacts-field" || the field label (0x01 onion, 0x02 name)
    || ik (32 B). A blob is moved neither to another row nor to another field."""
    ik = _check_bytes(ik, CONTACT_ID_LEN, "IK")
    if field not in (CT_FIELD_ONION, CT_FIELD_NAME):
        raise ValueError("contacts field: 1 (onion) or 2 (name)")
    return CONTACTS_AAD_PREFIX + bytes([field]) + ik


def contacts_field_encrypt(field_key, ik: bytes, field: int, value: str,
                           nonce: bytes | None = None) -> bytes:
    """The blob of a field: nonce (12, by default CSPRNG) || ChaCha20-Poly1305(K_field, nonce,
    UTF-8(value), AAD). The plaintext is in a temporary bytearray and is erased (_wipe)."""
    field_key = _check_key(field_key, 32, "K_field")
    aad = contacts_field_aad(ik, field)
    nonce = os.urandom(NONCE_LEN) if nonce is None else _check_bytes(nonce, NONCE_LEN, "nonce")
    plain = bytearray(value.encode("utf-8"))
    try:
        ct = ChaCha20Poly1305(field_key).encrypt(nonce, plain, aad)
    finally:
        _wipe(plain)
    return nonce + ct


def contacts_field_decrypt(field_key, ik: bytes, field: int, blob) -> str:
    """The str of a field from the blob. The decryption is into a bytearray (decrypt_into); after decoding it
    is erased. A wrong length, tag or UTF-8 — RowMacError(table="contacts") with a constant
    text (the content does not get into the exception)."""
    field_key = _check_key(field_key, 32, "K_field")
    aad = contacts_field_aad(ik, field)
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < NONCE_LEN + TAG_LEN + 1:
        raise RowMacError("address book field: invalid form", table=TABLE_CONTACTS)
    blob = bytes(blob)
    buf = bytearray(len(blob) - NONCE_LEN - TAG_LEN)
    try:
        try:
            ChaCha20Poly1305(field_key).decrypt_into(blob[:NONCE_LEN], blob[NONCE_LEN:], aad, buf)
            return buf.decode("utf-8")
        except (InvalidTag, UnicodeDecodeError):
            raise RowMacError("address book field cannot be decrypted",
                              table=TABLE_CONTACTS) from None
    finally:
        _wipe(buf)


def _contact_blobs_shape_ok(onion_index, onion_ct, name_ct) -> bool:
    """The form of the encrypted fields of a row of contacts (as the CHECK of the table)."""
    return (isinstance(onion_index, bytes) and len(onion_index) == CONTACT_INDEX_LEN
            and isinstance(onion_ct, bytes) and len(onion_ct) == CONTACT_ONION_CT_LEN
            and isinstance(name_ct, bytes)
            and CONTACT_NAME_CT_MIN <= len(name_ct) <= CONTACT_NAME_CT_MAX)


def contacts_row_mac(status_mac_key: bytes, ik: bytes, onion_index: bytes, onion_ct: bytes,
                     name_ct: bytes, added_at_ms: int, ver: int) -> bytes:
    """row_mac of a row of contacts:

        HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-contacts-row"      (23 B)
                    || ik (32 B) || onion_index (32 B)
                    || onion_address — the blob (90 B: nonce || ciphertext || tag)
                    || BE32(length of the blob of the name) || display_name — the blob (29..284 B)
                    || BE64(added_at_ms) || BE64(ver))

    It covers the ciphertexts and the blind index; the only field of variable length has a length prefix,
    so the parsing of the body is unambiguous. ver — 1 on insertion, +1 at each renaming.
    A wrong shape of the fields — ValueError."""
    ik = _check_bytes(ik, CONTACT_ID_LEN, "IK")
    if not _contact_blobs_shape_ok(onion_index, onion_ct, name_ct):
        raise ValueError("address book fields: invalid form")
    if not _sql_int(added_at_ms, 0):
        raise ValueError("added_at_ms: an integer 0..2^63-1")
    if not _sql_int(ver, 1):
        raise ValueError("ver: an integer 1..2^63-1")
    body = (CONTACTS_ROW_MAC_PREFIX + ik + onion_index + onion_ct
            + len(name_ct).to_bytes(4, "big") + name_ct
            + added_at_ms.to_bytes(8, "big") + ver.to_bytes(8, "big"))
    return hmac.new(status_mac_key, body, hashlib.sha256).digest()


def contacts_state_mac(status_mac_key: bytes, row_macs) -> bytes:
    """The MAC of the state of the table contacts: state_mac with the label
    CONTACTS_STATE_MAC_PREFIX ("myrtana-v2-contacts-state") — HMAC-SHA256(STATUS_MAC_KEY,
    label || number of rows (BE64) || row_mac of all rows in ascending order of ik)."""
    return state_mac(status_mac_key, row_macs, CONTACTS_STATE_MAC_PREFIX)


# ------------------------------------------------------------ chat

def derive_messages_key(kek) -> bytes:
    """K_body (32 B): HKDF-Expand(HKDF-Extract("myrtana-v2-messages-v1", KEK), "messages-body",
    32) — the AEAD of the text of messages (table messages). The scheme is as in derive_contacts_keys."""
    kek = _check_key(kek, KEK_LEN, "KEK")
    return hkdf_expand(hkdf_extract(LABEL_MESSAGES, kek), INFO_MESSAGES_BODY, 32)


def _check_msg_direction(direction) -> str:
    if not isinstance(direction, str) or direction not in MSG_DIRECTIONS:
        raise ValueError("direction: IN or OUT")
    return direction


def _check_msg_status(direction: str, status) -> str:
    if not isinstance(status, str) or status not in MSG_STATUSES[direction]:
        raise ValueError("status: IN — RECEIVED; OUT — SENT or DELIVERED")
    return status


def messages_body_aad(contact_ik: bytes, msg_id: bytes, direction: str) -> bytes:
    """The AAD of body: contact_ik (32 B) || msg_id (16 B) || ASCII(direction) ("IN" | "OUT").
    A blob is moved neither to a row of another contact, nor to another msg_id, nor to another
    direction."""
    contact_ik = _check_bytes(contact_ik, CONTACT_ID_LEN, "IK")
    msg_id = _check_bytes(msg_id, MSG_ID_LEN, "msg_id")
    return contact_ik + msg_id + _check_msg_direction(direction).encode("ascii")


def _message_plain(text) -> bytearray:
    """The UTF-8 of the text of the message in a temporary bytearray (the caller erases it). text — str or
    bytes/bytearray with a valid UTF-8; the length is 1..MESSAGE_TEXT_MAX bytes, otherwise ValueError with a
    constant text (the content does not get into the exception)."""
    if isinstance(text, str):
        try:
            plain = bytearray(text.encode("utf-8"))
        except UnicodeEncodeError:
            raise ValueError("message text: not UTF-8") from None
    elif isinstance(text, (bytes, bytearray)):
        plain = bytearray(text)
        try:
            plain.decode("utf-8")          # a check only; the str copy is a residual risk
        except UnicodeDecodeError:
            _wipe(plain)
            raise ValueError("message text: not UTF-8") from None
    else:
        raise ValueError("message text: expected str or bytes")
    if not MESSAGE_TEXT_MIN <= len(plain) <= MESSAGE_TEXT_MAX:
        _wipe(plain)
        raise ValueError("message text: 1..4096 bytes of UTF-8")
    return plain


def messages_body_encrypt(body_key, contact_ik: bytes, msg_id: bytes, direction: str, text,
                          nonce: bytes | None = None) -> bytes:
    """body: nonce (12, by default CSPRNG) || ChaCha20-Poly1305(K_body, nonce, UTF-8(text),
    AAD). The plaintext is in a temporary bytearray and is erased (_wipe)."""
    body_key = _check_key(body_key, 32, "K_body")
    aad = messages_body_aad(contact_ik, msg_id, direction)
    nonce = os.urandom(NONCE_LEN) if nonce is None else _check_bytes(nonce, NONCE_LEN, "nonce")
    plain = _message_plain(text)
    try:
        ct = ChaCha20Poly1305(body_key).encrypt(nonce, plain, aad)
    finally:
        _wipe(plain)
    return nonce + ct


def messages_body_decrypt(body_key, contact_ik: bytes, msg_id: bytes, direction: str,
                          blob) -> bytearray:
    """The text (UTF-8) from body is a bytearray; the caller erases it after handing it over. A wrong
    length, tag or UTF-8 — RowMacError(table="messages") with a constant text; the buffer is erased in that case."""
    body_key = _check_key(body_key, 32, "K_body")
    aad = messages_body_aad(contact_ik, msg_id, direction)
    if (not isinstance(blob, (bytes, bytearray))
            or not MESSAGE_BODY_MIN <= len(blob) <= MESSAGE_BODY_MAX):
        raise RowMacError("message: invalid form", table=TABLE_MESSAGES)
    blob = bytes(blob)
    buf = bytearray(len(blob) - NONCE_LEN - TAG_LEN)
    try:
        ChaCha20Poly1305(body_key).decrypt_into(blob[:NONCE_LEN], blob[NONCE_LEN:], aad, buf)
        buf.decode("utf-8")                # a check only
    except (InvalidTag, UnicodeDecodeError):
        _wipe(buf)
        raise RowMacError("message cannot be decrypted", table=TABLE_MESSAGES) from None
    except BaseException:
        _wipe(buf)
        raise
    return buf


def messages_row_mac(status_mac_key: bytes, contact_ik: bytes, msg_id: bytes, direction: str,
                     status: str, ts_ms: int, body: bytes) -> bytes:
    """row_mac of a row of messages:

        HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-messages-row"     (23 B)
                    || contact_ik (32 B) || msg_id (16 B)
                    || BE8(length) || ASCII(direction) || BE8(length) || ASCII(status)
                    || BE64(ts_ms) || BE32(length of body) || body)

    It covers all the fields, including the ciphertext; the fields of variable length have a length prefix, and the
    parsing of the body is unambiguous. A wrong shape — ValueError."""
    contact_ik = _check_bytes(contact_ik, CONTACT_ID_LEN, "IK")
    msg_id = _check_bytes(msg_id, MSG_ID_LEN, "msg_id")
    direction = _check_msg_direction(direction)
    status = _check_msg_status(direction, status)
    if not _sql_int(ts_ms, 0):
        raise ValueError("ts_ms: an integer 0..2^63-1")
    if (not isinstance(body, (bytes, bytearray))
            or not MESSAGE_BODY_MIN <= len(body) <= MESSAGE_BODY_MAX):
        raise ValueError("body: invalid length")
    d, s = direction.encode("ascii"), status.encode("ascii")
    data = (MESSAGES_ROW_MAC_PREFIX + contact_ik + msg_id
            + bytes([len(d)]) + d + bytes([len(s)]) + s
            + ts_ms.to_bytes(8, "big") + len(body).to_bytes(4, "big") + bytes(body))
    return hmac.new(status_mac_key, data, hashlib.sha256).digest()


# ------------------------------------------------------------ node seeds (13.7 item 9)

def seed_wrapper(kek: bytes) -> bytes:
    """K_seed = HKDF-Expand(HKDF-Extract("myrtana-v2-node-seed-wrap-v1", KEK), "node-seeds", 32)."""
    kek = _check_key(kek, KEK_LEN, "KEK")
    return hkdf_expand(hkdf_extract(LABEL_SEED_WRAP, kek), INFO_SEED_WRAP, 32)


def seed_aad(format_version: int = BLOB_AAD_VERSION) -> bytes:
    """The AAD of the seed blob: "myrtana-v2-node-seed" || BE8(BLOB_AAD_VERSION = 1) (8 B)."""
    if type(format_version) is not int or not 0 <= format_version < 2 ** 64:
        raise ValueError("format version: an integer 0..2^64-1")
    return SEED_AAD_PREFIX + format_version.to_bytes(8, "big")


def _check_node_seeds(node_seeds) -> tuple[bytes, bytes]:
    """The pair (ik_seed, onion_seed) of 32 bytes each; otherwise ValueError."""
    if not isinstance(node_seeds, (tuple, list)) or len(node_seeds) != 2:
        raise ValueError("node seeds: expected a pair (ik_seed, onion_seed)")
    # only a check of the type and the length, without bytes() copies of the seeds
    return (_check_key(node_seeds[0], SEED_LEN, "ik_seed"),
            _check_key(node_seeds[1], SEED_LEN, "onion_seed"))


def node_seed_blob_encode(kek: bytes, ik_seed: bytes, onion_seed: bytes, nonce: bytes,
                          format_version: int = BLOB_AAD_VERSION) -> bytes:
    """The seed blob: nonce (12) || ChaCha20-Poly1305(K_seed, nonce, ik_seed || onion_seed, AAD)
    — 92 bytes. Wrong lengths — ValueError."""
    ik_seed, onion_seed = _check_node_seeds((ik_seed, onion_seed))
    nonce = _check_bytes(nonce, NONCE_LEN, "nonce")
    # the concatenation of the seeds is in a bytearray, erased after encryption
    plain = bytearray(2 * SEED_LEN)          # of the full length at once: without reallocating the buffer
    try:
        plain[:SEED_LEN] = ik_seed
        plain[SEED_LEN:] = onion_seed
        ct = ChaCha20Poly1305(seed_wrapper(kek)).encrypt(nonce, plain,
                                                        seed_aad(format_version))
    finally:
        _wipe(plain)
    return nonce + ct


def node_seed_blob_decode(kek: bytes, blob: bytes,
                          format_version: int = BLOB_AAD_VERSION) -> tuple[bytes, bytes]:
    """(ik_seed, onion_seed) from the blob. A wrong length or tag — StorageError (without details)."""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) != SEED_BLOB_LEN:
        raise StorageError("node seeds blob: invalid length")
    blob = bytes(blob)
    try:
        plain = ChaCha20Poly1305(seed_wrapper(kek)).decrypt(
            blob[:NONCE_LEN], blob[NONCE_LEN:], seed_aad(format_version))
    except InvalidTag:
        raise StorageError("node seeds blob cannot be decrypted") from None
    return plain[:SEED_LEN], plain[SEED_LEN:]


# ------------------------------------------------------------ the store

KEY_W_MS = 604800 * 1000                  # 11.6: recv_window W, ms
KEY_D_MS = 300 * 1000                     # 11.6: clock_drift D, ms
KEY_RETENTION_MS = KEY_W_MS + KEY_D_MS    # 11.6: the retention period of DEPRECATED (from deprecated_at_ms),
                                          # USED pre-keys (from used_at_ms, item 48),
                                          # epochs (from max(created, last_active)), USED rows of the pool (from received),
                                          # DEPRECATED rows of the pool (from deprecated_at_ms)


class KeyStore:
    """The open store. Creation — KeyStore.create, opening — KeyStore.open.

    The thread contract (variant 1): one thread per store.
    The SQLite connection is created with the default settings and belongs to the thread that opened the store;
    KeyStore, ProtocolA and EpochSender are used only from that thread (or everything goes through one worker
    thread). Parallel access from another thread is an SQLite error (ProgrammingError); it is not supported.
    A multi-threaded variant is out of scope (see section 9 of the stage 2 plan).

    Item 49 (b): the methods that read and write prekeys, epoch_keys, alice_pool, pending_hard_reset (and the MAC
    of the state in meta) are marked @_layout_guard — an SQLite error caused by a damaged layout comes out as
    CorruptedStoreError; IntegrityError passes unchanged."""

    def __init__(self, conn: sqlite3.Connection, kek):
        self._conn = conn
        # the KEK and the derived keys are kept in bytearrays, so that close() can erase them (step 43, item 2)
        self._kek = kek if isinstance(kek, bytearray) else bytearray(kek)
        memlock.lock(self._kek)      # a refusal does not interrupt the opening
        status_key, meta_key = derive_mac_keys(self._kek)
        self._status_mac_key = bytearray(status_key)
        self._meta_mac_key = bytearray(meta_key)
        self._integrity_mac_key = bytearray(derive_integrity_mac_key(self._kek))   # format 2
        field_key, blind_key = derive_contacts_keys(self._kek)                    #
        self._ct_field_key = bytearray(field_key)
        self._ct_blind_key = bytearray(blind_key)
        del field_key, blind_key
        self._msg_body_key = bytearray(derive_messages_key(self._kek))           #
        self._in_tx = False         # inside transaction()
        self._state_dirty = False    # prekeys was changed in this transaction(): state_mac — before COMMIT
        self._alice_dirty = False    # the same for alice_pool (alice_pool_state_mac)
        self._phr_dirty = False      # the same for pending_hard_reset (state_mac.pending_hard_reset)
        self._epoch_dirty = False    # the same for epoch_keys (epoch_keys_state_mac, 17.3)
        self._sq_dirty = False       # the same for send_queue (send_queue_state_mac,)
        self._ct_dirty = False       # the same for contacts (contacts_state_mac,)
        self._seeds = None           # (ik_seed, onion_seed) bytearrays after node_seeds() (13.7 item 9)

    def __repr__(self) -> str:  # secrets do not get into the logs and the tracebacks
        return f"KeyStore(open={self._conn is not None})"

    # -------------------------------------------------------- creation and opening

    @staticmethod
    def _connect(path) -> sqlite3.Connection:
        conn = sqlite3.connect(os.fspath(path), isolation_level=None)
        conn.execute("PRAGMA secure_delete = ON")
        return conn

    @classmethod
    def create(cls, path, password: str, *, salt: bytes | None = None,
               node_seeds=None) -> "KeyStore":
        """A new database. An existing file is not overwritten.

        password — str (NFC, UTF-8); salt — for tests only, by default
        16 bytes from the CSPRNG. node_seeds — a pair (ik_seed, onion_seed) of 32 bytes each, or None
        (13.7 item 9): the blob is written to meta.node_seed_blob in the same transaction as the other
        rows of meta; without node_seeds there is no row.
"""
        normalize_password(password)  # a refusal before the file is created
        if node_seeds is not None:
            node_seeds = _check_node_seeds(node_seeds)   # a refusal before the file is created
        if os.path.exists(path):
            raise StorageError("storage file already exists")
        salt = os.urandom(SALT_LEN) if salt is None else _check_bytes(salt, SALT_LEN, "salt")
        kek = bytearray(derive_kek(password, salt))
        status_key = bytearray(derive_mac_keys(kek)[0])
        meta_key = bytearray(derive_mac_keys(kek)[1])
        integrity_key = bytearray(derive_integrity_mac_key(kek))
        conn = cls._connect(path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            # the file exists now and holds no data yet; restrict it before writing
            _restrict_to_current_user(path)
            conn.executescript(_SCHEMA)  # executescript commits the open transaction itself
            # the tables of the protocol — only here, once, on creation
            conn.executescript(PROTOCOL_A_SCHEMA)
            conn.execute("BEGIN IMMEDIATE")
            conn.executemany(
                "INSERT INTO meta (name, value) VALUES (?, ?)",
                [("format_version", bytes([FORMAT_VERSION])),
                 ("kek_salt", salt),
                 ("meta_mac", meta_mac(meta_key, salt, FORMAT_VERSION)),
                 (META_STATE_MAC, state_mac(status_key, [])),    # the empty table prekeys
                 (META_ALICE_STATE_MAC, alice_state_mac(status_key, [])),   # the empty pool
                 (META_EPOCH_STATE_MAC, epoch_state_mac(status_key, [])),   # the empty epoch_keys
                 (META_SEND_QUEUE_STATE_MAC, send_queue_state_mac(status_key, [])),  #
                 (META_CONTACTS_STATE_MAC, contacts_state_mac(status_key, [])),      #
                 # the empty pending_hard_reset (n = 0), format 2; the table is created on demand
                 (META_PHR_STATE_MAC, pending_hard_reset_state_mac(integrity_key, []))])
            if node_seeds is not None:
                # 13.7 item 9: the same transaction; the row is outside meta_mac
                conn.execute(
                    "INSERT INTO meta (name, value) VALUES (?, ?)",
                    (META_NODE_SEED, node_seed_blob_encode(
                        kek, node_seeds[0], node_seeds[1], os.urandom(NONCE_LEN))))
            conn.execute("COMMIT")
        except BaseException:
            conn.close()
            _wipe(kek)
            raise
        finally:
            _wipe(status_key)
            _wipe(meta_key)
            _wipe(integrity_key)
        return cls(conn, kek)

    @classmethod
    def open(cls, path, password: str, *, now_ms: int | None = None) -> "KeyStore":
        """Open the database.

        A wrong password or changed metadata — WrongPasswordError.
        A MAC mismatch of any row of pre-keys or of the MAC of the state of the table
        prekeys (rollback, deletion, insertion of a row) — RowMacError. The same for the rows
        and the MAC of the state of the table alice_pool (12.2) and pending_hard_reset (format 2, item 36;
        no meta row state_mac.pending_hard_reset — RowMacError; a table without row_mac/ver —
        CorruptedStoreError: migration is not supported, variant A). For epoch_keys (17.3):
        row_mac of all rows, then epoch_keys_state_mac; no meta row — RowMacError,
        a table without ver — CorruptedStoreError. For send_queue: row_mac of all
        rows, then send_queue_state_mac — RowMacError; no meta row — RowMacError.
        For contacts — likewise: row_mac of all rows, then contacts_state_mac; no
        meta row — RowMacError(table="contacts").
        then the presence of each table of PROTOCOL_A_SCHEMA and of all its columns; no
        table or column — CorruptedStoreError. The tables are not created here.
        any CorruptedStoreError or RowMacError of the opening (the metadata, the checks of
        the rows and of the MAC of the state, the layout, the collection with now_ms) — exactly one event
        STORE_INTEGRITY_FAILED in "myrtana.protocol" (WARNING, only the code), the flag
        _EVENT_WRITTEN on the exception, then the exception unchanged. The connection is closed and the kek
        is erased by the body of the opening. Other errors (the password, a missing file) and a normal opening — no event.
"""
        try:
            return cls._open(path, password, now_ms=now_ms)
        except (CorruptedStoreError, RowMacError) as e:
            if not getattr(e, _EVENT_WRITTEN, False):
                _log.warning(STORE_INTEGRITY_FAILED)
                setattr(e, _EVENT_WRITTEN, True)
            raise

    @classmethod
    def _open(cls, path, password: str, *, now_ms: int | None = None) -> "KeyStore":
        """The body of KeyStore.open."""
        normalize_password(password)
        if not os.path.isfile(path):
            raise StorageError("storage file not found")
        conn = cls._connect(path)
        kek = None
        try:
            try:
                meta = dict(conn.execute("SELECT name, value FROM meta").fetchall())
            except sqlite3.DatabaseError as e:
                raise CorruptedStoreError("metadata cannot be read") from e
            version = meta.get("format_version")
            salt = meta.get("kek_salt")
            mac = meta.get("meta_mac")
            if (not isinstance(version, bytes) or len(version) != 1
                    or not isinstance(salt, bytes) or len(salt) != SALT_LEN
                    or not isinstance(mac, bytes) or len(mac) != MAC_LEN):
                raise CorruptedStoreError("metadata: invalid form")
            if 1 <= version[0] < FORMAT_VERSION:
                # an earlier format (format 1: wrappers without a type tag); no migration
                raise StorageVersionError(STORAGE_VERSION_CHANGED)
            if version[0] != FORMAT_VERSION:
                raise CorruptedStoreError("metadata: unknown format version")
            kek = bytearray(derive_kek(password, salt))
            status_key = bytearray(derive_mac_keys(kek)[0])
            meta_key = bytearray(derive_mac_keys(kek)[1])
            try:
                if not hmac.compare_digest(mac, meta_mac(meta_key, salt, version[0])):
                    raise WrongPasswordError("password does not match or the metadata was changed")
                cls._verify_rows(conn, status_key)
                cls._alice_verify_rows(conn, status_key)
                cls._epoch_verify_rows(conn, status_key)     # 17.3: row_mac, then state_mac
                # pending_hard_reset (format 2, item 36): row_mac of all rows, then state_mac
                integrity_key = bytearray(derive_integrity_mac_key(kek))
                try:
                    cls._phr_verify(conn, integrity_key)
                finally:
                    _wipe(integrity_key)
                cls._sq_verify_rows(conn, status_key)        #: row_mac, state_mac
                cls._ct_verify_rows(conn, status_key)        # row_mac, state_mac
                cls._msg_verify_format(conn)                 # the version of messages
            finally:
                _wipe(status_key)
                _wipe(meta_key)
            cls._protocol_a_verify_layout(conn)     # read only
        except BaseException:
            conn.close()
            _wipe(kek)
            raise
        store = cls(conn, kek)
        if now_ms is not None:
            # 11.6: the collection at opening. Without now_ms no collection is performed (the clock is with the caller).
            try:
                store.collect_all(now_ms, at_init=True)
            except BaseException:
                store.close()
                raise
        return store

    @staticmethod
    def _protocol_a_verify_layout(conn: sqlite3.Connection) -> None:
        """each table of PROTOCOL_A_SCHEMA exists (sqlite_master) and contains all the
        columns of the definition (PRAGMA table_info). Read only, without a transaction. A refusal —
        CorruptedStoreError with a constant text (without the table and column names)."""
        try:
            present = {r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")}
            for name in sorted(PROTOCOL_A_LAYOUT):
                if name not in present:
                    raise CorruptedStoreError("protocol table is missing")
                cols = {r[1] for r in conn.execute(f'PRAGMA table_info("{name}")')}
                if not PROTOCOL_A_LAYOUT[name] <= cols:
                    raise CorruptedStoreError("protocol table column is missing")
        except sqlite3.DatabaseError as e:
            raise CorruptedStoreError("database schema cannot be read") from e

    @staticmethod
    def _verify_rows(conn: sqlite3.Connection, status_mac_key: bytes) -> None:
        """Check the row_mac of all rows and the MAC of the state of the table (13.7 item 4).
        All rows are checked, without an early exit; then state_mac."""
        try:
            rows = conn.execute(
                "SELECT contact_id, key_id, status, row_mac, deprecated_at_ms, ver, used_at_ms"
                " FROM prekeys ORDER BY contact_id, key_id").fetchall()
        except sqlite3.DatabaseError as e:
            raise CorruptedStoreError("prekey table cannot be read") from e
        bad = 0
        for contact_id, key_id, status, mac, dep, ver, used in rows:
            if (not isinstance(contact_id, bytes) or len(contact_id) != CONTACT_ID_LEN
                    or not isinstance(key_id, bytes) or len(key_id) != KEY_ID_LEN
                    or not KeyStore._prekey_row_ok(status_mac_key, contact_id, key_id,
                                                   status, dep, ver, used, mac)):
                bad += 1
        if bad:
            raise RowMacError(f"row MAC does not match (rows: {bad})", table=TABLE_PREKEYS)
        KeyStore._verify_state(conn, status_mac_key)

    @staticmethod
    def _prekey_shape_ok(status, dep, ver, used) -> bool:
        """The form of the fields of a row of prekeys (item 48): the status from STATUSES, the marks — None or an
        integer 0..2^63-1, ver — 1..2^63-1; used_at_ms is set if and only if the status is
        USED. USED without a mark (or another status with a mark) — a row that fails the check."""
        return (status in STATUSES
                and (dep is None or _sql_int(dep, 0))
                and (used is None or _sql_int(used, 0))
                and _sql_int(ver, 1)
                and (status == STATUS_USED) == (used is not None))

    @staticmethod
    def _prekey_row_ok(status_mac_key: bytes, contact_id: bytes, key_id: bytes, status,
                       dep, ver, used, mac) -> bool:
        """The form of the fields (_prekey_shape_ok) and the row_mac of a row of prekeys."""
        return (KeyStore._prekey_shape_ok(status, dep, ver, used)
                and isinstance(mac, bytes) and len(mac) == MAC_LEN
                and hmac.compare_digest(mac, row_mac(status_mac_key, contact_id, key_id,
                                                     status, dep, ver, used)))

    @staticmethod
    def _current_state_mac(conn: sqlite3.Connection, status_mac_key: bytes) -> bytes:
        """state_mac over the row_mac of the rows, as they are in the file."""
        try:
            rows = conn.execute(
                "SELECT row_mac FROM prekeys ORDER BY contact_id, key_id").fetchall()
        except sqlite3.DatabaseError as e:
            raise CorruptedStoreError("prekey table cannot be read") from e
        try:
            return state_mac(status_mac_key, [r[0] for r in rows])
        except ValueError:
            raise RowMacError("row_mac: invalid form", table=TABLE_PREKEYS) from None

    @staticmethod
    def _verify_state(conn: sqlite3.Connection, status_mac_key: bytes) -> None:
        """Compare the MAC of the state of the prekeys table with meta (13.7 item 4): a rollback, deletion or
        insertion of a row without the KEK — RowMacError. The row_mac values themselves are not recomputed here."""
        try:
            row = conn.execute("SELECT value FROM meta WHERE name = ?",
                               (META_STATE_MAC,)).fetchone()
        except sqlite3.DatabaseError as e:
            raise CorruptedStoreError("metadata cannot be read") from e
        stored = row[0] if row is not None else None
        current = KeyStore._current_state_mac(conn, status_mac_key)
        if (not isinstance(stored, bytes) or len(stored) != MAC_LEN
                or not hmac.compare_digest(stored, current)):
            raise RowMacError("state MAC of the prekey table does not match", table=TABLE_PREKEYS)

    @_layout_guard
    def _write_state(self, db: sqlite3.Connection) -> None:
        cur = db.execute("UPDATE meta SET value = ? WHERE name = ?",
                         (self._current_state_mac(db, self._status_mac_key), META_STATE_MAC))
        if cur.rowcount != 1:
            raise RowMacError("state MAC of the prekey table is missing", table=TABLE_PREKEYS)

    @contextlib.contextmanager
    def _prekeys_write(self):
        """A write to prekeys together with the MAC of the state of the table (13.7 item 4).

        Before the write, the state in the file is compared with state_mac: otherwise a recomputation would
        legitimize a row rolled back while the store was open. Inside transaction() the comparison is done before the
        first write, the recomputation — once before COMMIT. Outside transaction() the write and the recomputation
        go in one transaction: its own (BEGIN IMMEDIATE) or one already open on the connection.
"""
        db = self._db()
        if self._in_tx:
            if not self._state_dirty:
                self._verify_state(db, self._status_mac_key)
                self._state_dirty = True
            yield db
            return
        own = not db.in_transaction
        if own:
            db.execute("BEGIN IMMEDIATE")
        try:
            self._verify_state(db, self._status_mac_key)
            yield db
            self._write_state(db)
        except BaseException:
            if own:
                db.execute("ROLLBACK")
            raise
        else:
            if own:
                db.execute("COMMIT")

    @_layout_guard
    def _row_checked(self, db, contact_id: bytes, key_id: bytes) -> tuple[str, int | None, int]:
        """(status, deprecated_at_ms, ver) of a row with a check of its row_mac.
        No row — KeyNotFoundError; a MAC or the form of the fields does not match — RowMacError
        (including USED without used_at_ms and a non-USED row with it, item 48)."""
        status, dep, ver, _used = self._row_checked_full(db, contact_id, key_id)
        return status, dep, ver

    @_layout_guard
    def _row_checked_full(self, db, contact_id: bytes,
                          key_id: bytes) -> tuple[str, int | None, int, int | None]:
        """(status, deprecated_at_ms, ver, used_at_ms) of a row with a check of its row_mac."""
        row = db.execute(
            "SELECT status, deprecated_at_ms, ver, used_at_ms, row_mac FROM prekeys"
            " WHERE contact_id = ? AND key_id = ?", (contact_id, key_id)).fetchone()
        if row is None:
            raise KeyNotFoundError("pair (contact, Key_ID) not found")
        status, dep, ver, used, mac = row
        if not self._prekey_row_ok(self._status_mac_key, contact_id, key_id,
                                   status, dep, ver, used, mac):
            raise RowMacError("row MAC does not match", table=TABLE_PREKEYS)
        return status, dep, ver, used

    @_layout_guard
    def _row_update(self, db, contact_id: bytes, key_id: bytes, status: str,
                    dep: int | None, ver: int, used: int | None = None) -> None:
        """Write the status, the marks and the next version of the row (ver + 1) with a new row_mac.
        used — used_at_ms: it is set if and only if the status is USED (item 48);
        otherwise ValueError, the row is not written."""
        if ver >= MAX_SQL_INT:
            raise StorageError("row version counter exhausted")
        if not self._prekey_shape_ok(status, dep, ver + 1, used):
            raise ValueError("prekey row: used_at_ms is set if and only if"
                             " the status is USED")
        mac = row_mac(self._status_mac_key, contact_id, key_id, status, dep, ver + 1, used)
        cur = db.execute(
            "UPDATE prekeys SET status = ?, deprecated_at_ms = ?, ver = ?, used_at_ms = ?,"
            " row_mac = ? WHERE contact_id = ? AND key_id = ? AND ver = ?",
            (status, dep, ver + 1, used, mac, contact_id, key_id, ver))
        if cur.rowcount != 1:
            # Item 64 (a): the row is checked by row_mac in this same transaction, ver did not match —
            # a desynchronisation of the row, an integrity violation (event STORE_INTEGRITY_PREKEYS)
            raise RowMacError("prekey row not updated", table=TABLE_PREKEYS)

    @contextlib.contextmanager
    def transaction(self):
        """One transaction per connection (BEGIN IMMEDIATE): COMMIT on success,
        ROLLBACK on any exception. Inside — put_prekey, set_status and the operations
        of protocol_a on the same connection. A nested transaction is an SQLite error.
        If the table prekeys, alice_pool, pending_hard_reset, epoch_keys,
        send_queue or contacts was changed inside, the MAC of its state is recomputed before COMMIT (13.7 item 4, 12.2,
        format 2, 17.3,); a failure
        of the recomputation — ROLLBACK. A failure of the COMMIT itself is also ROLLBACK, and the exception leaves."""
        db = self._db()
        db.execute("BEGIN IMMEDIATE")
        self._in_tx = True
        self._state_dirty = False
        self._alice_dirty = False
        self._phr_dirty = False
        self._epoch_dirty = False
        self._sq_dirty = False
        self._ct_dirty = False
        try:
            yield db
            if self._state_dirty:
                self._write_state(db)
            if self._alice_dirty:
                self._alice_write_state(db)
            if self._phr_dirty:
                self._phr_write_state(db)
            if self._epoch_dirty:
                self._epoch_write_state(db)
            if self._sq_dirty:
                self._sq_write_state(db)
            if self._ct_dirty:
                self._ct_write_state(db)
        except BaseException:
            db.execute("ROLLBACK")
            raise
        else:
            try:
                db.execute("COMMIT")
            except BaseException:
                # (a): a failed COMMIT (for example SQLITE_BUSY) leaves the transaction
                # open — roll it back, otherwise the changes would hang on the connection.
                # A failure of the ROLLBACK itself does not replace the original exception.
                if db.in_transaction:
                    try:
                        db.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                raise
        finally:
            self._in_tx = False
            self._state_dirty = False
            self._alice_dirty = False
            self._phr_dirty = False
            self._epoch_dirty = False
            self._sq_dirty = False
            self._ct_dirty = False

    # -------------------------------------------------------- pending Hard Reset (format 2)
    # The table pending_hard_reset (12.6, B2) — row_mac and state_mac per integrity-layer-v1.md
    # (item 36). The single write path is _phr_write; protocol_a.py goes only through
    # pending_hard_reset_rows/get/put/delete.

    _PHR_COLS = ("ik_a, nonce_a, created_at_ms, received_at_ms, expires_at_ms, request,"
                 " ver, row_mac")

    @staticmethod
    def _phr_table_exists(conn: sqlite3.Connection) -> bool:
        """The table is created on demand (protocol_a_db); until then there are no waiting states (n = 0)."""
        try:
            row = conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table'"
                               " AND name = 'pending_hard_reset'").fetchone()
        except sqlite3.DatabaseError as e:
            raise CorruptedStoreError("database schema cannot be read") from e
        return row is not None

    @staticmethod
    def _phr_raw_rows(conn: sqlite3.Connection) -> list:
        """All rows as they are in the file (the order does not matter: state_mac sorts them itself).
        A table without row_mac/ver (a database before item 36) — CorruptedStoreError (variant A)."""
        if not KeyStore._phr_table_exists(conn):
            return []
        try:
            return conn.execute(
                f"SELECT {KeyStore._PHR_COLS} FROM pending_hard_reset").fetchall()
        except sqlite3.DatabaseError as e:
            raise CorruptedStoreError(
                "pending_hard_reset table cannot be read or has no row_mac/ver"
                " (database from before the change; migration is not supported)") from e

    @staticmethod
    def _phr_row_ok(integrity_mac_key: bytes, row) -> bool:
        """The form of the fields and the row_mac of a row of pending_hard_reset (fields of a wrong length or type —
        a refusal before the MAC, as section 1 requires)."""
        ik_a, nonce_a, created, received, expires, request, ver, mac = row
        if (not isinstance(mac, bytes) or len(mac) != MAC_LEN or not _sql_int(ver, 1)
                or not all(isinstance(v, bytes) for v in (ik_a, nonce_a, request))):
            return False
        try:
            expected = pending_hard_reset_row_mac(integrity_mac_key, ver, ik_a, nonce_a,
                                                  created, received, expires, request)
        except ValueError:
            return False
        return hmac.compare_digest(mac, expected)

    @staticmethod
    def _phr_verify(conn: sqlite3.Connection, integrity_mac_key: bytes, *,
                    check_state: bool = True) -> list:
        """row_mac of all rows (without an early exit), then state_mac with meta. A substitution, insertion,
        deletion or rollback of a row without the KEK — RowMacError. check_state=False — inside
        transaction(), where the table has already changed and state_mac is recomputed before COMMIT.
        Returns the rows without ver and row_mac."""
        rows = KeyStore._phr_raw_rows(conn)
        bad = sum(1 for r in rows if not KeyStore._phr_row_ok(integrity_mac_key, r))
        if bad:
            raise RowMacError(f"pending_hard_reset row MAC does not match (rows: {bad})", table=TABLE_PENDING_HARD_RESET)
        if check_state:
            try:
                meta = conn.execute("SELECT value FROM meta WHERE name = ?",
                                    (META_PHR_STATE_MAC,)).fetchone()
            except sqlite3.DatabaseError as e:
                raise CorruptedStoreError("metadata cannot be read") from e
            stored = meta[0] if meta is not None else None
            current = pending_hard_reset_state_mac(integrity_mac_key,
                                                   [(r[0], r[7]) for r in rows])
            if (not isinstance(stored, bytes) or len(stored) != MAC_LEN
                    or not hmac.compare_digest(stored, current)):
                raise RowMacError("state MAC of the pending_hard_reset table does not match", table=TABLE_PENDING_HARD_RESET)
        return [tuple(r[:6]) for r in rows]

    def _phr_key(self) -> bytes:
        self._db()                                   # a closed store — StorageError
        # without bytes() copies; all the consumers — hmac.new, which accepts a bytearray
        return self._integrity_mac_key

    @_layout_guard
    def _phr_write_state(self, db: sqlite3.Connection) -> None:
        """Recompute state_mac over the row_mac of the rows in the file and write it to meta (the same transaction)."""
        try:
            current = pending_hard_reset_state_mac(
                self._phr_key(), [(r[0], r[7]) for r in self._phr_raw_rows(db)])
        except ValueError:
            raise RowMacError("pending_hard_reset row_mac: invalid form", table=TABLE_PENDING_HARD_RESET) from None
        cur = db.execute("UPDATE meta SET value = ? WHERE name = ?",
                         (current, META_PHR_STATE_MAC))
        if cur.rowcount != 1:
            raise RowMacError("state MAC of the pending_hard_reset table is missing", table=TABLE_PENDING_HARD_RESET)

    def _phr_state_pending(self) -> bool:
        return self._in_tx and self._phr_dirty

    @contextlib.contextmanager
    def _phr_write(self):
        """A write to pending_hard_reset together with state_mac — like _alice_write.

        Before the write, row_mac of all rows and state_mac are compared (otherwise a recomputation would
        legitimize a row substituted or rolled back while the store was open). Inside transaction()
        the comparison is before the first write, the recomputation — before COMMIT. Outside transaction() the write and
        the recomputation go in one transaction: its own (BEGIN IMMEDIATE) or one already open on the
        connection (ProtocolA._tx).
"""
        db = self._db()
        key = self._phr_key()
        if self._in_tx:
            if not self._phr_dirty:
                self._phr_verify(db, key)
                self._phr_dirty = True
            yield db
            return
        own = not db.in_transaction
        if own:
            db.execute("BEGIN IMMEDIATE")
        try:
            self._phr_verify(db, key)
            yield db
            self._phr_write_state(db)
        except BaseException:
            if own:
                db.execute("ROLLBACK")
            raise
        else:
            if own:
                db.execute("COMMIT")

    @_layout_guard
    def pending_hard_reset_rows(self) -> list:
        """[(ik_a, nonce_a, created_at_ms, received_at_ms, expires_at_ms, request)] of all
        waiting states in ascending order of ik_a — after the check of the row_mac of all rows and of state_mac
        (RowMacError). Read only."""
        rows = self._phr_verify(self._db(), self._phr_key(),
                                check_state=not self._phr_state_pending())
        return sorted(rows)

    @_layout_guard
    def pending_hard_reset_get(self, ik_a: bytes):
        """The waiting row of a contact (as in pending_hard_reset_rows) or None. The absence of the row is confirmed
        by state_mac (the "no record" rule, section 3 of the document)."""
        ik_a = _check_bytes(ik_a, CONTACT_ID_LEN, "ik_a")
        for row in self.pending_hard_reset_rows():
            if row[0] == ik_a:
                return row
        return None

    @_layout_guard
    def pending_hard_reset_put(self, ik_a: bytes, nonce_a: bytes, created_at_ms: int,
                               received_at_ms: int, expires_at_ms: int, request: bytes) -> None:
        """Write the waiting state of a contact: as a new row (ver = 1) or by replacing the previous row
        (ver + 1 — an overwrite by any new nonce_A). row_mac and state_mac —
        in the same transaction; before the write the table is checked (RowMacError)."""
        ik_a = _check_bytes(ik_a, CONTACT_ID_LEN, "ik_a")
        nonce_a = _check_bytes(nonce_a, PHR_NONCE_A_LEN, "nonce_a")
        request = _check_phr_request(request)          # 171 or 3731
        key = self._phr_key()
        pending_hard_reset_row_mac(key, 1, ik_a, nonce_a, created_at_ms, received_at_ms,
                                   expires_at_ms, request)            # ValueError before the write
        with self._phr_write() as db:
            row = db.execute("SELECT ver FROM pending_hard_reset WHERE ik_a = ?",
                             (ik_a,)).fetchone()
            if row is None:
                mac = pending_hard_reset_row_mac(key, 1, ik_a, nonce_a, created_at_ms,
                                                 received_at_ms, expires_at_ms, request)
                db.execute(
                    "INSERT INTO pending_hard_reset (ik_a, nonce_a, created_at_ms,"
                    " received_at_ms, expires_at_ms, request, ver, row_mac)"
                    " VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
                    (ik_a, nonce_a, created_at_ms, received_at_ms, expires_at_ms, request, mac))
                return
            ver = row[0]
            if not _sql_int(ver, 1) or ver >= MAX_SQL_INT:
                raise StorageError("pending_hard_reset row version counter exhausted")
            mac = pending_hard_reset_row_mac(key, ver + 1, ik_a, nonce_a, created_at_ms,
                                             received_at_ms, expires_at_ms, request)
            cur = db.execute(
                "UPDATE pending_hard_reset SET nonce_a = ?, created_at_ms = ?,"
                " received_at_ms = ?, expires_at_ms = ?, request = ?, ver = ?, row_mac = ?"
                " WHERE ik_a = ? AND ver = ?",
                (nonce_a, created_at_ms, received_at_ms, expires_at_ms, request, ver + 1, mac,
                 ik_a, ver))
            if cur.rowcount != 1:
                # Item 64 (a): desynchronisation of ver — an integrity violation
                raise RowMacError("pending_hard_reset row not updated",
                                  table=TABLE_PENDING_HARD_RESET)

    @_layout_guard
    def pending_hard_reset_delete(self, ik_a: bytes, nonce_a: bytes | None = None) -> int:
        """Delete the waiting state of a contact (nonce_a is set — only if the pair matches). The number of
        deleted rows (0 or 1). Before the deletion the table is checked (RowMacError); state_mac
        is recomputed in the same transaction."""
        ik_a = _check_bytes(ik_a, CONTACT_ID_LEN, "ik_a")
        if nonce_a is not None:
            nonce_a = _check_bytes(nonce_a, PHR_NONCE_A_LEN, "nonce_a")
        with self._phr_write() as db:
            if nonce_a is None:
                cur = db.execute("DELETE FROM pending_hard_reset WHERE ik_a = ?", (ik_a,))
            else:
                cur = db.execute("DELETE FROM pending_hard_reset WHERE ik_a = ? AND nonce_a = ?",
                                 (ik_a, nonce_a))
            return cur.rowcount

    # -------------------------------------------------------- Alice's bundle pool (12.2)

    @staticmethod
    def _alice_table_exists(conn: sqlite3.Connection) -> bool:
        """The table alice_pool is created on demand (protocol_a_db); until then the pool is empty."""
        try:
            row = conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table'"
                               " AND name = 'alice_pool'").fetchone()
        except sqlite3.DatabaseError as e:
            raise CorruptedStoreError("database schema cannot be read") from e
        return row is not None

    @staticmethod
    def _alice_row_ok(status_mac_key: bytes, contact_id, key_id, status, ver, received, dep,
                      mac) -> bool:
        """The form of the fields of a pool row and its row_mac. dep — deprecated_at_ms: it is set if and only
        if the status is DEPRECATED; otherwise the row does not pass (an integrity error)."""
        if (not isinstance(contact_id, bytes) or len(contact_id) != CONTACT_ID_LEN
                or not isinstance(key_id, bytes) or len(key_id) != KEY_ID_LEN
                or status not in ALICE_STATUSES
                or not isinstance(mac, bytes) or len(mac) != MAC_LEN
                or not _sql_int(ver, 1)
                or not _sql_int(received, 0)
                or (status == STATUS_DEPRECATED) != (dep is not None)
                or (dep is not None and not _sql_int(dep, 0))):
            return False
        return hmac.compare_digest(
            mac, alice_row_mac(status_mac_key, contact_id, key_id, status, ver, received, dep))

    @staticmethod
    def _alice_expired(status, received: int, dep, now_ms: int) -> bool:
        """The period of a pool row has expired (11.6, statement of 2026-11-17, item 2); the boundary is inclusive:
        DEPRECATED — now_ms > deprecated_at_ms + W + D; USED — now_ms > received_at_ms + W + D;
        AVAILABLE — never. The row has already been checked by _alice_row_ok (DEPRECATED has a mark)."""
        if status == STATUS_DEPRECATED:
            return dep is not None and now_ms > dep + KEY_RETENTION_MS
        if status == STATUS_USED:
            return now_ms > received + KEY_RETENTION_MS
        return False

    @staticmethod
    def _alice_current_state_mac(conn: sqlite3.Connection, status_mac_key: bytes) -> bytes:
        """alice_state_mac over the row_mac of the rows, as they are in the file (no table — the pool is empty)."""
        rows = []
        if KeyStore._alice_table_exists(conn):
            try:
                rows = conn.execute(
                    "SELECT row_mac FROM alice_pool ORDER BY contact_id, key_id").fetchall()
            except sqlite3.DatabaseError as e:
                raise CorruptedStoreError("Alice's pool table cannot be read") from e
        try:
            return alice_state_mac(status_mac_key, [r[0] for r in rows])
        except ValueError:
            raise RowMacError("Alice's pool row_mac: invalid form", table=TABLE_ALICE_POOL) from None

    @staticmethod
    def _alice_verify_state(conn: sqlite3.Connection, status_mac_key: bytes) -> None:
        """Compare the MAC of the state of the alice_pool table with meta (12.2): a rollback, deletion or
        insertion of a row without the KEK — RowMacError. The row_mac values themselves are not recomputed here."""
        try:
            row = conn.execute("SELECT value FROM meta WHERE name = ?",
                               (META_ALICE_STATE_MAC,)).fetchone()
        except sqlite3.DatabaseError as e:
            raise CorruptedStoreError("metadata cannot be read") from e
        stored = row[0] if row is not None else None
        current = KeyStore._alice_current_state_mac(conn, status_mac_key)
        if (not isinstance(stored, bytes) or len(stored) != MAC_LEN
                or not hmac.compare_digest(stored, current)):
            raise RowMacError("state MAC of Alice's pool table does not match", table=TABLE_ALICE_POOL)

    @staticmethod
    def _alice_verify_rows(conn: sqlite3.Connection, status_mac_key: bytes, *,
                           check_state: bool = True) -> None:
        """Check the row_mac of all rows of alice_pool (without an early exit), then the MAC of the state of the
        table (12.2). check_state=False — only the rows: inside transaction(), where the pool has already changed
        and the MAC of the state will be recomputed before COMMIT."""
        rows = []
        if KeyStore._alice_table_exists(conn):
            try:
                rows = conn.execute(
                    "SELECT contact_id, key_id, status, ver, received_at_ms, deprecated_at_ms,"
                    " row_mac FROM alice_pool ORDER BY contact_id, key_id").fetchall()
            except sqlite3.DatabaseError as e:
                raise CorruptedStoreError("Alice's pool table cannot be read") from e
        bad = 0
        for contact_id, key_id, status, ver, received, dep, mac in rows:
            if not KeyStore._alice_row_ok(status_mac_key, contact_id, key_id, status, ver,
                                          received, dep, mac):
                bad += 1
        if bad:
            raise RowMacError(f"MAC of an Alice's pool row does not match (rows: {bad})", table=TABLE_ALICE_POOL)
        if check_state:
            KeyStore._alice_verify_state(conn, status_mac_key)

    @_layout_guard
    def _alice_write_state(self, db: sqlite3.Connection) -> None:
        cur = db.execute(
            "UPDATE meta SET value = ? WHERE name = ?",
            (self._alice_current_state_mac(db, self._status_mac_key), META_ALICE_STATE_MAC))
        if cur.rowcount != 1:
            raise RowMacError("state MAC of Alice's pool table is missing", table=TABLE_ALICE_POOL)

    def _alice_state_pending(self) -> bool:
        """alice_pool has already changed in the current transaction(): the state was checked before the first
        write, the MAC in meta is outdated until the recomputation before COMMIT."""
        return self._in_tx and self._alice_dirty

    @contextlib.contextmanager
    def _alice_write(self):
        """A write to alice_pool together with the MAC of the state of the table (12.2) — like _prekeys_write.

        Before the write, the state in the file is compared with alice_pool_state_mac: otherwise a recomputation
        would legitimize a row rolled back while the store was open. Inside transaction() the comparison
        is done before the first write, the recomputation — once before COMMIT. Outside transaction()
        the write and the recomputation go in one transaction: its own, or one already open on the connection.
"""
        db = self._db()
        if self._in_tx:
            if not self._alice_dirty:
                self._alice_verify_state(db, self._status_mac_key)
                self._alice_dirty = True
            yield db
            return
        own = not db.in_transaction
        if own:
            db.execute("BEGIN IMMEDIATE")
        try:
            self._alice_verify_state(db, self._status_mac_key)
            yield db
            self._alice_write_state(db)
        except BaseException:
            if own:
                db.execute("ROLLBACK")
            raise
        else:
            if own:
                db.execute("COMMIT")

    @_layout_guard
    def _alice_row_update(self, db, contact_id: bytes, key_id: bytes, old: str, new: str,
                          ver: int, received: int, dep: int | None) -> None:
        """Write the status, the mark deprecated_at_ms and the next version of the row (ver + 1) with the
        new row_mac in one UPDATE. received — received_at_ms of the row: it is part of row_mac and does not change on a
        status transition. dep — the mark of the new version of the row: the time of the transition for
        DEPRECATED, None for AVAILABLE/USED (otherwise alice_row_mac gives ValueError)."""
        if ver >= MAX_SQL_INT:
            raise StorageError("row version counter exhausted")
        mac = alice_row_mac(self._status_mac_key, contact_id, key_id, new, ver + 1, received,
                            dep)
        cur = db.execute(
            "UPDATE alice_pool SET status = ?, deprecated_at_ms = ?, ver = ?, row_mac = ?"
            " WHERE contact_id = ? AND key_id = ? AND status = ? AND ver = ?",
            (new, dep, ver + 1, mac, contact_id, key_id, old, ver))
        if cur.rowcount != 1:
            # Item 64 (a): desynchronisation of the status or ver after the check of row_mac — an integrity violation
            raise RowMacError(f"pool transition {old} → {new} failed", table=TABLE_ALICE_POOL)

    @_layout_guard
    def alice_store_pool(self, contact_id: bytes, nonce_a: bytes, entries,
                         received_at_ms: int) -> None:
        """Write the 100 public keys of an accepted bundle of a contact (12.2).

        entries — a sequence of (key_id 4 B, public X25519 32 B). Call ONLY inside transaction():
        the write must go in the same transaction as the burning of nonce_A (12.2: "if the write fails, nonce_A is not burned").
        A repeated key_id for the same contact — StorageError, the transaction is rolled back as a whole. The rows are written with ver = 1;
        received_at_ms — the local time of the receipt of the bundle (Unix, ms), passed as an argument
        (the store does not read the clock; 11.6, the collection of the pool). The MAC of the state of the table is
        checked before the write and recomputed in the same transaction.

        The limit of 100 AVAILABLE per contact is checked explicitly (35i): before the write — if the previous
        AVAILABLE of the contact plus the new ones are more than ALICE_POOL_SIZE (the previous ones are not moved to
        DEPRECATED), StorageError without a write; after the write — the postcondition "the AVAILABLE of the contact
        is not more than ALICE_POOL_SIZE", otherwise StorageError. The rollback of the written rows in this case is done
        by the calling transaction(), so the method is still called only inside it.
"""
        db = self._db()
        if not db.in_transaction:
            raise StorageError("Alice's pool is written only inside transaction()")
        contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
        nonce_a = _check_bytes(nonce_a, ALICE_NONCE_A_LEN, "nonce_A")
        if not _sql_int(received_at_ms, 0):
            raise ValueError("received_at_ms: an integer 0..2^63-1")
        entries = list(entries)
        if len(entries) != ALICE_POOL_SIZE:
            raise ValueError(f"pool: expected {ALICE_POOL_SIZE} keys")
        with self._alice_write():
            n = db.execute(
                "SELECT COUNT(*) FROM alice_pool WHERE contact_id = ? AND status = 'AVAILABLE'",
                (contact_id,)).fetchone()[0]
            if n + len(entries) > ALICE_POOL_SIZE:
                raise StorageError("the sum of AVAILABLE for the contact is over 100 (earlier AVAILABLE keys were not"
                                   " moved to DEPRECATED)")
            for key_id, pub in entries:
                key_id = _check_bytes(key_id, KEY_ID_LEN, "Key_ID")
                pub = _check_bytes(pub, 32, "public key")
                nonce = os.urandom(NONCE_LEN)
                ciphertext = ChaCha20Poly1305(
                    derive_wrapper(self._kek, contact_id, key_id)).encrypt(
                        nonce, pub, _aad(key_id))
                mac = alice_row_mac(self._status_mac_key, contact_id, key_id, "AVAILABLE", 1,
                                    received_at_ms, None)
                try:
                    db.execute(
                        "INSERT INTO alice_pool (contact_id, key_id, nonce_a, nonce, ciphertext,"
                        " status, row_mac, ver, received_at_ms, deprecated_at_ms)"
                        " VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, NULL)",
                        (contact_id, key_id, nonce_a, nonce, ciphertext, "AVAILABLE", mac,
                         received_at_ms))
                except sqlite3.IntegrityError as e:
                    raise StorageError("a pool key is already written for this contact") from e
            n2 = db.execute(
                "SELECT COUNT(*) FROM alice_pool WHERE contact_id = ? AND status = 'AVAILABLE'",
                (contact_id,)).fetchone()[0]
            if n2 > ALICE_POOL_SIZE:
                raise StorageError("after writing the pool, AVAILABLE for the contact is over 100")

    @_layout_guard
    def _alice_contact_rows_checked(self, db, contact_id: bytes):
        """[(key_id, status, ver, received_at_ms, deprecated_at_ms)] of all rows of the contact after the check of their
        row_mac (without an early exit): a mismatch — RowMacError."""
        rows = db.execute(
            "SELECT key_id, status, ver, received_at_ms, deprecated_at_ms, row_mac"
            " FROM alice_pool WHERE contact_id = ? ORDER BY key_id", (contact_id,)).fetchall()
        bad = 0
        for key_id, status, ver, received, dep, mac in rows:
            if not self._alice_row_ok(self._status_mac_key, contact_id, key_id,
                                      status, ver, received, dep, mac):
                bad += 1
        if bad:
            raise RowMacError(f"MAC of an Alice's pool row does not match (rows: {bad})", table=TABLE_ALICE_POOL)
        return [row[:5] for row in rows]

    @_layout_guard
    def alice_deprecate_available(self, contact_id: bytes, now_ms: int) -> int:
        """On receipt of a new bundle: all AVAILABLE keys of the contact → DEPRECATED (12.2, step 46b).
        now_ms — the local time of receipt (Unix, ms), mandatory: it is written to
        deprecated_at_ms in the same UPDATE as the status (11.6, statement of 2026-11-17, item 2); the collection counts
        the period W + D from it. USED is not touched. Call only inside transaction(). Before the write the MAC of the
        state of the table and the row_mac of ALL rows of the contact are checked (a status shifted by direct SQL must
        not take a row out of the selection): RowMacError. ver + 1, row_mac and the MAC of the state are recomputed in the same transaction."""
        db = self._db()
        if not db.in_transaction:
            raise StorageError("pool transition is written only inside transaction()")
        contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
        if not _sql_int(now_ms, 0):
            raise ValueError("now_ms: an integer 0..2^63-1")
        with self._alice_write():
            rows = self._alice_contact_rows_checked(db, contact_id)
            changed = 0
            for key_id, status, ver, received, _dep in rows:
                if status == "AVAILABLE":
                    self._alice_row_update(db, contact_id, key_id, "AVAILABLE", "DEPRECATED",
                                           ver, received, now_ms)
                    changed += 1
        return changed

    @_layout_guard
    def alice_drop_expired_conflicts(self, contact_id: bytes, key_ids, now_ms: int) -> int:
        """On receipt of a new bundle: delete the rows of the pool of the same contact with the same Key_ID
        that the collection is already entitled to erase (11.6) — the same period rule
        as in _sweep_alice_pool: USED — now_ms > received_at_ms + W + D, DEPRECATED —
        now_ms > deprecated_at_ms + W + D (the boundary is inclusive — at equality the row
        remains). Otherwise such a row would give a primary-key conflict in
        alice_store_pool, and the receipt would be rejected before the collection pass.

        Rows AVAILABLE, rows with an unexpired period, and rows of other contacts are not touched: a collision with
        them still gives StorageError in alice_store_pool.
        Call only inside the transaction() of the receipt, BEFORE alice_deprecate_available (otherwise the
        AVAILABLE of the previous bundle would already be DEPRECATED) and before alice_store_pool. Before the selection the
        MAC of the state of the table and the row_mac of all rows of the contact are checked (RowMacError), as in
        alice_deprecate_available. The deletion goes through _alice_write: the MAC of the state of the table
        is recomputed with the same COMMIT. The full collection of the pool is not performed here.
        Returns the number of deleted rows."""
        db = self._db()
        if not db.in_transaction:
            raise StorageError("Alice's pool is written only inside transaction()")
        contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
        if not _sql_int(now_ms, 0):
            raise ValueError("now_ms: an integer 0..2^63-1")
        wanted = {_check_bytes(k, KEY_ID_LEN, "Key_ID") for k in key_ids}
        if not wanted or not KeyStore._alice_table_exists(db):
            return 0
        with self._alice_write():
            rows = self._alice_contact_rows_checked(db, contact_id)
            expired = [key_id for key_id, status, _ver, received, dep in rows
                       if key_id in wanted
                       and self._alice_expired(status, received, dep, now_ms)]
            for key_id in expired:
                cur = db.execute(
                    "DELETE FROM alice_pool WHERE contact_id = ? AND key_id = ? AND status IN (?, ?)",
                    (contact_id, key_id, STATUS_USED, STATUS_DEPRECATED))
                if cur.rowcount != 1:
                    # Item 64 (a): the row checked above has vanished — an integrity violation
                    raise RowMacError("pool row not deleted", table=TABLE_ALICE_POOL)
        return len(expired)

    @_layout_guard
    def _alice_row_checked(self, db, contact_id: bytes, key_id: bytes):
        """(nonce, ciphertext, status, ver, received_at_ms, deprecated_at_ms) of a pool row with a check of its row_mac.
        No row — KeyNotFoundError; a MAC or the form of the fields does not match (including DEPRECATED without
        deprecated_at_ms) — RowMacError."""
        row = db.execute(
            "SELECT nonce, ciphertext, status, ver, received_at_ms, deprecated_at_ms, row_mac"
            " FROM alice_pool WHERE contact_id = ? AND key_id = ?",
            (contact_id, key_id)).fetchone()
        if row is None:
            raise KeyNotFoundError("pool key not found")
        nonce, ciphertext, status, ver, received, dep, mac = row
        if not self._alice_row_ok(self._status_mac_key, contact_id, key_id, status, ver,
                                  received, dep, mac):
            raise RowMacError("MAC of the Alice's pool row status does not match", table=TABLE_ALICE_POOL)
        return nonce, ciphertext, status, ver, received, dep

    @_layout_guard
    def alice_get_key(self, contact_id: bytes, key_id: bytes) -> tuple[bytes, str]:
        """(public key, status). No row — KeyNotFoundError.

        Checks the row_mac of the row (status, ver, received_at_ms, deprecated_at_ms) and the MAC of the state of the
        table alice_pool (12.2): a status, counter or mark changed without the KEK, and a row rolled back to its previous
        state with its previous MAC (including USED → AVAILABLE) — RowMacError. If the pool has already changed in the
        current transaction(), the state of the table was checked before the first write and is not checked again here."""
        db = self._db()
        contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
        key_id = _check_bytes(key_id, KEY_ID_LEN, "Key_ID")
        nonce, ciphertext, status, *_rest = self._alice_row_checked(db, contact_id, key_id)
        if not self._alice_state_pending():
            self._alice_verify_state(db, self._status_mac_key)
        if (not isinstance(nonce, bytes) or len(nonce) != NONCE_LEN
                or not isinstance(ciphertext, bytes) or len(ciphertext) != 32 + TAG_LEN):
            raise InvalidTag()
        pub = ChaCha20Poly1305(
            derive_wrapper(self._kek, contact_id, key_id)).decrypt(
                nonce, ciphertext, _aad(key_id))
        return pub, status

    @_layout_guard
    def alice_set_status(self, contact_id: bytes, key_id: bytes, new_status: str, *,
                         now_ms: int | None = None) -> None:
        """A status transition AVAILABLE → USED/DEPRECATED by ALICE_TRANSITIONS.
        USED is a final status (66): USED → DEPRECATED — ValueError before the write.

        A transition to DEPRECATED requires now_ms (as set_status of prekeys): the time of the transition is
        written to deprecated_at_ms in the same UPDATE (11.6, statement of 2026-11-17, item 2);
        without it — ValueError; a DEPRECATED row without a mark is not created. For USED now_ms is not needed
        and is not written (the mark stays NULL).
        The status, the mark, ver + 1 and row_mac are written in one UPDATE; the MAC of the state of the table — in the
        same transaction (12.2). The previous row is checked by row_mac, the table by the MAC of the state: RowMacError.
        Opens its own transaction()."""
        db = self._db()
        contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
        key_id = _check_bytes(key_id, KEY_ID_LEN, "Key_ID")
        if new_status not in ALICE_STATUSES:
            raise ValueError("pool status: AVAILABLE, USED or DEPRECATED")
        if new_status == STATUS_DEPRECATED and not _sql_int(now_ms, 0):
            raise ValueError("transition of the pool to DEPRECATED requires now_ms (ms, >= 0)")
        dep = now_ms if new_status == STATUS_DEPRECATED else None
        with self.transaction():
            with self._alice_write():
                _nonce, _ct, old, ver, received, _dep = self._alice_row_checked(db, contact_id,
                                                                                key_id)
                if (old, new_status) not in ALICE_TRANSITIONS:
                    raise ValueError(f"pool transition {old} → {new_status} is forbidden")
                self._alice_row_update(db, contact_id, key_id, old, new_status, ver, received,
                                       dep)

    @_layout_guard
    def alice_take_available(self, contact_id: bytes) -> tuple[bytes, bytes]:
        """Take the key of Alice's pool for IS_EPOCH_INIT (12.1, 35h): the AVAILABLE row of this contact with the smallest
        received_at_ms is selected (the old ones first; key_id — on equality), its row_mac and the MAC of the state of
        the table are checked (alice_get_key), then the transition AVAILABLE → USED by the same UPDATE path as
        alice_set_status. Returns (key_id, pub). A pool without AVAILABLE — KeyNotFoundError, the state does not change.
        Opens its own transaction(): call it outside an already open transaction; inside an open one — alice_take_available_in_tx."""
        with self.transaction():
            return self.alice_take_available_in_tx(contact_id)

    @_layout_guard
    def alice_take_available_in_tx(self, contact_id: bytes) -> tuple[bytes, bytes]:
        """The same as alice_take_available, but without a transaction of its own: call only inside an already open
        store.transaction() (57, 35h — the transition AVAILABLE → USED in one transaction with the commit of the new
        epoch of the sender). Outside a transaction — StorageError. A rollback of the outer transaction returns the key to AVAILABLE."""
        if not self._in_tx:
            raise StorageError("alice_take_available_in_tx: no open transaction()")
        db = self._db()
        contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
        with self._alice_write():
            row = db.execute(
                "SELECT key_id FROM alice_pool WHERE contact_id = ? AND status = ?"
                " ORDER BY received_at_ms ASC, key_id ASC LIMIT 1",
                (contact_id, "AVAILABLE")).fetchone()
            if row is None:
                raise KeyNotFoundError("pool is empty: no AVAILABLE")
            key_id = row[0]
            pub, status = self.alice_get_key(contact_id, key_id)
            if status != "AVAILABLE":               # will not reach: the status is checked by row_mac
                raise RowMacError("pool status is not AVAILABLE", table=TABLE_ALICE_POOL)
            _nonce, _ct, old, ver, received, dep = self._alice_row_checked(db, contact_id, key_id)
            self._alice_row_update(db, contact_id, key_id, old, STATUS_USED, ver, received, dep)
        return key_id, pub

    @_layout_guard
    def collect_alice_pool(self, now_ms: int) -> int:
        """Garbage collection of Alice's pool (11.6). The rows DEPRECATED with
        now_ms > deprecated_at_ms + W + D and the rows USED with now_ms > received_at_ms + W + D are erased; the boundaries are
        inclusive. AVAILABLE is not deleted by period: they leave only on a transition to USED or DEPRECATED. DEPRECATED without
        deprecated_at_ms is not deleted: it is an integrity error (RowMacError before the selection, the pass is rolled back).
        One transaction(); inside — _sweep_alice_pool. Returns the number of deleted rows."""
        if not _sql_int(now_ms, 0):
            raise ValueError("now_ms: an integer 0..2^63-1")
        with self.transaction():
            return self._sweep_alice_pool(now_ms)

    @_layout_guard
    def _sweep_alice_pool(self, now_ms: int) -> int:
        """The collection pass of the pool without a transaction of its own. The row_mac of all rows and the MAC of the state are checked
        (RowMacError) before the selection; DEPRECATED without deprecated_at_ms does not pass the row check (RowMacError),
        so it does not get into the selection. Only the rows with an expired period by _alice_expired are deleted: DEPRECATED — from
        deprecated_at_ms, USED — from received_at_ms; AVAILABLE are not touched. The deletion goes only through _alice_write
        (the MAC of the state is recomputed). No table alice_pool — 0."""
        db = self._db()
        if not KeyStore._alice_table_exists(db):
            return 0
        KeyStore._alice_verify_rows(db, self._status_mac_key,
                                    check_state=not self._alice_state_pending())
        rows = db.execute(
            "SELECT contact_id, key_id, status, received_at_ms, deprecated_at_ms FROM alice_pool"
            " ORDER BY contact_id, key_id").fetchall()
        expired = [(contact_id, key_id) for contact_id, key_id, status, received, dep in rows
                   if self._alice_expired(status, received, dep, now_ms)]
        if not expired:
            return 0
        with self._alice_write():
            for contact_id, key_id in expired:
                cur = db.execute("DELETE FROM alice_pool WHERE contact_id = ? AND key_id = ?",
                                 (contact_id, key_id))
                if cur.rowcount != 1:
                    # Item 64 (a): the row checked above has vanished — an integrity violation
                    raise RowMacError("pool row not deleted", table=TABLE_ALICE_POOL)
        return len(expired)

    # -------------------------------------------------------- state of the epoch (17.3, step 47g)

    # The MAC of the state of the table epoch_keys (17.3,) — the same pattern as alice_pool:
    # a check on opening, on reading a row and before the first write; the recomputation — by the same
    # transaction (inside transaction() — once before COMMIT, the flag _epoch_dirty).

    _EPOCH_COLS = ("contact_id, epoch_id, last_msg_index, last_active_ms, created_at_ms, ver,"
                   " nonce, ciphertext, row_mac")

    @staticmethod
    def _epoch_table_exists(conn: sqlite3.Connection) -> bool:
        """The table epoch_keys is created on demand (protocol_a_db); until then it is empty."""
        try:
            row = conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table'"
                               " AND name = 'epoch_keys'").fetchone()
        except sqlite3.DatabaseError as e:
            raise CorruptedStoreError("database schema cannot be read") from e
        return row is not None

    @staticmethod
    def _epoch_row_ok(status_mac_key: bytes, contact_id, epoch_id, last, active, created, ver,
                      nonce, ciphertext, mac) -> bool:
        """The form of the fields of a row of epoch_keys and its row_mac (17.3), compared in constant time."""
        try:
            expected = epoch_row_mac(status_mac_key, contact_id, epoch_id, last, active,
                                     created, ver, nonce, ciphertext)
        except (TypeError, ValueError):
            return False
        return type(mac) is bytes and len(mac) == MAC_LEN and hmac.compare_digest(mac, expected)

    @staticmethod
    def _epoch_current_state_mac(conn: sqlite3.Connection, status_mac_key: bytes) -> bytes:
        """epoch_state_mac over the row_mac of the rows, as they are in the file (no table — it is empty)."""
        rows = []
        if KeyStore._epoch_table_exists(conn):
            try:
                rows = conn.execute(
                    "SELECT row_mac FROM epoch_keys ORDER BY contact_id, epoch_id").fetchall()
            except sqlite3.DatabaseError as e:
                raise CorruptedStoreError("epoch table cannot be read") from e
        try:
            return epoch_state_mac(status_mac_key, [r[0] for r in rows])
        except ValueError:
            raise RowMacError("row_mac epoch_keys: invalid form", table=TABLE_EPOCH_KEYS) from None

    @staticmethod
    def _epoch_verify_state(conn: sqlite3.Connection, status_mac_key: bytes) -> None:
        """Check the state MAC of the epoch_keys table against meta (17.3): a rollback, deletion or insertion
        of a row without the KEK — RowMacError. The row_mac values themselves are not recomputed here."""
        try:
            row = conn.execute("SELECT value FROM meta WHERE name = ?",
                               (META_EPOCH_STATE_MAC,)).fetchone()
        except sqlite3.DatabaseError as e:
            raise CorruptedStoreError("metadata cannot be read") from e
        stored = row[0] if row is not None else None
        current = KeyStore._epoch_current_state_mac(conn, status_mac_key)
        if (not isinstance(stored, bytes) or len(stored) != MAC_LEN
                or not hmac.compare_digest(stored, current)):
            raise RowMacError("state MAC of the epoch table does not match", table=TABLE_EPOCH_KEYS)

    @staticmethod
    def _epoch_verify_rows(conn: sqlite3.Connection, status_mac_key: bytes, *,
                           check_state: bool = True) -> list:
        """Check the row_mac of all rows of epoch_keys without AEAD (without an early exit), then the MAC of the state of the table
        (17.3). check_state=False — only the rows: inside transaction(), where the table has already changed and the MAC of the
        state will be recomputed before COMMIT. Returns the rows (columns _EPOCH_COLS) in ascending order of (contact_id, epoch_id).
        A table without the column ver (a database before) — CorruptedStoreError."""
        rows = []
        if KeyStore._epoch_table_exists(conn):
            try:
                rows = conn.execute(f"SELECT {KeyStore._EPOCH_COLS} FROM epoch_keys"
                                    " ORDER BY contact_id, epoch_id").fetchall()
            except sqlite3.DatabaseError as e:
                raise CorruptedStoreError("epoch table cannot be read") from e
        bad = 0
        for row in rows:
            if not KeyStore._epoch_row_ok(status_mac_key, *row):
                bad += 1
        if bad:
            raise RowMacError(f"row_mac epoch_keys does not match (rows: {bad})",
                              table=TABLE_EPOCH_KEYS)
        if check_state:
            KeyStore._epoch_verify_state(conn, status_mac_key)
        return rows

    @_layout_guard
    def _epoch_write_state(self, db: sqlite3.Connection) -> None:
        cur = db.execute(
            "UPDATE meta SET value = ? WHERE name = ?",
            (self._epoch_current_state_mac(db, self._status_mac_key), META_EPOCH_STATE_MAC))
        if cur.rowcount != 1:
            raise RowMacError("state MAC of the epoch table is missing", table=TABLE_EPOCH_KEYS)

    def _epoch_state_pending(self) -> bool:
        """epoch_keys has already changed in the current transaction(): the state was checked before the first
        write, the MAC in meta is outdated until the recomputation before COMMIT."""
        return self._in_tx and self._epoch_dirty

    @contextlib.contextmanager
    def _epoch_write(self):
        """A write to epoch_keys together with the MAC of the state of the table (17.3) — like _alice_write.

        Before the write the state in the file is compared with epoch_keys_state_mac: otherwise a recomputation
        would legitimize a row rolled back while the store was open. Inside transaction() the comparison is done before the
        first write, the recomputation — once before COMMIT. Outside transaction() the write and the recomputation go in one
        transaction: its own, or one already open on the connection.
"""
        db = self._db()
        if self._in_tx:
            if not self._epoch_dirty:
                self._epoch_verify_state(db, self._status_mac_key)
                self._epoch_dirty = True
            yield db
            return
        own = not db.in_transaction
        if own:
            db.execute("BEGIN IMMEDIATE")
        try:
            self._epoch_verify_state(db, self._status_mac_key)
            yield db
            self._epoch_write_state(db)
        except BaseException:
            if own:
                db.execute("ROLLBACK")
            raise
        else:
            if own:
                db.execute("COMMIT")

    @_layout_guard
    def _epoch_row(self, db, contact_id: bytes, epoch_id: bytes):
        """(last_msg_index, last_active_ms, created_at_ms, ver, nonce, ciphertext) of the row of
        epoch_keys after the check of row_mac (17.3), without AEAD, then the MAC of the state of the table (if
        epoch_keys has not changed yet in the current transaction()). No row — None (the MAC of the state is still
        checked: deletion of a row without the KEK — RowMacError); a mismatch — RowMacError."""
        row = db.execute("SELECT last_msg_index, last_active_ms, created_at_ms, ver, nonce,"
                         " ciphertext, row_mac FROM epoch_keys"
                         " WHERE contact_id = ? AND epoch_id = ?",
                         (contact_id, epoch_id)).fetchone()
        if row is not None:
            if not self._epoch_row_ok(self._status_mac_key, contact_id, epoch_id, *row):
                raise RowMacError("row_mac epoch_keys does not match: the row was changed",
                                  table=TABLE_EPOCH_KEYS)
        if not self._epoch_state_pending():
            self._epoch_verify_state(db, self._status_mac_key)
        if row is None:
            return None
        return row[:6]

    @_layout_guard
    def _epoch_open(self, contact_id: bytes, epoch_id: bytes) -> tuple[bytes, int, int]:
        """(CK, last_msg_index, last_active_ms) of the epoch after the check of the row_mac of the row and the AEAD.
        No row — KeyNotFoundError. A mismatch of row_mac (17.3) — RowMacError before the AEAD.
        A substitution of a column without recomputing the blob and row_mac — RowMacError.
        AAD = contact_id || epoch_id || BE16(last_msg_index) || BE64(last_active_ms)
              || BE64(created_at_ms)."""
        db = self._db()
        contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
        epoch_id = _check_bytes(epoch_id, 16, "epoch_id")
        row = self._epoch_row(db, contact_id, epoch_id)
        if row is None:
            raise KeyNotFoundError("epoch state not found")
        last, last_active, created, _ver, nonce, ciphertext = row
        aad = (contact_id + epoch_id + last.to_bytes(2, "big") + last_active.to_bytes(8, "big")
               + created.to_bytes(8, "big"))
        try:
            ck = ChaCha20Poly1305(epoch_wrapper(self._kek, contact_id, epoch_id)).decrypt(
                nonce, ciphertext, aad)
        except InvalidTag as e:
            raise RowMacError("epoch blob cannot be decrypted (AAD or wrapper)", table=TABLE_EPOCH_KEYS) from e
        return ck, last, last_active

    @_layout_guard
    def epoch_get(self, contact_id: bytes, epoch_id: bytes) -> tuple[bytes, int]:
        """(CK, last_msg_index) of the epoch. No row — KeyNotFoundError. A substitution of the row —
        RowMacError: protection — the AEAD with last_msg_index, last_active_ms and created_at_ms in the AAD."""
        ck, last, _last_active = self._epoch_open(contact_id, epoch_id)
        return ck, last

    @_layout_guard
    def epoch_last_active(self, contact_id: bytes, epoch_id: bytes) -> int:
        """last_active_ms of the epoch (Unix, ms), after the check of the AEAD. No row — KeyNotFoundError;
        a substitution of the row — RowMacError. It is needed by the garbage collection of epochs: GC_Time = max(creation,
        last activity) + 604800 s + 300 s."""
        _ck, _last, last_active = self._epoch_open(contact_id, epoch_id)
        return last_active

    @_layout_guard
    def epoch_put(self, contact_id: bytes, epoch_id: bytes, ck: bytes, last: int,
                  now_ms: int) -> None:
        """Write (CK, last_msg_index, last_active_ms = now_ms). Only inside transaction().
        now_ms — the local time of receipt (Unix, ms); it is overwritten on every write of the epoch, including the first
        message. created_at_ms (11.6) — now_ms at the first write of the epoch and does not change on repeated writes:
        the previous value is taken from the row after the check of row_mac. Clocks that go back between writes give
        created_at_ms > last_active_ms: this is allowed, GC_Time takes the maximum. ver (17.3) — 1 at the first write,
        then +1 in the same UPDATE; before the write the MAC of the state of the table is checked, and the recomputation
        is in the same transaction."""
        db = self._db()
        if not db.in_transaction:
            raise StorageError("epoch state is written only inside transaction()")
        contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
        epoch_id = _check_bytes(epoch_id, 16, "epoch_id")
        ck = _check_key(ck, 32, "CK")   # without bytes() copies
        if type(last) is not int or not 0 <= last <= 50:
            raise ValueError("last_msg_index: 0..50")
        if not _sql_int(now_ms, 0):
            raise ValueError("now_ms: an integer 0..2^63-1")
        with self._epoch_write():
            prev = self._epoch_row(db, contact_id, epoch_id)
            created = now_ms if prev is None else prev[2]
            old_ver = None if prev is None else prev[3]
            if old_ver is not None and old_ver >= MAX_SQL_INT:
                raise StorageError("row version counter exhausted")
            ver = 1 if old_ver is None else old_ver + 1
            nonce = os.urandom(NONCE_LEN)
            aad = (contact_id + epoch_id + last.to_bytes(2, "big") + now_ms.to_bytes(8, "big")
                   + created.to_bytes(8, "big"))
            ciphertext = ChaCha20Poly1305(epoch_wrapper(self._kek, contact_id, epoch_id)).encrypt(
                nonce, ck, aad)
            mac = epoch_row_mac(self._status_mac_key, contact_id, epoch_id, last, now_ms,
                                created, ver, nonce, ciphertext)
            if old_ver is None:
                db.execute("INSERT INTO epoch_keys (contact_id, epoch_id, last_msg_index,"
                           " last_active_ms, created_at_ms, nonce, ciphertext, row_mac, ver)"
                           " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                           (contact_id, epoch_id, last, now_ms, created, nonce, ciphertext,
                            mac, ver))
            else:
                # 17.3: ver is written in the same UPDATE as the other columns of the row
                cur = db.execute(
                    "UPDATE epoch_keys SET last_msg_index = ?, last_active_ms = ?, nonce = ?,"
                    " ciphertext = ?, ver = ?, row_mac = ?"
                    " WHERE contact_id = ? AND epoch_id = ? AND ver = ?",
                    (last, now_ms, nonce, ciphertext, ver, mac, contact_id, epoch_id, old_ver))
                if cur.rowcount != 1:
                    # Item 64 (a): desynchronisation of ver — an integrity violation
                    raise RowMacError("epoch row not updated", table=TABLE_EPOCH_KEYS)

    @_layout_guard
    def epoch_exists(self, contact_id: bytes, epoch_id: bytes) -> bool:
        """Whether there is an epoch row. Before the answer the row_mac of the row (if any) and the MAC of the state of the table
        are checked (17.3): a row deleted or inserted without the KEK — RowMacError."""
        db = self._db()
        row = self._epoch_row(db, _check_bytes(contact_id, CONTACT_ID_LEN, "contact"),
                              _check_bytes(epoch_id, 16, "epoch_id"))
        return row is not None

    @_layout_guard
    def has_contact(self, ik: bytes) -> bool:
        """Whether there is a contact with such an IK: at least one row with contact_id = ik in prekeys OR in epoch_keys
. Read only: SELECT ... LIMIT 1, without a write and
        without a transaction of its own. ik — exactly CONTACT_ID_LEN (32) bytes, otherwise ValueError. The table epoch_keys
        is created on demand: if it does not exist yet, only prekeys is looked at.

        OPEN NOTE: the rows here are NOT checked by MAC (neither row_mac nor the MAC of the state of the table) — only the
        existence of the row is checked. Accepted as a public read
        method on top of the existing queries; the logic does not change. The integrity of the rows is checked when the store
        is opened (open) and in the methods that read keys; a fake row inserted without the KEK may give True here until the
        next such check."""
        ik = _check_bytes(ik, CONTACT_ID_LEN, "IK")
        db = self._db()
        if db.execute("SELECT 1 FROM prekeys WHERE contact_id = ? LIMIT 1",
                      (ik,)).fetchone() is not None:
            return True
        if not self._epoch_table_exists(db):
            return False
        return db.execute("SELECT 1 FROM epoch_keys WHERE contact_id = ? LIMIT 1",
                          (ik,)).fetchone() is not None

    @_layout_guard
    def alice_count(self, contact_id: bytes, status: str | None = None) -> int:
        """The number of pool keys of a contact; status — an optional filter.

        The count by status relies on the statuses of all rows, so before it the row_mac of all rows of alice_pool and the
        MAC of the state of the table are checked (12.2): RowMacError. If the pool has already changed in the current
        transaction(), only the row_mac of the rows are checked."""
        db = self._db()
        contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
        if status is not None and status not in ALICE_STATUSES:
            raise ValueError("pool status: AVAILABLE, USED or DEPRECATED")
        self._alice_verify_rows(db, self._status_mac_key,
                                check_state=not self._alice_state_pending())
        if status is None:
            row = db.execute("SELECT COUNT(*) FROM alice_pool WHERE contact_id = ?",
                             (contact_id,)).fetchone()
        else:
            row = db.execute("SELECT COUNT(*) FROM alice_pool WHERE contact_id = ? AND status = ?",
                             (contact_id, status)).fetchone()
        return row[0]

    # -------------------------------------------------------- tables of part A without a MAC
    # time_floor and msg_id_cache: written only through these methods (protocol_a.py calls them).
    # the rows have no MAC (an accepted risk). The methods do not open a transaction of their own: they work inside
    # transaction() / the caller's transaction on the same connection (or in autocommit, like
    # the former direct SQL). A layout error — CorruptedStoreError (_layout_guard).

    @_layout_guard
    def floor_advance(self, contact_id: bytes, now_ms: int) -> None:
        """The time floor of a contact (11.1): create the row with 0 if it does not exist, then
        max_observed_ms = max(max_observed_ms, now_ms). The floor only grows."""
        contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
        if not _sql_int(now_ms, 0):
            raise ValueError("now_ms: an integer 0..2^63-1")
        db = self._db()
        db.execute(
            "INSERT OR IGNORE INTO time_floor (contact_id, max_observed_ms) VALUES (?, 0)",
            (contact_id,))
        db.execute(
            "UPDATE time_floor SET max_observed_ms = max(max_observed_ms, ?)"
            " WHERE contact_id = ?", (now_ms, contact_id))

    @_layout_guard
    def msg_id_insert(self, ik_s: bytes, msg_id: bytes, received_at_ms: int,
                      created_at_ms: int, ttl_base_ms: int) -> None:
        """A write to the msg_id cache (11.4): INSERT OR REPLACE by the key (ik_s, msg_id) — a new one or a replacement
        of an expired one; the duplicate check is done by the caller in the same transaction.
        ttl_base_ms = max(received_at_ms, created_at_ms), otherwise ValueError."""
        ik_s = _check_bytes(ik_s, CONTACT_ID_LEN, "IK_S")
        msg_id = _check_bytes(msg_id, MSG_ID_LEN, "msg_id")
        for name, value in (("received_at_ms", received_at_ms),
                            ("created_at_ms", created_at_ms), ("ttl_base_ms", ttl_base_ms)):
            if not _sql_int(value, 0):
                raise ValueError(f"{name}: an integer 0..2^63-1")
        if ttl_base_ms != max(received_at_ms, created_at_ms):
            raise ValueError("ttl_base_ms: expected max(received_at_ms, created_at_ms)")
        self._db().execute(
            "INSERT OR REPLACE INTO msg_id_cache"
            " (ik_s, msg_id, received_at_ms, created_at_ms, ttl_base_ms)"
            " VALUES (?, ?, ?, ?, ?)",
            (ik_s, msg_id, received_at_ms, created_at_ms, ttl_base_ms))

    @_layout_guard
    def msg_id_purge_expired(self, ttl_ms: int, system_time_ms: int) -> int:
        """The collection of the msg_id cache (11.1, 11.4): delete the rows with ttl_base_ms + ttl_ms < now, where
        now = max(system_time_ms, the floor of the contact ik_s from time_floor; no row — 0). On equality the row
        remains. Returns the number of deleted rows."""
        if not _sql_int(ttl_ms, 1):
            raise ValueError("ttl_ms: an integer 1..2^63-1")
        if not _sql_int(system_time_ms, 0):
            raise ValueError("system_time_ms: an integer 0..2^63-1")
        return self._db().execute(
            "DELETE FROM msg_id_cache WHERE ttl_base_ms + ? < "
            "max(?, COALESCE((SELECT max_observed_ms FROM time_floor f"
            " WHERE f.contact_id = msg_id_cache.ik_s), 0))",
            (ttl_ms, system_time_ms)).rowcount

    # -------------------------------------------------------- tables of part A
    # The direct SQL of protocol_a.py (formerly _sql) has moved here: the floor time, the throttling of ERR_*,
    # the cooldown and the nonce_A of Bob, tombstones, the msg_id cache, pending_requests, outbound_pending and
    # their garbage collection. The connection is the same; transactions — the store's transaction()
    # (protocol_a: _tx). The layout is guarded by _layout_guard; the event STORE_INTEGRITY_FAILED
    # is written by protocol_a._store_sql. The exceptions sqlite3.IntegrityError pass unchanged.

    @_layout_guard
    def time_floor_get(self, contact_id=None) -> int:
        """The time floor (ms). contact_id None — the maximum over all contacts; no row — 0.
        Read only."""
        db = self._db()
        if contact_id is None:
            row = db.execute("SELECT MAX(max_observed_ms) FROM time_floor").fetchone()
        else:
            row = db.execute("SELECT max_observed_ms FROM time_floor WHERE contact_id = ?",
                             (_check_bytes(contact_id, CONTACT_ID_LEN, "contact"),)).fetchone()
        return 0 if row is None or row[0] is None else row[0]

    @_layout_guard
    def err_throttle_get(self, ik: bytes):
        """last_sent_ms of the last ERR_* to the IK, or None."""
        row = self._db().execute("SELECT last_sent_ms FROM err_throttle WHERE ik = ?",
                                 (_check_bytes(ik, CONTACT_ID_LEN, "IK"),)).fetchone()
        return None if row is None else row[0]

    @_layout_guard
    def err_throttle_put(self, ik: bytes, now: int) -> None:
        self._db().execute("INSERT OR REPLACE INTO err_throttle (ik, last_sent_ms) VALUES (?, ?)",
                           (_check_bytes(ik, CONTACT_ID_LEN, "IK"), now))

    @_layout_guard
    def bob_cooldown_get(self, ik_a: bytes):
        """started_at_ms of the REQ_BUNDLE cooldown for IK_A, or None."""
        row = self._db().execute("SELECT started_at_ms FROM bob_cooldown WHERE ik_a = ?",
                                 (_check_bytes(ik_a, CONTACT_ID_LEN, "IK_A"),)).fetchone()
        return None if row is None else row[0]

    @_layout_guard
    def bob_cooldown_put(self, ik_a: bytes, now: int) -> None:
        self._db().execute(
            "INSERT OR REPLACE INTO bob_cooldown (ik_a, started_at_ms) VALUES (?, ?)",
            (_check_bytes(ik_a, CONTACT_ID_LEN, "IK_A"), now))

    @_layout_guard
    def nonce_cache_insert(self, ik_a: bytes, nonce_a: bytes, created_at: int,
                           expires_at: int) -> bool:
        """nonce_A to the cache. False — the record already exists (a repeat)."""
        cur = self._db().execute(
            "INSERT OR IGNORE INTO nonce_cache (ik_a, nonce_a, created_at_ms, expires_at_ms)"
            " VALUES (?, ?, ?, ?)",
            (_check_bytes(ik_a, CONTACT_ID_LEN, "IK_A"),
             _check_bytes(nonce_a, _NONCE_A_LEN, "nonce_A"), created_at, expires_at))
        return cur.rowcount == 1

    @_layout_guard
    def nonce_cache_seen(self, ik_a: bytes, nonce_a: bytes) -> bool:
        return self._db().execute(
            "SELECT 1 FROM nonce_cache WHERE ik_a = ? AND nonce_a = ?",
            (_check_bytes(ik_a, CONTACT_ID_LEN, "IK_A"),
             _check_bytes(nonce_a, _NONCE_A_LEN, "nonce_A"))).fetchone() is not None

    @_layout_guard
    def rejected_put(self, ik_a: bytes, nonce_a: bytes, expires_at: int) -> None:
        """Tombstone (IK_A, nonce_A); a repeat does not shorten the period (max)."""
        self._db().execute(
            "INSERT INTO rejected_contacts (ik_a, nonce_a, expires_at_ms) VALUES (?, ?, ?)"
            " ON CONFLICT (ik_a, nonce_a) DO UPDATE"
            " SET expires_at_ms = max(expires_at_ms, excluded.expires_at_ms)",
            (_check_bytes(ik_a, CONTACT_ID_LEN, "IK_A"),
             _check_bytes(nonce_a, _NONCE_A_LEN, "nonce_A"), expires_at))

    @_layout_guard
    def rejected_expires(self, ik_a: bytes, nonce_a: bytes):
        """expires_at_ms of the tombstone, or None."""
        row = self._db().execute(
            "SELECT expires_at_ms FROM rejected_contacts WHERE ik_a = ? AND nonce_a = ?",
            (_check_bytes(ik_a, CONTACT_ID_LEN, "IK_A"),
             _check_bytes(nonce_a, _NONCE_A_LEN, "nonce_A"))).fetchone()
        return None if row is None else row[0]

    @_layout_guard
    def msg_id_ttl_base(self, ik_s: bytes, msg_id: bytes):
        """ttl_base_ms of the msg_id cache record, or None. Read only."""
        row = self._db().execute(
            "SELECT ttl_base_ms FROM msg_id_cache WHERE ik_s = ? AND msg_id = ?",
            (_check_bytes(ik_s, CONTACT_ID_LEN, "IK_S"),
             _check_bytes(msg_id, MSG_ID_LEN, "msg_id"))).fetchone()
        return None if row is None else row[0]

    @_layout_guard
    def pending_delete_peer(self, peer_ik: bytes) -> int:
        """Delete the open requests to the contact. Returns the number of deleted rows."""
        return self._db().execute("DELETE FROM pending_requests WHERE peer_ik = ?",
                                  (_check_bytes(peer_ik, CONTACT_ID_LEN, "peer_ik"),)).rowcount

    @_layout_guard
    def pending_insert(self, nonce_a: bytes, kind: int, peer_ik, opened_at: int,
                       expires_at: int) -> None:
        """A pending_requests request. A busy nonce_A — sqlite3.IntegrityError (it passes)."""
        self._db().execute(
            "INSERT INTO pending_requests"
            " (nonce_a, kind, peer_ik, opened_at_ms, expires_at_ms)"
            " VALUES (?, ?, ?, ?, ?)",
            (nonce_a, kind, peer_ik, opened_at, expires_at))

    @_layout_guard
    def pending_get(self, nonce_a: bytes):
        """(nonce_a, kind, peer_ik, opened_at_ms, expires_at_ms), or None."""
        return self._db().execute(
            "SELECT nonce_a, kind, peer_ik, opened_at_ms, expires_at_ms"
            " FROM pending_requests WHERE nonce_a = ?",
            (_check_bytes(nonce_a, _NONCE_A_LEN, "nonce_A"),)).fetchone()

    @_layout_guard
    def pending_delete_nonce(self, nonce_a: bytes) -> int:
        return self._db().execute("DELETE FROM pending_requests WHERE nonce_a = ?",
                                  (_check_bytes(nonce_a, _NONCE_A_LEN, "nonce_A"),)).rowcount

    @_layout_guard
    def outbound_insert(self, msg_id: bytes, peer_ik: bytes, created_at: int,
                        status: str) -> None:
        """A write to outbound_pending. A repeat of msg_id — sqlite3.IntegrityError (it passes)."""
        self._db().execute(
            "INSERT INTO outbound_pending (msg_id, peer_ik, created_at_ms, status)"
            " VALUES (?, ?, ?, ?)",
            (_check_bytes(msg_id, MSG_ID_LEN, "msg_id"),
             _check_bytes(peer_ik, CONTACT_ID_LEN, "peer_ik"), created_at, status))

    @_layout_guard
    def outbound_get(self, msg_id: bytes):
        """(msg_id, peer_ik, created_at_ms, status), or None."""
        return self._db().execute(
            "SELECT msg_id, peer_ik, created_at_ms, status FROM outbound_pending"
            " WHERE msg_id = ?", (_check_bytes(msg_id, MSG_ID_LEN, "msg_id"),)).fetchone()

    @_layout_guard
    def outbound_close_if_open(self, msg_id: bytes, status: str, open_status: str) -> int:
        """Change the status only of an open record. Returns the number of rows (0 or 1)."""
        return self._db().execute(
            "UPDATE outbound_pending SET status = ? WHERE msg_id = ? AND status = ?",
            (status, msg_id, open_status)).rowcount

    @_layout_guard
    def part_a_purge(self, system_time: int, own_ik: bytes, cooldown_ms: int) -> dict:
        """The collection of nonce_cache, rejected_contacts, pending_requests and bob_cooldown (11.1, 11.4,
        12.5, 13.2). "Now" for a row — max(system_time, the floor of its contact from time_floor);
        for requests — the floor of the node's own IK. Deletes the row if its period has strictly passed.
        Call inside transaction(). Returns the number of deleted rows by table."""
        def now_for(col):
            return ("max(?, COALESCE((SELECT max_observed_ms FROM time_floor f"
                    f" WHERE f.contact_id = {col}), 0))")
        db = self._db()
        removed = {}
        removed["nonce_cache"] = db.execute(
            f"DELETE FROM nonce_cache WHERE expires_at_ms < {now_for('nonce_cache.ik_a')}",
            (system_time,)).rowcount
        removed["rejected_contacts"] = db.execute(
            f"DELETE FROM rejected_contacts WHERE expires_at_ms < "
            f"{now_for('rejected_contacts.ik_a')}", (system_time,)).rowcount
        removed["pending_requests"] = db.execute(
            f"DELETE FROM pending_requests WHERE expires_at_ms < {now_for('?')}",
            (system_time, own_ik)).rowcount
        removed["bob_cooldown"] = db.execute(
            "DELETE FROM bob_cooldown WHERE started_at_ms + ? < "
            f"{now_for('bob_cooldown.ik_a')}",
            (cooldown_ms, system_time)).rowcount
        return removed

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
        self._conn = None
        for buf in (self._kek, self._status_mac_key, self._meta_mac_key,
                    self._integrity_mac_key, self._ct_field_key, self._ct_blind_key,
                    self._msg_body_key):
            _wipe(buf)
        memlock.unlock(self._kek)    # after the erasing: the page is never unpinned with the key; errors are swallowed
        self._kek = None
        self._status_mac_key = None
        self._meta_mac_key = None
        self._integrity_mac_key = None
        self._ct_field_key = None      #
        self._ct_blind_key = None
        self._msg_body_key = None      #
        if self._seeds is not None:
            for buf in self._seeds:
                _wipe(buf)
                memlock.unlock(buf)  # pinned by core_entry when the node is opened; after the erasing
        self._seeds = None

    def __enter__(self) -> "KeyStore":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            raise StorageError("storage is closed")
        return self._conn

    def protocol_a_db(self) -> sqlite3.Connection:
        """The connection for protocol_a.py (layer 2, part A).

        It only returns the connection: the tables of PROTOCOL_A_SCHEMA are created by create(), and their
        layout is checked by open(); nothing is created or changed here, and a deleted table is not
        re-created. It is available only for an open store, that is, after the password is checked. The prekeys
        table must not be touched through this connection.
"""
        return self._db()

    @_layout_guard
    def node_seeds(self):
        """The seeds of the node (13.7 item 9): (ik_seed, onion_seed) — bytearrays of 32 bytes each, or None if the
        row meta.node_seed_blob is absent (a database without seeds is not an error). The buffers are kept in self:
        a repeated call returns the same objects; close() erases them. A blob that is not 92 bytes or has a wrong
        tag — StorageError."""
        db = self._db()
        if self._seeds is not None:
            return self._seeds
        row = db.execute("SELECT value FROM meta WHERE name = ?", (META_NODE_SEED,)).fetchone()
        if row is None:
            return None
        ik_seed, onion_seed = node_seed_blob_decode(self._kek, row[0])
        # the bytes from the AEAD are not erased (a residual risk, as for the KEK)
        self._seeds = (bytearray(ik_seed), bytearray(onion_seed))
        return self._seeds

    @staticmethod
    def _ids(contact_id, key_id) -> tuple[bytes, bytes]:
        return (_check_bytes(contact_id, CONTACT_ID_LEN, "contact"),
                _check_bytes(key_id, KEY_ID_LEN, "Key_ID"))

    # -------------------------------------------------------- send queue
    # The table send_queue (12.3 Option A, 11.5). A row (contact_id, msg_id):
    # status, created_at_ms, payload (nonce || ciphertext, NULL for EXPIRED), ver, row_mac.
    # row_mac (send_queue_row_mac) is checked: on opening — for all rows; on each read
    # and before each write — for the affected rows. A refusal — RowMacError(table=TABLE_SEND_QUEUE).
    # The MAC of the state of the table links the row_mac of all rows:
    # a rollback of a row as a whole to a previous valid version, deletion and insertion of a row without the KEK —
    # RowMacError. It is checked on opening, on reading (send_queue_get, send_queue_list —
    #; except when send_queue has already changed in the current transaction()) and before
    # each write (_sq_tx); it is recomputed in the same transaction as the write; inside
    # transaction() — once before COMMIT (the flag _sq_dirty).
    # No meta row — RowMacError.
    # Residual risk: a rollback of the table together with the meta row without the KEK is not detected (as for prekeys).

    @staticmethod
    def _sq_table_exists(conn: sqlite3.Connection) -> bool:
        try:
            row = conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table'"
                               " AND name = 'send_queue'").fetchone()
        except sqlite3.DatabaseError as e:
            raise CorruptedStoreError("database schema cannot be read") from e
        return row is not None

    @staticmethod
    def _sq_row_ok(status_mac_key, contact_id, msg_id, status, created, payload, ver,
                   mac) -> bool:
        """The form of the fields of a send_queue row and its row_mac."""
        if (not isinstance(contact_id, bytes) or len(contact_id) != CONTACT_ID_LEN
                or not isinstance(msg_id, bytes) or len(msg_id) != MSG_ID_LEN
                or status not in SQ_STATUSES
                or not _sql_int(created, 0)
                or not _sql_int(ver, 1)
                or not isinstance(mac, bytes) or len(mac) != MAC_LEN
                or (status == SQ_WAITING_KEYS) != (payload is not None)
                or (payload is not None and (not isinstance(payload, bytes)
                                             or len(payload) < SQ_BLOB_MIN_LEN))):
            return False
        return hmac.compare_digest(
            mac, send_queue_row_mac(status_mac_key, contact_id, msg_id, status, created, ver,
                                    payload))

    @staticmethod
    def _sq_verify_rows(conn: sqlite3.Connection, status_mac_key) -> None:
        """Opening: row_mac of all rows of send_queue, without an early exit, then
        send_queue_state_mac. No table — there are no rows (the absence of the table is refused by
        _protocol_a_verify_layout: CorruptedStoreError); the meta row is checked in any case."""
        rows = []
        if KeyStore._sq_table_exists(conn):
            try:
                rows = conn.execute(
                    "SELECT contact_id, msg_id, status, created_at_ms, payload, ver, row_mac"
                    " FROM send_queue ORDER BY contact_id, msg_id").fetchall()
            except sqlite3.DatabaseError as e:
                raise CorruptedStoreError("send queue table cannot be read") from e
        bad = sum(1 for r in rows if not KeyStore._sq_row_ok(status_mac_key, *r))
        if bad:
            raise RowMacError(f"send queue row MAC does not match (rows: {bad})",
                              table=TABLE_SEND_QUEUE)
        KeyStore._sq_verify_state(conn, status_mac_key)

    @staticmethod
    def _sq_current_state_mac(conn: sqlite3.Connection, status_mac_key) -> bytes:
        """send_queue_state_mac over the row_mac of the rows, as they are in the file, in ascending order
        (contact_id, msg_id) (no table — it is empty)."""
        rows = []
        if KeyStore._sq_table_exists(conn):
            try:
                rows = conn.execute(
                    "SELECT row_mac FROM send_queue ORDER BY contact_id, msg_id").fetchall()
            except sqlite3.DatabaseError as e:
                raise CorruptedStoreError("send queue table cannot be read") from e
        try:
            return send_queue_state_mac(status_mac_key, [r[0] for r in rows])
        except ValueError:
            raise RowMacError("send queue row_mac: invalid form",
                              table=TABLE_SEND_QUEUE) from None

    @staticmethod
    def _sq_verify_state(conn: sqlite3.Connection, status_mac_key) -> None:
        """Check send_queue_state_mac against meta: a rollback, deletion or insertion of a row
        without the KEK — RowMacError. No meta row — also RowMacError (no migration). The row_mac values themselves are not recomputed here."""
        try:
            row = conn.execute("SELECT value FROM meta WHERE name = ?",
                               (META_SEND_QUEUE_STATE_MAC,)).fetchone()
        except sqlite3.DatabaseError as e:
            raise CorruptedStoreError("metadata cannot be read") from e
        if row is None:
            raise RowMacError("state MAC of the send queue is missing",
                              table=TABLE_SEND_QUEUE)
        stored = row[0]
        current = KeyStore._sq_current_state_mac(conn, status_mac_key)
        if (not isinstance(stored, bytes) or len(stored) != MAC_LEN
                or not hmac.compare_digest(stored, current)):
            raise RowMacError("state MAC of the send queue does not match",
                              table=TABLE_SEND_QUEUE)

    @_layout_guard
    def _sq_write_state(self, db: sqlite3.Connection) -> None:
        """Recompute send_queue_state_mac over the row_mac of the rows in the file and write it to meta (the same
        transaction as the write to send_queue)."""
        cur = db.execute(
            "UPDATE meta SET value = ? WHERE name = ?",
            (self._sq_current_state_mac(db, self._status_mac_key), META_SEND_QUEUE_STATE_MAC))
        if cur.rowcount != 1:
            raise RowMacError("state MAC of the send queue is missing",
                              table=TABLE_SEND_QUEUE)

    def _sq_state_pending(self) -> bool:
        """send_queue has already changed in the current transaction(): the state was checked before the first
        write, the MAC in meta is outdated until the recomputation before COMMIT (as _epoch_state_pending)."""
        return self._in_tx and self._sq_dirty

    @contextlib.contextmanager
    def _sq_tx(self):
        """The check and the write of send_queue together with the MAC of the state of the table — like
        _epoch_write. Before the write the state in the file is compared with send_queue_state_mac (otherwise a
        recomputation would legitimize a row rolled back while the store was open). Inside transaction() the comparison
        is done before the first write, the recomputation — once before COMMIT. Outside transaction() the write and the
        recomputation go in one transaction: its own (BEGIN IMMEDIATE) or one already open on the connection."""
        db = self._db()
        if self._in_tx:
            if not self._sq_dirty:
                self._sq_verify_state(db, self._status_mac_key)
                self._sq_dirty = True
            yield db
            return
        own = not db.in_transaction
        if own:
            db.execute("BEGIN IMMEDIATE")
        try:
            self._sq_verify_state(db, self._status_mac_key)
            yield db
            self._sq_write_state(db)
        except BaseException:
            if own:
                db.execute("ROLLBACK")
            raise
        else:
            if own:
                db.execute("COMMIT")

    @staticmethod
    def _sq_ids(contact_id, msg_id) -> tuple[bytes, bytes]:
        return (_check_bytes(contact_id, CONTACT_ID_LEN, "contact"),
                _check_bytes(msg_id, MSG_ID_LEN, "msg_id"))

    @_layout_guard
    def _sq_row_checked(self, db, contact_id: bytes, msg_id: bytes):
        """(status, created_at_ms, payload blob | None, ver) with the check of row_mac.
        No row — KeyNotFoundError; a MAC or the form does not match — RowMacError."""
        row = db.execute(
            "SELECT status, created_at_ms, payload, ver, row_mac FROM send_queue"
            " WHERE contact_id = ? AND msg_id = ?", (contact_id, msg_id)).fetchone()
        if row is None:
            raise KeyNotFoundError("send queue row not found")
        status, created, payload, ver, mac = row
        if not self._sq_row_ok(self._status_mac_key, contact_id, msg_id, status, created,
                               payload, ver, mac):
            raise RowMacError("send queue row MAC does not match", table=TABLE_SEND_QUEUE)
        return status, created, payload, ver

    @_layout_guard
    def _sq_contact_rows(self, db, contact_id: bytes, status: str | None = None) -> list:
        """The rows of a contact [(msg_id, status, created_at_ms, ver)] in ascending order
        (created_at_ms, msg_id); the row_mac of each is checked (without an early exit)."""
        sql = ("SELECT msg_id, status, created_at_ms, payload, ver, row_mac FROM send_queue"
               " WHERE contact_id = ?")
        args = [contact_id]
        if status is not None:
            sql += " AND status = ?"
            args.append(status)
        rows = db.execute(sql + " ORDER BY created_at_ms, msg_id", args).fetchall()
        bad = 0
        out = []
        for msg_id, st, created, payload, ver, mac in rows:
            if not self._sq_row_ok(self._status_mac_key, contact_id, msg_id, st, created,
                                   payload, ver, mac):
                bad += 1
            else:
                out.append((msg_id, st, created, ver))
        if bad:
            raise RowMacError(f"send queue row MAC does not match (rows: {bad})",
                              table=TABLE_SEND_QUEUE)
        return out

    @_layout_guard
    def send_queue_insert(self, contact_id: bytes, msg_id: bytes, created_at_ms: int,
                          payload: bytes) -> None:
        """Queue a message with the status WAITING_KEYS, ver = 1 (12.3).
        The payload (plaintext, bytes of any length) is encrypted with ChaCha20-Poly1305 under
        derive_send_queue_wrapper(KEK, contact_id, msg_id), a 12-byte nonce from the CSPRNG,
        AAD = _send_queue_aad(msg_id); on disk — nonce || ciphertext with the tag.
        A repeat of (contact_id, msg_id) — KeyExistsError."""
        contact_id, msg_id = self._sq_ids(contact_id, msg_id)
        if not _sql_int(created_at_ms, 0):
            raise ValueError("created_at_ms: an integer 0..2^63-1")
        if not isinstance(payload, (bytes, bytearray)):
            raise ValueError("payload: bytes expected")
        nonce = os.urandom(NONCE_LEN)
        blob = nonce + ChaCha20Poly1305(
            derive_send_queue_wrapper(self._kek, contact_id, msg_id)).encrypt(
                nonce, bytes(payload), _send_queue_aad(msg_id))
        mac = send_queue_row_mac(self._status_mac_key, contact_id, msg_id, SQ_WAITING_KEYS,
                                 created_at_ms, 1, blob)
        with self._sq_tx() as db:
            try:
                db.execute(
                    "INSERT INTO send_queue (contact_id, msg_id, status, created_at_ms, payload,"
                    " ver, row_mac) VALUES (?, ?, ?, ?, ?, 1, ?)",
                    (contact_id, msg_id, SQ_WAITING_KEYS, created_at_ms, blob, mac))
            except sqlite3.IntegrityError as e:
                raise KeyExistsError("send queue row is already written") from e

    @_layout_guard
    def send_queue_get(self, contact_id: bytes, msg_id: bytes) -> tuple[str, int, bytes | None]:
        """(status, created_at_ms, payload): the payload is the plaintext for WAITING_KEYS, None for
        EXPIRED. First the row_mac of the row, then the MAC of the state of the table (; not checked if
        send_queue has already changed in the current transaction()), then the AEAD; a failure of any — RowMacError.
        No row — KeyNotFoundError after the check of the MAC of the state (deletion of a row without the KEK —
        RowMacError, as in _epoch_row)."""
        contact_id, msg_id = self._sq_ids(contact_id, msg_id)
        db = self._db()
        try:
            status, created, blob, _ver = self._sq_row_checked(db, contact_id, msg_id)
        except KeyNotFoundError:
            if not self._sq_state_pending():
                self._sq_verify_state(db, self._status_mac_key)
            raise
        if not self._sq_state_pending():
            self._sq_verify_state(db, self._status_mac_key)
        if blob is None:
            return status, created, None
        try:
            plain = ChaCha20Poly1305(
                derive_send_queue_wrapper(self._kek, contact_id, msg_id)).decrypt(
                    blob[:NONCE_LEN], blob[NONCE_LEN:], _send_queue_aad(msg_id))
        except InvalidTag:
            raise RowMacError("send queue payload cannot be decrypted",
                              table=TABLE_SEND_QUEUE) from None
        return status, created, plain

    @_layout_guard
    def send_queue_list(self, contact_id: bytes, status: str | None = None) -> list:
        """[(msg_id, status, created_at_ms)] of the contact in ascending order (created_at_ms, msg_id);
        status — a filter (WAITING_KEYS | EXPIRED | None — all). The row_mac of each row is checked,
        then the MAC of the state of the table (; not checked if send_queue has already changed in the
        current transaction()): a mismatch — RowMacError."""
        contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
        if status is not None and status not in SQ_STATUSES:
            raise ValueError("queue status: WAITING_KEYS or EXPIRED")
        db = self._db()
        rows = self._sq_contact_rows(db, contact_id, status)
        if not self._sq_state_pending():
            self._sq_verify_state(db, self._status_mac_key)
        return [(m, s, c) for m, s, c, _v in rows]

    @_layout_guard
    def send_queue_oldest_waiting(self, contact_id: bytes):
        """The oldest WAITING_KEYS row of the contact: (msg_id, created_at_ms), or None.
        The order is (created_at_ms, msg_id). The row_mac of all WAITING_KEYS rows of the contact is checked."""
        rows = self.send_queue_list(contact_id, SQ_WAITING_KEYS)
        return (rows[0][0], rows[0][2]) if rows else None

    @_layout_guard
    def send_queue_has_expired(self, contact_id: bytes) -> bool:
        """Whether the contact has an EXPIRED row (the row_mac is checked)."""
        return bool(self.send_queue_list(contact_id, SQ_EXPIRED))

    @_layout_guard
    def send_queue_expire(self, contact_id: bytes, msg_id: bytes) -> bool:
        """Expiry of the period (11.5): WAITING_KEYS → EXPIRED, payload = NULL, ver + 1, a new
        row_mac — in one UPDATE (the status and the nulling are inseparable: the CHECK of the table links
        WAITING_KEYS with the payload). A row that is already EXPIRED — False, without changes; the transition — True.
        The period is not checked here: it is the decision of the caller (outbox.SendQueue). No row —
        KeyNotFoundError; row_mac — RowMacError; a desynchronisation of ver — RowMacError."""
        contact_id, msg_id = self._sq_ids(contact_id, msg_id)
        with self._sq_tx() as db:
            status, created, _blob, ver = self._sq_row_checked(db, contact_id, msg_id)
            if status == SQ_EXPIRED:
                return False
            if ver >= MAX_SQL_INT:
                raise StorageError("row version counter exhausted")
            mac = send_queue_row_mac(self._status_mac_key, contact_id, msg_id, SQ_EXPIRED,
                                     created, ver + 1, None)
            cur = db.execute(
                "UPDATE send_queue SET status = ?, payload = NULL, ver = ?, row_mac = ?"
                " WHERE contact_id = ? AND msg_id = ? AND status = ? AND ver = ?",
                (SQ_EXPIRED, ver + 1, mac, contact_id, msg_id, SQ_WAITING_KEYS, ver))
            if cur.rowcount != 1:
                raise RowMacError("send queue row not updated", table=TABLE_SEND_QUEUE)
            return True

    @_layout_guard
    def send_queue_delete(self, contact_id: bytes, msg_id: bytes) -> bool:
        """Delete a row (after sending; the accounting is in outbound_pending, not touched here).
        The row_mac of the row is checked before the deletion (RowMacError). No row — False."""
        contact_id, msg_id = self._sq_ids(contact_id, msg_id)
        with self._sq_tx() as db:
            try:
                self._sq_row_checked(db, contact_id, msg_id)
            except KeyNotFoundError:
                return False
            return db.execute("DELETE FROM send_queue WHERE contact_id = ? AND msg_id = ?",
                              (contact_id, msg_id)).rowcount == 1

    @_layout_guard
    def send_queue_delete_expired(self, contact_id: bytes) -> int:
        """Delete all EXPIRED rows of the contact (leaving the terminal by an explicit action,
        outbox.SendQueue.restart_with_new_nonce). The row_mac of the rows is checked before the deletion; one
        transaction. Returns the number of deleted rows."""
        contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
        with self._sq_tx() as db:
            rows = self._sq_contact_rows(db, contact_id, SQ_EXPIRED)
            n = 0
            for msg_id, _s, _c, ver in rows:
                n += db.execute("DELETE FROM send_queue WHERE contact_id = ? AND msg_id = ?"
                                " AND status = ? AND ver = ?",
                                (contact_id, msg_id, SQ_EXPIRED, ver)).rowcount
            if n != len(rows):
                raise RowMacError("send queue rows not deleted", table=TABLE_SEND_QUEUE)
            return n

    # -------------------------------------------------------- address book
    # The table contacts (the address book). A row ik: onion_index,
    # onion_address and display_name (blobs of ChaCha20-Poly1305,; decryption — only in
    # memory, in address_book_get/list/get_by_onion), added_at_ms, ver, row_mac (contacts_row_mac
    # over the ciphertexts and the index). The row_mac is checked: on
    # opening — for all rows after the MAC of the state; a row with a wrong row_mac is discarded
    # (an event STORE_INTEGRITY_FAILED per row, the file is not changed); on reading and before a write — for the affected rows. The MAC of the state of the table
    # (meta.contacts_state_mac) is checked on opening, on reading (address_book_get,
    # address_book_list; except when contacts has already changed in the current transaction()) and before
    # each write (_ct_tx); it is recomputed in the same transaction as the write (inside
    # transaction() — once before COMMIT, the flag _ct_dirty). No meta row — RowMacError.
    # A refusal — RowMacError(table=TABLE_CONTACTS). The exception texts are constant: they contain neither the IK,
    # nor the onion address, nor the name. address_book_list and address_book_has do not return a row with a wrong
    # row_mac and write STORE_INTEGRITY_FAILED (only the code); address_book_get_by_onion
    # writes the same event and raises RowMacError (not None); the other methods do not write to the log
    # (the event of a refusal of the opening — the common STORE_INTEGRITY_FAILED in open). The introduction (has_contact) is not affected by the table;
    # address_book_remove does not touch prekeys and epoch_keys. onion_address is UNIQUE:
    # a second contact with the same onion address — KeyExistsError; the row of the first one does not change.
    # The methods are address_book_*; list_contacts() is something else: the IKs from prekeys.
    # Residual risk: a rollback of the table together with the meta row without the KEK is not detected (as for prekeys).

    @staticmethod
    def _ct_table_exists(conn: sqlite3.Connection) -> bool:
        try:
            row = conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table'"
                               " AND name = 'contacts'").fetchone()
        except sqlite3.DatabaseError as e:
            raise CorruptedStoreError("database schema cannot be read") from e
        return row is not None

    @staticmethod
    def _ct_format(conn: sqlite3.Connection) -> int | None:
        """The version of the table contacts by its layout: onion_index is present —
        CONTACTS_FORMAT (2); onion_address without onion_index — 1 (fields in plaintext); otherwise 0
        (an unknown layout). No table — None."""
        if not KeyStore._ct_table_exists(conn):
            return None
        try:
            cols = {r[1] for r in conn.execute('PRAGMA table_info("contacts")')}
        except sqlite3.DatabaseError as e:
            raise CorruptedStoreError("database schema cannot be read") from e
        if "onion_index" in cols:
            return CONTACTS_FORMAT
        if "onion_address" in cols:
            return 1
        return 0

    @staticmethod
    def _ct_row_ok(status_mac_key, ik, onion_index, onion_ct, name_ct, added, ver, mac) -> bool:
        """The form of the fields of a row of contacts (the encrypted fields — by the length of the blobs) and its row_mac.
        Without decryption: the row_mac covers the ciphertexts and the blind index."""
        if (not isinstance(ik, bytes) or len(ik) != CONTACT_ID_LEN
                or not _contact_blobs_shape_ok(onion_index, onion_ct, name_ct)
                or not _sql_int(added, 0)
                or not _sql_int(ver, 1)
                or not isinstance(mac, bytes) or len(mac) != MAC_LEN):
            return False
        return hmac.compare_digest(
            mac, contacts_row_mac(status_mac_key, ik, onion_index, onion_ct, name_ct,
                                  added, ver))

    def _ct_decrypt(self, ik: bytes, onion_ct: bytes, name_ct: bytes) -> tuple[str, str]:
        """(onion_address, display_name) of a row with an already checked row_mac — decryption in
        memory (contacts_field_decrypt, the buffers are erased). A failure of the tag or the form of the
        decrypted value — RowMacError(table="contacts")."""
        onion = contacts_field_decrypt(self._ct_field_key, ik, CT_FIELD_ONION, onion_ct)
        name = contacts_field_decrypt(self._ct_field_key, ik, CT_FIELD_NAME, name_ct)
        if not _contact_onion_shape_ok(onion) or not _contact_name_shape_ok(name):
            raise RowMacError("address book field: invalid form", table=TABLE_CONTACTS)
        return onion, name

    @staticmethod
    def _ct_verify_rows(conn: sqlite3.Connection, status_mac_key) -> None:
        """Opening: first contacts_state_mac over all rows
        as they are in the file (a substitution, deletion or insertion of a row without the KEK; no meta row —
        RowMacError, the opening is refused). Then the row_mac of each row without an early exit:
        a row with a mismatched MAC or a wrong form is discarded — the opening is not refused,
        and for each such row there is one event STORE_INTEGRITY_FAILED (WARNING, only the code).
        The file is not changed: the row stays in place, and address_book_list and address_book_has
        skip it when reading. No table — there are no rows (the absence of the table is refused by
        _protocol_a_verify_layout: CorruptedStoreError).
        a table of a version other than CONTACTS_FORMAT (version 1 — fields in plaintext) —
        CorruptedStoreError before the rows are read."""
        if KeyStore._ct_format(conn) not in (None, CONTACTS_FORMAT):
            raise CorruptedStoreError("address book: unsupported table format version")
        KeyStore._ct_verify_state(conn, status_mac_key)
        rows = []
        if KeyStore._ct_table_exists(conn):
            try:
                rows = conn.execute(
                    "SELECT ik, onion_index, onion_address, display_name, added_at_ms, ver,"
                    " row_mac FROM contacts ORDER BY ik").fetchall()
            except sqlite3.DatabaseError as e:
                raise CorruptedStoreError("address book table cannot be read") from e
        for r in rows:
            if not KeyStore._ct_row_ok(status_mac_key, *r):
                _log.warning(STORE_INTEGRITY_FAILED)

    @staticmethod
    def _ct_current_state_mac(conn: sqlite3.Connection, status_mac_key) -> bytes:
        """contacts_state_mac over the row_mac of the rows, as they are in the file, in ascending order of ik
        (no table — it is empty)."""
        rows = []
        if KeyStore._ct_table_exists(conn):
            try:
                rows = conn.execute("SELECT row_mac FROM contacts ORDER BY ik").fetchall()
            except sqlite3.DatabaseError as e:
                raise CorruptedStoreError("address book table cannot be read") from e
        try:
            return contacts_state_mac(status_mac_key, [r[0] for r in rows])
        except ValueError:
            raise RowMacError("address book row_mac: invalid form",
                              table=TABLE_CONTACTS) from None

    @staticmethod
    def _ct_verify_state(conn: sqlite3.Connection, status_mac_key) -> None:
        """Check contacts_state_mac against meta: a rollback, deletion or insertion of a row without the KEK —
        RowMacError. No meta row or an empty value — also RowMacError (as send_queue,). The row_mac
        values themselves are not recomputed here."""
        try:
            row = conn.execute("SELECT value FROM meta WHERE name = ?",
                               (META_CONTACTS_STATE_MAC,)).fetchone()
        except sqlite3.DatabaseError as e:
            raise CorruptedStoreError("metadata cannot be read") from e
        if row is None:
            raise RowMacError("state MAC of the address book is missing", table=TABLE_CONTACTS)
        stored = row[0]
        current = KeyStore._ct_current_state_mac(conn, status_mac_key)
        if (not isinstance(stored, bytes) or len(stored) != MAC_LEN
                or not hmac.compare_digest(stored, current)):
            raise RowMacError("state MAC of the address book does not match", table=TABLE_CONTACTS)

    @_layout_guard
    def _ct_write_state(self, db: sqlite3.Connection) -> None:
        """Recompute contacts_state_mac over the row_mac of the rows in the file and write it to meta (the same
        transaction as the write to contacts)."""
        cur = db.execute(
            "UPDATE meta SET value = ? WHERE name = ?",
            (self._ct_current_state_mac(db, self._status_mac_key), META_CONTACTS_STATE_MAC))
        if cur.rowcount != 1:
            raise RowMacError("state MAC of the address book is missing", table=TABLE_CONTACTS)

    def _ct_state_pending(self) -> bool:
        """contacts has already changed in the current transaction(): the state was checked before the first
        write, the MAC in meta is outdated until the recomputation before COMMIT (as _sq_state_pending)."""
        return self._in_tx and self._ct_dirty

    @contextlib.contextmanager
    def _ct_tx(self):
        """The check and the write of contacts together with the MAC of the state of the table — like _sq_tx. Before the
        write the state in the file is compared with contacts_state_mac. Inside transaction() the comparison
        is done before the first write, the recomputation — once before COMMIT. Outside transaction() the write and the
        recomputation go in one transaction: its own (BEGIN IMMEDIATE) or one already open on the connection."""
        db = self._db()
        if self._in_tx:
            if not self._ct_dirty:
                self._ct_verify_state(db, self._status_mac_key)
                self._ct_dirty = True
            yield db
            return
        own = not db.in_transaction
        if own:
            db.execute("BEGIN IMMEDIATE")
        try:
            self._ct_verify_state(db, self._status_mac_key)
            yield db
            self._ct_write_state(db)
        except BaseException:
            if own:
                db.execute("ROLLBACK")
            raise
        else:
            if own:
                db.execute("COMMIT")

    @_layout_guard
    def _ct_row_checked(self, db, ik: bytes) -> tuple[bytes, bytes, bytes, int, int]:
        """(onion_index, onion_ct, name_ct, added_at_ms, ver) with the check of row_mac — the blobs as they are
        in the file, without decryption. No row — KeyNotFoundError; a MAC or the form does not match —
        RowMacError."""
        row = db.execute(
            "SELECT onion_index, onion_address, display_name, added_at_ms, ver, row_mac"
            " FROM contacts WHERE ik = ?", (ik,)).fetchone()
        if row is None:
            raise KeyNotFoundError("address book contact not found")
        index, onion_ct, name_ct, added, ver, mac = row
        if not self._ct_row_ok(self._status_mac_key, ik, index, onion_ct, name_ct, added, ver,
                               mac):
            raise RowMacError("address book row MAC does not match", table=TABLE_CONTACTS)
        return index, onion_ct, name_ct, added, ver

    @_layout_guard
    def address_book_add(self, ik: bytes, onion_address: str, display_name: str,
                         added_at_ms: int) -> None:
        """Add a contact to the address book, ver = 1. onion_address — the canonical record of
        onion v3 (a check of the form, the version and the checksum; ValueError); display_name — NFC,
        1..64 characters without control characters (ValueError); added_at_ms — ms, >= 0. A repeated ik —
        KeyExistsError; an onion_address already written for another contact (UNIQUE,) —
        also KeyExistsError, with another constant text. On a refusal the transaction is rolled back,
        the existing row does not change. prekeys and epoch_keys are not touched."""
        ik = _check_bytes(ik, CONTACT_ID_LEN, "IK")
        onion_address = _check_contact_onion(onion_address)
        display_name = _check_contact_name(display_name)
        if not _sql_int(added_at_ms, 0):
            raise ValueError("added_at_ms: an integer 0..2^63-1")
        # the blind index and the ciphertexts; the plaintext does not get into the file
        index = _contacts_blind_index_canonical(self._ct_blind_key, onion_address)
        onion_ct = contacts_field_encrypt(self._ct_field_key, ik, CT_FIELD_ONION, onion_address)
        name_ct = contacts_field_encrypt(self._ct_field_key, ik, CT_FIELD_NAME, display_name)
        mac = contacts_row_mac(self._status_mac_key, ik, index, onion_ct, name_ct,
                               added_at_ms, 1)
        with self._ct_tx() as db:
            try:
                db.execute(
                    "INSERT INTO contacts (ik, onion_index, onion_address, display_name,"
                    " added_at_ms, ver, row_mac) VALUES (?, ?, ?, ?, ?, 1, ?)",
                    (ik, index, onion_ct, name_ct, added_at_ms, mac))
            except sqlite3.IntegrityError as e:
                # the CHECK constraints were checked above; the PK (ik) and UNIQUE (onion_index —
                # the blind index of onion_address,) remain;
                # which one fired — by the presence of the row ik, not by the text of the SQLite error.
                if db.execute("SELECT 1 FROM contacts WHERE ik = ?", (ik,)).fetchone():
                    raise KeyExistsError("address book contact is already written") from e
                raise KeyExistsError(
                    "onion address is already written in the address book for another contact") from e

    @_layout_guard
    def address_book_get(self, ik: bytes) -> tuple[str, str, int]:
        """(onion_address, display_name, added_at_ms). First the row_mac of the row, then the MAC of the state of the table
        (not checked if contacts has already changed in the current transaction()): a mismatch — RowMacError. No row —
        KeyNotFoundError after the check of the MAC of the state (deletion of a row without the KEK — RowMacError)."""
        ik = _check_bytes(ik, CONTACT_ID_LEN, "IK")
        db = self._db()
        try:
            _index, onion_ct, name_ct, added, _ver = self._ct_row_checked(db, ik)
        except KeyNotFoundError:
            if not self._ct_state_pending():
                self._ct_verify_state(db, self._status_mac_key)
            raise
        if not self._ct_state_pending():
            self._ct_verify_state(db, self._status_mac_key)
        onion, name = self._ct_decrypt(ik, onion_ct, name_ct)
        return onion, name, added

    @_layout_guard
    def address_book_list(self) -> list:
        """[(ik, onion_address, display_name, added_at_ms)] in ascending order of ik. The row_mac of each
        row is checked separately: a row with a mismatched MAC or a wrong form is discarded, and for each such row
        an event STORE_INTEGRITY_FAILED is written to the log (WARNING, only the code).
        Then the MAC of the state of the table (not checked if contacts has already changed in the current
        transaction()): a mismatch — RowMacError."""
        db = self._db()
        rows = db.execute(
            "SELECT ik, onion_index, onion_address, display_name, added_at_ms, ver, row_mac"
            " FROM contacts ORDER BY ik").fetchall()
        good = []
        for ik, index, onion_ct, name_ct, added, ver, mac in rows:
            if not self._ct_row_ok(self._status_mac_key, ik, index, onion_ct, name_ct, added,
                                   ver, mac):
                _log.warning(STORE_INTEGRITY_FAILED)
            else:
                good.append((ik, onion_ct, name_ct, added))
        if not self._ct_state_pending():
            self._ct_verify_state(db, self._status_mac_key)
        out = []
        for ik, onion_ct, name_ct, added in good:   # decryption — after the check of the state
            try:
                onion, name = self._ct_decrypt(ik, onion_ct, name_ct)
            except RowMacError:
                _log.warning(STORE_INTEGRITY_FAILED)   # like a row with a wrong row_mac
                continue
            out.append((ik, onion, name, added))
        return out

    @_layout_guard
    def address_book_has(self, ik: bytes) -> bool:
        """Whether the address book has a contact with such an IK and a valid row_mac. One row is read;
        no row — False; the row_mac does not match or the form of the fields is wrong — False and the event
        STORE_INTEGRITY_FAILED to the log (WARNING, only the code). The MAC of the state of the table is not
        checked here. Read only, without a transaction of its own. ik — exactly CONTACT_ID_LEN (32) bytes,
        otherwise ValueError."""
        ik = _check_bytes(ik, CONTACT_ID_LEN, "IK")
        db = self._db()
        row = db.execute(
            "SELECT ik, onion_index, onion_address, display_name, added_at_ms, ver, row_mac"
            " FROM contacts WHERE ik = ?", (ik,)).fetchone()
        if row is None:
            return False
        if self._ct_row_ok(self._status_mac_key, *row):
            return True
        _log.warning(STORE_INTEGRITY_FAILED)
        return False

    @_layout_guard
    def address_book_get_by_onion(self, onion_address: str):
        """(ik, display_name, added_at_ms) of the contact with this onion_address, or None. One
        row is read (onion_address is UNIQUE, the index exists) — in the style of address_book_has. No row —
        None; the row_mac does not match or the form of the fields is wrong — the event STORE_INTEGRITY_FAILED to
        the log (WARNING, only the code) and RowMacError(table=TABLE_CONTACTS) with a constant text:
        a damaged row does NOT look like the absence of a row. The MAC of the state of the table is not
        checked here (as in address_book_has). Read only, without a transaction of its own. onion_address —
        the canonical record of onion v3, otherwise ValueError (the address does not get into the text)."""
        onion_address = _check_contact_onion(onion_address)
        index = _contacts_blind_index_canonical(self._ct_blind_key, onion_address)  #
        db = self._db()
        row = db.execute(
            "SELECT ik, onion_index, onion_address, display_name, added_at_ms, ver, row_mac"
            " FROM contacts WHERE onion_index = ?", (index,)).fetchone()
        if row is None:
            return None
        if not self._ct_row_ok(self._status_mac_key, *row):
            _log.warning(STORE_INTEGRITY_FAILED)
            raise RowMacError("address book row MAC does not match", table=TABLE_CONTACTS)
        ik, _index, onion_ct, name_ct, added, _ver, _mac = row
        try:
            onion, name = self._ct_decrypt(ik, onion_ct, name_ct)
        except RowMacError:
            _log.warning(STORE_INTEGRITY_FAILED)
            raise
        if not hmac.compare_digest(onion.encode("ascii"), onion_address.encode("ascii")):
            # the index matched, but the decrypted address does not: the row is not the one it pretends to be
            _log.warning(STORE_INTEGRITY_FAILED)
            raise RowMacError("address book row MAC does not match", table=TABLE_CONTACTS)
        return ik, name, added

    @_layout_guard
    def address_book_rename(self, ik: bytes, display_name: str) -> None:
        """Change the display name: ver + 1, a new row_mac — in one UPDATE; the MAC of the state of the
        table — in the same transaction. display_name — as in address_book_add (ValueError). No
        row — KeyNotFoundError; row_mac or the MAC of the state — RowMacError; a desynchronisation of ver —
        RowMacError."""
        ik = _check_bytes(ik, CONTACT_ID_LEN, "IK")
        display_name = _check_contact_name(display_name)
        with self._ct_tx() as db:
            index, onion_ct, _name_ct, added, ver = self._ct_row_checked(db, ik)
            if ver >= MAX_SQL_INT:
                raise StorageError("row version counter exhausted")
            # the new name is a new blob with a fresh nonce; the onion blob and the index are unchanged
            name_ct = contacts_field_encrypt(self._ct_field_key, ik, CT_FIELD_NAME, display_name)
            mac = contacts_row_mac(self._status_mac_key, ik, index, onion_ct, name_ct, added,
                                   ver + 1)
            cur = db.execute(
                "UPDATE contacts SET display_name = ?, ver = ?, row_mac = ?"
                " WHERE ik = ? AND ver = ?", (name_ct, ver + 1, mac, ik, ver))
            if cur.rowcount != 1:
                raise RowMacError("address book row not updated", table=TABLE_CONTACTS)

    @_layout_guard
    def address_book_remove(self, ik: bytes) -> bool:
        """Delete a contact from the address book. Only the row of contacts is deleted: prekeys and
        epoch_keys are not touched (the introduction remains, has_contact does not change). The row_mac of the row and the
        MAC of the state are checked before the deletion (RowMacError); the MAC of the state is recomputed in the same
        transaction. No row — False."""
        ik = _check_bytes(ik, CONTACT_ID_LEN, "IK")
        with self._ct_tx() as db:
            try:
                _index, _onion_ct, _name_ct, _added, ver = self._ct_row_checked(db, ik)
            except KeyNotFoundError:
                return False
            cur = db.execute("DELETE FROM contacts WHERE ik = ? AND ver = ?", (ik, ver))
            if cur.rowcount != 1:
                raise RowMacError("address book row not deleted", table=TABLE_CONTACTS)
            return True

    # -------------------------------------------------------- chat
    # The table messages: a row per message. contact_ik, msg_id, direction, status, ts_ms —
    # open; body — the ciphertext under K_body (_msg_body_key, erased in close()); row_mac —
    # messages_row_mac (STATUS_MAC_KEY) over all fields, including body. There is no MAC of the state of the table:
    # the deletion or rollback of a whole row (an old row with a valid row_mac) is not detected —
    # a residual risk, described in the report of. Each read is filtered by contact_ik:
    # a row of another contact is not visible. The exception texts are constant: they contain neither the IK, nor the msg_id, nor the text;
    # the log gets only the code STORE_INTEGRITY_FAILED.

    @staticmethod
    def _msg_format(conn: sqlite3.Connection) -> int | None:
        """The version of the table messages by its layout (meta is not used): all the columns of
        MESSAGES_COLUMNS — MESSAGES_FORMAT (1); a table with another layout — 0; no table (a database
        before) — None."""
        try:
            row = conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table'"
                               " AND name = 'messages'").fetchone()
            if row is None:
                return None
            cols = {r[1] for r in conn.execute('PRAGMA table_info("messages")')}
        except sqlite3.DatabaseError as e:
            raise CorruptedStoreError("database schema cannot be read") from e
        return MESSAGES_FORMAT if MESSAGES_COLUMNS <= cols else 0

    @staticmethod
    def _msg_verify_format(conn: sqlite3.Connection) -> None:
        """Opening: the table messages of the version MESSAGES_FORMAT, otherwise (no table — a database before
; another layout) CorruptedStoreError with a constant text. It does not migrate."""
        if KeyStore._msg_format(conn) != MESSAGES_FORMAT:
            raise CorruptedStoreError("conversation: unsupported table format version")

    @staticmethod
    def _msg_row_ok(status_mac_key, contact_ik, msg_id, direction, status, ts_ms, body,
                    mac) -> bool:
        """The form of the fields of a row of messages and its row_mac (without decryption of the body)."""
        if (not isinstance(contact_ik, bytes) or len(contact_ik) != CONTACT_ID_LEN
                or not isinstance(msg_id, bytes) or len(msg_id) != MSG_ID_LEN
                or direction not in MSG_DIRECTIONS
                or not isinstance(status, str) or status not in MSG_STATUSES[direction]
                or not _sql_int(ts_ms, 0)
                or not isinstance(body, bytes)
                or not MESSAGE_BODY_MIN <= len(body) <= MESSAGE_BODY_MAX
                or not isinstance(mac, bytes) or len(mac) != MAC_LEN):
            return False
        return hmac.compare_digest(
            mac, messages_row_mac(status_mac_key, contact_ik, msg_id, direction, status,
                                  ts_ms, body))

    @contextlib.contextmanager
    def _msg_tx(self):
        """Read-check-write of messages in one transaction: inside an already open one (transaction()
        or a transaction on the connection) — in it; otherwise its own BEGIN IMMEDIATE."""
        db = self._db()
        own = not db.in_transaction
        if own:
            db.execute("BEGIN IMMEDIATE")
        try:
            yield db
        except BaseException:
            if own:
                db.execute("ROLLBACK")
            raise
        else:
            if own:
                db.execute("COMMIT")

    @_layout_guard
    def messages_put(self, contact_ik: bytes, msg_id: bytes, direction: str, status: str,
                     ts_ms: int, text) -> None:
        """Write a message. contact_ik — 32 B, msg_id — 16 B; direction — "IN" | "OUT";
        status — for IN only "RECEIVED", for OUT — "SENT" | "DELIVERED"; ts_ms — ms, >= 0; text —
        str or bytes/bytearray UTF-8, 1..4096 bytes (otherwise ValueError). The caller's buffer is not
        erased (its owner erases it); the own copy of the plaintext is erased.
        A call inside transaction() (receipt, queueing) — the same transaction as the rest of the state; outside it —
        one insert (atomic by itself). A repeat of the pair (contact_ik, msg_id) — KeyExistsError, the row does not change."""
        contact_ik = _check_bytes(contact_ik, CONTACT_ID_LEN, "IK")
        msg_id = _check_bytes(msg_id, MSG_ID_LEN, "msg_id")
        direction = _check_msg_direction(direction)
        status = _check_msg_status(direction, status)
        if not _sql_int(ts_ms, 0):
            raise ValueError("ts_ms: an integer 0..2^63-1")
        body = messages_body_encrypt(self._msg_body_key, contact_ik, msg_id, direction, text)
        mac = messages_row_mac(self._status_mac_key, contact_ik, msg_id, direction, status,
                               ts_ms, body)
        db = self._db()
        try:
            db.execute(
                "INSERT INTO messages (contact_ik, msg_id, direction, status, ts_ms, body,"
                " row_mac) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (contact_ik, msg_id, direction, status, ts_ms, body, mac))
        except sqlite3.IntegrityError as e:
            raise KeyExistsError("message already written") from e

    @_layout_guard
    def messages_set_status(self, contact_ik: bytes, msg_id: bytes, status: str) -> bool:
        """Change the status of an outgoing message (OUT: "SENT" -> "DELIVERED"), new row_mac — in one UPDATE
        with the check of the previous row_mac (in one transaction with the read). No row — False; a row
        IN or a wrong status — ValueError; the row_mac does not match — the event
        STORE_INTEGRITY_FAILED and RowMacError(table="messages")."""
        contact_ik = _check_bytes(contact_ik, CONTACT_ID_LEN, "IK")
        msg_id = _check_bytes(msg_id, MSG_ID_LEN, "msg_id")
        status = _check_msg_status(MSG_DIR_OUT, status)
        with self._msg_tx() as db:
            row = db.execute(
                "SELECT direction, status, ts_ms, body, row_mac FROM messages"
                " WHERE contact_ik = ? AND msg_id = ?", (contact_ik, msg_id)).fetchone()
            if row is None:
                return False
            direction, old_status, ts_ms, body, old_mac = row
            if not self._msg_row_ok(self._status_mac_key, contact_ik, msg_id, direction,
                                    old_status, ts_ms, body, old_mac):
                _log.warning(STORE_INTEGRITY_FAILED)
                raise RowMacError("conversation row MAC does not match", table=TABLE_MESSAGES)
            if direction != MSG_DIR_OUT:
                raise ValueError("status changes only for an outgoing message")
            if old_status == status:
                return True
            mac = messages_row_mac(self._status_mac_key, contact_ik, msg_id, direction, status,
                                   ts_ms, body)
            cur = db.execute(
                "UPDATE messages SET status = ?, row_mac = ? WHERE contact_ik = ? AND msg_id = ?"
                " AND row_mac = ?", (status, mac, contact_ik, msg_id, old_mac))
            if cur.rowcount != 1:
                raise RowMacError("conversation row not updated", table=TABLE_MESSAGES)
            return True

    @_layout_guard
    def messages_list(self, contact_ik: bytes, limit: int, before_ts: int | None = None) -> list:
        """[(msg_id, direction, status, ts_ms)] of the contact contact_ik — without the text, from new to
        old (ts_ms descending, on equality — msg_id descending); no more than limit rows
        (an integer 1..100, otherwise ValueError); before_ts — only rows with ts_ms < before_ts (None —
        no bound; otherwise an integer >= 0). The rows of other contacts are not read (the filter by
        contact_ik in the query). A row with a wrong row_mac or form (any byte changed, including body) is not
        returned: the event STORE_INTEGRITY_FAILED (only the code)."""
        contact_ik = _check_bytes(contact_ik, CONTACT_ID_LEN, "IK")
        if type(limit) is not int or not 1 <= limit <= MESSAGES_LIST_MAX:
            raise ValueError("limit: an integer 1..100")
        if before_ts is not None and not _sql_int(before_ts, 0):
            raise ValueError("before_ts: an integer 0..2^63-1 or None")
        db = self._db()
        sql = ("SELECT msg_id, direction, status, ts_ms, body, row_mac FROM messages"
               " WHERE contact_ik = ?")
        args = [contact_ik]
        if before_ts is not None:
            sql += " AND ts_ms < ?"
            args.append(before_ts)
        sql += " ORDER BY ts_ms DESC, msg_id DESC LIMIT ?"
        args.append(limit)
        out = []
        for msg_id, direction, status, ts_ms, body, mac in db.execute(sql, args).fetchall():
            if not self._msg_row_ok(self._status_mac_key, contact_ik, msg_id, direction, status,
                                    ts_ms, body, mac):
                _log.warning(STORE_INTEGRITY_FAILED)
                continue
            out.append((msg_id, direction, status, ts_ms))
        return out

    @_layout_guard
    def messages_get(self, contact_ik: bytes, msg_id: bytes) -> bytearray:
        """The text of the message (UTF-8) in a bytearray — the caller erases it after handing it over. The row
        is looked up by the pair (contact_ik, msg_id): a message of another contact is not visible (KeyNotFoundError,
        as an absence). The row_mac or the form does not match, the tag of body or the UTF-8 does not match —
        the event STORE_INTEGRITY_FAILED and RowMacError(table="messages"); the text is not returned."""
        contact_ik = _check_bytes(contact_ik, CONTACT_ID_LEN, "IK")
        msg_id = _check_bytes(msg_id, MSG_ID_LEN, "msg_id")
        db = self._db()
        row = db.execute(
            "SELECT direction, status, ts_ms, body, row_mac FROM messages"
            " WHERE contact_ik = ? AND msg_id = ?", (contact_ik, msg_id)).fetchone()
        if row is None:
            raise KeyNotFoundError("message not found")
        direction, status, ts_ms, body, mac = row
        if not self._msg_row_ok(self._status_mac_key, contact_ik, msg_id, direction, status,
                                ts_ms, body, mac):
            _log.warning(STORE_INTEGRITY_FAILED)
            raise RowMacError("conversation row MAC does not match", table=TABLE_MESSAGES)
        try:
            return messages_body_decrypt(self._msg_body_key, contact_ik, msg_id, direction, body)
        except RowMacError:
            _log.warning(STORE_INTEGRITY_FAILED)
            raise

    # -------------------------------------------------------- pre-keys

    @_layout_guard
    def put_prekey(self, contact_id: bytes, key_id: bytes, private_key: bytes,
                   status: str = STATUS_ACTIVE) -> None:
        """Encrypt and write a pre-key. A repeat (contact, Key_ID) — KeyExistsError."""
        db = self._db()
        contact_id, key_id = self._ids(contact_id, key_id)
        private_key = _check_key(private_key, PREKEY_LEN, "prekey")   # without a copy
        _check_status(status)
        if status == STATUS_DEPRECATED:
            # 11.6: DEPRECATED without the mark deprecated_at_ms is not created; the transition — set_status(..., now_ms=)
            raise ValueError("put_prekey: DEPRECATED is not created without deprecated_at_ms; "
                             "use set_status(..., now_ms=...)")
        if status == STATUS_USED:
            # item 48 (12.1): USED — only through mark_prekey_used with the mark used_at_ms
            raise ValueError("put_prekey: USED is not created; the transition is mark_prekey_used")
        nonce = os.urandom(NONCE_LEN)
        ciphertext = ChaCha20Poly1305(
            derive_wrapper(self._kek, contact_id, key_id)).encrypt(
                nonce, private_key, _aad(key_id))
        mac = row_mac(self._status_mac_key, contact_id, key_id, status, None, 1)
        with self._prekeys_write():
            try:
                db.execute(
                    "INSERT INTO prekeys (contact_id, key_id, nonce, ciphertext, status,"
                    " row_mac, deprecated_at_ms, ver) VALUES (?, ?, ?, ?, ?, ?, NULL, 1)",
                    (contact_id, key_id, nonce, ciphertext, status, mac))
            except sqlite3.IntegrityError as e:
                raise KeyExistsError("pair (contact, Key_ID) is already written") from e

    @_layout_guard
    def get_prekey(self, contact_id: bytes, key_id: bytes) -> bytes:
        """Decrypt a pre-key.

        A modified blob, or a blob from the row of another contact or of another
        Key_ID — cryptography.exceptions.InvalidTag.
"""
        db = self._db()
        contact_id, key_id = self._ids(contact_id, key_id)
        row = db.execute(
            "SELECT nonce, ciphertext FROM prekeys WHERE contact_id = ? AND key_id = ?",
            (contact_id, key_id)).fetchone()
        if row is None:
            raise KeyNotFoundError("pair (contact, Key_ID) not found")
        nonce, ciphertext = row
        if (not isinstance(nonce, bytes) or len(nonce) != NONCE_LEN
                or not isinstance(ciphertext, bytes)
                or len(ciphertext) != PREKEY_LEN + TAG_LEN):
            raise InvalidTag()
        return ChaCha20Poly1305(
            derive_wrapper(self._kek, contact_id, key_id)).decrypt(
                nonce, ciphertext, _aad(key_id))

    @_layout_guard
    def get_status(self, contact_id: bytes, key_id: bytes) -> str:
        """The status of the row. The row_mac is not re-checked here: it was checked on opening.
        With the check of row_mac and the MAC of the state of the table — get_prekey_meta."""
        contact_id, key_id = self._ids(contact_id, key_id)
        row = self._db().execute(
            "SELECT status FROM prekeys WHERE contact_id = ? AND key_id = ?",
            (contact_id, key_id)).fetchone()
        if row is None:
            raise KeyNotFoundError("pair (contact, Key_ID) not found")
        return row[0]

    @_layout_guard
    def set_status(self, contact_id: bytes, key_id: bytes, status: str, *,
                   now_ms: int | None = None) -> None:
        """Change the status; the status, the mark, ver + 1 and row_mac are written in one UPDATE, the MAC of the
        state of the table — in the same transaction (13.7 item 4).

        The transition to DEPRECATED requires now_ms: the time mark is written in the SAME UPDATE as the status
        (atomically). For other statuses the mark does not change.
        The previous row is checked by row_mac, the table by the MAC of the state: RowMacError.

        Item 48 (12.1): the transition to USED — only mark_prekey_used (ValueError here); from USED
        set_status does not lead out (StorageError: the pre-key is spent, the row waits for the collection).
"""
        db = self._db()
        contact_id, key_id = self._ids(contact_id, key_id)
        _check_status(status)
        if status == STATUS_USED:
            raise ValueError("transition to USED — only through mark_prekey_used (12.1)")
        if status == STATUS_DEPRECATED and not _sql_int(now_ms, 0):
            raise ValueError("transition to DEPRECATED requires now_ms (ms, >= 0)")
        with self._prekeys_write():
            old, dep, ver = self._row_checked(db, contact_id, key_id)
            if old == STATUS_USED:
                raise StorageError("prekey USED: changing the status is not allowed (12.1)")
            if status == STATUS_DEPRECATED:
                dep = now_ms
            self._row_update(db, contact_id, key_id, status, dep, ver)

    @_layout_guard
    def get_prekey_meta(self, contact_id: bytes, key_id: bytes) -> tuple[str, int | None]:
        """(status, the mark of the transition time to DEPRECATED, or None). No row — KeyNotFoundError.

        Checks the row_mac of the row (status, mark, ver) and the MAC of the state of the table prekeys
        (13.7 item 4): a status, mark or counter changed without the KEK, and a row rolled back to its previous
        state with its previous MAC — RowMacError. If prekeys has already changed in the current transaction(),
        the state of the table was checked before the first write and is not checked again here (state_mac is
        recomputed before COMMIT).
"""
        db = self._db()
        contact_id, key_id = self._ids(contact_id, key_id)
        status, dep, _ver = self._row_checked(db, contact_id, key_id)
        if not (self._in_tx and self._state_dirty):
            self._verify_state(db, self._status_mac_key)
        return status, dep

    @_layout_guard
    def mark_prekey_used(self, contact_id: bytes, key_id: bytes, *, now_ms: int) -> bool:
        """ACTIVE or DEPRECATED → USED (12.1). True — the transition is done; False — already USED
        (the used_at_ms mark does not change). Only inside transaction(): it is called together with
        the write of the state of the epoch (receipt of msg_index = 1).
        now_ms — the moment of use (the local time of receipt, ms): it is written to used_at_ms in the same
        UPDATE as the status (item 48); the collection counts the period W + D from it (11.6). Without now_ms —
        TypeError, a wrong value — ValueError. The mark deprecated_at_ms is kept (it does not affect the period of
        USED); ver + 1; the checks are as in set_status."""
        if not _sql_int(now_ms, 0):
            raise ValueError("transition to USED requires now_ms (ms, >= 0)")
        db = self._db()
        if not db.in_transaction:
            raise StorageError("the prekey transition to USED is written only inside transaction()")
        contact_id, key_id = self._ids(contact_id, key_id)
        with self._prekeys_write():
            old, dep, ver = self._row_checked(db, contact_id, key_id)
            if old == STATUS_USED:
                return False
            self._row_update(db, contact_id, key_id, STATUS_USED, dep, ver, now_ms)
            return True

    @_layout_guard
    def delete_prekey(self, contact_id: bytes, key_id: bytes) -> None:
        """Erase the blob (section 11.6). The physical erasure is not guaranteed.
        The MAC of the state of the table is recomputed in the same transaction (13.7 item 4)."""
        db = self._db()
        contact_id, key_id = self._ids(contact_id, key_id)
        with self._prekeys_write():
            cur = db.execute(
                "DELETE FROM prekeys WHERE contact_id = ? AND key_id = ?", (contact_id, key_id))
            if cur.rowcount != 1:
                raise KeyNotFoundError("pair (contact, Key_ID) not found")

    @_layout_guard
    def collect_prekeys(self, now_ms: int) -> int:
        """The garbage collection of pre-keys (11.6). The rows DEPRECATED with
        now_ms > deprecated_at_ms + W + D and the rows USED with now_ms > used_at_ms + W + D (item 48) are erased;
        the boundary is inclusive (at equality the row remains). ACTIVE are not touched. One
        transaction(); inside — _sweep_prekeys. Returns the number of deleted rows."""
        if not _sql_int(now_ms, 0):
            raise ValueError("now_ms: an integer 0..2^63-1")
        with self.transaction():
            return self._sweep_prekeys(now_ms)

    @_layout_guard
    def _sweep_prekeys(self, now_ms: int, *, at_init: bool = False) -> int:
        """The collection pass of pre-keys without a transaction of its own (called inside transaction()).
        Before the selection the row_mac of all rows and the MAC of the state are checked (RowMacError); the deletion goes
        through delete_prekey, the MAC of the state is recomputed before COMMIT. A DEPRECATED row without
        the mark deprecated_at_ms is not deleted (such a row is not created, see put_prekey).
        USED — by used_at_ms (item 48); deprecated_at_ms is not taken into account for it; a USED without
        used_at_ms is not deleted: _verify_rows gives RowMacError before the selection, the pass is rolled back."""
        db = self._db()
        self._verify_rows(db, self._status_mac_key)
        rows = db.execute(
            "SELECT contact_id, key_id, status, deprecated_at_ms, used_at_ms FROM prekeys"
            " WHERE status IN (?, ?) ORDER BY contact_id, key_id",
            (STATUS_DEPRECATED, STATUS_USED)).fetchall()
        expired = []
        floors = {}
        # (c): at_init the table time_floor is guaranteed — it is created by create()
        # (PROTOCOL_A_SCHEMA,), and open() checks _protocol_a_verify_layout before
        # collect_all; a check of sqlite_master is not needed here.
        for contact_id, key_id, status, dep, used in rows:
            if status == STATUS_USED:
                if used is None:              # will not reach: it is excluded by _verify_rows
                    raise RowMacError("USED without used_at_ms", table=TABLE_PREKEYS)
                mark = used
            else:
                mark = dep
            now_eff = now_ms                  # outside init — the system time, without the floor
            if at_init:
                # 35e, 88 (11.6): the period of USED and DEPRECATED at init — now = max(system time,
                # the floor of the contact), so that a rollback of the clock does not extend the life of a row. The floor — time_floor
                # of this contact; the count is from the mark (used_at_ms for USED, deprecated_at_ms for
                # DEPRECATED).
                if contact_id not in floors:
                    fl = db.execute("SELECT max_observed_ms FROM time_floor WHERE contact_id = ?",
                                    (contact_id,)).fetchone()
                    # there is no floor row — 0 (as for time_floor without a record, 11.1). Reachable if
                    # a pre-key exists but no packets from the contact were received (a direct insert, tests);
                    # at the issue of a bundle, bob_reserve first calls advance (the row appears).
                    floors[contact_id] = fl[0] if fl is not None else 0
                now_eff = max(now_ms, floors[contact_id])
            if mark is not None and now_eff > mark + KEY_RETENTION_MS:
                expired.append((contact_id, key_id))
        for contact_id, key_id in expired:
            self.delete_prekey(contact_id, key_id)
        return len(expired)

    @_layout_guard
    def collect_epoch_keys(self, now_ms: int) -> int:
        """The garbage collection of epochs (11.6). The rows of epoch_keys with
        now_ms > max(created_at_ms, last_active_ms) + W + D are erased; the boundary is inclusive.
        One transaction(); inside — _sweep_epoch_keys. Returns the number of deleted rows."""
        if not _sql_int(now_ms, 0):
            raise ValueError("now_ms: an integer 0..2^63-1")
        with self.transaction():
            return self._sweep_epoch_keys(now_ms)

    @_layout_guard
    def _sweep_epoch_keys(self, now_ms: int) -> int:
        """The collection pass of epochs without a transaction of its own. Before the selection the row_mac of each row
        is checked without the AEAD, then the MAC of the state of the table (17.3; RowMacError). The deletion goes
        through _epoch_write: the MAC of the state is recomputed in the same transaction. No table
        epoch_keys — 0."""
        db = self._db()
        if not self._epoch_table_exists(db):
            return 0
        rows = self._epoch_verify_rows(db, self._status_mac_key,
                                       check_state=not self._epoch_state_pending())
        expired = [(contact_id, epoch_id)
                   for contact_id, epoch_id, _last, active, created, *_rest in rows
                   if now_ms > max(created, active) + KEY_RETENTION_MS]
        if not expired:
            return 0
        with self._epoch_write():             # 17.3: state_mac — in the same transaction
            for contact_id, epoch_id in expired:
                cur = db.execute("DELETE FROM epoch_keys WHERE contact_id = ? AND epoch_id = ?",
                                 (contact_id, epoch_id))
                if cur.rowcount != 1:
                    # Item 64 (a): the row checked above has vanished — an integrity violation
                    raise RowMacError("epoch row not deleted", table=TABLE_EPOCH_KEYS)
        return len(expired)

    @_layout_guard
    def collect_all(self, now_ms: int, *, at_init: bool = False) -> dict:
        """One collection pass (11.6) in one transaction(): pre-keys, epochs, Alice's pool.
        A failure at any step rolls back the whole pass. If the transaction is already open, the pass
        runs inside it, without a nested transaction. It is called when KeyStore is opened with
        now_ms; inside the transaction of the receipt of RES_BUNDLE, before the write of the new bundle
        (protocol_a, 11.6); after the commit of the pool refill through ACK_BUNDLE (protocol_a, in its own transaction).
        Returns the number of deleted rows by table."""
        if not _sql_int(now_ms, 0):
            raise ValueError("now_ms: an integer 0..2^63-1")

        def sweep():
            return {"prekeys": self._sweep_prekeys(now_ms, at_init=at_init),
                    "epoch_keys": self._sweep_epoch_keys(now_ms),
                    "alice_pool": self._sweep_alice_pool(now_ms)}

        if self._in_tx:
            return sweep()
        with self.transaction():
            return sweep()

    @_layout_guard
    def list_key_ids(self, contact_id: bytes, status: str | None = None) -> list[bytes]:
        """The Key_IDs of one contact in ascending order; status — an optional filter."""
        db = self._db()
        contact_id = _check_bytes(contact_id, CONTACT_ID_LEN, "contact")
        if status is None:
            rows = db.execute(
                "SELECT key_id FROM prekeys WHERE contact_id = ? ORDER BY key_id",
                (contact_id,))
        else:
            _check_status(status)
            rows = db.execute(
                "SELECT key_id FROM prekeys WHERE contact_id = ? AND status = ?"
                " ORDER BY key_id", (contact_id, status))
        return [r[0] for r in rows.fetchall()]

    @_layout_guard
    def list_contacts(self) -> list[bytes]:
        """The contacts that have at least one pre-key, in ascending order."""
        rows = self._db().execute(
            "SELECT DISTINCT contact_id FROM prekeys ORDER BY contact_id")
        return [r[0] for r in rows.fetchall()]
