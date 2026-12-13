# Key domains and KDF labels

This document maps every key-derivation label, MAC prefix, AEAD associated-data prefix and
signature domain used by the v2 cryptographic code (`crypto\v2`). It is derived from reading the
code; references are `file:line` relative to `crypto\v2`. It also records how the key store file
`keys.sqlite` is restricted on Windows.

Primitives: HKDF-SHA256 is implemented in `derive.py:52-72` (`hkdf_extract`, `hkdf_expand`,
`hkdf_sha256`); an empty salt is replaced by 32 zero bytes (`derive.py:53-54`, RFC 5869).
MACs are HMAC-SHA256; AEAD is ChaCha20-Poly1305; signatures are Ed25519.

## Summary

| Group | Labels | Root secret |
|---|---|---|
| Identity and onion keys (mnemonic) | 3 project + 2 external | BIP-39 master seed |
| Key store subkeys (HKDF from KEK) | 14 | KEK = Argon2id(store password, store salt) |
| Key store MAC prefixes | 16 | STATUS_MAC_KEY, META_MAC_KEY, INTEGRITY_MAC_KEY, K_blind |
| Key store AEAD associated data | 3 | (AAD, no key) |
| Contacts export file | 4 | file KEK = Argon2id(file password, file salt) |
| Message epochs (HPKE + chain) | 5 | HPKE shared secret |
| HPKE (RFC 9180) internal labels | 12 external | X25519 DH |
| Wire signatures | 1 domain + 11 type bytes | Identity Key (Ed25519) |
| Contact card checksum | 1 | none (public hash) |
| Safety number | 1 | none (public IKs) |

Totals: 48 project-defined labels and 14 labels fixed by external standards
(12 HPKE, BIP-39 `"mnemonic"`, Tor `".onion checksum"`).

## 1. Identity and onion keys — `derive.py`

| Label | Where | Use | Output | Owner |
|---|---|---|---|---|
| `"mnemonic" + passphrase` (BIP-39 salt) | `derive.py:242-244` `mnemonic_to_master_seed` | PBKDF2-HMAC-SHA512, 2048 iterations | master seed, 64 B | node |
| `b"myrtana-v2-mnemonic-root"` | `derive.py:31`, used `derive.py:163` `derive_seeds` | HKDF-Extract salt, IKM = master seed | PRK | node |
| `b"myrtana-v2-identity-key-v1"` | `derive.py:32`, used `derive.py:164` | HKDF-Expand info | `ik_seed`, 32 B (Ed25519 seed of the Identity Key) | node |
| `b"myrtana-v2-tor-onion-v3-v1"` | `derive.py:33`, used `derive.py:164` | HKDF-Expand info | `onion_seed`, 32 B (Tor v3 service key) | node |
| `b".onion checksum"` (Tor spec) | `derive.py:36`, used `derive.py:78` | SHA3-256 prefix | address checksum, 2 B | public |

The Identity Key and the onion key come from the same PRK with distinct `info` values, so they
are independent. Neither key is converted to X25519 anywhere (no birational map in the code).

## 2. Key store subkeys — `storage.py`

All are derived from the store KEK (`storage.py:766-773`, Argon2id, 32 B). Each group uses its own
HKDF-Extract salt, so the PRKs are independent.

| Extract salt | Expand info | Where | Output (32 B) | Protects |
|---|---|---|---|---|
| `b"myrtana-v2-keystore-wrap-v1"` (`:287`) | `contact (32) ‖ Key_ID (4)` = 36 B | `:810` `derive_wrapper` | prekey wrapper | private prekey blobs (`prekeys`) |
| same | `b"epoch-wrap\x00"` (11, `:290`) `‖ contact (32) ‖ epoch_id (16)` = 59 B | `:877` `epoch_wrapper` | epoch wrapper | chain key blobs (`epoch_keys`) |
| same | `b"queue-wrap\x00"` (11, `:291`) `‖ contact (32) ‖ msg_id (16)` = 59 B | `:1043` `derive_send_queue_wrapper` | queue wrapper | queued plaintext (`send_queue`) |
| `b"myrtana-v2-keystore-mac-v1"` (`:272`) | `b"status-mac-v1"` (`:273`) | `:790-791` `derive_mac_keys` | STATUS_MAC_KEY | row and state MACs of six tables |
| same | `b"meta-mac-v1"` (`:274`) | `:792` | META_MAC_KEY | `meta_mac` (password check, Argon2 parameters) |
| same | `b"integrity-mac-v2"` (`:344`) | `:936` `derive_integrity_mac_key` | INTEGRITY_MAC_KEY | integrity layer format 2 (`pending_hard_reset`) |
| `b"myrtana-v2-contacts-v1"` (`:300`) | `b"contacts-field"` (`:301`) | `:1134-1135` `derive_contacts_keys` | K_field | AEAD of contact onion address and name |
| same | `b"contacts-blind-onion"` (`:302`) | `:1136` | K_blind | blind index of the onion address |
| `b"myrtana-v2-messages-v1"` (`:314`) | `b"messages-body"` (`:315`) | `:1254` `derive_messages_key` | K_body | AEAD of chat message text |
| `b"myrtana-v2-node-seed-wrap-v1"` (`:359`) | `b"node-seeds"` (`:360`) | `:1372` `seed_wrapper` | K_seed | `ik_seed ‖ onion_seed` blob in `meta` |

Owner of every key in this group: the local node (the holder of the store password). None of these
keys is sent on the network.

Under `LABEL_WRAP` the three `info` layouts are injective across types: the epoch and queue `info`
differ in their first 11 bytes (the type tags have equal length and different content, and the
fields after them have fixed length), and the prekey `info` (36 B) differs from both (59 B) in length.
The type tags were introduced with store format 2 (`FORMAT_VERSION = 2`, `storage.py:245`).

Store format version: `meta.format_version` (1 B, covered by `meta_mac`) is 2. A store of format 1
(wrappers without type tags) is refused on opening before the KEK is derived, with
`StorageVersionError` (a subclass of `CorruptedStoreError`, `:617`) and the exact text
`storage version changed, create a new node` (`STORAGE_VERSION_CHANGED`, `:252`; check at `:1620`).
There is no migration. Any other unknown version keeps the text `metadata: unknown format version`.
The version byte inside the blob AADs below is a separate constant, `BLOB_AAD_VERSION = 1` (`:253`),
so the AAD bytes did not change with format 2.

Line numbers in this document outside the wrapper rows, this note and F1 were taken before task
181; in `storage.py` they are shifted by up to 30 lines.

## 3. Key store MAC prefixes — `storage.py`

| Prefix | Where | MAC key | Covers |
|---|---|---|---|
| `b"myrtana-v2-keystore-row"` | `:276`, `:822` `row_mac` | STATUS_MAC_KEY | prekey row |
| `b"myrtana-v2-keystore-prekeys-state"` | `:277`, `:827-841` `state_mac` | STATUS_MAC_KEY | prekeys table state |
| `b"myrtana-v2-alice-pool-row"` | `:280`, `:910` | STATUS_MAC_KEY | Alice pool row |
| `b"myrtana-v2-alice-pool-state"` | `:281`, `:918` | STATUS_MAC_KEY | Alice pool state |
| `b"myrtana-v2-epoch-row"` | `:283`, `:875` | STATUS_MAC_KEY | epoch row |
| `b"myrtana-v2-epoch-state"` | `:284`, `:884` | STATUS_MAC_KEY | epoch table state |
| `b"myrtana-v2-send-queue-row"` | `:287`, `:1059` | STATUS_MAC_KEY | send queue row |
| `b"myrtana-v2-send-queue-state"` | `:288`, `:1069` | STATUS_MAC_KEY | send queue state |
| `b"myrtana-v2-contacts-row"` | `:290`, `:1235` | STATUS_MAC_KEY | address book row |
| `b"myrtana-v2-contacts-state"` | `:291`, `:1245` | STATUS_MAC_KEY | address book state |
| `b"myrtana-v2-messages-row"` | `:316`, `:1361` | STATUS_MAC_KEY | chat message row |
| `b"myrtana-v2-keystore-meta"` | `:339`, `:923` | META_MAC_KEY | format version, Argon2 parameters, salt |
| `b"myrtana-v2-row"` + `0x02` + len + tag | `:345`, `:958` | INTEGRITY_MAC_KEY | format-2 row |
| `b"myrtana-v2-state"` + `0x02` + len + tag | `:346`, `:970` | INTEGRITY_MAC_KEY | format-2 state |
| `b"pending_hard_reset"` (table tag) | `:347`, `:992`, `:997` | INTEGRITY_MAC_KEY | table tag inside the two prefixes above |
| `b"myrtana-v2-contacts-blind-onion"` | `:304`, `:1158` | K_blind | onion blind index |

The eleven prefixes under STATUS_MAC_KEY form a prefix-free set: no prefix is a prefix of another
(they diverge at `keystore-`/`alice-`/`epoch-`/`send-`/`contacts-`/`messages-`, then at `row`/`state`
or `row`/`prekeys-`). Inputs of different tables therefore cannot collide even though one key is
shared. The format-2 MACs use their own key and a length-prefixed table tag.

## 4. Key store AEAD associated data — `storage.py`

| AAD | Where | Key |
|---|---|---|
| `b"myrtana-v2-keystore-blob" ‖ 0x01 ‖ Key_ID (4)` | `:275`, `:1028` `_aad` | prekey wrapper |
| `b"myrtana-v2-keystore-blob" ‖ 0x01 ‖ msg_id (16)` | `:1050` `_send_queue_aad` | queue wrapper |
| `contact ‖ epoch_id ‖ BE16 ‖ BE64 ‖ BE64` (no label) | `:2655`, `:2707` | epoch wrapper |
| `b"myrtana-v2-contacts-field" ‖ field (1) ‖ ik (32)` | `:303`, `:1168` | K_field |
| `contact_ik ‖ msg_id ‖ "IN"/"OUT"` (no label) | `:1275` `messages_body_aad` | K_body |
| `b"myrtana-v2-node-seed" ‖ BE64(BLOB_AAD_VERSION = 1)` | `:361`, `:1404` `seed_aad` | K_seed |

## 5. Contacts export file — `contacts_file.py`

The file KEK is a separate Argon2id run over the export password with a random salt stored in the
file header (`contacts_file.py:120-130`).

| Label | Where | Use | Output |
|---|---|---|---|
| `b"MYRTANA-CONTACTS"` | `:82` | file magic, part of the AEAD AAD (header) | — |
| `b"myrtana-v2-contacts-file-v1"` | `:85`, `:140` | HKDF-Extract salt | PRK |
| `b"contacts-enc"` | `:86`, `:141` | HKDF-Expand info | K_enc, 32 B (AEAD of the file body) |
| `b"contacts-check"` | `:87`, `:141` | HKDF-Expand info | K_check, 32 B (HMAC of the header, password check, `:252`, `:296`) |

## 6. Message epochs — `epoch_send.py`, `protocol_a.py`, `epoch.py`

| Label | Where | Use | Output | Owner |
|---|---|---|---|---|
| `b"myrtana-v2-epoch-init" ‖ IK_S ‖ IK_R ‖ epoch_id ‖ Key_ID` | `epoch_send.py:24`, `:122` (sender); `protocol_a.py:1789` (receiver) | HPKE `info` | binds the HPKE context to both identities, the epoch and the prekey | sender and recipient |
| `b"myrtana-v2-epoch-root"` | `epoch.py:36`; `epoch_send.py:125`, `protocol_a.py:1794` | HPKE exporter context | epoch_root, 32 B | sender and recipient |
| `epoch_id` (16 B, random) | `epoch.py:70` `chain_init` | HKDF-Extract salt, IKM = epoch_root | CK_0, 32 B | both |
| `b"myrtana-v2-msg-key" ‖ BE16(i)` | `epoch.py:37`, `:82` `message_key` | HKDF-Expand from CK_{i-1} | MK_i, 32 B | both |
| `b"myrtana-v2-msg-chain-next" ‖ BE16(i)` | `epoch.py:38`, `:76` `chain_next` | HKDF-Expand from CK_{i-1} | CK_i, 32 B | both |
| `b"myrtana-v2-msg-nonce"` | `epoch.py:39`, `:87` `message_nonce` | HKDF-Expand from MK_i | nonce_i, 12 B | both |

Message AEAD: `ChaCha20-Poly1305(MK_i, nonce_i, AAD = envelope header 77 B)` (`epoch.py:97`).
The sender builds `info` as `own_ik ‖ peer_ik` (`epoch_send.py:122`); the receiver as
`contact ‖ own_ik` with `Key_ID` converted to 4 bytes big-endian (`protocol_a.py:1741`, `:1789`).
Both orders are sender-then-recipient, so the two sides agree. All fields are fixed length.

## 7. HPKE internal labels — `hpke.py` (RFC 9180, fixed)

`b"HPKE-v1"` (`:27`), `KEM_SUITE_ID = b"KEM" ‖ 0x0020` (`:25`),
`SUITE_ID = b"HPKE" ‖ KEM ‖ KDF ‖ AEAD` (`:26`), `b"eae_prk"`, `b"shared_secret"` (`:60-61`),
`b"psk_id_hash"`, `b"info_hash"`, `b"secret"`, `b"exp"` (`:90-94`), `b"sec"` (`:84`),
`b"key"`, `b"base_nonce"` (`:117-118`, computed for test vectors only; the HPKE AEAD is not used).
These labels are prefixed with `HPKE-v1 ‖ suite_id` and cannot collide with project labels.

## 8. Signatures — `wire.py`

Every signed structure starts with `DOMAIN = b"MYRTANA-v2"` (`wire.py:14`) followed by the packet type byte:

| Type | Signed data | Where |
|---|---|---|
| `0x00` DATA_ENVELOPE | `DOMAIN ‖ 0x00 ‖ header ‖ payload` | `wire.py:431` |
| `0x01` REQ_BUNDLE | `DOMAIN ‖ 0x01 ‖ …` | `wire.py:137` |
| `0x02` RES_BUNDLE | `DOMAIN ‖ 0x02 ‖ …` | `wire.py:171` |
| `0x03` ACK_BUNDLE | `DOMAIN ‖ 0x03 ‖ …` | `wire.py:223` |
| `0x04` REQ_CONTACT | `DOMAIN ‖ 0x04 ‖ …` | `wire.py:266` |
| `0x05` RES_CONTACT | `DOMAIN ‖ 0x05 ‖ …` | `wire.py:295` |
| `0x10`–`0x14` errors | `DOMAIN ‖ type ‖ …` | `wire.py:335-345` |

The Identity Key signs only these structures: `epoch_send.py:102`, `:134`; `protocol_a.py:702`
(ACK); `protocol_b1b.py:188-189`, `:240-241`; `protocol_bob_contact.py:207-208`; the signer
callbacks in `core_entry.py:586-588` and `:1543-1545` receive their input from these functions.
Type bytes are distinct, so a signature for one packet type cannot be replayed as another.

## 9. Other public labels

| Label | Where | Use |
|---|---|---|
| `b"myrtana-card-v1"` | `card.py:33`, `:51` | SHA3-256 checksum (2 B) of a contact card over `onion_pubkey ‖ ik_pub` |
| `b"MyrtanaFingerprint"` | `safety_number.py:15`, `:32` | PBKDF2-HMAC-SHA512 salt of the safety number (60 B, 5200 iterations) |

`tor_control.py`, `onion_transport.py`, `local_ipc.py`, `local_ipc_win.py`, `link.py` and
`node_marker.py` contain no KDF labels: Tor control uses SAFECOOKIE authentication
(`tor_control.py:161-185`), `node_marker.py:77` uses `secrets.token_hex` for the node id, and
`node_lock.py:79`, `:111` hash names for mutex identifiers (not secret).

## Domain separation between protocols

- Mnemonic keys, store keys, contacts-file keys and message keys come from four unrelated roots
  (master seed, store KEK, file KEK, HPKE shared secret).
- Within each root, HKDF-Extract salts are distinct, and Expand `info` values under one PRK are distinct.
- Network signatures carry a common domain and a per-type byte; local MACs never use the Identity Key.
- No label string is reused for two different purposes. Similar names occur in different roles
  (for example the info `contacts-field` and the AAD prefix `myrtana-v2-contacts-field`); they feed
  different primitives and keys, so they do not interact.

## Findings

**F1. Epoch and send-queue wrappers share a PRK and an `info` layout of the same length (low). Closed (task 181).**
Before task 181, `epoch_wrapper` and `derive_send_queue_wrapper` both expanded from
`HKDF-Extract(LABEL_WRAP, KEK)` with a 48-byte `info` that had no type tag, so for the same contact an
`epoch_id` equal to a `msg_id` gave the same wrapper key (stored epochs are inbound, so their
`epoch_id` is chosen by the peer, `wire.py:414`). The effect was limited by the different AAD of the
two blob types and by random nonces.

Fix: store format 2. The `info` now starts with a type tag:

    storage.py:877   return hkdf_expand(hkdf_extract(LABEL_WRAP, kek), WRAP_INFO_EPOCH + contact_id + epoch_id, 32)
    storage.py:1043  return hkdf_expand(hkdf_extract(LABEL_WRAP, kek), WRAP_INFO_QUEUE + contact_id + msg_id, 32)

with `WRAP_INFO_EPOCH = b"epoch-wrap\x00"` and `WRAP_INFO_QUEUE = b"queue-wrap\x00"` (59-byte `info`).
The prekey wrapper (36-byte `info`) is unchanged. The AADs are unchanged. There is no migration: a
format 1 store is refused with `storage version changed, create a new node`. Tests:
`test_storage_kat.py` (`test_epoch_and_queue_wrappers_separated_by_type_tag`, new queue KAT values),
`test_storage.py` (`test_epoch_and_queue_wrappers_differ_for_equal_ids`,
`test_earlier_format_version_refused_with_exact_text`,
`test_earlier_format_version_with_valid_meta_mac_refused`, `test_current_format_version_opens`).

**F2. Epoch blob AAD carries no label (informational).**
`storage.py:2655` and `storage.py:2707` build the epoch AAD as
`contact_id + epoch_id + last + last_active + created` without a prefix, while the other store blobs
start with a label (`storage.py:1001`, `:1168`, `:1379`). The chat body AAD (`storage.py:1275`) also
has no label but uses its own key K_body. No collision follows from this. With F1 closed, the epoch
and queue blobs are separated by their keys; the AAD layout is a second, independent barrier.

**F3. The HPKE `info` label is written twice (maintenance).**

    epoch_send.py:24     INFO_LABEL = b"myrtana-v2-epoch-init"
    protocol_a.py:1789   info = b"myrtana-v2-epoch-init" + contact + self._own_ik + p.epoch_id + key_id

The values are equal today. A change to one side only would make every new epoch fail on the
receiver (`protocol_a.py:1793`, dropped as BAD_MAC) without a direct test failure tied to the label.

**F4. MK_i is used both as an AEAD key and as an HKDF PRK (informational).**
`epoch.py:87` derives the nonce from MK_i with HMAC, and `epoch.py:97` uses MK_i as the
ChaCha20-Poly1305 key. Each MK_i encrypts one message, so this is not exploitable; it is noted only
as key reuse across two primitives.

**F5. Label naming is not uniform (informational).**
Version suffixes vary (`-v1`, none, `integrity-mac-v2`), `card.py:33` uses `myrtana-card-v1`
outside the `myrtana-v2-` namespace, and `safety_number.py:15` uses `MyrtanaFingerprint`. No two
labels collide.

No case was found of two labels with the same purpose, of the same label used for two purposes, or
of a prefix overlap among MAC prefixes that share a key.

## Key store file permissions (`keys.sqlite`)

Code path:

- `KeyStore.create` (`storage.py:1481-1536`) refuses an existing file (`:1493-1494`), opens the
  connection, starts `BEGIN IMMEDIATE` (`:1502`) and calls `_restrict_to_current_user(path)`
  (`:1504`) before any table or key material is written (`:1505` onward).
- `_current_user_sid` (`storage.py:623-636`) runs `%SystemRoot%\System32\whoami.exe /user /fo csv /nh`
  (`:628`) and takes the last SID that matches `S-1-…` (`:614`, `:635-636`); the result is cached.
- `_restrict_to_current_user` (`storage.py:639-661`) runs
  `icacls.exe <path> /inheritance:r /grant:r *<SID>:(F)` (`:651-652`).
  `/inheritance:r` removes inherited entries; `/grant:r` replaces any explicit entry for that SID
  with Full control. A newly created file has only inherited entries, so the resulting DACL has a
  single explicit entry: the current user, Full control.

Conclusion from the code: yes, a new `keys.sqlite` is created with inheritance disabled and one entry
for the SID returned by `whoami /user`, on Windows.

Limits seen in the code:

- Fail-open: if `whoami` or `icacls` fails, times out (30 s, `:613`) or the file system has no
  ACLs, a single warning `STORE_ACL_FAILED` is logged and creation continues (`:657-661`).
- On non-Windows systems the function does nothing (`:644-645`).
- Existing store files are never re-restricted (comment `:607-611`).
- SQLite side files (`keys.sqlite-journal`) are created with inherited permissions; they are
  transient and contain only already-encrypted or MAC-protected pages (`secure_delete` is on, `:1477`).
- The file owner keeps the implicit right to change the DACL; the folder ACL is not changed.

Tests (read only, not run here):

- `tools\test_t161_licenses.py:63-73` checks by AST that `KeyStore.create` calls `_restrict_to_current_user`.
- `tools\test_t161_licenses.py:82-94` applies the helper to a temporary file and checks that the
  `icacls` output contains the user name and does not contain `Everyone` or `BUILTIN\Users`.
- `tools\test_t161_licenses.py:96-112` checks the failure path (no exception, no path or exception
  text in the log).
- The same three tests exist in `tools\test_third_party_licences.py:53-102`.
- `crypto\v2\test_storage.py` has no ACL test.

Gaps in the tests: none asserts that exactly one entry remains, that `SYSTEM` and `Administrators`
are gone, that no entry is marked `(I)`, or that the remaining entry matches the SID from
`whoami /user`; none inspects a file produced by `KeyStore.create` itself.
