# Integrity layer of `keys.sqlite`, version 1 — architecture document

**Status:** approved by the owner on 2026-11-17. The specification `docs\protocol-v2.md` is not changed by this document; edits of its sections are a separate decision after approval (section 7).

**Threat model of the layer.** The attacker has access to the file `keys.sqlite` (reading, writing, substitution with an old copy), but does not know the password or the KEK. The goal of the layer is that any substitution, insertion, deletion or rollback of rows and tables without the KEK leads to a refusal to open or a refusal of the operation, not to a silent acceptance. A rollback of the whole file is closed only by an external anchor (section 5).

## 1. A single format of the row MAC

**Key.** `INTEGRITY_MAC_KEY = HKDF-Expand(PRK_mac, info = "integrity-mac-v2", L = 32)`, where `PRK_mac` is as in 13.7, item 4. The version-1 key (`STATUS_MAC_KEY`, `"status-mac-v1"`) is not used in format 3: this separates the domains between versions.

**Template.**

```
row_mac = HMAC-SHA256(INTEGRITY_MAC_KEY,
          "myrtana-v2-row"            # ASCII, 14 B, without a terminator
       || format_version              # 1 B (= 3)
       || len(tag) || tag             # 1 B length + ASCII table label
       || BE64(ver)                   # row version counter
       || field_1 || … || field_k)    # all columns except row_mac, in the order of the table below
```

**Encoding of fields** (each field has a fixed length; there is no variable length except for enumerations):

| Type | Encoding |
|---|---|
| `B<n>` — BLOB of fixed length `n` | `n` bytes as they are; the length is checked before the MAC |
| `I64` — any INTEGER | 8 bytes BE, two's complement sign extension |
| `E` — enumeration (TEXT from a closed list) | 1 byte of length + ASCII; a value outside the list is a refusal before the MAC |
| `?T` — a column that allows NULL | 1 flag byte: `0x00` and zeros over the full width of `T` for NULL; `0x01` and the value of `T` otherwise |

The NULL flag coincides with the current `deprecated_at_ms` mark (13.7, item 4), but applies to all columns that allow NULL. The rule "the mark is set if and only if the status is `DEPRECATED`" remains a table-level check before the MAC.

**Column `ver`** (`INTEGER NOT NULL CHECK (ver >= 1)`) is introduced in all tables: `1` on insertion, `+1` at each change of the row. The row, its MAC and `ver` are written in one `INSERT`/`UPDATE`.

**Tables, labels and fields** (the order of tables is also the order in `db_mac`, section 3):

| No. | Label `tag` | Fields after `ver`, in order |
|---|---|---|
| 1 | `prekeys` | `contact_id B32`, `key_id B4`, `nonce B12`, `ciphertext B48`, `status E`, `deprecated_at_ms ?I64` |
| 2 | `alice_pool` | `contact_id B32`, `key_id B4`, `nonce_a B32`, `nonce B12`, `ciphertext B48`, `status E`, `received_at_ms I64`, `deprecated_at_ms ?I64` |
| 3 | `epoch_keys` | `contact_id B32`, `epoch_id B16`, `last_msg_index I64`, `last_active_ms I64`, `created_at_ms I64`, `nonce B12`, `ciphertext B48` |
| 4 | `time_floor` | `contact_id B32`, `max_observed_ms I64` |
| 5 | `nonce_cache` | `ik_a B32`, `nonce_a B32`, `created_at_ms I64`, `expires_at_ms I64` |
| 6 | `rejected_contacts` | `ik_a B32`, `nonce_a B32`, `expires_at_ms I64` |
| 7 | `msg_id_cache` | `ik_s B32`, `msg_id B16`, `received_at_ms I64`, `created_at_ms I64`, `ttl_base_ms I64` |
| 8 | `pending_requests` | `nonce_a B32`, `kind I64`, `peer_ik ?B32`, `opened_at_ms I64`, `expires_at_ms I64` |
| 9 | `outbound_pending` | `msg_id B16`, `peer_ik B32`, `created_at_ms I64`, `status E` |
| 10 | `err_throttle` | `ik B32`, `last_sent_ms I64` |
| 11 | `bob_cooldown` | `ik_a B32`, `started_at_ms I64` |

The set of fields is taken from the current schema of `storage.py`; the appearance of a new column or table is a new format version.

**Differences from version 1 that require approval:**
- `prekeys` and `alice_pool`: `nonce` and `ciphertext` enter the MAC (at present they do not, per 13.7, item 3). Proposal: include them. The template is uniform for all tables, and the AEAD remains the second line of defence.
- `epoch_keys`: `ver` and `created_at_ms` are added to the MAC (at present `created_at_ms` is not covered, although it takes part in garbage collection per 11.6).
- The order of `mark`/`ver` in `prekeys` and `alice_pool` is different at present; in the template `ver` always comes right after the label.

## 2. Schema version

- `meta.format_version` — 1 byte. The format described by this document is **3** (the keys.sqlite format version in the code remains 2 until the integrity layer is implemented). The version is included in `meta_mac` (13.7, item 5), in every `row_mac`, in every `state_mac` and in `db_mac`: lowering the version byte in the file breaks all MACs.
- Opening: `format_version` is read before the KEK is derived (Argon2id is not spent on a file that is clearly unusable).
  - `3` — normal opening (sections 3 and 5).
  - `2` — refusal: `UnsupportedFormatError` with the text "The database was created in format 2. This version opens only format 3. For migration see section 4." The file is not changed.
  - any other value or an incorrect length — `CorruptedStoreError`; the file is not changed.
- There is no silent "support for both versions": the code of format 3 contains no write path for format 2.
- The list of names in `meta` is closed (section 3); an extra or a missing row is a refusal to open.

## 3. MAC of the state of tables and of the database

**`state_mac` of a table.** A row of `meta` with the name `state_mac.<tag>` (for example, `state_mac.nonce_cache`). It replaces `prekeys_state_mac` and `alice_pool_state_mac`.

```
state_mac = HMAC-SHA256(INTEGRITY_MAC_KEY,
            "myrtana-v2-state" || format_version || len(tag) || tag
         || BE64(n) || row_mac_1 || … || row_mac_n)
```

The rows are taken in ascending order of the encoded primary key, byte by byte (all primary keys are fixed-length BLOBs; the order does not depend on SQLite sorting). An empty table has `n = 0`.

**`db_mac` of the database.** It links the tables to each other and to the counter:

```
db_mac = HMAC-SHA256(INTEGRITY_MAC_KEY,
         "myrtana-v2-db" || format_version || store_id (16 B)
      || BE64(db_counter) || anchor_mode (1 B)
      || for each table in the order of section 1: len(tag) || tag || state_mac)
```

New rows of `meta`: `store_id` (16 B from a CSPRNG at creation), `db_counter` (8 B BE), `anchor_mode` (`0x00` — no anchor, other values — section 5), `state_mac.<tag>` ×11, `db_mac`. Together with `format_version`, `kek_salt` and `meta_mac`, this is a closed list.

**Recomputation.** In the same transaction as the write: each changed table gets a new `state_mac`; then `db_counter + 1` and a new `db_mac`; then `COMMIT`. Writes go only through the single write path of the store (such as `_prekeys_write` / `_alice_write`), including the collectors of 11.6.

**Checks.**

| Moment | What is checked |
|---|---|
| Opening | `meta_mac` → all `row_mac` of all tables → all `state_mac` → `db_mac` → the anchor (section 5). Any mismatch is a refusal to open. |
| Start of a writing transaction | the `state_mac` of the tables being changed is recomputed from the rows and compared with `meta`; `db_mac` is compared. Without this the recomputation would legitimize a row rolled back while the store was open. |
| Reading a row that affects a decision (key, status, floor, cache, cooldown, throttling, request) | the `row_mac` of this row before use. |
| A decision "no row" and counting (`nonce_cache`, `rejected_contacts`, `msg_id_cache`, `bob_cooldown`, `err_throttle`, `pending_requests`, `outbound_pending`, counting keys by status) | the `state_mac` of the table: the absence of a row is detectable only at the table level. |

A mismatch outside opening is a refusal of the operation. On the network path it is a silent reset `DROP STORE_FAILED` without a change of state (as now for `IS_EPOCH_INIT` and for bundle receipt); `nonce_A` is not burned.

**Cost.** A full check is O(n) HMAC per table. For caches (`nonce_cache`, `msg_id_cache`) this is noticeable at every operation. A variant is proposed: while the store is open, the file is held under an exclusive SQLite lock (`locking_mode = EXCLUSIVE`); after the full check at opening, `db_mac` is kept in RAM, and at each transaction the `db_mac` value in the file is compared with the copy in RAM plus the `row_mac` of the rows affected. The residual risk of this variant: substitution of the file that bypasses the lock while the process is open is detected only at the next opening. For `prekeys` and `alice_pool` the full check before writing is kept, as 13.7, item 4 and 12.2 require.

## 4. Migration of format 2 databases

Two variants; the choice belongs to the owner.

- **A. Refusal (proposed by default).** Format 2 is not opened (section 2). The user creates a new database; keys and pools are restored by the protocol (a new bundle, `REQ_BUNDLE`, and if needed a Hard Reset under 12.6). There is no migration code and therefore no migration errors. Appropriate while no format 2 databases are in production use.
- **B. Migration script (only by an explicit decision of the owner).** A separate utility, not a path for opening in the core:
  1. open the format 2 database with the password, fully check `meta_mac`, `row_mac`, `prekeys_state_mac`, `alice_pool_state_mac`; any failure means stopping without writing;
  2. create a new format 3 file next to it (no new salt is needed, the KEK is the same), transfer the rows, set `ver = 1` where the column did not exist, compute all MACs, `db_counter = 1`;
  3. replace the file atomically; keep the original format 2 file unchanged until the user deletes it manually;
  4. write an event to the security log without `Contact_ID` and addresses.

  Caveat: the tables of part A and `epoch_keys` in format 2 are not protected against rollback, so the migration legitimizes their state as it is. This must be accepted explicitly.

## 5. Interface of the external anchor

**Purpose.** A monotonic version counter of the whole database, kept outside the file `keys.sqlite`. It closes a rollback of the whole file to an old copy.

**Abstract interface** (not tied to the OS):

```
anchor.read(store_id)            -> counter | NOT_FOUND | UNAVAILABLE
anchor.advance(store_id, value)  -> OK | REFUSED | UNAVAILABLE
                                    # REFUSED if value <= current
```

Implementations in turn: (1) a file on another medium; (2) the OS settings store (on Windows — the registry; on other systems — an equivalent); (3) a monotonic NV counter of a TPM. A record of implementations 1–2 contains `store_id`, `counter` and `tag = HMAC-SHA256(ANCHOR_MAC_KEY, "myrtana-v2-anchor" || store_id || BE64(counter))`, where `ANCHOR_MAC_KEY = HKDF-Expand(PRK_mac, "anchor-mac-v2", 32)`. The MAC does not allow forging a record, but it does not protect against the return of an old anchor record; therefore the anchor and the file must be on different media.

**Order of writing.** `COMMIT` of the transaction with `db_counter = c + 1` → `anchor.advance(store_id, c + 1)`. A failure between the steps leaves `db_counter = anchor + 1`.

**Check at opening** (after `db_mac`, when `anchor_mode ≠ 0`):

| Result | Action |
|---|---|
| `db_counter = anchor` | open |
| `db_counter = anchor + 1` | failure window: `advance`, then open |
| `db_counter < anchor` | **refusal to open**, `RollbackDetectedError`: "The database is older than the last known state" |
| `db_counter > anchor + 1` | refusal to open, `AnchorMismatchError` |
| `NOT_FOUND` | refusal to open: the anchor was deleted or the medium was substituted |
| `UNAVAILABLE` | refusal to open: "The anchor medium is unavailable" |

There is no silent acceptance. The exit from a refusal is only a manual procedure "Accept the current state of the database" with the password entry, an entry in the security log and an explicit acceptance of the rollback risk (by analogy with the manual reset of the time floor, 11.1); it rewrites the anchor with the value of `db_counter`. Whether such a procedure is needed is an open question.

`anchor_mode` is covered by `db_mac`: the database cannot be switched to "no anchor" mode without the KEK. Attaching an anchor to an existing format 3 database is a separate writing transaction (`anchor_mode` changes, `db_counter + 1`, `advance`).

**Frequency of advancing.** At every writing transaction (proposed for the file and the registry). For a TPM, the write endurance of NV is a constraint; a mode "per session and every N transactions" with an explicit residual rollback window is possible there. The decision is made at the time of the TPM implementation.

## 6. Risks

The numbering follows the order of the items of section 5.

1. Zeroing the payload on SSD, WAL — not affected.
2. Argon2id on weak devices — not affected; an O(n) HMAC is added at opening.
3. `ed25519_strict` is not constant-time — not affected.
4. Tables of part A without a MAC — **closed**: substitution, insertion, deletion of a row, lowering of the floor, removal of throttling — a refusal (`row_mac`, `state_mac`). Rollback of a whole table — **closed** by `db_mac`, if the other tables are not rolled back together with it.
5. Pending Contacts in memory only — not affected.
6. `bob_cooldown` without a MAC — **closed**, as item 4.
7. Deletion of a row and rollback of the file — deletion is **closed** for all tables; rollback of the whole file **remains** until the anchor is introduced (section 5).
8. Password change — not affected; when it is implemented, all MACs are recomputed (new key).
9. Erasing memory — not affected; `INTEGRITY_MAC_KEY` and `ANCHOR_MAC_KEY` are added to RAM and erased where possible, as the MAC keys are now.
10. Erasure (step 43) — not affected.
11. Measurement of Argon2id — not affected.
12. Clock synchronization — not affected; the time floor is now protected against lowering through the file.
13. Cross-platform support — the anchor interface does not depend on the OS; the anchor storage implementations differ and **remain** untested outside Windows.
14. Sybil eviction of `REQ_CONTACT` — not affected.
15. Unlimited pool of Alice — not affected; the cost of `state_mac` grows with the size of the pool.
16. `bytes` from `hpke` (step 47d) — not affected.
17. `deprecated_at_ms` in `row_mac` — already closed; the template keeps the coverage.
18. Rollback of `epoch_keys` and `prekeys` rows to a previous pair — **closed** (`state_mac` for all tables).
19. Rollback of the whole `prekeys` or `alice_pool` together with `state_mac` — **closed** by `db_mac`; rollback of the whole file **remains** until the anchor.
20. `get_status` and `list_key_ids` without re-checking the MAC — **closed** by the rule of section 3 (reading and counting), once implemented.
21. Erasure "where possible" (17.3) — not affected.
22. `epoch_keys` outside scheme A3 — **closed**.
23. A damaged `deprecated_at_ms` → `DROP STORE_FAILED` — the behaviour is kept.
24. The collector must write through `_alice_write` / `_prekeys_write` — the rule is generalized to all tables (a single write path) and **remains** a requirement of the code.
25. `state_mac` for `epoch_keys` was not added — **closed**.

**Remaining, and introduced by this document:** rollback of the whole file without an anchor; simultaneous rollback of the file and the anchor (an anchor on the same medium or copied together with the file); denial of service on loss or unavailability of the anchor medium; substitution of the file while the process is open in the variant with locking (section 3); the cost of O(n) checks on large caches.

## 7. Sections of `protocol-v2.md` affected

The specification is not changed here. After approval, the following edits will be needed:

- **13.7, item 3** — inclusion of `nonce` and `ciphertext` in `row_mac` (currently excluded explicitly).
- **13.7, item 4** — `STATUS_MAC_KEY` and the formulas of `row_mac` / `prekeys_state_mac` are replaced by the templates of sections 1 and 3; a reference to `db_mac`.
- **13.7, item 5** — `meta_mac` for format 3; a closed list of rows of `meta`.
- **13.7, item 8** — rollback of a whole table is closed by `db_mac`; rollback of the file — by the anchor.
- **11.6** — the collectors write through the single write path; `created_at_ms` of the epoch is covered by the MAC.
- **17.3** ("Storage of `epoch_keys`") — the formula of the epoch `row_mac` and the caveat on rollback are replaced; the accepted risk "`state_mac` for `epoch_keys` was not added" is lifted.
- **12.2** — the formula of `row_mac` and `alice_pool_state_mac` are replaced by the template; the order of fields changes.
- Indirectly: **11.1, 11.3, 11.4, 12.2, 12.5** — their tables (`time_floor`, `nonce_cache`, `rejected_contacts`, `msg_id_cache`, `pending_requests`, `bob_cooldown`) get a MAC; the receipt rules do not change, only the outcome `DROP STORE_FAILED` on a MAC mismatch is added.
