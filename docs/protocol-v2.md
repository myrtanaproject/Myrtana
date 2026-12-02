# Myrtana Protocol v2: specification

**Status: approved 2026-11-15.** The Argon2id constants are approved (section 17.1). Encoding: the binary parser (section 14) is implemented; the remaining modules follow the same specification.

**Build date:** 2026-11-15 (time not recorded).

**Sources, in decreasing priority:**

1. The format draft, version `1794767207-32e2`, which is the only source of byte layouts. Where this document differs from the earlier journal, the draft wins; the differences are listed in section 16.
2. The approved decisions recorded during the design phase (decision log, 2026-11-15 entries).
3. The original project plan, section "Plan v2: unified". Its section "Conflicts of the plan with the v2 decisions" contains no decisions and is not carried over here as resolved (see 17.6).

**Notation.** "Alice" is the initiator of a request or the sender of an envelope; "Bob" is the responding side or the recipient of an envelope. `IK` is the long-term Ed25519 public key (Identity Key), 32 bytes. `||` is byte concatenation. The values `[ARGON_*]` and `[TBD_*]` are approved (section 18). Substituting other values is forbidden without a new decision. Open questions are in section 17.

---

## 1. General rules

1.1. **Protocol version.** The first byte of every packet is `VER = 0x02`. A packet with any other value is discarded.

1.2. **Packet type.** The second byte is the Packet Type ID. A packet with an unknown type is discarded. The type byte is mandatory (protection against type confusion).

1.3. **Byte order.** All integers are big-endian and unsigned.

1.4. **Fixed sizes.** All fields have a fixed length, except explicitly stated lists with a count prefix (`count`, 1 byte; fixed at `100` in `RES_BUNDLE`, `ACK_BUNDLE`, `RES_CONTACT`) and the `payload` field of `DATA_ENVELOPE`.

1.5. **Exact length.** A packet whose length does not match its layout (extra or missing bytes) is discarded as a whole. Trailing bytes after parsing are not allowed.

1.6. **Domain label of the signature.** The signed data start with the string `DOMAIN = "MYRTANA-v2"` (10 bytes ASCII), followed by `TYPE` (1 byte) and then the fields listed for the type. The type is part of the signed data, so a signature made for one type does not verify for another. There are no other domain labels in the protocol (the string `"REQ_BUNDLE"` as a label was withdrawn).

1.7. **Strict Ed25519 checks:** canonical `S < L` and canonical encodings of the points `R` and `A`. A non-canonical signature is discarded. This property is verified by tests with RFC 8032 vectors and negative vectors (non-canonical `S`), not by assumptions about the library; if the test fails, a custom wrapper filter is used. Verification is cofactorless (RFC 8032, the equation without multiplication by 8). Points of small order in `R` and `A` are rejected. Keys of mixed order (with torsion, but not of small order) are not rejected; this is an explicit design decision, not an oversight.

1.8. **Order of checks on receipt:**

1. version and type;
2. exact length;
3. local windows:
   - for packets with a `created_at` field (`0x00`, `0x01`, `0x04`): the monotonic time floor (section 11.1);
   - for response and service packets (`0x02`, `0x03`, `0x05`, `0x10–0x14`): presence of an active `nonce_A` or an open `msg_id` in the local pending tables (Variant B, section 11.2);
4. signature;
5. cache of `nonce_A` / `msg_id`;
6. cooldown.

Packets that are clearly far in the future are discarded before the signature check, according to the window rule.

1.9. **Response packets carry no `created_at`.** `RES_*`, `ACK_*`, `ERR_*` contain no time field; their freshness is checked only through `nonce_A` / `msg_id` (section 11.2).

1.10. **Silent Drop.** A packet from an unknown `IK` is discarded without any network reply, except `REQ_CONTACT` (section 7), which goes into the pending buffer.

1.11. **Cold start.** Until the master password is entered, the node does not decrypt the queue, does not issue bundles, and does not answer `REQ_BUNDLE`; contacts see timeouts.

1.12. **Logs.** Node logs do not record `Contact_ID` (`IK`) or onion addresses. Operational errors without content are allowed (decision of 2026-11-16): the log records only a reason code; packet contents, `IK` and contact identifiers never enter the log.

---

## 2. Packet type table

| Type byte | Packet | Direction | Total length, bytes |
|---|---|---|---|
| `0x00` | `DATA_ENVELOPE` | Alice → Bob (and back) | variable (77 + payload + 64) |
| `0x01` | `REQ_BUNDLE` | Alice → Bob | 171 |
| `0x02` | `RES_BUNDLE` | Bob → Alice | 3732 |
| `0x03` | `ACK_BUNDLE` | Bob → Alice | 116 without bundle; 3749 with bundle |
| `0x04` | `REQ_CONTACT` | Alice → Bob | 138 |
| `0x05` | `RES_CONTACT` | Bob → Alice | 3731 |
| `0x10` | `ERR_RATE_LIMITED` | Bob → Alice | 134 |
| `0x11` | `ERR_STALE_REQUEST` | Bob → Alice | 130 |
| `0x12` | `ERR_EPOCH_EXCEEDED` | recipient → sender | 132 |
| `0x13` | `ERR_KEY_LOST` | recipient → sender | 134 |
| `0x14` | `ERR_EXPIRED` | recipient → sender | 114 |
| `0x20–0x3F` | reserved | — | — |

All other type byte values are unknown types, and the packet is discarded (1.2). There is no `ERR_DEC_FAIL` packet: it was withdrawn; `ERR_KEY_LOST` or `ERR_EPOCH_EXCEEDED` apply instead.

---

## 3. DATA_ENVELOPE (`0x00`)

The message envelope. The header and the AAD are 77 bytes (offsets 0..76). The Ed25519 signature by `IK_S` covers the header 0..76 and the payload; the AAD for ChaCha20Poly1305 is the header 0..76.

| Offset | Length | Field | Description |
|---|---|---|---|
| 0 | 1 | `VER` | `0x02` |
| 1 | 1 | `TYPE` | `0x00` |
| 2 | 32 | `IK_S` | Identity Key of the sender |
| 34 | 16 | `epoch_id` | CSPRNG, assigned when the epoch is created |
| 50 | 2 | `msg_index` | BE, limited to `50` |
| 52 | 16 | `msg_id` | random, preserved on re-encryption |
| 68 | 8 | `created_at` | Unix time of creation in milliseconds, BE (offsets 68..75); window check `604800 s (7 days)` before cryptography and the basis for `ERR_EXPIRED` |
| 76 | 1 | `flags` | bit 0 = `IS_EPOCH_INIT`; other bits = 0 |
| 77 | variable | `payload` | [`KEY_ID` 4 bytes BE, if `IS_EPOCH_INIT`] `||` [32 bytes HPKE encap, if `IS_EPOCH_INIT`] `||` ciphertext `||` MAC (16). The `KEY_ID` prefix is absent when `IS_EPOCH_INIT = 0` |
| end − 64 | 64 | `sig` | last 64 bytes of the packet |

**Signed data:** `"MYRTANA-v2" || 0x00 || header[0..76] || payload` (10 + 1 + 77 + payload length bytes).

**Rules.**

- For the parser: `sig` is the last 64 bytes of the packet; `payload` is everything between offset 77 and `sig`. Total length: 77 + payload + 64.
- Consequence of the layout (derived while building the parser; to be confirmed): the minimum packet length is 157 bytes when `IS_EPOCH_INIT = 0` (payload ≥ 16 bytes of MAC) and 193 bytes when `IS_EPOCH_INIT = 1` (payload ≥ 4 + 32 + 16).
- The AAD for ChaCha20Poly1305 is exactly the 77 header bytes, including `created_at` and `flags`.
- `KEY_ID` and the HPKE encap are not in the AAD; they are covered by the signature, because the signature covers the whole payload.
- The nonce is not transmitted. The ChaCha20Poly1305 nonce is derived through HKDF from the key of the specific message (Message Key). `msg_index` participates only when the Message Key is derived from the epoch key.
- The signature is checked right after the time window, before any access to epoch keys.
- `epoch_id` (16 bytes from a CSPRNG) only identifies the epoch, that is, selects the root key from the database.
- `msg_id` is a random, cryptographically strong identifier; it is generated once when the user presses "Send", stored in the queue, and reused on resend and re-encryption. `msg_id` is not a hash of the text.
- `KEY_ID` is 4 bytes BE from a CSPRNG. When a bundle is generated, uniqueness is checked against all live keys of the contact, including `DEPRECATED`; on a collision the identifier is regenerated.
- HPKE is applied only to the first message of an epoch (`IS_EPOCH_INIT = 1`); the other messages of the epoch are encrypted with keys from the epoch's symmetric chain, one Message Key per message, and the key is erased after use. This rule is recorded with the caveat "not considered accepted until the Argon review" (decision log, entry 2607); its status is provisional.
- The rules for epochs and the processing of `DATA_ENVELOPE` take effect only after `RES_CONTACT` has been processed successfully (phase isolation, section 13).

The HPKE suite, the HKDF labels, and the formulas for deriving the Message Key and the nonce are in section 17.3 (approved 2026-11-16).

---

## 4. REQ_BUNDLE (`0x01`)

A request for a bundle of pre-keys. It is sent without envelope encryption: plaintext on the recipient's node, with transport protection only (Tor). In the clear, the recipient's node sees `Contact_ID`, the recipient `IK_B`, `created_at`, `nonce_A`, `flags` and the signature. It contains exactly five fields covered by the signature.

| Offset | Length | Field | Description |
|---|---|---|---|
| 0 | 1 | `VER` | `0x02` |
| 1 | 1 | `TYPE` | `0x01` |
| 2 | 32 | `Contact_ID` = `IK_A` | public Ed25519 Identity Key of Alice (the sender's identifier, not a pair) |
| 34 | 32 | `IK_B` | public Ed25519 Identity Key of the recipient (Bob), taken by Alice from Bob's contact card |
| 66 | 8 | `created_at` | Unix time in milliseconds, BE |
| 74 | 32 | `nonce_A` | random 256-bit nonce, one-time per request |
| 106 | 1 | `flags` | bit 0 = `HARD_RESET_FLAG`; other bits = 0 |
| 107 | 64 | `sig` | Ed25519(IK_A, data below) |

**Signed data:** `"MYRTANA-v2" || 0x01 || IK_A || IK_B || created_at || nonce_A || flags`, total 10 + 1 + 32 + 32 + 8 + 32 + 1 = 116 bytes. Full packet: 107 + 64 = 171 bytes.

**Recipient binding (pre-audit item M1).** `IK_B` binds the request to one issuer. Without it, a contact (Bob) could forward Alice's request unchanged to another node (Carol) that also knows Alice, and Carol would issue a bundle and start her cooldown for Alice. The recipient discards a request whose `IK_B` is not its own IK (Silent Drop before the signature check: no reply, `nonce_A` is not written, no cooldown, the time floor does not change), and checks the signature over its own IK, not over the field of the packet. The type byte stays `0x01`; the previous 139-byte layout without `IK_B` is not supported (the project has not been released, there are no old nodes).

Processing rules: section 12.

---

## 5. RES_BUNDLE (`0x02`)

Bob's response to `REQ_BUNDLE`. Signed with Bob's IK and bound to the requesting Alice.

| Offset | Length | Field | Description |
|---|---|---|---|
| 0 | 1 | `VER` | `0x02` |
| 1 | 1 | `TYPE` | `0x02` |
| 2 | 32 | `IK_B` | Identity Key of Bob (the signer) |
| 34 | 32 | `nonce_A` | echo of the nonce from the request |
| 66 | 1 | `flags` | bit 0 = `RESET_FLAG`; other bits = 0, otherwise the packet is discarded |
| 67 | 1 | `count` | number of keys, fixed at `100` |
| 68 | 36 × count | `keys` | each element: `KEY_ID` (4, BE) `||` public X25519 (32) |
| 68 + 36·count | 64 | `sig` | Ed25519(IK_B, data below) |

**Signed data:** `"MYRTANA-v2" || 0x02 || IK_A || IK_B || nonce_A || flags || count || keys` (3709 bytes when `count = 100`). `IK_A` is the addressee (known to Alice); it is included in the signature so that the response cannot be replayed to another contact. `IK_A` is not transmitted in the packet.

**Total length:** 3732 bytes (68 + 36·100 + 64); `count` is fixed.

**On the `count` field.** Decision (section 17.2, closed): `count` is fixed at 100 in `RES_BUNDLE` and `ACK_BUNDLE`; the variant 1..100 was withdrawn. Discrepancy P1 is closed (section 16).

The bundle has no version (`Bundle_Version`): protection against bundle replay is provided only by challenge-response on `nonce_A`.

---

## 6. ACK_BUNDLE (`0x03`)

Delivery confirmation of an envelope, optionally with a bundle refill. The difference between "accepted for the first time" and "duplicate" is expressed by the field `ack_kind`.

| Offset | Length | Field | Description |
|---|---|---|---|
| 0 | 1 | `VER` | `0x02` |
| 1 | 1 | `TYPE` | `0x03` |
| 2 | 32 | `IK_B` | signer (the recipient of the envelope) |
| 34 | 16 | `msg_id` | identifier of the message being confirmed |
| 50 | 1 | `ack_kind` | `0x00` = NEW (accepted for the first time), `0x01` = DUPLICATE (repeat of an already accepted message) |
| 51 | 1 | `flags` | bit 0 = bundle attached; bit 1 = response to an open `REQ_BUNDLE`; other bits = 0 |
| 52 | 0 or 3633 | bundle block | if bit 0: `nonce_A` (32), `count` (1, fixed at 100), `keys` (3600 bytes; element as in `RES_BUNDLE`) |
| 52 + block | 64 | `sig` | Ed25519(IK_B, data below) |

**Signed data:** `"MYRTANA-v2" || 0x03 || IK_A || IK_B || msg_id || ack_kind || flags || [bundle block]`. The bundle block is included in the signature in full, in the same byte order. `IK_A` is not transmitted in the packet. The draft does not define it for this type in a separate sentence; by analogy with `RES_BUNDLE`, it is the addressee of the packet, that is, the sender of the confirmed envelope (see 17.2).

**Total length:** without the bundle block, 52 + 64 = 116 bytes; with the block, 52 + 32 + 1 + 36·count + 64 bytes (3749 bytes when `count = 100`).

**Rule (approved): a bundle is sent only in response to an open `REQ_BUNDLE`.**

- The bundle block is accepted as a refill only when `flags & 0x03 == 0x03` and the extracted `nonce_A` matches an open request in `pending_requests`. A bundle from a routine ACK without a challenge is not accepted.
- Partial parsing: if bit 0 is set but bit 1 is not, or `nonce_A` does not match an open request, only the bundle block is discarded. The delivery confirmation of `msg_id` is then processed normally, provided the signature is valid.
- Order: first, the total packet length is checked (`52 + 32 + 1 + 36·count + 64`), and the Ed25519 signature is checked over the full bytes (the signature covers the bundle block); only after that is the bundle block discarded by business logic and not stored.
- `ack_kind = DUPLICATE` is issued for a repeat of an already cached `msg_id`; a repeat does not change the recipient's state (idempotent delivery).

---

## 7. REQ_CONTACT (`0x04`)

Initial introduction. Without envelope encryption; protection is provided by Silent Drop and by manual confirmation on the recipient's side.

| Offset | Length | Field | Description |
|---|---|---|---|
| 0 | 1 | `VER` | `0x02` |
| 1 | 1 | `TYPE` | `0x04` |
| 2 | 32 | `IK_A` | Identity Key of the sender |
| 34 | 8 | `created_at` | ms, BE, according to the sender's monotonic floor |
| 42 | 32 | `nonce_A` | identical across all retries |
| 74 | 64 | `sig` | Ed25519(IK_A, data below) |

**Signed data:** `"MYRTANA-v2" || 0x04 || IK_A || created_at || nonce_A` (83 bytes). Full packet: 138 bytes.

Processing rules: section 13.

---
- The lifetime of the incoming request buffer is described in section 13.2 (7 days, equal to W).

## 8. RES_CONTACT (`0x05`)

Bob's response after a manual "Accept" and the symmetric verification.

| Offset | Length | Field | Description |
|---|---|---|---|
| 0 | 1 | `VER` | `0x02` |
| 1 | 1 | `TYPE` | `0x05` |
| 2 | 32 | `IK_B` | Identity Key of the recipient of the request (the signer) |
| 34 | 32 | `nonce_A` | echo of the nonce from `REQ_CONTACT` |
| 66 | 1 | `count` | fixed at `100` |
| 67 | 3600 | `keys` | 100 × (`KEY_ID` 4 BE `||` X25519 public 32) |
| 3667 | 64 | `sig` | Ed25519(IK_B, data below) |

**Signed data:** `"MYRTANA-v2" || 0x05 || IK_A || IK_B || nonce_A || count || keys` (3708 bytes). `IK_A` is the addressee (known to Alice, not included in the packet). Full packet: 3731 bytes. The packet has no `flags` field.

---

## 9. Signed errors (`0x10–0x14`)

All errors are signed with the IK of the signer and bound to the addressee. General packet scheme: `VER || TYPE || IK_of_signer || ref || sig`. The length of each packet is fixed: 2 + 32 + ref + 64 bytes.

| Type | `ref` fields | Signed data | Packet length |
|---|---|---|---|
| `0x10` `ERR_RATE_LIMITED` | `nonce_A` (32), `retry_after_s` (4, BE) | `"MYRTANA-v2" || 0x10 || IK_A || IK_B || nonce_A || retry_after_s` | 134 |
| `0x11` `ERR_STALE_REQUEST` | `nonce_A` (32) | `"MYRTANA-v2" || 0x11 || IK_A || IK_B || nonce_A` | 130 |
| `0x12` `ERR_EPOCH_EXCEEDED` | `msg_id` (16), `epoch_id` (16), `msg_index` (2, BE) | `"MYRTANA-v2" || 0x12 || IK_S || IK_R || msg_id || epoch_id || msg_index` | 132 |
| `0x13` `ERR_KEY_LOST` | `msg_id` (16), `epoch_id` (16), `key_id` (4, BE) | `"MYRTANA-v2" || 0x13 || IK_S || IK_R || msg_id || epoch_id || key_id` | 134 |
| `0x14` `ERR_EXPIRED` | `msg_id` (16) | `"MYRTANA-v2" || 0x14 || IK_S || IK_R || msg_id` | 114 |

**Offsets (per the general scheme of the draft).**

| Type | 0 | 1 | 2..33 | `ref` | `sig` |
|---|---|---|---|---|---|
| `0x10` | `VER` | `TYPE` | `IK_B` | 34: `nonce_A` (32); 66: `retry_after_s` (4) | 70..133 |
| `0x11` | `VER` | `TYPE` | `IK_B` | 34: `nonce_A` (32) | 66..129 |
| `0x12` | `VER` | `TYPE` | `IK_S` | 34: `msg_id` (16); 50: `epoch_id` (16); 66: `msg_index` (2) | 68..131 |
| `0x13` | `VER` | `TYPE` | `IK_S` | 34: `msg_id` (16); 50: `epoch_id` (16); 66: `key_id` (4) | 70..133 |
| `0x14` | `VER` | `TYPE` | `IK_S` | 34: `msg_id` (16) | 50..113 |

**Signers and addressees.**

- `0x10–0x11`: the signer is Bob (`IK_B`), the addressee is Alice (`IK_A`). In the signed data the order is: first the addressee `IK_A`, then the signer `IK_B`. `IK_A` is not transmitted in the packet.
- `0x12–0x14`: `IK_S` is the signer (the recipient of the envelope), `IK_R` is the addressee of the error (the sender of the envelope). In the signed data the order is: first the signer `IK_S`, then the addressee `IK_R`. `IK_R` is not transmitted in the packet.

The order of keys in the signature differs between the two groups; it is defined by the draft and is not changed.

**Conditions for issuing.**

- `ERR_RATE_LIMITED` (`0x10`): only in response to `REQ_BUNDLE` from a known contact while a cooldown is in effect. It is never sent in response to `REQ_CONTACT` (Silent Drop).
- `ERR_STALE_REQUEST` (`0x11`): a signed response to `REQ_BUNDLE` when the signature of a known contact is valid and `created_at` is outside the window. It does not apply to unknown `IK` (including `REQ_CONTACT`): there the rule is Silent Drop. The interface text is neutral and refers to both sides: "Clock out of sync... Check the exact time on both nodes."
- **Throttling of outgoing `ERR_*`.** Outgoing `ERR_STALE_REQUEST`, `ERR_EXPIRED` and `ERR_KEY_LOST` for one `IK` are sent no more than once per 10 minutes (a common window). Other such packets from the same `IK` within this window are discarded silently. The right to reply is checked only after the signature of the incoming packet has been verified. The Circuit Breaker is not affected by this rule.
- `ERR_EPOCH_EXCEEDED` (`0x12`): the envelope's `msg_index` is greater than `50`. A safety limit: normally the sender changes the epoch before the limit is reached.
- `ERR_KEY_LOST` (`0x13`): the envelope is valid by age and index, but the recipient's database has no key for it, or the key is unusable: for a pre-key in status `USED`, and for `DEPRECATED` with an expired period, the row in `prekeys` exists but the key is not used. The full list of conditions is in 17.3, "Conditions for `ERR_KEY_LOST`". It is sent only for an envelope with `IS_EPOCH_INIT = 1`; the field `key_id` is the `KEY_ID` of that envelope. `ERR_KEY_LOST` is not sent for an envelope with `IS_EPOCH_INIT = 0`: such an envelope carries no `KEY_ID` (section 3), so the field `key_id` has nothing to be filled with (17.3).
- `ERR_EXPIRED` (`0x14`): goes onto the network only when an envelope with age greater than `604800 s (7 days)` is physically received (taking the monotonic floor into account), that is, at the first delivery of an expired envelope. Expiry in the sender's offline queue is a local mark without a network packet (section 11.5); the local status is not transmitted to the network.

**Sender verification (approved).** For `0x12`, `0x13`, `0x14`, the sender's node looks up the record in `outbound_pending` by `msg_id`; the `IK_S` of the signer must match the `IK` of the addressee of that message. Otherwise, Silent Drop before the signature check. For `ERR_EXPIRED`, after the signature check, the record is closed with the status `EXPIRED_ON_RECIPIENT`. The sender must show the error to the user; silently deleting the message is forbidden.

The sender's reaction to `0x12` and `0x13` is in section 12.4.

---

## 10. Safety Number (fingerprint for out-of-band verification)

A 60-digit fingerprint common to both sides. It is used at first contact (symmetrically, by both sides) and during Hard Reset.

**Exact procedure.**

1. Input: two public Identity Keys, each exactly 32 bytes.
2. Sorting: `IK_1 = min(IK_A, IK_B)`, `IK_2 = max(IK_A, IK_B)`. Keys are compared byte by byte, lexicographically, as 32-byte strings of unsigned bytes (see 17.4).
3. `DK = PBKDF2(PRF = HMAC-SHA512, password = IK_1 || IK_2 (64 bytes), salt = "MyrtanaFingerprint" (18 bytes ASCII, without a terminating zero), iterations = 5200, dkLen = 60)`.
4. `DK` (60 bytes) is split into 12 consecutive blocks of 5 bytes: block `i` is bytes `DK[5i .. 5i+4]`, `i = 0..11`.
5. Each block `b0 b1 b2 b3 b4` is read as a big-endian `uint40`: `val = (b0<<32) | (b1<<24) | (b2<<16) | (b3<<8) | b4`.
6. `digits = val mod 100000` (10^5), written as exactly five decimal digits with leading zeros.
7. The result is 12 blocks of 5 digits in the order `i = 0..11`, 60 digits in total.

**Properties.**

- Both sides obtain the same string thanks to the sorting of keys.
- The resistance to guessing the fingerprint is determined by the output length: 60 decimal digits ≈ 199.3 bits. The 5200 PBKDF2 iterations are a constant cost multiplier per attempt, not the source of strength.
- The security of the comparison holds only if the comparison is actually performed, and depends on the channel used for it (voice deepfakes, coercion, channel substitution) — section 15.

**Test vectors (mandatory before the parser is released; the values are not given in this document).**

- At least 5 pairs of IK with reference strings.
- Keys are 32-byte arrays; mandatory cases: a difference only in `byte[0]`; a difference only in `byte[31]`; `IK_A == IK_B` (the function does not fail and gives the reference value); a check of the sort order.
- Reference strings are obtained from independent implementations of PBKDF2-HMAC-SHA512 that agree with each other (for example, the OpenSSL CLI and `hashlib.pbkdf2_hmac`), not from the functions of `myrtana-core`.
- The protocol check "a contact with itself" is performed separately from the fingerprint function.

---

## 11. Receipt rules and windows

### 11.1. Monotonic time floor and the `created_at` window

- The time floor is kept separately for each contact: `max_observed_timestamp(IK) = max(max_observed_timestamp(IK), system_time)`, where `IK` is the public IK of the contact (`contact_id = IK`). The floor grows only from the system clock; the `created_at` of external packets does not affect the floor.
- The floor is raised only after the signature of a packet from this contact has been verified successfully. Before the signature check, a packet is read against the current floor without writing anything; a packet with an invalid signature does not create a floor record.
- The node's own floor (the local lifetime of requests and garbage collection) is kept for its own IK; the checking of requests uses the maximum of the floors of all contacts and of the node itself.
- The current time for the age check: `now = max(system_time, max_observed_timestamp(IK))`.
- A packet with `created_at` (`0x00`, `0x01`, `0x04`) is accepted if
  `(max_observed_timestamp(IK) − 604800 s (7 days)) ≤ created_at ≤ system_time + 300 s`.
- Packets from far in the future are discarded before the signature check.
- Manual reset of the floor: a function in the settings and the interface, with an entry in the security log and an explicit acceptance of the replay risk within `604800 s (7 days)`.

### 11.2. Windows for packets without `created_at` (Variant B)

- Packets with `nonce_A` (`RES_BUNDLE`, `RES_CONTACT`, `ERR_RATE_LIMITED`, `ERR_STALE_REQUEST`): checked against `pending_requests` / tombstones. If there is no record, or the local TTL has expired, the packet is silently dropped.
- Packets with `msg_id` (`ACK_BUNDLE`, `ERR_EPOCH_EXCEEDED`, `ERR_KEY_LOST`, `ERR_EXPIRED`): checked against the table of sent unconfirmed messages (`outbound_pending`). If there is no record, or it is closed, the packet is dropped. For `0x12–0x14`, the `IK_S` check of section 9 also applies.
- The bundle block in `ACK_BUNDLE` is additionally checked against `nonce_A` (section 6).

### 11.3. Cache of `nonce_A` and tombstones

- The cache of accepted `nonce_A` on Bob's side is stored in `keys.sqlite` (it survives a restart).
- The staleness of a packet is checked only by 11.1 (not duplicated here). The retention period of a `nonce_A` record: `604800 s (7 days) + 300 s` from `created_at`. This is a retention period, not a condition of acceptance.
- The signature check is performed before the cache check (the cost of Ed25519 on every repeat is accepted explicitly).
- A repeat of an already seen `nonce_A` is discarded and does not start a cooldown.
- Tombstone of rejected requests `rejected_contacts (IK_A, nonce_A)`: TTL = `604800 s (7 days) + 300 s`. A repeat of a rejected request with the same `nonce_A` is silently discarded.

### 11.4. Cache of `msg_id` and confirmations

- A repeat of an already accepted `msg_id` does not change the state and receives `ACK_BUNDLE` with `ack_kind = DUPLICATE`.
- `ACK_BUNDLE` is issued only on successful delivery (`ack_kind = NEW`) or on a repeat of a cached `msg_id` (`ack_kind = DUPLICATE`).
- The `msg_id` cache check is performed after the window and signature checks, and before the lookup of the epoch key, the pre-key, and AEAD. If `(IK_S, msg_id)` is in the cache, the packet receives `ACK_BUNDLE` with `ack_kind = DUPLICATE`, regardless of the state of the epoch or the pre-key. This rule also applies when the key has been lost: if `msg_id` is in the cache, `DUPLICATE` is returned, not `ERR_KEY_LOST`.
- A byte-for-byte repeat of an envelope that has passed the signature and window checks receives `ACK_BUNDLE` with `ack_kind = DUPLICATE`, even if its message index or `IS_EPOCH_INIT` has already been rejected as stale. The rejection by index does not change the state, except for the contact's floor (see below).
- A `msg_id` is written to the cache only after successful AEAD opening and signature verification (and the window check, where it applies). On an AEAD or signature failure the cache is not changed, `ACK_BUNDLE` is not issued, and the error is silent (reviewer's remark, 2026-11-17).
- A repeat with an expired `created_at` (outside the window `W`) while a cache record is still alive receives `ERR_EXPIRED`, not `ACK_BUNDLE`: the window is checked before the cache; `ERR_EXPIRED` follows the general throttling rule of section 9.
- On a repeat (`DUPLICATE`) only the contact's floor changes (`advance`, section 9): it grows from the system clock and protects against rollback of the window. The state of epochs, pre-keys and the cache does not change on a repeat.
- `ACK_BUNDLE` is signed with the key `IK_B` of the signer passed in by the calling code. Checking that the signer really uses `IK_B` is the duty of the calling code; the module does not check it.
- A failure of the signer (an exception while signing an ACK) is an internal error: the transaction is rolled back, no response goes to the network, and the state does not change.
- Handling of the `flags` field in `ACK_BUNDLE`: the order of the checks (window, signature, cache) does not depend on `flags`. The bundle block is accepted only when `flags & 0x03 == 0x03` and the extracted block matches (section 3, `ACK_BUNDLE`). Other values of `flags` discard only the bundle block; the ACK for `msg_id` itself is processed by the general rules of 11.4 (clarification following the reviewer's remark, 2026-11-17).
- In `ACK_BUNDLE` for `NEW` and `DUPLICATE`, the field `flags = 0`; a bundle block is not transmitted in an ACK; it is deferred to step 48.
- `ERR_THROTTLED` does not apply to `ACK_BUNDLE`: an ACK is not an error and is not part of the common `ERR_*` window.
- The TTL of a `msg_id` cache record = `W + D` (`[ARGON_RECV_WINDOW] + [ARGON_CLOCK_DRIFT]`, 7 days 5 minutes) from the moment of receipt.

### 11.5. Local expiry of `queue_days` (not a network packet)

- `518400 s (6 days)` is counted from the `created_at` of the message and is not extended by freezing of the queue.
- When the local send timeout is reached, the core sets the payload field in SQLite to `NULL`. The metadata of the message (`msg_id`, addressee, time marks) and its status are kept. The interface switches to the terminal status "Delivery period expired". Silent deletion is forbidden.
- **Residual risk:** nulling does not guarantee physical deletion. The old payload may persist in hidden areas of an SSD (FTL, wear leveling), in the WAL journal, and in free SQLite pages.

### 11.6. Key retention

- Private keys of an old bundle are not destroyed when a new bundle is issued. Unused keys pass to the status `DEPRECATED` and are kept for `604800 s (7 days) + 300 s` from the moment the new bundle is issued, and then deleted. This moment is written into the pre-key row as the mark `deprecated_at_ms` (ms); the `DEPRECATED` period is counted from it (for an accepted pool, from the receipt of the contact's new bundle, 12.2; the boundary of the period is in 17.3).
- **Pre-key in status `USED`.** It is kept for `604800 s + 300 s` from the mark `used_at_ms` (ms), and then deleted: the row is erased when `now > used_at_ms + W + D`; the boundary is inclusive. `used_at_ms` is the local time at which the message `msg_index = 1` with `IS_EPOCH_INIT` was received, that is, `max(system time, time floor of IK_S)` per 11.1. It is written in the same transaction as the epoch record and `msg_id` (12.1, 11.4). The mark `deprecated_at_ms` of a `USED` row does not affect the period. A `USED` row without `used_at_ms` is not created and not collected: on opening and during collection this is an integrity error, and the collection pass is rolled back. The collector counts the `USED` period from the passed current time, without the contact's time floor.
- **Collection of `USED` at initialization.** At initialization the `USED` period is counted from `now = max(system time, time floor of the contact)`, like the `DEPRECATED` period; outside initialization it is counted from the system time.
- Storage scheme — Scheme B: wrappers are derived on the fly in RAM, `wrapper = KDF(KEK, Key_ID)`; only pre-key blobs are stored on disk. Deletion means erasing the blob and removing the wrapper from RAM. Caveat: cryptographic erasure protects only against an attacker without the KEK (section 15).
- Garbage collection of epoch keys: `GC_Time = max(epoch_creation_time, last_activity_time_in_epoch) + 604800 s (7 days) + 300 s`. The epoch creation time is local, according to the recipient's clock at the moment the first envelope of the epoch is received.
- Garbage collection of Alice's pool (`alice_pool`): periods by status (`W + D` = 604800 s + 300 s; the boundary is inclusive: at `now` equal to the boundary the row is not yet deleted): `USED` is deleted when `now > received_at_ms + W + D` (counted from the receipt of the bundle); `DEPRECATED` is deleted when `now > deprecated_at_ms + W + D`, where `deprecated_at_ms` is the moment the row passed from `AVAILABLE` to `DEPRECATED` when a new bundle was received; `AVAILABLE` is not deleted by period: a row leaves only by transition to `USED` or `DEPRECATED`. A `DEPRECATED` row without `deprecated_at_ms` is not created and not collected; the absence of the mark in such a row is an integrity error. The size of the pool is limited to 100 keys per contact. For this, the row stores `received_at_ms` (the local time of bundle receipt), and for `DEPRECATED` also `deprecated_at_ms`; both marks are covered by `row_mac`.
- Starting the collectors (`collect_prekeys`, `collect_epoch_keys`, the pool collection): when `KeyStore` is opened and after `RES_BUNDLE` is accepted. One common transaction covers the whole collection pass. Opening performs the collection only when the current time (`now_ms`) is passed in; without it no collection is performed at opening, and the time is taken by the calling code. When `RES_BUNDLE` is received, the collection is performed in the same transaction before the new bundle is written: first the expired rows, then the write. A failure of any step rolls back the whole receipt (`STORE_FAILED`). A `DEPRECATED` row without `deprecated_at_ms` is not created and not collected.

---

## 12. State machines of bundles and epochs

State: the logic of this section is recorded according to the design log. The restriction "until the Argon constants" is lifted: the constants are approved in section 17.1 (`m = 65536` KiB, `t = 3`, `p = 4`). Encoding is done by the owner's separate instruction, part by part of the inventory.

### 12.1. Epochs (sender)

- The sender initiates a change of epoch: when the count reaches `50`, it takes a fresh pre-key from the bundle and starts a new epoch with a new `epoch_id`.
- Re-encryption is allowed only in a new epoch: a fresh `KEY_ID`, a new `epoch_id`, `msg_index = 1`; `msg_id` is preserved. If `msg_id` has already been accepted (it is in the cache, 11.4), the packet receives `ACK_BUNDLE` with `ack_kind = DUPLICATE`; a new epoch is not created, the pre-key keeps its previous status, and the state does not change.
- `msg_index = 0` is an invalid packet: it is discarded without changing the key chain, and no error is raised (the sender is unknown). Epoch numbering starts from 1; the valid values are `1..50`.
- The recipient accepts the messages of an epoch in increasing `msg_index` order, with possible gaps (forward skip, section 17.3). Packets with `msg_index` not greater than the last accepted one are discarded silently.
- A pre-key used for `IS_EPOCH_INIT` passes to `USED` with the mark `used_at_ms` (11.6, 13.7 item 4), in the same transaction as the receipt of the message with `msg_index = 1`; there are no transitions out of `USED`.
- Reuse of a pre-key in status `USED` (`IS_EPOCH_INIT` with it in a new epoch) is `ERR_KEY_LOST`: the pre-key has already been spent, and the epoch is not raised again.

### 12.2. Bundle request (Alice)

- Before sending `REQ_BUNDLE`, the value of `nonce_A` is written to the local table `pending_requests`. The record is deleted when the response is checked successfully; stale records are removed by the collector after `518400 s (6 days)` (the timer is only for cleanup, not for security).
- At most one open request per contact is allowed at a time. When a new request is made, the old `nonce_A` is annulled.
- A response is accepted only if `nonce_A` matches the open request and the signature by `IK_B` is valid under the contact's key saved at introduction. After a successful check the nonce is burned. If the signature does not match, the packet is discarded.
- The threshold of remaining keys at which Alice requests a refill in advance: 20.
- The accepted bundle pool of Alice (100 public X25519 keys, `key_id`, `nonce_A`) is stored in the table `alice_pool` in `keys.sqlite`, key `(contact_id, key_id)`, where `contact_id` = Bob's IK. The blob of the public key is encrypted with ChaCha20-Poly1305 under the wrapper `HKDF-Expand(HKDF-Extract("myrtana-v2-keystore-wrap-v1", KEK), contact_id || Key_ID, 32)` — the same as for pre-keys (13.7, item 2); AAD and nonce are as for pre-keys (13.7, item 3). The status and the row version counter are protected by a MAC according to the scheme of 13.7, item 4, with the label `"myrtana-v2-alice-pool-row"`: `row_mac = HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-alice-pool-row" || contact || Key_ID || status || ver || received_at_ms || mark)`, where `status` is the ASCII string (`AVAILABLE`, `USED`, `DEPRECATED`); `ver` is the row version counter, 8 bytes BE: `1` when the row is written, `+1` at each change; `received_at_ms` is the local time of bundle receipt, 8 bytes BE; `mark` is 9 bytes, as for prekeys: `0x00` and 8 zero bytes if `deprecated_at_ms` is absent (`AVAILABLE`, `USED`), otherwise `0x01` and `deprecated_at_ms` (8 bytes BE). The mark is set if and only if the status is `DEPRECATED`. The status, `ver` and `row_mac` are written in one UPDATE. The `row_mac` values of all rows of `alice_pool` are linked by a MAC of the table state, using the same pattern as `state_mac` in 13.7, item 4; it is stored in `meta` (`alice_pool_state_mac`) next to `prekeys_state_mac`: `state_mac = HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-alice-pool-state" || number of rows (8 bytes, BE) || row_mac_1 || … || row_mac_n)`, the rows in ascending order of (contact, `Key_ID`), byte by byte. It is recomputed in the same transaction as any write to `alice_pool`, and checked: when the store is opened (after the `row_mac` of all rows of the pool); when a pool key is read and when keys are counted by status; before each write to `alice_pool`. A mismatch is an error at opening or a refusal of the operation; when a bundle is received it is `DROP STORE_FAILED`, and `nonce_A` is not burned. This detects a return of one row to a previous state together with its previous `row_mac` (including `USED` → `AVAILABLE`), deletion, and insertion of a row without the KEK. The accepted risk is a return of all rows of `alice_pool` and of `alice_pool_state_mac` to one previous moment (a rollback of the whole table or file, 13.7, item 8). Statuses: `AVAILABLE` → `USED` (a final status; there are no transitions out of it); `AVAILABLE` → `DEPRECATED`; transitions in the reverse direction are forbidden. `DEPRECATED` is kept for `604800 s (7 days) + 300 s` and is then deleted by the collector of 11.6. Receipt of a bundle and its writing are one transaction: on a write failure `nonce_A` is not burned. There is no limit on the number of bundles (section 5 of the plan). A collision of `key_id` for one contact: an expired `USED` or `DEPRECATED` row is deleted before the write (11.6); an `AVAILABLE` row or an unexpired one causes the whole receipt transaction to fail (`DROP STORE_FAILED`), and no bundle is accepted. The period of `DEPRECATED` is counted from the moment of the transition (`deprecated_at_ms`, 11.6); the transition is only from `AVAILABLE`, when a new bundle of this contact is received.
- **Limit of Alice's pool.** The pool limit is 100 rows in status `AVAILABLE` per contact. It is enforced by the order of processing `RES_BUNDLE`: the previous `AVAILABLE` rows are moved to `DEPRECATED` before exactly 100 new ones are written; `USED` and `DEPRECATED` rows do not count toward the limit.
- Retries: backoff of 1, 5, 15, 60, 120, 240, 480, 720 minutes (ceiling of 12 hours).
- Interface while waiting: "Waiting for keys (next attempt in X min)"; the status text when the queue is blocked is "[WAIT_BUNDLE] Waiting for the key bundle from the contact. The queue is paused.".
- Either side that has no usable keys left for the contact may send a bundle request (including after a session has been recreated under 12.4). The role (Alice or Bob) does not affect the protocol: the request and the response are checked by the same rules as in this section.

### 12.3. Exhaustion of the pool (Option A)

- When the bundle is empty, sending in the interface is not blocked: messages are placed in the local queue with the status "waiting for keys". After a bundle is received, the queue is encrypted and sent.
- Terminal state: when the oldest message reaches `518400 s (6 days)`, the contact passes to a terminal state, and the automatic `REQ_BUNDLE` cycle stops for the whole queue. Interface text: `[ERR_UNREACHABLE] The contact is not responding (retry limit exhausted). The queue is frozen until the node responds or the session is reset manually.`.
- Exit only by hand: the button "Repeat key request" issues a new `REQ_BUNDLE` with a new `nonce_A`; a response is accepted only for that nonce. An old valid response does not lift the block.
- Only sending is blocked; incoming reception remains active.

### 12.4. Epoch errors and the circuit breaker

- `ERR_KEY_LOST` and `ERR_EPOCH_EXCEEDED` are fatal for the current epoch, but not for the message: the core transparently closes the epoch, takes the next pre-key, re-encrypts the message under 12.1, and resends it.
- `MAX_RETRIES = 1` per message. On a repeated error the cycle is interrupted; the interface status is a fatal error ("Cryptographic failure at the recipient").
- `MAX_CONTACT_ERRORS = 3`: three cryptographic errors in a row (`ERR_KEY_LOST`, `ERR_EPOCH_EXCEEDED`) from one contact freeze the queue of that contact and start recreation of the session: the current bundle is discarded, and a new batch of 100 keys is requested through `REQ_BUNDLE` with challenge-response on `nonce_A` (Variant B). The counter is reset on the first successful response. Frozen messages are not deleted and are re-encrypted after a bundle is received; the interface shows a system notification.
- `MAX_RESET_ATTEMPTS = 1`: after a failure the automation is fully disabled; only sending is blocked, reception remains active; further actions are taken only on an explicit user action. The block is lifted only by a response to a fresh `nonce_A`.
- The freeze does not extend `518400 s (6 days)`.
- Limit of retries per contact (not only per message): 10. `MAX_CONTACT_ERRORS = 3` is a separate circuit breaker and does not change.
- **Recovery of the outgoing epoch (P1–P4).** The state of the sender's outgoing epoch (`epoch_id`, last index, `CK`) is stored only in memory; after the sender restarts, a new epoch is started. For an envelope with `IS_EPOCH_INIT = 0` without `epoch_keys` at the recipient, there is no network response (17.3, "Conditions for `ERR_KEY_LOST`"), so the reaction of this section to `ERR_KEY_LOST` and `MAX_CONTACT_ERRORS` does not trigger in that case. Rules:
  - **P1. Idle.** The sender keeps in memory the time of the last sending of an envelope in the current epoch of the contact (monotonic clock). If at least `W − 3600 s` (`601200 s`) has passed, the next sending starts a new epoch (`IS_EPOCH_INIT = 1`) on a fresh pool key. The recipient deletes the epoch no earlier than `last activity + W + D` (11.6); the margin `3600 s + D` accounts for clock drift. Consumption: no more than one pool key per idle period.
  - **P2. Reset on exhaustion of attempts.** An envelope with `IS_EPOCH_INIT = 0` has used all network attempts (5) without a verified response (`ACK_BUNDLE` or `ERR_*` with this `msg_id`): immediately after the 5th failure the sender resets the contact's outgoing epoch in memory, if it is still the epoch in which this envelope was built. Built and unconfirmed envelopes of the contact in the old epoch are discarded; the messages remain in the queue with their previous `msg_id` and `created_at`. A new series of attempts starts at once: the first message of the queue is rebuilt in the new epoch (`IS_EPOCH_INIT = 1`, `msg_index = 1`), the following ones use indices 2, 3, … of that epoch. This is not a cryptographic error: `MAX_RETRIES` and `MAX_CONTACT_ERRORS` do not change.
  - **P3. Limit.** No more than one reset under P2 per contact until the first verified response from that contact (`ACK_BUNDLE` or a signed `ERR_*`); there is no timeout that lifts the limit. After a reset, the envelope with `IS_EPOCH_INIT = 1` goes first, and while there is no response to it, envelopes with `IS_EPOCH_INIT = 0` are not sent to that contact. Consumption during network or contact unavailability: no more than one pool key over the whole period without a response.
  - **P4. `DUPLICATE` on the start of an epoch.** An `ACK_BUNDLE` with `ack_kind = DUPLICATE` for any envelope with `IS_EPOCH_INIT = 1` (including a re-encryption after `ERR_KEY_LOST` or `ERR_EPOCH_EXCEEDED` under this section) means that the recipient did not raise the new epoch (12.1): the sender immediately resets the contact's outgoing epoch; the next message starts a new epoch.
  - The distinction between "connection established, frame sent, no response" and "connection not established" is not applied for P2 (deferred; the reviewer's answer, item 5).

### 12.5. Processing `REQ_BUNDLE` (Bob)

1. Version, type, exact length (171). The recipient `IK_B` must be the node's own IK; otherwise (the request is addressed to another node, section 4) Silent Drop.
2. Unknown `IK_A`: Silent Drop.
3. The `created_at` window per 11.1. For a valid signature of a known contact and a `created_at` outside the window: a signed `ERR_STALE_REQUEST`; packets from far in the future are discarded before the signature check (the exact boundary is in 17.2).
4. Signature check (the signed data contain the node's own IK as `IK_B`).
5. Cache of `nonce_A`: a repeat is discarded.
6. Cooldown: one successful `REQ_BUNDLE` per 10 minutes per contact; the cooldown starts only when a new bundle is issued. During an active cooldown: `ERR_RATE_LIMITED` with `retry_after_s`.
7. Issuing the bundle: the response is signed with `IK_B` and contains an echo of `nonce_A`. The private keys of the bundle are kept in `keys.sqlite` until use; old unused keys pass to `DEPRECATED` (11.6).

If `HARD_RESET_FLAG` is set in the request and the sender is a known contact, Scenario A applies (12.6): the automatic `RES_BUNDLE` is blocked until a human confirms.

### 12.6. Hard Reset

The section is titled "Scenario: complete loss of the database (Hard Reset)". The word "recovery" is forbidden for this scenario in the documentation and the interface: only the IK (and the onion address) is returned from the mnemonic, and user data is destroyed.

- **Loss of the password.** The local database cannot be opened. The confirmation screen (red) does not parse the database and does not show loss figures. Exact text: "Warning: the database is encrypted and unavailable. You are irretrievably losing the ENTIRE local message history and an UNKNOWN number of unsent messages in the queues. Recovering this data is technically impossible. Enter "DELETE DATABASE" to generate a clean profile from the seed phrase." Unsent offline queues are lost irretrievably.
- **Scenario A (Alice lost her database; Bob knows her IK).** Alice sends `REQ_BUNDLE` with `HARD_RESET_FLAG`. Bob's Hard Reset screen appears only on this bit from a known contact (a hard trigger, without heuristics). Bob verifies the Safety Number out of band and presses "Accept"; until then Bob's node does not send `RES_BUNDLE`.
- **Scenario B (Bob lost his database).** Alice's requests reach Bob from an unknown IK and are silently discarded; Alice passes to the terminal state "Contact not responding". Bob's address does not change (it is derived from the mnemonic). Steps:
  1. Bob informs Alice out of band that he has reset his database.
  2. Alice manually presses "Resend contact request"; the node sends `REQ_CONTACT` to the previous address. There is no automatic switch from `DATA_ENVELOPE` to `REQ_CONTACT`.
  3. Bob accepts the request after the symmetric Safety Number check and answers with `RES_CONTACT`.
  4. Alice already has Bob's IK in her address book: the collision is handled as a reset with confirmation (out-of-band verification), not as a new contact.
- Each contact confirms the Hard Reset manually.
- Confirmation only by an explicit manual user action in the terminal interface, with no automatic reset.
- A new valid request with a new `nonce_A` cancels (overwrites) the previous pending confirmation for the same contact; the terminal keeps only the last request.

---

## 13. State machine of the contact (first introduction, TOFU)

A contact is passed as a single `.onion` address (v3). The mnemonic is BIP-39, 12 words (128 bits). The master seed is PBKDF2-HMAC-SHA512 per BIP-39, 64 bytes, with an empty passphrase. Then HKDF-SHA256 (RFC 5869) with the salt `myrtana-v2-mnemonic-root`: the seed `IK` (32 bytes, info `myrtana-v2-identity-key-v1`) and `onion_seed` (32 bytes, info `myrtana-v2-tor-onion-v3-v1`). `IK` is the public Ed25519 key derived from the `IK` seed; in the text of the specification "`IK` (32 bytes)" means the seed. Coverage of the checks: mnemonic → master seed (BIP-39) is verified by the official BIP-39 vectors with the passphrase `TREZOR` (all 24 English entries); the choice of an empty passphrase is not covered by an official vector, and for it only the regression of our own implementation applies. The end-to-end path "mnemonic → seed → address" is not covered by the official Tor and BIP-39 vectors together. The HKDF step with the labels `myrtana-v2-*` is an internal contract, fixed by regression tests (RFC 5869 covers the HKDF algorithm but not the labels). The label `Myrtana_Tor_v3_Root` of the earlier version was replaced by this one. The transition from `onion_seed` to the Tor v3 key (`ED25519-V3`): `h = SHA-512(onion_seed)` (64 bytes); clamping of the first 32 bytes per RFC 8032 (`h[0] &= 248`, `h[31] &= 127`, `h[31] |= 64`); `h[0..63]` is the expanded secret key; the public key is the base point multiplied by the scalar `h[0..31]`, which equals the Ed25519 public key derived from `onion_seed`. The address per rend-spec-v3: `base32(PUBKEY || CHECKSUM[0..1] || 0x03) + ".onion"`, where `CHECKSUM = SHA3-256(".onion checksum" || PUBKEY || 0x03)`. A test of agreement with a reference implementation is the coding task of the derivation module in `crypto\v2`, not a condition of the text of the specification. Invitations and Tor Client Auth are cancelled. A response is accepted only through the addressee's onion channel.

### 13.1. Alice (initiator)

- Sends `REQ_CONTACT`; `nonce_A` is written to `pending_requests`. Exactly one open request per contact.
- Retries use the same packet with the same `nonce_A`, on the backoff schedule 1, 5, 15, 60, 120, 240, 480, 720 minutes.
- Interface: "Request sent. Waiting for a response..." and a timer until the next attempt. The interface makes no claims about the reasons on Bob's side: there are no signals from Bob until the request is accepted.
- An identical packet ages: after `604800 s (7 days)` retries are discarded by Bob on age; Alice passes to the state "Timeout" and may start a new request with a new `nonce_A`. A new request falls under Bob's limit (13.2), and the interface explicitly indicates why the request is delayed.
- `RES_CONTACT` is accepted if `nonce_A` matches the open request and the signature is valid. Alice verifies the Safety Number out of band.

### 13.2. Bob (recipient)

- `REQ_CONTACT` passes the checks of 1.8; the `created_at` window is the same as for `REQ_BUNDLE`. An expired or rejected packet is a Silent Drop; `ERR_STALE_REQUEST` and `ERR_RATE_LIMITED` are not sent for `REQ_CONTACT`.
- Pending Contacts buffer: 20 slots, in RAM, cleared on restart; the lifetime of a record in the buffer is 604800 s (7 days, equal to W), after which the slot is freed without a network response. The rules apply only after the signature has been checked successfully:
  - each slot stores `received_at`: the local system time (ms) at which this node received the request;
  - one slot per `IK_A`; a request from the same `IK_A` with a newer `created_at` overwrites the slot, and the slot takes the `received_at` of the new request; one that is not newer is a Silent Drop;
  - when the buffer is full, the slot with the earliest `received_at` is evicted (on equality, the one inserted first); a new request evicts it only if it was received strictly later than that slot; on equality, or if it was received earlier, it is a Silent Drop. `created_at` is chosen by the sender and takes no part in the choice: its value neither protects a slot nor pushes out another one, and the new request may carry a `created_at` older than that of the evicted slot;
  - node-wide quota: at most 20 requests accepted by the buffer (a new slot, an overwritten slot or an eviction) within a sliding window of 3600 s for the whole node, whatever `IK_A` they carry; an accepted request stops counting exactly 3600 s after it was accepted. The quota is checked after the limit per `IK_A` and before the buffer. It is spent only by requests that the buffer accepted: requests discarded by the limit per `IK_A`, by the quota itself, as a repeat of `nonce_A` or by the rules of the buffer do not spend it. When the quota is exhausted, the request is a Silent Drop without a network response; the log records only the code `DROP_NODE_QUOTA`, without `IK_A`. The quota is kept in RAM and reset on restart. Protection against flooding at layer 3 (Tor PoW) remains.
  Manual clearing: "Clear all new requests".
- A repeat with the same `nonce_A` is deduplicated and does not create a new slot. The limit of 1 request per hour per IK is counted from the last request of this `IK_A` accepted by the buffer and is checked before the buffer and before the node-wide quota; a request of this `IK_A` received less than 3600 s after that moment (including a repeat with the same `nonce_A`) is a Silent Drop, and the log records only the code `DROP_RATE_LIMIT`, without `IK_A`. The limit is kept in RAM and reset on restart.
- Before "Accept" is pressed, Bob verifies the Safety Number out of band. After "Accept", `RES_CONTACT` is sent with a bundle of 100 keys.
- Rejection clears the slot without a network response and creates the tombstone `(IK_A, nonce_A)` (11.3).

### 13.3. Phase isolation

The rules for epochs and the processing of `DATA_ENVELOPE` take effect only after `RES_CONTACT` has been processed successfully.

---

### 13.7. Storage `keys.sqlite` (layer 1 of stage 2)

The formulas below are for the storage code. The Argon2id constants are in section 17.1. A "contact" means the contact identifier — the `IK` of the contact, 32 bytes (the implementer's choice, requires owner confirmation).

1. **Composite key.** A pre-key row is uniquely identified by the pair (contact, `Key_ID`). Two different contacts with the same `Key_ID` are stored separately and receive different wrappers.
2. **Pre-key wrapper (Scheme B, on the fly in RAM).**
   `PRK = HKDF-Extract(salt = "myrtana-v2-keystore-wrap-v1", IKM = KEK)`;
   `wrapper = HKDF-Expand(PRK, info = contact_id || Key_ID, L = 32)`, where `contact_id` = the IK of the contact (32 bytes), `Key_ID` is 4 bytes BE; `info` is 36 bytes. Two contacts with the same `Key_ID` receive different wrappers.
   Wrappers are not stored on disk.
3. **Pre-key blob.** The integrity of the blob is provided by the AEAD: a substitution of a blob between rows (including between contacts) gives a decryption error, because the wrappers differ. `row_mac` does not cover `nonce` and `ciphertext`. ChaCha20-Poly1305; the nonce is 12 bytes from a CSPRNG (new for every blob); `AAD = "myrtana-v2-keystore-blob" || format version (1 byte) || Key_ID (4 bytes, BE)`; the plaintext is the 32-byte private key; the stored ciphertext with MAC is 48 bytes.
4. **MAC of the status row.** The key `STATUS_MAC_KEY = HKDF-Expand(PRK_mac, info = "status-mac-v1", L = 32)`, where `PRK_mac = HKDF-Extract(salt = "myrtana-v2-keystore-mac-v1", IKM = KEK)`. The value `row_mac = HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-keystore-row" || contact || Key_ID || status || mark || ver || USED mark)`, where `status` is the ASCII string (`ACTIVE`, `DEPRECATED`, `USED`); `mark` is 9 bytes: `0x00` and 8 zero bytes if `deprecated_at_ms` is not set, otherwise `0x01 || deprecated_at_ms` (8 bytes, BE); `ver` is the row version counter, 8 bytes BE: `1` when the row is written, `+1` at each change. `USED mark` is 9 bytes: `0x00` and 8 zero bytes if `used_at_ms` is not set, otherwise `0x01 || used_at_ms` (8 bytes, BE). `used_at_ms` is set if and only if the status is `USED`. A `USED` row without the mark, or a row of another status with the mark, does not pass the `row_mac` check. The status, `deprecated_at_ms`, `used_at_ms`, `ver` and `row_mac` are written in one UPDATE; the transition to `USED` writes `used_at_ms` in the same UPDATE and keeps the previous `deprecated_at_ms`. The status `USED` is final. A row is not created by insertion in this status; it appears only by the transition `ACTIVE` or `DEPRECATED` → `USED` on receipt of `IS_EPOCH_INIT` (12.1). From `USED` the row does not transition to any status and leaves only through garbage collection (11.6). A repeated transition to `USED` does not change the row. When the store is opened, all rows are checked; a mismatch is an opening error.
   **Protection against rollback of a row.** The counter `ver` alone does not close the rollback: the previous row (status, mark, `ver`, `row_mac`) remains a valid pair. Therefore the `row_mac` values of all rows are linked by one MAC of the table state, stored in `meta` (`prekeys_state_mac`): `state_mac = HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-keystore-prekeys-state" || number of rows (8 bytes, BE) || row_mac_1 || … || row_mac_n)`, the rows in ascending order of (contact, `Key_ID`), byte by byte. `state_mac` is recomputed in the same transaction as any write to `prekeys` (insertion, status change, deletion). It is checked: when the store is opened (after the `row_mac` of all rows); when `IS_EPOCH_INIT` is received, together with the `row_mac` of the pre-key row, before the pre-key is used; before each write to `prekeys` (otherwise a recomputation would legitimize a row rolled back while the store was open). A mismatch is an opening error or a refusal of the operation; when `IS_EPOCH_INIT` is received it is a silent reset (`DROP STORE_FAILED`), and the state does not change. A return of one row to its previous state with its previous `row_mac` (including `USED` → `ACTIVE`, `DEPRECATED` → `ACTIVE`, the previous mark `deprecated_at_ms`) changes the list of `row_mac` values, and `state_mac` does not match; deletion and insertion of a row without the KEK are detected in the same way. The accepted residual risk is a return of all rows of `prekeys` and of `state_mac` to one previous moment (a rollback of the whole table or file, item 8). The same pattern is applied to `alice_pool`, with its own labels and its own state MAC (12.2). For `epoch_keys` the scheme is extended: `ver` and `state_mac` are described in 17.3.
5. **Password check (meta MAC).** The key `META_MAC_KEY = HKDF-Expand(PRK_mac, info = "meta-mac-v1", L = 32)`. The MAC covers the format version, the Argon2id parameters and the salt. A mismatch is `WrongPasswordError`.
   Format (per the code of `storage.py`, `meta_mac`):
   `meta_mac = HMAC-SHA256(META_MAC_KEY, "myrtana-v2-keystore-meta" || version (1 B) || m (4 B, BE) || t (4 B, BE) || p (4 B, BE) || Argon2 version (4 B, BE) || KEK length (4 B, BE) || salt (16 B))`.
   The label is 24 bytes of ASCII without a terminator. Values: `version` = 2, `m` = 65536, `t` = 3, `p` = 4, Argon2 version = `0x13`, KEK length = 32 (section 17.1). The body is 61 bytes. The numbers are `struct.pack(">IIIII")`. The `meta` table stores: `format_version` (1 B), `kek_salt` (16 B), `meta_mac` (32 B). The check is the KAT `test_meta_mac` (`crypto\v2\test_storage_kat.py`).
6. **Password.** The string is encoded in UTF-8 after Unicode NFC normalization. An empty password (after normalization) is rejected with `ValueError`. Strings that are equivalent under NFC give one KEK.
7. **Outside stage 2:** changing the password (re-encryption of all blobs) and erasing memory in Python are known gaps, recorded in the plan; measurement of Argon2id on the target hardware is required before stage 2 is accepted.
8. **Known risks of layer 1 (open, for the plan and the threat model).** Deletion, insertion and rollback of an individual `prekeys` row through direct file access without the KEK are detected through `state_mac` (item 4); the same for `alice_pool` (12.2). A rollback of the whole table as a unit is not detected — a return of all its rows together with its state MAC to one previous moment — and, as a special case, a rollback of the database file to an old copy: an accepted risk. Protection against a rollback of the whole file is a separate layer.
9. **Node seeds.** The seeds `ik_seed` and `onion_seed` (32 bytes each) are stored in the `meta` row named `node_seed_blob` (92 bytes: nonce (12, random for each write) ‖ ciphertext (64) ‖ tag (16)) under ChaCha20-Poly1305. The key is `HKDF-Expand(HKDF-Extract("myrtana-v2-node-seed-wrap-v1", KEK), "node-seeds", 32)`; AAD is `"myrtana-v2-node-seed" ‖ BE8(format_version)`. The master seed is not stored. No separate MAC of the row is introduced: the AEAD tag covers the blob; `meta_mac` does not change. The password at node creation must be at least 12 characters long (the length is the number of Unicode characters after NFC normalization, item 6); on refusal the text "The password must be at least 12 characters long." is shown. Daily login uses the password; login by mnemonic on a new device is stage 3.
10. **Send queue `send_queue` (per the code of `storage.py`).** A row is the pair `(contact_id, msg_id)`: `contact_id` is the IK of the contact (32 B), `msg_id` is 16 B. Columns: `status`, `created_at_ms`, `payload`, `ver`, `row_mac`.
    - **Payload wrapper** (in RAM only): `HKDF-Expand(HKDF-Extract(salt = "myrtana-v2-keystore-wrap-v1", IKM = KEK), info = "queue-wrap" 0x00 || contact_id || msg_id, L = 32)`; `info` is 59 B (the tag `queue-wrap\x00` is 11 B, `contact_id` is 32 B, `msg_id` is 16 B). Instead of `Key_ID` (item 2), `msg_id` is used.
    - **Payload blob:** `nonce (12 B, CSPRNG) || ChaCha20-Poly1305(wrapper, nonce, plaintext, AAD)`, where `AAD = "myrtana-v2-keystore-blob" || format version (1 B) || msg_id (16 B)`. The tag (16 B) is part of the blob. A blob shorter than 28 B is rejected. The structure of the AAD is as for the pre-key (item 3) with `msg_id` instead of `Key_ID` (the implementer's decision; confirmed by the owner, 2026-11-25).
    - **`row_mac`** = `HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-send-queue-row" (25 B) || contact_id (32 B) || msg_id (16 B) || status (ASCII: `WAITING_KEYS` — 12 B, `EXPIRED` — 7 B) || BE64(created_at_ms) || BE64(ver) || payload mark)`. The mark: `0x00` if the payload is NULL (status `EXPIRED`); otherwise `0x01 || the whole blob`. The status is `WAITING_KEYS` if and only if the payload is set. `ver` = 1 at insertion, `+1` at each change. `STATUS_MAC_KEY` — item 4.
    - **`state_mac`** = `HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-send-queue-state" (27 B) || BE64(number of rows) || row_mac_1 || … || row_mac_n)`; the rows in ascending order of `(contact_id, msg_id)` (byte by byte). For an empty table the number of rows is 0. Stored in `meta` (`send_queue_state_mac`); recomputed in the same transaction as any write to `send_queue`.
    - The check is the KATs `test_send_queue_blob_and_macs`, `test_send_queue_written_by_store_matches_kat`, `test_send_queue_independent_blob_read_by_store` (`crypto\v2\test_storage_kat.py`).

## 14. Encoding boundary

- Open for encoding: only the binary parser (offset layout, exact length check, the `MYRTANA-v2` domain, canonical Ed25519).
- The restriction "until the Argon constants and approval of the specification" is lifted: the constants are approved in section 17.1, and the specification was approved on 2026-11-15. State machines, window logic, Option A and Hard Reset are encoded by the owner's separate instruction, part by part of the inventory.
- Test vectors for the parser: for each type one positive vector and a set of negative ones (boundary shift, wrong type, extra byte, non-canonical signature, signature with another type). There are no vectors yet.

---

## 15. Assumptions and residual risks

- **Plaintext of service requests.** `REQ_BUNDLE` and `REQ_CONTACT` are not encrypted; the recipient's node sees `Contact_ID`. Compromise of the node in real time reveals the fact that keys were requested from a specific contact.
- **Static address.** A permanent onion address allows linking the user's contacts and observing the user's availability (a conscious trade-off).
- **The mnemonic is the root of trust.** Its compromise reveals both the IK and the onion address; there is no revocation mechanism (17.5).
- **Verification of the fingerprint.** TOFU protection holds only if the comparison is performed; threats to the comparison channel: deepfakes, MITM through a third-party messenger, coercion.
- **Sybil.** A limit per IK does not protect against creating new IKs. The node-wide quota (13.2) bounds the number of requests accepted by the buffer to 20 per 3600 s, but does not distinguish a legitimate request from a flood: while a flood of new IKs keeps the quota exhausted, a legitimate request is dropped silently and enters the buffer only on a later retry by Alice. Eviction by the time of receipt prevents a forged `created_at` from protecting a slot, but a later request still evicts an earlier one. Protection of the request buffer rests on the quota, manual verification and manual clearing.
- **The Pending Contacts buffer** is lost on restart.
- **Clocks.** If the clocks are out of sync beyond the window, receiving a bundle is impossible (`ERR_STALE_REQUEST`); the monotonic floor after faulty clocks is reset only manually.
- **Loss of the database by the recipient.** A new bundle requires the recipient to be online; the `msg_id` cache is lost, and messages already read may be shown again after a reset.
- **Key Retention** widens the window of compromise for unused keys and increases storage size.
- **KEK.** Cryptographic erasure protects only while the KEK is unknown; if the KEK is compromised (password, memory dump), copies of blobs encrypted with keys derived from the KEK can be recovered.
- **FTL/WAL.** Nulling the payload and deleting keys do not guarantee physical erasure on an SSD.
- **Cold start.** Until the password is entered, the node is unavailable to contacts.

---

## 16. Discrepancies between the draft and the design log

Under all items, the specification records the layout of the draft; sizes and offsets were not changed.

- **P1. `count` in `RES_BUNDLE` and `ACK_BUNDLE`. Closed.** Draft version 1794764527-853e gave `count` as 1..100 with variable length; the design log fixed `count = 100`. Draft version 1794767207-32e2 was brought to `count = 100` in all sections (1, 2, 4, 5); the specification follows it. No discrepancy between the draft and the log remains for `count`. In `RES_CONTACT` the draft and the log agree (fixed at 100).
- **P2. Status of the draft.** The draft header reads: "Not approved · Encoding not started". The log: "Approval of the format draft (status 'Approved')" with the encoding boundary for the parser.
- **P3. The note "Point for decision" in section 5 of the draft.** Closed per the log. It is recorded in the specification as "Rule (approved)" (section 6); the draft was not changed.
- **P4. The note "Open questions" in section 6 of the draft, items (a)–(c).** Closed per the log: (a) `ERR_EXPIRED` network/local; (b) `epoch_id`; (c) signer verification.
- **P5. The note in section 3 of the draft "Deviation from the owner's decision"** (the label `"MYRTANA-v2"` instead of `"REQ_BUNDLE"`). The deviation has been approved per the log; the note is obsolete.
- **P6. Section 7 of the draft** lists the definition of `KEY_ID` as "not described and blocks encoding". Per the log, `KEY_ID` is approved.
- **P7. The introductory box of the draft** lists only `REQ_BUNDLE`, `RES_BUNDLE`, `ACK_BUNDLE` and errors, although sections 8–10 also describe `0x00`, `0x04` and `0x05`.
- **P8. Outdated numbers in the log (the log against itself; the last decision that matches the draft applies):** the AAD of 69 bytes and `flags` at offset 68 were replaced by 77 bytes, `created_at` 68..75, `flags` 76 (log entries 3046–3051); `created_at` "69..76" was cancelled by the correction 3046; the signature of `REQ_BUNDLE` over 82 bytes was replaced by 84 bytes, and later by 116 bytes when the recipient `IK_B` was added (pre-audit item M1, section 4).

---

## 17. Open questions

### 17.1. Argon constants (block approval)

Approved by the owner, with the Argon review (approval of the constants of section 17.1, 2026-11-15):

- `recv_window` (`W`) = 604800 s (7 days); `queue_days` (`Q`) = 518400 s (6 days); `clock_drift` (`D`) = 300 s; `L_max` (delivery timeout) = 120 s.
- Invariant: `Q ≤ W − (D + L_max)`. Check: 518400 ≤ 604380, margin 85980 s.
- `WINDOW_MARGIN` = 86400 s (`W − Q`).
- `EPOCH_MAX` (`E`) = 50. Valid `msg_index` values are `1..50`; `msg_index = 0` is discarded; `msg_index > 50` gives `ERR_EPOCH_EXCEEDED` (section 12.4).
- Key storage scheme — Scheme B (section 11.6).
- Argon2id (RFC 9106, version 0x13): `m` = 65536 KiB, `t` = 3, `p` = 4, salt 16 bytes, key 32 bytes.

### 17.2. Layout and receipt

- Closed: `count` is fixed at 100 in `RES_BUNDLE` and `ACK_BUNDLE` (P1, section 5).
- Closed: non-zero reserved bits of `flags` are rejected in all packets where they exist: `DATA_ENVELOPE` (0x00, bit 0 — `IS_EPOCH_INIT`), `REQ_BUNDLE` (0x01, bit 0 — `HARD_RESET_FLAG`), `RES_BUNDLE` (0x02, bit 0 — `RESET_FLAG`), `ACK_BUNDLE` (0x03, bits 0–1).
- Closed: `ack_kind` accepts only `0x00` (NEW) and `0x01` (DUPLICATE); any other value is discarded.
- Semantics of `RESET_FLAG` in `RES_BUNDLE`: when Bob sets it and how Alice checks it (the log describes it only for an emergency reset); the connection with the `HARD_RESET_FLAG` of the request.
- When `REQ_BUNDLE` is answered with `RES_BUNDLE`, and when with an `ACK_BUNDLE` carrying a bundle block.
- The definition of `IK_A` in the signed data of `ACK_BUNDLE`: the draft gives no separate sentence; accepted: the addressee of the packet.
- `ERR_STALE_REQUEST` and the order of checks: the error requires a valid signature, while the window is checked before the signature, and packets from far in the future are discarded before it. It is not recorded for which deviations of `created_at` the signature is still checked and a response is sent.
- Behaviour of Alice on `ERR_RATE_LIMITED`: how `retry_after_s` relates to the backoff schedule, and the upper bound of the value.
- The race between the Hard Reset confirmation and `pending_requests` — closed, see section 12.6 (a new valid request with a new `nonce_A` overwrites the pending confirmation).

### 17.3. Cryptography of epochs and DATA_ENVELOPE (approved by the owner, 2026-11-16)

The primitives are only those already accepted in the project: X25519, Ed25519, ChaCha20-Poly1305, HKDF-SHA256. There are no new primitives.

- **HPKE (variant B).** RFC 9180, `mode_base = 0x00`; in `suite_id`: `KEM = 0x0020` (DHKEM(X25519, HKDF-SHA256)), `KDF = 0x0001` (HKDF-SHA256), `AEAD = 0x0003` (ChaCha20-Poly1305). HPKE is used only for the KEM and `context.export()`; the HPKE AEAD is not used for messages. Verification is against the public RFC 9180 vectors, Appendix A.2.1 (ChaCha20Poly1305).
- **Epoch root (when `IS_EPOCH_INIT = 1`).** `info = "myrtana-v2-epoch-init" || IK_S || IK_R || epoch_id || KEY_ID`; `SetupBaseR(enc, pre-key private key, info)`; `epoch_root = context.export("myrtana-v2-epoch-root", 32)`.
- **Epoch chain.** `CK_0 = HKDF-Extract(salt = epoch_id, IKM = epoch_root)`. After that only `HKDF-Expand` from the current `CK`, without a repeated Extract. `CK` is used as the PRK in `HKDF-Expand(CK_{i-1}, …)`; per RFC 5869 this is permissible, because `CK` is a uniform key (obtained from HKDF-Extract/HKDF-Expand). For `i = 1..50`: `MK_i = HKDF-Expand(CK_{i-1}, "myrtana-v2-msg-key" || BE16(i), 32)`; `CK_i = HKDF-Expand(CK_{i-1}, "myrtana-v2-msg-chain-next" || BE16(i), 32)`. `MK_i` is derived first, then `CK_i`; `CK_{i-1}` is erased after `CK_i` is derived — where possible (see "Erasure in memory").
- **Nonce and AEAD of a message.** `nonce_i = HKDF-Expand(MK_i, "myrtana-v2-msg-nonce", 12)`; `ciphertext || MAC = ChaCha20-Poly1305.Seal(key = MK_i, nonce = nonce_i, aad = header[0..76], plaintext)`. `MK_i` and `nonce_i` are erased after use — where possible (see "Erasure in memory").
- **How `msg_index` and `KEY_ID` enter.** `msg_index` enters `MK_i` and `CK_i` through `BE16(i)` and is covered by the signature of `IK_S`. `KEY_ID` enters the HPKE `info` only when `IS_EPOCH_INIT = 1`; it is not in the AAD, and it is covered by the signature.
- **Forward skip (approved by the owner).** The recipient keeps `last_msg_index` and `CK_last`. For a packet with `msg_index = j > last_msg_index`, the chain is advanced from `CK_last` to `CK_j` (no more than 49 HKDF steps); `MK_j` is verified by the MAC. Intermediate `MK` values are neither derived nor stored; intermediate `CK` values are erased where possible (see "Erasure in memory") and are not stored. `CK_j` and `last_msg_index = j` are fixed only after the AEAD/MAC check succeeds; on failure the state does not change. The signature of `IK_S` is checked before the advance. Packets with `msg_index <= last_msg_index` are discarded silently. Skipped keys are not stored.
- **Processing of `IS_EPOCH_INIT`.** Payload: `KEY_ID` (4 B) || `enc` (32 B) || `ciphertext || MAC` (at least 16 B). Order: payload length; signature of `IK_S`; lookup of the pre-key `(IK_S, KEY_ID)` in `prekeys`. Usable are pre-keys in status `ACTIVE` and in status `DEPRECATED` within the period (`604800 s + 300 s` from `deprecated_at_ms`). The mark `deprecated_at_ms` is the moment the new bundle was issued, at which the pre-key was moved to `DEPRECATED` (11.6). The boundary is inclusive: the period has expired when `now > deprecated_at_ms + 604800000 + 300000` (ms); at `now` equal to the boundary the pre-key is still usable. The absence of a row, status `USED`, and status `DEPRECATED` with an expired period give `ERR_KEY_LOST`. A damaged mark `deprecated_at_ms` is not `ERR_KEY_LOST` but `DROP STORE_FAILED` (see "Conditions for `ERR_KEY_LOST`"). The epoch root is derived; the record `epoch_keys` is created only after the first message (`msg_index = 1`) has been checked successfully. A repeated `IS_EPOCH_INIT` with the same `epoch_id` is discarded without changing the state. The pre-key used for the init is spent per 12.1.
- **Storage of `epoch_keys` (`keys.sqlite`).** In the code the column and the parameter are called `contact_id`; for `epoch_keys`, `contact_id` ≡ `IK_S` (32 bytes, the IK of the sender of `DATA_ENVELOPE`), in all places: the wrapper, the AAD, `row_mac` (clarification following the reviewer's remark, 2026-11-17). A row per pair `(IK_S, epoch_id)`: the current `CK`, `last_msg_index`, the time of last activity `last_active_ms` (Unix, ms; the local time of receipt on every epoch write), and the epoch creation time `created_at_ms` (Unix, ms; the local time of receipt of the first message of the epoch, written once at the first write and not changed afterwards; needed by garbage collection per 11.6). `epoch_root` and `CK_0` are not written to disk and are erased in memory where possible (see "Erasure in memory"). The blob of `CK` is encrypted with ChaCha20-Poly1305 under the wrapper of 13.7, item 2, with `info = IK_S || epoch_id` (instead of `KEY_ID`); `AAD = IK_S || epoch_id || BE16(last_msg_index) || BE64(last_active_ms) || BE64(created_at_ms)`. The column `row_mac BLOB NOT NULL CHECK (length(row_mac) = 32)` (format version 1, modelled on `prekeys` and `alice_pool`, 13.7 item 4): `row_mac = HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-epoch-row" || IK_S || epoch_id || BE16(last_msg_index) || BE64(last_active_ms) || BE64(created_at_ms) || BE64(ver) || nonce || ciphertext)`, where `nonce` is 12 B and `ciphertext` is 48 B; `ver` is the row version counter, 8 B BE: `1` when the row is written, `+1` at each change of the row; `ver` is written in the same UPDATE as the other columns of the row. `row_mac` is recomputed at every epoch write and checked at every row read (`epoch_get`, `epoch_last_active`) before decryption, by a constant-time comparison; on a mismatch — `RowMacError`. The rows of `epoch_keys` are linked by a MAC of the table state: `state_mac = HMAC-SHA256(STATUS_MAC_KEY, "myrtana-v2-epoch-state" || number of rows (8 B, BE) || row_mac_1 || … || row_mac_n)`, the rows in ascending order of (IK_S, epoch_id), byte by byte; stored in `meta` (`epoch_keys_state_mac`). It is recomputed in the same transaction as any write to `epoch_keys`, and checked when `KeyStore` is opened, when a row is read, and before each write. A mismatch is `RowMacError` or a refusal of the operation; on receipt of `IS_EPOCH_INIT` and of epoch messages it is `DROP STORE_FAILED` without a change of state. A substitution of any column of the row, including `row_mac`, without recomputation gives `RowMacError`; the AAD remains the second line of defence for the blob. **Protection against rollback of a row.** A rollback of a row to a previous valid pair `(CK_old, last_msg_index_old)` is detected through `ver` and `state_mac` (see above). The accepted residual risk is a rollback of the whole `epoch_keys` table together with `epoch_keys_state_mac` to one previous moment (with local file access and without the KEK) — section 5 of the plan.
- **Erasure in memory — where possible.** There is no guarantee of erasing secrets from process memory. Only values that the code holds in mutable buffers (`bytearray`) are erased: the private pre-key after HPKE, `epoch_root`, `CK_0`, `CK_i` (including intermediate ones during forward skip), `MK_i`, `nonce_i`; the KEK and MAC keys — when the store is closed. The residues that are not erased and live until garbage collection are: (1) `bytes` returned by `hpke` and by the `cryptography` library (the DH shared secret, the export secret and the result of `context.export()`, the decrypted pre-key blobs and `CK` from `keys.sqlite`); (2) copies of the KEK created by `_check_bytes` on every derivation of a wrapper and of the MAC keys, and similar copies of other secrets at the input of the store and of `hpke`; (3) intermediate `bytes` inside `derive` and `hmac` (the results of HKDF-Extract and HKDF-Expand, from which copies in `bytearray` are taken; the blocks `T(i)`; the internal state of HMAC and AEAD). The residual risk — section 15 ("KEK") and section 5 of the plan.
- **Conditions for `ERR_KEY_LOST` (0x13).** Returned after the signature and window checks. When `IS_EPOCH_INIT = 1`, the conditions are listed separately: (1) the pre-key row `(IK_S, KEY_ID)` is absent from `prekeys`; (2) the pre-key is in status `USED` (12.1); (3) the pre-key is in status `DEPRECATED` with an expired period (`604800 s + 300 s`; the collector of 11.6 has not yet deleted the row). When `IS_EPOCH_INIT = 0`, the absence of `epoch_keys` for `(IK_S, epoch_id)` is a refusal without a network response: `ERR_KEY_LOST` is not sent, because the envelope carries no `KEY_ID` and the field `key_id` (section 9) has nothing to be filled with; the sender receives no answer and waits for a timeout; recovery of the epoch by the sender is in 12.4, "Recovery of the outgoing epoch" (P1–P4). Such a refusal does not consume the common 10-minute window `_err_allowed` for the `IK`: the window limits the frequency of outgoing signed responses, and here there is no network response; otherwise a silent refusal for an epoch envelope would suppress `ERR_KEY_LOST` for the next `IS_EPOCH_INIT = 1` from the same sender within 10 minutes. A MAC or AEAD error is not `ERR_KEY_LOST` but a silent reset. Likewise, an invalid HPKE `enc` (a DH error, an invalid point) is handled by a silent reset (`DROP BAD_MAC`), without `ERR_KEY_LOST`: the pre-key is found and usable, but the epoch root cannot be derived; the `epoch_keys` row is not created, and the pre-key is not spent. Conditions (1)–(3) do not apply to this case. A damaged time mark in a `prekeys` row (`deprecated_at_ms`) is not part of these conditions: `ERR_KEY_LOST` is not sent, and `DROP STORE_FAILED` is returned (13.7, item 4, check of `row_mac`/`state_mac`); the sender receives no answer and waits for a timeout. The response is sent within the common 10-minute window `_err_allowed` for the `IK` (section 9).
- **Failure of a pool write on `ACK_BUNDLE`.** As for `RES_BUNDLE` (12.2): rollback of the whole transaction (closing `outbound_pending`, burning `nonce_A`, status transitions, writing the pool), `DROP STORE_FAILED`, `nonce_A` is not burned.
- The TTL of the recipient's `msg_id` cache.
- Test vectors: Ed25519 (negative), Safety Number, the parser — not yet prepared.

### 17.4. Safety Number

- Closed: byte-by-byte lexicographic comparison of keys when sorting `min`/`max` (section 10, step 2).
- Display format: block separators and their placement on the screen.
- Negative vectors for non-canonical `R` and `A` (except `S`) — a task of encoding and testing `crypto\v2` (mandatory), not a blocker for the text.

### 17.5. Identity and transport

1. Authentication of the `.onion` address is provided by the Tor v3 transport when the Rendezvous connection is established. The signature by `IK` in `RES_BUNDLE` and `RES_CONTACT` confirms ownership of `IK` in the existing format; the signature format does not change.
2. The binding of `IK` to the `.onion` address is kept in the recipient's contact database:
   - import of a card `(onion_address, IK_pub)`: if the `IK` in a packet from this address does not match `IK_pub`, or does not pass the standard signature, the packet is rejected and the connection is closed;
   - TOFU per `.onion`: after the first `RES_BUNDLE` or `RES_CONTACT` with a successful standard signature, `IK_pub` is pinned to the address in the local database; for verification the terminal shows the standard Safety Number (section 10); a change of `IK` for an address is blocked, except by an explicit manual Hard Reset;
   - format of the card: 106 Base32 characters (66 bytes: the `.onion` key 32 B, `IK_pub` 32 B, checksum 2 B) and a QR code with the same content; the import of a card is manual;
   - the import of a card and the TOFU pin require manual confirmation of the Safety Number (section 10); without confirmation no pin is created;
   - if the card does not match the packet, the `nonce_A` of the request is burned; the card remains in force;
   - the block on changing `IK` is checked against the `contacts` table with a MAC check of the row.

**Table `contacts` (address book).** A row means a contact added from a card `(onion_address, IK_pub)` (item 2) and confirmed by the Safety Number. Fields: `ik` (the IK of the contact, 32 B), `onion_address` (the `.onion` address, 62 characters, unique), `display_name` (display name, 1–64 characters; it does not take part in the protocol check, only in display), `added_at_ms` (time of addition, Unix ms), `ver` (1 on addition, +1 on rename) and `row_mac` (32 B) — HMAC-SHA256 with the key `STATUS_MAC_KEY` over the label `myrtana-v2-contacts-row`, `ik`, `onion_address`, `display_name`, `added_at_ms` and `ver`, with a length prefix for the variable fields. Target behaviour: `row_mac` is checked for each row separately, before the row is used; a row with a mismatched `row_mac` is discarded and does not take part in the checking of packets; the MAC of the table state (`contacts_state_mac`, stored in `meta`) is checked when the store is opened; a mismatch is an opening refusal with an integrity error and without field values. *To be implemented as a separate task.*
- Rotation of `IK` and notification of contacts in case of theft of the mnemonic: v2 provides no automatic rotation. The IK and the `.onion` address are derived from the mnemonic, so if the mnemonic is stolen the node is considered fully compromised: the user generates a new mnemonic (new `.onion` and `IK`) and re-binds the contacts out of band. A mechanism of automated revocation, rotation and notification is a deferred task (after the base v2, stage 3+).

### 17.6. Decisions (closed 2026-11-15)

Source: the approved decisions on item 17.6 and the decision on the mnemonic and the v2 core.

1. Stage 1 — only the transport and the application skeleton; cryptography is delivered on the basis of v2. v1 is not completed and not delivered.
2. Acceptance is based on `crypto\v2`.
3. Stage 2 is rewritten for v2: bundles, epochs, error codes and windows follow this specification.
4. The term "ratchet" in v2 denotes an epoch scheme: HPKE to open an epoch and a one-way symmetric chain of steps 1..50 inside the epoch. The Double Ratchet is not used in v2.
5. Stage 3: derivation of the KEK through Argon2id and encryption of `keys.sqlite` under Scheme B — the base storage of v2. Stage 3 includes the mnemonic phrase for the backup and recovery UI, encrypted export and import of contacts, and work with external containers.
6. Mnemonic: generation of the mnemonic, deterministic derivation of `IK` and the onion address (section 13), and derivation of the KEK through Argon2id remain in the base core of v2.

Closed earlier: the threshold for an early bundle request (20), the retry limit per contact (10), the status text "[WAIT_BUNDLE] Waiting for the key bundle…" (12.2, 12.4).

**Closed:** the UI string "The contact is not responding…" — `[ERR_UNREACHABLE] The contact is not responding (retry limit exhausted). The queue is frozen until the node responds or the session is reset manually.` (section 12.3). All items of section 17.6 are closed.

---

## 18. List of placeholders

The values `[ARGON_*]` were entered on 2026-11-15 according to the Argon review and the approved decision (section 17.1); `[TBD_*]` were filled in on 2026-11-15. The rows of the table are kept for references.

| Placeholder | What it denotes | Where used | Who decides |
|---|---|---|---|
| `604800 s (7 days)` | receipt window `recv_window` | 3, 9, 11, 13 | Argon review |
| `300 s` | clock drift tolerance `clock_drift` | 11 | Argon review |
| `518400 s (6 days)` | sender's queue period `queue_days` | 11.5, 12 | Argon review |
| `86400 s` | margin in the invariant `queue_days ≤ recv_window − margin` | 17.1 | Argon review |
| `50` | maximum `msg_index` in an epoch | 3, 9, 12.1 | Argon review |
| `Scheme B` | key and wrapper storage scheme under the KEK, SQLite I/O requirements | 11.6, 17.1 | Argon review |
| `65536 KiB` | Argon2id memory | 17.1 | Argon review |
| `3` | Argon2id iterations | 17.1 | Argon review |
| `4` | Argon2id parallelism | 17.1 | Argon review |
| `[TBD_BUNDLE_LOW_THRESHOLD]` | threshold of remaining keys for an early bundle request | 12.2 | owner; filled in 2026-11-15 |
| `[TBD_CONTACT_RETRY_LIMIT]` | retry limit per contact | 12.4 | owner; filled in 2026-11-15 |
| `[TBD_UI_WAITING_KEYS_TEXT]` | status text "Waiting for keys" | 12.2 | owner; filled in 2026-11-15 |
| `[TBD_HARD_RESET_CONFIRM_RULE]` | rule binding the Hard Reset confirmation to `nonce_A` | 17.2 | owner; filled in 2026-11-15 |
