# frames_231 — the common frame specification of the loopback run (task 231, step 5.8)

Data: `frames_231.json` (the same folder). This file fixes the semantics; both drivers (Rust
`myrtana_proto::loopback`, Python driver of `myrtana_pub`) follow it. Format 2 only
(`myrtana_pub\crypto\v2`). Synthetic data only. No Tor, no sockets.

## 1. Model

Two nodes, `A` and `B`. Each node is one implementation (Rust or Python); a mixed run puts them
on different implementations. Between them — the loopback: two FIFO queues in memory, one per
direction ("toward A", "toward B"). A frame sent by a node is appended to the queue of the
addressee. Nothing is delivered by itself: only the `DELIVER` step takes the head of the queue of
the named node and routes it there. The order is fully given by the steps.

Time: every step has `t` (ms) from `t0_ms`; `system_time = t0_ms + t`. The node uses no other
clock (the TOFU queue `now` is the same value).

Frame labels: every frame put on the loopback gets the label `F<k>` (k = 1, 2, … over the whole
run of a scenario, the prelude included), in the order of emission.

Hash of a frame: SHA3-256 of all its bytes, lowercase hex (64 characters).

## 2. Determinism (what fixes the bytes)

* IK / onion keys: `ik_seed`, `onion_seed` of `nodes` (Ed25519 seeds). IK = Ed25519 public key of
  `ik_seed`. The onion address of a node (for `PIN`) = the onion v3 address of the Ed25519 public
  key of `onion_seed` (`card.onion_address_from_pubkey`). The display name = `nodes.X.name`.
* `nonce_A` of REQ_CONTACT, `msg_id` and the text of messages: `nonces`, `msgs` of the JSON.
* Ed25519 signatures are deterministic.
* Every random draw of a node takes bytes from its DRBG stream:
  `block_i = SHA3-256(b"myrtana-231-drbg" || name || BE64(i))`, `name` = `A` or `B` (ASCII),
  i = 0, 1, …; the blocks concatenated form the stream; a draw of n bytes takes the next n bytes.
  The stream survives `RESTART` (it is the "OS random", not the node state). The draws, in order:
  - RES_CONTACT issue (`ACCEPT_CONTACT`): for each of the 100 keys — Key_ID (4 bytes; a Key_ID that
    is already taken by the contact or drawn before is skipped and drawn again), then the X25519
    private key (32 bytes, raw; the public key is X25519(raw) with the standard clamping);
  - a new sending epoch (`PUMP` without the sending state, or after index 50): `epoch_id` (16),
    then the HPKE ephemeral private key (32);
  - a new TOFU request in the queue (`DELIVER` of RES_CONTACT that needs TOFU): the request id
    (16 bytes, the id is their lowercase hex).
  Nothing else draws (the store AEAD nonces of a node are its own business: they never reach a
  frame or the journal).

## 3. Operations (`op`)

Each step is executed by `node`; `peer` is the other node. "res" is the result string of the
journal; "ev" — the event codes in order; frames sent go to the loopback.

| op | what the node does | res |
|---|---|---|
| `REQ_CONTACT` | `open_request(REQ_CONTACT=4, nonce, peer_ik=None, system_time)` (the floor of the own IK raised, `pending_insert(nonce, 4, NULL, now, now + W)`), then REQ_CONTACT (138 B) with `created_at = system_time`, signed by own IK, sent to `peer` | `OPEN` |
| `DELIVER` | head of the queue toward `node` taken and routed by type (section 4) | by type |
| `ACCEPT_CONTACT` | the user "Accept" of the REQ_CONTACT received earlier with `nonce` (the bytes kept by the node since its `DELIVER`, memory only): `issue_res_contact(req, system_time)` (is_known_contact = store `has_contact`); on ACCEPT the slot `nonce` of `PendingContacts` removed, RES_CONTACT sent to the sender of the request | `ACTION/REASON` (`KNOWN_CONTACT` for that refusal; no request kept — `NO_REQUEST`) |
| `TOFU_ANSWER` | the first request of the TOFU queue (`pending()`), `tofu_answer(id, accept, system_time)` (accept=true: the full `check_res_contact` again, confirmation only for the IK shown; the slot closed, NO contact written — owner's decision for 230) | `true` / `false`; empty queue — `NO_TOFU` |
| `CONFIRM_KNOWN` | `confirm_res_contact(ik=peer, system_time)` of ProtocolA (scenario B, the saved RES_CONTACT of a known IK, by the explicit user command) | `ACTION/REASON` |
| `PIN` | the explicit caller step after an accepted RES_CONTACT with `nonce` (format 2 leaves "the pool of 100 keys and the pinning of the IK to the caller"): ONE store transaction — `address_book_add(peer_ik, onion(peer), name(peer), system_time)`, then `alice_store_pool(peer_ik, nonce, the 100 (Key_ID, public) of that RES_CONTACT, system_time)`. Only if that RES_CONTACT was accepted on this node (ACCEPT of `check_res_contact`, `TOFU_ANSWER` true or `CONFIRM_KNOWN` ACCEPT), else nothing | `OK` / `NOT_ACCEPTED` |
| `ENQUEUE` | `core_entry._enqueue_in_node`: `peer` not in the address book — `NOT_IN_CONTACTS`; else ONE transaction: `SendQueue.enqueue(peer, msg_id, system_time, text)` and `messages_put(peer, msg_id, OUT, SENT, system_time, text)` | `QUEUED` |
| `PUMP` | one `core_entry._next_in_node(peer, system_time)` (section 5); a frame goes to `peer` | `SEND <m>` / `SENT <m>` / `EMPTY` / `NO_KEYS <m>` / `TERMINAL` |
| `DUPLICATE` | the loopback (not the node): a copy of the head of the queue toward `node` inserted right after the head (a new label, the same bytes) | `DUPLICATED` |
| `LOSE` | the loopback: the head of the queue toward `node` removed and not delivered (the frame is logged in `in`) | `LOST` |
| `RESTART` | the node closes everything (store handles, `EpochSender` state, TOFU queue, `PendingContacts`, rate limiter, envelope cache, kept REQ_CONTACT / RES_CONTACT bytes) and opens its store again from the file; the own seeds are read back from the store (`node_seeds`). Frames on the loopback stay | `RESTARTED` |

## 4. `DELIVER` by frame type (`link.Link.route`)

* REQ_CONTACT: `check_req_contact` (not ACCEPT — `DROP_CONTACT_REJECTED`); a known IK_A
  (`address_book_has` or `has_contact`) — `DROP_KNOWN_CONTACT`; the limiter
  (`DROP_RATE_LIMIT` / `DROP_NODE_QUOTA`); else `PendingContacts.admit(ik_a, nonce, created_at,
  received_at=system_time)`. res = `PENDING_ADMIT/<ADDED|DUPLICATE|…>` or the drop code. The bytes
  of the request are kept by nonce for `ACCEPT_CONTACT`. No reply.
* RES_CONTACT: `check_res_contact` with `tofu_enqueue` (the TOFU queue; event `TOFU_PENDING` /
  `TOFU_QUEUE_REFUSED` first). res = `ACTION/REASON`. The bytes are kept by nonce (for `PIN`).
* DATA_ENVELOPE: the sender gate (`is_known(ik_s)`: `address_book_has` or `has_contact`; else
  `DROP_UNKNOWN_IK`), then `receive_envelope(data, system_time)` (ProtocolA with the ACK signer =
  own IK). res = `ACTION/REASON`, on ACCEPT + ` text=<plaintext utf-8>`. The ACK (ACCEPT: NEW,
  REPLY_ACK: DUPLICATE) is sent back to the sender.
* ACK_BUNDLE: `check_ack_bundle(data, system_time)` (no bundle block in these scenarios), then as
  `core_entry._reply_in_node`: the `outbound_pending` record of its msg_id is CLOSED and the queue
  row exists — the row deleted and the chat row OUT → DELIVERED (`sent=1`), else `sent=1` (as `core_entry._reply_in_node`: on CLOSED — SENT unconditionally).
  res = `ACTION/REASON sent=<0|1>`.
* another type — `DROP_TYPE`.

## 5. `PUMP` (`core_entry._next_in_node`, driver model)

1. `SendQueue.terminal(peer, system_time)` — `TERMINAL`.
2. The WAITING_KEYS rows of `peer` (`send_queue_list`, order of the store) — none: `EMPTY`.
3. The first row: its `outbound_pending` record CLOSED — the row deleted, chat row DELIVERED,
   `SENT <m>` (no frame).
4. The envelope cached in memory for this msg_id (an earlier `PUMP`, not after `RESTART`) is sent
   again as it is (the same bytes); else `EpochSender.send(peer, msg_id, created_at, text)`
   (`PoolEmpty` — `NO_KEYS <m>`), the `outbound_pending` record OPEN added if there is none, the
   envelope cached. `SEND <m>`.

`RetryCounters` and the repeat schedule (`out.due`) are not modelled: the steps give the time.

## 6. Journal

One line per step, compact JSON (`separators=(",", ":")`, ASCII only: non-ASCII as `\uXXXX`),
keys in exactly this order:

```
{"sc":S,"n":N,"op":OP,"node":X,"t":T,"in":IN,"res":R,"ev":[...],"out":[FR,...],
 "wire":{"A":a,"B":b},"A":STATE,"B":STATE}
```

* `sc` — the scenario id being run (the prelude steps carry it too); `n` — 1-based step number in
  the run (prelude included); `t` — the offset ms.
* `IN` — `null` or the frame taken by DELIVER / LOSE; `FR` — a frame emitted (DUPLICATE: the copy):
  `{"f":"F3","type":"RES_CONTACT","from":"B","to":"A","len":3731,"h":"<sha3-256 hex>"}`;
  types: `DATA_ENVELOPE`, `REQ_BUNDLE`, `RES_BUNDLE`, `ACK_BUNDLE`, `REQ_CONTACT`, `RES_CONTACT`,
  `ERR_RATE_LIMITED`, `ERR_STALE_REQUEST`, `ERR_EPOCH_EXCEEDED`, `ERR_KEY_LOST`, `ERR_EXPIRED`,
  else `0xNN`.
* `wire` — the number of frames waiting toward each node after the step.
* `STATE` of a node after the step (keys in this order):

```
{"contacts":n,
 "prekeys":{"ACTIVE":n,"DEPRECATED":n,"USED":n},
 "pool":{"AVAILABLE":n,"DEPRECATED":n,"USED":n},
 "rx_epochs":[[peer,epoch_id_hex,last_msg_index],...],
 "tx_epoch":null | [epoch_id_hex,last_index],
 "messages":[[peer,m,direction,status],...],
 "queue":[[peer,m,status],...],
 "outbound":[[m,peer,status],...],
 "pending":{"<nonce label>":0|1,...},
 "phr":n,"nonce_cache":n,"rejected":n,"msg_ids":n,"tofu_q":n,"pc":n}
```

  - counts by `SELECT status, COUNT(*) … GROUP BY status` (all three statuses, zeros included);
  - `rx_epochs`: `SELECT contact_id, epoch_id, last_msg_index FROM epoch_keys ORDER BY contact_id,
    epoch_id`; `messages`: `SELECT contact_ik, msg_id, direction, status FROM messages ORDER BY
    contact_ik, msg_id`; `queue`: `SELECT contact_id, msg_id, status FROM send_queue ORDER BY
    contact_id, msg_id`; `outbound`: `SELECT msg_id, peer_ik, status FROM outbound_pending ORDER
    BY msg_id`;
  - `peer` — `A` / `B` for the IK of a node, else the lowercase hex of the IK; `m` — the message
    label of `msgs` for a known msg_id, else hex; `epoch_id_hex` — lowercase hex;
  - `tx_epoch` — the in-memory sending state of `EpochSender` toward the other node;
  - `pending` — `pending_get(nonce)` is not None, for every nonce of `nonces` owned by this node,
    in the order of the JSON;
  - `phr`, `nonce_cache`, `rejected`, `msg_ids` — `COUNT(*)` of `pending_hard_reset`,
    `nonce_cache`, `rejected_contacts`, `msg_id_cache`; `tofu_q` — the length of the TOFU queue;
    `pc` — the length of `PendingContacts`.

The `expect` of a step (res, ev, the emitted frames as `[type, to, len]`) is the expectation of
the specification; a driver reports a difference separately, not in the journal. The hashes are
an output: the journals of Rust↔Rust, Python↔Python and the mixed runs must be equal line by line.
