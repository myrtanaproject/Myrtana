# Myrtana v1 threat model

Status: stage 1, updated together with the v1 protocol specification. **v1 is mode S only.** The ratchet, MAC and deniability were moved to v2 and do not apply to v1. The threat model of the earlier GnuPG-based design is kept for the archive and does not describe v1.

## 1. What we protect

| Asset | Where | Protection |
|---|---|---|
| Message text | in the envelope, in the sender's queue, in the node's history | session key `K_s` + AEAD (mode S); history in the volume |
| Ed25519 identity key | volume `V:` | the volume is encrypted; closed while the volume is not mounted |
| Onion key of the node | volume `V:` | same; the address changes if it is lost |
| Contact list and fingerprints | volume `V:` | same |
| Fact of correspondence and its participants | visible to the correspondents and to the Tor network | not fully protected (section 4) |
| Volume password and account passwords | with the person; never written anywhere | not stored in project files |

## 2. Adversaries the model considers

| Code | Who | What they can do | Protection |
|---|---|---|---|
| A1 | passive network observer (ISP, Tor bridge) | see traffic, frame sizes and timing | Tor; frames padded to 1024 bytes; text encrypted |
| A2 | attacker who knows the node's onion address but is not a correspondent | connect and send junk | Tor client authorization (a v1 setting, enabled by default for confirmed contacts); the handshake is signed with the identity key; messages without confirmation are not accepted |
| A3 | a substituting node (MITM on the path to the onion service) | substitute replies, try to impersonate a correspondent | transcript signed with the identity key together with the onion address; fingerprint check during verification; pre-keys are released only after the contact is verified |
| A7 | attacker who has obtained pre-keys (a correspondent or a node impersonating one) | obtain pre-keys and prepare a forgery of the first message | pre-keys are released only to a confirmed contact after the handshake (protocol 4.3); there is no HSDir and no public key directory, so pre-keys are not visible to everyone |
| A4 | a correspondent who has become an attacker | send forgeries, replays, junk | an Ed25519 signature on every envelope (mode S); `sender_id` check; a replay is rejected by `msg_id` |
| A5 | resending or interception of an old envelope | replay messages | age limit by `recv_window` (7 days by default) and 300 s for a live envelope; a cache of accepted (`sender_id`, `msg_id`) with a record lifetime of `recv_window`. Limitation: cache protection holds only until the node restarts — the cache is in memory, so after a restart an envelope from within the `recv_window` may be accepted again. A disk-backed cache is a separate task and is required before stage 3 is accepted |
| A6 | a stolen closed volume | read history and keys | the volume is encrypted; keys are not stored outside the volume |

## 3. What is protected and to what extent

- **Confidentiality of content.** Protected against A1–A6, while the volume is closed and `K_s` is not compromised.
- **Forward secrecy — only at the session level (mode S).** All messages of one session are encrypted with one key `K_s`. Compromise of `K_s` opens the whole session, including earlier messages of that session. A new session appears on reconnection with a new pre-key exchange.
- **There is no recovery after compromise in v1.** Protection is restored only by the next session. There is no forward secrecy for individual messages in v1 (no ratchet), and none is claimed.
- **Authenticity of the correspondent.** Protected by fingerprint verification and by the signatures of the handshake and the envelopes. Without verification the contact is not confirmed, and messages are not sent to it.
- **Integrity.** Changing any byte of an envelope breaks the signature or the AEAD; the envelope is rejected before it is shown.
- **Replay.** Replaying one envelope produces the neutral note "already shown, skipped"; the text is not shown.

## 4. What is NOT protected

- **The fact of correspondence.** The correspondent knows that you are writing to each other and sees the timing and size of frames (to within 1024 bytes). The Tor network sees timing and volume. v1 does not attempt to hide the fact of communication itself.
- **Timing metadata.** The send time of an envelope (`created_at`) is visible to the recipient and to the network through frame timing. Precision is seconds.
- **The list of correspondents.** The node you write to knows your onion address and identity key. Client authorization limits who can see that the node is online, but not whom you write to.
- **The machine's administrator.** Administrator rights allow reading the memory and files of processes. The administrator is outside the threat model. The window account without administrator rights protects against unprivileged processes, but not against the administrator (accepted risk, recorded 2026-11-13).
- **Processes of the `alex` account (accepted risk, decisions of 18:52, 19:03 and 07:33).** Any process of the `alex` account can connect to the channel between the window and the core if the SID in the DACL matches. The `alex` account is a member of the Administrators group. The channel boundary protects against unprivileged processes of other accounts, but not against processes of the `alex` account. The risk is accepted knowingly and has not been removed.
- **The channel owner and administrator privileges (accepted risk, decision 07:47).** The owner of the named channel remains the core account; the DACL does not set an owner, and the core account can change the channel's DACL. Administrator privileges (`SeTakeOwnership`, `SeDebug`) allow bypassing the channel's DACL, so the channel is not protected against the administrator. Recorded as an accepted limitation; a third SID was not added to the DACL.
- **A thread that fails in `RevertToSelf` — closed by variant 1, awaiting acceptance of step B (decisions 07:58 and 08:09; review and tests of 08:01).** The SID check and impersonation are performed in a one-shot thread for each connection. A failure of the revert ends that thread, and with it the impersonation; the server's main thread does not call `ImpersonateNamedPipeClient`. The connection is closed, the error is written to the log, and the core keeps running. Confirmed by the tests `test_revert_failure_happens_in_worker_and_calling_thread_stays_clean` and `test_revert_failure_closes_connection_and_logs_error`. A real failure of `RevertToSelf` on a live system has not been tested. **Residual risk (2026-11-18, on the reviewer's recommendation):** a stuck system call (`OpenThreadToken`, `GetTokenInformation`, `RevertToSelf`) cannot be cancelled; such a thread remains impersonating the client until the call returns. The risk is bounded by counting leaks and the limit `PEER_SID_LEAK_LIMIT` = 5. Caveat: when the revert fails, the thread closes the connection while impersonating the client and may write to the log on the client's behalf; this is to be fixed by a separate task (threat model status: "closed in substance, with residual risk").
- **A hung SID-check worker thread — not closed (the reviewer's decision at review, 08:01).** If the check does not finish within `PEER_SID_TIMEOUT_S` (10 s), the main thread closes the channel handle while the worker thread may be inside a call that uses it. The hung thread lives until the process exits, possibly while impersonating the client. The probability is low but not zero. The 10-second SID-check timeout was approved (decision 08:09). A rework under variant A (decision 08:17) has been made in the code and awaits acceptance of step B. Residual risk of variant A (decision 08:17, item 3): if the worker thread hangs completely, the channel handle, the thread handle and the thread leak until the process exits; the client of a leaked connection receives no disconnect; the number of leaks is not limited.
- **Impersonation by a leaked thread — not closed (decision 09:21, item 2).** A thread that did not finish after cancellation may remain impersonating the client (identification level). Other server threads are not affected. There is no decision on closing this.
- **Leak limit — 5 (decision 09:23; implementation as a separate task).** This limits the number of leaks; it does not close the risk: on the fifth hung connection the channel stops accepting clients until the core is restarted.
- **The channel process under the core account — accepted risk of stage 0 (decision 09:45, item 2).** The channel process runs under the `myrtana-core` account. If the frame parser has a bug when handling frames from the window, an attacker gets the rights of the core account, including access to keys and history. Variant B (a separate `myrtana-chan` account) — before protocol v1 starts receiving messages (decision 09:45, item 3).
- **Residual risks of the channel process (review of 10:13; decisions taken: 05:24, 05:33, 05:35, 06:04, 06:25).** A ping does not detect a hung window-service thread: such hangs are closed only by the leak limit. Silence of the core: the channel process reports `CORE_UNAVAILABLE` to the window when the core is silent for more than 10 s (timeout approved, decision 06:25; implemented). The `STATUS` command is answered by the channel itself and does not depend on the core's silence. A failure is detected lazily, when the window makes a request, without a separate timer: a window that asks nothing will not learn of the core's silence (limitation, decision 05:24). The launch label of the child process protects against confusion between launches, not as a security boundary against another process of the same account. There is no forwarding to colony-core in stage 0 (decision 05:33, item 4): `colony-core` and `--core-pipe` were removed from the code. The leak limit is total per core launch (variant A, decision 05:35). `colony-ctl` is not counted toward the limit; shutdown through it always works (decision 05:33, item 5).
- **Open volume.** While the volume is mounted, its contents are available to any process running with the rights of the user who owns the volume. Locking happens on unmounting.
- **Hibernation and the paging file.** Keys and text in memory may get into `hiberfil.sys` and the paging file while the volume is open. Protection is provided by the OS (disabling hibernation, encrypting the paging file), a task for the person in an administrator session. It is not automated by the client.
- **Python memory.** Erasing keys from memory is done "as far as possible". There is no guaranteed erasure from Python: objects may be copied by the garbage collector and by the library.
- **A compromised device while the volume is open.** Malware running with the user's rights sees open keys and text. Outside the threat model.
- **Global observer of Tor.** Correlation of traffic between nodes is possible when both ends are observed. Outside the threat model.
- **There is no deniability (decision of 06:59).** The Ed25519 signature on each envelope proves authorship: a correspondent to whom you wrote can show a third party that the message was signed with your key. This is an accepted limitation of v1. In v2, deniability is the goal of mode R (a MAC instead of a signature), but this has not been verified and is not part of v1.

## 5. Limitations accepted by decision

- There is no shared server. Offline delivery works through the sender's queue; a message does not reach the recipient until both nodes are online at the same time, or until the sender retries. The queue period `queue_days` is 7 days by default and is configurable by the user.
- A longer period (`queue_days` or `recv_window`) widens the window for resending old envelopes (A5) and the amount of data the sender keeps. Limits: 2–14 days, default 7 (decision of 2026-11-14).
- The first message is sent only when both nodes are online and the pre-keys have been exchanged. Without HSDir there is no public directory of pre-keys: the first message depends on the correspondent's availability. This is the price of not using HSDir and is recorded as a limitation.
- Limits on skipped keys do not apply in v1: there is no ratchet (decision of 06:59).
- Loss of the identity key or the onion key means a new introduction with verification. Backups are kept only in encrypted form; their format is a separate task.
- Manual revocation of a key, until there is a key and revocation log (a separate task after group chats).
- There are no group chats, public rooms or 24/7 nodes in v1.

## 6. Assumptions

- Tor works correctly; its client part and onion services are not substituted.
- PyNaCl (libsodium) and `cryptography` 50.0.2 for HKDF are implemented correctly. For HKDF this has been checked against RFC 5869, Test Cases 1–3 (checked 2026-11-14).
- The ratchet is not used in v1, so the security of v1 does not assume it (decision of 06:59). The ratchet check of 06:53, which used a modified copy of libsignal, is not counted as passed; its results were moved to the v2 backlog (the v1 specification, section 11.2).
- The `K_s` scheme and X3DH are an assumption until they are verified against test vectors (question 9 of the protocol).
- The volume password and the account passwords are not disclosed to third parties by the person and are not written into project files.
- The device is not under the control of malware while the volume is open.

## 7. Open questions

1. The threshold for "as far as possible" with memory erasure: is a separate check needed that keys do not remain in byte strings longer than necessary? To be decided by the owner.
2. Protection against hibernation and paging: who checks the OS settings (section 4), and where this is recorded.
3. Confirmation that the administrator is outside the threat model: recorded as an accepted decision and not changed without the owner.
4. Protocol questions closed: 1, 3–8 (decisions of 2026-11-14). Pre-keys at connection time, HSDir not used, envelope signature kept, client authorization in v1, name not transmitted.
5. The ratchet assumption (section 6) was closed by the decision of 06:59: there is no ratchet in v1.
6. The `K_s` scheme and X3DH have not been verified against test vectors (question 9 of the protocol). Until they are verified, the threat model of mode S relies on an unverified session key scheme. A decision is needed: schedule the verification before v1 is released, or release with a caveat.
