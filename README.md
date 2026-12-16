# Myrtana

**Speak freely. Stay in control.**

A messenger without a central server. Direct communication over Tor, end-to-end encryption,
and control over your own identity.

- **Version 2.0 (Rust)** is on the `rust-port` branch, in the `rust/` folder.
- **Version 1.0 (Python)** stays on the `main` branch.

No phone number · No central server · Keys stay with you · Transport over Tor

## Download

Version 2.0.0 is on the [Releases](https://github.com/myrtanaproject/Myrtana/releases/tag/v2.0.0)
page: a Windows installer and a Linux package, with SHA-256 checksums in the release notes.

## Manifesto

**The right to speak. The right to silence. The right to be yourself.**

Privacy is a condition of the freedom to think, argue, make mistakes, and change your mind.

**Your conversation belongs to you.** Conversations should not become raw material for someone
else's database. We are building a system that protects message content on the participants'
devices, rather than through trust in a single operator.

**A network without one owner.** Participants run their own nodes and communicate over Tor.
Direct exchange has no central server on which every conversation depends. Each additional
intermediary should have explicitly limited authority.

**The keys are in your hands.** Your recovery phrase restores your identity. We do not keep it
and cannot recover it for you. Losing or exposing it has real consequences, so key management
should be understandable and careful.

**Open code instead of blind trust.** The project is open under AGPL-3.0. Its design can be
read, discussed, reviewed, and changed under the license. Confidence in protection should come
from verifiable properties, testing, and independent review.

**Less data, fewer traces.** Communicating does not require giving away your phone number,
email, or real name. We aim not to collect what we can do without, and to explain clearly which
metadata still remains.

**Honesty over bold promises.** A device can be compromised. A contact can disclose a
conversation. An observer can analyze traffic. Open source alone does not replace an audit, and
a strong algorithm does not prove that the entire system is secure.

**The right to be left alone.** Privacy needs no justification. You decide whom to speak with,
which requests to accept, and when to end a conversation. Nobody should quietly make that
choice for you.

*The code is open. The keys are yours. The conversation is yours.*

## Why Myrtana

- **A conversation without a middleman.** Each person runs their own node. Your conversations
  do not depend on one central database or an account with an operator.
- **Your identity, in your hands.** The keys belong to you. A recovery phrase restores your
  identity, while a password protects the secret data in your local store.
- **Code instead of promises.** An open project under AGPL-3.0. Its protocol is there to be
  studied, checked, and discussed.

## How a message travels

1. **You write.** The message starts on your device.
2. **Your node encrypts.** It creates an envelope for the selected contact.
3. **Tor carries it.** It connects the nodes through an onion service.
4. **Your friend reads.** Their node verifies and decrypts the message.

If your contact is offline, the message waits in your outbox. Independent relays for delayed
delivery are a separate development plan.

## Security without illusions

**What the design provides**

- End-to-end encryption of message content.
- Verification of message signatures.
- Tor connections between nodes.
- Password protection for secret fields in the store.
- A Safety Number to verify your contact.

**What to keep in mind**

- Encryption cannot protect a compromised device, a stolen recovery phrase, or messages shared
  by your contact.
- Traffic timing and volume can reveal information about communication. Tor does not guarantee
  absolute anonymity. An independent audit remains a separate task.
- No external security audit has been done. The release is not code-signed.

## Technical foundations

Myrtana combines published cryptographic primitives, its own envelope protocol, and Tor
transport. Standards describe the algorithms; the security of the whole implementation requires
a separate review.

| Purpose | Mechanism | How it is used |
|---|---|---|
| Key establishment | X25519 · HPKE (RFC 7748 · RFC 9180) | At the start of an epoch, a secret is encapsulated for the recipient's public prekey. Protocol v2 uses the KEM and secret export operations of HPKE. |
| Message encryption | ChaCha20-Poly1305 (RFC 8439) | A 256-bit key and a 128-bit tag. The envelope header is authenticated as AAD; changes to protected data cause verification to fail. |
| Sender verification | Ed25519 (RFC 8032) | Signatures on envelopes and service packets. Strict checks of encodings, the S range, and small-order points precede library verification. |
| Key derivation | HKDF-SHA256 (RFC 5869) | Separate contexts for identity, onion-service keys, and other purposes. Individual message keys are derived within each epoch. |
| Store password | Argon2id (RFC 9106) | 64 MiB of memory, 3 passes, 4 lanes; a 16-byte salt and a 32-byte key. The password protects local secrets and is not sent to your contact. |
| Identity recovery | BIP-39 · 12 words | 128 bits of initial entropy with a checksum. The phrase restores identity keys and the address; history and contacts cannot be restored from the phrase alone. |
| Contact verification | Safety Number | 60 decimal digits derived from the ordered pair of identity keys (PBKDF2-HMAC-SHA512, 5,200 iterations). Comparing them through an independent trusted channel helps verify the pair of keys. |
| Local data | AEAD · row and state MACs | Secret fields are encrypted. Some tables use row and state MACs. This does not mean all metadata is encrypted or that a consistent rollback of the entire database is prevented. |
| Network transport | Tor v3 onion services | Nodes connect through onion addresses. Tor does not eliminate traffic timing and volume analysis or protect a compromised device. |

**Protocol.** The first message of an epoch establishes a secret through HPKE. Later messages use
a symmetric chain. A signature protects the header and payload. This mechanism should not be
equated with the Double Ratchet.

**Delivery.** The `msg_id` identifier links repeated deliveries of one message. While the
recipient is unavailable, the envelope stays with the sender. A verified recipient ACK confirms
receipt.

**In development (not current guarantees of protocol v2):** an X25519 + ML-KEM hybrid, ratchet
development, and an independent audit.

## Authors and standards

Cryptography is built by an open community. Mentioning these authors does not imply their
participation in, audit of, or endorsement of Myrtana.

- **Daniel J. Bernstein and collaborators** — Curve25519, Ed25519, and ChaCha.
  [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) · [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)
- **Yoav Nir · Adam Langley** — ChaCha20 and Poly1305 in IETF protocols.
  [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439)
- **Richard Barnes · Karthikeyan Bhargavan · Benjamin Lipp · Christopher A. Wood** — Hybrid Public
  Key Encryption. [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)
- **Hugo Krawczyk · Pasi Eronen** — HKDF. [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)
- **Alex Biryukov · Daniel Dinu · Dmitry Khovratovich · Simon Josefsson** — Argon2.
  [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106)
- **The Keccak team** — the construction underlying SHA-3 (Myrtana uses SHA3-256 for the
  contact-card checksum).
- **Marek Palatinus · Pavol Rusnak · Aaron Voisine · Sean Bowe** — BIP-39: mnemonic words and
  seed derivation.
- **The Tor Project** — Tor and the onion-service infrastructure used to connect nodes.
  [torproject.org](https://www.torproject.org/)

## Roadmap

Development directions, not promises of features already available. See [ROADMAP.md](ROADMAP.md).

- **Independent mailboxes** — encrypted messages wait for the recipient even after the sender
  disconnects.
- **Introductions (Minental)** — a public front door for contact requests. A private
  conversation starts only after you approve.
- **Post-quantum key exchange** — hybrid key establishment, ratchet development, and independent
  verification.

## Questions

**What is a node?**
It is the part of Myrtana on your device that works with keys, stores data, and connects to your
contacts' nodes over Tor.

**What do the 12 words restore?**
The phrase restores your long-term identity and node address. Message history and the address
book do not return from the phrase alone. Keep it offline and never share it.

**How do I verify a contact?**
Compare the Safety Number over an independent trusted channel, for example in person. A match
confirms that you are comparing the same pair of keys.

**Can it work without a shared server?**
Direct delivery connects the participants' nodes. Both nodes must be available during the
exchange; until then, the envelope stays with the sender.

## Platforms and components

- Platforms: Windows and Linux (x86-64).
- `myrtana-window` — the desktop window.
- `myrtana-server` — the node server that runs in the background.
- Tor is used for all network traffic. Windows packages include Tor 0.4.9.17. On Linux, install
  Tor 0.4.9.16 or newer yourself (see `INSTALL.txt` in the package).
- Bridges are optional and are not enabled by default. The window has a Tor tab for checking the
  connection and for setting bridges.

## Limitations

- Restoring from the recovery phrase does not restore messages or contacts.
- A message can wait for the recipient's keys before it is sent.
- Protection does not cover a device that is taken together with its password.
- The Linux window has not been checked on every desktop environment.

## Build

    cd rust
    cargo build --release -p myrtana-window -p myrtana-server

Tests:

    cd rust
    cargo test --workspace --no-fail-fast

Some cross-check tests compare results with the Python reference; set `MYRTANA_PYTHON` to a
Python interpreter with the reference dependencies installed.

## Repository layout

- `rust/` — the Rust workspace (`myrtana-core`, `myrtana-proto`, `myrtana-store`, `myrtana-tor`,
  `myrtana-window`, `myrtana-server`, and others).
- `docs/` — protocol and design notes.
- `ROADMAP.md` — planned work. Nothing there is a commitment.
- The licence texts of Tor, lyrebird and the Rust crates are shipped in each package.

## Licence

Myrtana is licensed under the GNU Affero General Public License v3.0 (AGPL-3.0). See
[LICENSE](LICENSE).

## Links

- Website: https://myrtanaproject.blogspot.com/
- Email: myrtanaproject@gmail.com
- GitHub: https://github.com/myrtanaproject/Myrtana

## Tor

Tor is a trademark of The Tor Project; all rights reserved.
This product is not endorsed or sponsored by, or affiliated with, the Tor Project.
https://torproject.org
