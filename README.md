<p align="center">
  <img src="assets/myrtana_logo_tg.svg" width="160" alt="Myrtana logo">
</p>

<h1 align="center">Myrtana</h1>

<p align="center">A serverless, end-to-end encrypted messenger that runs over Tor.</p>

---

## What it is

Myrtana lets two people exchange encrypted messages directly, without a central server. Every participant runs the program on their own computer. There is no account, no phone number and no company that holds your messages.

## What it is for

- Private conversation between two people who have exchanged contact cards.
- Communication that does not depend on a provider: nothing is stored on a server that you do not control.
- A reviewable design: the protocol, the threat model and the test vectors are public.

## How it works

1. **Identity.** A 12-word recovery phrase (BIP-39) creates your identity. The program derives its keys from the phrase and the password you set for the node. The phrase is shown once; write it down.
2. **Contacts.** You exchange contact cards (`myrtana:` text). Each side checks a short safety number, so you can be sure you are talking to the right person.
3. **Transport.** Your node publishes a Tor onion service. Messages travel over Tor between the two onion addresses. No IP addresses are exposed to each other by the protocol.
4. **Messages.** Each message is sealed in an encrypted envelope (HPKE, ChaCha20-Poly1305, Ed25519 signatures). Replays are rejected.
5. **Offline recipient.** If the other side is offline, the message waits in the sender's own queue and is delivered when both nodes are online. There are no relay servers; messages are not stored anywhere except on the sender's and receiver's computers.
6. **Local storage.** Keys and contacts are kept in one encrypted file, `keys.sqlite`, protected by your password (Argon2id). Message text is encrypted at rest.

## Current status: v1.0

- Windows only (installer, tabs for node, chat, recovery and about).
- Chat with contacts, node creation, restore from the recovery phrase, export and import of contacts.
- Notifications about new messages inside the window; no sound.
- Secrets are erased when the program is closed or Windows shuts down (as long as the shutdown is orderly).

Not yet available: relays for offline delivery, group chats, public addresses for strangers, Linux and macOS, a Rust core.

## Install

1. Download `MyrtanaSetup.exe` from the [Releases](https://github.com/myrtanaproject/Myrtana/releases) page.
2. Check its SHA-256 against the value in the release notes.
3. Run it. The installer is not code-signed yet, so Windows SmartScreen will show a warning about an unknown publisher.

Keys are stored only on your computer. Back up your recovery phrase on paper; without it a lost node cannot be restored.

## Documentation

- [Protocol specification (v2)](docs/protocol-v2.md)
- [Security audit](docs/security-audit.md) and fixes
- [Known test skips and manual checks](docs/test-skips.md)
- [Moving a node to another computer](docs/node-move.md)
- [Integrity layer of the local store](docs/integrity-layer-v1.md)
- [Key derivation domains](docs/key-domains.md)
- [Dependency audit](docs/dependency-audit.md)
- [Roadmap](ROADMAP.md)

## Building from source

Python 3.14 is used for development. Install the pinned dependencies with hashes:

```
python -m venv .venv
.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.txt
```

Run the tests from `crypto\v2` with `-m unittest discover` (no network needed). Tests that need a real Tor are in `crypto\v2\run_net_tests.py`.

## License

GNU Affero General Public License v3.0 — see [LICENSE](LICENSE). Third-party components are listed in [THIRD_PARTY_LICENSES.txt](build/installer/THIRD_PARTY_LICENSES.txt).

## Contributing

Contributions are not accepted yet: the contributor agreement is being reviewed. Please open an issue to discuss ideas or report problems in the meantime.

## Contact

- Project site: https://myrtanaproject.blogspot.com/
- Email: myrtanaproject@gmail.com
