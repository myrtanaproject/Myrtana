![Myrtana](assets/myrtana_logo_tg.svg)

# Myrtana

Myrtana is named after the continent from the Gothic game world. The project was formerly called pgpjabber.

License: GNU AGPL v3.0 (file `LICENSE`) for the whole project. Contributions are accepted under the Contributor License Agreement in `CLA.md` (draft).

A serverless messenger. People communicate directly over Tor. Messages are kept in encrypted envelopes. Offline messages are stored only by the sender.

## Status

The project is in early development. The protocol v2 specification is in `docs\protocol-v2.md`; the threat model is in `docs\threat-model-v1.md`. The Python core in `crypto\v2` is the reference implementation, and its tests are the basis for checking the protocol.

## Platforms

- Windows and Linux on desktops: the first target.
- macOS: later.
- Mobile platforms: after the core is complete.

## Structure

- `crypto\v2\` — the core: protocol v2, the key store `keys.sqlite`, contacts, transport over Tor, and the tests.
- `crypto\v2\vectors\` — test vectors used by the tests.
- `tools\` — command-line and UI launchers, measurement and diagnostic scripts, and their tests.
- `docs\` — protocol specification, threat model, integrity layer, test instructions, and test-vector descriptions.
- `build\installer\` — build scripts for the Windows installer.
- `assets\` — window resources: the logo and icons.
