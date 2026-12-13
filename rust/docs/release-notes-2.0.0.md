# Myrtana 2.0.0 — release notes

**License:** GNU Affero General Public License v3.0 (AGPL-3.0). See `LICENSES\Myrtana.txt`.

## Platforms
- Windows (`myrtana-window.exe`, `myrtana-server.exe`, installer `Myrtana-2.0.0-Setup`).
- Linux (x86-64, `myrtana-window`, `myrtana-server`, package `.tar.gz`). Tor 0.4.9.16 or newer is installed separately (see `INSTALL.txt`).

## What is new
- Rust port of the program: the node window (`myrtana-window.exe`) and the node server (`myrtana-server.exe`).
- Node choice screen: Open, Create node, Restore node and Browse on one row; the node list with Remove.
- Contacts and contact card; the card can be copied to the clipboard.
- Chat: own messages and their date and status; delivery is retried automatically after a long unavailability.
- About screen: version, links (website, email, GitHub), limitations, third-party components and the licence folder.
- Window title "Myrtana".

## Known limitations
- Restoring from the recovery phrase does not restore messages or contacts.
- A message can wait for the recipient's keys before it is sent; after a long unavailability the sender drops its old keys and asks for a new set.
- A restored node issues its first key set to each contact without the usual 10-minute cooldown; later requests keep the cooldown.
- The protection does not cover a device taken together with its password.
- The Linux window has not been checked.
- The release is not code-signed.
- No external security audit has been done.

## Third-party components
Tor 0.4.9.17 and lyrebird (obfs4 transport) are shipped in `tor\`; their licence texts and source references are in `LICENSES\`. Rust crates and their licences are listed in `LICENSES\third-party\crates.txt`.

## Links
- Website: https://myrtanaproject.blogspot.com/
- Email: myrtanaproject@gmail.com
- GitHub: https://github.com/myrtanaproject/Myrtana
