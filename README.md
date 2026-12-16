# Myrtana

Myrtana is a private messenger. Messages travel over Tor between nodes, and each node
keeps its own encrypted store on your computer.

This branch (`rust-port`) holds the Rust version 2.0 of Myrtana, in the `rust/` folder.
The Python version 1.0 stays on the `main` branch.

## Version 2.0

- Platforms: Windows and Linux (x86-64).
- Components: the node window (`myrtana-window`) and the node server (`myrtana-server`).
- Tor is used for all network traffic. Windows packages include Tor 0.4.9.17; on Linux,
  install Tor 0.4.9.16 or newer yourself (see the package `INSTALL.txt`).
- Licence: GNU Affero General Public License v3.0 (AGPL-3.0). The licence texts of Tor,
  lyrebird and the Rust crates are in the `LICENSES` folder of each package.

## Limitations

- Restoring from the recovery phrase does not restore messages or contacts.
- A message can wait for the recipient's keys before it is sent.
- Protection does not cover a device that is taken together with its password.
- No external security audit has been done. The release is not code-signed.
- The Linux window has not been checked on every desktop environment.

## Build

    cd rust
    cargo build --release -p myrtana-window -p myrtana-server

Tests: `cargo test --workspace --no-fail-fast` (set `MYRTANA_PYTHON` to a Python
interpreter with the reference dependencies for the cross-check tests).

## Links

- Website: https://myrtanaproject.blogspot.com/
- Email: myrtanaproject@gmail.com
- GitHub: https://github.com/myrtanaproject/Myrtana

## Tor

Tor is a trademark of The Tor Project; all rights reserved.
This product is not endorsed or sponsored by, or affiliated with, the Tor Project.
https://torproject.org
