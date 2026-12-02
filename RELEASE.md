# Myrtana 1.0 — release notes

Myrtana is a serverless messenger: people communicate directly over Tor, messages are kept in encrypted envelopes, and offline messages are stored only by the sender. The project is licensed under the GNU Affero General Public License v3.0 (see `LICENSE`).

This release is the first stable version of the Windows desktop build. The protocol is described in `docs\protocol-v2.md`; the threat model is in `docs\threat-model-v1.md`.

## Files in this release

| File | SHA-256 (first 16 chars) |
|---|---|
| `build\installer\out\MyrtanaSetup.exe` (installer) | `3E68C3B2DDE6D77B` |
| `build\installer\out\manifest.txt` (SHA-256 of every shipped file) | `753312033ECF09B0` |
| `LICENSE` | `0D96A4FF68AD6D4B` |
| `CLA.md` | `72956A97738FCA94` |
| `README.md` | `67C58125937A09CE` |
| `build\installer\THIRD_PARTY_LICENSES.txt` | `D90358654865184A` |
| `docs\test-skips.md` | `2A4D124A92226E20` |

Full SHA-256 of the installer: `3E68C3B2DDE6D77B6DD33834144A2EA2D94DD5FEEEC438B7DDD2B43BC8092108`.

The installer contains the program, the bundled Tor (version 0.4.9.17) with its pluggable transport, cryptography 51.0.0 (as pinned in `requirements.txt`), the licence texts (`THIRD_PARTY_LICENSES.txt`, and the `licenses` folder). `manifest.txt` lists the SHA-256 of every shipped file.

## Build

    powershell -ExecutionPolicy Bypass -File build\installer\build_installer.ps1 -VenvDir <path to a venv with PyInstaller and stem>

The build script copies Tor only after checking its SHA-256 against the reference values in the script. The reference values for `tor.exe` and `lyrebird.exe` are marked in the script as to be confirmed by the owner against the signed Tor Expert Bundle release.

## Tests

Test results on the release tree (`-B`):

- `crypto\v2` without network tests: `Ran 2384 tests … OK`, no skipped tests.
- `tools`: `Ran 703 tests … OK`, no skipped tests.
- `channel`: `Ran 252 tests … OK`, no skipped tests.
- Network set `crypto\v2\run_net_tests.py` (real Tor): `Ran 23 tests … OK`; the log check finds no onion address, key, contact id or plaintext marker in any process log.

Manual checks that need real accounts, a real Tor binary or an installed scheduled task are not part of the automatic sets. They are listed in `docs\test-skips.md`:

- `tools\manual_check_bridges_fingerprint.py`
- `channel\manual_check_chan_account.py`
- `channel\manual_check_two_accounts.py`
- `crypto\v2\manual_check_8dot3.py`

## Known limitations

- Secrets held by Python objects are erased where the code controls them. Intermediate copies made by the standard library and the cryptography library are not erased.
- The channel package (`channel\`) is not imported by the application. Its window-pipe refusal path is covered by tests; a reset of the channel limit during a busy pipe name is handled by retrying the refusal pipe.
- Open items for the owner before publication: the three owner-decision markers in `crypto\v2\test_b2_57.py`, `crypto\v2\test_b2_59.py` and `docs\protocol-v2.md` (section 3 draft title); the confirmation of the Tor reference hashes against the signed Tor Expert Bundle release; code signing (the installer is not signed); the CLA review.

## Not part of this release

Internal project journals, planning and review documents, development archives, virtual environments and build intermediates are not included in the publication tree.
