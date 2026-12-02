# Dependency audit

Date: 2026-12-02
Tool: pip-audit 2.10.1 (vulnerability data from the PyPI advisory service), pip 26.3, Python 3.14.
Command: `pip-audit -r <frozen package list> --format json` (run with `--no-deps --disable-pip`, because the list is a complete pinned freeze).
Scope: the package set of the project's `crypto/v2` environment, 13 packages.

## Packages

| Package | Version | Role |
|---|---|---|
| argon2-cffi | 25.1.0 | runtime |
| argon2-cffi-bindings | 26.2.0 | runtime (dependency) |
| cffi | 2.1.1 | runtime (dependency) |
| cryptography | 50.0.2 | runtime |
| pycparser | 3.12 | runtime (dependency) |
| stem | 1.8.2 | runtime |
| pyinstaller | 6.22.3 | build only |
| pyinstaller-hooks-contrib | 2026.10 | build only |
| altgraph | 0.17.5 | build only |
| pefile | 2024.8.26 | build only |
| packaging | 26.4 | build only |
| pywin32-ctypes | 0.2.3 | build only (Windows) |
| setuptools | 84.2.1 | build only |

The tests use the standard `unittest` module; no third-party test packages are needed.

## Vulnerabilities found

None. pip-audit reported "No known vulnerabilities found" for all 13 packages.

| Identifier | Package | Version | Fixed in |
|---|---|---|---|
| (none) | - | - | - |

## Updated

Nothing was updated. No vulnerability required it.

## Not updated, and why

- cryptography 50.0.2 -> 51.0.0 is available. It was tried in a separate virtual environment on a copy of the code with the full offline test suite (1807 tests, network tests excluded). Compared with the 50.0.2 baseline on the same copy, exactly one extra test failed: the test that asserts the approved library version string (`test_ed25519_lib`, which checks `LIBRARY_VERSION == "50.0.2"`). Everything else behaved identically. Moving to 51.0.0 therefore needs a deliberate change of that pinned version (in `ed25519_lib.py` and its test) and a review of the release notes; it is recommended as a follow-up, not applied here.
- All other packages are already at their latest available versions.
- The project environment itself was not modified.

## Pinned requirement files

- `requirements.txt`: runtime packages, exact versions with SHA-256 hashes (generated with `pip-compile --generate-hashes`).
- `requirements-dev.txt`: runtime plus build packages (PyInstaller and its dependencies), with hashes.
- Verified with `pip install --dry-run --require-hashes -r <file>`; both files resolve successfully.

## Limits

The audit covers only vulnerabilities known to the advisory service on the date above. It does not cover the Tor binary or other non-Python components.
