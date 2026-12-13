# compat_217: Python <-> Rust reference files for keys.sqlite format 2

Purpose: reference data for `tests/compat_217.rs` (task 217). Synthetic data only, no secrets.

Python reference: format 2 revision `b5dd3b98`, `crypto/v2/storage.py` of **myrtana_pub**.
WARNING: the reference is `myrtana_pub`, NOT `Myrtana` (`C:\Share\claude\Myrtana\crypto\v2` is a different tree and must not be used).

## Files and SHA-256

| file | SHA-256 |
|---|---|
| py_ref_calls.json | 806a85109763a116e0f33dd9afb3c0a525a6421dfda4179842f8562bcc57ad6d |
| py_ref_physical.json | 5cc4b6edd8595f74ecc9b7430eda5a46c22cd6603f033139b77558d37a2994f3 |
| py_ref_semantic.json | cfa2fb3d7d9671e6ba80bd093db0a9abb00fedea8f2f6659deb8b93c73c23f66 |
| py_corrupt_v2.json | ae5e41664748670affb7c48545e9c60fb2ebb25676a62c916006f2c421b332b0 |
| t217_make_ref.py | 95867bd889dff07d91af915b68dd834e5199b4b65d7b7688b7addefca1ff2749 |
| t217_dump.py | 70d81a48326960107c0d4d594851a6aba84e378540a869f773f4ad11b3476a5b |
| t217_corrupt_py.py | e11e4cb961a8b12ae8a4043512b607d62ba0770b75a2ed8a8cc1ca546d5fe00e |
| db/py_ref_v2.sqlite (NOT in the repository) | 0039b5fdb534ea6fef89bfb631e2670b9d5dd7e4f5b919007a997f9a1e5bfc9f |

## Reproduce the Python base

    python -B t217_make_ref.py <storage_dir> <out_db> <calls_json>

`<storage_dir>` is `crypto/v2` of myrtana_pub at `b5dd3b98`. The base is made with the nonces replayed
as in `py_ref_calls.json`; compare its SHA-256 with the table. `t217_dump.py` makes the physical and
semantic dumps, `t217_corrupt_py.py` the corruption outcomes.

## Running (mandatory)

Before closing ANY task that touches `myrtana-store`, run:

    MYRTANA_COMPAT_REF_DB=<path>/py_ref_v2.sqlite MYRTANA_COMPAT_OUT=<empty dir> \
      cargo test -p myrtana-store --test compat_217 -- --ignored

`MYRTANA_COMPAT_REF_DIR` defaults to this folder and overrides it when set. Tests A-C panic
explicitly when `MYRTANA_COMPAT_REF_DB` (or `MYRTANA_COMPAT_OUT` for A and B) is missing.
