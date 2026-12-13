//! Myrtana v2 cryptographic primitives and key derivation (stages 3.3-3.8).
//!
//! - [`aead`]: ChaCha20-Poly1305 (RFC 8439), `chacha20poly1305` crate;
//! - [`ed25519`]: strict Ed25519 (RFC 8032; spec items 1.7, 17.4): the pre-checks of
//!   `ed25519_lib.py`, then `ed25519-dalek`'s `verify_strict`; public keys from seeds;
//! - [`hkdf`]: HKDF-SHA256 (RFC 5869), `hkdf` + `sha2` crates;
//! - [`argon2id`]: the store / file KEK, Argon2id (RFC 9106), `argon2` crate, over the password
//!   normalized by `argon2id::normalize_password` (NFC, `unicode-normalization` crate);
//! - [`derive`], [`keystore`], [`epoch`]: the key derivations of `derive.py`, `storage.py`,
//!   `contacts_file.py` and `epoch.py`, byte-compatible with the Python reference;
//! - [`labels`]: every domain label, byte for byte;
//! - [`hpke`]: HPKE Base mode (RFC 9180; spec 17.3) of `hpke.py`: the recipient on the `hpke`
//!   crate, the pre-checks (lengths, small-order points) before it, the sender with an explicit
//!   ephemeral key.
//! - [`bip39`] (stage 3.8): `bip39.py` (English wordlist, entropy <-> mnemonic, checksum) and
//!   `derive.mnemonic_to_master_seed`; a hand-written port (the `bip39` crate is CC0-1.0, a
//!   licence outside `deny.toml`), PBKDF2-HMAC-SHA512 on the `hmac` + `sha2` crates;
//! - [`safety_number`] (stage 3.8): `safety_number.py` (protocol v2, section 10);
//! - [`password_policy`] (stage 3.8): `password_policy.py` (at least 12 characters after NFC);
//! - [`py_unicode`]: the Python `str.isspace` / `str.isdigit` character classes these ports need.
//!
//! Secret key material is held in [`SecretBytes`] (erased on drop, redacted `Debug`); raw bytes
//! are reachable only through `expose_secret`. Error texts are constants.

#![forbid(unsafe_code)]

pub mod aead;
pub mod argon2id;
pub mod bip39;
pub mod derive;
pub mod ed25519;
pub mod epoch;
mod error;
pub mod hkdf;
pub mod hpke;
pub mod keystore;
pub mod labels;
pub mod password_policy;
mod pbkdf2;
pub mod py_unicode;
pub mod safety_number;
mod secret;

pub use error::CryptoError;
pub use secret::{Key32, SecretBytes};
