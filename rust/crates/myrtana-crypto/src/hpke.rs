//! HPKE, RFC 9180, Base mode, variant B (spec section 17.3); byte-compatible with
//! `crypto\v2\hpke.py`.
//!
//! Suite: KEM 0x0020 DHKEM(X25519, HKDF-SHA256), KDF 0x0001 HKDF-SHA256, AEAD 0x0003
//! ChaCha20-Poly1305 (in `suite_id` only: HPKE AEAD is not applied to messages). Only the KEM and
//! `Context::export` are used.
//!
//! Library: the `hpke` crate (rozbb/rust-hpke) does the recipient side ([`setup_base_r`]: KEM
//! Decap, key schedule, Export) and the key conversion ([`public_from_private`]). The sender side
//! ([`setup_base_s`]) takes the ephemeral private key from the caller, as `hpke.setup_base_s`
//! does; the crate has no public API for a caller-chosen ephemeral key (its `encap_with_eph` is
//! `pub(crate)`), so the sender's Encap and key schedule follow the RFC 9180 formulas over
//! [`crate::hkdf`] (the same derivation as `hpke.py`), with X25519 from `curve25519-dalek`.
//!
//! The checks of `hpke.py` run before the library, in the Python order and with the Python texts:
//! 1. the public key / `enc` is 32 bytes (`X25519 public key: 32 bytes`);
//! 2. the private key is 32 bytes (`X25519 private key: 32 bytes`);
//! 3. the X25519 result is not all-zero, i.e. the point is not of small order, including the
//!    degenerate `u = 0` and `u = 1` of `test_b2_35f` (`DH: invalid point`).
//!
//! Export: `L` is first written as I2OSP(L, 2) (`hpke.py` raises `OverflowError` for
//! L > 65535), then HKDF-Expand requires 1 <= L <= 255 * 32 (`HKDF: invalid output length`).

use crate::error::CryptoError;
use crate::hkdf;
use crate::secret::{Key32, SecretBytes};
use curve25519_dalek::montgomery::MontgomeryPoint;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as _, OpModeR, Serializable};
use zeroize::{Zeroize, Zeroizing};

pub const KEM_ID: u16 = 0x0020;
pub const KDF_ID: u16 = 0x0001;
pub const AEAD_ID: u16 = 0x0003;
pub const MODE_BASE: u8 = 0x00;
/// DHKEM(X25519): shared_secret length.
pub const NSECRET: usize = 32;
/// HKDF-SHA256 output length.
pub const NH: usize = 32;

/// `"KEM" || I2OSP(kem_id, 2)`.
pub const KEM_SUITE_ID: [u8; 5] = [b'K', b'E', b'M', 0x00, 0x20];
/// `"HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)`.
pub const SUITE_ID: [u8; 10] = [b'H', b'P', b'K', b'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x03];
const V1: &[u8] = b"HPKE-v1";

/// `hpke.HpkeError` texts.
pub const ERR_PUBLIC_LEN: &str = "X25519 public key: 32 bytes";
pub const ERR_PRIVATE_LEN: &str = "X25519 private key: 32 bytes";
pub const ERR_DH: &str = "DH: invalid point";
/// The export length does not fit I2OSP(L, 2) (`OverflowError` in `hpke.py`).
pub const ERR_EXPORT_I2OSP: &str = "HPKE export length: I2OSP(L, 2) overflow";

type Aead = hpke::aead::ChaCha20Poly1305;
type Kdf = hpke::kdf::HkdfSha256;
type Kem = X25519HkdfSha256;

fn check_public(pk: &[u8]) -> Result<[u8; 32], CryptoError> {
    pk.try_into().map_err(|_| CryptoError::Hpke(ERR_PUBLIC_LEN))
}

fn check_private(sk: &[u8]) -> Result<Key32, CryptoError> {
    SecretBytes::from_slice(sk).ok_or(CryptoError::Hpke(ERR_PRIVATE_LEN))
}

/// X25519(sk, pk); `DH: invalid point` when the result is all-zero (a small-order point).
fn dh(sk: &Key32, pk: &[u8; 32]) -> Result<Key32, CryptoError> {
    let mut point = MontgomeryPoint(*pk).mul_clamped(*sk.expose_secret());
    let out = SecretBytes::from_array(point.0);
    point.0.zeroize();
    if out.expose_secret().iter().fold(0u8, |acc, b| acc | b) == 0 {
        return Err(CryptoError::Hpke(ERR_DH));
    }
    Ok(out)
}

fn lib_private(sk: &Key32) -> <Kem as hpke::Kem>::PrivateKey {
    <Kem as hpke::Kem>::PrivateKey::from_bytes(sk.expose_secret())
        .expect("32-byte X25519 private key")
}

fn public_of(sk: &Key32) -> [u8; 32] {
    Kem::sk_to_pk(&lib_private(sk)).to_bytes().into()
}

/// The X25519 public key of a private key (clamped, as RFC 7748), via the `hpke` crate.
pub fn public_from_private(sk: &[u8]) -> Result<[u8; 32], CryptoError> {
    Ok(public_of(&check_private(sk)?))
}

/// LabeledExtract(salt, label, ikm) = Extract(salt, "HPKE-v1" || suite_id || label || ikm).
fn labeled_extract(salt: &[u8], label: &[u8], ikm: &[u8], suite_id: &[u8]) -> hkdf::Prk {
    let mut labeled = Zeroizing::new(Vec::with_capacity(
        V1.len() + suite_id.len() + label.len() + ikm.len(),
    ));
    labeled.extend_from_slice(V1);
    labeled.extend_from_slice(suite_id);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    hkdf::extract(salt, &labeled)
}

/// LabeledExpand(prk, label, info, L) = Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id ||
/// label || info, L), with the length rules of `hpke._labeled_expand` / `derive.hkdf_expand`.
fn labeled_expand(
    prk: &hkdf::Prk,
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
    suite_id: &[u8],
) -> Result<(), CryptoError> {
    let len = u16::try_from(out.len()).map_err(|_| CryptoError::BadInput(ERR_EXPORT_I2OSP))?;
    prk.expand_into(&[&len.to_be_bytes(), V1, suite_id, label, info], out)
}

fn labeled_expand_key(prk: &hkdf::Prk, label: &[u8], info: &[u8], suite_id: &[u8]) -> Key32 {
    let mut key = Key32::zero();
    labeled_expand(prk, label, info, key.as_mut(), suite_id).expect("32 bytes");
    key
}

/// ExtractAndExpand(dh, kem_context), RFC 9180 section 4.1.
fn extract_and_expand(dh: &Key32, enc: &[u8; 32], pk_r: &[u8; 32]) -> Key32 {
    let eae_prk = labeled_extract(b"", b"eae_prk", dh.expose_secret(), &KEM_SUITE_ID);
    let mut kem_context = [0u8; 64];
    kem_context[..32].copy_from_slice(enc);
    kem_context[32..].copy_from_slice(pk_r);
    labeled_expand_key(&eae_prk, b"shared_secret", &kem_context, &KEM_SUITE_ID)
}

/// KeySchedule, mode Base (psk = "", psk_id = ""): (key_schedule_context, secret).
fn key_schedule_values(shared_secret: &Key32, info: &[u8]) -> ([u8; 65], hkdf::Prk) {
    let psk_id_hash = labeled_extract(b"", b"psk_id_hash", b"", &SUITE_ID);
    let info_hash = labeled_extract(b"", b"info_hash", info, &SUITE_ID);
    let mut ksc = [0u8; 65];
    ksc[0] = MODE_BASE;
    ksc[1..33].copy_from_slice(psk_id_hash.expose_secret());
    ksc[33..].copy_from_slice(info_hash.expose_secret());
    let secret = labeled_extract(shared_secret.expose_secret(), b"secret", b"", &SUITE_ID);
    (ksc, secret)
}

fn check_export_len(length: usize) -> Result<(), CryptoError> {
    // hpke.py: I2OSP(L, 2) first, then derive.hkdf_expand's 0 < L <= 255 * 32.
    if length > usize::from(u16::MAX) {
        return Err(CryptoError::BadInput(ERR_EXPORT_I2OSP));
    }
    if length == 0 || length > hkdf::MAX_OKM_LEN {
        return Err(CryptoError::HkdfLength);
    }
    Ok(())
}

enum Inner {
    /// The recipient: the `hpke` crate's context.
    Lib(Box<hpke::aead::AeadCtxR<Aead, Kdf, Kem>>),
    /// The sender: the exporter secret of the RFC key schedule.
    Own(hkdf::Prk),
}

/// HPKE Base context. Only the export is taken from it (RFC 9180 section 5.3).
pub struct Context(Inner);

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("hpke::Context(redacted)")
    }
}

impl Context {
    /// Export(exporter_context, L) = LabeledExpand(exporter_secret, "sec", exporter_context, L).
    pub fn export(
        &self,
        exporter_context: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        check_export_len(length)?;
        let mut out = Zeroizing::new(vec![0u8; length]);
        match &self.0 {
            Inner::Lib(ctx) => ctx
                .export(exporter_context, &mut out)
                .map_err(|_| CryptoError::HkdfLength)?,
            Inner::Own(exporter_secret) => labeled_expand(
                exporter_secret,
                b"sec",
                exporter_context,
                &mut out,
                &SUITE_ID,
            )?,
        }
        Ok(out)
    }

    /// FOR TESTS ONLY (`Context._exporter_secret` of the Python tests): the sender's exporter
    /// secret. `None` for a recipient context: the `hpke` crate does not expose it (the
    /// recipient's value is checked through [`test_key_schedule`]).
    #[doc(hidden)]
    pub fn test_exporter_secret(&self) -> Option<&[u8; 32]> {
        match &self.0 {
            Inner::Lib(_) => None,
            Inner::Own(prk) => Some(prk.expose_secret()),
        }
    }
}

/// SetupBaseS: the sender. `sk_e` is the ephemeral private key (chosen by the caller). Returns
/// `(enc, context)`.
pub fn setup_base_s(
    pk_r: &[u8],
    info: &[u8],
    sk_e: &[u8],
) -> Result<([u8; 32], Context), CryptoError> {
    let pk_r = check_public(pk_r)?;
    let sk_e = check_private(sk_e)?;
    let enc = public_of(&sk_e);
    let dh = dh(&sk_e, &pk_r)?;
    let shared = extract_and_expand(&dh, &enc, &pk_r);
    let (ksc, secret) = key_schedule_values(&shared, info);
    let exporter_secret = labeled_expand_key(&secret, b"exp", &ksc, &SUITE_ID);
    Ok((
        enc,
        Context(Inner::Own(hkdf::Prk::from_key(&exporter_secret))),
    ))
}

/// SetupBaseR: the recipient (prekey); `sk_r` is the private key of the prekey. The checks above
/// run first; then the `hpke` crate's `setup_receiver`.
pub fn setup_base_r(enc: &[u8], sk_r: &[u8], info: &[u8]) -> Result<Context, CryptoError> {
    let enc = check_public(enc)?;
    let sk_r = check_private(sk_r)?;
    dh(&sk_r, &enc)?;
    let enc_lib = <Kem as hpke::Kem>::EncappedKey::from_bytes(&enc)
        .map_err(|_| CryptoError::Hpke(ERR_PUBLIC_LEN))?;
    let ctx =
        hpke::setup_receiver::<Aead, Kdf, Kem>(&OpModeR::Base, &lib_private(&sk_r), &enc_lib, info)
            .map_err(|_| CryptoError::Hpke(ERR_DH))?;
    Ok(Context(Inner::Lib(Box::new(ctx))))
}

/// The recipient's intermediate values of RFC 9180 sections 4.1 and 5.1 (`hpke._test_key_schedule`).
#[derive(Debug)]
pub struct KeyScheduleValues {
    pub shared_secret: Key32,
    pub key_schedule_context: [u8; 65],
    pub secret: Key32,
    pub key: Key32,
    pub base_nonce: SecretBytes<12>,
    pub exporter_secret: Key32,
}

/// FOR TESTS ONLY (`hpke._test_key_schedule`): the recipient's intermediate values, computed by
/// the RFC formulas of this module (not by the `hpke` crate, which does not expose them).
/// Additionally derives key (Nk = 32) and base_nonce (Nn = 12). Not for protocol code.
#[doc(hidden)]
pub fn test_key_schedule(
    enc: &[u8],
    sk_r: &[u8],
    info: &[u8],
) -> Result<KeyScheduleValues, CryptoError> {
    let enc = check_public(enc)?;
    let sk_r = check_private(sk_r)?;
    let shared = extract_and_expand(&dh(&sk_r, &enc)?, &enc, &public_of(&sk_r));
    let (ksc, secret) = key_schedule_values(&shared, info);
    let mut base_nonce = SecretBytes::<12>::zero();
    labeled_expand(&secret, b"base_nonce", &ksc, base_nonce.as_mut(), &SUITE_ID).expect("12 bytes");
    Ok(KeyScheduleValues {
        key: labeled_expand_key(&secret, b"key", &ksc, &SUITE_ID),
        exporter_secret: labeled_expand_key(&secret, b"exp", &ksc, &SUITE_ID),
        base_nonce,
        secret: SecretBytes::from_slice(secret.expose_secret()).expect("32 bytes"),
        key_schedule_context: ksc,
        shared_secret: shared,
    })
}
