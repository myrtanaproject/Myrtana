//! Fixed-size secret key material, erased on drop.

use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// `N` bytes of secret key material. The buffer is zeroed when the value is dropped.
///
/// Not `Clone` and not `Copy`: a key exists in one place. `Debug` prints only the length, so a
/// key cannot reach a log or an error text through formatting.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes<const N: usize>([u8; N]);

/// A 32-byte symmetric key (KEK, wrapper, MAC key, chain key, seed).
pub type Key32 = SecretBytes<32>;

impl<const N: usize> SecretBytes<N> {
    pub(crate) fn zero() -> Self {
        Self([0u8; N])
    }

    /// Takes ownership of `bytes`. The array passed in is moved into the new value; any other
    /// copy the caller holds stays the caller's to erase.
    pub fn from_array(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Copies `bytes` (exactly `N` of them) into a new secret.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != N {
            return None;
        }
        let mut out = Self::zero();
        out.0.copy_from_slice(bytes);
        Some(out)
    }

    /// The raw key bytes. Named explicitly so every place that touches raw key material is easy
    /// to find; the returned reference must not be copied into a buffer that is not erased.
    pub fn expose_secret(&self) -> &[u8; N] {
        &self.0
    }

    pub(crate) fn as_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes<{N}>(redacted)")
    }
}
