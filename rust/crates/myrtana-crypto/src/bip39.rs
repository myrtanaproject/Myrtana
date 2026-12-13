//! BIP-39 mnemonics, English wordlist only (`bip39.py`), and the master seed
//! (`derive.mnemonic_to_master_seed`, section 13).
//!
//! A hand-written port, not the `bip39` crate: that crate (rust-bitcoin, 3.0.0) is licensed
//! CC0-1.0, which is not in the `deny.toml` allow list; it also splits words with
//! `split_whitespace`, which differs from Python `str.split()` (U+001C..U+001F).
//!
//! Behaviour of the Python reference, kept here:
//! - the wordlist is `bip39_english.txt` (a byte copy of `crypto\v2\bip39_english.txt`), checked
//!   against [`WORDLIST_SHA256`]: lines stripped, lower-cased, non-empty; 2048 unique words;
//! - [`mnemonic_to_entropy`]: NFKD, then Python `str.split()` ([`crate::py_unicode::is_space`]),
//!   checks in this order: word count, every word in the list (exact match: NFKD does not lower
//!   the case), checksum;
//! - [`mnemonic_to_master_seed`]: PBKDF2-HMAC-SHA512(NFKD(mnemonic),
//!   "mnemonic" + NFKD(passphrase), 2048, 64); the words and the checksum are NOT checked, only
//!   that the mnemonic is not empty after Python `str.strip()`.
//!
//! Error texts are the Python `ValueError` texts; they never contain a word, the mnemonic or
//! entropy. Mnemonics and entropy are returned in erased-on-drop containers.
//!
//! `generate_mnemonic` of the Python module draws `os.urandom`; this crate has no random source
//! (no `getrandom`), so [`generate_mnemonic_with`] takes the caller's filler of the entropy.

use crate::error::CryptoError;
use crate::pbkdf2::pbkdf2_hmac_sha512;
use crate::py_unicode::is_space;
use crate::secret::SecretBytes;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

/// `bip39.WORDLIST_SHA256`.
pub const WORDLIST_SHA256: &str =
    "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";
pub const WORDLIST_SIZE: usize = 2048;
/// Valid entropy lengths in bytes.
pub const ENTROPY_LENGTHS: [usize; 5] = [16, 20, 24, 28, 32];
/// `_WORD_COUNTS`: word count -> entropy length in bytes.
pub const WORD_COUNTS: [(usize, usize); 5] = [(12, 16), (15, 20), (18, 24), (21, 28), (24, 32)];
/// PBKDF2 iterations of the master seed.
pub const SEED_ITERATIONS: u32 = 2048;
pub const SEED_LEN: usize = 64;

pub const ERR_WORDLIST_HASH: &str = "BIP-39 wordlist SHA-256 mismatch";
pub const ERR_WORDLIST_UTF8: &str = "BIP-39 wordlist is not valid UTF-8";
pub const ERR_WORDLIST_SIZE: &str = "BIP-39 wordlist must contain exactly 2048 words";
pub const ERR_WORDLIST_DUP: &str = "BIP-39 wordlist contains duplicate words";
pub const ERR_ENTROPY_LEN: &str = "entropy length must be 16, 20, 24, 28 or 32 bytes";
pub const ERR_WORD_COUNT: &str = "mnemonic must contain 12, 15, 18, 21 or 24 words";
pub const ERR_UNKNOWN_WORD: &str = "mnemonic contains a word not in the BIP-39 wordlist";
pub const ERR_CHECKSUM: &str = "mnemonic checksum is invalid";
pub const ERR_GEN_WORD_COUNT: &str = "word count must be 12, 15, 18, 21 or 24";
/// `derive.mnemonic_to_master_seed`.
pub const ERR_EMPTY_MNEMONIC: &str = "mnemonic: a non-empty string of words";

static WORDLIST_FILE: &[u8] = include_bytes!("bip39_english.txt");

struct Wordlist {
    words: Vec<&'static str>,
    index: HashMap<&'static str, u16>,
}

static WORDLIST: OnceLock<Result<Wordlist, CryptoError>> = OnceLock::new();

fn parse_wordlist(data: &'static [u8]) -> Result<Wordlist, CryptoError> {
    let digest: String = Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if digest != WORDLIST_SHA256 {
        return Err(CryptoError::Bip39(ERR_WORDLIST_HASH));
    }
    let text = std::str::from_utf8(data).map_err(|_| CryptoError::Bip39(ERR_WORDLIST_UTF8))?;
    let mut words = Vec::with_capacity(WORDLIST_SIZE);
    for line in text.lines() {
        let w = line.trim_matches(is_space);
        if w.is_empty() {
            continue;
        }
        // The pinned file (fixed by the hash above) is ASCII lower case, so Python `str.lower()`
        // is the identity here; the test `wordlist_loads` checks that every word is a-z.
        words.push(w);
    }
    if words.len() != WORDLIST_SIZE {
        return Err(CryptoError::Bip39(ERR_WORDLIST_SIZE));
    }
    let mut index = HashMap::with_capacity(WORDLIST_SIZE);
    for (i, w) in words.iter().enumerate() {
        let i = u16::try_from(i).expect("2048 words fit in u16");
        if index.insert(*w, i).is_some() {
            return Err(CryptoError::Bip39(ERR_WORDLIST_DUP));
        }
    }
    Ok(Wordlist { words, index })
}

fn wordlist() -> Result<&'static Wordlist, CryptoError> {
    WORDLIST
        .get_or_init(|| parse_wordlist(WORDLIST_FILE))
        .as_ref()
        .map_err(|e| *e)
}

/// `bip39.load_wordlist`: the 2048 verified words, in order.
pub fn load_wordlist() -> Result<&'static [&'static str], CryptoError> {
    wordlist().map(|w| w.words.as_slice())
}

/// The first byte of SHA-256(entropy), shifted to its top `cs_bits` bits.
fn checksum(entropy: &[u8], cs_bits: usize) -> u8 {
    let mut h = Sha256::digest(entropy);
    let c = h[0] >> (8 - cs_bits);
    h.as_mut_slice().zeroize();
    c
}

/// `bip39.entropy_to_mnemonic`: 16/20/24/28/32 bytes -> words separated by one space.
pub fn entropy_to_mnemonic(entropy: &[u8]) -> Result<Zeroizing<String>, CryptoError> {
    if !ENTROPY_LENGTHS.contains(&entropy.len()) {
        return Err(CryptoError::Bip39(ERR_ENTROPY_LEN));
    }
    let wl = wordlist()?;
    let ent_len = entropy.len();
    let cs_bits = ent_len * 8 / 32;
    let n_words = (ent_len * 8 + cs_bits) / 11;
    // entropy || checksum byte: the 11-bit groups are read MSB first; the checksum bits are the
    // top `cs_bits` bits of the last byte, the rest of that byte is never read.
    let mut buf = Zeroizing::new([0u8; 33]);
    buf[..ent_len].copy_from_slice(entropy);
    buf[ent_len] = checksum(entropy, cs_bits) << (8 - cs_bits);
    let mut out = Zeroizing::new(String::with_capacity(n_words * 9));
    for w in 0..n_words {
        let mut idx = 0usize;
        for bit in w * 11..w * 11 + 11 {
            idx = (idx << 1) | usize::from((buf[bit / 8] >> (7 - bit % 8)) & 1);
        }
        if w > 0 {
            out.push(' ');
        }
        out.push_str(wl.words[idx]);
    }
    Ok(out)
}

/// NFKD of a secret string, in an erased-on-drop buffer of the exact size (no reallocation).
fn nfkd_secret(s: &str) -> Zeroizing<String> {
    let len: usize = s.nfkd().map(char::len_utf8).sum();
    let mut out = Zeroizing::new(String::with_capacity(len));
    for c in s.nfkd() {
        out.push(c);
    }
    out
}

/// `bip39.mnemonic_to_entropy`: decodes and verifies a mnemonic (see the module notes).
pub fn mnemonic_to_entropy(mnemonic: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let text = nfkd_secret(mnemonic);
    let words: Vec<&str> = text.split(is_space).filter(|w| !w.is_empty()).collect();
    let n_words = words.len();
    let ent_len = WORD_COUNTS
        .iter()
        .find(|(n, _)| *n == n_words)
        .map(|(_, e)| *e)
        .ok_or(CryptoError::Bip39(ERR_WORD_COUNT))?;
    let wl = wordlist()?;
    let mut buf = Zeroizing::new([0u8; 33]);
    for (w, word) in words.iter().enumerate() {
        let idx = *wl
            .index
            .get(word)
            .ok_or(CryptoError::Bip39(ERR_UNKNOWN_WORD))?;
        for b in 0..11 {
            let bit = w * 11 + b;
            if (idx >> (10 - b)) & 1 == 1 {
                buf[bit / 8] |= 1 << (7 - bit % 8);
            }
        }
    }
    let cs_bits = ent_len * 8 / 32;
    let entropy = Zeroizing::new(buf[..ent_len].to_vec());
    let got = buf[ent_len] >> (8 - cs_bits);
    if got != checksum(&entropy, cs_bits) {
        return Err(CryptoError::Bip39(ERR_CHECKSUM));
    }
    Ok(entropy)
}

/// `bip39.generate_mnemonic` with the random source supplied by the caller: `fill` must fill
/// the buffer (16..32 bytes, by `words`) with cryptographically secure random bytes.
pub fn generate_mnemonic_with(
    words: usize,
    fill: impl FnOnce(&mut [u8]),
) -> Result<Zeroizing<String>, CryptoError> {
    let ent_len = WORD_COUNTS
        .iter()
        .find(|(n, _)| *n == words)
        .map(|(_, e)| *e)
        .ok_or(CryptoError::Bip39(ERR_GEN_WORD_COUNT))?;
    let mut entropy = Zeroizing::new(vec![0u8; ent_len]);
    fill(&mut entropy);
    entropy_to_mnemonic(&entropy)
}

/// `derive.mnemonic_to_master_seed`: PBKDF2-HMAC-SHA512(NFKD(mnemonic),
/// "mnemonic" + NFKD(passphrase), 2048, 64). Words and checksum are not verified.
pub fn mnemonic_to_master_seed(
    mnemonic: &str,
    passphrase: &str,
) -> Result<SecretBytes<SEED_LEN>, CryptoError> {
    if mnemonic.trim_matches(is_space).is_empty() {
        return Err(CryptoError::Bip39(ERR_EMPTY_MNEMONIC));
    }
    let m = nfkd_secret(mnemonic);
    let p = nfkd_secret(passphrase);
    let mut salt = Zeroizing::new(Vec::with_capacity(8 + p.len()));
    salt.extend_from_slice(b"mnemonic");
    salt.extend_from_slice(p.as_bytes());
    let mut seed = SecretBytes::<SEED_LEN>::zero();
    pbkdf2_hmac_sha512(m.as_bytes(), &salt, SEED_ITERATIONS, seed.as_mut());
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordlist_loads() {
        let w = load_wordlist().unwrap();
        assert_eq!(w.len(), WORDLIST_SIZE);
        assert_eq!(w[0], "abandon");
        assert_eq!(w[2047], "zoo");
        assert!(w.iter().all(|s| s.bytes().all(|b| b.is_ascii_lowercase())));
    }

    #[test]
    fn wordlist_hash_mismatch_is_rejected() {
        let bad: &'static [u8] = b"abandon\n";
        assert_eq!(
            parse_wordlist(bad).err(),
            Some(CryptoError::Bip39(ERR_WORDLIST_HASH))
        );
    }
}
