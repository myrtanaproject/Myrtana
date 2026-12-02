"""BIP-39 mnemonic encoding/decoding (English wordlist only).

Security notes:
- No logging, printing or file writes. Mnemonics and entropy are only returned.
- Error messages never contain the supplied mnemonic, its words or entropy.
"""

import functools
import hashlib
import os
import unicodedata

WORDLIST_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bip39_english.txt")
WORDLIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"

_WORDLIST_SIZE = 2048
_ENTROPY_LENGTHS = (16, 20, 24, 28, 32)
_WORD_COUNTS = {12: 16, 15: 20, 18: 24, 21: 28, 24: 32}


@functools.lru_cache(maxsize=1)
def load_wordlist() -> tuple:
    """Load and verify the BIP-39 English wordlist. Returns tuple[str, ...]."""
    try:
        with open(WORDLIST_FILE, "rb") as f:
            data = f.read()
    except OSError:
        raise ValueError("BIP-39 wordlist file cannot be read") from None
    if hashlib.sha256(data).hexdigest() != WORDLIST_SHA256:
        raise ValueError("BIP-39 wordlist SHA-256 mismatch")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("BIP-39 wordlist is not valid UTF-8") from None
    words = tuple(line.strip().lower() for line in text.splitlines() if line.strip())
    if len(words) != _WORDLIST_SIZE:
        raise ValueError("BIP-39 wordlist must contain exactly 2048 words")
    if len(set(words)) != _WORDLIST_SIZE:
        raise ValueError("BIP-39 wordlist contains duplicate words")
    return words


@functools.lru_cache(maxsize=1)
def _word_index() -> dict:
    return {w: i for i, w in enumerate(load_wordlist())}


def entropy_to_mnemonic(entropy: bytes) -> str:
    """Encode 16/20/24/28/32 bytes of entropy as a BIP-39 mnemonic."""
    if not isinstance(entropy, (bytes, bytearray)):
        raise ValueError("entropy must be bytes")
    entropy = bytes(entropy)
    if len(entropy) not in _ENTROPY_LENGTHS:
        raise ValueError("entropy length must be 16, 20, 24, 28 or 32 bytes")
    wordlist = load_wordlist()
    ent_bits = len(entropy) * 8
    cs_bits = ent_bits // 32
    checksum = hashlib.sha256(entropy).digest()[0] >> (8 - cs_bits)
    value = (int.from_bytes(entropy, "big") << cs_bits) | checksum
    total_bits = ent_bits + cs_bits
    n_words = total_bits // 11
    indices = [(value >> (11 * (n_words - 1 - i))) & 0x7FF for i in range(n_words)]
    return " ".join(wordlist[i] for i in indices)


def mnemonic_to_entropy(mnemonic: str) -> bytes:
    """Decode a BIP-39 mnemonic to entropy, verifying words and checksum."""
    if not isinstance(mnemonic, str):
        raise ValueError("mnemonic must be a string")
    words = unicodedata.normalize("NFKD", mnemonic).split()
    n_words = len(words)
    if n_words not in _WORD_COUNTS:
        raise ValueError("mnemonic must contain 12, 15, 18, 21 or 24 words")
    index = _word_index()
    value = 0
    for w in words:
        i = index.get(w)
        if i is None:
            raise ValueError("mnemonic contains a word not in the BIP-39 wordlist")
        value = (value << 11) | i
    ent_len = _WORD_COUNTS[n_words]
    cs_bits = ent_len * 8 // 32
    checksum = value & ((1 << cs_bits) - 1)
    entropy = (value >> cs_bits).to_bytes(ent_len, "big")
    expected = hashlib.sha256(entropy).digest()[0] >> (8 - cs_bits)
    if checksum != expected:
        raise ValueError("mnemonic checksum is invalid")
    return entropy


def generate_mnemonic(words: int = 12) -> str:
    """Generate a new mnemonic of 12/15/18/21/24 words from os.urandom."""
    if isinstance(words, bool) or not isinstance(words, int) or words not in _WORD_COUNTS:
        raise ValueError("word count must be 12, 15, 18, 21 or 24")
    return entropy_to_mnemonic(os.urandom(_WORD_COUNTS[words]))
