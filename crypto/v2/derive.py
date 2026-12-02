"""Derivation of the keys of Myrtana v2 from the master seed of the mnemonic.

Specification: docs\\protocol-v2.md, section 13.

    PRK        = HKDF-Extract(salt = "myrtana-v2-mnemonic-root", IKM = master_seed)
    ik_seed    = HKDF-Expand(PRK, "myrtana-v2-identity-key-v1", 32)
    onion_seed = HKDF-Expand(PRK, "myrtana-v2-tor-onion-v3-v1", 32)

The transition to the Tor v3 key (ED25519-V3): h = SHA-512(onion_seed), clamping of the first
32 bytes; h[0..63] — the expanded secret key; PUBKEY = B * h[0..31].
The address: base32(PUBKEY || CHECKSUM[0..1] || 0x03) + ".onion",
CHECKSUM = SHA3-256(".onion checksum" || PUBKEY || 0x03).

The mnemonic -> the master seed: BIP-39 (mnemonic_to_master_seed):
12 words, an empty passphrase.
The input of derive_seeds — the bytes of the master seed.

The public keys from the secrets (ik_public, onion_public) are computed by `cryptography`
(ed25519_lib.public_from_seed); the pure-Python ed25519_strict (not constant-time) is used here
only for the SHA-512 expansion with the clamping (expand_seed), without a scalar multiplication.
"""

import base64
import hashlib
import hmac
from dataclasses import dataclass

import ed25519_lib
import ed25519_strict as ed

SALT_MNEMONIC_ROOT = b"myrtana-v2-mnemonic-root"
INFO_IDENTITY_KEY = b"myrtana-v2-identity-key-v1"
INFO_TOR_ONION = b"myrtana-v2-tor-onion-v3-v1"

ONION_VERSION = b"\x03"
ONION_CHECKSUM_PREFIX = b".onion checksum"
ONION_SUFFIX = ".onion"


def _wipe_local(buf) -> None:
    """Erase a bytearray in place (like storage._wipe; storage imports derive, therefore
    here — a local copy without a dependency)."""
    if isinstance(buf, bytearray) and len(buf):
        import ctypes
        view = (ctypes.c_char * len(buf)).from_buffer(buf)
        ctypes.memset(ctypes.addressof(view), 0, len(buf))
        del view


# ------------------------------------------------------------ HKDF-SHA256 (RFC 5869)

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if not 0 < length <= 255 * 32:
        raise ValueError("HKDF: invalid output length")
    okm = b""
    t = b""
    i = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


# ------------------------------------------------------------ Tor v3

def onion_checksum(pubkey: bytes) -> bytes:
    return hashlib.sha3_256(ONION_CHECKSUM_PREFIX + pubkey + ONION_VERSION).digest()[:2]


def onion_address(pubkey: bytes) -> str:
    """The v3 address: 56 base32 characters (lower case, without padding) + ".onion"."""
    if len(pubkey) != 32:
        raise ValueError("PUBKEY: 32 bytes")
    raw = pubkey + onion_checksum(pubkey) + ONION_VERSION  # 35 bytes -> 56 characters
    return base64.b32encode(raw).decode("ascii").lower() + ONION_SUFFIX


def onion_pubkey_from_address(address: str) -> bytes:
    """The reverse parsing of the address with a check of the form, the version and the checksum.

    Only the canonical record is accepted: lower case, 56 characters, ".onion".
"""
    if not address.endswith(ONION_SUFFIX):
        raise ValueError("address: no .onion suffix")
    body = address[:-len(ONION_SUFFIX)]
    if len(body) != 56 or any(c not in "abcdefghijklmnopqrstuvwxyz234567" for c in body):
        raise ValueError("address: expected 56 lowercase base32 characters")
    raw = base64.b32decode(body.upper())
    pubkey, checksum, version = raw[:32], raw[32:34], raw[34:]
    if version != ONION_VERSION:
        raise ValueError("address: version is not 0x03")
    if not hmac.compare_digest(checksum, onion_checksum(pubkey)):
        raise ValueError("address: checksum")
    return pubkey


def onion_expanded_secret(onion_seed: bytes) -> bytes:
    """ED25519-V3: 64 bytes, h = SHA-512(onion_seed) after the clamping of h[0..31]."""
    return ed.expand_seed(onion_seed)


# ------------------------------------------------------------ derivation from the master seed

class _WipeableSecrets:
    """The secret fields are bytearrays, erased in
    place by wipe() (alias close(); also on leaving a `with` block). The dataclass stays frozen:
    the fields cannot be reassigned, but their buffers are zeroed. After wipe() the secret fields
    are all zeros; the public fields (onion_public, onion_address, ik_public) are untouched.

    Residual (not closed here): the intermediate bytes of hkdf_expand / SHA-512 / ed.expand_seed
    live until the garbage collection; the caller's own copy of the seed is the caller's."""

    _SECRET_FIELDS = ()

    def wipe(self) -> None:
        for name in self._SECRET_FIELDS:
            _wipe_local(getattr(self, name))

    close = wipe

    @property
    def wiped(self) -> bool:
        return all(not any(getattr(self, name)) for name in self._SECRET_FIELDS)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.wipe()
        return False


@dataclass(frozen=True)
class DerivedKeys(_WipeableSecrets):
    ik_seed: bytearray           # 32 bytes, a secret: the HKDF output of the identity-key label
    ik_public: bytes             # 32 bytes, IK (Ed25519, RFC 8032) from ik_seed
    onion_seed: bytearray        # 32 bytes, a secret
    onion_expanded_secret: bytearray  # 64 bytes, a secret (ED25519-V3)
    onion_public: bytes          # 32 bytes
    onion_address: str

    _SECRET_FIELDS = ("ik_seed", "onion_seed", "onion_expanded_secret")

    def __repr__(self) -> str:  # the secrets do not get into the logs and the tracebacks
        return f"DerivedKeys(ik_public={self.ik_public.hex()}, onion_address={self.onion_address!r})"


def derive_seeds(master_seed: bytes) -> tuple[bytes, bytes]:
    """(ik_seed, onion_seed) — 32 bytes each."""
    if not isinstance(master_seed, (bytes, bytearray)) or len(master_seed) == 0:
        raise ValueError("master seed: non-empty bytes")
    prk = hkdf_extract(SALT_MNEMONIC_ROOT, master_seed)   # hmac accepts a bytearray
    return hkdf_expand(prk, INFO_IDENTITY_KEY, 32), hkdf_expand(prk, INFO_TOR_ONION, 32)


def derive_from_master_seed(master_seed: bytes) -> DerivedKeys:
    """The secret fields are bytearrays: call wipe()/close() (or use `with`) when they are no longer needed."""
    seeds = derive_seeds(master_seed)
    ik_seed, onion_seed = bytearray(seeds[0]), bytearray(seeds[1])
    seeds = None
    expanded = bytearray(onion_expanded_secret(onion_seed))
    # B * clamp(SHA-512(seed)[:32]) == the RFC 8032 public key of the seed: through cryptography
    onion_public = ed25519_lib.public_from_seed(onion_seed)
    return DerivedKeys(
        ik_seed=ik_seed,
        ik_public=ed25519_lib.public_from_seed(ik_seed),
        onion_seed=onion_seed,
        onion_expanded_secret=expanded,
        onion_public=onion_public,
        onion_address=onion_address(onion_public),
    )


# ------------------------------------------------------------ Tor keys from onion_seed

@dataclass(frozen=True)
class OnionKeys(_WipeableSecrets):
    """The Tor v3 keys from the ready onion_seed (the seed from the store of the node, with the password entry).
    The secret fields are bytearrays: wipe()/close() erases them."""
    onion_seed: bytearray        # 32 bytes, a secret (our own copy of the caller's seed)
    onion_expanded_secret: bytearray  # 64 bytes, a secret (ED25519-V3)
    onion_public: bytes          # 32 bytes
    onion_address: str

    _SECRET_FIELDS = ("onion_seed", "onion_expanded_secret")

    def __repr__(self) -> str:  # the secrets do not get into the logs and the tracebacks
        return f"OnionKeys(onion_address={self.onion_address!r})"


def derive_onion_keys(onion_seed: bytes) -> OnionKeys:
    """The same output as in derive_from_master_seed, but from onion_seed (exactly 32 bytes).

    derive_onion_keys(derive_seeds(m)[1]).onion_address == derive_from_master_seed(m).onion_address.
"""
    if not isinstance(onion_seed, (bytes, bytearray)) or len(onion_seed) != 32:
        raise ValueError("onion_seed: exactly 32 bytes")
    seed = bytearray(onion_seed)  # our own copy: wipe() erases it, the caller's buffer is not touched
    expanded = bytearray(onion_expanded_secret(seed))
    onion_public = ed25519_lib.public_from_seed(seed)  # = B * clamp(expanded[:32]), RFC 8032
    return OnionKeys(
        onion_seed=seed,
        onion_expanded_secret=expanded,
        onion_public=onion_public,
        onion_address=onion_address(onion_public),
    )


def onion_public_from_seed(onion_seed: bytes) -> bytes:
    """Only the public key of Tor v3 (32 bytes) from onion_seed — the same output as
    derive_onion_keys(onion_seed).onion_public, without OnionKeys and the bytes copies of the seed and of the expanded
    secret: the RFC 8032 public key (= B * clamp(SHA-512(seed)[:32])) through cryptography, which takes
    the bytearray of the caller without a copy and keeps the expansion in its own memory."""
    if not isinstance(onion_seed, (bytes, bytearray)) or len(onion_seed) != 32:
        raise ValueError("onion_seed: exactly 32 bytes")
    return ed25519_lib.public_from_seed(onion_seed)


# ------------------------------------------------------------ mnemonic -> master seed (BIP-39)

def mnemonic_to_master_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """BIP-39: PBKDF2-HMAC-SHA512(password = NFKD(mnemonic), salt = "mnemonic" + NFKD(phrase),
    2048 iterations, 64 bytes). The checksum of the words is not verified: the dictionary is not connected here,
    the input is a string of words in lower case separated by spaces."""
    import unicodedata
    if not isinstance(mnemonic, str) or not mnemonic.strip():
        raise ValueError("mnemonic: a non-empty string of words")
    # the PBKDF2 password — in a bytearray, erased after the output (the intermediate str
    # and bytes from encode remain until the garbage collection — a residual risk)
    m = bytearray(unicodedata.normalize("NFKD", mnemonic).encode("utf-8"))
    salt = ("mnemonic" + unicodedata.normalize("NFKD", passphrase)).encode("utf-8")
    try:
        return hashlib.pbkdf2_hmac("sha512", m, salt, 2048, 64)
    finally:
        _wipe_local(m)
