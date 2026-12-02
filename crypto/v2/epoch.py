"""Epoch chain and message encryption (section 17.3).

    epoch_root = HPKE export("myrtana-v2-epoch-root", 32)          (hpke.py)
    CK_0       = HKDF-Extract(salt = epoch_id, IKM = epoch_root)
    MK_i       = HKDF-Expand(CK_{i-1}, "myrtana-v2-msg-key" || BE16(i), 32)
    CK_i       = HKDF-Expand(CK_{i-1}, "myrtana-v2-msg-chain-next" || BE16(i), 32)
    nonce_i    = HKDF-Expand(MK_i, "myrtana-v2-msg-nonce", 12)
    body       = ChaCha20-Poly1305.Seal(MK_i, nonce_i, aad = header[0..76], plaintext)

Forward-skip (sections 12.1, 17.3): for msg_index = j > last the chain is advanced from
CK_last to CK_{j-1} (intermediate MK are neither derived nor stored), then MK_j, nonce_j,
CK_j. The state is fixed only after a successful AEAD check.

Stateless module: the functions receive and return values; writing is done by storage/protocol_a.

Wiping (17.3) — as far as possible. seal and open_at hold CK_i (including the intermediate ones
during forward-skip), MK_i and nonce_i in bytearray and wipe them (storage._wipe) right after
use, including on error. open_at returns CK_j as a bytearray: the caller wipes it. The remainder that
cannot be wiped: bytes returned by derive.hkdf_extract and derive.hkdf_expand (bytearray copies are
made from them), and intermediate bytes inside HKDF/HMAC and ChaCha20-Poly1305 (cryptography).
chain_init, chain_next, message_key and message_nonce return bytes as they are.
"""

import derive
import storage
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

MAX_MSG_INDEX = 50          # 12.1: allowed msg_index 1..50
MAX_SKIP_STEPS = 49         # 17.3: no more than 49 intermediate chain steps
NONCE_LEN = 12
CK_LEN = 32
MK_LEN = 32
TAG_LEN = 16

LABEL_EPOCH_ROOT = b"myrtana-v2-epoch-root"
LABEL_MSG_KEY = b"myrtana-v2-msg-key"
LABEL_CHAIN_NEXT = b"myrtana-v2-msg-chain-next"
LABEL_NONCE = b"myrtana-v2-msg-nonce"


class EpochError(ValueError):
    """Input data violation (lengths, index outside 1..50)."""


class AeadError(Exception):
    """AEAD error on opening a message: substitution of the ciphertext, AAD or key."""


def _be16(i: int) -> bytes:
    if type(i) is not int or not 0 <= i <= 0xFFFF:
        raise EpochError("msg_index: integer 0..65535")
    return i.to_bytes(2, "big")


def _check_index(i: int) -> None:
    if type(i) is not int or not 1 <= i <= MAX_MSG_INDEX:
        raise EpochError("msg_index: 1..50")


def _buf(value):
    """bytes and bytearray as they are (without an extra copy of the secret); otherwise bytes(value)."""
    return value if isinstance(value, (bytes, bytearray)) else bytes(value)


def chain_init(epoch_id: bytes, epoch_root: bytes) -> bytes:
    """CK_0 = HKDF-Extract(salt = epoch_id, IKM = epoch_root)."""
    if len(epoch_id) != 16 or len(epoch_root) != 32:
        raise EpochError("epoch_id 16 B, epoch_root 32 B")
    return derive.hkdf_extract(bytes(epoch_id), _buf(epoch_root))


def chain_next(ck_prev: bytes, i: int) -> bytes:
    """CK_i = HKDF-Expand(CK_{i-1}, "myrtana-v2-msg-chain-next" || BE16(i), 32)."""
    _check_index(i)
    return derive.hkdf_expand(_buf(ck_prev), LABEL_CHAIN_NEXT + _be16(i), CK_LEN)


def message_key(ck_prev: bytes, i: int) -> bytes:
    """MK_i = HKDF-Expand(CK_{i-1}, "myrtana-v2-msg-key" || BE16(i), 32)."""
    _check_index(i)
    return derive.hkdf_expand(_buf(ck_prev), LABEL_MSG_KEY + _be16(i), MK_LEN)


def message_nonce(mk: bytes) -> bytes:
    """nonce_i = HKDF-Expand(MK_i, "myrtana-v2-msg-nonce", 12)."""
    return derive.hkdf_expand(_buf(mk), LABEL_NONCE, NONCE_LEN)


def seal(ck_prev: bytes, i: int, aad: bytes, plaintext: bytes) -> bytes:
    """Encryption of message i: returns ciphertext || MAC (16).
    MK_i and nonce_i are wiped after use (as far as possible, see the module description)."""
    mk = bytearray(message_key(ck_prev, i))
    nonce = bytearray()
    try:
        nonce = bytearray(message_nonce(mk))
        return ChaCha20Poly1305(mk).encrypt(nonce, bytes(plaintext), bytes(aad))
    finally:
        storage._wipe(mk)
        storage._wipe(nonce)


def open_at(ck_last: bytes, last: int, j: int, aad: bytes, body: bytes) -> tuple[bytes, bytearray]:
    """Forward-skip: open message j with state (CK_last, last), last < j.

    Returns (plaintext, CK_j). CK_j is a bytearray: the caller wipes it after writing.
    Intermediate keys are not stored. Raises AeadError on an AEAD error — in that case
    the caller does not change the state.

    Wiping (as far as possible): a working copy of CK_last, each intermediate CK_i right
    after the next one is derived, CK_{j-1}, MK_j and nonce_j on exit, including on error;
    on error CK_j is wiped too. The passed ck_last is not touched: it belongs to the caller.
"""
    _check_index(j)
    if type(last) is not int or not 0 <= last < j:
        raise EpochError("last_msg_index: 0 <= last < j")
    if j - last - 1 > MAX_SKIP_STEPS:
        raise EpochError("forward-skip: more than 49 intermediate steps")
    if len(body) < TAG_LEN:
        raise AeadError("AEAD: body shorter than MAC")
    cur = bytearray(ck_last)                 # working copy of CK_last
    mk = bytearray()
    nonce = bytearray()
    ck_j = bytearray()
    done = False
    try:
        for i in range(last + 1, j):         # intermediate CK_i, without MK
            nxt = bytearray(chain_next(cur, i))
            storage._wipe(cur)               # CK_{i-1} is wiped after CK_i is derived
            cur = nxt
        mk = bytearray(message_key(cur, j))  # cur = CK_{j-1}
        nonce = bytearray(message_nonce(mk))
        try:
            plaintext = ChaCha20Poly1305(mk).decrypt(nonce, bytes(body), bytes(aad))
        except InvalidTag:
            raise AeadError("AEAD: message does not open") from None
        ck_j = bytearray(chain_next(cur, j))
        done = True
        return plaintext, ck_j
    finally:
        storage._wipe(cur)
        storage._wipe(mk)
        storage._wipe(nonce)
        if not done:
            storage._wipe(ck_j)
