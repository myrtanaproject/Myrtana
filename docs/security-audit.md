# Security audit of Myrtana Protocol v2

> **Status (2026-12-02):** the findings below were addressed before the v1.0 release. HIGH (onion private key in the stem TRACE log) — fixed. MEDIUM (secrets kept after stop) — fixed in part (see the limitation in `docs/test-skips.md` and the release notes). LOW (frame log correlation) — fixed. LOW (expired frame with index zero) — fixed. Line references point to the audit snapshot and may differ from the released code.

Static code review of 30 November 2026 against the [protocol specification](protocol-v2.md). Result: one HIGH finding, one MEDIUM and two LOW. The main risk was that the private key of the onion service could reach the diagnostic log of Stem. The code changes below were proposed for review. Parser tests were added to the project.

## Scope

All incoming bytes of the Tor v3 transport are treated as untrusted. Checked: the binary parser and frame boundaries, cryptographic primitives and key derivation, protocol state, metadata, the lifetime of secrets, and error handling. The production code in the reviewed snapshot is Python. Rust is represented by a test-vector generator. A network experiment with Tor and a check of memory dumps were not performed.

## [HIGH] The onion service private key can reach the TRACE log

**Location.** `TorNode.publish()`, [crypto/v2/tor_control.py:394](crypto/v2/tor_control.py#L394).

**Mechanism and impact.** The `ADD_ONION` control command includes the expanded private key in Base64. Stem 1.8.2 passes the outgoing command in full to TRACE when control-protocol tracing is enabled. A reader of such a log obtains a key that allows impersonating the same onion address. `Flags=DiscardPK` affects the Tor reply only. The disclosure happens when the outgoing command is logged. This violates the restriction in §1.12 on log contents.

**Proposed patch.** Install a filter on the Stem logger at process start, before the first call to the Tor controller.

```python
from stem.util import log as stem_log

stem_trace_level = stem_log.logging_level(stem_log.TRACE)
stem_log.get_logger().addFilter(
    lambda record: record.levelno != stem_trace_level
)
```

## [MEDIUM] TorNode keeps the private key after stop

**Location.** `TorNode.__init__()`, `TorNode.stop()` and `derive_onion_keys()`. [tor_control.py:294](crypto/v2/tor_control.py#L294) · [tor_control.py:416](crypto/v2/tor_control.py#L416) · [derive.py:165](crypto/v2/derive.py#L165)

**Mechanism and impact.** `self._keys` holds the onion seed and the expanded key in immutable `bytes`. The `master_seed` branch additionally holds the Ed25519 seed of the identity. Stopping Tor leaves the object reachable, which extends the period in which the secrets can be found in a process dump. §17.3 acknowledges that temporary copies exist in Python and in cryptographic libraries. This finding concerns the copies the application keeps in its own state.

**Proposed patch.** Store the public address separately and keep one mutable buffer for the expanded key in `TorNode`. For input with `master_seed`, derive only the onion branch of HKDF. For a restart, obtain the key from the open store. A fragment of the lifecycle change is shown below; `_stop_tor()` contains the previous stop code.

```python
# In the constructor, after obtaining onion_seed.
self._onion_address = derive.onion_address(
    derive.onion_public_from_seed(onion_seed)
)
self._expanded_key = bytearray(derive.onion_expanded_secret(onion_seed))

# In stop().
try:
    self._stop_tor()
finally:
    derive._wipe_local(self._expanded_key)
    self._expanded_key = None
```

In `publish()`, use `_expanded_key` and `_onion_address`. Temporary `bytes` created during expansion and the command strings remain a limitation of the current stack.

## [LOW] The frame log allows linking records about one message

**Location.** `_msg_tag()` and `OnionListener._frame_record()`. [onion_transport.py:84](crypto/v2/onion_transport.py#L84) · [onion_transport.py:536](crypto/v2/onion_transport.py#L536)

**Mechanism and impact.** The INFO log contains the first 32 bits of `SHA-256(msg_id)`, the packet type and the reply length. The tag is computed before authentication. A reader who knows a `msg_id` can find the matching records. Repeated arrivals of the same identifier produce the same tag. §1.12 allows logging the reason code.

**Proposed patch.** Remove `_msg_tag` and the passing of `tag` to the log and to `frame_log()`. Update the consumers of the diagnostic records and keep the reason code in the log.

```python
_log.info("onion: frame reason=%s", reason)
```

## [LOW] An expired frame with index zero consumes the error quota

**Location.** `ProtocolA.check_envelope()`, [crypto/v2/protocol_a.py:1657](crypto/v2/protocol_a.py#L1657).

**Mechanism and impact.** §12.1 requires silently dropping `msg_index == 0`. After the signature check, the `EXPIRED` branch runs before the index check. For a known signer this can produce a signed `ERR_EXPIRED` and occupy the shared ten-minute error window for its IK.

**Proposed patch.** Check the zero index before handling `EXPIRED`, keeping the signature check and the monotonic time update.

```python
view = self.advance(p.ik_s, system_time)
if p.msg_index == 0:
    return _drop(Reason.EPOCH_INDEX_ZERO)
if window is Window.EXPIRED:
    if not self._err_allowed(p.ik_s, view.now):
        return _drop(Reason.ERR_THROTTLED)
    return Decision(Action.REPLY_EXPIRED, Reason.EXPIRED, p)
```

## Results of the other checks

- **Binary format.** The transport checks the 3749-byte limit before reading the frame body. No overflow or allocation driven by an arbitrary length was found on the checked path. Fixed-size packets require an exact length. For the variable payload of `DATA_ENVELOPE`, the size is bounded by the frame boundary; the authenticity of the content and the signature are checked by the next layer. [Frame reading](crypto/v2/onion_transport.py#L200) · [Envelope parser](crypto/v2/wire.py#L395)
- **Argon2id and identity derivation.** Type, version `0x13`, memory `65536 KiB`, `t=3`, `p=4`, 16-byte salt and 32-byte output match §17.1. In the implementation the mnemonic goes through BIP-39 and HKDF to separate domains for IK and Tor. Argon2id derives the KEK from the store password. [Argon2id](crypto/v2/storage.py#L766) · [Identity HKDF](crypto/v2/derive.py#L128)
- **Store HKDF.** The wrappers of `epoch_keys` and `send_queue` used a shared domain. Practical collision requires equal 16-byte `epoch_id` and `msg_id` for one contact. The separation has since been fixed by a type tag in `info` (store format version 2). [Epoch wrapper](crypto/v2/storage.py#L844) · [Queue wrapper](crypto/v2/storage.py#L1006)
- **Ed25519.** Checks cover `S < L`, canonical encoding and small-order `A` and `R`. Acceptance of mixed-order keys is explicitly allowed by §1.7. [Signature check](crypto/v2/ed25519_lib.py#L77)
- **Replay, ordering and versions.** A repeated accepted `msg_id` gets `DUPLICATE`. Skipping indices forward is allowed by §17.3. Versions other than `0x02` are rejected. Group-chat roles are absent from the checked specification and implementation. [Message acceptance](crypto/v2/protocol_a.py#L1692) · [Specification](protocol-v2.md)
- **Metadata.** The `created_at` visible to the recipient, the persistent onion address and the variable frame size follow the v2 format. Estimating the linking of network sessions from observed Tor traffic requires measurements. [Specification, §3 and §15](protocol-v2.md)

## Testing

`crypto/v2/test_wire_boundaries_pytest.py` contains 41 parameterised cases covering empty and truncated buffers, extra bytes in fixed-size packets, zero `count`, wrong version, type and flags, and the minimum length of both `DATA_ENVELOPE` variants. In the released version these checks are written as `unittest` tests.

The targeted run together with the existing format, test-vector and cryptographic tests reported **220 tests and 1148 subtests passed** on the audit snapshot.
