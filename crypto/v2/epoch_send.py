"""Sending side of epochs (12.1, 17.3).

Design rules:
  * the state of the sending epoch lives only in memory: after a restart — a new epoch;
  * index 50 is used fully; the 51st message starts a new epoch;
  * re-encryption (reencrypt) — always a new epoch, msg_id and created_at unchanged;
  * Alice's pool key (the oldest received_at_ms) goes AVAILABLE → USED in one
    transaction with building the envelope of the new epoch; a failure before COMMIT — rollback, memory unchanged.

The chain is as on the receiving side (protocol_a.receive_envelope): CK_0 = chain_init(epoch_id, root),
message i is encrypted from CK_{i-1}, CK_i = chain_next(CK_{i-1}, i) (the same as epoch.open_at returns).
HPKE info: "myrtana-v2-epoch-init" || IK_S (own) || IK_R (recipient) ||
epoch_id || KEY_ID.
"""

import os
import threading

import epoch
import hpke
import storage
import wire

INFO_LABEL = b"myrtana-v2-epoch-init"


class PoolEmpty(Exception):
    """The contact has no AVAILABLE key in Alice's pool."""


class EpochSender:
    """Sender of epochs. send/reencrypt are serialized by a lock per object (lock → transaction).
    The storage itself (KeyStore) is used from one thread only (threading contract, see KeyStore and the plan
    of stage 2, section 9): the object lock does not replace this."""

    def __init__(self, store, own_ik: bytes, sign):
        if not isinstance(own_ik, bytes) or len(own_ik) != 32:
            raise ValueError("own_ik: 32 bytes")
        self._lock = threading.Lock()
        self._store = store
        self._own_ik = own_ik
        self._sign = sign
        self._state = {}            # peer_ik -> (epoch_id, last_index, ck_last: bytearray)

    # ------------------------------------------------------------------ public

    def send(self, peer_ik: bytes, msg_id: bytes, created_at: int,
             plaintext: bytes) -> bytes:
        """DATA_ENVELOPE: header(77) || payload || sig. No state or last == 50 —
        a new epoch (IS_EPOCH_INIT, index 1); otherwise index last + 1 without a flag."""
        with self._lock:
            st = self._state.get(peer_ik)
            if st is None or st[1] >= epoch.MAX_MSG_INDEX:
                return self._new_epoch(peer_ik, msg_id, created_at, plaintext)
            return self._next_in_epoch(peer_ik, st, msg_id, created_at, plaintext)

    def reencrypt(self, peer_ik: bytes, msg_id: bytes, created_at: int,
                  plaintext: bytes) -> bytes:
        """Re-encryption: always a new epoch, msg_id and created_at unchanged."""
        with self._lock:
            return self._new_epoch(peer_ik, msg_id, created_at, plaintext)

    def reset_peer(self, peer_ik: bytes) -> None:
        """Recreation of the in-memory session (12.4; Hard Reset):
        the sending epoch state of the contact is deleted, ck is wiped with zeros. The next send
        starts a new epoch. Memory only: the storage is not touched. No state — nothing to do."""
        if not isinstance(peer_ik, bytes) or len(peer_ik) != 32:
            raise ValueError("peer_ik: 32 bytes")
        with self._lock:
            old = self._state.pop(peer_ik, None)
            if old is not None:
                storage._wipe(old[2])

    def close(self) -> None:
        """Wipe the CK of all sending epochs and clear the state.
        The epoch root and CK_0 are not kept in _state (they are wiped in _new_epoch). Memory only:
        the storage is not touched. A repeated call — nothing. After close() the next send
        starts a new epoch (as after a restart)."""
        with self._lock:
            for st in self._state.values():
                storage._wipe(st[2])
            self._state.clear()

    # ------------------------------------------------------------------ internal

    def _set_state(self, peer_ik: bytes, epoch_id: bytes, index: int, ck: bytearray) -> None:
        old = self._state.get(peer_ik)
        self._state[peer_ik] = (epoch_id, index, ck)
        if old is not None and old[2] is not ck:
            storage._wipe(old[2])

    def _next_in_epoch(self, peer_ik, st, msg_id, created_at, plaintext) -> bytes:
        epoch_id, last, ck_prev = st
        i = last + 1
        if not 1 <= i <= epoch.MAX_MSG_INDEX:
            raise epoch.EpochError("msg_index: 1..50")
        header = wire.build_envelope_header(self._own_ik, epoch_id, i, msg_id, created_at, 0)
        body = epoch.seal(ck_prev, i, header, plaintext)
        ck_i = bytearray(epoch.chain_next(ck_prev, i))
        # the index is burned BEFORE signing: a signing failure does not allow the nonce to be reused
        self._set_state(peer_ik, epoch_id, i, ck_i)
        sig = self._sign(wire.signed_envelope(header, body))
        _check_sig(sig)
        return header + body + sig

    def _new_epoch(self, peer_ik, msg_id, created_at, plaintext) -> bytes:
        if not isinstance(peer_ik, bytes) or len(peer_ik) != 32:
            raise ValueError("peer_ik: 32 bytes")
        sk_e = bytearray()
        root = bytearray()
        ck0 = bytearray()
        ck1 = bytearray()
        done = False
        try:
            with self._store.transaction():
                try:
                    key_id, pub = self._store.alice_take_available_in_tx(peer_ik)
                except storage.KeyNotFoundError:
                    raise PoolEmpty("pool empty: no AVAILABLE key") from None
                epoch_id = os.urandom(16)
                sk_e = bytearray(os.urandom(32))
                info = INFO_LABEL + self._own_ik + peer_ik + epoch_id + key_id
                enc, ctx = hpke.setup_base_s(pub, info, sk_e)   # without a copy
                storage._wipe(sk_e)
                root = bytearray(ctx.export(epoch.LABEL_EPOCH_ROOT, 32))
                ck0 = bytearray(epoch.chain_init(epoch_id, root))
                storage._wipe(root)
                header = wire.build_envelope_header(self._own_ik, epoch_id, 1, msg_id,
                                                    created_at, wire.FLAG_EPOCH_INIT)
                body = epoch.seal(ck0, 1, header, plaintext)
                ck1 = bytearray(epoch.chain_next(ck0, 1))
                storage._wipe(ck0)
                payload = key_id + enc + body
                sig = self._sign(wire.signed_envelope(header, payload))
                _check_sig(sig)
            # COMMIT passed: the pool key is USED, the epoch is fixed in memory
            self._set_state(peer_ik, epoch_id, 1, ck1)
            done = True
            return header + payload + sig
        finally:
            storage._wipe(sk_e)
            storage._wipe(root)
            storage._wipe(ck0)
            if not done:
                storage._wipe(ck1)


def _check_sig(sig) -> None:
    if not isinstance(sig, bytes) or len(sig) != wire.SIG_LEN:
        raise ValueError("signature: 64 bytes")
