"""Generator of vectors/mac_wrap_v2.json: MAC strings and wrappers of keystore format 2.

Usage: py -3 -I gen_mac_wrap_vectors.py [storage_dir] [output_file]
  storage_dir: directory with crypto\\v2 modules (default C:/Share/claude/myrtana_pub/crypto/v2)
  output_file: default C:/Share/claude/myrtana-rs/vectors/mac_wrap_v2.json

All inputs are constants in this file (no os.urandom, no secrets, no time). The values are computed
by the functions of storage.py itself. The AEAD (ChaCha20-Poly1305) of the epoch_keys and send_queue
blobs (task 207b): the nonce there is os.urandom inline in KeyStore (storage.py:2738, 3302), not a
parameter of a function; so os.urandom is monkeypatched here to return a FIXED nonce, and the AEAD
is computed with the same calls as KeyStore (epoch_wrapper / derive_send_queue_wrapper, the AAD of
storage.py:2687-2688 / 1046). THE NONCE IS FIXED ONLY FOR THESE VECTORS (never reuse it in production).
The 'ciphertext' / 'payload' inputs of the older row MAC vectors stay arbitrary fixed bytes.
"""
import json
import os
import sys

sys.dont_write_bytecode = True
STORAGE_DIR = sys.argv[1] if len(sys.argv) > 1 else "C:/Share/claude/myrtana_pub/crypto/v2"
OUT = sys.argv[2] if len(sys.argv) > 2 else "C:/Share/claude/myrtana-rs/vectors/mac_wrap_v2.json"
sys.path.insert(0, STORAGE_DIR)

import storage as S  # noqa: E402

# ---- fixed inputs
KEK = bytes(range(0x00, 0x20))
SALT = bytes(range(0xA0, 0xB0))
IK_S = bytes((0x40 + i) & 0xFF for i in range(32))
KEY_ID = bytes.fromhex("01020304")
MSG_ID = bytes(range(0x70, 0x80))
EPOCH_ID = bytes(range(0x90, 0xA0))
NONCE12 = bytes(range(0xC0, 0xCC))
EPOCH_CT = bytes((0x10 + i) & 0xFF for i in range(48))        # arbitrary, 48 B
SQ_PAYLOAD = bytes((0x20 + i) & 0xFF for i in range(40))      # arbitrary blob, 40 B (>= 28)
ONION_INDEX = bytes((0x30 + i) & 0xFF for i in range(32))
ONION_CT = bytes((0x50 + i) & 0xFF for i in range(90))
NAME_CT = bytes((0x60 + i) & 0xFF for i in range(40))
IK_A = bytes((0x11 * (i + 1)) & 0xFF for i in range(32))
NONCE_A = bytes((0x80 + i) & 0xFF for i in range(32))
PHR_REQUEST = bytes((i * 7) & 0xFF for i in range(171))
AEAD_NONCE_EPOCH = NONCE12                                    # FIXED, only for the vectors
AEAD_NONCE_QUEUE = bytes(range(0xD0, 0xDC))                   # FIXED, only for the vectors
EPOCH_CK = bytes((0x05 + 3 * i) & 0xFF for i in range(32))    # plaintext of the epoch blob (CK)
SQ_PLAIN = b"myrtana send_queue test payload"                 # plaintext of the queue blob, 31 B
MSG_BODY = bytes((0x90 + i) & 0xFF for i in range(40))        # arbitrary, 40 B (>= 29)
T0 = 1700000000000
T1 = 1700000001234
T2 = 1700000002345

vectors = []


def h(b):
    return b.hex()


def add(name, source, inputs, out):
    vectors.append({"name": name, "source": source, "inputs": inputs, "output": h(out),
                    "output_len": len(out)})


def const(name, value, source):
    vectors.append({"name": name, "source": source, "inputs": {}, "output": h(value),
                    "output_len": len(value)})


# ---- constants (strings of the formulas), hex
const("WRAP_INFO_EPOCH", S.WRAP_INFO_EPOCH, "storage.py:290")
const("WRAP_INFO_QUEUE", S.WRAP_INFO_QUEUE, "storage.py:291")
const("LABEL_WRAP", S.LABEL_WRAP, "storage.py:287")
const("LABEL_MAC", S.LABEL_MAC, "storage.py:292")
const("INFO_STATUS_MAC", S.INFO_STATUS_MAC, "storage.py:293")
const("INFO_META_MAC", S.INFO_META_MAC, "storage.py:294")
const("INFO_INTEGRITY_MAC", S.INFO_INTEGRITY_MAC, "storage.py:364")
const("AAD_PREFIX", S.AAD_PREFIX, "storage.py:295")
const("ROW_MAC_PREFIX", S.ROW_MAC_PREFIX, "storage.py:296")
const("STATE_MAC_PREFIX", S.STATE_MAC_PREFIX, "storage.py:297")
const("ALICE_ROW_MAC_PREFIX", S.ALICE_ROW_MAC_PREFIX, "storage.py:300")
const("ALICE_STATE_MAC_PREFIX", S.ALICE_STATE_MAC_PREFIX, "storage.py:301")
const("EPOCH_ROW_MAC_PREFIX", S.EPOCH_ROW_MAC_PREFIX, "storage.py:303")
const("EPOCH_STATE_MAC_PREFIX", S.EPOCH_STATE_MAC_PREFIX, "storage.py:304")
const("SEND_QUEUE_ROW_MAC_PREFIX", S.SEND_QUEUE_ROW_MAC_PREFIX, "storage.py:307")
const("SEND_QUEUE_STATE_MAC_PREFIX", S.SEND_QUEUE_STATE_MAC_PREFIX, "storage.py:308")
const("CONTACTS_ROW_MAC_PREFIX", S.CONTACTS_ROW_MAC_PREFIX, "storage.py:310")
const("CONTACTS_STATE_MAC_PREFIX", S.CONTACTS_STATE_MAC_PREFIX, "storage.py:311")
const("META_MAC_PREFIX", S.META_MAC_PREFIX, "storage.py:359")
const("INTEGRITY_ROW_PREFIX", S.INTEGRITY_ROW_PREFIX, "storage.py:365")
const("INTEGRITY_STATE_PREFIX", S.INTEGRITY_STATE_PREFIX, "storage.py:366")
const("PHR_TAG", S.PHR_TAG, "storage.py:367")

# ---- keys
STATUS_KEY, META_KEY = S.derive_mac_keys(KEK)
add("status_mac_key", "storage.py:813 derive_mac_keys (item 0)", {"kek": h(KEK)}, STATUS_KEY)
add("meta_mac_key", "storage.py:813 derive_mac_keys (item 1)", {"kek": h(KEK)}, META_KEY)
INTEG_KEY = S.derive_integrity_mac_key(KEK)
add("integrity_mac_key", "storage.py:959 derive_integrity_mac_key", {"kek": h(KEK)}, INTEG_KEY)

# ---- wrappers (HKDF-Expand outputs); the AEAD is not computed (nonce is os.urandom inline)
add("prekeys_wrapper", "storage.py:802 derive_wrapper",
    {"kek": h(KEK), "contact": h(IK_S), "key_id": h(KEY_ID),
     "info": h(IK_S + KEY_ID)},
    S.derive_wrapper(KEK, IK_S, KEY_ID))
add("epoch_wrapper", "storage.py:870 epoch_wrapper",
    {"kek": h(KEK), "ik_s": h(IK_S), "epoch_id": h(EPOCH_ID),
     "info": h(S.WRAP_INFO_EPOCH + IK_S + EPOCH_ID)},
    S.epoch_wrapper(KEK, IK_S, EPOCH_ID))
add("send_queue_wrapper", "storage.py:1033 derive_send_queue_wrapper",
    {"kek": h(KEK), "contact": h(IK_S), "msg_id": h(MSG_ID),
     "info": h(S.WRAP_INFO_QUEUE + IK_S + MSG_ID)},
    S.derive_send_queue_wrapper(KEK, IK_S, MSG_ID))
# the same IDs under the other tag: shows the domain separation (epoch_id == msg_id bytes)
add("epoch_wrapper_same_id_as_queue", "storage.py:870 epoch_wrapper (epoch_id := msg_id)",
    {"kek": h(KEK), "ik_s": h(IK_S), "epoch_id": h(MSG_ID),
     "info": h(S.WRAP_INFO_EPOCH + IK_S + MSG_ID)},
    S.epoch_wrapper(KEK, IK_S, MSG_ID))
add("send_queue_aad", "storage.py:1046 _send_queue_aad", {"msg_id": h(MSG_ID)},
    S._send_queue_aad(MSG_ID))
add("prekeys_aad", "storage.py:1027 _aad", {"key_id": h(KEY_ID)}, S._aad(KEY_ID))

# ---- meta_mac
add("meta_mac", "storage.py:948 meta_mac",
    {"meta_mac_key": h(META_KEY), "salt": h(SALT), "version": 2,
     "argon2_m_kib": S.ARGON2_M_KIB, "argon2_t": S.ARGON2_T, "argon2_p": S.ARGON2_P,
     "argon2_version": S.ARGON2_VERSION, "kek_len": S.KEK_LEN},
    S.meta_mac(META_KEY, SALT, 2))

# ---- row_mac, one row of each table
rm_prekeys = S.row_mac(STATUS_KEY, IK_S, KEY_ID, "ACTIVE", None, 1, None)
add("row_mac.prekeys.active", "storage.py:825 row_mac",
    {"status_mac_key": h(STATUS_KEY), "contact": h(IK_S), "key_id": h(KEY_ID),
     "status": "ACTIVE", "deprecated_at_ms": None, "ver": 1, "used_at_ms": None}, rm_prekeys)
rm_prekeys_used = S.row_mac(STATUS_KEY, IK_S, KEY_ID, "USED", T1, 3, T2)
add("row_mac.prekeys.used", "storage.py:825 row_mac",
    {"status_mac_key": h(STATUS_KEY), "contact": h(IK_S), "key_id": h(KEY_ID),
     "status": "USED", "deprecated_at_ms": T1, "ver": 3, "used_at_ms": T2}, rm_prekeys_used)
rm_alice = S.alice_row_mac(STATUS_KEY, IK_S, KEY_ID, "DEPRECATED", 2, T0, T1)
add("row_mac.alice_pool.deprecated", "storage.py:914 alice_row_mac",
    {"status_mac_key": h(STATUS_KEY), "contact": h(IK_S), "key_id": h(KEY_ID),
     "status": "DEPRECATED", "ver": 2, "received_at_ms": T0, "deprecated_at_ms": T1}, rm_alice)
rm_alice_av = S.alice_row_mac(STATUS_KEY, IK_S, KEY_ID, "AVAILABLE", 1, T0, None)
add("row_mac.alice_pool.available", "storage.py:914 alice_row_mac",
    {"status_mac_key": h(STATUS_KEY), "contact": h(IK_S), "key_id": h(KEY_ID),
     "status": "AVAILABLE", "ver": 1, "received_at_ms": T0, "deprecated_at_ms": None}, rm_alice_av)
rm_epoch = S.epoch_row_mac(STATUS_KEY, IK_S, EPOCH_ID, 17, T1, T0, 4, NONCE12, EPOCH_CT)
add("row_mac.epoch_keys", "storage.py:880 epoch_row_mac",
    {"status_mac_key": h(STATUS_KEY), "contact": h(IK_S), "epoch_id": h(EPOCH_ID),
     "last_msg_index": 17, "last_active_ms": T1, "created_at_ms": T0, "ver": 4,
     "nonce": h(NONCE12), "ciphertext": h(EPOCH_CT)}, rm_epoch)
rm_sq = S.send_queue_row_mac(STATUS_KEY, IK_S, MSG_ID, "WAITING_KEYS", T0, 1, SQ_PAYLOAD)
add("row_mac.send_queue.waiting_keys", "storage.py:1053 send_queue_row_mac",
    {"status_mac_key": h(STATUS_KEY), "contact": h(IK_S), "msg_id": h(MSG_ID),
     "status": "WAITING_KEYS", "created_at_ms": T0, "ver": 1, "payload": h(SQ_PAYLOAD)}, rm_sq)
rm_sq_exp = S.send_queue_row_mac(STATUS_KEY, IK_S, MSG_ID, "EXPIRED", T0, 2, None)
add("row_mac.send_queue.expired", "storage.py:1053 send_queue_row_mac",
    {"status_mac_key": h(STATUS_KEY), "contact": h(IK_S), "msg_id": h(MSG_ID),
     "status": "EXPIRED", "created_at_ms": T0, "ver": 2, "payload": None}, rm_sq_exp)
rm_contacts = S.contacts_row_mac(STATUS_KEY, IK_S, ONION_INDEX, ONION_CT, NAME_CT, T0, 1)
add("row_mac.contacts", "storage.py:1244 contacts_row_mac",
    {"status_mac_key": h(STATUS_KEY), "ik": h(IK_S), "onion_index": h(ONION_INDEX),
     "onion_ct": h(ONION_CT), "name_ct": h(NAME_CT), "added_at_ms": T0, "ver": 1}, rm_contacts)
rm_phr = S.pending_hard_reset_row_mac(INTEG_KEY, 1, IK_A, NONCE_A, T0, T1, T2, PHR_REQUEST)
add("row_mac.pending_hard_reset", "storage.py:1006 pending_hard_reset_row_mac "
    "(-> integrity_row_mac storage.py:979)",
    {"integrity_mac_key": h(INTEG_KEY), "ver": 1, "ik_a": h(IK_A), "nonce_a": h(NONCE_A),
     "created_at_ms": T0, "received_at_ms": T1, "expires_at_ms": T2,
     "request": h(PHR_REQUEST)}, rm_phr)

# ---- state_mac: empty table and one row
for name, fn, src, row in (
        ("prekeys", S.state_mac, "storage.py:853 state_mac", rm_prekeys),
        ("alice_pool", S.alice_state_mac, "storage.py:942 alice_state_mac", rm_alice),
        ("epoch_keys", S.epoch_state_mac, "storage.py:908 epoch_state_mac", rm_epoch),
        ("send_queue", S.send_queue_state_mac, "storage.py:1093 send_queue_state_mac", rm_sq),
        ("contacts", S.contacts_state_mac, "storage.py:1270 contacts_state_mac", rm_contacts)):
    add(f"state_mac.{name}.empty", src,
        {"status_mac_key": h(STATUS_KEY), "row_macs": []}, fn(STATUS_KEY, []))
    add(f"state_mac.{name}.one_row", src,
        {"status_mac_key": h(STATUS_KEY), "row_macs": [h(row)]}, fn(STATUS_KEY, [row]))
add("state_mac.pending_hard_reset.empty",
    "storage.py:1022 pending_hard_reset_state_mac (-> integrity_state_mac storage.py:990)",
    {"integrity_mac_key": h(INTEG_KEY), "rows": []},
    S.pending_hard_reset_state_mac(INTEG_KEY, []))
add("state_mac.pending_hard_reset.one_row",
    "storage.py:1022 pending_hard_reset_state_mac (-> integrity_state_mac storage.py:990)",
    {"integrity_mac_key": h(INTEG_KEY), "rows": [{"pk": h(IK_A), "row_mac": h(rm_phr)}]},
    S.pending_hard_reset_state_mac(INTEG_KEY, [(IK_A, rm_phr)]))

# ---- 207b: row_mac of messages, epoch_aad, alice_pool_aad, AEAD blobs with a FIXED nonce
rm_msg = S.messages_row_mac(STATUS_KEY, IK_S, MSG_ID, "IN", "RECEIVED", T0, MSG_BODY)
add("row_mac.messages", "storage.py:1369 messages_row_mac (prefix storage.py:336)",
    {"status_mac_key": h(STATUS_KEY), "contact_ik": h(IK_S), "msg_id": h(MSG_ID),
     "direction": "IN", "status": "RECEIVED", "ts_ms": T0, "body": h(MSG_BODY),
     "layout": "prefix || ik(32) || msg_id(16) || len(1)||direction || len(1)||status "
               "|| BE64(ts_ms) || BE32(len(body)) || body"}, rm_msg)

EPOCH_AAD = (IK_S + EPOCH_ID + (17).to_bytes(2, "big") + T1.to_bytes(8, "big")
             + T0.to_bytes(8, "big"))
assert len(EPOCH_AAD) == 66
add("epoch_aad", "storage.py:2687-2688, 2739-2740 (inline in _epoch_open / epoch_put; "
    "no function)",
    {"contact_id": h(IK_S), "epoch_id": h(EPOCH_ID), "last_msg_index": 17,
     "last_active_ms": T1, "created_at_ms": T0,
     "layout": "contact(32) || epoch_id(16) || BE16(last_msg_index) || BE64(last_active_ms) "
               "|| BE64(created_at_ms)"}, EPOCH_AAD)
add("alice_pool_aad", "storage.py:1027 _aad (shared by prekeys and alice_pool; "
    "identical to prekeys_aad)",
    {"key_id": h(KEY_ID), "same_as": "prekeys_aad"}, S._aad(KEY_ID))
assert S._aad(KEY_ID) == bytes.fromhex(
    next(v for v in vectors if v["name"] == "prekeys_aad")["output"])


def aead_vector(name, source, wrapper, nonce, aad, plain, extra):
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    real = os.urandom
    os.urandom = lambda n: nonce[:n]      # monkeypatch: fixed nonce, for the vectors only
    try:
        used = S.os.urandom(S.NONCE_LEN)  # the call KeyStore makes (storage.py:2738, 3302)
    finally:
        os.urandom = real
    assert used == nonce
    ct = ChaCha20Poly1305(wrapper).encrypt(used, plain, aad)
    inputs = {"wrapper_key": h(wrapper), "nonce": h(used), "nonce_fixed_for_vectors_only": "true",
              "aad": h(aad), "plaintext": h(plain)}
    inputs.update(extra)
    vectors.append({"name": name, "source": source, "inputs": inputs,
                    "output": h(ct), "output_len": len(ct),
                    "ciphertext": h(ct[:-16]), "tag": h(ct[-16:])})
    return ct


aead_vector(
    "aead.epoch_keys", "storage.py:2738-2741 epoch_put (wrapper storage.py:870)",
    S.epoch_wrapper(KEK, IK_S, EPOCH_ID), AEAD_NONCE_EPOCH, EPOCH_AAD, EPOCH_CK,
    {"contact_id": h(IK_S), "epoch_id": h(EPOCH_ID),
     "note": "output = ct||tag (column ciphertext); nonce is a separate column"})
aead_vector(
    "aead.send_queue", "storage.py:3302-3305 send_queue_insert (wrapper storage.py:1033, "
    "aad storage.py:1046)",
    S.derive_send_queue_wrapper(KEK, IK_S, MSG_ID), AEAD_NONCE_QUEUE, S._send_queue_aad(MSG_ID),
    SQ_PLAIN,
    {"contact_id": h(IK_S), "msg_id": h(MSG_ID),
     "note": "payload column = nonce || output (ct||tag)"})

doc = {
    "description": "MAC strings and wrappers of keystore format 2, computed by crypto/v2/storage.py "
                   "on fixed inputs. The AEAD vectors aead.epoch_keys / aead.send_queue use a "
                   "FIXED nonce (os.urandom monkeypatched in the generator) ONLY FOR THE VECTORS; "
                   "in KeyStore the nonce is random. 'ciphertext' and 'payload' inputs of the "
                   "older row_mac vectors are arbitrary fixed bytes. Integers are decimal; bytes "
                   "are hex; null = None.",
    "fixed_inputs": {"kek": h(KEK), "salt": h(SALT), "ik_s": h(IK_S), "key_id": h(KEY_ID),
                     "msg_id": h(MSG_ID), "epoch_id": h(EPOCH_ID), "nonce": h(NONCE12), "aead_nonce_queue": h(AEAD_NONCE_QUEUE),
                     "nonce_fixed_for_vectors_only": "true"},
    "vectors": vectors,
}
text = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
with open(OUT, "wb") as f:
    f.write(text.encode("ascii"))
print(f"{len(vectors)} vectors -> {OUT}")
