"""Generator of vectors/crypto_kat.txt (stage 3.3-3.5 of the Rust port).

Run with the copy of crypto\\v2 modules on sys.path (argv[1]); writes argv[2].
Format: one `name = hex` (or `name = text` for addresses) per line, LF, comments start with '#'.
"""
import sys

sys.path.insert(0, sys.argv[1])

from argon2.low_level import Type, hash_secret_raw  # noqa: E402

import contacts_file  # noqa: E402
import derive  # noqa: E402
import epoch  # noqa: E402
import storage  # noqa: E402

out = []


def put(name, value):
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).hex()
    out.append(f"{name} = {value}")


# ---- Argon2id KEK (test_argon2_kat.py inputs; test_storage_kat.py PASSWORD/SALT)
def raw(pw, salt):
    return hash_secret_raw(secret=pw, salt=salt, time_cost=3, memory_cost=65536, parallelism=4,
                           hash_len=32, type=Type.ID, version=0x13)


out.append("# Argon2id m=65536 KiB t=3 p=4 v=0x13 len=32 (argon2-cffi hash_secret_raw)")
argon_cases = [
    (b"pw", b"\x01" * 16),
    (b"pw", bytes(range(16))),
    (b"pw", bytes(16)),
    (b"pW", bytes(range(16))),
    (b"", bytes(16)),
    ("kat-password-116-тест".encode("utf-8"), bytes(range(16))),
]
for n, (pw, salt) in enumerate(argon_cases):
    put(f"argon2.{n}.password", pw)
    put(f"argon2.{n}.salt", salt)
    put(f"argon2.{n}.kek", raw(pw, salt))
assert raw(*argon_cases[5]) == storage.derive_kek("kat-password-116-тест", bytes(range(16)))

# ---- derive.py (test_derive.py MASTER_SEEDS)
out.append("# derive.py: derive_from_master_seed for test_derive.MASTER_SEEDS")
seeds = [bytes([i]) * 32 for i in range(4)] + [b"myrtana test master seed", bytes(range(64))]
for n, ms in enumerate(seeds):
    k = derive.derive_from_master_seed(ms)
    put(f"derive.{n}.master_seed", ms)
    put(f"derive.{n}.ik_seed", k.ik_seed)
    put(f"derive.{n}.onion_seed", k.onion_seed)
    put(f"derive.{n}.onion_expanded_secret", k.onion_expanded_secret)
    put(f"derive.{n}.ik_public", k.ik_public)
    put(f"derive.{n}.onion_public", k.onion_public)
    put(f"derive.{n}.onion_address", k.onion_address)
    assert derive.onion_pubkey_from_address(k.onion_address) == k.onion_public

# ---- storage.py / contacts_file.py subkeys from the KEK of test_storage_kat.py
out.append("# storage.py / contacts_file.py subkeys; KEK = argon2.5.kek")
kek = raw(*argon_cases[5])
contact = bytes(range(0x20, 0x40))
key_id = bytes([0, 0, 0, 7])
msg_id = bytes(range(0x70, 0x80))
put("store.kek", kek)
put("store.contact", contact)
put("store.key_id", key_id)
put("store.id16", msg_id)
put("store.prekey_wrapper", storage.derive_wrapper(kek, contact, key_id))
put("store.epoch_wrapper", storage.epoch_wrapper(kek, contact, msg_id))
put("store.queue_wrapper", storage.derive_send_queue_wrapper(kek, contact, msg_id))
put("store.untagged_wrapper_format1",
    derive.hkdf_expand(derive.hkdf_extract(storage.LABEL_WRAP, kek), contact + msg_id, 32))
s, m = storage.derive_mac_keys(kek)
put("store.status_mac_key", s)
put("store.meta_mac_key", m)
put("store.integrity_mac_key", storage.derive_integrity_mac_key(kek))
f, b = storage.derive_contacts_keys(kek)
put("store.contacts_field_key", f)
put("store.contacts_blind_key", b)
put("store.messages_body_key", storage.derive_messages_key(kek))
put("store.seed_wrapper", storage.seed_wrapper(kek))
e, c = contacts_file._subkeys(bytearray(kek))
put("contacts_file.enc_key", e)
put("contacts_file.check_key", c)

# ---- epoch.py: chain and seal over vectors-epoch-chain.md inputs
out.append("# epoch.py: chain_init / message_key / message_nonce / chain_next / seal")
epoch_id = bytes(range(16))
epoch_root = bytes(range(0x10, 0x30))
ck = epoch.chain_init(epoch_id, epoch_root)
put("epoch.epoch_id", epoch_id)
put("epoch.epoch_root", epoch_root)
put("epoch.ck0", ck)
aad = bytes(range(0x40, 0x40 + 77))
pt = b"epoch seal KAT"
put("epoch.seal.aad", aad)
put("epoch.seal.plaintext", pt)
for i in (1, 2, 3, 50):
    c_i = ck
    for j in range(1, i):
        c_i = epoch.chain_next(c_i, j)
    mk = epoch.message_key(c_i, i)
    put(f"epoch.{i}.mk", mk)
    put(f"epoch.{i}.nonce", epoch.message_nonce(mk))
    put(f"epoch.{i}.ck", epoch.chain_next(c_i, i))
    put(f"epoch.{i}.seal", epoch.seal(c_i, i, aad, pt))

with open(sys.argv[2], "w", encoding="ascii", newline="\n") as fh:
    fh.write("# Crypto KAT (stage 3.3-3.5), generated from the Python modules by gen_crypto_kat.py\n")
    fh.write("\n".join(out) + "\n")
print(len(out), "lines")
