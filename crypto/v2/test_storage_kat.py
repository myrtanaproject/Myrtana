"""Known-answer test of the record format of keys.sqlite.

Specification: docs\\protocol-v2.md, section 13.7. The expected values were computed ONCE
independently of storage.py (argon2.low_level + cryptography + hmac/hashlib from the standard
library; HKDF — per RFC 5869 on hmac) and written into the test as hexadecimal literals.
All inputs are synthetic (the password, the salt, the keys, the nonces — test values, not real ones).

What is covered:
  1. KEK = Argon2id (17.1: m=65536, t=3, p=4, v0x13, 32 B)                  (specification)
  2. the blob of a pre-key (13.7 items 2, 3): the wrapper HKDF, ChaCha20-Poly1305, AAD    (specification)
  3. row_mac and state_mac of the table prekeys (13.7 item 4)                        (specification)
  4. meta_mac (13.7 item 5)       — the width of the numeric fields per the code            (code, not the specification)
  5. the blob of the node seeds node_seed_blob (13.7 item 9)                             (specification)
  6. payload and row_mac of send_queue — not described in 13.7                       (per the code, not the specification)

For each format two directions: (a) the store with a fixed nonce gives exactly these bytes; (b) independently assembled bytes,
written to SQLite directly, are read by the store by the usual path. The fixing of the nonce — only by substituting os.urandom in the test;
storage.py was not changed.
"""
import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)

import hashlib
import hmac
import os
import sqlite3
import struct
import tempfile
import unittest
import unittest.mock

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

import storage
from storage import KeyStore

# ---- synthetic inputs (not real secrets)
PASSWORD = "kat-password-116-\u0442\u0435\u0441\u0442"          # contains non-ASCII: checks UTF-8
SALT = bytes(range(0x00, 0x10))              # 16 B
CONTACT = bytes(range(0x20, 0x40))           # the IK of the contact, 32 B
KEY_ID = bytes([0, 0, 0, 7])                 # 4 B BE
PREKEY = bytes(range(0x40, 0x60))            # the private pre-key, 32 B
NONCE_PREKEY = bytes(range(0x60, 0x6C))      # 12 B
IK_SEED = bytes(range(0x80, 0xA0))
ONION_SEED = bytes(range(0xA0, 0xC0))
NONCE_SEED = bytes(range(0xC0, 0xCC))
MSG_ID = bytes(range(0x70, 0x80))            # 16 B
NONCE_SQ = bytes(range(0xD0, 0xDC))
SQ_PLAIN = b"KAT payload 116"
SQ_CREATED_MS = 1700000000000

# ---- expected values (hex), computed independently and inserted as literals
KEK_HEX = "0e7e88193648781b10b324b43f13877d27406d429cae0cb629fad1f87187f113"
WRAP_HEX = "8adaeeb9d7c5b08845c2ef62d12f483572f25143e44a2b2c081578827a7872c3"
PREKEY_CT_HEX = ("2d9c3acdd8ca4636c73865f3de0c42d61503d90c2bd795f04270ec7378912b82"
                 "a67d77a3e9a971f8cc78ca44d42dacc9")                       # 32 B of ciphertext + 16 B of the tag
STATUS_MAC_KEY_HEX = "80c4100b04bdb34d0111ddf5a9ffa10f68a71ad8d9f22c097030951467a2183e"
META_MAC_KEY_HEX = "cd8b63d777f8b285852fc186d350b3d2d9e45b4a06351dcb6b7f9e1113b7a2ff"
ROW_MAC_HEX = "9cee5cc483240c3ffe8c4af6850cf5abe598dbf41769aa209e7cc3d1893a901a"
STATE_MAC_HEX = "9d9673aaf5765be107646a7bd071c233511eed7b3096a2d974e3acf8dc1911cc"
META_MAC_HEX = "99dceb42024260d2bf9b7db773861a4e88f5433ade859e12dc4082fd70f91cd0"   # format 2
SEED_BLOB_HEX = ("c0c1c2c3c4c5c6c7c8c9cacb"                                # nonce, 12 B
                 "3d2e478d2899ecb50b1e59b0640885953b9a868c20e9cb9b261189e00c92b090"
                 "f7abe942f2a0803685f522cd9b8145a769c360d519921584bf018a1e5045136f"
                 "8b16ae34325e95904171775fde88d57a")                       # in total 92 B
# format 2: the wrapper info starts with the type tag "queue-wrap" 0x00 (59 B)
SQ_WRAP_HEX = "373d58b249c197e1be87fe161946acb75096130e5f3bd2ce4df44b651849a456"
SQ_BLOB_HEX = ("d0d1d2d3d4d5d6d7d8d9dadb"                                  # nonce, 12 B
               "f67d1cb37fbfba292fd5d888b6d6f388812a23bec85f7a47ce4a96ff38493e")  # 15 B + the tag 16 B
SQ_ROW_MAC_HEX = "94a42574da4895dcc755adaf18bb01c01e0f4827cd0ab7c00179f41c9891dcb2"
SQ_STATE_MAC_HEX = "d4e5286ffab707192b0099157739910d6e3e88d061bf9fa0dff147641ba55807"
# format 2: the epoch wrapper, info = "epoch-wrap" 0x00 || CONTACT || epoch_id; epoch_id = MSG_ID on purpose
EPOCH_WRAP_HEX = "0756914f3139e656499dacd2fa5a941ea3c107510a43fb8be500b19bf25671ab"
# format 1 (no type tag, info = CONTACT || 16 B id): the value both wrappers had for equal ids
UNTAGGED_WRAP_HEX = "e77fb1d2c50abfeaf69727bda635d6ddb36f35a036a3750cdc26a1fba1373d1e"


# ---- independent primitives (RFC 5869 on hmac; not from storage/derive)
def _extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


_real = os.urandom   # the real generator, captured before the substitution


def _kek() -> bytes:
    return hash_secret_raw(secret=PASSWORD.encode("utf-8"), salt=SALT, time_cost=3,
                           memory_cost=65536, parallelism=4, hash_len=32,
                           type=Type.ID, version=0x13)


def _nonce_source(*nonces: bytes):
    """Substitution of os.urandom: the 12-byte calls return the given nonces in turn;
    the others are real random bytes."""
    queue = list(nonces)

    def fake(n):
        if n == 12 and queue:
            return queue.pop(0)
        return _real(n)
    return fake


class StorageKatTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.kek = _kek()           # once: Argon2id ~0.2-0.5 s

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "kat.sqlite")

    # ---------------------------------------------------------------- auxiliary
    def _create(self, *, seeds=None, nonces=()):
        with unittest.mock.patch.object(storage.os, "urandom", _nonce_source(*nonces)):
            return KeyStore.create(self.path, PASSWORD, salt=SALT, node_seeds=seeds)

    def _sql(self, sql, params=()):
        conn = sqlite3.connect(self.path)
        try:
            cur = conn.execute(sql, params)
            rows = cur.fetchall()
            conn.commit()
            return rows
        finally:
            conn.close()

    # ---------------------------------------------------------------- KEK and keys
    def test_kek_and_derived_keys(self):
        """13.7 items 2, 4, 5 and 17.1: the KEK and the derived keys (the constants of section 17.1)."""
        self.assertEqual(self.kek.hex(), KEK_HEX)
        self.assertEqual(storage.derive_kek(PASSWORD, SALT).hex(), KEK_HEX)
        wrapper = _expand(_extract(b"myrtana-v2-keystore-wrap-v1", self.kek), CONTACT + KEY_ID)
        self.assertEqual(wrapper.hex(), WRAP_HEX)
        self.assertEqual(storage.derive_wrapper(self.kek, CONTACT, KEY_ID).hex(), WRAP_HEX)
        prk_mac = _extract(b"myrtana-v2-keystore-mac-v1", self.kek)
        self.assertEqual(_expand(prk_mac, b"status-mac-v1").hex(), STATUS_MAC_KEY_HEX)
        self.assertEqual(_expand(prk_mac, b"meta-mac-v1").hex(), META_MAC_KEY_HEX)
        s, m = storage.derive_mac_keys(self.kek)
        self.assertEqual((s.hex(), m.hex()), (STATUS_MAC_KEY_HEX, META_MAC_KEY_HEX))

    def test_nfc_password_same_kek(self):
        """13.7 item 6: strings equivalent under NFC give one KEK."""
        # U+0439 and U+0438 + U+0306 — one NFC form
        a = storage.derive_kek("kat-\u0439-pass-116", SALT)
        b = storage.derive_kek("kat-\u0438̆-pass-116", SALT)
        self.assertEqual(a, b)

    # ---------------------------------------------------------------- the blob of a pre-key
    def test_prekey_blob_layout_spec(self):
        """13.7 item 3: the independent assembly of the blob == the literal; the length is 48 B; the AAD per the specification."""
        aad = b"myrtana-v2-keystore-blob" + b"\x01" + KEY_ID
        blob = ChaCha20Poly1305(bytes.fromhex(WRAP_HEX)).encrypt(NONCE_PREKEY, PREKEY, aad)
        self.assertEqual(len(blob), 48)
        self.assertEqual(blob.hex(), PREKEY_CT_HEX)
        self.assertEqual(storage._aad(KEY_ID), aad)

    def test_prekey_row_and_state_mac_spec(self):
        """13.7 item 4: row_mac and state_mac of the independent assembly == literals == storage."""
        smk = bytes.fromhex(STATUS_MAC_KEY_HEX)
        body = (b"myrtana-v2-keystore-row" + CONTACT + KEY_ID + b"ACTIVE"
                + bytes(9) + (1).to_bytes(8, "big") + bytes(9))
        row = hmac.new(smk, body, hashlib.sha256).digest()
        self.assertEqual(row.hex(), ROW_MAC_HEX)
        self.assertEqual(storage.row_mac(smk, CONTACT, KEY_ID, "ACTIVE", None, 1).hex(),
                         ROW_MAC_HEX)
        state = hmac.new(smk, b"myrtana-v2-keystore-prekeys-state" + (1).to_bytes(8, "big") + row,
                         hashlib.sha256).digest()
        self.assertEqual(state.hex(), STATE_MAC_HEX)
        self.assertEqual(storage.state_mac(smk, [row]).hex(), STATE_MAC_HEX)

    def test_prekey_written_by_store_matches_kat(self):
        """(a) put_prekey with a fixed nonce writes exactly the KAT bytes (nonce, ciphertext,
        row_mac) and the state_mac in meta."""
        s = self._create()
        with unittest.mock.patch.object(storage.os, "urandom", _nonce_source(NONCE_PREKEY)):
            s.put_prekey(CONTACT, KEY_ID, PREKEY)
        s.close()
        row = self._sql("SELECT nonce, ciphertext, status, row_mac, deprecated_at_ms, ver, "
                        "used_at_ms FROM prekeys WHERE contact_id = ? AND key_id = ?",
                        (CONTACT, KEY_ID))[0]
        self.assertEqual(row[0], NONCE_PREKEY)
        self.assertEqual(row[1].hex(), PREKEY_CT_HEX)
        self.assertEqual((row[2], row[4], row[5], row[6]), ("ACTIVE", None, 1, None))
        self.assertEqual(row[3].hex(), ROW_MAC_HEX)
        meta = dict(self._sql("SELECT name, value FROM meta"))
        self.assertEqual(meta["prekeys_state_mac"].hex(), STATE_MAC_HEX)

    def test_prekey_independent_blob_read_by_store(self):
        """(b) the pre-key row written to SQLite directly from the KAT bytes opens and is read
        through get_prekey (row_mac and state_mac are checked on opening)."""
        self._create().close()
        self._sql("INSERT INTO prekeys (contact_id, key_id, nonce, ciphertext, status, row_mac,"
                  " deprecated_at_ms, ver, used_at_ms) VALUES (?, ?, ?, ?, 'ACTIVE', ?, NULL, 1, NULL)",
                  (CONTACT, KEY_ID, NONCE_PREKEY, bytes.fromhex(PREKEY_CT_HEX),
                   bytes.fromhex(ROW_MAC_HEX)))
        self._sql("UPDATE meta SET value = ? WHERE name = 'prekeys_state_mac'",
                  (bytes.fromhex(STATE_MAC_HEX),))
        s = KeyStore.open(self.path, PASSWORD)
        try:
            self.assertEqual(s.get_prekey(CONTACT, KEY_ID), PREKEY)
            self.assertEqual(s.get_status(CONTACT, KEY_ID), "ACTIVE")
        finally:
            s.close()

    # ---------------------------------------------------------------- meta_mac
    def test_meta_mac(self):
        """13.7 item 5: meta_mac. The specification does not set the width and the order of the numeric fields and
        the HMAC label — per the code, not per the specification: the label "myrtana-v2-keystore-meta",
        the format version 1 B, then m, t, p, the Argon2 version, the KEK length by 4 B BE each, then the salt."""
        s = self._create()
        s.close()
        body = (b"myrtana-v2-keystore-meta" + b"\x02"
                + struct.pack(">IIIII", 65536, 3, 4, 0x13, 32) + SALT)
        mac = hmac.new(bytes.fromhex(META_MAC_KEY_HEX), body, hashlib.sha256).digest()
        self.assertEqual(mac.hex(), META_MAC_HEX)
        meta = dict(self._sql("SELECT name, value FROM meta"))
        self.assertEqual(meta["meta_mac"].hex(), META_MAC_HEX)
        self.assertEqual(meta["kek_salt"], SALT)
        self.assertEqual(meta["format_version"], b"\x02")

    # ---------------------------------------------------------------- the seeds of the node
    def test_node_seed_blob_spec(self):
        """13.7 item 9: nonce(12) || ciphertext(64) || tag(16) = 92 B; AAD = label || BE8(1)."""
        k_seed = _expand(_extract(b"myrtana-v2-node-seed-wrap-v1", self.kek), b"node-seeds")
        aad = b"myrtana-v2-node-seed" + (1).to_bytes(8, "big")
        blob = NONCE_SEED + ChaCha20Poly1305(k_seed).encrypt(NONCE_SEED, IK_SEED + ONION_SEED, aad)
        self.assertEqual(len(blob), 92)
        self.assertEqual(blob.hex(), SEED_BLOB_HEX)
        self.assertEqual(storage.node_seed_blob_encode(self.kek, IK_SEED, ONION_SEED,
                                                       NONCE_SEED).hex(), SEED_BLOB_HEX)

    def test_node_seed_written_by_store_matches_kat(self):
        """(a) create(node_seeds=...) with a fixed nonce writes the KAT blob into meta."""
        self._create(seeds=(IK_SEED, ONION_SEED), nonces=(NONCE_SEED,)).close()
        meta = dict(self._sql("SELECT name, value FROM meta"))
        self.assertEqual(meta["node_seed_blob"].hex(), SEED_BLOB_HEX)

    def test_node_seed_independent_blob_read_by_store(self):
        """(b) the KAT blob written into meta directly is read through node_seeds()."""
        self._create().close()
        self._sql("INSERT INTO meta (name, value) VALUES ('node_seed_blob', ?)",
                  (bytes.fromhex(SEED_BLOB_HEX),))
        s = KeyStore.open(self.path, PASSWORD)
        try:
            ik, onion = s.node_seeds()
            self.assertEqual((bytes(ik), bytes(onion)), (IK_SEED, ONION_SEED))
        finally:
            s.close()

    # ---------------------------------------------------------------- send_queue
    # The format of send_queue is not described in section 13.7 (decisions 1-5 of; the code of
    # storage.py): the whole block below is per the code, not per the specification.
    def test_send_queue_blob_and_macs(self):
        """per the code, not per the specification: payload = nonce || ChaCha20-Poly1305(wrapper with
        info = "queue-wrap" 0x00 || contact || msg_id (format 2), AAD = the label of the blob || 0x01
        || msg_id); row_mac and state_mac per the pattern of 13.7 item 4."""
        sw = _expand(_extract(b"myrtana-v2-keystore-wrap-v1", self.kek),
                     b"queue-wrap\x00" + CONTACT + MSG_ID)
        self.assertEqual(storage.derive_send_queue_wrapper(self.kek, CONTACT, MSG_ID).hex(),
                         SQ_WRAP_HEX)
        self.assertEqual(sw.hex(), SQ_WRAP_HEX)
        blob = NONCE_SQ + ChaCha20Poly1305(sw).encrypt(
            NONCE_SQ, SQ_PLAIN, b"myrtana-v2-keystore-blob" + b"\x01" + MSG_ID)
        self.assertEqual(blob.hex(), SQ_BLOB_HEX)
        smk = bytes.fromhex(STATUS_MAC_KEY_HEX)
        row = hmac.new(smk, b"myrtana-v2-send-queue-row" + CONTACT + MSG_ID + b"WAITING_KEYS"
                       + SQ_CREATED_MS.to_bytes(8, "big") + (1).to_bytes(8, "big")
                       + b"\x01" + blob, hashlib.sha256).digest()
        self.assertEqual(row.hex(), SQ_ROW_MAC_HEX)
        state = hmac.new(smk, b"myrtana-v2-send-queue-state" + (1).to_bytes(8, "big") + row,
                         hashlib.sha256).digest()
        self.assertEqual(state.hex(), SQ_STATE_MAC_HEX)

    def test_send_queue_written_by_store_matches_kat(self):
        """(a, per the code) send_queue_insert with a fixed nonce writes the KAT bytes."""
        s = self._create()
        with unittest.mock.patch.object(storage.os, "urandom", _nonce_source(NONCE_SQ)):
            s.send_queue_insert(CONTACT, MSG_ID, SQ_CREATED_MS, SQ_PLAIN)
        s.close()
        row = self._sql("SELECT status, created_at_ms, payload, ver, row_mac FROM send_queue "
                        "WHERE contact_id = ? AND msg_id = ?", (CONTACT, MSG_ID))[0]
        self.assertEqual((row[0], row[1], row[3]), ("WAITING_KEYS", SQ_CREATED_MS, 1))
        self.assertEqual(row[2].hex(), SQ_BLOB_HEX)
        self.assertEqual(row[4].hex(), SQ_ROW_MAC_HEX)
        meta = dict(self._sql("SELECT name, value FROM meta"))
        self.assertEqual(meta["send_queue_state_mac"].hex(), SQ_STATE_MAC_HEX)

    def test_send_queue_independent_blob_read_by_store(self):
        """(b, per the code) the KAT row of the queue, written directly, is read by send_queue_get."""
        self._create().close()
        self._sql("INSERT INTO send_queue (contact_id, msg_id, status, created_at_ms, payload,"
                  " ver, row_mac) VALUES (?, ?, 'WAITING_KEYS', ?, ?, 1, ?)",
                  (CONTACT, MSG_ID, SQ_CREATED_MS, bytes.fromhex(SQ_BLOB_HEX),
                   bytes.fromhex(SQ_ROW_MAC_HEX)))
        self._sql("UPDATE meta SET value = ? WHERE name = 'send_queue_state_mac'",
                  (bytes.fromhex(SQ_STATE_MAC_HEX),))
        s = KeyStore.open(self.path, PASSWORD)
        try:
            self.assertEqual(s.send_queue_get(CONTACT, MSG_ID),
                             ("WAITING_KEYS", SQ_CREATED_MS, SQ_PLAIN))
        finally:
            s.close()

    # ---------------------------------------------------------------- wrapper type tags (format 2)
    def test_epoch_and_queue_wrappers_separated_by_type_tag(self):
        """Format 2: the epoch and queue wrappers under one contact and an equal 16-byte id differ;
        the independent assembly with the tag == the literal == storage; without the tag both gave
        UNTAGGED_WRAP_HEX (format 1)."""
        prk = _extract(b"myrtana-v2-keystore-wrap-v1", self.kek)
        ew = _expand(prk, b"epoch-wrap\x00" + CONTACT + MSG_ID)
        self.assertEqual(ew.hex(), EPOCH_WRAP_HEX)
        self.assertEqual(storage.epoch_wrapper(self.kek, CONTACT, MSG_ID).hex(), EPOCH_WRAP_HEX)
        self.assertEqual(storage.derive_send_queue_wrapper(self.kek, CONTACT, MSG_ID).hex(),
                         SQ_WRAP_HEX)
        self.assertNotEqual(EPOCH_WRAP_HEX, SQ_WRAP_HEX)
        self.assertEqual(_expand(prk, CONTACT + MSG_ID).hex(), UNTAGGED_WRAP_HEX)
        self.assertNotIn(UNTAGGED_WRAP_HEX, (EPOCH_WRAP_HEX, SQ_WRAP_HEX))
        self.assertEqual((storage.WRAP_INFO_EPOCH, storage.WRAP_INFO_QUEUE),
                         (b"epoch-wrap\x00", b"queue-wrap\x00"))

    # ---------------------------------------------------------------- a negative control
    def test_kat_blob_rejected_with_wrong_aad_key_id(self):
        """A control that the KAT is sensitive to the AAD/the wrapper: the same blob under another Key_ID
        is not decrypted (13.7 item 3, a substitution of a blob between rows)."""
        self._create().close()
        other = bytes([0, 0, 0, 8])
        # a row with Key_ID=8, but a blob from Key_ID=7; the MACs of the row and of the state are the real ones
        s = KeyStore.open(self.path, PASSWORD)
        smk = bytes(s._status_mac_key)
        s.close()
        rm = storage.row_mac(smk, CONTACT, other, "ACTIVE", None, 1)
        self._sql("INSERT INTO prekeys (contact_id, key_id, nonce, ciphertext, status, row_mac,"
                  " deprecated_at_ms, ver, used_at_ms) VALUES (?, ?, ?, ?, 'ACTIVE', ?, NULL, 1, NULL)",
                  (CONTACT, other, NONCE_PREKEY, bytes.fromhex(PREKEY_CT_HEX), rm))
        self._sql("UPDATE meta SET value = ? WHERE name = 'prekeys_state_mac'",
                  (storage.state_mac(smk, [rm]),))
        s = KeyStore.open(self.path, PASSWORD)
        try:
            from cryptography.exceptions import InvalidTag
            with self.assertRaises(InvalidTag):
                s.get_prekey(CONTACT, other)
        finally:
            s.close()


if __name__ == "__main__":
    unittest.main()
