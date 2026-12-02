"""Node seeds in the storage (meta.node_seed_blob, section 13.7 of the specification).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_seeds -v
"""

import os
import shutil
import sqlite3
import tempfile
import unittest

import derive
import storage

PASSWORD = "test-node-password-12"
WRONG = "wrong-node-password-0042"
SALT = bytes(range(16))  # for tests only: speeds up creation
SALT2 = bytes(range(16, 32))
IK = bytes(range(32))
ONION = bytes(range(32, 64))
SEEDS = (IK, ONION)

KAT_KEK = bytes(range(1, 33))
KAT_NONCE = bytes(range(0xA0, 0xAC))
# Independent of storage: HKDF per RFC 5869 via hmac/hashlib + ChaCha20Poly1305 from cryptography.
KAT_BLOB_HEX = (
    "a0a1a2a3a4a5a6a7a8a9aaab4173bb5acd1d954658330eabaafb666d4413df0034f7"
    "d2efc5b9937bf43a6589f42df11113b01494f5ae82a292d4188acc50713598ea433c"
    "09e7280a14b8156afc51e32188e5450647270af75cd1e42d"
)


def read_blob(path):
    con = sqlite3.connect(path)
    try:
        row = con.execute("SELECT value FROM meta WHERE name = ?",
                          (storage.META_NODE_SEED,)).fetchone()
    finally:
        con.close()
    return None if row is None else bytes(row[0])


def write_blob(path, blob):
    con = sqlite3.connect(path)
    try:
        with con:
            con.execute("UPDATE meta SET value = ? WHERE name = ?",
                        (blob, storage.META_NODE_SEED))
    finally:
        con.close()


class SeedsTestBase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="myrt-seeds-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "store.db")

    def make(self, seeds=SEEDS, salt=SALT, path=None):
        ks = storage.KeyStore.create(path or self.path, PASSWORD, salt=salt, node_seeds=seeds)
        ks.close()


class RoundTripTests(SeedsTestBase):
    def test_01_round_trip(self):
        self.make()
        ks = storage.KeyStore.open(self.path, PASSWORD)
        self.addCleanup(ks.close)
        got = ks.node_seeds()
        self.assertEqual(got, (bytearray(IK), bytearray(ONION)))
        self.assertIs(ks.node_seeds()[0], got[0])
        self.assertIs(ks.node_seeds()[1], got[1])

    def test_02_wrong_password(self):
        self.make()
        with self.assertRaises(storage.WrongPasswordError):
            storage.KeyStore.open(self.path, WRONG)

    def test_07_mnemonic_link(self):
        mnemonic = " ".join(["abandon"] * 11 + ["about"])
        ik, onion = derive.derive_seeds(derive.mnemonic_to_master_seed(mnemonic))
        self.make(seeds=(ik, onion))
        ks = storage.KeyStore.open(self.path, PASSWORD)
        self.addCleanup(ks.close)
        self.assertEqual(ks.node_seeds(), (bytearray(ik), bytearray(onion)))

    def test_08_old_store_without_row(self):
        self.make(seeds=None)
        self.assertIsNone(read_blob(self.path))
        ks = storage.KeyStore.open(self.path, PASSWORD)
        self.addCleanup(ks.close)
        self.assertIsNone(ks.node_seeds())

    def test_09_zeroized_on_close(self):
        ks = storage.KeyStore.create(self.path, PASSWORD, salt=SALT, node_seeds=SEEDS)
        seeds = ks.node_seeds()
        self.assertEqual(seeds, (bytearray(IK), bytearray(ONION)))
        ks.close()
        for buf in seeds:
            self.assertEqual(len(buf), 32)
            self.assertEqual(sum(buf), 0)

    def test_13_state_mac_unaffected(self):
        self.make()
        ks = storage.KeyStore.open(self.path, PASSWORD)  # state MAC check on opening
        ks.close()
        ks = storage.KeyStore.open(self.path, PASSWORD)
        self.addCleanup(ks.close)
        self.assertIsNotNone(ks.node_seeds())


class TamperTests(SeedsTestBase):
    def test_03_flip_any_byte(self):
        for pos in (0, 20, 50, 91):
            with self.subTest(pos=pos):
                path = os.path.join(self.dir, f"t{pos}.db")
                self.make(path=path)
                blob = bytearray(read_blob(path))
                self.assertEqual(len(blob), storage.SEED_BLOB_LEN)
                blob[pos] ^= 0x01
                write_blob(path, bytes(blob))
                ks = storage.KeyStore.open(path, PASSWORD)
                self.addCleanup(ks.close)
                with self.assertRaises(storage.StorageError):
                    ks.node_seeds()

    def test_04_wrong_length(self):
        self.make()
        blob = read_blob(self.path)
        for bad in (blob[:91], blob + b"\x00"):
            with self.subTest(length=len(bad)):
                write_blob(self.path, bad)
                ks = storage.KeyStore.open(self.path, PASSWORD)
                self.addCleanup(ks.close)
                with self.assertRaises(storage.StorageError):
                    ks.node_seeds()


class NoPlaintextTests(SeedsTestBase):
    def test_05_seeds_not_in_files(self):
        self.make()
        data = b""
        for suffix in ("", "-wal", "-shm", "-journal"):
            p = self.path + suffix
            if os.path.exists(p):
                with open(p, "rb") as f:
                    data += f.read()
        self.assertGreater(len(data), 0)
        for seed in SEEDS:
            for needle in (seed, seed.hex().encode(), seed.hex().upper().encode()):
                self.assertNotIn(needle, data)

    def test_10_nonce_differs(self):
        p1 = os.path.join(self.dir, "a.db")
        p2 = os.path.join(self.dir, "b.db")
        self.make(salt=SALT, path=p1)
        self.make(salt=SALT2, path=p2)
        b1, b2 = read_blob(p1), read_blob(p2)
        self.assertEqual(len(b1), 92)
        self.assertEqual(len(b2), 92)
        self.assertNotEqual(b1[:12], b2[:12])

    def test_11_invalid_seeds(self):
        with self.assertRaises(ValueError):
            storage.KeyStore.create(self.path, PASSWORD, salt=SALT,
                                    node_seeds=(bytes(31), bytes(32)))
        self.assertFalse(os.path.exists(self.path))


class BlobFunctionTests(unittest.TestCase):
    def test_06_kat(self):
        blob = storage.node_seed_blob_encode(KAT_KEK, IK, ONION, KAT_NONCE)
        self.assertEqual(len(blob), storage.SEED_BLOB_LEN)
        self.assertEqual(blob.hex(), KAT_BLOB_HEX)
        ik, onion = storage.node_seed_blob_decode(KAT_KEK, blob)
        self.assertEqual((bytes(ik), bytes(onion)), (IK, ONION))

    def test_06_round_trip_other_kek_fails(self):
        blob = storage.node_seed_blob_encode(KAT_KEK, IK, ONION, KAT_NONCE)
        with self.assertRaises(storage.StorageError):
            storage.node_seed_blob_decode(bytes(32), blob)

    def test_12_bad_lengths(self):
        with self.assertRaises(ValueError):
            storage.node_seed_blob_encode(KAT_KEK, IK, ONION, bytes(11))
        with self.assertRaises(ValueError):
            storage.node_seed_blob_encode(KAT_KEK, IK, ONION, bytes(13))
        with self.assertRaises(ValueError):
            storage.node_seed_blob_encode(KAT_KEK, bytes(31), ONION, KAT_NONCE)
        with self.assertRaises(ValueError):
            storage.node_seed_blob_encode(KAT_KEK, IK, bytes(33), KAT_NONCE)


if __name__ == "__main__":
    unittest.main()
