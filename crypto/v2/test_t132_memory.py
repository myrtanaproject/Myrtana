"""Memory hygiene: behaviour tests. Production code is not changed; secrets are not printed."""

import hashlib
import os
import shutil
import sys
import tempfile
import unittest
import unicodedata
from types import SimpleNamespace
from unittest import mock

import bip39
import core_entry
import derive
import ed25519_lib
import epoch_send
import hpke
import memlock
import protocol_b1b
import storage

PASSWORD = "Zq7!vLm3#Rt9pXw2-uN5"
SEEDS = [bytes(range(32)), bytes([0xAB]) * 32, bytes([0x01]) * 31 + b"\xfe"]


class MemlockTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "Windows")
    def test_lock_unlock_windows(self):
        buf = bytearray(64)
        self.assertIs(memlock.lock(buf), True)
        self.assertIs(memlock.unlock(buf), True)

    def test_empty_and_bytes(self):
        self.assertIs(memlock.lock(bytearray()), False)
        self.assertIs(memlock.unlock(bytearray()), False)
        self.assertIs(memlock.lock(bytes(64)), False)
        self.assertIs(memlock.unlock(bytes(64)), False)

    @unittest.skipUnless(sys.platform == "win32", "Windows")
    def test_double_unlock(self):
        buf = bytearray(64)
        memlock.lock(buf)
        self.assertTrue(memlock.unlock(buf))
        self.assertIs(memlock.unlock(buf), False)

    def test_ctypes_failure_returns_false(self):
        k = mock.MagicMock()
        k.VirtualLock.side_effect = OSError("x")
        k.VirtualUnlock.side_effect = OSError("x")
        with mock.patch.object(memlock, "_kernel32", k):
            self.assertIs(memlock.lock(bytearray(64)), False)
            self.assertIs(memlock.unlock(bytearray(64)), False)

    def test_non_windows(self):
        with mock.patch.object(memlock, "_kernel32", None), \
                mock.patch.object(sys, "platform", "linux"):
            self.assertIs(memlock.lock(bytearray(64)), False)
            self.assertIs(memlock.unlock(bytearray(64)), False)


class CheckKeyTests(unittest.TestCase):
    def test_returns_same_object(self):
        ba = bytearray(range(32))
        b = bytes(range(32))
        self.assertIs(storage._check_key(ba, 32, "k"), ba)
        self.assertIs(storage._check_key(b, 32, "k"), b)

    def test_bad_type_or_length(self):
        for bad in (bytes(31), bytearray(33), "a" * 32, None, list(range(32)), memoryview(bytes(32))):
            with self.assertRaises(ValueError):
                storage._check_key(bad, 32, "k")


class DeriveTests(unittest.TestCase):
    def test_onion_public_equivalence(self):
        for s in SEEDS:
            self.assertEqual(derive.onion_public_from_seed(s), derive.derive_onion_keys(s).onion_public)
            self.assertEqual(derive.onion_public_from_seed(bytearray(s)),
                             derive.derive_onion_keys(s).onion_public)

    def test_onion_public_bad_input(self):
        with self.assertRaises(ValueError):
            derive.onion_public_from_seed(bytes(31))

    def test_mnemonic_matches_hashlib_reference(self):
        m = bip39.entropy_to_mnemonic(bytes(16))
        # non-ASCII phrase (Cyrillic "test"): checked against the PBKDF2 reference (NFKD, UTF-8)
        for phrase in ("", "\u0442\u0435\u0441\u0442"):
            ref = hashlib.pbkdf2_hmac(
                "sha512", unicodedata.normalize("NFKD", m).encode("utf-8"),
                ("mnemonic" + unicodedata.normalize("NFKD", phrase)).encode("utf-8"), 2048, 64)
            self.assertEqual(derive.mnemonic_to_master_seed(m, phrase), ref)

    def test_mnemonic_bad_input(self):
        with self.assertRaises(ValueError):
            derive.mnemonic_to_master_seed("  ")


class Ed25519Tests(unittest.TestCase):
    def test_bytes_vs_bytearray(self):
        msg = b"message-132"
        for s in SEEDS:
            self.assertEqual(ed25519_lib.public_from_seed(s), ed25519_lib.public_from_seed(bytearray(s)))
            self.assertEqual(ed25519_lib.sign(s, msg), ed25519_lib.sign(bytearray(s), msg))

    def test_bad_length(self):
        with self.assertRaises(ValueError):
            ed25519_lib.sign(bytearray(31), b"m")
        with self.assertRaises(ValueError):
            ed25519_lib.public_from_seed(bytearray(33))


class HpkeTests(unittest.TestCase):
    def test_check_private(self):
        sk = bytes(range(1, 33))
        ba = bytearray(sk)
        self.assertEqual(bytes(hpke._check_private(sk)), sk)
        self.assertEqual(bytes(hpke._check_private(ba)), sk)
        with self.assertRaises(hpke.HpkeError):
            hpke._check_private(bytearray(31))
        with self.assertRaises(hpke.HpkeError):
            hpke._check_private("x" * 32)

    def test_x25519_from_bytearray_same_as_bytes(self):
        sk = bytes(range(1, 33))
        self.assertEqual(hpke.public_from_private(bytearray(sk)), hpke.public_from_private(sk))
        pk_r = hpke.public_from_private(bytes([7]) * 32)
        enc1, _ = hpke.setup_base_s(pk_r, b"info", sk)
        enc2, _ = hpke.setup_base_s(pk_r, b"info", bytearray(sk))
        self.assertEqual(enc1, enc2)


class BobIssuerTests(unittest.TestCase):
    def make(self):
        seed = SEEDS[0]
        node = SimpleNamespace(own_ik=ed25519_lib.public_from_seed(seed))
        return protocol_b1b.BobIssuer(node, None, seed), seed

    def test_sign_then_close(self):
        b, seed = self.make()
        self.assertEqual(b._sign(b"m"), ed25519_lib.sign(seed, b"m"))
        b.close()
        with self.assertRaises(ValueError):
            b._sign(b"m")
        b.close()                                   # a repeated close does not fail
        with self.assertRaises(ValueError):
            b._sign(b"m")

    def test_seed_zeroed_after_close(self):
        b, seed = self.make()
        buf = b._seed
        self.assertIsInstance(buf, bytearray)
        self.assertIsNot(buf, seed)
        self.assertEqual(bytes(buf), seed)
        b.close()
        self.assertEqual(bytes(buf), bytes(32))

    def test_wrong_seed_rejected(self):
        node = SimpleNamespace(own_ik=ed25519_lib.public_from_seed(SEEDS[0]))
        with self.assertRaises(ValueError):
            protocol_b1b.BobIssuer(node, None, SEEDS[1])
        with self.assertRaises(ValueError):
            protocol_b1b.BobIssuer(node, None, bytes(31))


class EpochSenderTests(unittest.TestCase):
    def test_close_wipes_ck(self):
        es = epoch_send.EpochSender(None, bytes(32), lambda m: bytes(64))
        cks = [bytearray(bytes([i + 1]) * 32) for i in range(3)]
        for i, ck in enumerate(cks):
            es._state[bytes([i]) * 32] = (bytes(8), 1, ck)
        es.close()
        for ck in cks:
            self.assertEqual(bytes(ck), bytes(32))
        self.assertEqual(es._state, {})
        es.close()                                  # a repeated close does not fail
        self.assertEqual(es._state, {})


class NodeTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="myrt-t132-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "store.db")
        self.state = core_entry.CoreState()

        class FakeTor:
            def __init__(self, seed):
                self.seed = bytes(seed)

            def start(self):
                pass

            def stop(self):
                pass

            def publish(self, ports=None):
                return "svc"

        self.state.tor_factory = FakeTor
        self.addCleanup(self.state.close_all)
        self.h = core_entry.handlers(self.state)

    def env(self):
        return mock.patch.dict(os.environ, {"MYRTANA_STORE_PATH": self.path})

    def test_create_close_reopen_and_store_closed(self):
        calls = []
        orig = storage.KeyStore.close

        def spy(store):
            calls.append(1)
            return orig(store)

        with self.env(), mock.patch.object(storage.KeyStore, "close", spy):
            res = self.h["create_node"](password=PASSWORD)
            self.assertIn("mnemonic", res)
            self.assertTrue(self.state.node_open())
            before = len(calls)
            self.assertEqual(self.h["close_node"](), {})
            self.assertFalse(self.state.node_open())
            self.assertGreater(len(calls), before)
        with self.env():
            self.assertEqual(self.h["open_node"](password=PASSWORD), {})
            self.assertTrue(self.state.node_open())
            self.assertEqual(self.h["close_node"](), {})

    def test_lock_false_does_not_break_open(self):
        with self.env(), mock.patch.object(memlock, "lock", return_value=False) as lk:
            self.h["create_node"](password=PASSWORD)
            self.assertTrue(self.state.node_open())
            self.h["close_node"]()
            self.assertEqual(self.h["open_node"](password=PASSWORD), {})
            self.assertTrue(self.state.node_open())
            self.assertTrue(lk.called)
            self.h["close_node"]()


if __name__ == "__main__":
    unittest.main()
