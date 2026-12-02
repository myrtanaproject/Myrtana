import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)

"""Test module b2_57: the sending side of epochs, EpochSender (sections 12.1, 17.3; owner's decisions).

Checked: 50 indices in an epoch (1..50, never 0), the 51st message starts a new epoch, re-encryption
(a new epoch, msg_id and created_at unchanged), exactly one pool key spent per epoch, an independent
derivation of CK_0 from the init envelope, wiping of intermediate values, a sender restart (a new
epoch, state only in memory), PoolEmpty without changing the pool. The recipient is a real
ProtocolA on Bob's separate storage.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_57 -v
"""

import os
import tempfile
import unittest
from unittest import mock

import ed25519_strict as ed
import epoch
import epoch_send
import hpke
import protocol_a as pa
import storage
import wire
from protocol_a import Action, Reason
from test_protocol_a import IK_A, IK_B, SEED_A, T0

POOL = 100
PREKEYS_IN_BOB = 8          # Bob has the secrets of the first 8 keys of the pool (enough for the tests)


def _sign(d):
    return ed.sign(SEED_A, d)


def _mid(i):
    return i.to_bytes(16, "big")


class Stand(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.alice = storage.KeyStore.create(os.path.join(self._tmp.name, "a.sqlite"),
                                             os.urandom(24).hex())
        self.bob = storage.KeyStore.create(os.path.join(self._tmp.name, "b.sqlite"),
                                           os.urandom(24).hex())
        self.addCleanup(self._close)
        self.alice.protocol_a_db()
        self.bob.protocol_a_db()
        self.privs = {}
        entries = []
        for i in range(1, POOL + 1):
            key_id = i.to_bytes(4, "big")
            sk = os.urandom(32)
            if i <= PREKEYS_IN_BOB:
                self.privs[key_id] = sk
                self.bob.put_prekey(IK_A, key_id, sk)       # the pre-key of Bob for Alice
            entries.append((key_id, hpke.public_from_private(sk)))
        with self.alice.transaction():
            self.alice.alice_store_pool(IK_B, os.urandom(32), entries, T0)
        self.node = pa.ProtocolA(self.bob, IK_B)
        self.sender = epoch_send.EpochSender(self.alice, IK_A, _sign)

    def _close(self):
        for s in (self.alice, self.bob):
            try:
                s.close()
            except Exception:
                pass

    def send(self, i, text=None, sender=None):
        text = b"msg-%d" % i if text is None else text
        return (sender or self.sender).send(IK_B, _mid(i), T0, text)

    def recv(self, data):
        return self.node.receive_envelope(data, T0, self.bob)

    def count(self, status):
        return self.alice.alice_count(IK_B, status)

    def assert_accepted(self, data, text):
        d = self.recv(data)
        self.assertIs(d.action, Action.ACCEPT)
        self.assertEqual(d.plaintext, text)


class Sending(Stand):
    def test_one_epoch_holds_indices_1_to_50(self):
        """12.1: 50 messages in a row — indices 1..50, one epoch_id, the init flag only on the first."""
        pkts = [self.send(i) for i in range(1, 51)]
        envs = [wire.parse_envelope(p) for p in pkts]
        self.assertEqual([e.msg_index for e in envs], list(range(1, 51)))
        self.assertEqual(len({e.epoch_id for e in envs}), 1)
        self.assertTrue(envs[0].flags & wire.FLAG_EPOCH_INIT)
        for e in envs[1:]:
            self.assertFalse(e.flags & wire.FLAG_EPOCH_INIT)
        for i, p in enumerate(pkts, 1):
            self.assert_accepted(p, b"msg-%d" % i)

    def test_fifty_first_starts_new_epoch(self):
        """12.1: the 51st message — a new epoch, index 1, init, another key_id."""
        pkts = [self.send(i) for i in range(1, 52)]
        first, last = wire.parse_envelope(pkts[0]), wire.parse_envelope(pkts[50])
        self.assertNotEqual(last.epoch_id, first.epoch_id)
        self.assertEqual(last.msg_index, 1)
        self.assertTrue(last.flags & wire.FLAG_EPOCH_INIT)
        self.assertNotEqual(last.key_id, first.key_id)
        for i, p in enumerate(pkts, 1):
            self.assert_accepted(p, b"msg-%d" % i)

    def test_invariant_over_120_messages(self):
        """12.1: on 120 messages msg_index is always in 1..50, never 0; the recipient accepts all."""
        pkts = [self.send(i) for i in range(1, 121)]
        for p in pkts:
            self.assertIn(wire.parse_envelope(p).msg_index, range(1, 51))
        for i, p in enumerate(pkts, 1):
            self.assert_accepted(p, b"msg-%d" % i)

    def test_restart_starts_new_epoch(self):
        """The state of the epoch is in memory only; after a restart — a new epoch."""
        old = [wire.parse_envelope(self.send(i)) for i in range(1, 4)]
        fresh = epoch_send.EpochSender(self.alice, IK_A, _sign)
        pkt = self.send(4, sender=fresh)
        env = wire.parse_envelope(pkt)
        self.assertEqual(env.msg_index, 1)
        self.assertTrue(env.flags & wire.FLAG_EPOCH_INIT)
        self.assertNotEqual(env.epoch_id, old[0].epoch_id)
        self.assert_accepted(pkt, b"msg-4")


class Reencrypt(Stand):
    def test_reencrypt_new_epoch_same_msg_id_and_created_at(self):
        """12.1: the re-encryption of an undelivered message — a new epoch, msg_id/created_at are the previous ones."""
        first = wire.parse_envelope(self.send(1, b"X"))          # is not passed to the recipient
        pkt = self.sender.reencrypt(IK_B, _mid(1), T0, b"X")
        env = wire.parse_envelope(pkt)
        self.assertNotEqual(env.epoch_id, first.epoch_id)
        self.assertNotEqual(env.key_id, first.key_id)
        self.assertEqual(env.msg_index, 1)
        self.assertTrue(env.flags & wire.FLAG_EPOCH_INIT)
        self.assertEqual(env.msg_id, _mid(1))
        self.assertEqual(env.created_at, T0)
        self.assert_accepted(pkt, b"X")

    def test_reencrypt_of_delivered_msg_id_is_duplicate(self):
        """11.4, 12.1: the re-encryption of an already delivered msg_id — DUPLICATE_MSG_ID, a new epoch is not created."""
        self.assert_accepted(self.send(1, b"X"), b"X")
        pkt = self.sender.reencrypt(IK_B, _mid(1), T0, b"X")
        d = self.recv(pkt)
        self.assertIs(d.reason, Reason.DUPLICATE_MSG_ID)
        self.assertFalse(self.bob.epoch_exists(IK_A, wire.parse_envelope(pkt).epoch_id))

    def test_reencrypt_uses_one_available_key(self):
        """12.1/12.2: the re-encryption spends exactly one key of the pool: AVAILABLE -1, USED +1."""
        self.send(1, b"X")
        av, used = self.count("AVAILABLE"), self.count("USED")
        self.sender.reencrypt(IK_B, _mid(1), T0, b"X")
        self.assertEqual(self.count("AVAILABLE"), av - 1)
        self.assertEqual(self.count("USED"), used + 1)


class Internals(Stand):
    def _derive(self, pkt):
        """An independent derivation from the init envelope: (root, CK_0, sk_e is not derived), enc."""
        env = wire.parse_envelope(pkt)
        key_id = env.key_id.to_bytes(4, "big")
        info = b"myrtana-v2-epoch-init" + IK_A + IK_B + env.epoch_id + key_id
        ctx = hpke.setup_base_r(env.hpke_encap, self.privs[key_id], info)
        root = ctx.export(epoch.LABEL_EPOCH_ROOT, 32)
        return env, root, epoch.chain_init(env.epoch_id, root)

    def test_init_bytes_match_independent_derivation(self):
        """17.3: from the init envelope CK_0 is derived independently; open_at gives the same text and CK_1."""
        pkt = self.send(1, b"hello")
        env, _root, ck0 = self._derive(pkt)
        self.assertTrue(env.flags & wire.FLAG_EPOCH_INIT)
        plain, ck1 = epoch.open_at(ck0, 0, 1, env.header, env.body)
        self.assertEqual(plain, b"hello")
        self.assertEqual(bytes(ck1), epoch.chain_next(ck0, 1))
        # MK_1 from an independent CK_0 decrypts the same body (through seal: deterministic)
        self.assertEqual(epoch.seal(ck0, 1, env.header, b"hello"), env.body)
        self.assertEqual(len(epoch.message_key(ck0, 1)), 32)

    def test_wipe_of_intermediate_values(self):
        """17.3: root, CK_0 and sk_e are passed to _wipe and are erased (zero bytearrays)."""
        real = storage._wipe
        captured = []

        def spy(buf):
            captured.append((bytes(buf), buf))
            real(buf)

        with mock.patch.object(storage, "_wipe", side_effect=spy):
            pkt = self.send(1)
        env, root, ck0 = self._derive(pkt)

        def check(value, name):
            hits = [b for before, b in captured if before == bytes(value)]
            self.assertTrue(hits, f"{name}: was not passed to wiping")
            for b in hits:
                self.assertIsInstance(b, bytearray)
                self.assertEqual(bytes(b), bytes(len(b)), f"{name}: was not wiped")

        check(root, "root")
        check(ck0, "CK_0")
        # sk_e: the closed ephemeral key — the one whose public key equals enc from the envelope
        sk_hits = [b for before, b in captured
                   if len(before) == 32 and hpke.public_from_private(before) == env.hpke_encap]
        self.assertTrue(sk_hits, "sk_e: was not passed to wiping")
        for b in sk_hits:
            self.assertEqual(bytes(b), bytes(len(b)))
        # the sender's memory has no root and CK_0 (only CK_1 is stored)
        stored = [bytes(x) for st in self.sender._state.values() for x in st
                  if isinstance(x, (bytes, bytearray))]
        self.assertNotIn(root, stored)
        self.assertNotIn(ck0, stored)


class PoolEmptyCase(Stand):
    def test_pool_empty_raises(self):
        """12.2: a pool without AVAILABLE — PoolEmpty, the state of the pool does not change."""
        # we leave one AVAILABLE, the others — USED
        for i in range(2, POOL + 1):
            self.alice.alice_set_status(IK_B, i.to_bytes(4, "big"), "USED")
        self.assertEqual(self.count("AVAILABLE"), 1)
        self.send(1)                                     # takes the last key
        self.assertEqual(self.count("AVAILABLE"), 0)
        used = self.count("USED")
        # send() inside an epoch does not take a key; a new epoch — only reencrypt
        with self.assertRaises(epoch_send.PoolEmpty):
            self.sender.reencrypt(IK_B, _mid(2), T0, b"y")
        self.assertEqual(self.count("AVAILABLE"), 0)
        self.assertEqual(self.count("USED"), used)
        # and for a new sender (there is no state) send() is also PoolEmpty
        fresh = epoch_send.EpochSender(self.alice, IK_A, _sign)
        with self.assertRaises(epoch_send.PoolEmpty):
            self.send(3, sender=fresh)
        self.assertEqual(self.count("USED"), used)


if __name__ == "__main__":
    unittest.main()
