import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)

"""Test module b2_59: the end-to-end resend scenario and the envelope bytes of EpochSender.

Checked: (a) owner's decision (variant 1): send(X) delivered; reencrypt(X) -> DUPLICATE
(epoch E2 is not created on Bob's side); send(Y) goes to E2 with index 2 -> KEY_LOST; reencrypt(Y) with the
same msg_id and created_at -> new epoch E3, ACCEPT; Alice's pool: USED = 3. (c) test 10 of the architecture
report: the envelope header (77 bytes), ik_s, epoch_id, msg_index and the Ed25519 signature,
parsed by wire.parse_envelope from the envelope of EpochSender.send.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_59 -v
"""

import os
import tempfile
import unittest

import ed25519_strict as ed
import epoch_send
import hpke
import protocol_a as pa
import storage
import wire
from protocol_a import Action, Reason
from test_protocol_a import IK_A, IK_B, SEED_A, T0

POOL = 100
PREKEYS_IN_BOB = 8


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
        entries = []
        for i in range(1, POOL + 1):
            key_id = i.to_bytes(4, "big")
            sk = os.urandom(32)
            if i <= PREKEYS_IN_BOB:
                self.bob.put_prekey(IK_A, key_id, sk)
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

    def recv(self, data):
        return self.node.receive_envelope(data, T0, self.bob)

    def count(self, status):
        return self.alice.alice_count(IK_B, status)


class Resend(Stand):
    def test_resend_after_duplicate_then_key_lost_then_delivered(self):
        """Variant 1: X delivered; reencrypt(X) -> DUPLICATE; send(Y) in E2 -> KEY_LOST;
        reencrypt(Y) -> E3, ACCEPT."""
        av0, used0 = self.count("AVAILABLE"), self.count("USED")
        # step 1
        p1 = self.sender.send(IK_B, _mid(1), T0, b"X")
        e1 = wire.parse_envelope(p1)
        d1 = self.recv(p1)
        self.assertIs(d1.action, Action.ACCEPT)
        self.assertEqual(d1.plaintext, b"X")
        self.assertTrue(self.bob.epoch_exists(IK_A, e1.epoch_id))
        # step 2
        p2 = self.sender.reencrypt(IK_B, _mid(1), T0, b"X")
        e2 = wire.parse_envelope(p2)
        self.assertEqual(e2.msg_index, 1)
        self.assertTrue(e2.flags & wire.FLAG_EPOCH_INIT)
        d2 = self.recv(p2)
        self.assertIs(d2.reason, Reason.DUPLICATE_MSG_ID)
        self.assertIs(d2.action, Action.REPLY_ACK)
        self.assertFalse(self.bob.epoch_exists(IK_A, e2.epoch_id))
        # step 3
        p3 = self.sender.send(IK_B, _mid(2), T0, b"Y")
        e3 = wire.parse_envelope(p3)
        self.assertEqual(e3.epoch_id, e2.epoch_id)
        self.assertEqual(e3.msg_index, 2)
        self.assertFalse(e3.flags & wire.FLAG_EPOCH_INIT)
        d3 = self.recv(p3)
        self.assertIsNot(d3.action, Action.ACCEPT)
        self.assertIs(d3.action, Action.REPLY_KEY_LOST)
        self.assertIs(d3.reason, Reason.KEY_LOST)
        self.assertFalse(self.bob.epoch_exists(IK_A, e2.epoch_id))
        # step 4
        p4 = self.sender.reencrypt(IK_B, _mid(2), T0, b"Y")
        e4 = wire.parse_envelope(p4)
        self.assertEqual(e4.msg_index, 1)
        self.assertTrue(e4.flags & wire.FLAG_EPOCH_INIT)
        self.assertEqual(e4.msg_id, _mid(2))
        self.assertEqual(e4.created_at, T0)
        d4 = self.recv(p4)
        self.assertIs(d4.action, Action.ACCEPT)
        self.assertEqual(d4.plaintext, b"Y")
        # final checks
        self.assertEqual(len({e1.epoch_id, e2.epoch_id, e4.epoch_id}), 3)
        self.assertEqual(len({e1.key_id, e2.key_id, e4.key_id}), 3)
        self.assertEqual(self.count("USED"), used0 + 3)
        self.assertEqual(self.count("AVAILABLE"), av0 - 3)
        self.assertTrue(self.bob.epoch_exists(IK_A, e4.epoch_id))
        self.assertFalse(self.bob.epoch_exists(IK_A, e2.epoch_id))


class EnvelopeBytes(Stand):
    def test_envelope_header_and_signature(self):
        """Test 10: indices 1 and 2 of one epoch — a 77-byte header, ik_s, epoch_id, msg_index,
        an Ed25519 signature over signed_envelope(header, payload)."""
        p1 = self.sender.send(IK_B, _mid(1), T0, b"one")
        p2 = self.sender.send(IK_B, _mid(2), T0, b"two")
        envs = [wire.parse_envelope(p) for p in (p1, p2)]
        for idx, env in enumerate(envs, 1):
            with self.subTest(msg_index=idx):
                self.assertEqual(len(env.header), 77)
                self.assertEqual(env.ik_s, IK_A)
                self.assertEqual(env.msg_index, idx)
                self.assertEqual(len(env.epoch_id), 16)
                self.assertTrue(ed.verify_strict(
                    IK_A, wire.signed_envelope(env.header, env.payload), env.sig))
        self.assertEqual(envs[0].epoch_id, envs[1].epoch_id)
        self.assertTrue(envs[0].flags & wire.FLAG_EPOCH_INIT)
        self.assertFalse(envs[1].flags & wire.FLAG_EPOCH_INIT)
        # altering a byte of the header breaks the signature
        env = envs[1]
        bad = bytearray(env.header)
        bad[52] ^= 1
        self.assertFalse(ed.verify_strict(
            IK_A, wire.signed_envelope(bytes(bad), env.payload), env.sig))


if __name__ == "__main__":
    unittest.main()
