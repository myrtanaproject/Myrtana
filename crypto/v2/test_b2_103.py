""" (package C1 of stage 2): the link.Link binding.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_103 -v
No network and no tor.exe. Real Ed25519 signatures for REQ_CONTACT, a temporary storage.
Not covered: the limit "1 REQ_CONTACT per hour" (it is not in link.py), integration with Tor,
ERR_* 0x10-0x14 by KAT.
"""

import hashlib
import logging
import os
import tempfile
import unittest

import test_fastsync  # noqa: F401  test hook synchronous
import ed25519_strict as ed
import link
import protocol_a as pa
import protocol_b1b as pb
import storage
import wire

SEED_A = hashlib.sha256(b"myrtana-test-link-A").digest()
SEED_B = hashlib.sha256(b"myrtana-test-link-B").digest()
SEED_S = hashlib.sha256(b"myrtana-test-link-S").digest()
IK_A = ed.public_from_seed(SEED_A)
IK_B = ed.public_from_seed(SEED_B)
IK_S = ed.public_from_seed(SEED_S)
T0 = 1_794_700_000_000


def _nonce(tag):
    return hashlib.sha256(b"link-nonce-" + tag).digest()


def req_contact(created_at, nonce, seed=SEED_A, ik=IK_A):
    sig = ed.sign(seed, wire.signed_req_contact(ik, created_at, nonce))
    data = bytes([wire.VER, wire.T_REQ_CONTACT]) + ik + created_at.to_bytes(8, "big") + nonce + sig
    assert len(data) == wire.REQ_CONTACT_LEN
    return data


def envelope(ik_s=IK_S):
    header = wire.build_envelope_header(ik_s, bytes(range(16)), 1, bytes(range(16, 32)), T0, 0)
    payload = bytes(16)
    return header + payload + bytes(wire.SIG_LEN)


class _Cap(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


class LinkTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        secret = os.urandom(24).hex()
        self.store = storage.KeyStore.create(os.path.join(self._tmp.name, "keys.sqlite"), secret)
        self.addCleanup(self.store.close)
        self.node = pa.ProtocolA(self.store, IK_B)
        self.bob = pb.BobIssuer(self.node, self.store, SEED_B)
        self.known = set()
        self.calls = []

        def is_known(ik):
            self.calls.append(ik)
            return ik in self.known

        self.link = link.Link(node=self.node, store=self.store, bob=self.bob, is_known=is_known)

        self.cap = _Cap()
        self.logger = logging.getLogger("myrtana.link")
        old = self.logger.level
        self.logger.setLevel(logging.DEBUG)
        self.logger.addHandler(self.cap)
        self.addCleanup(self.logger.setLevel, old)
        self.addCleanup(self.logger.removeHandler, self.cap)

    # 1
    def test_req_contact_unknown_goes_to_pending(self):
        data = req_contact(T0, _nonce(b"1"))
        self.assertIsNone(self.link.route(data, T0))
        self.assertEqual(len(self.link.pending), 1)
        self.assertIn(IK_A, self.calls)
        # a repeat of the same packet: the slot is still one
        self.assertIsNone(self.link.route(data, T0))
        self.assertEqual(len(self.link.pending), 1)

    # 2
    def test_req_contact_known_not_buffered(self):
        self.known.add(IK_A)
        self.assertIsNone(self.link.route(req_contact(T0, _nonce(b"2")), T0))
        self.assertEqual(len(self.link.pending), 0)

    # 3
    def test_req_contact_bad_signature(self):
        data = bytearray(req_contact(T0, _nonce(b"3")))
        data[-1] ^= 1
        self.assertIsNone(self.link.route(bytes(data), T0))
        self.assertEqual(len(self.link.pending), 0)
        self.assertEqual(self.calls, [])

    # 4
    def test_unknown_type_no_is_known(self):
        for data in (b"", b"\x02", bytes([wire.VER, 0x06]) + bytes(100), bytes([wire.VER ^ 0xFF, 0x04]) + bytes(100)):
            self.assertIsNone(self.link.route(data, T0))
        self.assertEqual(self.calls, [])
        self.assertEqual(len(self.link.pending), 0)

    # 5
    def test_envelope_unknown_ik_dropped_state_unchanged(self):
        data = envelope()
        self.assertEqual(wire.parse_envelope(data).ik_s, IK_S)
        before = self.node.peek(IK_S, T0)
        floor_before = self.node.max_observed(IK_S)
        self.assertIsNone(self.link.route(data, T0))
        self.assertEqual(self.calls, [IK_S])
        self.assertEqual(self.node.peek(IK_S, T0), before)
        self.assertEqual(self.node.max_observed(IK_S), floor_before)

    # 6
    def test_log_codes_only_no_ik(self):
        self.link.route(b"", T0)
        self.link.route(envelope(), T0)
        self.link.route(req_contact(T0, _nonce(b"6")), T0)
        self.known.add(IK_A)
        self.link.route(req_contact(T0, _nonce(b"7")), T0)
        bad = bytearray(req_contact(T0, _nonce(b"8")))
        bad[-1] ^= 1
        self.link.route(bytes(bad), T0)
        self.assertTrue(self.cap.messages)
        for m in self.cap.messages:
            self.assertRegex(m, r"^link: [A-Z_]+$")
            for ik in (IK_A, IK_S):
                self.assertNotIn(ik.hex(), m)
                self.assertNotIn(ik.decode("latin-1"), m)
        codes = {m.split(": ", 1)[1] for m in self.cap.messages}
        self.assertTrue({link.DROP_TYPE, link.DROP_UNKNOWN_IK, link.PENDING_ADMIT,
                         link.DROP_KNOWN_CONTACT, link.DROP_CONTACT_REJECTED} <= codes)

    # 7
    def test_constructor_requires_callable(self):
        with self.assertRaises(TypeError):
            link.Link(node=self.node, store=self.store, bob=self.bob, is_known=b"x")


if __name__ == "__main__":
    unittest.main()
