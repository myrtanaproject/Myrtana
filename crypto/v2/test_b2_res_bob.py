"""Issue of RES_CONTACT on Bob's side (protocol_bob_contact) and its receipt by Alice.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_res_bob -v
Without the network and without tor.exe; the code of crypto\\v2 was not changed. Real Ed25519 signatures, fresh databases
at Bob's and at Alice's, the time is injected (without sleep). There is no transport: the packets are passed by hand.
"""

import hashlib
import logging
import os
import tempfile
import unittest
from unittest import mock

import test_fastsync  # noqa: F401  the test hook synchronous
import ed25519_strict as ed
import link
import protocol_a as pa
import protocol_b1b as pb
import protocol_bob_contact as pbc
import storage
import wire
from protocol_a import Action, Reason

SEED_A = hashlib.sha256(b"myrtana-test-resbob-A").digest()
SEED_B = hashlib.sha256(b"myrtana-test-resbob-B").digest()
SEED_C = hashlib.sha256(b"myrtana-test-resbob-C").digest()
IK_A = ed.public_from_seed(SEED_A)
IK_B = ed.public_from_seed(SEED_B)
IK_C = ed.public_from_seed(SEED_C)
T0 = 1_794_700_000_000
MIN = 60_000
HOUR = 3_600_000


def _nonce(tag):
    return hashlib.sha256(b"resbob-nonce-" + tag).digest()


def req_contact(created_at, nonce, seed=SEED_A, ik=IK_A, bad_sig=False):
    sig = ed.sign(seed, wire.signed_req_contact(ik, created_at, nonce))
    if bad_sig:
        sig = bytes([sig[0] ^ 1]) + sig[1:]
    data = bytes([wire.VER, wire.T_REQ_CONTACT]) + ik + created_at.to_bytes(8, "big") + nonce + sig
    assert len(data) == wire.REQ_CONTACT_LEN
    return data


class _Cap(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


class _Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.bob_store = storage.KeyStore.create(
            os.path.join(self._tmp.name, "bob.sqlite"), os.urandom(24).hex())
        self.addCleanup(self.bob_store.close)
        self.alice_store = storage.KeyStore.create(
            os.path.join(self._tmp.name, "alice.sqlite"), os.urandom(24).hex())
        self.addCleanup(self.alice_store.close)
        self.bob = pa.ProtocolA(self.bob_store, IK_B)
        self.alice = pa.ProtocolA(self.alice_store, IK_A)
        self.cap = _Cap()
        self.logger = logging.getLogger("myrtana")
        old = self.logger.level
        self.logger.setLevel(logging.DEBUG)
        self.logger.addHandler(self.cap)
        self.addCleanup(self.logger.setLevel, old)
        self.addCleanup(self.logger.removeHandler, self.cap)

    def rows(self, ik=IK_A):
        return self.bob_store.protocol_a_db().execute(
            "SELECT key_id, status FROM prekeys WHERE contact_id = ? ORDER BY key_id",
            (ik,)).fetchall()

    def issue(self, tag=b"1", t=T0, **kw):
        nonce = _nonce(tag)
        d = pbc.issue_res_contact(self.bob, self.bob_store, IK_B, SEED_B,
                                  req_contact(t, nonce, **kw), t)
        return nonce, d


class IssueTests(_Base):
    def test_1_issue_layout(self):
        nonce, d = self.issue()
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertIsInstance(d.packet, pbc.IssuedContact)
        r = d.packet.response
        self.assertEqual(len(r), 3731)
        self.assertEqual((r[0], r[1]), (0x02, 0x05))
        self.assertEqual(r[2:34], IK_B)
        self.assertEqual(r[34:66], nonce)
        self.assertEqual(r[66], 100)
        self.assertEqual(len(d.packet.key_ids), 100)
        self.assertEqual(len(set(d.packet.key_ids)), 100)
        p = wire.parse_res_contact(r)
        self.assertEqual((p.ik_b, p.nonce_a), (IK_B, nonce))

    def test_2_prekeys_match_key_ids(self):
        self.assertEqual(self.rows(), [])
        _n, d = self.issue()
        rows = self.rows()
        self.assertEqual(len(rows), 100)
        self.assertTrue(all(s == storage.STATUS_ACTIVE for _k, s in rows))
        self.assertEqual({bytes(k) for k, _s in rows}, set(d.packet.key_ids))
        self.assertEqual(self.rows(IK_B), [])

    def test_3_alice_accepts_then_nonce_burned(self):
        nonce, d = self.issue()
        self.alice.open_request(pa.KIND_REQ_CONTACT, nonce, None, T0)     # the addressee without an IK (TOFU)
        a0 = self.alice.check_res_contact(d.packet.response, T0 + MIN)    # without confirmation
        self.assertEqual((a0.action, a0.reason), (Action.DROP, Reason.TOFU_UNCONFIRMED))
        self.assertIsNotNone(self.alice.get_request(nonce))
        a = self.alice.check_res_contact(d.packet.response, T0 + MIN,
                                         tofu_confirm=lambda ik: True)
        self.assertEqual((a.action, a.reason), (Action.ACCEPT, Reason.OK))
        self.assertIsInstance(a.packet, wire.ResContact)
        self.assertEqual(a.packet.ik_b, IK_B)
        self.assertEqual(a.packet.nonce_a, nonce)
        self.assertIsNone(self.alice.get_request(nonce))                  # Alice's request is closed
        a2 = self.alice.check_res_contact(d.packet.response, T0 + 2 * MIN,
                                          tofu_confirm=lambda ik: True)
        self.assertEqual(a2.action, Action.DROP)                          # a repeat is not accepted

    def test_3b_alice_accepts_with_known_peer_ik(self):
        nonce, d = self.issue()
        self.alice.open_request(pa.KIND_REQ_CONTACT, nonce, IK_B, T0)
        a = self.alice.check_res_contact(d.packet.response, T0 + MIN)
        self.assertEqual((a.action, a.reason), (Action.ACCEPT, Reason.OK))

    def test_4_bob_pending_slot_removed_after_issue(self):
        lk = link.Link(node=self.bob, store=self.bob_store,
                       bob=pb.BobIssuer(self.bob, self.bob_store, SEED_B))
        nonce = _nonce(b"p")
        pkt = req_contact(T0, nonce)
        self.assertIsNone(lk.route(pkt, T0))
        self.assertEqual(len(lk.pending), 1)
        d = pbc.issue_res_contact(self.bob, self.bob_store, IK_B, SEED_B, pkt, T0 + MIN)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertTrue(lk.pending.remove(nonce))          # the caller removes the slot after ACCEPT
        self.assertEqual(len(lk.pending), 0)
        self.assertFalse(lk.pending.remove(nonce))

    def test_5_repeat_req_contact_known(self):
        self.issue(b"1")
        before = self.rows()
        nonce2 = _nonce(b"2")
        d = pbc.issue_res_contact(self.bob, self.bob_store, IK_B, SEED_B,
                                  req_contact(T0 + MIN, nonce2), T0 + MIN)
        self.assertEqual(d.action, Action.DROP)
        self.assertIs(d.reason, pbc.ContactIssueReason.KNOWN_CONTACT)
        self.assertIsNone(d.packet)
        self.assertTrue(self.bob_store.has_contact(IK_A))
        self.assertEqual(self.rows(), before)
        # and through Link: a known contact is discarded without a buffer
        lk = link.Link(node=self.bob, store=self.bob_store,
                       bob=pb.BobIssuer(self.bob, self.bob_store, SEED_B))
        self.assertIsNone(lk.route(req_contact(T0 + 2 * MIN, _nonce(b"3")), T0 + 2 * MIN))
        self.assertEqual(len(lk.pending), 0)
        self.assertIn("link: " + link.DROP_KNOWN_CONTACT, self.cap.messages)


class TamperTests(_Base):
    def _open(self, nonce, peer=None):
        self.alice.open_request(pa.KIND_REQ_CONTACT, nonce, peer, T0)

    def _alice_unchanged(self, nonce):
        self.assertIsNotNone(self.alice.get_request(nonce))               # the request is not burned
        self.assertFalse(self.alice_store.has_contact(IK_B))
        self.assertEqual(self.alice_store.list_key_ids(IK_B), [])

    def test_6_bad_signature_in_response(self):
        nonce, d = self.issue()
        self._open(nonce)
        r = bytearray(d.packet.response)
        r[3667 + 10] ^= 1
        a = self.alice.check_res_contact(bytes(r), T0 + MIN)
        self.assertEqual((a.action, a.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        self.assertIsNone(a.packet)
        self._alice_unchanged(nonce)

    def test_6b_bad_key_in_response(self):
        nonce, d = self.issue()
        self._open(nonce)
        r = bytearray(d.packet.response)
        r[100] ^= 1                                    # a byte inside the block of keys
        a = self.alice.check_res_contact(bytes(r), T0 + MIN)
        self.assertEqual((a.action, a.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        self._alice_unchanged(nonce)

    def test_7_wrong_ik_b_unknown_peer(self):
        nonce, d = self.issue()
        self._open(nonce)
        r = bytearray(d.packet.response)
        r[2:34] = IK_C
        a = self.alice.check_res_contact(bytes(r), T0 + MIN)
        self.assertEqual(a.action, Action.DROP)
        self.assertEqual(a.reason, Reason.BAD_SIGNATURE)      # the signature was made by IK_B, not IK_C
        self._alice_unchanged(nonce)
        self.assertFalse(self.alice_store.has_contact(IK_C))

    def test_7b_wrong_ik_b_with_expected_peer(self):
        nonce, d = self.issue()
        self._open(nonce, IK_B)
        r = bytearray(d.packet.response)
        r[2:34] = IK_C
        a = self.alice.check_res_contact(bytes(r), T0 + MIN)
        self.assertEqual(a.action, Action.DROP)
        self.assertIsNotNone(self.alice.get_request(nonce))
        self.assertFalse(self.alice_store.has_contact(IK_C))
        self.assertEqual(a.reason, Reason.SIGNER_MISMATCH)

    def test_7c_wrong_nonce_rejected(self):
        _nonce_a, d = self.issue()
        self._open(_nonce(b"other"))
        a = self.alice.check_res_contact(d.packet.response, T0 + MIN)
        self.assertEqual(a.action, Action.DROP)
        self.assertEqual(self.alice_store.list_key_ids(IK_B), [])

    def test_9_bad_req_signature_no_issue(self):
        nonce = _nonce(b"x")
        d = pbc.issue_res_contact(self.bob, self.bob_store, IK_B, SEED_B,
                                  req_contact(T0, nonce, bad_sig=True), T0)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        self.assertIsNone(d.packet)
        self.assertEqual(self.rows(), [])
        self.assertFalse(self.bob_store.has_contact(IK_A))
        # a damaged byte outside the signature also issues nothing
        raw = bytearray(req_contact(T0, nonce))
        raw[40] ^= 1
        d = pbc.issue_res_contact(self.bob, self.bob_store, IK_B, SEED_B, bytes(raw), T0)
        self.assertEqual(d.action, Action.DROP)
        self.assertEqual(self.rows(), [])


class RateLimitTests(_Base):
    def test_8_second_req_contact_rate_limited(self):
        lk = link.Link(node=self.bob, store=self.bob_store,
                       bob=pb.BobIssuer(self.bob, self.bob_store, SEED_B))
        with mock.patch.object(pbc, "issue_res_contact") as issue:
            self.assertIsNone(lk.route(req_contact(T0, _nonce(b"1")), T0))
            t1 = T0 + 1000
            self.assertIsNone(lk.route(req_contact(t1, _nonce(b"2")), t1))
            issue.assert_not_called()                   # Link does not issue RES_CONTACT itself
        codes = [m.split(": ", 1)[1] for m in self.cap.messages if m.startswith("link: ")]
        self.assertEqual(codes, [link.PENDING_ADMIT, link.DROP_RATE_LIMIT])
        self.assertEqual(len(lk.pending), 1)
        self.assertEqual(self.rows(), [])               # not a single pre-key
        # an hour after the accepted one — accepted again
        t2 = T0 + HOUR
        self.assertIsNone(lk.route(req_contact(t2, _nonce(b"3")), t2))
        self.assertEqual([m for m in self.cap.messages if m.startswith("link: ")][-1],
                         "link: " + link.PENDING_ADMIT)


class RollbackTests(_Base):
    def test_10_put_prekey_failure_rolls_back(self):
        real = self.bob_store.put_prekey
        n = {"c": 0}

        def flaky(*a, **k):
            n["c"] += 1
            if n["c"] == 51:
                raise RuntimeError("boom")
            return real(*a, **k)

        with mock.patch.object(self.bob_store, "put_prekey", side_effect=flaky):
            with self.assertRaises(RuntimeError):
                self.issue()
        self.assertEqual(n["c"], 51)
        self.assertEqual(self.rows(), [])
        self.assertFalse(self.bob_store.has_contact(IK_A))
        # after a failure the repeated request is issued normally
        _n, d = self.issue(b"2", T0 + MIN)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(len(self.rows()), 100)

    def test_10b_pool_empty_rolls_back(self):
        real = self.bob_store.list_key_ids

        def short(contact, status=None):
            out = real(contact, status)
            return out[:-1] if status == storage.STATUS_ACTIVE else out

        with mock.patch.object(self.bob_store, "list_key_ids", side_effect=short):
            with self.assertRaises(pbc.PoolEmptyError):
                self.issue()
        self.assertEqual(self.rows(), [])
        self.assertFalse(self.bob_store.has_contact(IK_A))

    def test_10c_sign_failure_rolls_back(self):
        with mock.patch.object(pbc.ed25519_lib, "sign", side_effect=RuntimeError("sig")):
            with self.assertRaises(RuntimeError):
                self.issue()
        self.assertEqual(self.rows(), [])


class LogTests(_Base):
    def test_11_no_secrets_in_logs(self):
        nonce, d = self.issue()
        self.alice.open_request(pa.KIND_REQ_CONTACT, nonce, None, T0)
        self.alice.check_res_contact(d.packet.response, T0 + MIN,
                                     tofu_confirm=lambda ik: True)        # ACCEPT
        self.issue(b"2", T0 + MIN)                                        # KNOWN_CONTACT
        self.issue(b"3", T0 + MIN, bad_sig=True)                          # BAD_SIGNATURE
        bad = bytearray(d.packet.response)
        bad[3700] ^= 1
        self.alice.open_request(pa.KIND_REQ_CONTACT, _nonce(b"z"), None, T0)
        self.alice.check_res_contact(bytes(bad), T0 + MIN)
        lk = link.Link(node=self.bob, store=self.bob_store,
                       bob=pb.BobIssuer(self.bob, self.bob_store, SEED_B))
        lk.route(req_contact(T0 + 2 * MIN, _nonce(b"4")), T0 + 2 * MIN)   # DROP_KNOWN_CONTACT (the log of link)
        lk.route(req_contact(T0, _nonce(b"5"), seed=SEED_C, ik=IK_C), T0)  # PENDING_ADMIT
        lk.route(req_contact(T0 + 1000, _nonce(b"6"), seed=SEED_C, ik=IK_C), T0 + 1000)  # DROP_RATE_LIMIT
        secrets_ = [IK_A, IK_B, IK_C, nonce, SEED_A, SEED_B, d.packet.response[3667:]] + list(d.packet.key_ids)
        secrets_ += [d.packet.response[67 + 36 * i + 4:67 + 36 * (i + 1)] for i in range(3)]
        self.assertGreaterEqual(len(self.cap.messages), 1)               # the capture is not empty
        for m in self.cap.messages:
            ml = m.lower()
            for s in secrets_:
                self.assertNotIn(s.hex(), ml)
                self.assertNotIn(s.decode("latin-1"), m)


if __name__ == "__main__":
    unittest.main()
