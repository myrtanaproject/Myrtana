"""Tests of layer 2, part B1b (protocol_b1b.py): issuing a RES_BUNDLE pool.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_protocol_b1b -v

Specification: docs\\protocol-v2.md, sections 12.5 (steps 5–7), 11.6, 17.1.
Cycle: Alice opens a request → Bob accepts REQ_BUNDLE and issues a pool →
Alice accepts RES_BUNDLE. No network needed, the clock is a parameter. The signing keys are
test keys (SHA-256 of strings), the databases are in temporary directories.
"""

import os
import tempfile
import unittest

import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)
from unittest import mock

import ed25519_lib
import protocol_a as pa
import protocol_b1b as pb
import storage
import wire
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from protocol_a import Action, Reason
from test_protocol_a import (
    IK_A, IK_B, IK_M, SEED_A, SEED_B, SEED_M, T0, W, D,
    _flip, _known, _nonce, req_bundle,
)

COOLDOWN = pa.COOLDOWN_REQ_BUNDLE_MS
MIN = 60_000


def _res_of(node_alice, data, t):
    return node_alice.check_res_bundle(data, t)


class _Pair(unittest.TestCase):
    """Alice (IK_A) and Bob (IK_B), each with their own storage."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        secret = os.urandom(24).hex()
        self.bob_store = storage.KeyStore.create(
            os.path.join(self._tmp.name, "bob.sqlite"), secret)
        self.addCleanup(lambda: self.bob_store.close())
        self.alice_store = storage.KeyStore.create(
            os.path.join(self._tmp.name, "alice.sqlite"), secret)
        self.addCleanup(lambda: self.alice_store.close())
        self.bob = pa.ProtocolA(self.bob_store, IK_B)
        self.alice = pa.ProtocolA(self.alice_store, IK_A)
        self.issuer = pb.BobIssuer(self.bob, self.bob_store, SEED_B)

    def bob_handle(self, data, t, known=(IK_A, IK_M)):
        return self.issuer.handle_req_bundle(data, t, _known(*known))

    def bob_rows(self):
        return sorted(self.bob_store.protocol_a_db().execute(
            "SELECT * FROM bob_cooldown").fetchall())

    def prekey_count(self, contact, status=None):
        return len(self.bob_store.list_key_ids(contact, status))


class IssueCycle(_Pair):
    def test_request_response_cycle(self):
        n = _nonce(b"cycle")
        self.alice.open_request(pa.KIND_REQ_BUNDLE, n, IK_B, T0)
        d = self.bob_handle(req_bundle(T0, n), T0)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        issued = d.packet
        self.assertIsInstance(issued, pb.Issued)
        self.assertEqual(len(issued.response), wire.RES_BUNDLE_LEN)

        parsed = wire.parse_res_bundle(issued.response)
        self.assertEqual((parsed.ik_b, parsed.nonce_a, parsed.flags), (IK_B, n, 0))

        r = _res_of(self.alice, issued.response, T0 + 1000)
        self.assertEqual((r.action, r.reason), (Action.ACCEPT, Reason.OK))
        self.assertIsNone(self.alice.get_request(n))          # nonce burned

    def test_entries_match_stored_private_keys(self):
        n = _nonce(b"entries")
        issued = self.bob_handle(req_bundle(T0, n), T0).packet
        entries = [wire.parse_res_bundle(issued.response).keys[i:i + wire.KEY_ENTRY_LEN]
                   for i in range(0, wire.KEYS_LEN, wire.KEY_ENTRY_LEN)]
        self.assertEqual(len(entries), wire.KEY_COUNT)
        ids = [e[:4] for e in entries]
        self.assertEqual(len(set(ids)), wire.KEY_COUNT)        # Key_IDs are unique
        self.assertEqual(tuple(ids), issued.key_ids)
        for e in entries:
            priv = self.bob_store.get_prekey(IK_A, e[:4])
            pub = X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes_raw()
            self.assertEqual(pub, e[4:])                        # the pair is consistent
        self.assertEqual(self.prekey_count(IK_A, storage.STATUS_ACTIVE), wire.KEY_COUNT)

    def test_response_signed_by_bob_identity(self):
        n = _nonce(b"sig")
        issued = self.bob_handle(req_bundle(T0, n), T0).packet
        p = wire.parse_res_bundle(issued.response)
        ed25519_lib.check_signature(
            IK_B, wire.signed_res_bundle(IK_A, IK_B, n, 0, p.keys), p.sig)


class IssueSecondRound(_Pair):
    def test_second_round_deprecates_previous_active_keys(self):
        n1, n2 = _nonce(b"r1"), _nonce(b"r2")
        first = self.bob_handle(req_bundle(T0, n1), T0).packet
        t = T0 + COOLDOWN
        second = self.bob_handle(req_bundle(t, n2), t).packet
        self.assertEqual(self.prekey_count(IK_A), 200)
        self.assertEqual(self.prekey_count(IK_A, storage.STATUS_ACTIVE), wire.KEY_COUNT)
        self.assertEqual(self.prekey_count(IK_A, storage.STATUS_DEPRECATED), wire.KEY_COUNT)
        self.assertEqual(sorted(self.bob_store.list_key_ids(IK_A, storage.STATUS_ACTIVE)),
                         sorted(second.key_ids))
        self.assertEqual(self.bob_store.get_status(IK_A, first.key_ids[0]),
                         storage.STATUS_DEPRECATED)


class CooldownAndReplay(_Pair):
    def test_repeat_request_during_cooldown_issues_nothing(self):
        self.bob_handle(req_bundle(T0, _nonce(b"a")), T0)
        before = self.prekey_count(IK_A)
        d = self.bob_handle(req_bundle(T0 + MIN, _nonce(b"b")), T0 + MIN)
        self.assertEqual((d.action, d.reason), (Action.REPLY_RATE_LIMITED, Reason.RATE_LIMITED))
        self.assertIsNone(getattr(d.packet, "response", None))
        self.assertEqual(self.prekey_count(IK_A), before)      # keys were not issued

    def test_replay_during_cooldown_is_drop_and_issues_nothing(self):
        n = _nonce(b"rep")
        self.bob_handle(req_bundle(T0, n), T0)
        before = self.prekey_count(IK_A)
        d = self.bob_handle(req_bundle(T0 + MIN, n), T0 + MIN)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NONCE_REPLAY))
        self.assertEqual(self.prekey_count(IK_A), before)

    def test_replay_after_cooldown_still_dropped(self):
        n = _nonce(b"late")
        self.bob_handle(req_bundle(T0, n), T0)
        t = T0 + COOLDOWN + MIN
        d = self.bob_handle(req_bundle(t, n), t)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NONCE_REPLAY))
        self.assertEqual(self.prekey_count(IK_A), wire.KEY_COUNT)

    def test_cooldown_row_written_in_same_transaction_as_nonce(self):
        n = _nonce(b"tx")
        self.bob_handle(req_bundle(T0, n), T0)
        self.assertTrue(self.bob.nonce_seen(IK_A, n))
        self.assertEqual(self.bob_rows(), [(IK_A, T0)])

    def test_rejected_request_issues_nothing(self):
        bad = _flip(req_bundle(T0, _nonce(b"bad")), -1)
        d = self.bob_handle(bad, T0)
        self.assertEqual(d.reason, Reason.BAD_SIGNATURE)
        self.assertEqual(self.prekey_count(IK_A), 0)
        self.assertEqual(self.bob_rows(), [])


class ResponseChecks(_Pair):
    def setUp(self):
        super().setUp()
        self.n = _nonce(b"resp")
        self.alice.open_request(pa.KIND_REQ_BUNDLE, self.n, IK_B, T0)
        self.resp = self.bob_handle(req_bundle(T0, self.n), T0).packet.response

    def test_forged_response_rejected_and_request_kept(self):
        bad = _flip(self.resp, -1)
        r = _res_of(self.alice, bad, T0 + 1000)
        self.assertEqual(r.reason, Reason.BAD_SIGNATURE)
        self.assertIsNotNone(self.alice.get_request(self.n))

    def test_response_is_accepted_once(self):
        self.assertEqual(_res_of(self.alice, self.resp, T0 + 1000).action, Action.ACCEPT)
        self.assertEqual(_res_of(self.alice, self.resp, T0 + 2000).reason, Reason.NO_PENDING)

    def test_response_for_unrequested_nonce_rejected(self):
        """A pool for a foreign nonce_A (Alice did not open it) — NO_PENDING."""
        other = _nonce(b"other")
        resp_other = self.bob_handle(req_bundle(T0 + COOLDOWN, other), T0 + COOLDOWN).packet.response
        self.assertEqual(_res_of(self.alice, resp_other, T0 + COOLDOWN + 1000).reason,
                         Reason.NO_PENDING)
        self.assertIsNotNone(self.alice.get_request(self.n))

    def test_response_signed_by_other_identity_rejected(self):
        """A request to IK_B; the response is signed by IK_M with its key — refusal by the signer, the request stays open."""
        n = _nonce(b"m")
        self.alice.open_request(pa.KIND_REQ_BUNDLE, n, IK_B, T0)
        keys = bytes(wire.KEYS_LEN)
        sig = ed25519_lib.sign(SEED_M, wire.signed_res_bundle(IK_A, IK_M, n, 0, keys))
        forged = wire.build_res_bundle(IK_M, n, 0, keys, sig)
        self.assertEqual(_res_of(self.alice, forged, T0 + 1000).reason, Reason.SIGNER_MISMATCH)
        self.assertIsNotNone(self.alice.get_request(n))


class RollbackAndLibrary(_Pair):
    def test_write_failure_rolls_back_new_keys(self):
        n = _nonce(b"fail")
        real_put = self.bob_store.put_prekey
        calls = {"n": 0}

        def failing_put(contact, key_id, priv, status=storage.STATUS_ACTIVE):
            calls["n"] += 1
            if calls["n"] == 50:
                raise OSError("disk full")
            return real_put(contact, key_id, priv, status)

        with mock.patch.object(self.bob_store, "put_prekey", failing_put):
            with self.assertRaises(OSError):
                self.bob_handle(req_bundle(T0, n), T0)
        self.assertEqual(self.prekey_count(IK_A), 0)           # rollback of the new keys
        self.assertEqual(self.bob_rows(), [])                  # the cooldown was not recorded
        self.assertFalse(self.bob.nonce_seen(IK_A, n))         # nonce_A was not recorded
        # a repeat of the same request passes (Step 38, item 2)
        d = self.bob_handle(req_bundle(T0 + MIN, n), T0 + MIN)
        self.assertEqual(d.action, Action.ACCEPT)
        self.assertEqual(self.prekey_count(IK_A, storage.STATUS_ACTIVE), wire.KEY_COUNT)

    def test_signing_failure_rolls_back_nonce_and_cooldown(self):
        n = _nonce(b"nolib")
        with mock.patch.object(ed25519_lib, "sign",
                               side_effect=ed25519_lib.Ed25519LibraryUnavailable("x")):
            with self.assertRaises(ed25519_lib.Ed25519LibraryUnavailable):
                self.bob_handle(req_bundle(T0, n), T0)
        self.assertEqual(self.prekey_count(IK_A), 0)
        self.assertEqual(self.bob_rows(), [])
        self.assertFalse(self.bob.nonce_seen(IK_A, n))
        self.assertEqual(self.bob_handle(req_bundle(T0, n), T0).action, Action.ACCEPT)


class CooldownAtIssuance(_Pair):
    """The 10-minute cooldown starts when a pool is issued (specification, line 384)."""

    def test_check_alone_does_not_start_cooldown(self):
        known = _known(IK_A, IK_M)
        self.assertEqual(self.bob.check_req_bundle(req_bundle(T0, _nonce(b"a")), T0, known).action,
                         Action.ACCEPT)
        self.assertEqual(self.bob.check_req_bundle(req_bundle(T0 + MIN, _nonce(b"b")),
                                                   T0 + MIN, known).action, Action.ACCEPT)
        self.assertEqual(self.bob_rows(), [])

    def test_issuance_starts_cooldown_and_blocks_next_request(self):
        self.assertEqual(self.bob_handle(req_bundle(T0, _nonce(b"1")), T0).action, Action.ACCEPT)
        d = self.bob_handle(req_bundle(T0 + MIN, _nonce(b"2")), T0 + MIN)
        self.assertEqual((d.action, d.reason), (Action.REPLY_RATE_LIMITED, Reason.RATE_LIMITED))
        self.assertEqual(d.packet.retry_after_s, 540)
        self.assertEqual(d.packet.nonce_a, _nonce(b"2"))

    def test_rate_limited_nonce_not_burned_and_accepted_at_boundary(self):
        self.bob_handle(req_bundle(T0, _nonce(b"1")), T0)
        self.bob_handle(req_bundle(T0 + MIN, _nonce(b"2")), T0 + MIN)
        self.assertFalse(self.bob.nonce_seen(IK_A, _nonce(b"2")))
        t = T0 + COOLDOWN - 1
        self.assertEqual(self.bob_handle(req_bundle(t, _nonce(b"2")), t).action,
                         Action.REPLY_RATE_LIMITED)
        t = T0 + COOLDOWN                                  # boundary: the cooldown has expired
        self.assertEqual(self.bob_handle(req_bundle(t, _nonce(b"2")), t).action, Action.ACCEPT)

    def test_retry_after_rounds_up_to_whole_seconds(self):
        self.bob_handle(req_bundle(T0, _nonce(b"1")), T0)
        t = T0 + COOLDOWN - 1
        self.assertEqual(self.bob_handle(req_bundle(t, _nonce(b"2")), t).packet.retry_after_s, 1)

    def test_replay_during_cooldown_is_drop_not_rate_limit(self):
        self.bob_handle(req_bundle(T0, _nonce(b"1")), T0)
        d = self.bob_handle(req_bundle(T0 + MIN, _nonce(b"1")), T0 + MIN)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NONCE_REPLAY))

    def test_bad_signature_and_stale_do_not_start_cooldown(self):
        bad = _flip(req_bundle(T0, _nonce(b"x")), -1)
        self.assertEqual(self.bob_handle(bad, T0).reason, Reason.BAD_SIGNATURE)
        stale = req_bundle(T0 - W - 1000, _nonce(b"y"))
        self.assertEqual(self.bob_handle(stale, T0).action, Action.REPLY_STALE)
        self.assertEqual(self.bob_rows(), [])
        self.assertEqual(self.bob_handle(req_bundle(T0, _nonce(b"2")), T0).action, Action.ACCEPT)

    def test_cooldown_is_per_contact(self):
        self.bob_handle(req_bundle(T0, _nonce(b"1")), T0)
        m = req_bundle(T0 + MIN, _nonce(b"m"), seed=SEED_M, ik=IK_M)
        self.assertEqual(self.bob_handle(m, T0 + MIN).action, Action.ACCEPT)

    def test_purge_removes_expired_cooldown(self):
        self.bob_handle(req_bundle(T0, _nonce(b"1")), T0)
        self.assertEqual(self.bob.purge(T0 + COOLDOWN)["bob_cooldown"], 0)
        self.assertEqual(self.bob.purge(T0 + COOLDOWN + 1)["bob_cooldown"], 1)

    def test_seed_must_match_node_identity(self):
        with self.assertRaises(ValueError):
            pb.BobIssuer(self.bob, self.bob_store, SEED_A)
        with self.assertRaises(ValueError):
            pb.BobIssuer(self.bob, self.bob_store, b"short")


class BuildParse(unittest.TestCase):
    def test_build_res_bundle_roundtrip(self):
        keys = b"".join(i.to_bytes(4, "big") + bytes([i]) * 32 for i in range(wire.KEY_COUNT))
        n = bytes(range(32))
        sig = bytes(64)
        data = wire.build_res_bundle(IK_B, n, 0, keys, sig)
        p = wire.parse_res_bundle(data)
        self.assertEqual((p.ik_b, p.nonce_a, p.flags, p.keys, p.sig),
                         (IK_B, n, 0, keys, sig))

    def test_build_rejects_bad_sizes_and_reserved_bits(self):
        keys = bytes(wire.KEYS_LEN)
        with self.assertRaises(wire.ParseError):
            wire.build_res_bundle(IK_B[:31], bytes(32), 0, keys, bytes(64))
        with self.assertRaises(wire.ParseError):
            wire.build_res_bundle(IK_B, bytes(32), 0, keys[:-1], bytes(64))
        with self.assertRaises(wire.ParseError):
            wire.build_res_bundle(IK_B, bytes(32), 0x02, keys, bytes(64))


class SignLibrary(unittest.TestCase):
    """ed25519_lib.sign is the production signing path; cross-checked with the test oracle."""

    def test_sign_matches_oracle_and_verifies(self):
        import ed25519_strict as ed
        for seed in (SEED_A, SEED_B, SEED_M):
            for msg in (b"", b"x", b"MYRTANA-v2" * 40):
                sig = ed25519_lib.sign(seed, msg)
                self.assertEqual(sig, ed.sign(seed, msg))
                self.assertEqual(ed25519_lib.public_from_seed(seed), ed.public_from_seed(seed))
                ed25519_lib.check_signature(ed.public_from_seed(seed), msg, sig)


if __name__ == "__main__":
    unittest.main()
