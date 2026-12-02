"""a check of Hard Reset (docs\\protocol-v2.md, 12.6) against item 4 of the statement of 106.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_108 -v
Without the network and without tor.exe; the code of crypto\\v2 was not changed, the helpers were copied from
test_hard_reset.py, test_protocol_a.py and test_b2_103.py. The time is injected.

The rules (classes HardResetRules, NoAutoRequests): (a) an overwrite of the waiting state by a new nonce_A,
a repeat of the same nonce_A, no automatic confirmation, link.route with the flag does not issue a bundle;
(b1, b2) REQ_CONTACT is not created automatically.
The discrepancies (class DiscrepancyTests): they record the CURRENT behaviour; b3 was updated by.
"""

import hashlib
import os
import sqlite3
import tempfile
import unittest

import test_fastsync  # noqa: F401  the test hook synchronous
import ed25519_strict as ed
import link
import protocol_a as pa
import protocol_b1b as pb
import storage
import wire
from protocol_a import Action, Reason

SEED_A = hashlib.sha256(b"myrtana-test-108-A").digest()
SEED_B = hashlib.sha256(b"myrtana-test-108-B").digest()
SEED_S = hashlib.sha256(b"myrtana-test-108-S").digest()
IK_A = ed.public_from_seed(SEED_A)
IK_B = ed.public_from_seed(SEED_B)
IK_S = ed.public_from_seed(SEED_S)
KEYS = b"".join(i.to_bytes(4, "big") + hashlib.sha256(bytes([i])).digest()
                for i in range(wire.KEY_COUNT))
T0 = 1_794_700_000_000
MIN = 60_000
HR = wire.FLAG_HARD_RESET


def _nonce(tag):
    return hashlib.sha256(b"nonce-108-" + tag).digest()


def req_bundle(created_at, nonce, flags=0, seed=SEED_A, ik=IK_A, to=IK_B):
    sig = ed.sign(seed, wire.signed_req_bundle(ik, to, created_at, nonce, flags))
    return wire.build_req_bundle(ik, to, created_at, nonce, flags, sig)


def hr_req(created_at, tag):
    return req_bundle(created_at, _nonce(tag), HR)


def req_contact(created_at, nonce, seed=SEED_A, ik=IK_A):
    sig = ed.sign(seed, wire.signed_req_contact(ik, created_at, nonce))
    return (bytes([wire.VER, wire.T_REQ_CONTACT]) + ik + created_at.to_bytes(8, "big")
            + nonce + sig)


def res_contact(nonce, seed=SEED_B, ik_b=IK_B, ik_a=IK_A):
    sig = ed.sign(seed, wire.signed_res_contact(ik_a, ik_b, nonce, KEYS))
    return (bytes([wire.VER, wire.T_RES_CONTACT]) + ik_b + nonce
            + bytes([wire.KEY_COUNT]) + KEYS + sig)


def envelope(ik_s=IK_S):
    """DATA_ENVELOPE with a zero signature (the signature is certainly wrong)."""
    header = wire.build_envelope_header(ik_s, bytes(range(16)), 1, bytes(range(16, 32)), T0, 0)
    return header + bytes(16) + bytes(wire.SIG_LEN)


class _Base(unittest.TestCase):
    """Bob (IK_B, a store in a temporary file), the known contact IK_A, Link over it."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = storage.KeyStore.create(
            os.path.join(self._tmp.name, "bob.sqlite"), os.urandom(24).hex())
        self.addCleanup(lambda: self.store.close())
        self.node = pa.ProtocolA(self.store, IK_B)
        self.issuer = pb.BobIssuer(self.node, self.store, SEED_B)
        self.known = {IK_A}
        self.link = link.Link(node=self.node, store=self.store, bob=self.issuer,
                              is_known=lambda ik: ik in self.known)

    def is_known(self, ik):
        return ik in self.known

    def handle(self, data, t):
        return self.issuer.handle_req_bundle(data, t, self.is_known)

    def table(self, name):
        return sorted(self.store.protocol_a_db().execute(f"SELECT * FROM {name}").fetchall())

    def pending(self):
        return self.store.protocol_a_db().execute(
            "SELECT ik_a, nonce_a, ver FROM pending_hard_reset").fetchall()

    def keys(self, contact=IK_A):
        return len(self.store.list_key_ids(contact))


class HardResetRules(_Base):
    def test_a_overwrite_keeps_only_last_nonce(self):
        """(a) Three requests with the flag, different nonce_A: exactly one record — the last nonce_A;
        the previous nonce_A are burned."""
        for i, tag in enumerate((b"n1", b"n2", b"n3")):
            d = self.handle(hr_req(T0 + i * MIN, tag), T0 + i * MIN)
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.HARD_RESET_UNCONFIRMED))
        lst = self.node.list_pending_hard_reset(T0 + 3 * MIN)
        self.assertEqual(len(lst), 1)
        self.assertEqual((lst[0].ik_a, lst[0].nonce_a), (IK_A, _nonce(b"n3")))
        self.assertEqual([r[1] for r in self.pending()], [_nonce(b"n3")])
        self.assertTrue(self.node.nonce_seen(IK_A, _nonce(b"n1")))
        self.assertTrue(self.node.nonce_seen(IK_A, _nonce(b"n2")))
        self.assertFalse(self.node.nonce_seen(IK_A, _nonce(b"n3")))

    def test_a5_same_nonce_repeat_is_same_pending(self):
        """(a5) A repeat of the same nonce_A while waiting: HARD_RESET_UNCONFIRMED, ver does not change,
        nonce_A is not in nonce_cache."""
        self.handle(hr_req(T0, b"n1"), T0)
        ver = self.pending()[0][2]
        d = self.handle(hr_req(T0, b"n1"), T0 + MIN)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.HARD_RESET_UNCONFIRMED))
        self.assertEqual(self.pending()[0][2], ver)
        self.assertEqual(len(self.pending()), 1)
        self.assertFalse(self.node.nonce_seen(IK_A, _nonce(b"n1")))
        self.assertEqual(self.table("nonce_cache"), [])

    def test_a6_no_auto_confirm(self):
        """(a6) Several requests with the flag: no new keys and no Issued, the cooldown is not started;
        the issue only after confirm_hard_reset."""
        for i in range(4):
            d = self.handle(hr_req(T0 + i, bytes([i])), T0 + i)
            self.assertIsNot(d.action, Action.ACCEPT)
            self.assertNotIsInstance(d.packet, pb.Issued)
        self.assertEqual(self.keys(), 0)
        self.assertEqual(self.table("bob_cooldown"), [])
        d = self.issuer.confirm_hard_reset(IK_A, _nonce(bytes([3])), T0 + MIN, self.is_known)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertIsInstance(d.packet, pb.Issued)
        self.assertEqual(self.keys(), wire.KEY_COUNT)

    def test_a_link_route_flag_issues_nothing(self):
        """link.route with the flag: a Decision without an issue (not Issued, not ACCEPT), there are no keys."""
        d = self.link.route(hr_req(T0, b"n1"), T0)
        self.assertIsNotNone(d)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.HARD_RESET_UNCONFIRMED))
        self.assertNotIsInstance(d.packet, pb.Issued)
        self.assertEqual(self.keys(), 0)
        self.assertEqual(len(self.pending()), 1)


class NoAutoRequests(_Base):
    def test_b2_data_envelope_creates_no_req_contact(self):
        """(b2) DATA_ENVELOPE with a wrong signature (from a known and an unknown IK) does
        not create a request: pending_requests is empty, the buffer of incoming REQ_CONTACT is empty."""
        self.known.add(IK_S)
        d = self.link.route(envelope(), T0)
        self.assertIsNotNone(d)
        self.assertIsNot(d.action, Action.ACCEPT)
        self.known.discard(IK_S)
        self.assertIsNone(self.link.route(envelope(), T0))
        self.assertEqual(self.table("pending_requests"), [])
        self.assertEqual(len(self.link.pending), 0)

    def test_b1_req_contact_only_by_manual_open_request(self):
        """(b1) After the receipt of any packets pending_requests is empty; a request appears only
        after an explicit open_request."""
        self.link.route(hr_req(T0, b"n1"), T0)
        self.link.route(req_bundle(T0, _nonce(b"p")), T0 + 1)
        self.link.route(req_contact(T0, _nonce(b"c"), SEED_S, IK_S), T0 + 2)
        self.link.route(envelope(), T0 + 3)
        self.link.route(b"", T0 + 4)
        self.assertEqual(self.table("pending_requests"), [])
        self.node.open_request(pa.KIND_REQ_CONTACT, _nonce(b"manual"), None, T0 + 5)
        self.assertEqual(len(self.table("pending_requests")), 1)


class DiscrepancyTests(_Base):
    """Records the current behaviour; the discrepancy with the specification 12.6 (scenario B, step 4) —
    see the report 108."""

    def test_b3_res_contact_from_known_ik_held_for_confirm(self):
        """(b3,) RES_CONTACT from an already known IK_B for an open REQ_CONTACT request:
        DROP/RES_CONTACT_UNCONFIRMED without a packet, the packet (3731 bytes) lies in pending_hard_reset,
        no keys are issued; the acceptance — only confirm_res_contact (see test_b2_114)."""
        alice_store = storage.KeyStore.create(
            os.path.join(self._tmp.name, "alice.sqlite"), os.urandom(24).hex())
        self.addCleanup(lambda: alice_store.close())
        alice = pa.ProtocolA(alice_store, IK_A)
        alice_store.put_prekey(IK_B, bytes(4), bytes(range(32)))      # IK_B is already a contact
        self.assertTrue(alice_store.has_contact(IK_B))
        keys_before = len(alice_store.list_key_ids(IK_B))
        alice.open_request(pa.KIND_REQ_CONTACT, _nonce(b"rc"), IK_B, T0)
        d = alice.check_res_contact(res_contact(_nonce(b"rc")), T0 + MIN)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.RES_CONTACT_UNCONFIRMED))
        self.assertIsNone(d.packet)
        rows = alice_store.protocol_a_db().execute(
            "SELECT ik_a, length(request) FROM pending_hard_reset").fetchall()
        self.assertEqual([(bytes(r[0]), r[1]) for r in rows], [(IK_B, 3731)])
        self.assertEqual(len(alice_store.list_key_ids(IK_B)), keys_before)

    def test_a7_flag_during_cooldown_overwrites_pending(self):
        """(a7) The flag with an active cooldown and an
        existing waiting state: the waiting state is OVERWRITTEN by a new nonce_A (the cooldown blocks only
        the issue of a bundle), the reply is not ERR_RATE_LIMITED, the previous nonce_A is burned."""
        self.handle(hr_req(T0, b"n1"), T0)
        self.store.protocol_a_db().execute(
            "INSERT INTO bob_cooldown (ik_a, started_at_ms) VALUES (?, ?)", (IK_A, T0))
        d = self.handle(hr_req(T0 + MIN, b"n2"), T0 + MIN)
        self.assertIsNot(d.action, Action.REPLY_RATE_LIMITED)
        self.assertIsNot(d.reason, Reason.RATE_LIMITED)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.HARD_RESET_UNCONFIRMED))
        lst = self.node.list_pending_hard_reset(T0 + MIN)
        self.assertEqual(len(lst), 1)
        self.assertEqual((lst[0].ik_a, lst[0].nonce_a), (IK_A, _nonce(b"n2")))
        self.assertEqual([r[1] for r in self.pending()], [_nonce(b"n2")])
        self.assertTrue(self.node.nonce_seen(IK_A, _nonce(b"n1")))
        self.assertFalse(self.node.nonce_seen(IK_A, _nonce(b"n2")))
        self.assertEqual(self.keys(), 0)


class CheckLimitTests(unittest.TestCase):
    """CHECK and the check of the length of request in pending_hard_reset: 171 or 3731 bytes.
    The databases are FRESH (CHECK applies only to the new databases)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = storage.KeyStore.create(
            os.path.join(self._tmp.name, "chk.sqlite"), os.urandom(24).hex())
        self.addCleanup(lambda: self.store.close())

    def test_request_3731_stored_100_rejected(self):
        big = bytes(range(256)) * 15
        big = big[:3731]
        self.assertEqual(len(big), 3731)
        self.store.pending_hard_reset_put(IK_A, _nonce(b"big"), T0, T0, T0 + 1000, big)
        row = self.store.pending_hard_reset_get(IK_A)
        self.assertIsNotNone(row)
        self.assertEqual(row[5], big)
        self.assertEqual(len(row[5]), 3731)
        # 100 bytes: the API rejects with ValueError before the write; the previous row is not touched.
        with self.assertRaises(ValueError):
            self.store.pending_hard_reset_put(IK_B, _nonce(b"s"), T0, T0, T0 + 1000, bytes(100))
        self.assertIsNone(self.store.pending_hard_reset_get(IK_B))
        self.assertEqual(self.store.pending_hard_reset_get(IK_A)[5], big)

    def test_old_req_bundle_length_139_rejected(self):
        """M1: REQ_BUNDLE is 171 bytes; the former 139-byte layout is rejected by the API and by CHECK."""
        self.assertEqual(storage.PHR_REQUEST_LEN, wire.REQ_BUNDLE_LEN)
        self.store.pending_hard_reset_put(IK_A, _nonce(b"new"), T0, T0, T0 + 1000,
                                          bytes(wire.REQ_BUNDLE_LEN))
        with self.assertRaises(ValueError):
            self.store.pending_hard_reset_put(IK_B, _nonce(b"old"), T0, T0, T0 + 1000, bytes(139))
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.protocol_a_db().execute(
                "INSERT INTO pending_hard_reset (ik_a, nonce_a, created_at_ms, received_at_ms,"
                " expires_at_ms, request, ver, row_mac) VALUES (?, ?, 0, 0, 1, ?, 1, ?)",
                (IK_B, _nonce(b"old"), bytes(139), bytes(32)))

    def test_request_100_rejected_by_table_check(self):
        """Bypassing the API (a direct INSERT) the CHECK of the table rejects the length 100."""
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.protocol_a_db().execute(
                "INSERT INTO pending_hard_reset (ik_a, nonce_a, created_at_ms, received_at_ms,"
                " expires_at_ms, request, ver, row_mac) VALUES (?, ?, 0, 0, 1, ?, 1, ?)",
                (IK_A, _nonce(b"x"), bytes(100), bytes(32)))


if __name__ == "__main__":
    unittest.main()
