"""TOFU through a callback: card.pin_status, ProtocolA.check_res_contact(tofu_confirm), Link(confirm_tofu).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_tofu -v
Without the network and without tor.exe: the RES_CONTACT packets are passed by hand (as in test_b2_res_bob).
The row of the address book is spoiled by direct SQL without recomputing the row_mac.
"""

import hashlib
import logging
import os
import tempfile
import unittest

import test_fastsync  # noqa: F401  the test hook synchronous
import card
import derive
import ed25519_strict as ed
import link
import protocol_a as pa
import protocol_b1b as pb
import protocol_bob_contact as pbc
import safety_number
import storage
import wire
from protocol_a import Action, Reason

SEED_A = hashlib.sha256(b"myrtana-test-tofu-A").digest()
SEED_B = hashlib.sha256(b"myrtana-test-tofu-B").digest()
SEED_C = hashlib.sha256(b"myrtana-test-tofu-C").digest()
IK_A = ed.public_from_seed(SEED_A)
IK_B = ed.public_from_seed(SEED_B)
IK_C = ed.public_from_seed(SEED_C)
ONION_B = derive.onion_address(hashlib.sha256(b"myrtana-tofu-onion-B").digest())
T0 = 1_794_700_000_000
MIN = 60_000
BAD_NAME = "Damaged-name"


def _nonce(tag):
    return hashlib.sha256(b"tofu-nonce-" + tag).digest()


def req_contact(created_at, nonce, seed=SEED_A, ik=IK_A):
    sig = ed.sign(seed, wire.signed_req_contact(ik, created_at, nonce))
    return bytes([wire.VER, wire.T_REQ_CONTACT]) + ik + created_at.to_bytes(8, "big") + nonce + sig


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
        root = logging.getLogger()
        old = root.level
        root.setLevel(logging.DEBUG)
        root.addHandler(self.cap)
        self.addCleanup(root.setLevel, old)
        self.addCleanup(root.removeHandler, self.cap)

    def corrupt(self, ik, name=BAD_NAME):
        # the ciphertext of another name, row_mac is not recomputed
        blob = storage.contacts_field_encrypt(self.alice_store._ct_field_key, ik,
                                              storage.CT_FIELD_NAME, name)
        db = self.alice_store.protocol_a_db()
        db.execute("UPDATE contacts SET display_name = ? WHERE ik = ?", (blob, ik))
        db.commit()

    def issue(self, tag=b"1", t=T0, peer_ik=None):
        """Bob issues RES_CONTACT; Alice has an open REQ_CONTACT request. -> (nonce, packet)."""
        nonce = _nonce(tag)
        d = pbc.issue_res_contact(self.bob, self.bob_store, IK_B, SEED_B,
                                  req_contact(t, nonce), t)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.alice.open_request(pa.KIND_REQ_CONTACT, nonce, peer_ik, t)
        return nonce, d.packet.response


class PinStatusTests(_Base):
    def test_1_none(self):
        """There is no row for the address: PIN_NONE."""
        self.assertEqual(card.pin_status(self.alice_store, ONION_B, IK_B), card.PIN_NONE)

    def test_2_match(self):
        """The row is valid, the IK matches: PIN_MATCH."""
        self.alice_store.address_book_add(IK_B, ONION_B, "Bob", T0)
        self.assertEqual(card.pin_status(self.alice_store, ONION_B, IK_B), card.PIN_MATCH)

    def test_3_mismatch(self):
        """The row for the address exists, the IK is different: PIN_MISMATCH."""
        self.alice_store.address_book_add(IK_B, ONION_B, "Bob", T0)
        self.assertEqual(card.pin_status(self.alice_store, ONION_B, IK_C), card.PIN_MISMATCH)

    def test_4_corrupted_is_unknown_not_none(self):
        """A damaged row: PIN_UNKNOWN (a refusal), not PIN_NONE."""
        self.alice_store.address_book_add(IK_B, ONION_B, "Bob", T0)
        self.corrupt(IK_B)
        for ik in (IK_B, IK_C):
            with self.subTest(same_ik=ik == IK_B):
                st = card.pin_status(self.alice_store, ONION_B, ik)
                self.assertEqual(st, card.PIN_UNKNOWN)
                self.assertNotEqual(st, card.PIN_NONE)

    def test_5_log_event_without_values(self):
        """An event for the damaged row exists and does not contain the IK, the address, the name."""
        self.alice_store.address_book_add(IK_B, ONION_B, "Bob", T0)
        self.corrupt(IK_B)
        self.cap.messages.clear()
        card.pin_status(self.alice_store, ONION_B, IK_B)
        self.assertTrue(self.cap.messages)
        for m in self.cap.messages:
            low = m.lower()
            for secret in (IK_B.hex(), str(IK_B), ONION_B, ONION_B[:-6], BAD_NAME, "Bob",
                           IK_C.hex()):
                self.assertNotIn(secret.lower(), low)


class CheckResContactTofuTests(_Base):
    def test_6_none_refused_nonce_kept(self):
        """tofu_confirm=None, no record: DROP/TOFU_UNCONFIRMED, nonce is not burned, the repeat is the same."""
        nonce, pkt = self.issue()
        for t in (T0 + MIN, T0 + 2 * MIN):
            d = self.alice.check_res_contact(pkt, t)
            self.assertEqual((d.action, d.reason), (Action.DROP, Reason.TOFU_UNCONFIRMED))
            self.assertIsNotNone(self.alice.get_request(nonce))
        d = self.alice.check_res_contact(pkt, T0 + 3 * MIN, tofu_confirm=lambda ik: True)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))

    def test_7_true_accepts_and_gets_ik(self):
        """tofu_confirm -> True: accepted; the function was passed exactly IK_B; nonce is burned."""
        nonce, pkt = self.issue()
        seen = []

        def confirm(ik):
            seen.append(ik)
            return True

        d = self.alice.check_res_contact(pkt, T0 + MIN, tofu_confirm=confirm)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(d.packet.ik_b, IK_B)
        self.assertEqual(seen, [IK_B])
        self.assertIsNone(self.alice.get_request(nonce))

    def test_8_false_drops_nonce_kept(self):
        """tofu_confirm -> False: DROP, the request remains open."""
        nonce, pkt = self.issue()
        d = self.alice.check_res_contact(pkt, T0 + MIN, tofu_confirm=lambda ik: False)
        self.assertEqual(d.action, Action.DROP)
        self.assertIsNotNone(self.alice.get_request(nonce))

    def test_9_raising_confirm_drops(self):
        """tofu_confirm raises an exception: DROP, the exception does not go outward (by the contract)."""
        nonce, pkt = self.issue()

        def boom(ik):
            raise RuntimeError("confirmation window failure")

        d = self.alice.check_res_contact(pkt, T0 + MIN, tofu_confirm=boom)
        self.assertEqual(d.action, Action.DROP)
        self.assertIsNotNone(self.alice.get_request(nonce))

    def test_10_known_in_address_book_no_callback(self):
        """IK_B is in the address book with a valid row: accepted, tofu_confirm is not called."""
        self.alice_store.address_book_add(IK_B, ONION_B, "Bob", T0)
        nonce, pkt = self.issue()
        calls = []
        d = self.alice.check_res_contact(pkt, T0 + MIN,
                                         tofu_confirm=lambda ik: calls.append(ik) or False)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(len(calls), 0)

    def test_11_peer_ik_set_no_callback(self):
        """The request has peer_ik = IK_B recorded: no confirmation is needed, the function is not called."""
        nonce, pkt = self.issue(peer_ik=IK_B)
        calls = []
        d = self.alice.check_res_contact(pkt, T0 + MIN,
                                         tofu_confirm=lambda ik: calls.append(ik) or False)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(len(calls), 0)


class LinkTofuTests(_Base):
    def make_link(self, **kw):
        return link.Link(node=self.alice, store=self.alice_store,
                         bob=pb.BobIssuer(self.alice, self.alice_store, SEED_A), **kw)

    def test_12_link_passes_ik_and_safety_number(self):
        """confirm_tofu receives (ik, sn): ik == IK_B, sn — 60 digits in groups of 5 separated by spaces."""
        nonce, pkt = self.issue()
        got = []

        def confirm(ik, sn):
            got.append((ik, sn))
            return True

        lk = self.make_link(confirm_tofu=confirm, own_ik=IK_A)
        d = lk.route(pkt, T0 + MIN)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(len(got), 1)
        ik, sn = got[0]
        self.assertEqual(ik, IK_B)
        self.assertIsInstance(sn, str)
        self.assertRegex(sn, r"^\d{5}( \d{5}){11}$")
        self.assertEqual(len(sn.replace(" ", "")), 60)
        self.assertEqual(sn, safety_number.format_for_display(
            safety_number.safety_number_digits(IK_A, IK_B)))

    def test_13_link_without_confirm_refuses(self):
        """confirm_tofu=None: a refusal, the request is not burned."""
        nonce, pkt = self.issue()
        lk = self.make_link()
        d = lk.route(pkt, T0 + MIN)
        self.assertEqual(d.action, Action.DROP)
        self.assertIsNotNone(self.alice.get_request(nonce))


if __name__ == "__main__":
    unittest.main()
