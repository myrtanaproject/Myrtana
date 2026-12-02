"""Contact card import: the commands card_import_prepare / card_import_confirm (core_entry.py).

The node is opened through open_node with a fake Tor (as in test_b2_n1), seeds are set, there is no real
Tor and no network. Run from crypto/v2: python -m unittest test_b2_card_import -v
"""

import logging
import os
import shutil
import tempfile
import unittest
from unittest import mock

import test_fastsync  # noqa: F401  test hook synchronous
import card
import core_entry
import core_ipc
import derive
import local_ipc
import storage

PASSWORD = "test-node-password-12"
SALT = bytes(range(16))
SEEDS = (bytes(range(32)), bytes(range(32, 64)))
M1 = ("abandon abandon abandon abandon abandon abandon abandon abandon "
      "abandon abandon abandon about")
M2 = ("legal winner thank year wave sausage worth useful "
      "legal winner thank yellow")
K1 = derive.derive_from_master_seed(derive.mnemonic_to_master_seed(M1))
K2 = derive.derive_from_master_seed(derive.mnemonic_to_master_seed(M2))
ONION1 = card.onion_address_from_pubkey(K1.onion_public)
CARD1 = card.encode_card(K1.onion_public, K1.ik_public)
# the same onion, another IK
CARD1_OTHER_IK = card.encode_card(K1.onion_public, K2.ik_public)
CARD2 = card.encode_card(K2.onion_public, K2.ik_public)

WINDOW = core_ipc.Peer(role=local_ipc.ROLE_WINDOW, peer_sid=None)
OTHER = core_ipc.Peer(role=local_ipc.ROLE_CHANNEL, peer_sid=None)


class FakeTor:
    def __init__(self, onion_seed):
        self.onion_seed = onion_seed

    def start(self):
        pass

    def stop(self):
        pass

    def publish(self, ports=None):
        return "fakeservice"


class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.texts = []

    def emit(self, record):
        try:
            self.texts.append(record.getMessage())
        except Exception:
            self.texts.append(str(record.msg) + " " + str(record.args))


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="myrt-cardimp-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "store.db")
        self.state = core_entry.CoreState()
        self.state.tor_factory = lambda seed: FakeTor(bytes(seed))
        self.addCleanup(self.state.close_all)
        self.h = core_entry.handlers(self.state)

    def env(self):
        return mock.patch.dict(os.environ, {"MYRTANA_STORE_PATH": self.path})

    def open_ok(self):
        storage.KeyStore.create(self.path, PASSWORD, salt=SALT, node_seeds=SEEDS).close()
        with self.env():
            self.assertEqual(self.h["open_node"](password=PASSWORD), {})

    def prepare(self, text, peer=WINDOW):
        return self.h["card_import_prepare"](peer, card=text)

    def confirm(self, token, name, peer=WINDOW):
        return self.h["card_import_confirm"](peer, token=token, display_name=name)

    def code(self, cmd, peer=WINDOW, **kw):
        with self.assertRaises(core_ipc.CoreError) as cm:
            self.h[cmd](peer, **kw)
        return cm.exception.code

    def book(self):
        return self.state.node.run(lambda s: s.address_book_list())

    def add_contact(self, onion, ik, name="Old"):
        self.state.node.run(lambda s: s.address_book_add(ik, onion, name, 1))

    def import_ok(self, text, name="Anna"):
        t = self.prepare(text)["token"]
        self.assertEqual(self.confirm(t, name), {"added": True})


class ImportTests(Base):
    def setUp(self):
        super().setUp()
        self.open_ok()

    def test_01_success(self):
        r = self.prepare(CARD1)
        self.assertEqual(set(r), {"token", "safety_number"})
        self.assertIsInstance(r["token"], str)
        self.assertIsInstance(r["safety_number"], str)
        self.assertTrue(r["safety_number"])
        self.assertEqual(self.book(), [])            # prepare writes nothing
        self.assertEqual(self.confirm(r["token"], "Anna"), {"added": True})
        self.assertTrue(self.state.node.run(lambda s: s.address_book_has(K1.ik_public)))
        got = self.state.node.run(lambda s: s.address_book_get_by_onion(ONION1))
        self.assertEqual(bytes(got[0]), K1.ik_public)
        self.assertEqual(got[1], "Anna")

    def test_02_empty_name_uses_onion(self):
        t = self.prepare(CARD1)["token"]
        self.assertEqual(self.confirm(t, ""), {"added": True})
        got = self.state.node.run(lambda s: s.address_book_get(K1.ik_public))
        self.assertEqual(got[0], ONION1)
        self.assertEqual(got[1], ONION1)

    def test_03_same_key_exists(self):
        self.import_ok(CARD1)
        before = self.book()
        self.assertEqual(self.code("card_import_prepare", card=CARD1), "CONTACT_EXISTS")
        self.assertEqual(self.book(), before)
        self.assertEqual(len(before), 1)

    def test_04_pin_mismatch(self):
        self.add_contact(ONION1, K1.ik_public)
        before = self.book()
        self.assertEqual(self.code("card_import_prepare", card=CARD1_OTHER_IK), "PIN_MISMATCH")
        self.assertEqual(self.book(), before)

    def test_05_no_confirm_no_write(self):
        self.prepare(CARD1)
        self.assertEqual(self.book(), [])
        self.assertFalse(self.state.node.run(lambda s: s.address_book_has(K1.ik_public)))
        # closing the node resets unfinished imports
        self.assertEqual(len(self.state.card_imports._items), 1)
        self.state.card_imports.clear()
        self.assertEqual(self.book(), [])

    def test_06_bad_token_and_reuse(self):
        t = self.prepare(CARD1)["token"]
        self.assertEqual(self.code("card_import_confirm", token="0" * 32, display_name="A"),
                         "BAD_ARG")
        self.assertEqual(self.code("card_import_confirm", token=123, display_name="A"),
                         "BAD_ARG")
        self.assertEqual(self.book(), [])
        self.assertEqual(self.confirm(t, "Anna"), {"added": True})
        self.assertEqual(self.code("card_import_confirm", token=t, display_name="Anna"),
                         "BAD_ARG")
        self.assertEqual(len(self.book()), 1)

    def test_07_bad_card(self):
        junk = "myrtana:CORRUPTED-CARD-SECRET"
        for bad in (junk, "", CARD1[:-3], CARD1[:-1] + ("A" if CARD1[-1] != "A" else "B"),
                    123, None):
            with self.assertRaises(core_ipc.CoreError) as cm:
                self.prepare(bad)
            self.assertEqual(cm.exception.code, "BAD_ARG")
            self.assertNotIn("SECRET", str(cm.exception))
            if isinstance(bad, str) and len(bad) > 8:
                self.assertNotIn(bad, str(cm.exception))
        self.assertEqual(self.book(), [])

    def test_08_limit(self):
        for _ in range(core_entry.CARD_IMPORT_MAX):
            self.prepare(CARD1)
        self.assertEqual(core_entry.CARD_IMPORT_MAX, 8)
        self.assertEqual(self.code("card_import_prepare", card=CARD1), "QUEUE_FULL")

    def test_11_name_not_string(self):
        t = self.prepare(CARD1)["token"]
        for bad in (123, None, b"x", ["a"]):
            t = self.prepare(CARD1)["token"] if t is None else t
            self.assertEqual(self.code("card_import_confirm", token=t, display_name=bad),
                             "BAD_ARG")
            t = None                       # the token is spent in any outcome
        self.assertEqual(self.book(), [])

    def test_12_no_secrets_in_errors_and_log(self):
        h = _ListHandler()
        root = logging.getLogger()
        root.addHandler(h)
        old = root.level
        root.setLevel(logging.DEBUG)
        self.addCleanup(root.removeHandler, h)
        self.addCleanup(root.setLevel, old)
        r = self.prepare(CARD1)
        tok = r["token"]
        self.confirm(tok, "Anna")
        errs = []
        for cmd, kw in (("card_import_prepare", {"card": CARD1}),                # EXISTS
                        ("card_import_confirm", {"token": tok, "display_name": "x"}),
                        ("card_import_prepare", {"card": "myrtana:" + "A" * 20})):
            with self.assertRaises(core_ipc.CoreError) as cm:
                self.h[cmd](WINDOW, **kw)
            errs.append(str(cm.exception))
        secrets = [CARD1, CARD1.split(":", 1)[1], ONION1, ONION1.split(".")[0],
                   K1.ik_public.hex(), tok, r["safety_number"], "Anna"]
        for text in errs + h.texts:
            for s in secrets:
                self.assertNotIn(s, text)
        # PIN_MISMATCH: the same onion and another IK
        with self.assertRaises(core_ipc.CoreError) as cm:
            self.prepare(CARD1_OTHER_IK)
        for s in (CARD1_OTHER_IK, ONION1, K2.ik_public.hex(), K1.ik_public.hex()):
            self.assertNotIn(s, str(cm.exception))
        for text in h.texts:
            for s in (CARD1_OTHER_IK, K2.ik_public.hex()):
                self.assertNotIn(s, text)


class ClosedAndRoleTests(Base):
    def test_09_node_closed(self):
        self.assertEqual(self.code("card_import_prepare", card=CARD1), "NODE_NOT_OPEN")
        self.assertEqual(self.code("card_import_confirm", token="0" * 32, display_name="A"),
                         "NODE_NOT_OPEN")

    def test_09b_confirm_after_close_keeps_nothing(self):
        self.open_ok()
        t = self.prepare(CARD1)["token"]
        with self.env():
            self.h["close_node"]()
        self.assertEqual(self.code("card_import_confirm", token=t, display_name="A"),
                         "NODE_NOT_OPEN")

    def test_10_forbidden_role(self):
        self.open_ok()
        for peer in (None, OTHER):
            self.assertEqual(self.code("card_import_prepare", peer=peer, card=CARD1),
                             "FORBIDDEN_ROLE")
            self.assertEqual(self.code("card_import_confirm", peer=peer, token="0" * 32,
                                       display_name="A"), "FORBIDDEN_ROLE")
        self.assertEqual(len(self.state.card_imports._items), 0)
        self.assertEqual(self.book(), [])


if __name__ == "__main__":
    unittest.main()
