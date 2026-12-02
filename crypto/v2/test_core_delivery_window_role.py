""", item 3: the delivery command only for a connection of the window role (core_entry).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_core_delivery_window_role -v
No network, no tor.exe, no real node and no storage on disk: the node and the storage are fake
objects from test_core_own_card_delivery, the seeds are fictitious. The refusal responses must not contain counter values.
"""

import json
import unittest
from unittest import mock

import core_entry
import core_ipc
import local_ipc
from test_core_own_card_delivery import CONTACT, CONTACT_HEX, WINDOW, _call, _state

# Recognizable counter values: if they get into a refusal response, it will be visible.
QUEUED, DELIVERED, DECRYPTED = 31, 47, 59


def _loaded_state():
    st = _state(waiting=QUEUED)
    for _ in range(DELIVERED):
        st.delivery.note_delivered(CONTACT)
    for _ in range(DECRYPTED):
        st.delivery.note_decrypted(CONTACT)
    return st


def _no_counters(test, rep):
    text = json.dumps(rep)
    for key in ("queued", "delivered", "decrypted"):
        test.assertNotIn(key, rep)
    for val in (QUEUED, DELIVERED, DECRYPTED):
        test.assertNotIn(str(val), text)


class DeliveryWindowOnlyTests(unittest.TestCase):
    def test_window_gets_three_counters(self):
        rep = _call(_loaded_state(), "delivery", WINDOW, contact=CONTACT_HEX)
        self.assertEqual(rep, {"ok": True, "queued": QUEUED, "delivered": DELIVERED,
                               "decrypted": DECRYPTED})

    def test_window_via_handler_directly(self):
        h = core_entry.handlers(_loaded_state())["delivery"]
        self.assertEqual(h(WINDOW, contact=CONTACT_HEX),
                         {"queued": QUEUED, "delivered": DELIVERED, "decrypted": DECRYPTED})

    def test_forbidden_for_non_window_peers(self):
        st = _loaded_state()
        peers = {
            "core": core_ipc.Peer(role="core"),
            "other role": core_ipc.Peer(role="somebody"),
            "empty role": core_ipc.Peer(role=""),
            "bare Peer": core_ipc.Peer(),
            "None": None,
        }
        for name, peer in peers.items():
            with self.subTest(peer=name):
                rep = _call(st, "delivery", peer, contact=CONTACT_HEX)
                self.assertEqual(rep, {"ok": False, "code": "FORBIDDEN_ROLE"})
                _no_counters(self, rep)

    def test_delivery_not_called_for_forbidden(self):
        st = _loaded_state()
        with mock.patch.object(core_entry, "_delivery") as fake:
            for peer in (core_ipc.Peer(role="core"), core_ipc.Peer(), None):
                rep = _call(st, "delivery", peer, contact=CONTACT_HEX)
                self.assertEqual(rep["code"], "FORBIDDEN_ROLE")
            fake.assert_not_called()

    def test_handler_without_peer_is_forbidden(self):
        h = core_entry.handlers(_loaded_state())["delivery"]
        with self.assertRaises(core_ipc.CoreError) as cm:
            h(contact=CONTACT_HEX)
        self.assertEqual(cm.exception.code, "FORBIDDEN_ROLE")

    def test_role_check_before_argument_checks(self):
        st = _loaded_state()
        bad_requests = (
            {"contact": "nothex"}, {"contact": ""}, {"contact": 5}, {"contact": None},
            {"contact": CONTACT_HEX[:-2]}, {},
        )
        for peer in (core_ipc.Peer(role="core"), core_ipc.Peer(), None):
            for args in bad_requests:
                with self.subTest(peer=repr(peer), args=sorted(args)):
                    rep = _call(st, "delivery", peer, **args)
                    self.assertEqual(rep, {"ok": False, "code": "FORBIDDEN_ROLE"})
                    _no_counters(self, rep)

    def test_forbidden_even_when_node_closed(self):
        st = _state(is_open=False, waiting=QUEUED)
        rep = _call(st, "delivery", core_ipc.Peer(role="core"), contact=CONTACT_HEX)
        self.assertEqual(rep, {"ok": False, "code": "FORBIDDEN_ROLE"})

    def test_window_bad_contact_is_bad_arg(self):
        st = _loaded_state()
        for bad in ("nothex", "", 5, None, CONTACT_HEX[:-2]):
            with self.subTest(bad=repr(bad)):
                rep = _call(st, "delivery", WINDOW, contact=bad)
                self.assertEqual(rep, {"ok": False, "code": "BAD_ARG"})
        rep = _call(st, "delivery", WINDOW)                # contact not passed
        self.assertEqual(rep, {"ok": False, "code": "BAD_ARG"})

    def test_window_node_closed(self):
        st = _state(is_open=False)
        rep = _call(st, "delivery", WINDOW, contact=CONTACT_HEX)
        self.assertEqual(rep, {"ok": False, "code": "NODE_NOT_OPEN"})

    def test_peer_key_in_request_is_bad_arg(self):
        st = _loaded_state()
        # window: the "peer" key in the request — BAD_ARG; not the window: the role is checked first — FORBIDDEN_ROLE
        for who, code in ((WINDOW, "BAD_ARG"), (core_ipc.Peer(role="core"), "FORBIDDEN_ROLE"),
                          (None, "FORBIDDEN_ROLE")):
            with self.subTest(peer=repr(who)):
                rep = _call(st, "delivery", who, contact=CONTACT_HEX,
                            peer={"role": local_ipc.ROLE_WINDOW})
                self.assertEqual(rep, {"ok": False, "code": code})
                _no_counters(self, rep)

    def test_non_string_role_is_forbidden(self):
        st = _loaded_state()
        for role in (1, b"window", ["window"]):
            with self.subTest(role=repr(role)):
                rep = _call(st, "delivery", core_ipc.Peer(role=role), contact=CONTACT_HEX)
                self.assertEqual(rep, {"ok": False, "code": "FORBIDDEN_ROLE"})

    def test_wrapped_marks_core_wants_peer(self):
        h = core_entry.handlers(_state())
        self.assertIs(h["delivery"].core_wants_peer, True)
        self.assertIs(h["own_card"].core_wants_peer, True)


class OtherCommandsNoCountersTests(unittest.TestCase):
    def test_queue_reply_has_no_delivery_counters(self):
        st = _loaded_state()
        for peer in (WINDOW, core_ipc.Peer(role="core"), core_ipc.Peer(), None):
            with self.subTest(peer=repr(peer)):
                rep = _call(st, "queue", peer, contact=CONTACT_HEX)
                self.assertIs(rep["ok"], True)
                self.assertEqual(set(rep), {"ok", "counts"})
                for key in ("delivered", "decrypted", "queued"):
                    self.assertNotIn(key, rep)
                    self.assertNotIn(key, rep["counts"])
                text = json.dumps(rep)
                self.assertNotIn(str(DELIVERED), text)
                self.assertNotIn(str(DECRYPTED), text)

    def test_queue_not_window_only(self):
        self.assertFalse(getattr(core_entry.handlers(_state())["queue"],
                                 "core_wants_peer", False))

    def test_non_window_replies_of_other_commands_have_no_counters(self):
        st = _loaded_state()
        for cmd, args in (("ping", {}), ("queue_state", {}),
                          ("own_card", {}), ("tofu_pending", {})):
            with self.subTest(cmd=cmd):
                rep = _call(st, cmd, core_ipc.Peer(role="core"), **args)
                for key in ("delivered", "decrypted", "queued"):
                    self.assertNotIn(key, rep)
                text = json.dumps(rep)
                self.assertNotIn(str(DELIVERED), text)
                self.assertNotIn(str(DECRYPTED), text)


if __name__ == "__main__":
    unittest.main()
