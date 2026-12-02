import test_fastsync  # noqa: F401  test hook synchronous (see test_fastsync.py)

"""A second message in the same session (IS_EPOCH_INIT = 0).

Two real nodes (create_node, cards, card_import), without network and Tor: FakeTor/FakeSocks from test_b2_n2, and Alice's
substituted sender (CoreState.sender_factory) hands packets to Bob's production route (core_entry._make_route ->
Link.route -> receive_envelope). The protocol code is not changed.

The IS_EPOCH_INIT flag is read directly from the packet (wire.parse_envelope(packet).flags & wire.FLAG_EPOCH_INIT).
Texts, passwords, names, IKs and onions do not get into the log or the responses; markers are checked. Temporary files
are tempfile.mkdtemp outside the repository, removed.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -B -m unittest test_second_message_session -v
"""

import json
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

import card
import core_entry
import core_ipc
import local_ipc
import wire
import test_b2_n2 as n2
from test_messages_list import capture_log

WINDOW = core_ipc.Peer(role=local_ipc.ROLE_WINDOW)
T = 1_800_000_000_000
M1 = "SECRET-MARK-139-ONE privet"
M2 = "SECRET-MARK-139-TWO vtoroe"
PW_A = "t139-pass-alice-MARK139PW"
PW_B = "t139-pass-bob-MARK139PW"
NAME_A = "NameAlice139"
NAME_B = "NameBob139"
MARKERS = ("SECRET-MARK-139", "MARK139PW", NAME_A, NAME_B)


class Node:
    """One node: a CoreState with a substituted Tor, its own storage path, the core commands."""

    def __init__(self, test, name, password):
        self.test = test
        self.password = password
        self.path = os.path.join(test.dir, name + ".db")
        self.state = core_entry.CoreState()
        self.state.tor_factory = lambda seed: n2.FakeTor(seed)
        self.state.clock = lambda: test.t
        self.state.socks_factory = lambda: n2.FakeSocks()
        test.addCleanup(self.state.close_all)
        self.h = core_entry.handlers(self.state)

    def env(self):
        return mock.patch.dict(os.environ, {"MYRTANA_STORE_PATH": self.path})

    def call(self, cmd, window=True, **kw):
        with self.env():
            return self.h[cmd](WINDOW, **kw) if window else self.h[cmd](**kw)

    def run(self, fn, *args):
        return self.state.node.run(fn, *args)


class RoutingSender:
    """Alice's substituted sender: packet -> Bob's route; a record (onion, packet, response)."""

    def __init__(self, test):
        self.test = test

    def send(self, onion, packet):
        packet = bytes(packet)
        reply = self.test.route_bob(packet)
        self.test.sent.append((onion, packet, reply))
        return reply


class SecondMessage(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="myrt-t139-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.assertFalse(os.path.normcase(self.dir).startswith(
            os.path.normcase(core_entry._REPO_ROOT)))
        self.t = T
        self.sent = []
        cm = capture_log()
        self.log = cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)

        self.a = Node(self, "alice", PW_A)
        self.b = Node(self, "bob", PW_B)
        self.a.state.sender_factory = lambda st: RoutingSender(self)
        self.responses = []

        # 1. nodes created and opened
        for node in (self.a, self.b):
            r = node.call("create_node", window=False, password=node.password)
            self.assertEqual(set(r), {"mnemonic", "warning"})
            self.assertTrue(node.state.node_open())
            self.assertIsNotNone(node.state.listener)
        self.route_bob = core_entry._make_route(self.b.state, self.b.state.link)

        # cards exchanged
        self.card_a = self.a.call("own_card")["card"]
        self.card_b = self.b.call("own_card")["card"]
        onion_a_pub, self.ik_a = card.decode_card(self.card_a)
        onion_b_pub, self.ik_b = card.decode_card(self.card_b)
        self.ik_a, self.ik_b = bytes(self.ik_a), bytes(self.ik_b)
        self.onion_b = card.onion_address_from_pubkey(onion_b_pub)
        self.onion_a = card.onion_address_from_pubkey(onion_a_pub)
        for node, other_card, name in ((self.a, self.card_b, NAME_B),
                                       (self.b, self.card_a, NAME_A)):
            prep = node.call("card_import_prepare", card=other_card)
            self.assertEqual(set(prep), {"token", "safety_number"})
            r = node.call("card_import_confirm", token=prep["token"], display_name=name)
            self.assertEqual(r, {"added": True})

        # 2. first message: Alice has no keys of Bob's -> queue, tick: REQ/RES bundle, delivery
        r1 = self.a.call("send", window=False, contact=self.ik_b.hex(), text=M1)
        self.responses.append(r1)
        self.assertEqual(r1["status"], "QUEUED_NO_KEYS")
        core_entry._queue_tick(self.a.state)
        self.assertTrue(self._wait(lambda: self._queued_a() == 0 and self._types() ==
                                   [wire.T_REQ_BUNDLE, wire.T_DATA_ENVELOPE]))
        self.msg1 = bytes.fromhex(r1["msg_id"])

        # 3. second message in the same session
        r2 = self.a.call("send", window=False, contact=self.ik_b.hex(), text=M2)
        self.responses.append(r2)
        self.assertEqual(r2["status"], "SENT")
        self.msg2 = bytes.fromhex(r2["msg_id"])

    # ------------------------------------------------------------ helpers
    def _wait(self, cond, timeout=10.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if cond():
                return True
            time.sleep(0.02)
        return cond()

    def _types(self):
        return [p[1] for _o, p, _r in self.sent]

    def _queued_a(self):
        return self.a.call("delivery", contact=self.ik_b.hex())["queued"]

    def data_packets(self):
        return [(p, r) for _o, p, r in self.sent if p[1] == wire.T_DATA_ENVELOPE]

    def b_list(self):
        return self.b.call("messages_list", contact=self.ik_a.hex(), limit=100)["messages"]

    def b_text(self, msg_id):
        return self.b.call("message_get", contact=self.ik_a.hex(), msg_id=msg_id.hex())["text"]

    def b_epoch(self, epoch_id):
        return self.b.run(lambda s: s.epoch_get(self.ik_a, epoch_id))

    # ------------------------------------------------------------ checks
    def test_01_flags_init_then_not_init(self):
        self.assertEqual(self._types(), [wire.T_REQ_BUNDLE, wire.T_DATA_ENVELOPE,
                                         wire.T_DATA_ENVELOPE])      # 2nd packet: without REQ/RES
        self.assertTrue(all(o == self.onion_b for o, _p, _r in self.sent))
        (p1, _), (p2, _) = self.data_packets()
        e1, e2 = wire.parse_envelope(p1), wire.parse_envelope(p2)
        self.assertEqual(e1.ik_s, self.ik_a)
        self.assertEqual(e2.ik_s, self.ik_a)
        self.assertTrue(e1.flags & wire.FLAG_EPOCH_INIT)            # IS_EPOCH_INIT = 1
        self.assertEqual(e1.msg_index, 1)
        self.assertFalse(e2.flags & wire.FLAG_EPOCH_INIT)           # IS_EPOCH_INIT = 0
        self.assertIsNone(e2.key_id)
        self.assertIsNone(e2.hpke_encap)
        self.assertEqual(e2.epoch_id, e1.epoch_id)                  # the same epoch
        self.assertEqual(e2.msg_index, 2)
        self.assertEqual(e1.msg_id, self.msg1)
        self.assertEqual(e2.msg_id, self.msg2)
        self.assertNotEqual(e1.msg_id, e2.msg_id)

    def test_02_both_decrypted_and_stored_in(self):
        self.assertEqual(self.b_text(self.msg1), M1)
        self.assertEqual(self.b_text(self.msg2), M2)
        direct = self.b.run(lambda s: (bytes(s.messages_get(self.ik_a, self.msg1)),
                                       bytes(s.messages_get(self.ik_a, self.msg2))))
        self.assertEqual(direct, (M1.encode(), M2.encode()))
        rows = self.b_list()
        self.assertEqual({m["msg_id"] for m in rows}, {self.msg1.hex(), self.msg2.hex()})
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(m["direction"] == "IN" for m in rows))
        self.assertTrue(all(m["status"] == "RECEIVED" for m in rows))
        self.assertEqual(self.b.call("delivery", contact=self.ik_a.hex())["decrypted"], 2)
        self.assertEqual(self.b.state.delivery.decrypted(self.ik_a), 2)
        # Alice has both confirmed by ACK, the queue is empty
        d = self.a.call("delivery", contact=self.ik_b.hex())
        self.assertEqual((d["queued"], d["delivered"]), (0, 2))

    def test_03_duplicate_replay_changes_nothing(self):
        epoch_id = wire.parse_envelope(self.data_packets()[0][0]).epoch_id
        before = (self.b_list(), self.b.state.delivery.decrypted(self.ik_a),
                  bytes(self.b_epoch(epoch_id)[0]), self.b_epoch(epoch_id)[1])
        self.assertEqual(before[3], 2)
        for packet, first_ack in self.data_packets():
            env = wire.parse_envelope(packet)
            reply = self.route_bob(packet)                           # the raw envelope once more
            self.assertIsNotNone(reply)
            ack = wire.parse_ack_bundle(reply)
            self.assertEqual(ack.ack_kind, 0x01)                     # ACK DUPLICATE
            self.assertEqual(ack.msg_id, env.msg_id)
            self.assertEqual(wire.parse_ack_bundle(first_ack).ack_kind, 0x00)   # the first — NEW
        after = (self.b_list(), self.b.state.delivery.decrypted(self.ik_a),
                 bytes(self.b_epoch(epoch_id)[0]), self.b_epoch(epoch_id)[1])
        self.assertEqual(after, before)
        self.assertEqual(len(after[0]), 2)
        self.assertEqual(after[1], 2)
        self.assertEqual(self.b_text(self.msg1), M1)
        self.assertEqual(self.b_text(self.msg2), M2)

    def test_04_log_and_responses_have_no_secrets(self):
        self.test_03_duplicate_replay_changes_nothing()
        blob = []
        for rec in self.log.records:
            blob.append(rec.getMessage())
            blob.append(str(rec.msg))
            blob.append(str(rec.args))
            blob.append(rec.name)
            if rec.exc_info:
                blob.append(repr(rec.exc_info[1]))
        log_text = "\n".join(blob)
        secrets_ = list(MARKERS) + [M1, M2, self.ik_a.hex(), self.ik_b.hex(), self.onion_a,
                                    self.onion_b, self.msg1.hex(), self.msg2.hex()]
        for s in secrets_:
            self.assertNotIn(s, log_text)
        # command responses without texts and names (message_get is the only one returning text — not taken)
        replies = list(self.responses)
        replies.append(self.b.call("messages_list", contact=self.ik_a.hex(), limit=100))
        replies.append(self.b.call("delivery", contact=self.ik_a.hex()))
        replies.append(self.a.call("delivery", contact=self.ik_b.hex()))
        text = json.dumps(replies)
        for s in list(MARKERS) + [M1, M2, self.ik_a.hex(), self.onion_b]:
            self.assertNotIn(s, text)


if __name__ == "__main__":
    unittest.main()
