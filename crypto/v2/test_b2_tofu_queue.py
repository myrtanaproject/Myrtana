"""Package D, step B2: the asynchronous TOFU confirmation queue (TofuQueue in core_entry.py).

Without Tor and without the window, no waiting in threads. Time is set through clock (a list cell), the term is 7 days.
PACKETS ARE SUBSTITUTED: the nonce_A from the packet is taken by core_entry._res_contact_nonce (a wrapper over
wire.parse_res_contact); in the tests it is replaced by parsing fake packets b"P" + 16 bytes of nonce
(the real RES_CONTACT factory is heavy: Alice, Bob, the storages). Only
test_11b checks the real parsing (garbage -> False); real packets are in test_b2_tofu / test_b2_res_bob.
Run from crypto/v2:  .venv/Scripts/python.exe -m unittest test_b2_tofu_queue -v
"""

import re
import unittest
from unittest import mock

import core_entry
import core_ipc
import local_ipc
import protocol_a

REAL_NONCE = core_entry._res_contact_nonce

IK = bytes(range(32))
IK2 = bytes(range(1, 33))
SN = "12345 67890 11111 22222"
TTL = core_entry.TOFU_PENDING_TTL_MS


def pkt(n):
    """Fake packet: b"P" + 16 bytes of nonce (n is an integer)."""
    return b"P" + n.to_bytes(16, "big")


def fake_nonce(packet):
    if packet is None:
        return None
    packet = bytes(packet)
    return packet[1:] if packet[:1] == b"P" and len(packet) == 17 else None


def code_of(fn, *a, **kw):
    try:
        fn(*a, **kw)
    except core_ipc.CoreError as e:
        return e.code
    return None


WINDOW = core_ipc.Peer(role=local_ipc.ROLE_WINDOW, peer_sid=None)
OTHER = core_ipc.Peer(role=local_ipc.ROLE_CHANNEL, peer_sid=None)


class Base(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(core_entry, "_res_contact_nonce", fake_nonce)
        p.start()
        self.addCleanup(p.stop)
        self.now = [1_000_000]
        self.expired = []
        self.q = core_entry.TofuQueue(clock=lambda: self.now[0], on_expire=self.expired.append)


class AnswerTests(Base):
    def test_01_request_and_pending(self):
        self.assertIs(self.q.request(IK, SN, pkt(1)), True)
        r = self.q.pending()["request"]
        self.assertEqual(set(r), {"id", "safety_number", "fingerprint"})
        self.assertEqual(r["safety_number"], SN)
        self.assertEqual(r["fingerprint"], IK[:4].hex())
        self.assertIsInstance(r["id"], str)

    def test_02_reject(self):
        self.q.request(IK, SN, pkt(1))
        r = self.q.pending()["request"]
        self.assertEqual(self.q.answer(r["id"], False), {})
        self.assertEqual(self.q.pending(), {"request": None})
        self.assertEqual(self.expired, [])

    def test_03_timeout(self):
        self.q.request(IK, SN, pkt(1))
        self.now[0] += TTL - 1
        self.assertIsNotNone(self.q.pending()["request"])
        self.assertEqual(self.expired, [])
        self.now[0] += 1
        self.assertEqual(self.q.pending(), {"request": None})
        self.assertEqual(self.expired, [pkt(1)])
        self.assertEqual(self.q.pending(), {"request": None})
        self.assertEqual(self.expired, [pkt(1)])     # once

    def test_04_late_answer_after_timeout(self):
        self.q.request(IK, SN, pkt(1))
        r = self.q.pending()["request"]
        self.now[0] += TTL
        self.assertEqual(code_of(self.q.answer, r["id"], True), "BAD_ARG")
        self.assertEqual(self.expired, [pkt(1)])
        self.assertEqual(self.q.pending(), {"request": None})

    def test_05_unknown_id(self):
        self.assertEqual(code_of(self.q.answer, "deadbeef" * 4, True), "BAD_ARG")
        self.q.request(IK, SN, pkt(1))
        self.assertEqual(code_of(self.q.answer, "zz-random", True), "BAD_ARG")
        self.assertEqual(code_of(self.q.answer, 123, True), "BAD_ARG")
        self.assertEqual(code_of(self.q.answer, None, True), "BAD_ARG")
        self.assertIsNotNone(self.q.pending()["request"])

    def test_06_accept_not_bool(self):
        self.q.request(IK, SN, pkt(1))
        r = self.q.pending()["request"]
        for bad in (1, "yes", None, 0, "true"):
            self.assertEqual(code_of(self.q.answer, r["id"], bad), "BAD_ARG", bad)
        self.assertEqual(self.q.pending()["request"]["id"], r["id"])
        self.assertEqual(self.q.answer(r["id"], True), {})
        self.assertEqual(self.q.pending(), {"request": None})

    def test_double_answer(self):
        self.q.request(IK, SN, pkt(1))
        r = self.q.pending()["request"]
        self.q.answer(r["id"], True)
        self.assertEqual(code_of(self.q.answer, r["id"], False), "BAD_ARG")

    def test_take_returns_ik_and_packet(self):
        self.q.request(IK, SN, pkt(1))
        r = self.q.pending()["request"]
        self.assertEqual(self.q.take(r["id"]), (IK, pkt(1)))
        self.assertEqual(code_of(self.q.take, r["id"]), "BAD_ARG")


class QueueTests(Base):
    def test_07_capacity_8(self):
        self.assertEqual(core_entry.TOFU_QUEUE_MAX, 8)
        for i in range(8):
            self.assertIs(self.q.request(IK, SN, pkt(i)), True)
        self.assertEqual(len(self.q._items), 8)
        self.assertIs(self.q.request(IK, SN, pkt(100)), False)
        self.assertEqual(len(self.q._items), 8)
        first = self.q.pending()["request"]
        self.q.answer(first["id"], False)
        self.assertIs(self.q.request(IK, SN, pkt(100)), True)
        self.assertEqual(len(self.q._items), 8)

    def test_08_fifo(self):
        self.q.request(IK, "first", pkt(1))
        self.q.request(IK2, "second", pkt(2))
        p1 = self.q.pending()["request"]
        self.assertEqual(p1["safety_number"], "first")
        self.q.answer(p1["id"], True)
        p2 = self.q.pending()["request"]
        self.assertEqual(p2["safety_number"], "second")
        self.assertEqual(p2["fingerprint"], IK2[:4].hex())
        self.assertNotEqual(p1["id"], p2["id"])
        self.q.answer(p2["id"], False)
        self.assertEqual(self.q.pending(), {"request": None})

    def test_09_cancel_all(self):
        for i in range(3):
            self.q.request(IK, SN, pkt(i))
        self.q.cancel_all()
        self.assertEqual(self.q.pending(), {"request": None})
        self.assertEqual(self.expired, [])        # on_expire is not called

    def test_10_dup_same_nonce(self):
        self.assertIs(self.q.request(IK, SN, pkt(1)), True)
        first = self.q.pending()["request"]
        self.assertIs(self.q.request(IK, SN, pkt(1)), True)
        self.assertEqual(len(self.q._items), 1)
        self.assertEqual(self.q.pending()["request"], first)

    def test_10b_dup_same_nonce_other_ik(self):
        self.assertIs(self.q.request(IK, SN, pkt(1)), True)
        self.assertIs(self.q.request(IK2, "other", pkt(1)), True)
        self.assertEqual(len(self.q._items), 1)
        self.assertEqual(self.q.pending()["request"]["fingerprint"], IK[:4].hex())

    def test_10c_same_ik_other_nonce_is_new(self):
        self.q.request(IK, SN, pkt(1))
        self.q.request(IK, SN, pkt(2))
        self.assertEqual(len(self.q._items), 2)

    def test_10d_dup_when_full_is_true(self):
        for i in range(8):
            self.q.request(IK, SN, pkt(i))
        self.assertIs(self.q.request(IK, SN, pkt(3)), True)
        self.assertEqual(len(self.q._items), 8)

    def test_11_bad_args(self):
        for sn in (123, None, b"bytes", ["x"]):
            self.assertIs(self.q.request(IK, sn, pkt(1)), False)
        self.assertIs(self.q.request(None, SN, pkt(1)), False)
        self.assertIs(self.q.request(object(), SN, pkt(1)), False)
        self.assertIs(self.q.request(IK[:31], SN, pkt(1)), False)
        self.assertIs(self.q.request(IK, SN), False)              # packet=None
        self.assertIs(self.q.request(IK, SN, b"garbage"), False)  # nonce not parsed
        self.assertEqual(self.q.pending(), {"request": None})

    def test_11b_real_parser_rejects_garbage(self):
        with mock.patch.object(core_entry, "_res_contact_nonce", REAL_NONCE):
            self.assertIsNone(REAL_NONCE(b"garbage"))
            self.assertIsNone(REAL_NONCE(None))
            self.assertIs(self.q.request(IK, SN, b"garbage"), False)
        self.assertEqual(self.q.pending(), {"request": None})

    def test_12_no_full_ik(self):
        self.q.request(IK, SN, pkt(1))
        r = self.q.pending()["request"]
        self.assertEqual(len(r["fingerprint"]), 8)
        text = repr(self.q.pending()) + repr(self.q) + str(self.q)
        self.assertIsNone(re.search(r"[0-9a-fA-F]{64}", text))
        self.assertNotIn(IK.hex(), text)

    def test_13_expire_each_and_order(self):
        self.q.request(IK, SN, pkt(1))
        self.now[0] += 10
        self.q.request(IK, SN, pkt(2))
        self.now[0] += TTL - 10
        r = self.q.pending()["request"]          # the first has expired, the second is alive
        self.assertEqual(self.expired, [pkt(1)])
        self.assertEqual(self.q.take(r["id"])[1], pkt(2))

    def test_14_expire_on_request_and_take(self):
        self.q.request(IK, SN, pkt(1))
        self.now[0] += TTL
        self.assertIs(self.q.request(IK, SN, pkt(2)), True)
        self.assertEqual(self.expired, [pkt(1)])
        self.now[0] += TTL
        self.assertEqual(code_of(self.q.take, "x" * 32), "BAD_ARG")
        self.assertEqual(self.expired, [pkt(1), pkt(2)])

    def test_15_expired_nonce_not_requeued(self):
        self.q.request(IK, SN, pkt(1))
        self.now[0] += TTL
        self.assertIs(self.q.request(IK, SN, pkt(1)), False)
        self.assertEqual(self.expired, [pkt(1)])
        self.assertEqual(self.q.pending(), {"request": None})


class FakeNode:
    def __init__(self):
        self.open = True

    def is_open(self):
        return self.open

    def run(self, fn):
        return fn(None)

    def close(self):
        self.open = False


class FakeLink:
    def __init__(self, accept=True):
        self.accept = accept
        self.rejected = []
        self.confirmed = []

    def reject_res_contact(self, packet):
        self.rejected.append(packet)

    def confirm_res_contact(self, packet, ik_b, now):
        self.confirmed.append((packet, ik_b, now))
        return mock.Mock(action=protocol_a.Action.ACCEPT if self.accept
                         else protocol_a.Action.DROP)


class StateTests(Base):
    def make_state(self, accept=True):
        state = core_entry.CoreState(node=FakeNode())
        self.addCleanup(state.close_all)
        state.link = FakeLink(accept)
        state.clock = lambda: self.now[0]
        return state

    def test_10_state_close(self):
        state = self.make_state()
        state.tofu.request(IK, SN, pkt(1))
        state.close_all()
        self.assertEqual(state.tofu.pending(), {"request": None})
        self.assertIsNone(state.link)

    def test_13_handlers(self):
        state = self.make_state()
        h = core_entry.handlers(state)
        self.assertEqual(h["tofu_pending"](WINDOW), {"request": None})
        self.assertEqual(code_of(h["tofu_pending"]), "FORBIDDEN_ROLE")
        self.assertEqual(code_of(h["tofu_pending"], OTHER), "FORBIDDEN_ROLE")
        self.assertEqual(code_of(h["tofu_answer"], id="x", accept=True), "FORBIDDEN_ROLE")
        self.assertEqual(code_of(h["tofu_answer"], OTHER, id="x", accept=True), "FORBIDDEN_ROLE")
        self.assertEqual(code_of(h["tofu_answer"], WINDOW, id="nope", accept=True), "BAD_ARG")
        state.tofu.request(IK, SN, pkt(1))
        r = h["tofu_pending"](WINDOW)["request"]
        self.assertEqual(code_of(h["tofu_answer"], WINDOW, id=r["id"], accept="yes"), "BAD_ARG")
        self.assertEqual(h["tofu_pending"](WINDOW)["request"], r)      # not lost
        self.assertEqual(h["tofu_answer"](WINDOW, id=r["id"], accept=True), {"accepted": True})
        self.assertEqual(state.link.confirmed, [(pkt(1), IK, self.now[0])])
        self.assertEqual(h["tofu_pending"](WINDOW), {"request": None})

    def test_16_answer_reject_calls_link(self):
        state = self.make_state()
        h = core_entry.handlers(state)
        state.tofu.request(IK, SN, pkt(1))
        r = h["tofu_pending"](WINDOW)["request"]
        self.assertEqual(h["tofu_answer"](WINDOW, id=r["id"], accept=False), {"accepted": False})
        self.assertEqual(state.link.rejected, [pkt(1)])
        self.assertEqual(state.link.confirmed, [])

    def test_17_accept_recheck_fails(self):
        state = self.make_state(accept=False)
        h = core_entry.handlers(state)
        state.tofu.request(IK, SN, pkt(1))
        r = h["tofu_pending"](WINDOW)["request"]
        self.assertEqual(h["tofu_answer"](WINDOW, id=r["id"], accept=True), {"accepted": False})

    def test_18_expire_rejects_via_link(self):
        state = self.make_state()
        state.tofu.request(IK, SN, pkt(1))
        self.now[0] += TTL
        self.assertEqual(state.tofu.pending(), {"request": None})
        self.assertEqual(state.link.rejected, [pkt(1)])

    def test_19_cancel_all_no_reject(self):
        state = self.make_state()
        state.tofu.request(IK, SN, pkt(1))
        state.tofu.cancel_all()
        self.now[0] += TTL
        state.tofu.pending()
        self.assertEqual(state.link.rejected, [])


if __name__ == "__main__":
    unittest.main()
