"""own_card, delivery counters, the delivery command (core_entry).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_core_own_card_delivery -v
No network, no tor.exe, no real node and no storage on disk: the node and the storage are fake
objects, the seeds are fictitious, the message text is a marker that must not appear in the responses.
"""

import json
import types
import unittest
from unittest import mock

import card
import core_entry
import core_ipc
import derive
import ed25519_lib
import local_ipc
import storage

IK_SEED = bytes(range(1, 33))               # fictitious seeds
ONION_SEED = bytes(range(101, 133))
CONTACT = bytes(range(50, 82))
CONTACT_HEX = CONTACT.hex()
OTHER = bytes(range(150, 182))
MARKER = "MARKER-MESSAGE-TEXT-124"           # "message text"


class _FakeStore:
    def __init__(self, seeds=(IK_SEED, ONION_SEED), counts=None):
        self._seeds = None if seeds is None else (bytearray(seeds[0]), bytearray(seeds[1]))
        self.counts = counts

    def node_seeds(self):
        return self._seeds


class _FakeNode:
    def __init__(self, store=None, is_open=True, waiting=0):
        self.store = store if store is not None else _FakeStore()
        self._open = is_open
        self.waiting = waiting

    def is_open(self):
        return self._open

    def run(self, fn, *args, **kwargs):
        return fn(self.store, *args, **kwargs)

    def queue_counts(self, contact_id):
        return {storage.SQ_WAITING_KEYS: self.waiting, storage.SQ_EXPIRED: 7}

    def close(self):
        self._open = False


def _state(**kw):
    st = core_entry.CoreState()
    st.node = _FakeNode(**kw)
    return st


def _call(st, cmd, who, **args):
    disp = core_ipc.Dispatcher(core_entry.handlers(st))
    req = dict(args, cmd=cmd)
    return core_ipc.decode(disp.handle(json.dumps(req).encode("utf-8"), peer=who))


WINDOW = core_ipc.Peer(role=local_ipc.ROLE_WINDOW)


class DeliveryCountersTests(unittest.TestCase):
    def test_counts_per_contact(self):
        c = core_entry.DeliveryCounters()
        self.assertEqual((c.delivered(CONTACT), c.decrypted(CONTACT)), (0, 0))
        c.note_delivered(CONTACT)
        c.note_delivered(CONTACT)
        c.note_decrypted(CONTACT)
        c.note_decrypted(OTHER)
        self.assertEqual((c.delivered(CONTACT), c.decrypted(CONTACT)), (2, 1))
        self.assertEqual((c.delivered(OTHER), c.decrypted(OTHER)), (0, 1))

    def test_clear_and_repr(self):
        c = core_entry.DeliveryCounters()
        c.note_delivered(CONTACT)
        c.note_decrypted(CONTACT)
        self.assertNotIn(CONTACT_HEX, repr(c) + str(c))
        c.clear()
        self.assertEqual((c.delivered(CONTACT), c.decrypted(CONTACT)), (0, 0))

    def test_state_has_counters_and_close_clears(self):
        st = _state()
        self.assertIsInstance(st.delivery, core_entry.DeliveryCounters)
        st.delivery.note_delivered(CONTACT)
        st.close()
        self.assertEqual(st.delivery.delivered(CONTACT), 0)


def _decision(accepted=True, plaintext=MARKER.encode(), ik_s=CONTACT):
    pkt = types.SimpleNamespace(ik_s=ik_s)
    return types.SimpleNamespace(accepted=accepted, plaintext=plaintext, packet=pkt, ack=b"ACK")


class _FakeLink:
    def __init__(self, decision=None, exc=None):
        self.decision, self.exc = decision, exc

    def route(self, packet, system_time):
        if self.exc is not None:
            raise self.exc
        return self.decision


class RouteDecryptedTests(unittest.TestCase):
    def _route(self, decision=None, exc=None, cb=True):
        seen = []
        link = _FakeLink(decision, exc)
        reply = core_entry._route_in_node(link, b"pkt", 1, seen.append if cb else None)
        return reply, seen

    def test_accept_counts_and_reply_is_ack(self):
        reply, seen = self._route(_decision())
        self.assertEqual(seen, [CONTACT])
        self.assertEqual(reply, b"ACK")
        self.assertNotIn(MARKER.encode(), repr(seen).encode())

    def test_no_count_when_not_accepted(self):
        for dec in (_decision(accepted=False), _decision(plaintext=None),
                    _decision(ik_s=b"short"), None):
            _reply, seen = self._route(dec)
            self.assertEqual(seen, [])

    def test_no_count_on_route_error(self):
        seen = []
        with self.assertRaises(RuntimeError):
            core_entry._route_in_node(_FakeLink(exc=RuntimeError("x")), b"p", 1, seen.append)
        self.assertEqual(seen, [])

    def test_callback_error_swallowed(self):
        def boom(_ik):
            raise RuntimeError(MARKER)
        reply = core_entry._route_in_node(_FakeLink(_decision()), b"p", 1, boom)
        self.assertEqual(reply, b"ACK")

    def test_without_callback(self):
        reply, seen = self._route(_decision(), cb=False)
        self.assertEqual((reply, seen), (b"ACK", []))

    def test_make_route_wires_counters(self):
        st = _state()
        route = core_entry._make_route(st, _FakeLink(_decision()))
        self.assertEqual(route(b"pkt"), b"ACK")
        route(b"pkt")
        self.assertEqual(st.delivery.decrypted(CONTACT), 2)
        # duplicate / refusal — the counter does not grow
        route_dup = core_entry._make_route(st, _FakeLink(_decision(accepted=False)))
        route_dup(b"pkt")
        route_drop = core_entry._make_route(st, _FakeLink(None))
        self.assertIsNone(route_drop(b"pkt"))
        self.assertEqual(st.delivery.decrypted(CONTACT), 2)

    def test_make_route_state_without_counters(self):
        st = types.SimpleNamespace(node=_FakeNode(), clock=lambda: 1)   # a stub without delivery
        route = core_entry._make_route(st, _FakeLink(_decision()))
        self.assertEqual(route(b"pkt"), b"ACK")


class _FakeOut:
    def __init__(self):
        self.closed = False
        self.notified = []

    def notify(self, msg_id, code):
        self.notified.append((msg_id, code))

    def end_pass(self, contact_id, stop_code):
        return False


class DrainDeliveredTests(unittest.TestCase):
    def _drain(self, steps, reply_codes):
        st = _state()
        out = _FakeOut()
        st.outgoing = out
        steps = iter(steps)
        codes = iter(reply_codes)
        with mock.patch.object(core_entry, "_next_in_node", lambda *a: next(steps)), \
                mock.patch.object(core_entry, "_network_send", lambda *a: b"reply"), \
                mock.patch.object(core_entry, "_note_network", lambda *a: False), \
                mock.patch.object(core_entry, "_reply_in_node", lambda *a: next(codes)):
            core_entry._drain_contact(st, out, CONTACT)
        return st, out

    def test_sent_counts(self):
        st, out = self._drain(
            [("SEND", "m1", "o", b"e"), ("SEND", "m2", "o", b"e"), (None, None)],
            [core_entry.SEND_SENT, core_entry.SEND_SENT])
        self.assertEqual(st.delivery.delivered(CONTACT), 2)
        self.assertEqual(out.notified, [("m1", "SENT"), ("m2", "SENT")])

    def test_failure_and_skip_do_not_count(self):
        st, _out = self._drain([("SEND", "m1", "o", b"e")], [core_entry.SEND_NETWORK_FAILURE])
        self.assertEqual(st.delivery.delivered(CONTACT), 0)
        st, _out = self._drain([("SEND", "m1", "o", b"e"), (None, None)], [core_entry._SKIP])
        self.assertEqual(st.delivery.delivered(CONTACT), 0)

    def test_non_send_step_does_not_count(self):
        st, _out = self._drain([("NETWORK_FAILURE", "m1")], [])
        self.assertEqual(st.delivery.delivered(CONTACT), 0)

    def test_state_without_counters(self):
        st = _state()
        st.delivery = None
        out = _FakeOut()
        st.outgoing = out
        steps = iter([("SEND", "m1", "o", b"e"), (None, None)])
        with mock.patch.object(core_entry, "_next_in_node", lambda *a: next(steps)), \
                mock.patch.object(core_entry, "_network_send", lambda *a: b"r"), \
                mock.patch.object(core_entry, "_note_network", lambda *a: False), \
                mock.patch.object(core_entry, "_reply_in_node",
                                  lambda *a: core_entry.SEND_SENT):
            core_entry._drain_contact(st, out, CONTACT)
        self.assertEqual(out.notified, [("m1", "SENT")])

class DeliveryCommandTests(unittest.TestCase):
    """The delivery command: window role only; reply {"queued", "delivered", "decrypted"}."""

    def test_reply_has_three_numbers_only(self):
        # queued counts only WAITING_KEYS rows (the fake queue also reports 7 EXPIRED rows, which are
        # a terminal local status and are not part of the queue)
        st = _state(waiting=3)
        st.delivery.note_delivered(CONTACT)
        st.delivery.note_decrypted(CONTACT)
        st.delivery.note_decrypted(CONTACT)
        st.delivery.note_delivered(OTHER)
        expected = {"queued": 3, "delivered": 1, "decrypted": 2}
        rep = core_entry.handlers(st)["delivery"](WINDOW, contact=CONTACT_HEX)
        self.assertEqual(rep, expected)
        rep = _call(st, "delivery", WINDOW, contact=CONTACT_HEX)
        self.assertEqual(rep, dict(expected, ok=True))
        text = json.dumps(rep)
        self.assertNotIn(MARKER, text)
        self.assertNotIn(CONTACT_HEX, text)

    def test_over_dispatcher_for_any_peer(self):
        # over the dispatcher only the window role gets the counters; any other peer gets
        # FORBIDDEN_ROLE and nothing else
        st = _state(waiting=3)
        rep = _call(st, "delivery", WINDOW, contact=CONTACT_HEX)
        self.assertIs(rep["ok"], True)
        self.assertEqual(set(rep), {"ok", "queued", "delivered", "decrypted"})
        for peer in (core_ipc.Peer(role="core"), core_ipc.Peer(role="other"),
                     core_ipc.Peer(role=""), core_ipc.Peer(), None):
            rep = _call(st, "delivery", peer, contact=CONTACT_HEX)
            self.assertEqual(rep, {"ok": False, "code": "FORBIDDEN_ROLE"})
        with self.assertRaises(core_ipc.CoreError) as cm:
            core_entry.handlers(st)["delivery"](contact=CONTACT_HEX)
        self.assertEqual(cm.exception.code, "FORBIDDEN_ROLE")

    def test_bad_contact(self):
        st = _state()
        h = core_entry.handlers(st)["delivery"]
        for bad in ("", "zz" * 32, CONTACT_HEX[:-2], CONTACT_HEX + "00", 5, None, [CONTACT_HEX]):
            with self.assertRaises(core_ipc.CoreError) as cm:
                h(WINDOW, contact=bad)
            self.assertEqual(cm.exception.code, "BAD_ARG")
            rep = _call(st, "delivery", WINDOW, contact=bad)
            self.assertEqual(rep, {"ok": False, "code": "BAD_ARG"})
        for args in ({}, {"contact": CONTACT_HEX, "extra": 1}):
            rep = _call(st, "delivery", WINDOW, **args)
            self.assertEqual(rep, {"ok": False, "code": "BAD_ARG"})
        # the contact is checked before the node state
        rep = _call(_state(is_open=False), "delivery", WINDOW, contact="nothex")
        self.assertEqual(rep, {"ok": False, "code": "BAD_ARG"})

    def test_node_closed(self):
        st = _state(is_open=False, waiting=3)
        st.delivery.note_delivered(CONTACT)
        with self.assertRaises(core_ipc.CoreError) as cm:
            core_entry.handlers(st)["delivery"](WINDOW, contact=CONTACT_HEX)
        self.assertEqual(cm.exception.code, "NODE_NOT_OPEN")
        rep = _call(st, "delivery", WINDOW, contact=CONTACT_HEX)
        self.assertEqual(rep, {"ok": False, "code": "NODE_NOT_OPEN"})


class OwnCardTests(unittest.TestCase):
    def _expected(self):
        ik_pub = ed25519_lib.public_from_seed(IK_SEED)
        onion_pub = derive.derive_onion_keys(bytearray(ONION_SEED)).onion_public
        return card.encode_card(onion_pub, ik_pub), ik_pub, onion_pub

    def test_window_gets_card(self):
        st = _state()
        text, ik_pub, onion_pub = self._expected()
        rep = _call(st, "own_card", WINDOW)
        self.assertIs(rep["ok"], True)
        self.assertEqual(rep["card"], text)
        self.assertEqual(card.decode_card(rep["card"]), (onion_pub, ik_pub))

    def test_only_card_in_reply_no_secrets(self):
        st = _state()
        rep = _call(st, "own_card", WINDOW)
        self.assertEqual(set(rep), {"ok", "card"})
        raw = json.dumps(rep)
        for seed in (IK_SEED, ONION_SEED):
            self.assertNotIn(seed.hex(), raw)
        # the result of the handler directly — also only the card
        direct = core_entry.handlers(st)["own_card"](WINDOW)
        self.assertEqual(set(direct), {"card"})

    def test_card_does_not_change_seed_buffers_semantics(self):
        st = _state()
        _call(st, "own_card", WINDOW)
        again = _call(st, "own_card", WINDOW)       # a repeated call gives the same card
        self.assertEqual(again["card"], self._expected()[0])

    def test_forbidden_for_other_roles_and_none(self):
        st = _state()
        text = self._expected()[0]
        for peer in (core_ipc.Peer(role="core"), core_ipc.Peer(role="other"),
                     core_ipc.Peer(role=""), core_ipc.Peer(), None):
            rep = _call(st, "own_card", peer)
            self.assertEqual((rep["ok"], rep["code"]), (False, "FORBIDDEN_ROLE"))
            self.assertNotIn(text, json.dumps(rep))
            self.assertNotIn("card", rep)

    def test_forbidden_direct_call(self):
        h = core_entry.handlers(_state())["own_card"]
        for peer in (None, core_ipc.Peer(role="core")):
            with self.assertRaises(core_ipc.CoreError) as cm:
                h(peer)
            self.assertEqual(cm.exception.code, "FORBIDDEN_ROLE")

    def test_peer_in_request_rejected(self):
        rep = _call(_state(), "own_card", core_ipc.Peer(role="core"), peer="window")
        self.assertIs(rep["ok"], False)
        self.assertNotIn("card", rep)

    def test_node_closed(self):
        rep = _call(_state(is_open=False), "own_card", WINDOW)
        self.assertEqual((rep["ok"], rep["code"]), (False, "NODE_NOT_OPEN"))

    def test_no_seeds(self):
        rep = _call(_state(store=_FakeStore(seeds=None)), "own_card", WINDOW)
        self.assertEqual((rep["ok"], rep["code"]), (False, "NODE_NEEDS_MNEMONIC"))


if __name__ == "__main__":
    unittest.main()
