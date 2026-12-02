import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)

"""N2 (outgoing path): the queue before sending, the send response codes, a 30 s wait, removal of the queue row on
ACK_BUNDLE, ERR_* per the retry and freeze rules.

No network: a fake Tor factory (as in test_b2_n1), a substituted sender (CoreState.sender_factory). The recipient is a
real ProtocolA on Bob's separate storage (in its own thread); ACK_BUNDLE is signed by Bob's IK.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_n2 -v
"""

import concurrent.futures
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

import card
import core_entry
import core_ipc
import ed25519_lib
import hpke
import onion_transport
import outbox
import protocol_a as pa
import protocol_b1b
import storage
import ui_texts
import wire

PASSWORD = "test-node-password-12"
SALT = bytes(range(16))
SEEDS = (bytes(range(32)), bytes(range(32, 64)))
IK_A = ed25519_lib.public_from_seed(SEEDS[0])          # the IK of the node (Alice)
SEED_B = bytes(range(64, 96))
IK_B = ed25519_lib.public_from_seed(SEED_B)            # a contact with a pool of keys
IK_C = ed25519_lib.public_from_seed(bytes(range(100, 132)))   # a contact without a pool
IK_X = ed25519_lib.public_from_seed(bytes(range(140, 172)))   # not in the address book
ONION_B = card.onion_address_from_pubkey(ed25519_lib.public_from_seed(bytes(range(180, 212))))
ONION_C = card.onion_address_from_pubkey(ed25519_lib.public_from_seed(bytes(range(200, 232))))
T = 1_800_000_000_000


class FakeTor:
    def __init__(self, onion_seed):
        self.stopped = 0

    def start(self):
        pass

    def stop(self):
        self.stopped += 1

    def publish(self, ports=None):
        return "fakeservice"


class FakeSocks:
    """A substitution of SocksTor: a real listening socket on 127.0.0.1 (the port is given by the OS), without tor."""

    def __init__(self, fail=False, port=None):
        self.fail = fail
        self.want_port = port
        self.sock = None
        self.started = 0
        self.stopped = 0
        self._proc = None

    def start(self):
        self.started += 1
        if self.fail:
            raise onion_transport.TransportError("tor did not open the SOCKS port")
        if self.want_port is not None:
            return self.want_port
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        self.sock = s
        return s.getsockname()[1]

    def stop(self):
        self.stopped += 1
        if self.sock is not None:
            self.sock.close()
            self.sock = None


class Bob:
    """The recipient in its own thread (KeyStore — only from one thread)."""

    def __init__(self, path, prekeys=True):
        self.ex = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        self.path = path
        self.entries = self.ex.submit(self._init, prekeys).result()

    def _init(self, prekeys):
        self.store = storage.KeyStore.create(self.path, os.urandom(24).hex())
        self.node = pa.ProtocolA(self.store, IK_B,
                                 ack_signer=lambda m: ed25519_lib.sign(SEED_B, m))
        self.issuer = protocol_b1b.BobIssuer(self.node, self.store, SEED_B)
        entries = []
        if not prekeys:
            return entries
        for i in range(1, storage.ALICE_POOL_SIZE + 1):
            key_id = i.to_bytes(4, "big")
            sk = os.urandom(32)
            self.store.put_prekey(IK_A, key_id, sk)
            entries.append((key_id, hpke.public_from_private(sk)))
        return entries

    def receive(self, packet, now=T):
        return self.ex.submit(
            lambda: self.node.receive_envelope(packet, now, self.store)).result()

    def issue(self, packet, now=T):
        """REQ_BUNDLE -> RES_BUNDLE (BobIssuer; Alice is considered known)."""
        d = self.ex.submit(lambda: self.issuer.handle_req_bundle(
            packet, now, lambda ik: True)).result()
        return d.packet.response if d.accepted else None

    def close(self):
        try:
            self.ex.submit(self.store.close).result()
        finally:
            self.ex.shutdown(wait=True)


def err_key_lost(envelope):
    """An ERR_KEY_LOST signed by Bob for the envelope (section 9)."""
    env = wire.parse_envelope(envelope)
    key_id = env.key_id if env.key_id is not None else 0
    ref = {"msg_id": env.msg_id, "epoch_id": env.epoch_id, "key_id": key_id}
    sig = ed25519_lib.sign(SEED_B, wire.signed_error(wire.T_ERR_KEY_LOST, None, None,
                                                     IK_B, IK_A, ref))
    return (bytes([wire.VER, wire.T_ERR_KEY_LOST]) + IK_B + env.msg_id + env.epoch_id
            + key_id.to_bytes(4, "big") + sig)


class FakeSender:
    """A substituted sender: it passes the envelope to Bob and returns the reply (ACK_BUNDLE)."""

    def __init__(self, test):
        self.test = test

    def send(self, onion, packet):
        return self.test.on_send(onion, bytes(packet))


class Base(unittest.TestCase):
    BOB_PREKEYS = True

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="myrt-n2-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "store.db")
        self.bob = Bob(os.path.join(self.dir, "bob.db"), prekeys=self.BOB_PREKEYS)
        self.addCleanup(self.bob.close)
        self.sent = []            # (thread name, onion, packet)
        self.mode = "ack"
        self.t = T
        self.state = core_entry.CoreState()
        self.state.tor_factory = lambda seed: FakeTor(seed)
        self.state.clock = lambda: self.t
        self.state.sender_factory = lambda st: FakeSender(self)
        self.socks = []           # FakeSocks, in the order of the launches
        self.socks_fail = False
        self.state.socks_factory = self._socks_factory
        self.addCleanup(self.state.close_all)
        self.h = core_entry.handlers(self.state)

    def _socks_factory(self):
        s = FakeSocks(fail=self.socks_fail)
        self.socks.append(s)
        return s

    # ------------------------------------------------------------ preparing the store
    def prepare(self, pool=True, old_row=False):
        store = storage.KeyStore.create(self.path, PASSWORD, salt=SALT, node_seeds=SEEDS)
        try:
            store.address_book_add(IK_B, ONION_B, "Bob", T)
            store.address_book_add(IK_C, ONION_C, "Carol", T)
            if pool:
                with store.transaction():
                    store.alice_store_pool(IK_B, os.urandom(32), self.bob.entries, T)
            if old_row:
                outbox.SendQueue(store).enqueue(IK_B, b"\x01" * 16,
                                                T - outbox.QUEUE_DAYS_MS - 1, b"old")
        finally:
            store.close()

    def env(self):
        return mock.patch.dict(os.environ, {"MYRTANA_STORE_PATH": self.path})

    def open_ok(self, **kw):
        self.prepare(**kw)
        with self.env():
            self.assertEqual(self.h["open_node"](password=PASSWORD), {})
        self.assertIsNotNone(self.state.listener)

    def send(self, contact=IK_B, text="hello"):
        with self.env():
            r = self.h["send"](contact=contact.hex(), text=text)
            return {k: v for k, v in r.items() if k != "msg_id"}   # msg_id — in test_core_send_msg_id

    def code_of(self, **args):
        with self.env(), self.assertRaises(core_ipc.CoreError) as cm:
            self.h["send"](**args)
        return cm.exception.code

    def counts(self, contact=IK_B):
        with self.env():
            return self.h["queue"](contact=contact.hex())["counts"]

    def outbound(self, msg_id):
        out = self.state.outgoing
        return self.state.node.run(lambda _s: out.protocol.get_outbound(msg_id))

    def wait_for(self, cond, timeout=5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if cond():
                return True
            time.sleep(0.02)
        return cond()

    # ------------------------------------------------------------ the network (substitution)
    def on_send(self, onion, packet):
        self.sent.append((threading.current_thread().name, onion, packet))
        if self.mode == "fail":
            raise onion_transport.TransportError("Tor SOCKS port unavailable")
        if self.mode == "none":
            return None
        if self.mode == "err_once" and len(self.sent) == 1:
            return err_key_lost(packet)
        if self.mode == "err_always":
            return err_key_lost(packet)
        if self.mode == "block":
            self.release.wait(10)
        if packet[1] == wire.T_REQ_BUNDLE:
            return self.bob.issue(packet, self.t)
        d = self.bob.receive(packet, self.t)
        self.received = d
        return d.ack

    # ------------------------------------------------------------ step 2: the timer by hand
    def tick(self, contact=IK_B):
        """One tick of the queue-processing timer and the wait for the end of the pass over the contact."""
        core_entry._queue_tick(self.state)
        out = self.state.outgoing
        self.assertTrue(self.wait_for(lambda: contact not in out.running
                                      and not any(t.name == "send-req" and t.is_alive()
                                                  for t in threading.enumerate())))

    def msg_ids(self, contact=IK_B):
        return [m for m, _s, _c in self.state.node.run(
            lambda s: s.send_queue_list(contact, storage.SQ_WAITING_KEYS))]


class SendCodes(Base):
    def test_node_closed(self):
        self.assertEqual(self.code_of(contact=IK_B.hex(), text="x"), "NODE_NOT_OPEN")
        self.assertEqual(ui_texts.send_result_text("NODE_NOT_OPEN"),
                         "The node is closed. Open it and send the message again.")
        self.assertEqual(self.sent, [])

    def test_not_in_contacts_not_queued(self):
        self.open_ok()
        self.assertEqual(self.code_of(contact=IK_X.hex(), text="x"), "NOT_IN_CONTACTS")
        self.assertEqual(self.counts(IK_X), {"WAITING_KEYS": 0, "EXPIRED": 0})
        self.assertEqual(self.sent, [])

    def test_bad_args(self):
        self.open_ok()
        for args in ({}, {"contact": "zz", "text": "x"}, {"contact": IK_B.hex()},
                     {"contact": IK_B.hex(), "text": ""}, {"contact": IK_B.hex(), "text": 5},
                     {"contact": IK_B.hex(), "text": "\ud800"},
                     {"contact": IK_B.hex(), "text": "a" * (core_entry.SEND_MAX_TEXT_BYTES + 1)}):
            with self.subTest(args=sorted(args)):
                self.assertEqual(self.code_of(**args), "BAD_ARG")
        self.assertEqual(self.counts(), {"WAITING_KEYS": 0, "EXPIRED": 0})

    def test_max_text_fits_frame(self):
        self.open_ok()
        r = self.send(text="a" * core_entry.SEND_MAX_TEXT_BYTES)
        self.assertEqual(r["status"], "SENT")
        self.assertLessEqual(len(self.sent[0][2]), onion_transport.MAX_PACKET)

    def test_sent_and_removed_after_ack(self):
        self.open_ok()
        r = self.send(text="hello")
        self.assertEqual(r, {"status": "SENT", "text": "Sent."})
        self.assertEqual(len(self.sent), 1)
        name, onion, packet = self.sent[0]
        self.assertTrue(name.startswith("send-"))           # the network — not in the node's thread
        self.assertFalse(name.startswith("node-owner"))
        self.assertEqual(onion, ONION_B)
        env = wire.parse_envelope(packet)
        self.assertEqual(env.ik_s, IK_A)
        self.assertEqual(self.received.plaintext, "hello".encode("utf-8"))
        self.assertEqual(self.counts(), {"WAITING_KEYS": 0, "EXPIRED": 0})
        self.assertEqual(self.outbound(env.msg_id).status, pa.STATUS_CLOSED)

    def test_no_keys(self):
        self.open_ok()
        r = self.send(contact=IK_C)
        self.assertEqual(r["status"], "QUEUED_NO_KEYS")
        self.assertEqual(r["text"], ui_texts.SEND_QUEUED_NO_KEYS)
        self.assertEqual(self.counts(IK_C), {"WAITING_KEYS": 1, "EXPIRED": 0})
        self.assertEqual(self.sent, [])

    def test_terminal_queued_not_sent(self):
        self.open_ok(old_row=True)
        r = self.send()
        self.assertEqual(r["status"], "QUEUED_TERMINAL")
        self.assertEqual(r["text"], ui_texts.SEND_QUEUED_TERMINAL)
        self.assertEqual(self.counts(), {"WAITING_KEYS": 1, "EXPIRED": 1})
        self.assertEqual(self.sent, [])

    def test_frozen_queued_not_sent(self):
        self.open_ok()
        retry = self.state.outgoing.retry
        for _ in range(outbox.MAX_CONTACT_ERRORS):
            retry.record_crypto_error(IK_B, wire.T_ERR_KEY_LOST)
        self.assertTrue(retry.is_frozen(IK_B))
        self.assertEqual(self.send()["status"], "QUEUED_TERMINAL")
        self.assertEqual(self.counts(), {"WAITING_KEYS": 1, "EXPIRED": 0})
        self.assertEqual(self.sent, [])
        retry.reset_succeeded(IK_B)                          # after the reset the sending goes on
        self.assertEqual(self.send()["status"], "SENT")
        # both messages with one created_at: the order is by msg_id, the second may go after the reply
        self.assertTrue(self.wait_for(
            lambda: self.counts() == {"WAITING_KEYS": 0, "EXPIRED": 0}))

    def test_automation_off_queued_not_sent(self):
        self.open_ok()
        retry = self.state.outgoing.retry
        for _ in range(outbox.MAX_CONTACT_ERRORS):
            retry.record_crypto_error(IK_B, wire.T_ERR_KEY_LOST)
        self.assertTrue(retry.begin_reset(IK_B))
        retry.reset_failed(IK_B)
        self.assertFalse(retry.automation_enabled(IK_B))
        self.assertEqual(self.send()["status"], "QUEUED_TERMINAL")
        self.assertEqual(self.counts(), {"WAITING_KEYS": 1, "EXPIRED": 0})
        self.assertEqual(self.sent, [])

    def test_network_failure_then_same_envelope(self):
        self.open_ok()
        self.mode = "fail"
        r = self.send(text="one")
        self.assertEqual(r, {"status": "NETWORK_FAILURE",
                             "text": "No connection to the contact. Will retry later."})
        self.assertEqual(self.counts(), {"WAITING_KEYS": 1, "EXPIRED": 0})
        first = self.sent[0][2]
        self.assertEqual(self.outbound(wire.parse_envelope(first).msg_id).status, pa.STATUS_OPEN)
        # the next command starts the pass: the first message goes with the same envelope
        # (step 2: not earlier than the first repeat interval)
        self.mode = "ack"
        self.t += core_entry.ENVELOPE_RETRY_INTERVALS_S[0] * 1000
        r = self.send(text="two")
        self.assertEqual(r["status"], "SENT")
        self.assertEqual(self.sent[1][2], first)
        self.assertEqual(self.counts(), {"WAITING_KEYS": 0, "EXPIRED": 0})

    def test_no_reply_is_network_failure(self):
        self.open_ok()
        self.mode = "none"
        self.assertEqual(self.send()["status"], "NETWORK_FAILURE")
        self.assertEqual(self.counts(), {"WAITING_KEYS": 1, "EXPIRED": 0})

    def test_wait_limit_then_background_delivery(self):
        self.open_ok()
        self.mode = "block"
        self.release = threading.Event()
        self.addCleanup(self.release.set)
        with mock.patch.object(core_entry, "SEND_WAIT_S", 0.3):
            t0 = time.monotonic()
            r = self.send()
            dt = time.monotonic() - t0
        self.assertEqual(r["status"], "NETWORK_FAILURE")
        self.assertGreaterEqual(dt, 0.25)
        self.assertLess(dt, 3.0)
        self.assertEqual(self.counts(), {"WAITING_KEYS": 1, "EXPIRED": 0})
        self.release.set()                                   # the sending continues in the background
        self.assertTrue(self.wait_for(
            lambda: self.counts() == {"WAITING_KEYS": 0, "EXPIRED": 0}))

    def test_default_wait_is_30s(self):
        self.assertEqual(core_entry.SEND_WAIT_S, 30.0)

    def test_err_key_lost_reencrypt_then_ack(self):
        self.open_ok()
        self.mode = "err_once"
        r = self.send()
        self.assertEqual(r["status"], "SENT")
        self.assertEqual(len(self.sent), 2)
        a, b = (wire.parse_envelope(p) for _n, _o, p in self.sent)
        self.assertEqual(a.msg_id, b.msg_id)
        self.assertNotEqual(a.epoch_id, b.epoch_id)          # reencrypt — a new epoch
        self.assertTrue(b.flags & wire.FLAG_EPOCH_INIT)
        self.assertEqual(self.state.outgoing.retry.consecutive_errors(IK_B), 0)
        self.assertEqual(self.counts(), {"WAITING_KEYS": 0, "EXPIRED": 0})

    def test_err_key_lost_twice_fatal_stays_queued(self):
        self.open_ok()
        self.mode = "err_always"
        r = self.send()
        self.assertEqual(r["status"], "NETWORK_FAILURE")
        self.assertEqual(len(self.sent), 1 + outbox.MAX_RETRIES)
        self.assertEqual(self.counts(), {"WAITING_KEYS": 1, "EXPIRED": 0})   # not deleted silently

    def test_close_releases_and_resets(self):
        self.open_ok()
        self.assertIsNotNone(self.state.outgoing)
        with self.env():
            self.h["close_node"]()
        self.assertIsNone(self.state.outgoing)

    def test_texts_match_tasks(self):
        self.assertEqual(ui_texts.send_result_text("NOT_IN_CONTACTS"),
                         "Contact not found. Add it first using its card.")
        self.assertEqual(ui_texts.send_result_text("QUEUED_NO_KEYS"),
                         "Message queued: waiting for the contact's keys. "
                         "It will be sent automatically.")
        self.assertEqual(ui_texts.send_result_text("QUEUED_TERMINAL"),
                         "Contact is in a terminal state. Message queued; it will be sent "
                         "after a manual action.")
        self.assertEqual(ui_texts.send_result_text("SENT"), "Sent.")
        with self.assertRaises(ValueError):
            ui_texts.send_result_text("NOPE")


class EnvelopeRetry(Base):
    """Step 2: repeats of the envelope with the same envelope by ENVELOPE_RETRY_INTERVALS_S."""

    def test_params(self):
        # 5 attempts in total (the first + 4 repeats), 900 s is not used
        self.assertEqual(core_entry.ENVELOPE_RETRY_INTERVALS_S, (10, 30, 120, 300))
        self.assertNotIn(900, core_entry.ENVELOPE_RETRY_INTERVALS_S)
        self.assertEqual(core_entry.ENVELOPE_MAX_ATTEMPTS, 5)
        self.assertEqual(core_entry.QUEUE_DRAIN_INTERVAL_S, 10.0)
        self.assertIsInstance(core_entry.QUEUE_DRAIN_INTERVAL_S, float)

    def test_schedule_exactly_five_attempts_no_backoff(self):
        boom = mock.Mock(side_effect=AssertionError("backoff_ms for the envelope"))
        with mock.patch.object(outbox, "backoff_ms", boom):
            self.open_ok()
            self.mode = "fail"
            self.assertEqual(self.send()["status"], "NETWORK_FAILURE")
            out = self.state.outgoing
            (mid,) = self.msg_ids()
            gaps = []                                        # the actual intervals, ms
            for n, interval in enumerate((10, 30, 120, 300), 1):
                self.assertEqual(len(self.sent), n)
                self.assertEqual(out.next_due[mid], self.t + interval * 1000)
                gaps.append(out.next_due[mid] - self.t)
                self.t += interval * 1000 - 1               # 1 ms earlier — no repeat
                self.tick()
                self.assertEqual(len(self.sent), n)
                self.t += 1                                  # the time has come — a repeat
                self.tick()
            self.assertEqual(len(self.sent), 5)              # exactly 5 attempts
            self.assertEqual(out.attempts[mid], 5)
            self.assertEqual(gaps, [10_000, 30_000, 120_000, 300_000])
            self.assertNotIn(900_000, gaps)
            # the 5th failure: no automatic repeat (including after 900 s), the row remains in the queue
            self.assertIsNone(out.next_due[mid])
            self.assertFalse(out.due(mid, self.t + 900_000))
            self.t += 900_000
            self.tick()
            self.assertEqual(len(self.sent), 5)
            self.t += 10 ** 8                                # ~28 h: less than the period of 11.5 (6 days)
            self.tick()
            self.assertEqual(len(self.sent), 5)              # no more repeats
            self.assertEqual(len({p for _n, _o, p in self.sent}), 1)   # the same envelope
            self.assertEqual(self.counts(), {"WAITING_KEYS": 1, "EXPIRED": 0})
            self.assertEqual(self.msg_ids(), [mid])
        boom.assert_not_called()

    def test_tor_back_new_series_and_delivery(self):
        self.open_ok()
        self.mode = "fail"
        self.send()
        out = self.state.outgoing
        for interval in core_entry.ENVELOPE_RETRY_INTERVALS_S:
            self.t += interval * 1000
            self.tick()
        self.assertEqual(len(self.sent), 5)                  # 5 attempts are exhausted
        self.mode = "ack"
        core_entry._on_tor_back(self.state)                  # the event "Tor is available again"
        self.assertTrue(self.wait_for(
            lambda: self.counts() == {"WAITING_KEYS": 0, "EXPIRED": 0}))
        self.assertEqual(len({p for _n, _o, p in self.sent}), 1)   # the same envelope
        self.assertEqual(out.attempts, {})

    def test_note_network_event(self):
        out = core_entry.Outgoing(None, None, None, None)
        self.assertFalse(core_entry._note_network(out, b"x"))
        self.assertFalse(core_entry._note_network(out, None))
        self.assertTrue(core_entry._note_network(out, b"x"))     # the first success after a failure
        self.assertFalse(core_entry._note_network(out, b"x"))

    def test_republish_fires_tor_back(self):
        self.open_ok()
        self.state.listener.stop()
        self.state.listener = None
        self.state.publish_failures = 1
        self.state.publish_attempt_ms = None
        with mock.patch.object(core_entry, "_on_tor_back") as ev:
            core_entry._retry_publish(self.state)
        self.assertIsNotNone(self.state.listener)
        ev.assert_called_once_with(self.state)

    def test_frozen_timer_does_not_send(self):
        self.open_ok()
        self.mode = "fail"
        self.send()
        retry = self.state.outgoing.retry
        for _ in range(outbox.MAX_CONTACT_ERRORS):
            retry.record_crypto_error(IK_B, wire.T_ERR_KEY_LOST)
        self.t += 10 ** 7
        self.mode = "ack"
        self.tick()
        core_entry._on_tor_back(self.state)
        time.sleep(0.2)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.counts(), {"WAITING_KEYS": 1, "EXPIRED": 0})

    def test_timer_thread_runs_and_stops(self):
        with mock.patch.object(core_entry, "QUEUE_DRAIN_INTERVAL_S", 0.05):
            self.open_ok()
            out = self.state.outgoing
            self.assertTrue(out.timer.is_alive())
            self.mode = "fail"
            self.send()
            self.t += core_entry.ENVELOPE_RETRY_INTERVALS_S[0] * 1000
            self.assertTrue(self.wait_for(lambda: len(self.sent) >= 2))   # a repeat by the timer
            with self.env():
                self.h["close_node"]()
            out.timer.join(2)
            self.assertFalse(out.timer.is_alive())


class ReqBundle(Base):
    """Step 2: the automatic REQ_BUNDLE (only automation_enabled, without freezing, the backoff_ms schedule, the RetryCounters limit)."""
    BOB_PREKEYS = False

    def req_count(self):
        return sum(1 for _n, _o, p in self.sent if p[1] == wire.T_REQ_BUNDLE)

    def test_req_bundle_refill_then_delivery(self):
        self.open_ok(pool=False)
        self.assertEqual(self.send()["status"], "QUEUED_NO_KEYS")
        self.assertIn(IK_B, self.state.outgoing.needs_keys)
        self.tick()
        self.assertTrue(self.wait_for(
            lambda: self.counts() == {"WAITING_KEYS": 0, "EXPIRED": 0}))
        types = [p[1] for _n, _o, p in self.sent]
        self.assertEqual(types, [wire.T_REQ_BUNDLE, wire.T_DATA_ENVELOPE])
        self.assertEqual(self.received.plaintext, "hello".encode("utf-8"))
        self.assertEqual(self.state.outgoing.retry.req_bundle_retries(IK_B), 0)
        self.assertNotIn(IK_B, self.state.outgoing.req_started)

    def test_req_bundle_backoff_schedule(self):
        self.open_ok(pool=False)
        self.send()
        self.mode = "none"
        self.tick()
        self.assertEqual(self.req_count(), 1)
        self.tick()                                           # the repeat period has not come
        self.assertEqual(self.req_count(), 1)
        self.t += outbox.backoff_ms(1) - 1
        self.tick()
        self.assertEqual(self.req_count(), 1)
        self.t += 1
        self.tick()
        self.assertEqual(self.req_count(), 2)
        self.assertEqual(self.state.outgoing.retry.req_bundle_retries(IK_B), 1)

    def test_req_bundle_limit(self):
        self.open_ok(pool=False)
        self.send()
        self.mode = "none"
        for _ in range(outbox.MAX_REQ_BUNDLE_RETRIES + 3):
            self.tick()
            self.t += outbox.backoff_ms(outbox.MAX_REQ_BUNDLE_RETRIES) + 1
        self.assertEqual(self.req_count(), 1 + outbox.MAX_REQ_BUNDLE_RETRIES)

    def test_no_req_bundle_when_frozen_or_automation_off(self):
        for case in ("frozen", "off"):
            with self.subTest(case=case):
                self.sent.clear()
                if not self.state.node_open():
                    self.open_ok(pool=False)
                self.send()
                retry = self.state.outgoing.retry
                for _ in range(outbox.MAX_CONTACT_ERRORS):
                    retry.record_crypto_error(IK_B, wire.T_ERR_KEY_LOST)
                if case == "off":
                    retry.begin_reset(IK_B)
                    retry.reset_failed(IK_B)
                    self.assertFalse(retry.automation_enabled(IK_B))
                self.tick()
                self.assertEqual(self.req_count(), 0)
                retry.reset_succeeded(IK_B)


class TorUnavailable(Base):
    """Tor unavailable with an open
    node — the message goes into SendQueue, the reply NETWORK_FAILURE; there is no TOR_UNAVAILABLE in send."""

    NET_FAIL = {"status": "NETWORK_FAILURE", "text": ui_texts.SEND_NETWORK_FAILURE}

    def drop_listener(self):
        self.state.listener.stop()
        self.state.listener = None
        self.state.publish_failures = 1
        self.state.publish_attempt_ms = self.t           # the repeated publication — no earlier than 10 s

    def test_no_listener_queued_network_failure(self):
        self.open_ok()
        self.drop_listener()
        t0 = time.monotonic()
        self.assertEqual(self.send(text="one"), self.NET_FAIL)
        self.assertLess(time.monotonic() - t0, 2.0)      # send does not wait for the queue pass
        self.assertEqual(self.counts(), {"WAITING_KEYS": 1, "EXPIRED": 0})
        self.assertEqual(self.sent, [])
        self.assertEqual(len(self.msg_ids()), 1)

    def test_no_node_tor_queued_network_failure(self):
        self.open_ok()
        tor, self.state.tor = self.state.tor, None
        self.addCleanup(tor.stop)
        self.assertEqual(self.send(), self.NET_FAIL)
        self.assertEqual(self.counts(), {"WAITING_KEYS": 1, "EXPIRED": 0})
        self.assertEqual(self.sent, [])

    def test_dead_node_tor_process_queued(self):
        self.open_ok()
        self.state.tor._proc = mock.Mock(poll=mock.Mock(return_value=1))
        self.assertEqual(self.send(), self.NET_FAIL)
        self.assertEqual(self.counts(), {"WAITING_KEYS": 1, "EXPIRED": 0})

    def test_socks_down_throttled_queued(self):
        self.open_ok()
        self.socks_fail = True
        self.socks[0]._proc = mock.Mock(poll=mock.Mock(return_value=1))   # the process has terminated
        self.assertEqual(self.send(), self.NET_FAIL)     # the restart failed
        self.assertEqual(len(self.socks), 2)
        self.assertEqual(self.send(), self.NET_FAIL)     # too early: there is no start
        self.assertEqual(len(self.socks), 2)
        self.assertEqual(self.counts(), {"WAITING_KEYS": 2, "EXPIRED": 0})
        self.assertEqual(self.sent, [])

    def test_tor_unavailable_never_raised(self):
        self.open_ok()
        self.drop_listener()
        self.socks_fail = True
        self.state.socks_port = None
        for args in ({"contact": IK_B.hex(), "text": "x"}, {"contact": IK_C.hex(), "text": "x"}):
            with self.env():
                r = self.h["send"](**args)
            self.assertEqual(r["status"], "NETWORK_FAILURE")
        self.assertEqual(self.counts(IK_C), {"WAITING_KEYS": 1, "EXPIRED": 0})

    def test_not_in_contacts_and_bad_arg_not_queued(self):
        self.open_ok()
        self.drop_listener()
        self.assertEqual(self.code_of(contact=IK_X.hex(), text="x"), "NOT_IN_CONTACTS")
        self.assertEqual(self.counts(IK_X), {"WAITING_KEYS": 0, "EXPIRED": 0})
        self.assertEqual(self.code_of(contact=IK_B.hex(), text=""), "BAD_ARG")
        self.assertEqual(self.counts(), {"WAITING_KEYS": 0, "EXPIRED": 0})

    def test_terminal_has_priority(self):
        # freezing (item 7) with Tor unavailable: into the queue, QUEUED_TERMINAL
        self.open_ok()
        self.drop_listener()
        retry = self.state.outgoing.retry
        for _ in range(outbox.MAX_CONTACT_ERRORS):
            retry.record_crypto_error(IK_B, wire.T_ERR_KEY_LOST)
        self.assertEqual(self.send()["status"], "QUEUED_TERMINAL")
        self.assertEqual(self.counts(), {"WAITING_KEYS": 1, "EXPIRED": 0})

    def test_tor_back_delivers_from_queue(self):
        self.open_ok()
        self.drop_listener()
        self.assertEqual(self.send(text="from the queue"), self.NET_FAIL)
        self.assertEqual(self.sent, [])
        # the repeated publication (send after 10 s) — "Tor is available again", the queue is processed
        self.t += core_entry.PUBLISH_RETRY_MS
        core_entry._retry_publish(self.state)
        self.assertIsNotNone(self.state.listener)
        self.assertTrue(self.wait_for(
            lambda: self.counts() == {"WAITING_KEYS": 0, "EXPIRED": 0}))
        self.assertEqual(self.received.plaintext, "from the queue".encode("utf-8"))

    def test_timer_drains_after_tor_down(self):
        self.open_ok()
        self.drop_listener()
        self.assertEqual(self.send(), self.NET_FAIL)
        self.tick()                                      # the queue-processing timer
        self.assertTrue(self.wait_for(
            lambda: self.counts() == {"WAITING_KEYS": 0, "EXPIRED": 0}))

    def test_timer_restores_tor_while_pending(self):
        # the timer restores Tor by itself, while there are rows in the queue
        self.open_ok()
        self.drop_listener()
        self.assertEqual(self.send(), self.NET_FAIL)
        # the sender fails: the row remains in the queue, only the restoration of Tor is checked
        self.mode = "fail"
        self.assertEqual(self.counts(), {"WAITING_KEYS": 1, "EXPIRED": 0})
        self.t += core_entry.PUBLISH_RETRY_MS
        self.tick()
        self.assertIsNotNone(self.state.listener)

    def test_timer_restore_throttled_to_retry_interval(self):
        self.open_ok()
        self.drop_listener()
        self.assertEqual(self.send(), self.NET_FAIL)
        # without this the sender would deliver the row at the first tick, and there would be nothing to restore;
        # here only the pause of the repeat of the publication is checked
        self.mode = "fail"
        self.assertEqual(self.counts(), {"WAITING_KEYS": 1, "EXPIRED": 0})
        self.tick()                                      # too early: there is no pause yet
        self.assertIsNone(self.state.listener)
        self.t += core_entry.PUBLISH_RETRY_MS - 1
        self.tick()
        self.assertIsNone(self.state.listener)
        self.t += 1
        self.tick()
        self.assertIsNotNone(self.state.listener)

    def test_timer_restarts_socks_while_pending(self):
        # the timer restarts the second Tor process too (the SOCKS for sending), while there are rows in the queue
        self.open_ok()
        self.assertEqual(len(self.socks), 1)
        self.socks[0]._proc = mock.Mock(poll=mock.Mock(return_value=1))   # the process has terminated
        self.mode = "fail"
        self.socks_fail = True                           # a restart from send itself will not succeed
        self.assertEqual(self.send(), self.NET_FAIL)
        self.assertEqual(len(self.socks), 2)             # one restart attempt in send
        self.socks_fail = False
        self.assertFalse(core_entry._socks_available(self.state))
        self.assertEqual(self.counts(), {"WAITING_KEYS": 1, "EXPIRED": 0})
        self.t += core_entry.SOCKS_RETRY_MS
        self.tick()
        self.assertEqual(len(self.socks), 3)             # the timer started a new process
        self.assertTrue(core_entry._socks_available(self.state))

    def test_timer_no_restore_without_pending(self):
        # without rows in the queue the Tor timer does not touch anything
        self.open_ok()
        self.drop_listener()
        self.t += core_entry.PUBLISH_RETRY_MS
        self.tick()
        self.assertIsNone(self.state.listener)
        self.assertEqual(self.counts(), {"WAITING_KEYS": 0, "EXPIRED": 0})


class NotifyRace(Base):
    """A race of the outcome of send: a pass that finished on an empty queue must not give
    NETWORK_FAILURE to a wait that is not yet armed (add_waiter -> enqueue -> arm -> kick -> wait)."""

    def outgoing(self):
        return core_entry.Outgoing(None, None, None, None)

    def test_notify_contact_removed(self):
        # notify_contact was replaced by end_pass
        self.assertFalse(hasattr(core_entry.Outgoing, "notify_contact"))

    def test_end_pass_with_rekick_returns_true_and_keeps_waiters(self):
        # there is a repeated start: the pass does not end, the armed wait is not touched
        out = self.outgoing()
        msg_id = b"\x01" * 16
        w = out.add_waiter(msg_id, IK_B)
        out.arm(msg_id)
        out.running.add(IK_B)
        out.rekick.add(IK_B)
        self.assertTrue(out.end_pass(IK_B, core_entry.SEND_NETWORK_FAILURE))
        self.assertIsNone(w.code)
        self.assertFalse(w.event.is_set())
        self.assertIn(IK_B, out.running)
        self.assertNotIn(IK_B, out.rekick)

    def test_end_pass_discards_running(self):
        out = self.outgoing()
        out.running.add(IK_B)
        self.assertFalse(out.end_pass(IK_B, None))
        self.assertNotIn(IK_B, out.running)

    def test_unarmed_ignores_end_pass(self):
        out = self.outgoing()
        msg_id = b"\x01" * 16
        w = out.add_waiter(msg_id, IK_B)
        self.assertFalse(w.armed)
        out.end_pass(IK_B, core_entry.SEND_NETWORK_FAILURE)
        self.assertIsNone(w.code)
        self.assertFalse(w.event.is_set())
        out.arm(msg_id)
        self.assertTrue(w.armed)
        out.end_pass(IK_B, core_entry.SEND_NETWORK_FAILURE)
        self.assertEqual(w.code, core_entry.SEND_NETWORK_FAILURE)
        self.assertTrue(w.event.is_set())

    def test_end_pass_only_matching_contact(self):
        out = self.outgoing()
        w_b = out.add_waiter(b"\x01" * 16, IK_B)
        w_c = out.add_waiter(b"\x02" * 16, IK_C)
        out.arm(b"\x01" * 16)
        out.arm(b"\x02" * 16)
        out.end_pass(IK_B, core_entry.SEND_NETWORK_FAILURE)
        self.assertEqual(w_b.code, core_entry.SEND_NETWORK_FAILURE)
        self.assertIsNone(w_c.code)

    def test_per_message_notify_before_arm_is_kept(self):
        out = self.outgoing()
        msg_id = b"\x01" * 16
        w = out.add_waiter(msg_id, IK_B)
        out.notify(msg_id, "SENT")                       # an individual notification — and without arm
        self.assertEqual(w.code, "SENT")
        self.assertTrue(w.event.is_set())
        out.arm(msg_id)
        out.end_pass(IK_B, core_entry.SEND_NETWORK_FAILURE)
        self.assertEqual(w.code, "SENT")               # the first code wins

    def test_close_sets_unarmed_waiters(self):
        out = self.outgoing()
        w = out.add_waiter(b"\x01" * 16, IK_B)
        self.assertFalse(w.armed)
        out.close()
        self.assertEqual(w.code, core_entry.SEND_NETWORK_FAILURE)
        self.assertTrue(w.event.is_set())

    def test_concurrent_pass_before_enqueue_does_not_fail_send(self):
        # a parallel pass finished on an empty queue right before the row was queued
        self.open_ok()
        real = core_entry._enqueue_in_node
        state = self.state

        def racing(*args, **kw):
            # the pass finished on an empty queue before the row was queued
            state.outgoing.end_pass(IK_B, None)
            return real(*args, **kw)

        with mock.patch.object(core_entry, "_enqueue_in_node", racing):
            r = self.send()
        self.assertEqual(r["status"], "SENT")
        self.assertEqual(self.counts(), {"WAITING_KEYS": 0, "EXPIRED": 0})


class SocksProcess(Base):
    """Step 3: the second Tor process (SocksTor) per node — only for sending."""

    def test_port_differs_from_listener_and_nonzero(self):
        self.open_ok()
        self.assertEqual(len(self.socks), 1)
        port = self.state.socks_port
        self.assertIsInstance(port, int)
        self.assertNotEqual(port, 0)
        self.assertIsNotNone(self.state.listener.port)
        self.assertNotEqual(port, self.state.listener.port)
        sender = core_entry._default_sender_factory(self.state)
        self.assertIsInstance(sender, onion_transport.OnionSender)
        self.assertEqual(sender._port, port)

    def test_close_node_stops_process(self):
        self.open_ok()
        fake = self.socks[0]
        with self.env():
            self.assertEqual(self.h["close_node"](), {})
        self.assertEqual(fake.stopped, 1)
        self.assertIsNone(fake.sock)
        self.assertIsNone(self.state.socks)
        self.assertIsNone(self.state.socks_port)

    def test_autoclose_stops_process(self):
        self.open_ok()
        fake = self.socks[0]
        core_entry._autoclose_node(self.state)
        self.assertEqual(fake.stopped, 1)
        self.assertIsNone(self.state.socks)
        self.assertIsNone(self.state.socks_port)
        self.assertFalse(self.state.node_open())

    def test_start_failure_keeps_receiver(self):
        self.socks_fail = True
        self.open_ok()                                   # open_node: {} — the node is open
        self.assertTrue(self.state.node_open())
        self.assertIsNotNone(self.state.listener)        # the listener works
        self.assertIsNone(self.state.socks)
        self.assertEqual(self.socks[0].stopped, 1)       # the failed process is stopped
        # a failure of the second SOCKS process — into the queue, NETWORK_FAILURE
        self.assertEqual(self.send(text="x"), {"status": "NETWORK_FAILURE",
                                               "text": ui_texts.SEND_NETWORK_FAILURE})
        self.assertEqual(self.counts(), {"WAITING_KEYS": 1, "EXPIRED": 0})   # the row is in the queue
        self.assertIsNotNone(self.state.listener)
        self.assertEqual(self.sent, [])                  # send does not wait for the parsing, there is no network

    def test_restart_throttled_then_send(self):
        self.socks_fail = True
        self.open_ok()
        self.assertEqual(len(self.socks), 1)
        self.socks_fail = False
        self.t += core_entry.SOCKS_RETRY_MS - 1
        # a contact without a pool: "Tor is available again" below does not touch the send wait for IK_B
        self.assertEqual(self.send(contact=IK_C, text="x")["status"], "NETWORK_FAILURE")
        self.assertEqual(self.counts(IK_C), {"WAITING_KEYS": 1, "EXPIRED": 0})
        self.assertEqual(len(self.socks), 1)             # too early: there is no start
        self.t += 1
        self.assertEqual(self.send()["status"], "SENT")  # the start, then the sending
        self.assertEqual(len(self.socks), 2)
        self.assertIsNotNone(self.state.socks)
        self.assertEqual(self.counts(), {"WAITING_KEYS": 0, "EXPIRED": 0})
        self.assertEqual(self.counts(IK_C), {"WAITING_KEYS": 1, "EXPIRED": 0})   # waits for keys

    def test_dead_process_restarted(self):
        self.open_ok()
        self.socks[0]._proc = mock.Mock(poll=mock.Mock(return_value=1))   # the process has terminated
        self.assertEqual(self.send()["status"], "SENT")
        self.assertEqual(len(self.socks), 2)
        self.assertEqual(self.socks[0].stopped, 1)

    def test_port_equal_to_listener_rejected(self):
        self.open_ok()
        self.state.socks_factory = lambda: FakeSocks(port=self.state.listener.port)
        self.assertFalse(core_entry._start_socks(self.state))
        self.assertIsNone(self.state.socks)
        self.assertIsNone(self.state.socks_port)

    def _make_dead(self):
        """Open the node, "kill" the current SOCKS process and pass the threshold of the repeated start."""
        self.open_ok()
        self.socks[0]._proc = mock.Mock(poll=mock.Mock(return_value=1))
        self.t += core_entry.SOCKS_RETRY_MS

    def test_concurrent_ensure_socks_starts_one_process(self):
        self._make_dead()
        entered = threading.Event()
        release = threading.Event()
        created = []

        class BlockingSocks(FakeSocks):
            def start(inner):
                entered.set()
                release.wait(10)
                return super().start()

        def factory():
            s = BlockingSocks()
            created.append(s)
            return s

        self.state.socks_factory = factory
        results = []

        def run():
            results.append(core_entry._ensure_socks(self.state))

        threads = [threading.Thread(target=run, name="ensure-%d" % i) for i in range(2)]
        try:
            threads[0].start()
            self.assertTrue(entered.wait(5))
            threads[1].start()
            time.sleep(0.2)                              # the second thread reached the lock
        finally:
            release.set()
        for th in threads:
            th.join(10)
        self.assertFalse(any(th.is_alive() for th in threads))
        self.assertEqual(len(created), 1)                # exactly one new process
        self.assertEqual(results, [True, True])
        self.assertIs(self.state.socks, created[0])

    def test_ensure_socks_holds_tor_lock(self):
        self._make_dead()
        real = core_entry._start_socks
        owned = []

        def wrapper(*args, **kw):
            owned.append(self.state.tor_lock._is_owned())
            return real(*args, **kw)

        with mock.patch.object(core_entry, "_start_socks", wrapper):
            self.assertTrue(core_entry._ensure_socks(self.state))
        self.assertEqual(owned, [True])

    def test_on_tor_back_called_outside_lock(self):
        self._make_dead()
        owned = []

        def fake_back(*args, **kw):
            owned.append(self.state.tor_lock._is_owned())

        with mock.patch.object(core_entry, "_on_tor_back", fake_back):
            self.assertTrue(core_entry._ensure_socks(self.state))
        self.assertEqual(owned, [False])                 # called exactly once and without the lock

    def test_default_factory(self):
        st = core_entry.CoreState()
        self.assertIs(core_entry._socks_factory_for(st), core_entry._default_socks_factory)
        st.tor_factory = lambda seed: FakeTor(seed)      # the substituted Tor of the node — without a second tor
        self.assertIsNone(core_entry._socks_factory_for(st))
        obj = core_entry._default_socks_factory()        # is not started
        self.assertIsInstance(obj, onion_transport.SocksTor)
        self.assertIsNone(obj.socks_port)


if __name__ == "__main__":
    unittest.main()
