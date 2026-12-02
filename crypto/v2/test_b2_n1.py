"""N1 (the incoming path): the listener after open_node, send, TOFU with a timeout, the routing into Link.
A fake Tor factory; there is no real Tor and no external network."""

import os
import shutil
import tempfile
import threading
import time
import unittest
from unittest import mock

import card
import core_entry
import core_ipc
import ed25519_lib
import link
import onion_transport
import storage
import ui_texts

PASSWORD = "test-node-password-12"
SALT = bytes(range(16))
SEEDS = (bytes(range(32)), bytes(range(32, 64)))
IK_B = bytes(range(32))
# A contact in the address book: send with Tor unavailable queues the message for it.
IK_K = ed25519_lib.public_from_seed(bytes(range(64, 96)))
ONION_K = card.onion_address_from_pubkey(ed25519_lib.public_from_seed(bytes(range(180, 212))))
EMPTY = {"WAITING_KEYS": 0, "EXPIRED": 0}
QUEUED_ONE = {"WAITING_KEYS": 1, "EXPIRED": 0}
NET_FAIL = {"status": "NETWORK_FAILURE", "text": ui_texts.SEND_NETWORK_FAILURE}


class FakeTor:
    def __init__(self, onion_seed):
        self.onion_seed = onion_seed
        self.started = 0
        self.stopped = 0
        self.published = 0

    def start(self):
        self.started += 1

    def stop(self):
        self.stopped += 1

    def publish(self, ports=None):
        self.published += 1
        return "fakeservice"


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="myrt-n1-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "store.db")
        self.tors = []
        self.state = core_entry.CoreState()
        self.state.tor_factory = self._factory
        self.addCleanup(self.state.close_all)
        self.h = core_entry.handlers(self.state)

    def _factory(self, onion_seed):
        t = FakeTor(bytes(onion_seed))
        self.tors.append(t)
        return t

    def env(self):
        return mock.patch.dict(os.environ, {"MYRTANA_STORE_PATH": self.path})

    def open_ok(self):
        store = storage.KeyStore.create(self.path, PASSWORD, salt=SALT, node_seeds=SEEDS)
        try:
            store.address_book_add(IK_K, ONION_K, "Kate", 1)
        finally:
            store.close()
        with self.env():
            self.assertEqual(self.h["open_node"](password=PASSWORD), {})

    def code_of(self, cmd, **args):
        with self.env(), self.assertRaises(core_ipc.CoreError) as cm:
            self.h[cmd](**args)
        return cm.exception.code

    def send_msg(self):
        """send to a contact from the address book: the reply-dictionary or the code of CoreError (a string)."""
        try:
            with self.env():
                r = self.h["send"](contact=IK_K.hex(), text="hello")
                return {k: v for k, v in r.items() if k != "msg_id"}   # msg_id — in test_core_send_msg_id
        except core_ipc.CoreError as e:
            return e.code

    def counts(self):
        with self.env():
            return self.h["queue"](contact=IK_K.hex())["counts"]


class ListenerTests(Base):
    def test_listener_params_and_publish_once(self):
        storage.KeyStore.create(self.path, PASSWORD, salt=SALT, node_seeds=SEEDS).close()
        with mock.patch.object(onion_transport, "OnionListener",
                               wraps=onion_transport.OnionListener) as spy, self.env():
            self.h["open_node"](password=PASSWORD)
        self.assertEqual(spy.call_count, 1)
        kw = spy.call_args.kwargs
        self.assertEqual(kw["max_connections"], 64)
        self.assertEqual(kw["read_timeout"], 20)
        self.assertTrue(callable(kw["route"]))
        self.assertEqual(len(self.tors), 1)
        self.assertEqual(self.tors[0].published, 1)
        self.assertIsNotNone(self.state.listener)


class SendTests(Base):
    def test_send_node_closed(self):
        self.assertEqual(self.code_of("send"), "NODE_NOT_OPEN")

    def test_send_open_with_listener_bad_arg(self):
        # N2 (step 1): the stub NOT_IMPLEMENTED is removed; without contact/text — BAD_ARG.
        self.open_ok()
        self.assertIsNotNone(self.state.listener)
        self.assertEqual(self.code_of("send"), "BAD_ARG")

    def test_send_without_tor(self):
        # Tor is unavailable — into the queue, NETWORK_FAILURE
        self.open_ok()
        tor, self.state.tor = self.state.tor, None
        self.addCleanup(tor.stop)
        self.assertEqual(self.counts(), EMPTY)
        self.assertEqual(self.send_msg(), NET_FAIL)
        self.assertEqual(self.counts(), QUEUED_ONE)

    def test_send_without_listener(self):
        self.open_ok()
        self.state.listener.stop()
        self.state.listener = None
        self.assertEqual(self.send_msg(), NET_FAIL)
        self.assertEqual(self.counts(), QUEUED_ONE)

    def test_send_without_tor_bad_arg_not_queued(self):
        # the checks of the arguments — before the queue: BAD_ARG, there are no rows
        self.open_ok()
        self.state.listener.stop()
        self.state.listener = None
        self.assertEqual(self.code_of("send"), "BAD_ARG")
        self.assertEqual(self.counts(), EMPTY)

    def test_send_does_not_touch_queue(self):
        self.open_ok()
        with self.env():
            before = self.h["pending_hard_reset"]()
        self.code_of("send")
        with self.env():
            self.assertEqual(self.h["pending_hard_reset"](), before)


class PublishFailTests(Base):
    def test_publish_failure_keeps_node_open(self):
        """A failure of publish: the node is open, Tor is started, there is no listener."""
        with mock.patch.object(FakeTor, "publish", side_effect=RuntimeError("secret-publish")):
            self.open_ok()
        self.assertTrue(self.state.node_open())
        self.assertIsNotNone(self.state.tor)
        self.assertIsNone(self.state.listener)
        self.assertEqual(self.send_msg(), NET_FAIL)          # it was TOR_UNAVAILABLE
        self.assertEqual(self.counts(), QUEUED_ONE)
        with self.env():
            self.assertEqual(self.h["close_node"](), {})
        self.assertFalse(self.state.node_open())

    def test_tor_start_failure_still_closes_node(self):
        """A failure of the start of Tor (not publish): TOR_START_FAILED, the node is closed — the behaviour is kept."""
        with mock.patch.object(FakeTor, "start", side_effect=RuntimeError("secret-start")):
            storage.KeyStore.create(self.path, PASSWORD, salt=SALT, node_seeds=SEEDS).close()
            self.assertEqual(self.code_of("open_node", password=PASSWORD), "TOR_START_FAILED")
        self.assertFalse(self.state.node_open())
        self.assertIsNone(self.state.tor)


class AutoCloseTests(Base):
    """The auto-closing of the node after 3 failed publications in a row; a pause of 10 s by state.clock()."""

    def setUp(self):
        super().setUp()
        self.t = 1_000_000
        self.state.clock = lambda: self.t
        self.calls = 0
        self.fail_left = 0

    def _publish(self, tor_self, ports=None):
        self.calls += 1
        if self.fail_left > 0:
            self.fail_left -= 1
            raise RuntimeError("secret-publish")
        return "fakeservice"

    def open_failing(self, fails):
        self.fail_left = fails
        with mock.patch.object(FakeTor, "publish", self._publish):
            self.open_ok()

    def send_after_pause(self, fails_left=None, args=True):
        """send after the pause PUBLISH_RETRY_MS: args=True — to a contact from the book (the reply-dictionary
        or the code of the error), args=False — without arguments (the code of the error)."""
        self.t += core_entry.PUBLISH_RETRY_MS
        if fails_left is not None:
            self.fail_left = fails_left
        with mock.patch.object(FakeTor, "publish", self._publish):
            return self.send_msg() if args else self.code_of("send")

    def test_one_failure_on_open(self):
        self.open_failing(1)
        self.assertTrue(self.state.node_open())
        self.assertIsNone(self.state.listener)
        self.assertEqual(self.state.publish_failures, 1)

    def test_two_failures_node_stays_open(self):
        self.open_failing(1)
        self.assertEqual(self.send_after_pause(1), NET_FAIL)     # it was TOR_UNAVAILABLE
        self.assertEqual(self.counts(), QUEUED_ONE)
        self.assertTrue(self.state.node_open())
        self.assertEqual(self.state.publish_failures, 2)

    def test_three_failures_autoclose(self):
        self.open_failing(1)
        self.assertEqual(self.send_after_pause(1), NET_FAIL)
        self.assertEqual(self.counts(), QUEUED_ONE)
        # the third failure: the node is closed before the queue — TOR_START_FAILED (not a code of send)
        self.assertEqual(self.send_after_pause(1), "TOR_START_FAILED")
        self.assertFalse(self.state.node_open())
        self.assertIsNone(self.state.tor)
        self.assertIsNone(self.state.listener)
        self.assertEqual(self.state.publish_failures, 0)
        self.assertEqual(self.tors[0].stopped, 1)

    def test_success_resets_counter(self):
        self.open_failing(1)
        self.assertEqual(self.send_after_pause(1), NET_FAIL)
        self.assertEqual(self.state.publish_failures, 2)
        # the third attempt succeeds: the counter is reset, the listener is there, send goes on
        self.assertEqual(self.send_after_pause(0, args=False), "BAD_ARG")   # N2: it was NOT_IMPLEMENTED
        self.assertEqual(self.state.publish_failures, 0)
        self.assertIsNotNone(self.state.listener)
        self.assertTrue(self.state.node_open())

    def test_pause_blocks_retry(self):
        self.open_failing(1)
        self.assertEqual(self.calls, 1)
        self.t += core_entry.PUBLISH_RETRY_MS - 1
        with mock.patch.object(FakeTor, "publish", self._publish):
            self.assertEqual(self.send_msg(), NET_FAIL)
            self.assertEqual(self.send_msg(), NET_FAIL)
        self.assertEqual(self.counts(), {"WAITING_KEYS": 2, "EXPIRED": 0})
        self.assertEqual(self.calls, 1)
        self.assertEqual(self.state.publish_failures, 1)

    def test_reopen_after_autoclose(self):
        self.open_failing(1)
        self.send_after_pause(1)
        self.assertEqual(self.send_after_pause(1), "TOR_START_FAILED")
        self.assertFalse(self.state.node_open())
        with self.env():
            self.assertEqual(self.h["open_node"](password=PASSWORD), {})
        self.assertTrue(self.state.node_open())
        self.assertIsNotNone(self.state.listener)
        self.assertEqual(self.state.publish_failures, 0)


class TofuTests(unittest.TestCase):
    def test_hanging_fn_false_in_time(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def hang(ik, sn):
            release.wait(5)
            return True
        with mock.patch.object(link, "TOFU_TIMEOUT_S", 0.3):
            t0 = time.monotonic()
            r = link._confirm_with_timeout(hang, IK_B, "sn", link.TOFU_TIMEOUT_S)
            dt = time.monotonic() - t0
        self.assertIs(r, False)
        self.assertGreaterEqual(dt, 0.25)
        self.assertLess(dt, 2.0)

    def test_true(self):
        self.assertIs(link._confirm_with_timeout(lambda a, b: True, IK_B, "sn", 1.0), True)

    def test_exception_false(self):
        def boom(a, b):
            raise RuntimeError("x")
        self.assertIs(link._confirm_with_timeout(boom, IK_B, "sn", 1.0), False)

    def test_non_true_false(self):
        for v in (1, "yes", None, [1]):
            self.assertIs(link._confirm_with_timeout(lambda a, b, v=v: v, IK_B, "sn", 1.0), False)

    def test_link_tofu_confirm_uses_module_timeout(self):
        lnk = link.Link(node=mock.Mock(), store=mock.Mock(), bob=mock.Mock(),
                        confirm_tofu=lambda ik, sn: threading.Event().wait(5),
                        own_ik=bytes(range(100, 132)))
        with mock.patch.object(link, "TOFU_TIMEOUT_S", 0.3):
            t0 = time.monotonic()
            self.assertIs(lnk._tofu_confirm(IK_B), False)
            self.assertLess(time.monotonic() - t0, 2.0)

    def test_link_tofu_confirm_ok(self):
        lnk = link.Link(node=mock.Mock(), store=mock.Mock(), bob=mock.Mock(),
                        confirm_tofu=lambda ik, sn: True, own_ik=bytes(range(100, 132)))
        self.assertIs(lnk._tofu_confirm(IK_B), True)

    def test_link_tofu_confirm_none(self):
        lnk = link.Link(node=mock.Mock(), store=mock.Mock(), bob=mock.Mock())
        self.assertIs(lnk._tofu_confirm(IK_B), False)


class RouteTests(unittest.TestCase):
    def _state(self):
        st = mock.Mock()
        st.node.run = lambda fn: fn(None)
        st.clock = lambda: 123456
        return st

    def test_packet_reaches_link_route(self):
        calls = []

        class FakeLink:
            def route(self, data, system_time):
                calls.append((bytes(data), system_time))
                return None
        route = core_entry._make_route(self._state(), FakeLink())
        pkt = b"\x04" + bytes(20)  # the type REQ_CONTACT
        self.assertIsNone(route(pkt))
        self.assertEqual(calls, [(pkt, 123456)])

    def test_ack_reply_bytes(self):
        class D:
            ack = b"ACKBYTES"

        class FakeLink:
            def route(self, data, system_time):
                return D()
        route = core_entry._make_route(self._state(), FakeLink())
        self.assertEqual(route(b"\x01"), b"ACKBYTES")


if __name__ == "__main__":
    unittest.main()
