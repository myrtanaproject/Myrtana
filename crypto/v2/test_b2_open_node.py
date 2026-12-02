"""Package D, step B2: opening a node in the core (open_node, close_node, node commands).

Tor is not started: the factory is substituted. The storage is real, in a temporary folder.
Run from crypto/v2:  .venv/Scripts/python.exe -m unittest test_b2_open_node -v
"""

import logging
import os
import shutil
import tempfile
import unittest
from unittest import mock

import core_entry
import core_ipc
import derive
import storage
import tor_control

PASSWORD = "test-node-password-12"
WRONG = "wrong-node-password-34"
SALT = bytes(range(16))
SEEDS = (bytes(range(32)), bytes(range(32, 64)))
MNEMONIC = ("abandon abandon abandon abandon abandon abandon "
            "abandon abandon abandon abandon abandon about")


class FakeTor:
    """Tor substitution: remembers the seed, counts start/stop calls."""

    def __init__(self, onion_seed, fail_start=None):
        self.onion_seed = onion_seed
        self.onion_address = "fakeaddress.onion"
        self.fail_start = fail_start
        self.started = 0
        self.stopped = 0

    def start(self):
        self.started += 1
        if self.fail_start is not None:
            raise self.fail_start

    def stop(self):
        self.stopped += 1

    def publish(self, ports=None):
        self.published = getattr(self, "published", 0) + 1
        return "fakeservice"


class DeriveOnionTests(unittest.TestCase):
    def test_onion_from_seeds_matches_master(self):
        """Regression without an official vector: the address and the secret match the master path."""
        m = derive.mnemonic_to_master_seed(MNEMONIC)
        onion_seed = derive.derive_seeds(m)[1]
        keys = derive.derive_onion_keys(onion_seed)
        full = derive.derive_from_master_seed(m)
        self.assertEqual(keys.onion_address, full.onion_address)
        self.assertEqual(keys.onion_expanded_secret, full.onion_expanded_secret)

    def test_bad_seed_length(self):
        with self.assertRaises(ValueError):
            derive.derive_onion_keys(bytes(31))


class TorNodeTests(unittest.TestCase):
    def test_onion_seed_without_launch(self):
        """TorNode(onion_seed=...) computes the keys without starting Tor."""
        seed = SEEDS[1]
        node = tor_control.TorNode(onion_seed=seed)
        self.assertEqual(node._keys.onion_address,
                         derive.derive_onion_keys(seed).onion_address)

    def test_no_arguments(self):
        with self.assertRaises((tor_control.TorError, ValueError, TypeError)):
            tor_control.TorNode()


class OpenBase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="myrt-open-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "store.db")
        self.state = core_entry.CoreState()
        self.addCleanup(self.state.close_all)
        self.created = []
        self.fail_start = None
        self.state.tor_factory = self._factory
        self.h = core_entry.handlers(self.state)

    def _factory(self, onion_seed):
        tor = FakeTor(onion_seed, self.fail_start)
        self.created.append(tor)
        return tor

    def make_db(self, seeds=SEEDS):
        storage.KeyStore.create(self.path, PASSWORD, salt=SALT, node_seeds=seeds).close()

    def env(self, path=None):
        """The storage path is set only by an environment variable."""
        return mock.patch.dict(os.environ,
                               {"MYRTANA_STORE_PATH": self.path if path is None else path})

    def code_of(self, cmd, **args):
        with self.env(), self.assertRaises(core_ipc.CoreError) as cm:
            self.h[cmd](**args)
        return cm.exception

    def open_ok(self):
        self.make_db()
        with self.env():
            self.assertEqual(self.h["open_node"](password=PASSWORD), {})


class OpenNodeTests(OpenBase):
    def test_open_success(self):
        self.open_ok()
        self.assertEqual(len(self.created), 1)
        self.assertEqual(self.created[0].onion_seed, SEEDS[1])
        self.assertEqual(self.created[0].started, 1)
        r = self.h["pending_hard_reset"]()
        self.assertEqual(r["count"], 0)

    def test_wrong_password(self):
        self.make_db()
        e = self.code_of("open_node", password=WRONG)
        self.assertEqual(e.code, "WRONG_PASSWORD")
        self.assertNotIn(WRONG, str(e))
        self.assertEqual(self.code_of("pending_hard_reset").code, "NODE_NOT_OPEN")

    def test_old_store_without_seeds(self):
        self.make_db(seeds=None)
        e = self.code_of("open_node", password=PASSWORD)
        self.assertEqual(e.code, "NODE_NEEDS_MNEMONIC")
        self.assertEqual(self.created, [])
        self.assertEqual(self.code_of("pending_hard_reset").code, "NODE_NOT_OPEN")

    def test_already_open(self):
        self.open_ok()
        e = self.code_of("open_node", password=PASSWORD)
        self.assertEqual(e.code, "NODE_ALREADY_OPEN")

    def test_tor_start_failure(self):
        self.make_db()
        self.fail_start = RuntimeError("secret-inside")
        e = self.code_of("open_node", password=PASSWORD)
        self.assertEqual(e.code, "TOR_START_FAILED")
        self.assertNotIn("secret-inside", str(e))
        self.assertEqual(self.code_of("pending_hard_reset").code, "NODE_NOT_OPEN")

    def test_close_node(self):
        self.open_ok()
        self.assertEqual(self.h["close_node"](), {})
        self.assertGreaterEqual(self.created[0].stopped, 1)
        self.assertEqual(self.code_of("close_node").code, "NODE_NOT_OPEN")

    def test_bad_arguments(self):
        self.make_db()
        # without arguments BAD_ARG is produced by the Dispatcher (the channel path), not by a direct call
        reply = core_ipc.Dispatcher(self.h).handle(core_ipc.encode({"cmd": "open_node"}))
        self.assertEqual(core_ipc.decode(reply)["code"], "BAD_ARG")
        e = self.code_of("open_node", password=123)
        self.assertEqual(e.code, "BAD_ARG")
        with self.env(), self.assertRaises(TypeError):
            self.h["open_node"](password=PASSWORD, path=self.path)

    def test_path_argument_rejected(self):
        """An extra path field through the Dispatcher -> BAD_ARG; the node is not opened."""
        self.make_db()
        with self.env():
            reply = core_ipc.Dispatcher(self.h).handle(core_ipc.encode(
                {"cmd": "open_node", "password": PASSWORD, "path": "x"}))
        self.assertEqual(core_ipc.decode(reply)["code"], "BAD_ARG")
        self.assertEqual(self.created, [])
        self.assertEqual(self.code_of("pending_hard_reset").code, "NODE_NOT_OPEN")

    def test_no_store_file_hides_path(self):
        missing = os.path.join(self.dir, "unique-part-of-path", "no.sqlite")
        with self.env(missing), self.assertRaises(core_ipc.CoreError) as cm:
            self.h["open_node"](password=PASSWORD)
        self.assertEqual(cm.exception.code, "NO_STORE_FILE")
        self.assertNotIn("unique-part-of-path", str(cm.exception))
        self.assertNotIn(self.dir, str(cm.exception))

    def test_password_not_logged(self):
        records = []

        class H(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        root = logging.getLogger()
        handler = H(level=logging.DEBUG)
        old_level = root.level
        root.setLevel(logging.DEBUG)
        root.addHandler(handler)
        self.addCleanup(root.setLevel, old_level)
        self.addCleanup(root.removeHandler, handler)
        self.open_ok()
        self.h["close_node"]()
        self.code_of("open_node", password=WRONG)
        for msg in records:
            self.assertNotIn(PASSWORD, msg)
            self.assertNotIn(WRONG, msg)
            self.assertNotIn(self.path, msg)
            self.assertNotIn(os.path.basename(self.dir), msg)


class StorePathTests(unittest.TestCase):
    def test_default_store_path(self):
        d = core_entry.default_store_path()
        self.assertTrue(d)
        self.assertTrue(d.endswith(os.path.join("Myrtana", "keys.sqlite")))

    def test_store_path_env(self):
        v = "C:\\\u0442\u0435\u0441\u0442\\k.sqlite"
        self.assertEqual(core_entry.store_path(environ={"MYRTANA_STORE_PATH": v}), v)

    def test_store_path_fallback(self):
        # the empty environment is passed to default_store_path too: we compare with the same environment
        d = core_entry.default_store_path(environ={})
        self.assertEqual(core_entry.store_path(environ={}), d)
        self.assertEqual(core_entry.store_path(environ={"MYRTANA_STORE_PATH": ""}), d)


class NodeCommandTests(OpenBase):
    def test_commands_closed(self):
        self.assertEqual(self.code_of("pending_hard_reset").code, "NODE_NOT_OPEN")
        self.assertEqual(self.code_of("queue", contact="00" * 32).code, "NODE_NOT_OPEN")
        self.assertEqual(self.code_of("send").code, "NODE_NOT_OPEN")

    def test_send_without_args_bad_arg(self):
        # N2 (step 1): the NOT_IMPLEMENTED stub is removed; send without contact/text — BAD_ARG.
        self.open_ok()
        self.assertEqual(self.code_of("send").code, "BAD_ARG")

    def test_queue_bad_contact(self):
        self.open_ok()
        for bad in ("abc", "zz" * 32, "00" * 31):
            self.assertEqual(self.code_of("queue", contact=bad).code, "BAD_ARG")


if __name__ == "__main__":
    unittest.main()
