"""Package D, step B2: node creation in the core (create_node).

Tor is not started: the factory is substituted. The storage is real, in a temporary folder.
Run from crypto/v2:  .venv/Scripts/python.exe -m unittest test_b2_create_node -v
"""

import glob
import logging
import os
import shutil
import tempfile
import unittest
from unittest import mock

import bip39
import core_entry
import core_ipc
import derive
import storage
import ui_texts

PASSWORD = "test-node-password-12"
SHORT = "short-1"


class FakeTor:
    """Tor substitution: remembers the seed, does not start Tor."""

    def __init__(self, onion_seed):
        self.onion_seed = onion_seed
        self.onion_address = "fakeaddress.onion"
        self.started = 0
        self.stopped = 0

    def start(self):
        self.started += 1

    def stop(self):
        self.stopped += 1

    def publish(self, ports=None):
        self.published = getattr(self, "published", 0) + 1
        return "fakeservice"


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "store.db")
        self.tors = []
        self.state = core_entry.CoreState()
        self.state.tor_factory = self._factory
        self.addCleanup(self.state.close_all)
        self.h = core_entry.handlers(self.state)

    def _factory(self, onion_seed):
        tor = FakeTor(bytes(onion_seed))
        self.tors.append(tor)
        return tor

    def call(self, name, **kwargs):
        with mock.patch.dict(os.environ, {"MYRTANA_STORE_PATH": self.path}):
            return self.h[name](**kwargs)

    def files(self):
        return [p for p in glob.glob(self.path + "*") if os.path.isfile(p)]

    def read_all(self):
        data = b""
        for p in self.files():
            with open(p, "rb") as f:
                data += f.read()
        return data

    def expected_onion_seed(self, mnemonic):
        return derive.derive_seeds(derive.mnemonic_to_master_seed(mnemonic))[1]

    def code(self, name, **kwargs):
        with self.assertRaises(core_ipc.CoreError) as cm:
            self.call(name, **kwargs)
        return cm.exception.code


class CreateNodeTests(Base):
    def test_01_success(self):
        """Success: 12 words, correct checksum, file exists, node open."""
        r = self.call("create_node", password=PASSWORD)
        self.assertIsInstance(r, dict)
        self.assertIn("mnemonic", r)
        self.assertEqual(len(r["mnemonic"].split()), 12)
        bip39.mnemonic_to_entropy(r["mnemonic"])
        self.assertTrue(os.path.exists(self.path))
        self.assertEqual(self.call("pending_hard_reset")["count"], 0)

    def test_02_seeds(self):
        """Tor received onion_seed derived from the mnemonic."""
        r = self.call("create_node", password=PASSWORD)
        self.assertEqual(len(self.tors), 1)
        self.assertEqual(self.tors[0].onion_seed, self.expected_onion_seed(r["mnemonic"]))

    def test_03_daily_login(self):
        """After closing, the node opens with the password and the same onion_seed."""
        r = self.call("create_node", password=PASSWORD)
        if "close_node" in self.h:
            self.call("close_node")
        else:
            self.state.close_all()
        self.call("open_node", password=PASSWORD)
        self.assertEqual(len(self.tors), 2)
        self.assertEqual(self.tors[1].onion_seed, self.expected_onion_seed(r["mnemonic"]))
        self.assertEqual(self.tors[1].onion_seed, self.tors[0].onion_seed)

    def test_04_mnemonic_not_in_file(self):
        """The mnemonic line is not in the store bytes."""
        r = self.call("create_node", password=PASSWORD)
        self.state.close_all()
        data = self.read_all()
        self.assertTrue(data)
        self.assertNotIn(r["mnemonic"].encode("utf-8"), data)
        self.assertNotIn(r["mnemonic"].encode("ascii"), data)

    def test_05_mnemonic_not_in_log(self):
        """Neither password nor mnemonic in the log."""
        records = []

        class H(logging.Handler):
            def emit(self, record):
                try:
                    records.append(record.getMessage())
                except Exception:  # noqa: BLE001
                    records.append(str(record.msg) + str(record.args))

        root = logging.getLogger()
        handler = H(logging.DEBUG)
        old = root.level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        self.addCleanup(root.setLevel, old)
        self.addCleanup(root.removeHandler, handler)
        r = self.call("create_node", password=PASSWORD)
        text = "\n".join(records)
        self.assertNotIn(PASSWORD, text)
        self.assertNotIn(r["mnemonic"], text)

    def test_06_short_password(self):
        """Short password: PASSWORD_POLICY, no file, node closed."""
        self.assertEqual(self.code("create_node", password=SHORT), "PASSWORD_POLICY")
        self.assertFalse(os.path.exists(self.path))
        self.assertFalse(self.state.node_open())

    def test_07_store_exists(self):
        """File already exists: STORE_EXISTS, bytes unchanged."""
        storage.KeyStore.create(self.path, PASSWORD, salt=bytes(range(16))).close()
        with open(self.path, "rb") as f:
            before = f.read()
        self.assertEqual(self.code("create_node", password=PASSWORD), "STORE_EXISTS")
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), before)
        self.assertFalse(self.state.node_open())

    def test_08_not_string(self):
        """Password not a string: BAD_ARG."""
        self.assertEqual(self.code("create_node", password=123), "BAD_ARG")

    def test_09_already_open(self):
        """Node open: repeated creation gives NODE_ALREADY_OPEN, file intact."""
        self.call("create_node", password=PASSWORD)
        before = self.read_all()
        self.assertEqual(self.code("create_node", password=PASSWORD), "NODE_ALREADY_OPEN")
        self.assertEqual(self.read_all(), before)

    def test_10_unique_mnemonic(self):
        """Two mnemonics in different files differ."""
        a = self.call("create_node", password=PASSWORD)["mnemonic"]
        self.state.close_all()
        self.path = os.path.join(self.dir, "store2.db")
        b = self.call("create_node", password=PASSWORD)["mnemonic"]
        self.assertNotEqual(a, b)

    def test_11_password_not_in_reply(self):
        """No password in the response."""
        r = self.call("create_node", password=PASSWORD)
        self.assertIsInstance(r, dict)
        self.assertNotIn(PASSWORD, str(r))
        self.assertNotIn(PASSWORD, repr(r))
        for v in r.values():
            self.assertNotIn(PASSWORD, str(v))

    def test_12_warning_text(self):
        """Warning text matches ui_texts."""
        r = self.call("create_node", password=PASSWORD)
        self.assertEqual(r["warning"], ui_texts.MNEMONIC_WARNING)

    def _failing_state(self):
        """State where Tor fails on start()."""

        class BrokenTor(FakeTor):
            def start(self):
                raise RuntimeError("secret-tor")

        state = core_entry.CoreState()
        state.tor_factory = lambda onion_seed: BrokenTor(bytes(onion_seed))
        self.addCleanup(state.close_all)
        return state, core_entry.handlers(state)

    def _create_failing(self):
        state, h = self._failing_state()
        with mock.patch.dict(os.environ, {"MYRTANA_STORE_PATH": self.path}):
            with self.assertRaises(core_ipc.CoreError) as cm:
                h["create_node"](password=PASSWORD)
            return state, h, cm.exception

    def test_13_open_failure_removes_store(self):
        """Failure of opening after the file was created: TOR_START_FAILED, no files."""
        state, h, exc = self._create_failing()
        self.assertEqual(exc.code, "TOR_START_FAILED")
        self.assertNotIn("secret-tor", str(exc))
        self.assertFalse(os.path.exists(self.path))
        for suffix in ("-wal", "-shm", "-journal"):
            self.assertFalse(os.path.exists(self.path + suffix))
        self.assertEqual(self.files(), [])
        self.assertFalse(state.node_open())
        with mock.patch.dict(os.environ, {"MYRTANA_STORE_PATH": self.path}):
            with self.assertRaises(core_ipc.CoreError) as cm:
                h["pending_hard_reset"]()
        self.assertEqual(cm.exception.code, "NODE_NOT_OPEN")

    def test_14_retry_after_failure(self):
        """After the failure, repeated creation on the same path succeeds."""
        self._create_failing()
        self.assertFalse(os.path.exists(self.path))
        r = self.call("create_node", password=PASSWORD)
        self.assertEqual(len(r["mnemonic"].split()), 12)
        bip39.mnemonic_to_entropy(r["mnemonic"])
        self.assertTrue(os.path.exists(self.path))
        self.assertEqual(len(self.tors), 1)
        self.assertEqual(self.tors[0].onion_seed, self.expected_onion_seed(r["mnemonic"]))

    def test_16_creates_missing_store_dir(self):
        """Storage folder absent: create_node creates it; repeated open_node with the same path succeeds."""
        sub = os.path.join(self.dir, "Myrtana", "deep")
        self.path = os.path.join(sub, "keys.sqlite")
        self.assertFalse(os.path.isdir(sub))
        m = self.call("create_node", password=PASSWORD)["mnemonic"]
        self.assertTrue(os.path.isfile(self.path))
        self.call("close_node")
        self.assertFalse(self.state.node_open())
        self.call("open_node", password=PASSWORD)
        self.assertTrue(self.state.node_open())
        self.call("close_node")
        self.assertTrue(m)

    def test_17_open_does_not_create_dir(self):
        """open_node for a nonexistent folder: NO_STORE_FILE, folder not created."""
        sub = os.path.join(self.dir, "absent")
        self.path = os.path.join(sub, "keys.sqlite")
        self.assertEqual(self.code("open_node", password=PASSWORD), "NO_STORE_FILE")
        self.assertFalse(os.path.exists(sub))

    def test_18_unavailable_dir_is_storage_error(self):
        """Path unavailable (a file in place of the folder): STORAGE_ERROR, text without the path."""
        blocker = os.path.join(self.dir, "blocker")
        with open(blocker, "wb") as f:
            f.write(b"x")
        self.path = os.path.join(blocker, "keys.sqlite")
        code = self.code("create_node", password=PASSWORD)
        self.assertEqual(code, "STORAGE_ERROR")
        self.assertFalse(self.state.node_open())

    def test_15_uppercase_mnemonic_rejected(self):
        """Capital letters are not normalized: a mnemonic in upper case is rejected."""
        m = self.call("create_node", password=PASSWORD)["mnemonic"]
        self.assertEqual(m, m.lower())
        bip39.mnemonic_to_entropy(m)
        with self.assertRaises(ValueError):
            bip39.mnemonic_to_entropy(m.upper())


if __name__ == "__main__":
    unittest.main()
