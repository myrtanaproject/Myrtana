"""refusal to open a database with a version-1 contacts table (plaintext, without onion_index).

The storage.py code does not change. No network; secrets are not printed to the output.
"""
import hashlib
import logging
import os
import shutil
import sqlite3
import tempfile
import unittest

import test_fastsync  # noqa: F401  test hook synchronous
import storage

PW = "p134-correct-pass-" + "x" * 6
BAD_PW = "p134-wrong-pass-" + "y" * 6
SECRET_NAME = "SECRETNAME134"
SECRET_ONION = "a" * 56 + ".onion"
LOGGER = "myrtana.protocol"

V1_CONTACTS = """DROP TABLE contacts; CREATE TABLE contacts (
 ik BLOB PRIMARY KEY, onion_address TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL,
 added_at_ms INTEGER NOT NULL, ver INTEGER NOT NULL, row_mac BLOB NOT NULL);"""


def _sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class V1Refusal(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="t134_")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.v1 = os.path.join(self.dir, "v1.db")
        storage.KeyStore.create(self.v1, PW).close()
        c = sqlite3.connect(self.v1)
        c.executescript(V1_CONTACTS)
        c.execute("INSERT INTO contacts VALUES (?,?,?,?,?,?)",
                  (b"\x01" * 16, SECRET_ONION, SECRET_NAME, 1, 1, b"\x00" * 32))
        c.commit()
        c.close()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def _open_logged(self, pw):
        """(the exception, the list of log messages of myrtana.protocol)."""
        with self.assertLogs(LOGGER, level="DEBUG") as cm:
            logging.getLogger(LOGGER).debug("probe")   # so that assertLogs does not fail without records
            try:
                storage.KeyStore.open(self.v1, pw)
            except Exception as e:  # noqa: BLE001
                exc = e
            else:
                exc = None
        return exc, [r.getMessage() for r in cm.records if r.getMessage() != "probe"]

    def _no_secrets(self, texts):
        for t in texts:
            for s in (SECRET_NAME, SECRET_ONION, PW, BAD_PW, self.dir):
                self.assertNotIn(s, t)

    def test_1_correct_password_refused(self):
        with self.assertRaises(storage.CorruptedStoreError) as cm:
            storage.KeyStore.open(self.v1, PW)
        self.assertEqual(str(cm.exception),
                         "address book: unsupported table format version")
        self.assertIn("unsupported table format version", str(cm.exception))

    def test_2_wrong_password_refused(self):
        exc, _ = self._open_logged(BAD_PW)
        self.assertIsNotNone(exc)
        # fact: the version mark is checked after the KEK and meta_mac are derived, so with a wrong
        # password the refusal is WrongPasswordError, not CorruptedStoreError
        self.assertIsInstance(exc, storage.WrongPasswordError)
        self.assertNotIsInstance(exc, storage.CorruptedStoreError)

    def test_3_single_event_no_secrets(self):
        exc, msgs = self._open_logged(PW)
        self.assertIsInstance(exc, storage.CorruptedStoreError)
        self.assertEqual(msgs, [storage.STORE_INTEGRITY_FAILED])
        self._no_secrets(msgs)
        self._no_secrets([str(exc)])

    def test_3b_wrong_password_no_event(self):
        _, msgs = self._open_logged(BAD_PW)
        self.assertEqual(msgs, [])

    def test_4_file_unchanged(self):
        before = _sha(self.v1)
        for pw in (PW, BAD_PW):
            with self.assertRaises((storage.CorruptedStoreError, storage.WrongPasswordError)):
                storage.KeyStore.open(self.v1, pw)
            self.assertTrue(os.path.isfile(self.v1))
            self.assertEqual(_sha(self.v1), before)
        self.assertEqual(
            sorted(n for n in os.listdir(self.dir)), ["v1.db"])

    def test_5_new_store_opens_and_reopens(self):
        p = os.path.join(self.dir, "new.db")
        storage.KeyStore.create(p, PW).close()
        storage.KeyStore.open(p, PW).close()
        with self.assertLogs(LOGGER, level="DEBUG") as cm:
            logging.getLogger(LOGGER).debug("probe")
            storage.KeyStore.open(p, PW).close()
        self.assertEqual([r.getMessage() for r in cm.records], ["probe"])


if __name__ == "__main__":
    unittest.main()
