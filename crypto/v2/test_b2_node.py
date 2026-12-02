"""Package D, step B: the node layer (node_layer). The storage is real, in a temporary folder.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_node -v
"""

import concurrent.futures
import os
import shutil
import tempfile
import threading
import time
import unittest
from unittest import mock

import node_layer as nl
import storage

PASSWORD = "test-password-7731-step-B"
WRONG = "wrong-password-0042"
SALT = bytes(range(16))  # for tests only: speeds up creation, as in the other tests
JOIN_TIMEOUT = 60


class NodeTestBase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="myrt-node-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "store.db")
        storage.KeyStore.create(self.path, PASSWORD, salt=SALT).close()
        self.node = nl.NodeLayer()
        self.addCleanup(self.node.close)


class LifecycleTests(NodeTestBase):
    def test_open_close_reopen(self):
        self.node.open(self.path, PASSWORD)
        self.assertTrue(self.node.is_open())
        self.node.close()
        self.assertFalse(self.node.is_open())
        self.node.open(self.path, PASSWORD)
        self.assertTrue(self.node.is_open())

    def test_command_before_open_refused(self):
        with self.assertRaises(nl.NodeError) as cm:
            self.node.run(lambda s: None)
        self.assertEqual(cm.exception.code, "NODE_NOT_OPEN")

    def test_command_after_close_refused(self):
        self.node.open(self.path, PASSWORD)
        self.node.close()
        with self.assertRaises(nl.NodeError) as cm:
            self.node.run(lambda s: None)
        self.assertEqual(cm.exception.code, "NODE_NOT_OPEN")

    def test_double_open_refused(self):
        self.node.open(self.path, PASSWORD)
        with self.assertRaises(nl.NodeError) as cm:
            self.node.open(self.path, PASSWORD)
        self.assertEqual(cm.exception.code, "NODE_ALREADY_OPEN")

    def test_close_twice_is_safe(self):
        self.node.open(self.path, PASSWORD)
        self.node.close()
        self.node.close()

    def test_context_manager_closes(self):
        with nl.NodeLayer() as n:
            n.open(self.path, PASSWORD)
            self.assertTrue(n.is_open())
        self.assertFalse(n.is_open())

    def test_close_during_long_command_waits_then_closes(self):
        self.node.open(self.path, PASSWORD)
        started = threading.Event()
        result = {}

        def slow(store):
            started.set()
            time.sleep(0.3)
            return "done"

        def caller():
            result["v"] = self.node.run(slow)

        t = threading.Thread(target=caller)
        t.start()
        self.assertTrue(started.wait(JOIN_TIMEOUT))
        self.node.close()  # waits until the command in the node thread finishes
        t.join(JOIN_TIMEOUT)
        self.assertFalse(t.is_alive(), "the calling thread hung")
        self.assertEqual(result.get("v"), "done")
        self.assertFalse(self.node.is_open())

    def test_close_from_owner_thread_refused(self):
        self.node.open(self.path, PASSWORD)
        with self.assertRaises(nl.NodeError) as cm:
            self.node.run(lambda s: self.node.close())
        self.assertEqual(cm.exception.code, "NODE_BUSY")
        self.assertTrue(self.node.is_open(), "a refusal must not close the storage")


class OpenErrorTests(NodeTestBase):
    def test_wrong_password_code_and_no_secret_in_text(self):
        with self.assertRaises(nl.NodeError) as cm:
            self.node.open(self.path, WRONG)
        self.assertEqual(cm.exception.code, "WRONG_PASSWORD")
        self.assertNotIn(WRONG, str(cm.exception))
        self.assertNotIn(WRONG, repr(cm.exception))
        self.assertFalse(self.node.is_open())

    def test_missing_file_code(self):
        with self.assertRaises(nl.NodeError) as cm:
            self.node.open(os.path.join(self.dir, "no-such.db"), PASSWORD)
        self.assertEqual(cm.exception.code, "NO_STORE_FILE")

    def test_storage_error_code(self):
        with mock.patch.object(storage.KeyStore, "open",
                               side_effect=storage.CorruptedStoreError("storage details")):
            with self.assertRaises(nl.NodeError) as cm:
                self.node.open(self.path, PASSWORD)
        self.assertEqual(cm.exception.code, "STORAGE_ERROR")
        self.assertNotIn("storage details", str(cm.exception))
        self.assertIsNone(self.node._owner)

    def test_internal_error_code_hides_text(self):
        with mock.patch.object(storage.KeyStore, "open",
                               side_effect=RuntimeError("secret-in-exception-text")):
            with self.assertRaises(nl.NodeError) as cm:
                self.node.open(self.path, PASSWORD)
        self.assertEqual(cm.exception.code, "INTERNAL")
        self.assertNotIn("secret-in-exception-text", str(cm.exception))
        self.assertIsNone(self.node._owner, "the owning thread must be stopped")

    def test_failed_open_leaves_node_closed_and_reusable(self):
        with self.assertRaises(nl.NodeError):
            self.node.open(self.path, WRONG)
        self.assertIsNone(self.node._owner)
        self.node.open(self.path, PASSWORD)
        self.assertTrue(self.node.is_open())


class RaceAndErrorTests(NodeTestBase):
    def test_bad_password_type_code(self):
        with self.assertRaises(nl.NodeError) as cm:
            self.node.open(self.path, "")
        self.assertEqual(cm.exception.code, "BAD_PASSWORD")
        self.assertFalse(self.node.is_open())

    def test_storage_error_in_command_wrapped(self):
        self.node.open(self.path, PASSWORD)

        def bad(store):
            raise storage.CorruptedStoreError("internal storage text")
        with self.assertRaises(nl.NodeError) as cm:
            self.node.run(bad)
        self.assertEqual(cm.exception.code, "STORAGE_ERROR")
        self.assertNotIn("internal text", str(cm.exception))
        self.assertTrue(self.node.is_open())

    def test_close_during_open_closes_store_in_owner_thread(self):
        """close() arrived while KeyStore.open is still running: the opening does not leave an open
        store; it is closed in the node thread, and open reports NODE_NOT_OPEN."""
        real_open = storage.KeyStore.open
        opened = []
        closer = {}

        def slow_open(path, password):
            store = real_open(path, password)
            opened.append((store, threading.get_ident()))
            t = threading.Thread(target=self.node.close)
            closer["t"] = t
            t.start()
            time.sleep(0.3)  # close() manages to reset the owner and waits for the node thread
            return store

        with mock.patch.object(storage.KeyStore, "open", side_effect=slow_open):
            with self.assertRaises(nl.NodeError) as cm:
                self.node.open(self.path, PASSWORD)
        closer["t"].join(JOIN_TIMEOUT)
        self.assertFalse(closer["t"].is_alive(), "close() hung")
        self.assertEqual(cm.exception.code, "NODE_NOT_OPEN")
        self.assertFalse(self.node.is_open())
        store, open_thread = opened[0]
        with self.assertRaises(storage.StorageError):
            store._db()  # the store is closed
        self.assertNotEqual(open_thread, threading.get_ident())


class BaseExceptionInOpenTests(NodeTestBase):
    """P2: an interruption (KeyboardInterrupt) during open does not leave an open store."""

    def test_interrupt_while_waiting_for_open_closes_store(self):
        real_result = concurrent.futures.Future.result
        real_open = storage.KeyStore.open
        opened = []
        state = {"interrupted": False}

        def spy_open(path, password):
            store = real_open(path, password)
            opened.append(store)
            return store

        def interrupting_result(fut, timeout=None):
            if not state["interrupted"]:
                state["interrupted"] = True
                real_result(fut, timeout)  # wait until the store has opened
                raise KeyboardInterrupt()  # and interrupt the wait in the calling thread
            return real_result(fut, timeout)

        with mock.patch.object(storage.KeyStore, "open", side_effect=spy_open),                 mock.patch.object(concurrent.futures.Future, "result", interrupting_result):
            with self.assertRaises(KeyboardInterrupt):
                self.node.open(self.path, PASSWORD)
        self.assertTrue(state["interrupted"])
        self.assertFalse(self.node.is_open())
        self.assertIsNone(self.node._owner)
        self.assertEqual(len(opened), 1)
        with self.assertRaises(storage.StorageError):
            opened[0]._db()  # the store is closed, no open connection remains

    def test_node_usable_after_interrupted_open(self):
        real_result = concurrent.futures.Future.result
        state = {"interrupted": False}

        def interrupting_result(fut, timeout=None):
            if not state["interrupted"]:
                state["interrupted"] = True
                real_result(fut, timeout)
                raise KeyboardInterrupt()
            return real_result(fut, timeout)

        with mock.patch.object(concurrent.futures.Future, "result", interrupting_result):
            with self.assertRaises(KeyboardInterrupt):
                self.node.open(self.path, PASSWORD)
        self.node.open(self.path, PASSWORD)
        self.assertTrue(self.node.is_open())


class OwnerThreadTests(NodeTestBase):
    def test_commands_run_in_owner_thread_not_caller(self):
        self.node.open(self.path, PASSWORD)
        caller = threading.get_ident()
        owner_ident = self.node.run(lambda s: threading.get_ident())
        self.assertNotEqual(owner_ident, caller)
        self.assertEqual(owner_ident, self.node._owner_ident)

    def test_store_passed_to_command_is_the_open_store(self):
        self.node.open(self.path, PASSWORD)
        self.assertIsInstance(self.node.run(lambda s: s), storage.KeyStore)

    def test_concurrent_callers_serialized_on_one_thread(self):
        self.node.open(self.path, PASSWORD)
        seen = []
        errors = []

        def worker():
            try:
                for _ in range(20):
                    seen.append(self.node.run(lambda s: threading.get_ident()))
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(JOIN_TIMEOUT)
            self.assertFalse(t.is_alive(), "the worker thread hung")
        self.assertEqual(errors, [])
        self.assertEqual(len(seen), 6 * 20)
        self.assertEqual(len(set(seen)), 1, "commands were not executed in one thread")

    def test_nested_call_from_owner_does_not_deadlock(self):
        self.node.open(self.path, PASSWORD)

        def outer(store):
            return self.node.run(lambda s: s is store)
        self.assertTrue(self.node.run(outer))

    def test_exception_from_command_propagates_and_node_works(self):
        self.node.open(self.path, PASSWORD)

        def bad(store):
            raise KeyError("expected command error")
        with self.assertRaises(KeyError):
            self.node.run(bad)
        self.assertTrue(self.node.is_open())
        self.assertEqual(self.node.pending_hard_reset_count(), 0)

    def test_store_closed_in_owner_thread(self):
        self.node.open(self.path, PASSWORD)
        store = self.node.run(lambda s: s)
        closed_in = []
        real_close = store.close

        def spy():
            closed_in.append(threading.get_ident())
            real_close()
        store.close = spy  # node.close() calls store.close through the node thread
        owner_ident = self.node._owner_ident  # after close() the field is reset
        self.node.close()
        self.assertEqual(closed_in, [owner_ident])
        with self.assertRaises(storage.StorageError):
            store._db()


class QueueAndResetTests(NodeTestBase):
    def test_empty_queue_counts_zero(self):
        self.node.open(self.path, PASSWORD)
        counts = self.node.queue_counts(os.urandom(storage.CONTACT_ID_LEN))
        self.assertEqual(counts, {storage.SQ_WAITING_KEYS: 0, storage.SQ_EXPIRED: 0})

    def test_no_pending_hard_reset_on_new_store(self):
        self.node.open(self.path, PASSWORD)
        self.assertEqual(self.node.pending_hard_reset_count(), 0)

    def test_queue_counts_requires_open(self):
        with self.assertRaises(nl.NodeError) as cm:
            self.node.queue_counts(os.urandom(storage.CONTACT_ID_LEN))
        self.assertEqual(cm.exception.code, "NODE_NOT_OPEN")


class SecretsTests(NodeTestBase):
    def test_repr_has_no_path_or_password(self):
        self.node.open(self.path, PASSWORD)
        text = repr(self.node) + str(self.node)
        self.assertNotIn(PASSWORD, text)
        self.assertNotIn(self.path, text)

    def test_module_does_not_log(self):
        path = os.path.join(os.path.dirname(os.path.abspath(nl.__file__)), "node_layer.py")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn("import logging", text)
        self.assertNotIn("print(", text)
        self.assertNotIn("import channel", text)
        self.assertNotIn("from channel", text)


if __name__ == "__main__":
    unittest.main()
