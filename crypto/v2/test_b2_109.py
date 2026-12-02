"""the send_queue table (storage.KeyStore.send_queue_*) and the state machine
Option A (outbox.SendQueue, 12.3, 11.5); decisions 1-5 of 107.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_109 -v
No network and no tor.exe. Time is injected through method parameters, no sleep.

A byte of the payload is altered in the DB file (after KeyStore is closed, a direct sqlite UPDATE of one
byte of the blob, row_mac not recomputed): KeyStore.open rejects the file on opening
(RowMacError from the row_mac check of all send_queue rows); the myrtana.protocol log has exactly
one STORE_INTEGRITY_FAILED event. When the substitution is made on an open store, the refusal comes from
send_queue_get (RowMacError).

Not covered: RetryCounters; there is no KAT for send_queue in crypto\\v2\\vectors.
"""

import logging
import os
import sqlite3
import tempfile
import unittest

import test_fastsync  # noqa: F401  test hook synchronous
import outbox
import storage

CID = bytes([1]) * 32
CID2 = bytes([2]) * 32
T0 = 1_794_700_000_000
DEADLINE = 518_400_000


def mid(n):
    return bytes([n]) * 16


class _Cap(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


class _Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "keys.sqlite")
        self.secret = os.urandom(24).hex()
        self.store = storage.KeyStore.create(self.path, self.secret)
        self._open = [self.store]
        self.addCleanup(self._close_all)
        self.q = outbox.SendQueue(self.store)

    def _close_all(self):
        for s in self._open:
            try:
                s.close()
            except Exception:
                pass

    def reopen(self):
        self.store.close()
        self.store = storage.KeyStore.open(self.path, self.secret)
        self._open.append(self.store)
        self.q = outbox.SendQueue(self.store)


class EnqueueTests(_Base):
    def test_enqueue_makes_waiting_row(self):
        self.q.enqueue(CID, mid(1), T0, b"payload-1")
        self.assertEqual(self.store.send_queue_list(CID),
                         [(mid(1), storage.SQ_WAITING_KEYS, T0)])
        self.assertEqual(self.q.pending(CID), [(mid(1), storage.SQ_WAITING_KEYS, T0)])
        self.assertEqual(self.store.send_queue_get(CID, mid(1)),
                         (storage.SQ_WAITING_KEYS, T0, b"payload-1"))
        self.assertEqual(self.q.pending(CID2), [])

    def test_duplicate_pair_rejected(self):
        self.q.enqueue(CID, mid(1), T0, b"a")
        with self.assertRaises(storage.KeyExistsError):
            self.q.enqueue(CID, mid(1), T0 + 1, b"b")


class SendTests(_Base):
    def test_sent_in_created_order_and_deleted(self):
        self.q.enqueue(CID, mid(3), T0 + 30, b"c")
        self.q.enqueue(CID, mid(1), T0 + 10, b"a")
        self.q.enqueue(CID, mid(2), T0 + 20, b"b")
        calls = []
        res = self.q.on_keys_received(CID, T0 + 100, lambda m, p: calls.append((m, p)))
        self.assertEqual(calls, [(mid(1), b"a"), (mid(2), b"b"), (mid(3), b"c")])
        self.assertEqual(res, [mid(1), mid(2), mid(3)])
        self.assertEqual(self.q.pending(CID), [])

    def test_row_deleted_only_after_send_returns(self):
        self.q.enqueue(CID, mid(1), T0, b"a")
        seen = []

        def send(m, p):
            seen.append(self.q.pending(CID))      # during send the row is still in place

        self.q.on_keys_received(CID, T0 + 1, send)
        self.assertEqual(seen, [[(mid(1), storage.SQ_WAITING_KEYS, T0)]])
        self.assertEqual(self.q.pending(CID), [])

    def test_send_exception_keeps_row(self):
        self.q.enqueue(CID, mid(1), T0, b"a")
        self.q.enqueue(CID, mid(2), T0 + 1, b"b")

        def send(m, p):
            if m == mid(2):
                raise OSError("boom")

        with self.assertRaises(OSError):
            self.q.on_keys_received(CID, T0 + 5, send)
        # the first is sent and deleted, the second remains WAITING_KEYS with the same payload
        self.assertEqual(self.q.pending(CID), [(mid(2), storage.SQ_WAITING_KEYS, T0 + 1)])
        self.assertEqual(self.store.send_queue_get(CID, mid(2))[2], b"b")
        got = []
        self.assertEqual(self.q.on_keys_received(CID, T0 + 6, lambda m, p: got.append(m)),
                         [mid(2)])
        self.assertEqual(got, [mid(2)])


class ExpiryTests(_Base):
    def test_boundary_minus_one_and_exact(self):
        self.q.enqueue(CID, mid(1), T0, b"a")
        self.assertFalse(self.q.terminal(CID, T0 + DEADLINE - 1))
        self.assertTrue(self.q.can_send(CID, T0 + DEADLINE - 1))
        self.assertEqual(self.q.pending(CID), [(mid(1), storage.SQ_WAITING_KEYS, T0)])
        self.assertTrue(self.q.terminal(CID, T0 + DEADLINE))
        self.assertEqual(self.q.pending(CID), [(mid(1), storage.SQ_EXPIRED, T0)])
        self.assertEqual(self.store.send_queue_get(CID, mid(1)),
                         (storage.SQ_EXPIRED, T0, None))

    def test_oldest_row_decides(self):
        self.q.enqueue(CID, mid(1), T0, b"old")
        self.q.enqueue(CID, mid(2), T0 + 1000, b"new")
        self.assertTrue(self.q.terminal(CID, T0 + DEADLINE))
        st = dict((m, s) for m, s, _ in self.q.pending(CID))
        self.assertEqual(st, {mid(1): storage.SQ_EXPIRED, mid(2): storage.SQ_WAITING_KEYS})


class TerminalTests(_Base):
    def _enter_terminal(self):
        self.q.enqueue(CID, mid(1), T0, b"a")
        self.assertTrue(self.q.terminal(CID, T0 + DEADLINE))

    def test_terminal_survives_reopen(self):
        self._enter_terminal()
        self.reopen()
        self.assertEqual(self.q.pending(CID), [(mid(1), storage.SQ_EXPIRED, T0)])
        self.assertTrue(self.q.terminal(CID, T0 + DEADLINE))
        self.assertTrue(self.q.terminal(CID, T0))
        self.assertFalse(self.q.can_send(CID, T0))

    def test_blocked_until_restart(self):
        self._enter_terminal()
        now = T0 + DEADLINE + 5
        self.q.enqueue(CID, mid(2), now, b"fresh")             # putting into the queue is allowed
        self.assertFalse(self.q.can_send(CID, now))
        self.assertFalse(self.q.auto_req_bundle_allowed(CID, now))
        sent = []
        self.assertEqual(self.q.on_keys_received(CID, now, lambda m, p: sent.append(m)), [])
        self.assertEqual(sent, [])
        self.assertEqual(self.store.send_queue_get(CID, mid(2))[0], storage.SQ_WAITING_KEYS)
        # exit only by an explicit call
        self.assertEqual(self.q.restart_with_new_nonce(CID), 1)
        self.assertFalse(self.q.terminal(CID, now))
        self.assertTrue(self.q.can_send(CID, now))
        self.assertTrue(self.q.auto_req_bundle_allowed(CID, now))
        self.assertEqual(self.q.on_keys_received(CID, now, lambda m, p: sent.append(m)),
                         [mid(2)])
        self.assertEqual(sent, [mid(2)])

    def test_restart_state_persists_after_reopen(self):
        self._enter_terminal()
        self.q.restart_with_new_nonce(CID)
        self.reopen()
        self.assertFalse(self.q.terminal(CID, T0 + DEADLINE + 1))
        self.assertEqual(self.q.pending(CID), [])

    def test_other_contact_not_blocked(self):
        self._enter_terminal()
        self.q.enqueue(CID2, mid(9), T0 + 10, b"x")
        self.assertTrue(self.q.can_send(CID2, T0 + DEADLINE))


class SendOnlyBlockedTests(_Base):
    def test_terminal_blocks_only_sending(self):
        """Blocks can_send, auto_req_bundle_allowed and sending; reading, queuing and other storage methods work.
        SendQueue receives only the store and does not use protocol_a, so receiving is not affected."""
        self.q.enqueue(CID, mid(1), T0, b"a")
        now = T0 + DEADLINE
        self.assertTrue(self.q.terminal(CID, now))
        self.assertFalse(self.q.can_send(CID, now))
        self.assertFalse(self.q.auto_req_bundle_allowed(CID, now))
        self.assertEqual(self.store.send_queue_list(CID), [(mid(1), storage.SQ_EXPIRED, T0)])
        self.assertEqual(self.q.pending(CID), [(mid(1), storage.SQ_EXPIRED, T0)])
        self.q.enqueue(CID, mid(2), now, b"b")
        self.assertEqual(len(self.q.pending(CID)), 2)
        self.assertFalse(self.store.has_contact(CID))
        self.store.put_prekey(CID, os.urandom(4), os.urandom(storage.PREKEY_LEN))
        self.assertTrue(self.store.has_contact(CID))
        self.assertFalse(hasattr(outbox, "protocol_a"))


class RowMacTests(_Base):
    def _flip_last_payload_byte(self):
        con = sqlite3.connect(self.path)
        try:
            (blob,) = con.execute("SELECT payload FROM send_queue").fetchone()
            bad = bytearray(blob)
            bad[-1] ^= 0x01
            con.execute("UPDATE send_queue SET payload = ?", (bytes(bad),))
            con.commit()
        finally:
            con.close()

    def test_tampered_payload_byte_rejected_at_open(self):
        self.q.enqueue(CID, mid(1), T0, b"payload-1")
        self.store.close()
        self._flip_last_payload_byte()
        cap = _Cap()
        log = logging.getLogger("myrtana.protocol")
        old = log.level
        log.addHandler(cap)
        log.setLevel(logging.DEBUG)
        self.addCleanup(log.removeHandler, cap)
        self.addCleanup(log.setLevel, old)
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.path, self.secret)
        self.assertEqual(cap.messages, [storage.STORE_INTEGRITY_FAILED])

    def test_tamper_while_open_rejected_at_get(self):
        """Substitution on an open store: refusal in send_queue_get and in sending."""
        self.q.enqueue(CID, mid(1), T0, b"payload-1")
        self._flip_last_payload_byte()
        with self.assertRaises(storage.RowMacError):
            self.store.send_queue_get(CID, mid(1))
        sent = []
        with self.assertRaises(storage.RowMacError):
            self.q.on_keys_received(CID, T0 + 1, lambda m, p: sent.append(m))
        self.assertEqual(sent, [])


if __name__ == "__main__":
    unittest.main()
