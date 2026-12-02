import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)

"""Test module b2_56: issuing a key from Alice's pool (sections 12.1, 12.2) and the DATA_ENVELOPE header.

Pool statuses AVAILABLE -> USED -> DEPRECATED, transitions only forward. Storage edits for the rollback checks are
made by direct SQL, without the KEK.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_56 -v
"""

import os
import tempfile
import unittest
from unittest import mock

import storage
import wire

CONTACT = bytes([0xB2]) * 32
IK_S = bytes(range(32))
EPOCH_ID = bytes(range(100, 116))
MSG_ID = bytes(range(200, 216))
T0 = 1_700_000_000_000


def _entries(base: int):
    """100 pairs (key_id, pub): key_id = base + i (4 B, BE)."""
    return [((base + i).to_bytes(4, "big"), bytes([i % 251 + 1]) * 32) for i in range(100)]


class PoolCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "keys.sqlite")
        self.secret = os.urandom(24).hex()
        self.store = storage.KeyStore.create(self.path, self.secret)
        self.addCleanup(self._close)
        self.store.protocol_a_db()                       # creates the table alice_pool

    def _close(self):
        try:
            self.store.close()
        except Exception:
            pass

    def _fill(self, base=0x1000, received=T0):
        with self.store.transaction():
            self.store.alice_store_pool(CONTACT, os.urandom(32), _entries(base), received)

    def _sql(self, query, params=()):
        return self.store._conn.execute(query, params).fetchall()

    def _statuses(self):
        return self._sql("SELECT key_id, status, ver FROM alice_pool ORDER BY key_id")

    def _count(self, status):
        return self._sql("SELECT COUNT(*) FROM alice_pool WHERE status = ?", (status,))[0][0]

    def _reopen(self):
        self.store.close()
        self.store = storage.KeyStore.open(self.path, self.secret)


class TakeAvailable(PoolCase):
    def test_take_available_moves_exactly_one_key_to_used(self):
        """12.1/12.2: taking the key moves exactly one key AVAILABLE -> USED."""
        self._fill()
        before = self._count("AVAILABLE")
        key_id, pub = self.store.alice_take_available(CONTACT)
        self.assertEqual(self._count("AVAILABLE"), before - 1)
        self.assertEqual(self._count("USED"), 1)
        self.assertEqual(self.store.alice_get_key(CONTACT, key_id)[1], "USED")
        self.assertEqual(len(pub), 32)

    def test_take_order_oldest_received_first(self):
        """12.2: the key with the smallest received_at_ms is taken (the old ones first)."""
        self._fill(base=0x1000, received=T0 + 5000)
        # the limit of 100 AVAILABLE per contact, 12.2: the previous bundle is moved to DEPRECATED
        with self.store.transaction():
            self.store.alice_deprecate_available(CONTACT, T0)
        self._fill(base=0x2000, received=T0)
        key_id, _pub = self.store.alice_take_available(CONTACT)
        self.assertEqual(key_id, (0x2000).to_bytes(4, "big"))

    def test_take_tie_breaks_by_key_id(self):
        """12.2: on an equal received_at_ms the smallest key_id is taken."""
        self._fill(base=0x3000)
        key_id, _pub = self.store.alice_take_available(CONTACT)
        self.assertEqual(key_id, (0x3000).to_bytes(4, "big"))

    def test_take_never_returns_used_or_deprecated(self):
        """12.2: in a pool without AVAILABLE there is no issue; the state does not change."""
        self._fill()
        for i, (key_id, _pub) in enumerate(_entries(0x1000)):
            if i % 2:
                self.store.alice_set_status(CONTACT, key_id, "USED")
            else:
                self.store.alice_set_status(CONTACT, key_id, "DEPRECATED", now_ms=T0 + 1)
        before = self._statuses()
        with self.assertRaises(storage.KeyNotFoundError):
            self.store.alice_take_available(CONTACT)
        self.assertEqual(self._statuses(), before)

    def test_take_empty_pool_raises_without_change(self):
        """12.2: an empty pool — KeyNotFoundError."""
        with self.assertRaises(storage.KeyNotFoundError):
            self.store.alice_take_available(CONTACT)
        self.assertEqual(self._statuses(), [])

    def test_take_failure_rolls_back(self):
        """12.2: a failure inside the transition rolls back the transaction; the key remains AVAILABLE."""
        self._fill()
        before = self._statuses()
        with mock.patch.object(storage.KeyStore, "_alice_row_update",
                               side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                self.store.alice_take_available(CONTACT)
        self.assertEqual(self._statuses(), before)
        self.assertEqual(self.store.alice_get_key(CONTACT, (0x1000).to_bytes(4, "big"))[1],
                         "AVAILABLE")
        self._reopen()                                   # state_mac matches

    def test_take_detects_status_rolled_back_by_sql(self):
        """12.2: a rollback USED -> AVAILABLE by direct SQL (the previous row_mac) — RowMacError."""
        self._fill()
        k0 = (0x1000).to_bytes(4, "big")
        (old,) = self._sql("SELECT status, ver, row_mac, deprecated_at_ms FROM alice_pool"
                           " WHERE contact_id = ? AND key_id = ?", (CONTACT, k0))
        key_id, _pub = self.store.alice_take_available(CONTACT)
        self.assertEqual(key_id, k0)
        self._sql("UPDATE alice_pool SET status = ?, ver = ?, row_mac = ?, deprecated_at_ms = ?"
                  " WHERE contact_id = ? AND key_id = ?", (*old, CONTACT, k0))
        with self.assertRaises(storage.RowMacError):
            self.store.alice_take_available(CONTACT)

    def test_take_detects_row_tamper(self):
        """12.2: a substitution of the ver of the row by direct SQL — RowMacError."""
        self._fill()
        self._sql("UPDATE alice_pool SET ver = ver + 5 WHERE contact_id = ? AND key_id = ?",
                  (CONTACT, (0x1000).to_bytes(4, "big")))
        with self.assertRaises(storage.RowMacError):
            self.store.alice_take_available(CONTACT)

    def test_take_then_reopen_ok(self):
        """12.2: after taking the key the store is reopened without an error."""
        self._fill()
        key_id, _pub = self.store.alice_take_available(CONTACT)
        self._reopen()
        self.assertEqual(self.store.alice_get_key(CONTACT, key_id)[1], "USED")


class EnvelopeHeader(unittest.TestCase):
    def _build(self, **kw):
        args = dict(ik_s=IK_S, epoch_id=EPOCH_ID, msg_index=0x0102, msg_id=MSG_ID,
                    created_at=0x0102030405060708, flags=0x01)
        args.update(kw)
        return wire.build_envelope_header(args["ik_s"], args["epoch_id"], args["msg_index"],
                                          args["msg_id"], args["created_at"], args["flags"])

    def test_header_is_77_bytes_and_layout(self):
        """12.1: the header of 77 bytes, the layout of the fields per the specification."""
        h = self._build()
        self.assertEqual(len(h), 77)
        self.assertEqual(h[0], wire.VER)
        self.assertEqual(h[1], wire.T_DATA_ENVELOPE)
        self.assertEqual(h[2:34], IK_S)
        self.assertEqual(h[34:50], EPOCH_ID)
        self.assertEqual(h[50:52], b"\x01\x02")
        self.assertEqual(h[52:68], MSG_ID)
        self.assertEqual(h[68:76], bytes([1, 2, 3, 4, 5, 6, 7, 8]))
        self.assertEqual(h[76], 0x01)

    def test_header_rejects_bad_lengths(self):
        """12.1: wrong lengths of ik_s, epoch_id, msg_id are rejected."""
        for kw in ({"ik_s": IK_S[:-1]}, {"ik_s": IK_S + b"\0"},
                   {"epoch_id": EPOCH_ID[:-1]}, {"epoch_id": EPOCH_ID + b"\0"},
                   {"msg_id": MSG_ID[:-1]}, {"msg_id": MSG_ID + b"\0"}):
            with self.subTest(kw=list(kw)):
                with self.assertRaises(wire.ParseError):
                    self._build(**kw)

    def test_header_msg_index_range(self):
        """12.1: msg_index — only the check of 16 bits (not 1..50): -1 and 65536 are rejected."""
        for bad in (-1, 65536):
            with self.subTest(msg_index=bad):
                with self.assertRaises(wire.ParseError):
                    self._build(msg_index=bad)
        for good in (0, 50):
            with self.subTest(msg_index=good):
                self.assertEqual(len(self._build(msg_index=good)), 77)

    def test_header_flags_reserved_bits_rejected(self):
        """12.1: the reserved bits of flags (0x02) are rejected."""
        with self.assertRaises(wire.ParseError):
            self._build(flags=0x02)


if __name__ == "__main__":
    unittest.main()
