import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)
"""Direct SQL of protocol_a.py moved to storage.KeyStore methods.

For each moved path — a test of the success path and a test of the refusal:
  layout refusal (no table) → storage.CorruptedStoreError, exactly one event
  STORE_INTEGRITY_FAILED, __cause__ is sqlite3.OperationalError, _EVENT_WRITTEN marker;
  the table is not recreated after the refusal (checked through a separate connection to the file).
Separately: _tx() is the storage transaction; protocol_a.py contains no direct SQL and no BEGIN anymore.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_73 -v
"""

import ast
import os
import re
import sqlite3
import unittest
from unittest import mock

import protocol_a as pa
import storage
from test_b2_43 import LOGGER, _EventAsserts
from test_epoch import EpochBase
from test_protocol_a import IK_A, IK_B, T0

FAILED = pa.STORE_INTEGRITY_FAILED
NONCE = bytes(range(32))
NONCE2 = bytes(range(32, 64))
MID = bytes(range(16))
MID2 = bytes(range(16, 32))
TTL = 1000
PROTOCOL_SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "protocol_a.py")
FAR = T0 + 10 ** 12                    # "now" of the collection: certainly later than any period
PHR_PENDING = "STORE_INTEGRITY_PENDING_HARD_RESET"

# Calls forbidden in protocol_a.py (direct SQL and manual control of the transaction).
FORBIDDEN_CALLS = frozenset({"execute", "executemany", "executescript", "cursor",
                             "commit", "rollback", "_sql"})
_BEGIN_RE = re.compile(r"\bBEGIN\b", re.IGNORECASE)


def find_direct_sql(source):
    """ (d): violations of "no direct SQL" by the AST of the source. A list of lines
    "number: description": calls of the forbidden attributes/names and string constants with BEGIN."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Attribute) and f.attr in FORBIDDEN_CALLS:
                found.append("%d: call .%s()" % (node.lineno, f.attr))
            elif isinstance(f, ast.Name) and f.id in FORBIDDEN_CALLS:
                found.append("%d: call %s()" % (node.lineno, f.id))
        elif (isinstance(node, ast.Constant) and isinstance(node.value, str)
              and _BEGIN_RE.search(node.value)):
            found.append("%d: line with BEGIN" % node.lineno)
    return found


class _CommitFails:
    """A wrapper of the connection: COMMIT fails (as SQLITE_BUSY), the transaction remains open."""

    def __init__(self, conn):
        self._conn = conn

    def execute(self, sql, *args):
        if sql.strip().upper() == "COMMIT":
            raise sqlite3.OperationalError("database is locked")
        return self._conn.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self._conn, name)


class _B73(_EventAsserts, EpochBase):
    def db(self):
        return self.store.protocol_a_db()

    def drop_table(self, name):
        """Commit what is open, delete a table, commit; check that it is gone."""
        db = self.db()
        db.commit()
        db.execute("DROP TABLE " + name)
        db.commit()
        self.assertEqual(self.table_count_on_file(name), 0)

    def table_count_on_file(self, name):
        conn = sqlite3.connect(self.path)
        try:
            return conn.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?",
                (name,)).fetchone()[0]
        finally:
            conn.close()

    def assert_layout_failure(self, call, expected_cause=sqlite3.OperationalError):
        """A layout refusal: one event, the exception, __cause__, the flag, the table is not re-created."""
        with self.assertLogs(LOGGER, "WARNING") as logs:
            with self.assertRaises(storage.CorruptedStoreError) as ctx:
                call()
        self.assert_single_event(logs, FAILED, [IK_A, IK_B, str(ctx.exception)])
        self.assertIsInstance(ctx.exception.__cause__, expected_cause)
        self.assertTrue(getattr(ctx.exception, pa._EVENT_WRITTEN))


# ------------------------------------------------------------------ the time floor (time_floor)

class TimeFloorPath(_B73):
    def test_1_floor_read_after_advance(self):
        self.node.advance(IK_A, T0)
        self.assertEqual(self.node.max_observed(IK_A), T0)
        self.assertEqual(self.node.max_observed(None), T0)
        self.assertEqual(self.node.max_observed(IK_B), 0)      # no row — 0

    def test_2_floor_layout_failure_emits_one_event(self):
        self.drop_table("time_floor")
        self.assert_layout_failure(lambda: self.node.max_observed(IK_A))


# ------------------------------------------------------------------ the throttling of ERR_* (err_throttle)

class ErrThrottlePath(_B73):
    def test_3_err_throttle_window(self):
        self.assertTrue(self.node._err_allowed(IK_A, T0))
        self.assertFalse(self.node._err_allowed(IK_A, T0 + 1))
        self.assertTrue(self.node._err_allowed(IK_A, T0 + pa.ERR_THROTTLE_MS))

    def test_4_err_throttle_layout_failure_emits_one_event(self):
        self.drop_table("err_throttle")
        self.assert_layout_failure(lambda: self.node._err_allowed(IK_A, T0))


# ------------------------------------------------------------------ the cooldown of Bob (bob_cooldown)

class BobCooldownPath(_B73):
    def test_5_cooldown_put_then_get(self):
        self.assertIsNone(self.store.bob_cooldown_get(IK_A))
        self.store.bob_cooldown_put(IK_A, T0)
        self.assertEqual(self.store.bob_cooldown_get(IK_A), T0)
        self.store.bob_cooldown_put(IK_A, T0 + 5)               # the row is replaced
        self.assertEqual(self.store.bob_cooldown_get(IK_A), T0 + 5)

    def test_6_cooldown_layout_failure_emits_one_event(self):
        self.drop_table("bob_cooldown")
        self.assert_layout_failure(lambda: pa._store_sql(self.store.bob_cooldown_get, IK_A))


# ------------------------------------------------------------------ nonce_A (nonce_cache)

class NoncePath(_B73):
    def test_7_nonce_insert_once_then_seen(self):
        self.assertTrue(self.node._nonce_insert(IK_A, NONCE, T0))
        self.assertFalse(self.node._nonce_insert(IK_A, NONCE, T0))    # a repeat
        self.assertTrue(self.node.nonce_seen(IK_A, NONCE))
        self.assertFalse(self.node.nonce_seen(IK_B, NONCE))           # the pair (IK_A, nonce_A)

    def test_8_nonce_layout_failure_emits_one_event(self):
        self.drop_table("nonce_cache")
        self.assert_layout_failure(lambda: self.node._nonce_insert(IK_A, NONCE, T0))


# ------------------------------------------------------------------ the tombstones (rejected_contacts)

class RejectedPath(_B73):
    def test_9_tombstone_put_and_expiry(self):
        self.node.reject_contact(IK_A, NONCE, T0)
        self.assertTrue(self.node.is_rejected(IK_A, NONCE, self.node.peek(IK_A, T0)))
        late = self.node.peek(IK_A, T0 + pa.TOMBSTONE_TTL_MS + 1)
        self.assertFalse(self.node.is_rejected(IK_A, NONCE, late))

    def test_10_tombstone_layout_failure_emits_one_event(self):
        self.drop_table("rejected_contacts")
        self.assert_layout_failure(lambda: self.node.reject_contact(IK_A, NONCE, T0))


# ------------------------------------------------------------------ the msg_id cache (msg_id_cache)

class MsgIdPath(_B73):
    def test_11_msg_id_new_then_duplicate(self):
        self.assertEqual(self.node.msg_id_record(IK_A, MID, T0, T0, msg_id_ttl_ms=TTL),
                         pa.MsgIdResult.NEW)
        self.assertEqual(self.node.msg_id_record(IK_A, MID, T0, T0, msg_id_ttl_ms=TTL),
                         pa.MsgIdResult.DUPLICATE)
        self.assertTrue(self.node.msg_id_seen(IK_A, MID, T0, msg_id_ttl_ms=TTL))

    def test_12_msg_id_layout_failure_emits_one_event(self):
        self.drop_table("msg_id_cache")
        self.assert_layout_failure(lambda: self.node.msg_id_seen(IK_A, MID, T0))


# ------------------------------------------------------------------ the requests (pending_requests)

class PendingPath(_B73):
    def test_13_open_replaces_same_peer_and_cancel(self):
        self.node.open_request(pa.KIND_REQ_BUNDLE, NONCE, IK_A, T0)
        self.assertEqual(self.node.get_request(NONCE).peer_ik, IK_A)
        self.node.open_request(pa.KIND_REQ_BUNDLE, NONCE2, IK_A, T0)   # the earlier one to the same IK
        self.assertIsNone(self.node.get_request(NONCE))
        self.assertTrue(self.node.cancel_request(NONCE2))
        self.assertFalse(self.node.cancel_request(NONCE2))

    def test_14_open_busy_nonce_is_value_error_without_event(self):
        self.node.open_request(pa.KIND_REQ_BUNDLE, NONCE, IK_A, T0)
        with self.assertNoLogs(LOGGER, "WARNING"):
            with self.assertRaises(ValueError):
                self.node.open_request(pa.KIND_REQ_BUNDLE, NONCE, IK_B, T0)

    def test_15_pending_layout_failure_emits_one_event(self):
        self.drop_table("pending_requests")
        self.assert_layout_failure(
            lambda: self.node.open_request(pa.KIND_REQ_BUNDLE, NONCE, IK_A, T0))


# ------------------------------------------------------------------ outbound_pending

class OutboundPath(_B73):
    def test_16_outbound_open_then_close_once(self):
        self.node.add_outbound(MID, IK_A, T0)
        self.assertEqual(self.node.get_outbound(MID).status, pa.STATUS_OPEN)
        self.assertTrue(self.node.close_outbound(MID))
        self.assertFalse(self.node.close_outbound(MID))
        self.assertEqual(self.node.get_outbound(MID).status, pa.STATUS_CLOSED)

    def test_17_outbound_duplicate_is_value_error_without_event(self):
        self.node.add_outbound(MID, IK_A, T0)
        with self.assertNoLogs(LOGGER, "WARNING"):
            with self.assertRaises(ValueError):
                self.node.add_outbound(MID, IK_A, T0)

    def test_18_outbound_layout_failure_emits_one_event(self):
        self.drop_table("outbound_pending")
        self.assert_layout_failure(lambda: self.node.add_outbound(MID2, IK_A, T0))


# ------------------------------------------------------------------ the collection (part_a_purge)

class PurgePath(_B73):
    def _insert_expired(self, table):
        """A row with an expired period — through the public methods of the store and the node."""
        if table == "nonce_cache":
            self.store.nonce_cache_insert(IK_A, NONCE, T0, T0 + 1)
        elif table == "rejected_contacts":
            self.store.rejected_put(IK_A, NONCE, T0 + 1)
        elif table == "pending_requests":
            self.node.open_request(pa.KIND_REQ_BUNDLE, NONCE, IK_A, T0, ttl_ms=1)
        elif table == "bob_cooldown":
            self.store.bob_cooldown_put(IK_A, T0)
        else:
            raise AssertionError(table)

    def _count(self, table):
        conn = sqlite3.connect(self.path)
        try:
            return conn.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]
        finally:
            conn.close()

    def _fresh_store(self):
        """A new store instead of the damaged one (the enumeration of the tables in one test)."""
        self.store.close()
        self.path = os.path.join(self._tmp.name, "keys-%d.sqlite" % len(os.listdir(self._tmp.name)))
        self.store = storage.KeyStore.create(self.path, os.urandom(24).hex())
        self.node = pa.ProtocolA(self.store, self.OWN_IK)

    def test_19_purge_removes_expired_row_of_every_table(self):
        for table in ("nonce_cache", "rejected_contacts", "pending_requests", "bob_cooldown"):
            with self.subTest(table=table):
                self._insert_expired(table)
                self.assertEqual(self._count(table), 1)
                removed = self.node.purge(FAR, msg_id_ttl_ms=TTL)
                self.assertEqual(removed[table], 1)
                self.assertEqual(self._count(table), 0)
                self.assertEqual(set(removed), {"nonce_cache", "rejected_contacts",
                                                "pending_requests", "bob_cooldown",
                                                "msg_id_cache", "pending_hard_reset"})

    def test_20_purge_layout_failure_emits_one_event_for_every_table(self):
        for table in ("nonce_cache", "rejected_contacts", "pending_requests", "bob_cooldown"):
            with self.subTest(table=table):
                self._fresh_store()
                self.drop_table(table)
                self.assert_layout_failure(lambda: self.node.purge(T0, msg_id_ttl_ms=TTL))

    def test_25_purge_state_mac_recalc_failure_rolls_back_with_one_event(self):
        # 85 (a): a failure of the recomputation of state_mac on exit from the transaction — a rollback, one event
        req = bytes(storage.PHR_REQUEST_LEN)
        self.store.pending_hard_reset_put(IK_A, NONCE, T0, T0, T0 + 1, req)
        self.assertEqual(self._count("pending_hard_reset"), 1)
        boom = storage.RowMacError("recalculation failure", table=storage.TABLE_PENDING_HARD_RESET)
        with mock.patch.object(storage.KeyStore, "_phr_write_state", side_effect=boom):
            with self.assertLogs(LOGGER, "WARNING") as logs:
                with self.assertRaises(storage.RowMacError) as ctx:
                    self.node.purge(FAR, msg_id_ttl_ms=TTL)
        self.assertIs(ctx.exception, boom)
        self.assert_single_event(logs, PHR_PENDING, [IK_A, IK_B, str(ctx.exception)])
        self.assertEqual(self._count("pending_hard_reset"), 1)          # the rollback: the row is in place
        self.assertFalse(self.store._db().in_transaction)
        # without the substitution the expired row is deleted
        self.assertEqual(self.node.purge(FAR, msg_id_ttl_ms=TTL)["pending_hard_reset"], 1)
        self.assertEqual(self._count("pending_hard_reset"), 0)


# ------------------------------------------------------------------ the transaction and the absence of direct SQL

class TxAndSource(_B73):
    def test_21_tx_commit_and_rollback_by_public_behaviour(self):
        # a successful exit — the row is there
        with self.node._tx():
            self.store.bob_cooldown_put(IK_A, T0)
        self.assertEqual(self.store.bob_cooldown_get(IK_A), T0)
        # an exception inside — a rollback: there is no new row, the previous one is not touched
        with self.assertRaises(RuntimeError):
            with self.node._tx():
                self.store.bob_cooldown_put(IK_B, T0)
                self.assertEqual(self.store.bob_cooldown_get(IK_B), T0)   # visible inside
                raise RuntimeError("refusal inside the transaction")
        self.assertIsNone(self.store.bob_cooldown_get(IK_B))
        self.assertEqual(self.store.bob_cooldown_get(IK_A), T0)
        # a nested transaction — an SQLite error; the outer one is rolled back
        with self.assertRaises(sqlite3.OperationalError):
            with self.node._tx():
                self.store.bob_cooldown_put(IK_B, T0)
                with self.node._tx():
                    pass
        self.assertIsNone(self.store.bob_cooldown_get(IK_B))
        with self.node._tx():                       # after a transaction error the transactions are opened again
            pass

    def test_22_tx_rollback_on_error_leaves_no_row(self):
        with self.assertRaises(RuntimeError):
            with self.node._tx():
                self.store._db().execute(
                    "INSERT INTO err_throttle (ik, last_sent_ms) VALUES (?, ?)", (IK_A, T0))
                raise RuntimeError("refusal inside the transaction")
        self.assertFalse(self.store._db().in_transaction)
        self.assertIsNone(self.store.err_throttle_get(IK_A))

    def test_24_row_mac_error_through_both_handlers_is_one_event(self):
        # audit cosmetics 70: one RowMacError gives one event
        err = storage.RowMacError("row", table=storage.TABLE_PREKEYS)
        with self.assertLogs(LOGGER, "WARNING") as logs:
            pa._store_integrity_raise_event(err)
            pa._store_integrity_event(err)
        self.assertEqual(len(logs.records), 1, logs.output)
        self.assertEqual(logs.records[0].getMessage(), "STORE_INTEGRITY_PREKEYS")

    def test_23_no_direct_sql_left_in_protocol_a(self):
        with open(PROTOCOL_SRC, encoding="utf-8") as f:
            src = f.read()
        self.assertEqual(find_direct_sql(src), [])
        self.assertFalse(hasattr(pa.ProtocolA, "_Tx"))

    def test_26_commit_failure_rolls_back_and_leaves_no_open_transaction(self):
        # 85 (a): a refusal of the COMMIT itself — ROLLBACK, the exception goes out, the transaction does not hang
        real = self.store._conn
        self.store._conn = _CommitFails(real)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                with self.node._tx():
                    self.store.bob_cooldown_put(IK_A, T0)
        finally:
            self.store._conn = real
        self.assertFalse(real.in_transaction)
        self.assertIsNone(self.store.bob_cooldown_get(IK_A))            # the changes are rolled back
        with self.node._tx():                       # no "cannot start a transaction within…"
            self.store.bob_cooldown_put(IK_A, T0 + 1)
        self.assertEqual(self.store.bob_cooldown_get(IK_A), T0 + 1)

    def test_27_ast_check_catches_injected_sql(self):
        # the AST check itself catches the violations and does not catch the harmless ones
        self.assertEqual(find_direct_sql("def f(db):\n    return db.fetchone()\n"), [])
        self.assertEqual(find_direct_sql("q = 'beginning'\n"), [])
        for bad in ("db.execute('x')", "db.cursor()", "db.commit()", "db.rollback()",
                    "db.executescript('x')", "db.executemany('x', [])", "db._sql(1)",
                    "_sql(1)", "q = 'BEGIN IMMEDIATE'", "q = 'begin'", "q = 'x; Begin ;'"):
            with self.subTest(bad=bad):
                self.assertTrue(find_direct_sql(bad + "\n"), bad)


if __name__ == "__main__":
    unittest.main()
