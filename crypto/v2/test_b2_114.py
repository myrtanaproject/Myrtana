"""RES_CONTACT from a known IK is held until confirmation (12.6, scenario B).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_114 -v
Without the network and without tor.exe; the code of crypto\\v2 was not changed. The time is injected, the databases are fresh.
"""

import hashlib
import os
import sqlite3
import tempfile
import unittest

import test_fastsync  # noqa: F401  the test hook synchronous
import ed25519_strict as ed
import protocol_a as pa
import storage
import wire
from protocol_a import Action, Reason

SEED_A = hashlib.sha256(b"myrtana-test-114-A").digest()
SEED_B = hashlib.sha256(b"myrtana-test-114-B").digest()
IK_A = ed.public_from_seed(SEED_A)
IK_B = ed.public_from_seed(SEED_B)
KEYS = b"".join(i.to_bytes(4, "big") + hashlib.sha256(bytes([i])).digest()
                for i in range(wire.KEY_COUNT))
T0 = 1_794_700_000_000
MIN = 60_000


def _nonce(tag):
    return hashlib.sha256(b"nonce-114-" + tag).digest()


def res_contact(nonce, seed=SEED_B, ik_b=IK_B, ik_a=IK_A, bad_sig=False):
    sig = ed.sign(seed, wire.signed_res_contact(ik_a, ik_b, nonce, KEYS))
    if bad_sig:
        sig = bytes([sig[0] ^ 1]) + sig[1:]
    return (bytes([wire.VER, wire.T_RES_CONTACT]) + ik_b + nonce
            + bytes([wire.KEY_COUNT]) + KEYS + sig)


class ResContactHoldTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = storage.KeyStore.create(
            os.path.join(self._tmp.name, "alice.sqlite"), os.urandom(24).hex())
        self.addCleanup(lambda: self.store.close())
        self.alice = pa.ProtocolA(self.store, IK_A)
        self.store.put_prekey(IK_B, bytes(4), bytes(range(32)))   # IK_B — a known contact
        self.keys0 = len(self.store.list_key_ids(IK_B))

    def table(self, name):
        return self.store.protocol_a_db().execute(f"SELECT * FROM {name}").fetchall()

    def phr(self):
        return [(bytes(r[0]), bytes(r[1]), r[2]) for r in self.store.protocol_a_db().execute(
            "SELECT ik_a, nonce_a, length(request) FROM pending_hard_reset").fetchall()]

    def hold(self, tag, t=T0):
        self.alice.open_request(pa.KIND_REQ_CONTACT, _nonce(tag), IK_B, t)
        return self.alice.check_res_contact(res_contact(_nonce(tag)), t + MIN)

    def put_raw(self, nonce_col, raw, t=T0 + MIN):
        """A row with a correct row_mac (through the API of the store), bypassing check_res_contact."""
        self.store.pending_hard_reset_put(
            IK_B, nonce_col, t, t, t + pa.HARD_RESET_TTL_MS, raw)

    def test_1_held_request_closed_nonce_not_cached(self):
        d = self.hold(b"a")
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.RES_CONTACT_UNCONFIRMED))
        self.assertIsNone(d.packet)
        self.assertEqual(self.phr(), [(IK_B, _nonce(b"a"), 3731)])
        self.assertEqual(self.table("pending_requests"), [])
        self.assertFalse(self.alice.nonce_seen(IK_B, _nonce(b"a")))
        self.assertEqual(self.table("nonce_cache"), [])

    def test_2_without_confirm_row_stays_no_keys(self):
        self.hold(b"a")
        self.assertEqual(len(self.phr()), 1)
        self.assertIsNotNone(self.store.pending_hard_reset_get(IK_B))
        self.assertEqual(len(self.store.list_key_ids(IK_B)), self.keys0)

    def test_3_confirm_accepts_and_deletes(self):
        self.hold(b"a")
        d = self.alice.confirm_res_contact(IK_B, T0 + 2 * MIN)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertIsInstance(d.packet, wire.ResContact)
        self.assertEqual(d.packet.ik_b, IK_B)
        self.assertEqual(self.phr(), [])
        d2 = self.alice.confirm_res_contact(IK_B, T0 + 3 * MIN)
        self.assertEqual((d2.action, d2.reason), (Action.DROP, Reason.NO_PENDING))

    def test_4_bad_signature_keeps_row(self):
        # A row with a valid row_mac, but a packet with a damaged signature (check_res_contact is bypassed).
        self.put_raw(_nonce(b"a"), res_contact(_nonce(b"a"), bad_sig=True))
        d = self.alice.confirm_res_contact(IK_B, T0 + 2 * MIN)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        self.assertEqual(len(self.phr()), 1)

    def test_5_nonce_mismatch_keeps_row(self):
        # the nonce_a of the row differs from the nonce of the packet; the row_mac is valid (written through the API).
        self.put_raw(_nonce(b"other"), res_contact(_nonce(b"a")))
        d = self.alice.confirm_res_contact(IK_B, T0 + 2 * MIN)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NONCE_MISMATCH))
        self.assertEqual(len(self.phr()), 1)

    def test_5b_signer_mismatch_keeps_row(self):
        seed_c = hashlib.sha256(b"myrtana-test-114-C").digest()
        ik_c = ed.public_from_seed(seed_c)
        self.put_raw(_nonce(b"a"), res_contact(_nonce(b"a"), seed=seed_c, ik_b=ik_c))
        d = self.alice.confirm_res_contact(IK_B, T0 + 2 * MIN)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.SIGNER_MISMATCH))
        self.assertEqual(len(self.phr()), 1)

    def test_6_overwrite_keeps_last_nonce(self):
        self.hold(b"a", T0)
        self.hold(b"b", T0 + 5 * MIN)
        self.assertEqual(self.phr(), [(IK_B, _nonce(b"b"), 3731)])
        self.assertEqual(self.table("pending_requests"), [])
        d = self.alice.confirm_res_contact(IK_B, T0 + 7 * MIN)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))

    def test_7_row_kinds_do_not_see_each_other(self):
        req_a = bytes([wire.VER, wire.T_REQ_BUNDLE]) + bytes(wire.REQ_BUNDLE_LEN - 2)
        self.put_raw(_nonce(b"x"), req_a)                      # the row of scenario A (171 bytes)
        self.assertEqual(self.phr()[0][2], 171)
        d = self.alice.confirm_res_contact(IK_B, T0 + 2 * MIN)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.NO_PENDING))
        self.assertEqual(self.phr()[0][2], 171)                # not touched
        self.assertEqual(len(self.alice.list_pending_hard_reset(T0 + 2 * MIN)), 1)
        # An overwrite by a row of scenario B: the list of scenario A does not see it.
        self.hold(b"a", T0 + 3 * MIN)
        self.assertEqual(self.phr()[0][2], 3731)
        self.assertEqual(self.alice.list_pending_hard_reset(T0 + 5 * MIN), [])
        d = self.alice.confirm_res_contact(IK_B, T0 + 5 * MIN)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))

    def test_8_expired(self):
        self.hold(b"a")
        late = T0 + MIN + pa.HARD_RESET_TTL_MS + 1
        d = self.alice.confirm_res_contact(IK_B, late)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.PENDING_EXPIRED))
        self.assertEqual(len(self.phr()), 1)

    def test_9_unknown_ik_accepted_as_before(self):
        store2 = storage.KeyStore.create(
            os.path.join(self._tmp.name, "alice2.sqlite"), os.urandom(24).hex())
        self.addCleanup(lambda: store2.close())
        alice2 = pa.ProtocolA(store2, IK_A)
        self.assertFalse(store2.has_contact(IK_B))
        alice2.open_request(pa.KIND_REQ_CONTACT, _nonce(b"u"), IK_B, T0)
        d = alice2.check_res_contact(res_contact(_nonce(b"u")), T0 + MIN)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertIsInstance(d.packet, wire.ResContact)
        self.assertEqual(store2.protocol_a_db().execute(
            "SELECT * FROM pending_hard_reset").fetchall(), [])


class TamperTests(unittest.TestCase):
    """a damage of the row pending_hard_reset of scenario B (3731) and of meta.state_mac.
    Direct SQL — through a separate connection of sqlite3. The time is injected."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "alice.sqlite")
        self.secret = os.urandom(24).hex()
        self.store = storage.KeyStore.create(self.path, self.secret)
        self.addCleanup(lambda: self.store.close())
        self.alice = pa.ProtocolA(self.store, IK_A)
        self.store.put_prekey(IK_B, bytes(4), bytes(range(32)))
        self.keys0 = len(self.store.list_key_ids(IK_B))
        self.alice.open_request(pa.KIND_REQ_CONTACT, _nonce(b"a"), IK_B, T0)
        self.alice.check_res_contact(res_contact(_nonce(b"a")), T0 + MIN)

    def sql(self, query, args=()):
        con = sqlite3.connect(self.path)
        try:
            out = con.execute(query, args).fetchall()
            con.commit()
            return out
        finally:
            con.close()

    def phr_len(self):
        return self.sql("SELECT length(request) FROM pending_hard_reset")

    def flip_request_byte(self):
        # One byte inside request; CAST AS BLOB keeps the type and the length 3731.
        self.sql("UPDATE pending_hard_reset SET request = "
                 "CAST(substr(request, 1, 100) || CASE WHEN hex(substr(request, 101, 1)) = 'FF' THEN x'00' ELSE x'ff' END || substr(request, 102) AS BLOB)")
        self.assertEqual(self.phr_len(), [(3731,)])

    def flip_row_mac(self):
        self.sql("UPDATE pending_hard_reset SET row_mac = "
                 "CAST(CASE WHEN hex(substr(row_mac, 1, 1)) = 'FF' THEN x'00' ELSE x'ff' END || substr(row_mac, 2) AS BLOB)")

    def check_confirm_refused(self):
        with self.assertLogs("myrtana.protocol", level="WARNING") as cm:
            d = self.alice.confirm_res_contact(IK_B, T0 + 2 * MIN)
        # The actual behaviour: confirm_res_contact does not pass RowMacError through,
        # but returns DROP/STORE_FAILED with a security event by table.
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertIsNone(d.packet)
        self.assertEqual(cm.output, ["WARNING:myrtana.protocol:"
                                     + pa.STORE_INTEGRITY_CODES[storage.TABLE_PENDING_HARD_RESET]])

    def check_row_kept_no_keys(self):
        self.assertEqual(self.phr_len(), [(3731,)])            # the row is not deleted
        self.assertEqual(len(self.store.list_key_ids(IK_B)), self.keys0)   # the keys are not issued

    def test_1_tampered_request_confirm_refused(self):
        self.flip_request_byte()
        self.check_confirm_refused()
        self.check_row_kept_no_keys()
        self.check_confirm_refused()                           # a repeat: the same state, the same refusal
        self.check_row_kept_no_keys()

    def test_1b_tampered_row_mac_confirm_refused(self):
        self.flip_row_mac()
        self.check_confirm_refused()
        self.check_row_kept_no_keys()
        self.check_confirm_refused()
        self.check_row_kept_no_keys()

    def test_2_tampered_request_read_raises_row_mac_error(self):
        self.flip_request_byte()
        with self.assertRaises(storage.RowMacError) as cm:
            self.store.pending_hard_reset_get(IK_B)
        self.assertEqual(cm.exception.table, storage.TABLE_PENDING_HARD_RESET)
        with self.assertRaises(storage.RowMacError):
            self.store.pending_hard_reset_rows()
        with self.assertRaises(storage.RowMacError):
            self.alice.list_pending_hard_reset(T0 + 2 * MIN)
        self.check_row_kept_no_keys()

    def test_2b_tampered_row_mac_read_raises_row_mac_error(self):
        self.flip_row_mac()
        with self.assertRaises(storage.RowMacError):
            self.store.pending_hard_reset_get(IK_B)
        self.check_row_kept_no_keys()

    def test_3_tampered_meta_state_mac_rejected_on_open(self):
        self.store.close()
        self.sql("UPDATE meta SET value = CAST(CASE WHEN hex(substr(value, 1, 1)) = 'FF' THEN x'00' ELSE x'ff' END || substr(value, 2) AS BLOB) WHERE name = ?",
                 (storage.META_PHR_STATE_MAC,))
        with self.assertRaises(storage.RowMacError) as cm:
            storage.KeyStore.open(self.path, self.secret)
        self.assertEqual(cm.exception.table, storage.TABLE_PENDING_HARD_RESET)
        self.assertEqual(self.phr_len(), [(3731,)])            # the row is in place

    def test_3b_meta_state_mac_row_missing_rejected_on_open(self):
        self.store.close()
        self.sql("DELETE FROM meta WHERE name = ?", (storage.META_PHR_STATE_MAC,))
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.path, self.secret)


if __name__ == "__main__":
    unittest.main()
