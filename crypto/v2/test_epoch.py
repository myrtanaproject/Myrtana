"""Epochs (step 47g): the chain, HPKE, forward skip, epoch_keys, IS_EPOCH_INIT, ERR_KEY_LOST.

The sender (IK_A) builds real envelopes: the HPKE derivation of the root, the CK chain, AEAD, the signature.
The recipient (IK_B, Bob) accepts through ProtocolA.receive_envelope.
"""

import hashlib
import os
import sqlite3
import tempfile
import unittest

import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)
from unittest import mock

import ed25519_strict as ed
import epoch
import hpke
import protocol_a as pa
import storage
import wire
from protocol_a import Action, Reason
from test_protocol_a import D, IK_A, IK_B, SEED_A, SEED_B, T0, W, _flip, _nonce

MSG_ID = hashlib.sha256(b"epoch-msg").digest()[:16]
def _msg_id_for(epoch_id, j):
    """msg_id is unique per message (section 3): it depends on the epoch and the index."""
    return hashlib.sha256(b"epoch-msg" + epoch_id + j.to_bytes(2, "big")).digest()[:16]
EPOCH_ID = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
EPOCH_ROOT = bytes.fromhex("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f")
REF = "docs/vectors-epoch-chain.md"
REF_RFC = "docs/vectors-rfc.md"


def _rfc_vectors(heading):
    """The section docs/vectors-rfc.md, whose heading starts with the heading (up to the next "## ").
    Returns (fields, exports): fields — a dictionary "name -> string" from the lines of the form
    "- name: value" (the explanation in brackets after the name is discarded); exports — a list
    (exporter_context in hex, L, the value in hex) from the lines "- context: '..', L: n, value: ..."."""
    import re
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "..", "..", REF_RFC), encoding="utf-8") as f:
        lines = f.read().split("\n")
    start = [i for i, line in enumerate(lines) if line.startswith(heading)]
    if len(start) != 1:
        raise AssertionError(f"{REF_RFC}: section «{heading}» not found unambiguously")
    fields, exports = {}, []
    for line in lines[start[0] + 1:]:
        if line.startswith("## "):
            break
        m = re.fullmatch(r"- context: '([0-9a-f]*)', L: (\d+), value: ([0-9a-f]+)", line)
        if m:
            exports.append((m.group(1), int(m.group(2)), m.group(3)))
            continue
        m = re.fullmatch(r"- (\w+)(?: \([^)]*\))?: (.*)", line)
        if m:
            if m.group(1) in fields:
                raise AssertionError(f"{REF_RFC}: field {m.group(1)} is repeated")
            fields[m.group(1)] = m.group(2)
    return fields, exports


def _info(key_id, epoch_id=EPOCH_ID):
    return b"myrtana-v2-epoch-init" + IK_A + IK_B + epoch_id + key_id


class Sender:
    """The sender: builds envelopes as described in section 17.3."""

    def __init__(self, pk_bob_prekey, key_id, epoch_id=EPOCH_ID):
        self.key_id = key_id
        self.epoch_id = epoch_id
        sk_e = os.urandom(32)
        self.enc, ctx = hpke.setup_base_s(pk_bob_prekey, _info(key_id, epoch_id), sk_e)
        root = ctx.export(epoch.LABEL_EPOCH_ROOT, 32)
        self.root = root                                           # the root of the epoch (for the erasure tests)
        self.cks = [epoch.chain_init(epoch_id, root)]              # cks[i] = CK_i

    def ck(self, i):
        while len(self.cks) <= i:
            self.cks.append(epoch.chain_next(self.cks[-1], len(self.cks)))
        return self.cks[i]

    def envelope(self, j, plaintext, *, init=False, created_at=T0, flags=None, key_id=None,
                 epoch_id=None, seed=SEED_A, sign=True, msg_id=None):
        epoch_id = self.epoch_id if epoch_id is None else epoch_id
        mid = _msg_id_for(epoch_id, j) if msg_id is None else msg_id
        if flags is None:
            flags = 0x01 if init else 0x00
        header = (bytes([wire.VER, wire.T_DATA_ENVELOPE]) + IK_A + epoch_id
                  + j.to_bytes(2, "big") + mid + created_at.to_bytes(8, "big") + bytes([flags]))
        body = epoch.seal(self.ck(j - 1), j, header, plaintext)
        if init:
            kid = (self.key_id if key_id is None else key_id)
            payload = kid + self.enc + body
        else:
            payload = body
        sig = ed.sign(seed, wire.signed_envelope(header, payload)) if sign else bytes(64)
        return header + payload + sig


class EpochBase(unittest.TestCase):
    OWN_IK = IK_B

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "keys.sqlite")
        self.secret = os.urandom(24).hex()
        self.store = storage.KeyStore.create(self.path, self.secret)
        self.addCleanup(self._close)
        self.node = pa.ProtocolA(self.store, self.OWN_IK)
        self.key_id = os.urandom(4)
        self.priv = os.urandom(32)
        self.store.put_prekey(IK_A, self.key_id, self.priv)          # Bob's pre-key for Alice
        self.sender = Sender(hpke.public_from_private(self.priv), self.key_id)

    def _close(self):
        try:
            self.store.close()
        except Exception:
            pass

    def epoch_row(self):
        return self.store.protocol_a_db().execute(
            "SELECT last_msg_index, nonce, ciphertext FROM epoch_keys").fetchall()

    def accept(self, pkt, clock=T0):
        return self.node.receive_envelope(pkt, clock, self.store)

    def init(self, plaintext=b"hello"):
        return self.accept(self.sender.envelope(1, plaintext, init=True))

    def prekey_row(self):
        """The row of a pre-key as in the file: (status, deprecated_at_ms, ver, row_mac)."""
        return self.store.protocol_a_db().execute(
            "SELECT status, deprecated_at_ms, ver, row_mac FROM prekeys"
            " WHERE contact_id = ? AND key_id = ?", (IK_A, self.key_id)).fetchone()

    def restore_prekey_row(self, row):
        """Return the row to its previous state by direct SQL, without the KEK (a rollback of the row)."""
        self.store.protocol_a_db().execute(
            "UPDATE prekeys SET status = ?, deprecated_at_ms = ?, ver = ?, row_mac = ?"
            " WHERE contact_id = ? AND key_id = ?", (*row, IK_A, self.key_id))

    def wipe_spy(self):
        """A substitution of storage._wipe: it records (the value before the erasing, the object itself) and erases it."""
        captured = []
        real = storage._wipe

        def spy(buf):
            captured.append((bytes(buf), buf))
            real(buf)

        return captured, mock.patch.object(storage, "_wipe", side_effect=spy)

    def assert_wiped(self, captured, value, name):
        """The bytearray object with the value value was passed to _wipe and is now zero."""
        hits = [buf for before, buf in captured if before == bytes(value)]
        self.assertTrue(hits, f"{name}: the value was not passed to wiping")
        for buf in hits:
            self.assertIsInstance(buf, bytearray, f"{name}: only bytearray is wiped")
            self.assertEqual(bytes(buf), bytes(len(buf)), f"{name}: was not wiped")


# ============================================================ the vectors of the chain (17.3)

class ChainVectors(unittest.TestCase):
    def _ref(self):
        here = os.path.dirname(os.path.abspath(__file__))
        return open(os.path.join(here, "..", "..", REF), encoding="utf-8").read()

    def test_chain_matches_reference_file(self):
        ck = epoch.chain_init(EPOCH_ID, EPOCH_ROOT)
        ref = self._ref()
        self.assertIn(ck.hex(), ref)
        for i in range(1, 4):
            mk = epoch.message_key(ck, i)
            nonce = epoch.message_nonce(mk)
            ck = epoch.chain_next(ck, i)
            for value in (mk, nonce, ck):
                self.assertIn(value.hex(), ref, f"value of step {i} does not match the reference")

    def test_ck0_is_hkdf_extract_with_epoch_id_as_salt(self):
        import derive
        self.assertEqual(epoch.chain_init(EPOCH_ID, EPOCH_ROOT),
                         derive.hkdf_extract(EPOCH_ID, EPOCH_ROOT))

    def test_msg_index_bounds(self):
        ck = epoch.chain_init(EPOCH_ID, EPOCH_ROOT)
        for bad in (0, 51, -1, True):
            with self.subTest(bad):
                with self.assertRaises(epoch.EpochError):
                    epoch.message_key(ck, bad)


# ============================================================ HPKE (RFC 9180, variant B)

class HpkeSelf(unittest.TestCase):
    def test_sender_and_receiver_export_same_root(self):
        sk = os.urandom(32)
        enc, cs = hpke.setup_base_s(hpke.public_from_private(sk), b"info", os.urandom(32))
        cr = hpke.setup_base_r(enc, sk, b"info")
        self.assertEqual(cs.export(b"x", 32), cr.export(b"x", 32))

    def test_info_and_label_bind_the_export(self):
        sk = os.urandom(32)
        enc, cs = hpke.setup_base_s(hpke.public_from_private(sk), b"info", os.urandom(32))
        base = cs.export(b"myrtana-v2-epoch-root", 32)
        self.assertNotEqual(hpke.setup_base_r(enc, sk, b"other").export(b"myrtana-v2-epoch-root", 32), base)
        self.assertNotEqual(cs.export(b"other-label", 32), base)

    def test_rfc9180_a2_1_vectors(self):
        """RFC 9180, appendix A.2.1 (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
        ChaCha20Poly1305, mode_base). All values are read from docs/vectors-rfc.md."""
        v, exports = _rfc_vectors("## RFC 9180")
        h = bytes.fromhex
        self.assertEqual((int(v["mode"]), int(v["kem_id"]), int(v["kdf_id"]), int(v["aead_id"])),
                         (hpke.MODE_BASE, hpke.KEM_ID, hpke.KDF_ID, hpke.AEAD_ID))
        info, sk_e, sk_r = h(v["info"]), h(v["skEm"]), h(v["skRm"])
        self.assertEqual(hpke.public_from_private(sk_e).hex(), v["pkEm"])
        self.assertEqual(hpke.public_from_private(sk_r).hex(), v["pkRm"])
        # the sender: the ephemeral key skEm is set explicitly
        enc, ctx_s = hpke.setup_base_s(h(v["pkRm"]), info, sk_e)
        self.assertEqual(enc.hex(), v["enc"])
        # the recipient: from the enc of the file
        ctx_r = hpke.setup_base_r(h(v["enc"]), sk_r, info)
        # intermediate values (a test access, the same derivation code)
        mid = hpke._test_key_schedule(h(v["enc"]), sk_r, info)
        for name in ("shared_secret", "key_schedule_context", "secret", "key", "base_nonce",
                     "exporter_secret"):
            with self.subTest(name):
                self.assertEqual(mid[name].hex(), v[name])
        self.assertEqual((len(mid["key"]), len(mid["base_nonce"])), (32, 12))
        self.assertEqual(ctx_s._exporter_secret.hex(), v["exporter_secret"])
        self.assertEqual(ctx_r._exporter_secret.hex(), v["exporter_secret"])
        # three exports: '', 00, 54657374436f6e74657874
        self.assertEqual([c for c, _, _ in exports], ["", "00", "54657374436f6e74657874"])
        for context, length, value in exports:
            with self.subTest(export=context):
                self.assertEqual(ctx_s.export(h(context), length).hex(), value)
                self.assertEqual(ctx_r.export(h(context), length).hex(), value)


# ============================================================ IS_EPOCH_INIT and forward skip

class EpochReceive(EpochBase):
    def test_init_accepted_and_state_stored_with_last_one(self):
        d = self.init(b"hello")
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        self.assertEqual(d.plaintext, b"hello")
        rows = self.epoch_row()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], 1)

    def test_in_order_messages(self):
        self.init(b"m1")
        for j, text in ((2, b"m2"), (3, b"m3")):
            d = self.accept(self.sender.envelope(j, text))
            self.assertEqual((d.action, d.plaintext), (Action.ACCEPT, text))
        self.assertEqual(self.epoch_row()[0][0], 3)

    def test_forward_skip_accepts_later_message_and_skips_keys(self):
        self.init(b"m1")
        d = self.accept(self.sender.envelope(4, b"m4"))
        self.assertEqual((d.action, d.plaintext), (Action.ACCEPT, b"m4"))
        self.assertEqual(self.epoch_row()[0][0], 4)
        # the intermediate keys 2 and 3 are not stored: a late packet is silently discarded
        d = self.accept(self.sender.envelope(2, b"m2"))
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STALE_INDEX))

    def test_boundary_index_fifty_reachable_by_forward_skip(self):
        self.init(b"m1")
        d = self.accept(self.sender.envelope(50, b"m50"))
        self.assertEqual((d.action, d.plaintext), (Action.ACCEPT, b"m50"))
        self.assertEqual(self.epoch_row()[0][0], 50)

    def test_index_above_fifty_replied_as_epoch_exceeded_not_decrypted(self):
        self.init(b"m1")
        header = (bytes([wire.VER, wire.T_DATA_ENVELOPE]) + IK_A + EPOCH_ID
                  + (51).to_bytes(2, "big") + MSG_ID + T0.to_bytes(8, "big") + bytes([0]))
        payload = os.urandom(40)                                     # is not decrypted: it is not needed
        pkt = header + payload + ed.sign(SEED_A, wire.signed_envelope(header, payload))
        d = self.accept(pkt)
        self.assertEqual((d.action, d.reason), (Action.REPLY_EPOCH_EXCEEDED, Reason.EPOCH_EXCEEDED))
        self.assertEqual(self.epoch_row()[0][0], 1)                  # the state did not change

    def test_bad_mac_is_silent_and_state_unchanged(self):
        self.init(b"m1")
        before = self.epoch_row()
        body_pkt = self.sender.envelope(2, b"m2")
        bad = _signed_with_flipped_body(body_pkt, self.sender)
        d = self.accept(bad)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_MAC))
        self.assertEqual(self.epoch_row(), before)

    def test_repeat_init_same_epoch_gets_ack_duplicate_without_change(self):
        d1 = self.init(b"m1")
        before = self.epoch_row()
        d = self.accept(self.sender.envelope(1, b"again", init=True, msg_id=d1.packet.msg_id))
        self.assertEqual((d.action, d.reason), (Action.REPLY_ACK, Reason.DUPLICATE_MSG_ID))
        self.assertEqual(self.epoch_row(), before)

    def test_init_must_carry_index_one(self):
        d = self.accept(self.sender.envelope(2, b"x", init=True))
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.INIT_INDEX))
        self.assertEqual(self.epoch_row(), [])

    def test_unknown_prekey_gives_err_key_lost_then_throttled(self):
        pkt = self.sender.envelope(1, b"x", init=True, key_id=os.urandom(4))
        d = self.accept(pkt)
        self.assertEqual((d.action, d.reason), (Action.REPLY_KEY_LOST, Reason.KEY_LOST))
        self.assertEqual(d.packet.msg_id, _msg_id_for(EPOCH_ID, 1))
        d = self.accept(self.sender.envelope(1, b"y", init=True, key_id=os.urandom(4)), T0 + 1000)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.ERR_THROTTLED))

    def test_missing_epoch_for_non_init_gives_err_key_lost(self):
        d = self.accept(self.sender.envelope(2, b"x"))
        self.assertEqual((d.action, d.reason), (Action.REPLY_KEY_LOST, Reason.KEY_LOST))

    def test_err_key_lost_shares_window_with_err_stale(self):
        self.assertTrue(self.node._err_allowed(IK_A, T0))             # ERR_STALE_REQUEST went out
        # An envelope of an epoch (IS_EPOCH_INIT = 0) without epoch_keys is not checked against the window and does not spend it
        # (17.3): ERR_KEY_LOST is not sent for it.
        d = self.accept(self.sender.envelope(2, b"x"), T0 + 5000)
        self.assertEqual((d.action, d.reason), (Action.REPLY_KEY_LOST, Reason.KEY_LOST))
        # ERR_KEY_LOST for IS_EPOCH_INIT = 1 — in the common window with ERR_STALE_REQUEST.
        d = self.accept(self.sender.envelope(1, b"y", init=True, key_id=os.urandom(4)), T0 + 6000)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.ERR_THROTTLED))

    def test_storage_failure_changes_nothing(self):
        before = self.epoch_row()
        with mock.patch.object(storage.KeyStore, "epoch_put",
                               side_effect=storage.StorageError("test")):
            d = self.accept(self.sender.envelope(1, b"x", init=True))
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertEqual(self.epoch_row(), before)
        self.assertFalse(self.store.epoch_exists(IK_A, EPOCH_ID))

    def test_bad_signature_dropped_before_state(self):
        pkt = self.sender.envelope(1, b"x", init=True, sign=False)
        d = self.accept(pkt)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_SIGNATURE))
        self.assertFalse(self.store.epoch_exists(IK_A, EPOCH_ID))


class EpochLifecycle(EpochBase):
    """The status of the pre-key USED, the period DEPRECATED (W + D), erasing of the secrets of the receipt (step 47d)."""

    def test_successful_init_marks_prekey_used_in_same_commit(self):
        self.init(b"m1")
        self.assertEqual(self.store.get_prekey_meta(IK_A, self.key_id)[0], storage.STATUS_USED)

    def test_used_prekey_refuses_new_epoch_with_err_key_lost(self):
        self.init(b"m1")
        other = Sender(hpke.public_from_private(self.priv), self.key_id,
                       epoch_id=bytes(range(16, 32)))
        second_epoch = bytes(range(16, 32))
        d = self.accept(other.envelope(1, b"second", init=True))
        self.assertEqual((d.action, d.reason), (Action.REPLY_KEY_LOST, Reason.KEY_LOST))
        # (a) there is no epoch_keys row for the second epoch_id; the first epoch is in place
        self.assertFalse(self.store.epoch_exists(IK_A, second_epoch))
        self.assertTrue(self.store.epoch_exists(IK_A, EPOCH_ID))
        self.assertEqual(len(self.epoch_row()), 1)
        # (b) the status of the pre-key remained USED
        self.assertEqual(self.store.get_prekey_meta(IK_A, self.key_id)[0], storage.STATUS_USED)

    def test_mark_used_rolls_back_with_failed_epoch_write(self):
        with mock.patch.object(storage.KeyStore, "epoch_put",
                               side_effect=storage.StorageError("test")):
            d = self.accept(self.sender.envelope(1, b"x", init=True))
        self.assertEqual(d.reason, Reason.STORE_FAILED)
        self.assertEqual(self.store.get_prekey_meta(IK_A, self.key_id)[0], storage.STATUS_ACTIVE)

    def test_deprecated_prekey_boundary_w_plus_d(self):
        self.store.set_status(IK_A, self.key_id, storage.STATUS_DEPRECATED, now_ms=T0)
        at_limit = T0 + W + D
        d = self.accept(self.sender.envelope(1, b"edge", init=True, created_at=at_limit), at_limit)
        self.assertEqual((d.action, d.plaintext), (Action.ACCEPT, b"edge"))

    def test_deprecated_prekey_expired_by_one_ms_gives_err_key_lost(self):
        self.store.set_status(IK_A, self.key_id, storage.STATUS_DEPRECATED, now_ms=T0)
        late = T0 + W + D + 1
        d = self.accept(self.sender.envelope(1, b"late", init=True, created_at=late), late)
        self.assertEqual((d.action, d.reason), (Action.REPLY_KEY_LOST, Reason.KEY_LOST))

    def test_deprecated_without_timestamp_cannot_be_created(self):
        # 11.6: DEPRECATED without a mark is not created.
        key_id = storage_other_key_id(self.key_id)
        with self.assertRaises(ValueError):
            self.store.put_prekey(IK_A, key_id, os.urandom(32), status=storage.STATUS_DEPRECATED)
        self.assertFalse(self.store.epoch_exists(IK_A, EPOCH_ID))

    def test_deprecated_timestamp_erased_by_sql_refused_at_init(self):
        self.store.set_status(IK_A, self.key_id, storage.STATUS_DEPRECATED, now_ms=T0)
        self.store.protocol_a_db().execute("UPDATE prekeys SET deprecated_at_ms = NULL")
        d = self.accept(self.sender.envelope(1, b"x", init=True))
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertFalse(self.store.epoch_exists(IK_A, EPOCH_ID))

    def test_deprecated_requires_timestamp_and_is_written_with_status(self):
        with self.assertRaises(ValueError):
            self.store.set_status(IK_A, self.key_id, storage.STATUS_DEPRECATED)
        self.store.set_status(IK_A, self.key_id, storage.STATUS_DEPRECATED, now_ms=T0)
        self.assertEqual(self.store.get_prekey_meta(IK_A, self.key_id), (storage.STATUS_DEPRECATED, T0))
        # the transition to ACTIVE/USED does not touch the mark
        self.store.set_status(IK_A, self.key_id, storage.STATUS_ACTIVE)
        self.assertEqual(self.store.get_prekey_meta(IK_A, self.key_id)[1], T0)

    def test_failed_status_write_leaves_no_timestamp(self):
        with self.assertRaises(storage.KeyNotFoundError):
            self.store.set_status(IK_B, self.key_id, storage.STATUS_DEPRECATED, now_ms=T0)
        self.assertEqual(self.store.get_prekey_meta(IK_A, self.key_id), (storage.STATUS_ACTIVE, None))

    def test_root_and_ck0_are_wiped_after_init(self):
        """Exactly the root of the epoch and CK_0 (by the values of the sender) are passed to the erasing as
        bytearrays and zeroed; the same — the private pre-key, MK_1, nonce_1 and CK_1."""
        root, ck0 = self.sender.root, self.sender.ck(0)
        self.assertNotEqual(root, ck0)
        captured, patch = self.wipe_spy()
        with patch:
            d = self.init(b"wipe")
        self.assertEqual((d.action, d.plaintext), (Action.ACCEPT, b"wipe"))
        self.assert_wiped(captured, root, "epoch_root")
        self.assert_wiped(captured, ck0, "CK_0")
        mk1 = epoch.message_key(ck0, 1)
        self.assert_wiped(captured, self.priv, "private prekey")
        self.assert_wiped(captured, mk1, "MK_1")
        self.assert_wiped(captured, epoch.message_nonce(mk1), "nonce_1")
        self.assert_wiped(captured, self.sender.ck(1), "CK_1")
        # all the passed bytearrays are erased, and not a single secret is passed as bytes
        for before, buf in captured:
            self.assertIsInstance(buf, bytearray)
            self.assertEqual(bytes(buf), bytes(len(buf)), "secret was not wiped")
        # the state is written before the erasing: the correct CK_1 lies in the database
        self.assertEqual(self.store.epoch_get(IK_A, EPOCH_ID), (self.sender.ck(1), 1))

    def test_root_and_ck0_wiped_when_first_message_fails_aead(self):
        root, ck0 = self.sender.root, self.sender.ck(0)
        bad = _signed_with_flipped_body(self.sender.envelope(1, b"x", init=True), self.sender)
        captured, patch = self.wipe_spy()
        with patch:
            d = self.accept(bad)
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.BAD_MAC))
        self.assert_wiped(captured, root, "epoch_root")
        self.assert_wiped(captured, ck0, "CK_0")
        mk1 = epoch.message_key(ck0, 1)
        self.assert_wiped(captured, mk1, "MK_1")
        self.assert_wiped(captured, epoch.message_nonce(mk1), "nonce_1")
        self.assertFalse(self.store.epoch_exists(IK_A, EPOCH_ID))

    def test_forward_skip_wipes_intermediate_chain_keys_mk_and_nonce(self):
        self.init(b"m1")
        pkt = self.sender.envelope(5, b"m5")
        captured, patch = self.wipe_spy()
        with patch:
            d = self.accept(pkt)
        self.assertEqual((d.action, d.plaintext), (Action.ACCEPT, b"m5"))
        for i in (1, 2, 3, 4, 5):          # CK_1 (the working copy), the intermediate CK_2..CK_4, CK_5
            self.assert_wiped(captured, self.sender.ck(i), f"CK_{i}")
        mk5 = epoch.message_key(self.sender.ck(4), 5)
        self.assert_wiped(captured, mk5, "MK_5")
        self.assert_wiped(captured, epoch.message_nonce(mk5), "nonce_5")
        for before, buf in captured:
            self.assertEqual(bytes(buf), bytes(len(buf)), "secret was not wiped")
        self.assertEqual(self.store.epoch_get(IK_A, EPOCH_ID), (self.sender.ck(5), 5))

    def test_open_at_wipes_chain_and_returns_bytearray_ck(self):
        ck0 = epoch.chain_init(EPOCH_ID, EPOCH_ROOT)
        cks = [ck0]
        for i in range(1, 4):
            cks.append(epoch.chain_next(cks[-1], i))
        body = epoch.seal(cks[2], 3, b"aad", b"text")
        captured, patch = self.wipe_spy()
        with patch:
            plaintext, ck3 = epoch.open_at(ck0, 0, 3, b"aad", body)
        self.assertEqual(plaintext, b"text")
        self.assertIsInstance(ck3, bytearray)                # erased by the caller
        self.assertEqual(bytes(ck3), cks[3])
        for i in (0, 1, 2):
            self.assert_wiped(captured, cks[i], f"CK_{i}")
        mk3 = epoch.message_key(cks[2], 3)
        self.assert_wiped(captured, mk3, "MK_3")
        self.assert_wiped(captured, epoch.message_nonce(mk3), "nonce_3")
        self.assertNotIn(cks[3], [before for before, _ in captured])   # CK_3 is handed to the caller
        self.assertEqual(ck0, epoch.chain_init(EPOCH_ID, EPOCH_ROOT))   # the input (bytes) is not touched

    def test_open_at_wipes_on_aead_failure(self):
        ck0 = epoch.chain_init(EPOCH_ID, EPOCH_ROOT)
        ck1 = epoch.chain_next(ck0, 1)
        body = epoch.seal(ck1, 2, b"aad", b"text")
        captured, patch = self.wipe_spy()
        with patch:
            with self.assertRaises(epoch.AeadError):
                epoch.open_at(ck0, 0, 2, b"other-aad", body)
        mk2 = epoch.message_key(ck1, 2)
        for value, name in ((ck0, "CK_0"), (ck1, "CK_1"), (mk2, "MK_2"),
                            (epoch.message_nonce(mk2), "nonce_2")):
            self.assert_wiped(captured, value, name)

    def test_seal_wipes_mk_and_nonce(self):
        ck0 = epoch.chain_init(EPOCH_ID, EPOCH_ROOT)
        mk1 = epoch.message_key(ck0, 1)
        captured, patch = self.wipe_spy()
        with patch:
            epoch.seal(ck0, 1, b"aad", b"text")
        self.assert_wiped(captured, mk1, "MK_1")
        self.assert_wiped(captured, epoch.message_nonce(mk1), "nonce_1")


class PrekeyRowIntegrity(EpochBase):
    """13.7 item 4 (corrections A3 and A4, 2026-11-17): a status, deprecated_at_ms or version counter changed without the KEK, and also a rollback
    of the row with its previous MAC — a refusal on IS_EPOCH_INIT
    (DROP STORE_FAILED: no reply to the network, no epoch_keys row, no exception).
    A mark DEPRECATED that the store RETURNED not as a non-negative integer (branch A4
    in receive_envelope) — also DROP STORE_FAILED, without ERR_KEY_LOST and without the window _err_allowed."""

    def assert_refused(self, d, epoch_id=EPOCH_ID):
        self.assertEqual((d.action, d.reason), (Action.DROP, Reason.STORE_FAILED))
        self.assertIsNone(d.plaintext)
        self.assertFalse(self.store.epoch_exists(IK_A, epoch_id))

    def second_sender(self):
        return Sender(hpke.public_from_private(self.priv), self.key_id,
                      epoch_id=bytes(range(16, 32)))

    def test_rollback_used_to_active_with_old_mac_refused_at_init(self):
        old = self.prekey_row()
        self.assertEqual(old[0], storage.STATUS_ACTIVE)
        self.assertEqual(self.init(b"m1").action, Action.ACCEPT)
        self.assertEqual(self.prekey_row()[0], storage.STATUS_USED)
        self.restore_prekey_row(old)                         # USED -> ACTIVE, the previous MAC, valid
        self.assertEqual(self.prekey_row(), old)
        other = self.second_sender()
        d = self.accept(other.envelope(1, b"second", init=True))
        self.assert_refused(d, other.epoch_id)
        self.assertEqual(len(self.epoch_row()), 1)           # only the first epoch
        self.assertEqual(self.prekey_row(), old)             # the refusal wrote nothing

    def test_rollback_used_to_active_refused_after_reopen(self):
        old = self.prekey_row()
        self.init(b"m1")
        self.restore_prekey_row(old)
        self.store.close()
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.path, self.secret)

    def test_rollback_deprecated_to_active_with_old_mac_refused_at_init(self):
        old = self.prekey_row()
        self.store.set_status(IK_A, self.key_id, storage.STATUS_DEPRECATED, now_ms=T0)
        self.restore_prekey_row(old)                         # DEPRECATED -> ACTIVE
        late = T0 + W + D + 1                                # the DEPRECATED period has already run out
        d = self.accept(self.sender.envelope(1, b"late", init=True, created_at=late), late)
        self.assert_refused(d)

    def test_rollback_of_deprecated_timestamp_refused_at_init(self):
        # DEPRECATED(T0) -> ACTIVE -> DEPRECATED(long ago, the period has run out): the return of the previous row
        # with a later mark T0 would again make the pre-key usable
        early = T0 - 2 * (W + D)
        self.store.set_status(IK_A, self.key_id, storage.STATUS_DEPRECATED, now_ms=T0)
        fresh = self.prekey_row()
        self.store.set_status(IK_A, self.key_id, storage.STATUS_ACTIVE)
        self.store.set_status(IK_A, self.key_id, storage.STATUS_DEPRECATED, now_ms=early)
        self.restore_prekey_row(fresh)
        self.assert_refused(self.init())

    def test_shifted_deprecated_at_refused_at_init_with_open_store(self):
        self.store.set_status(IK_A, self.key_id, storage.STATUS_DEPRECATED, now_ms=T0)
        late = T0 + W + D + 1
        self.store.protocol_a_db().execute(
            "UPDATE prekeys SET deprecated_at_ms = ?", (late,))     # an "extension" of the period
        d = self.accept(self.sender.envelope(1, b"late", init=True, created_at=late), late)
        self.assert_refused(d)

    def test_shifted_deprecated_at_refused_on_open(self):
        self.store.set_status(IK_A, self.key_id, storage.STATUS_DEPRECATED, now_ms=T0)
        self.store.close()
        conn = sqlite3.connect(self.path)
        conn.execute("UPDATE prekeys SET deprecated_at_ms = ?", (T0 + 1,))
        conn.commit()
        conn.close()
        with self.assertRaises(storage.RowMacError):
            storage.KeyStore.open(self.path, self.secret)

    def test_changed_version_counter_refused_at_init(self):
        for ver in (2, 7):
            with self.subTest(ver):
                self.store.protocol_a_db().execute("UPDATE prekeys SET ver = ?", (ver,))
                self.assert_refused(self.init())
        self.store.protocol_a_db().execute("UPDATE prekeys SET ver = 1")
        self.assertEqual(self.init(b"ok").action, Action.ACCEPT)    # the refusal was caused by the counter

    def test_status_changed_by_sql_refused_at_init(self):
        self.init(b"m1")
        self.store.protocol_a_db().execute("UPDATE prekeys SET status = 'ACTIVE'")
        other = self.second_sender()
        self.assert_refused(self.accept(other.envelope(1, b"second", init=True)), other.epoch_id)

    BAD_DEPRECATED_AT = ("x", "123", 1.5, b"\x00", True, -1)

    def _init_with_bad_mark(self, bad, clock):
        """IS_EPOCH_INIT with a store that returns (DEPRECATED, bad). The store is replaced:
        the branch of receive_envelope is checked exactly (such a mark cannot be written to the file without the KEK —
        see test_non_integer_deprecated_at_in_file_is_refusal_not_exception)."""
        with mock.patch.object(storage.KeyStore, "get_prekey_meta",
                               return_value=(storage.STATUS_DEPRECATED, bad)):
            return self.accept(self.sender.envelope(1, b"x", init=True, created_at=clock), clock)

    def test_bad_deprecated_at_from_store_gives_drop_store_failed(self):
        """A4: the DEPRECATED mark — not an integer or a negative number —
        DROP STORE_FAILED (a substitution or a failure of the row, 13.7 item 4), not ERR_KEY_LOST and not an exception. The window _err_allowed
        is not used: a repeat in the same 10-minute window gives the same DROP STORE_FAILED, not ERR_THROTTLED."""
        clock = T0
        for bad in self.BAD_DEPRECATED_AT:
            with self.subTest(repr(bad)):
                d = self._init_with_bad_mark(bad, clock)
                self.assertIsInstance(d, pa.Decision)
                self.assert_refused(d)
                d = self._init_with_bad_mark(bad, clock + 1000)          # the same window
                self.assert_refused(d)
                self.assertEqual(self.epoch_row(), [])
            clock += pa.ERR_THROTTLE_MS
        # the refusals wrote nothing: the pre-key is the previous one and usable
        self.assertEqual(self.prekey_row()[:3], (storage.STATUS_ACTIVE, None, 1))
        # the window of ERR_* is not opened by the refusals: the first ERR_KEY_LOST to this IK passes
        d = self.accept(self.sender.envelope(2, b"x", created_at=clock), clock)
        self.assertEqual((d.action, d.reason), (Action.REPLY_KEY_LOST, Reason.KEY_LOST))
        d = self.accept(self.sender.envelope(1, b"ok", init=True, created_at=clock), clock)
        self.assertEqual(d.action, Action.ACCEPT)

    def test_bad_deprecated_at_is_store_failed_when_err_window_already_open(self):
        """A4, variant 1: the window of ERR_KEY_LOST is not used for a damaged mark. If
        ERR_* has already gone to this IK, each value still gives DROP STORE_FAILED — and
        never DROP ERR_THROTTLED."""
        self.assertTrue(self.node._err_allowed(IK_A, T0))
        for i, bad in enumerate(self.BAD_DEPRECATED_AT):
            with self.subTest(repr(bad)):
                d = self._init_with_bad_mark(bad, T0 + 1000 * (i + 1))
                self.assert_refused(d)
                self.assertEqual(self.epoch_row(), [])

    def test_valid_deprecated_at_from_store_is_not_treated_as_bad(self):
        """A4, the other side: a whole non-negative mark (including 0) — the usual rule of the period W + D,
        not the branch of a damaged mark."""
        d = self._init_with_bad_mark(T0, T0)                         # in time: the pre-key is usable
        self.assertEqual(d.action, Action.ACCEPT)
        other = self.second_sender()
        with mock.patch.object(storage.KeyStore, "get_prekey_meta",
                               return_value=(storage.STATUS_DEPRECATED, 0)):
            d = self.accept(other.envelope(1, b"x", init=True))      # 0 — the period has run out long ago
        self.assertEqual((d.action, d.reason), (Action.REPLY_KEY_LOST, Reason.KEY_LOST))

    def test_non_integer_deprecated_at_in_file_is_refusal_not_exception(self):
        """A4 end to end: 'x' was written to the file by direct SQL with the store open. The branch A4 in receive_envelope
        is not reached: the mark is covered by row_mac, get_prekey_meta gives RowMacError, and by 13.7 item 4 this is DROP STORE_FAILED
        (no reply to the network) — the same outcome as in the branch A4."""
        self.store.set_status(IK_A, self.key_id, storage.STATUS_DEPRECATED, now_ms=T0)
        self.store.protocol_a_db().execute("UPDATE prekeys SET deprecated_at_ms = 'x'")
        self.assertEqual(self.prekey_row()[1], "x")
        self.assert_refused(self.init())


def storage_other_key_id(key_id):
    """A Key_ID different from the given one."""
    while True:
        other = os.urandom(4)
        if other != key_id:
            return other


class Rfc5869Vectors(unittest.TestCase):
    """HKDF-SHA256 per RFC 5869, Appendix A (cases 1–3). The values are from docs/vectors-rfc.md,
    which are checked against the text of the RFC (sections A.1–A.3). The computation is by the functions of the project derive.py."""

    def check(self, heading):
        import derive
        fields, _ = _rfc_vectors(heading)
        ikm = bytes.fromhex(fields["IKM"])
        salt = bytes.fromhex(fields["salt"])
        info = bytes.fromhex(fields["info"])
        prk = derive.hkdf_extract(salt, ikm)
        self.assertEqual(prk.hex(), fields["PRK"])
        self.assertEqual(derive.hkdf_expand(prk, info, int(fields["L"])).hex(), fields["OKM"])

    def test_case_1_basic(self):
        self.check("## RFC 5869, Appendix A.1 ")

    def test_case_2_longer_inputs_outputs(self):
        self.check("## RFC 5869, Appendix A.2 ")

    def test_case_3_zero_length_salt_and_info(self):
        self.check("## RFC 5869, Appendix A.3 ")


class Rfc8439Vector(unittest.TestCase):
    def test_rfc8439_2_8_2_vector(self):
        """RFC 8439, section 2.8.2 (AEAD_CHACHA20_POLY1305). All values are read from
        docs/vectors-rfc.md; the library ChaCha20Poly1305 is checked."""
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        v, _ = _rfc_vectors("## RFC 8439")
        h = bytes.fromhex
        key, nonce, aad = h(v["key"]), h(v["nonce"]), h(v["aad"])
        plaintext = v["plaintext"].encode("utf-8")
        self.assertEqual((len(key), len(nonce), len(plaintext)), (32, 12, 114))
        out = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
        self.assertEqual(out[:-16].hex(), v["ciphertext"])
        self.assertEqual(out[-16:].hex(), v["tag"])
        self.assertEqual(ChaCha20Poly1305(key).decrypt(nonce, out, aad), plaintext)


def _signed_with_flipped_body(pkt, sender):
    """An envelope with a damaged ciphertext, but a valid signature of the sender (the AEAD must fail)."""
    header = pkt[:wire.ENVELOPE_HEADER_LEN]
    payload = bytearray(pkt[wire.ENVELOPE_HEADER_LEN:-wire.SIG_LEN])
    payload[-1] ^= 0x01
    payload = bytes(payload)
    sig = ed.sign(SEED_A, wire.signed_envelope(header, payload))
    return header + payload + sig


# ============================================================ epoch_keys: AAD, MAC, absence

class EpochKeysStore(EpochBase):
    def test_epoch_row_roundtrip_and_aad_binds_last_index(self):
        self.init(b"m1")
        ck, last = self.store.epoch_get(IK_A, EPOCH_ID)
        self.assertEqual(last, 1)
        self.assertEqual(ck, self.sender.ck(1))

    def test_index_tamper_detected_by_row_mac(self):
        """A substitution of last_msg_index is caught by row_mac (it covers last_msg_index) before the AEAD — RowMacError."""
        self.init(b"m1")
        self.store.protocol_a_db().execute(
            "UPDATE epoch_keys SET last_msg_index = 2 WHERE contact_id = ?", (IK_A,))
        with self.assertRaises(storage.RowMacError):
            self.store.epoch_get(IK_A, EPOCH_ID)

    def test_blob_tamper_detected_by_aead(self):
        self.init(b"m1")
        db = self.store.protocol_a_db()
        nonce, ct = db.execute("SELECT nonce, ciphertext FROM epoch_keys").fetchone()
        ct2 = bytes([ct[0] ^ 1]) + ct[1:]
        db.execute("UPDATE epoch_keys SET ciphertext = ?", (ct2,))
        with self.assertRaises(storage.RowMacError):
            self.store.epoch_get(IK_A, EPOCH_ID)

    def test_epoch_table_has_row_mac_column(self):
        cols = [r[1] for r in self.store.protocol_a_db().execute("PRAGMA table_info(epoch_keys)")]
        self.assertIn("row_mac", cols)

    def test_message_on_tampered_row_is_silent_drop(self):
        self.init(b"m1")
        self.store.protocol_a_db().execute("UPDATE epoch_keys SET last_msg_index = 2")
        d = self.accept(self.sender.envelope(3, b"m3"))
        self.assertEqual(d.action, Action.DROP)

    def test_rows_are_per_contact_and_epoch(self):
        self.init(b"m1")
        with self.assertRaises(storage.KeyNotFoundError):
            self.store.epoch_get(IK_B, EPOCH_ID)

    def test_epoch_put_refuses_outside_transaction(self):
        with self.assertRaises(storage.StorageError):
            self.store.epoch_put(IK_A, EPOCH_ID, os.urandom(32), 1, T0)


class MsgIdDedup(EpochBase):
    """Deduplication of DATA_ENVELOPE (11.4, closed 2026-11-17): a msg_id accepted after the AEAD
    does not change the state again. A repeat with the same msg_id and another index or in a new epoch
    gives REPLY_ACK with DUPLICATE_MSG_ID (ACK_BUNDLE ack_kind = DUPLICATE); the state of the epochs,
    the pre-keys and the cache does not change."""

    def snapshot(self):
        db = self.store.protocol_a_db()
        return (db.execute("SELECT * FROM msg_id_cache ORDER BY msg_id").fetchall(),
                db.execute("SELECT * FROM epoch_keys").fetchall(),
                db.execute("SELECT * FROM prekeys ORDER BY key_id").fetchall())

    def test_same_msg_id_next_index_is_duplicate_and_changes_nothing(self):
        d1 = self.init(b"first")
        self.assertEqual((d1.action, d1.reason), (Action.ACCEPT, Reason.OK))
        before = self.snapshot()
        d = self.accept(self.sender.envelope(2, b"second", msg_id=d1.packet.msg_id))
        self.assertEqual((d.action, d.reason), (Action.REPLY_ACK, Reason.DUPLICATE_MSG_ID))
        self.assertEqual(self.snapshot(), before)

    def test_same_msg_id_in_new_epoch_is_duplicate_and_changes_nothing(self):
        d1 = self.init(b"first")
        before = self.snapshot()
        key2 = os.urandom(4)
        priv2 = os.urandom(32)
        self.store.put_prekey(IK_A, key2, priv2)
        sender2 = Sender(hpke.public_from_private(priv2), key2, epoch_id=os.urandom(16))
        d = self.accept(sender2.envelope(1, b"again", init=True, msg_id=d1.packet.msg_id))
        self.assertEqual((d.action, d.reason), (Action.REPLY_ACK, Reason.DUPLICATE_MSG_ID))
        db = self.store.protocol_a_db()
        self.assertEqual(db.execute("SELECT COUNT(*) FROM msg_id_cache").fetchone()[0], 1)
        self.assertEqual(self.snapshot()[0], before[0])
        self.assertEqual(self.snapshot()[1], before[1])
        self.assertEqual(db.execute(
            "SELECT status FROM prekeys WHERE key_id = ?", (key2,)).fetchone()[0],
            storage.STATUS_ACTIVE)

    def test_aead_failure_with_new_msg_id_does_not_record_it(self):
        self.init(b"first")
        before = self.snapshot()[0]
        bad = _signed_with_flipped_body(self.sender.envelope(2, b"x"), self.sender)
        self.assertEqual(self.accept(bad).reason, Reason.BAD_MAC)
        self.assertEqual(self.snapshot()[0], before)


class AckOnEnvelope(EpochBase):
    """ACK_BUNDLE on the path of DATA_ENVELOPE (11.4): NEW on
    a successful delivery, DUPLICATE on a repeat of the msg_id from the cache (including on KEY_LOST).
    The ACK is signed by IK_B (Bob), checked by wire_verify.verify_ack_bundle."""

    def setUp(self):
        super().setUp()
        self.node = pa.ProtocolA(self.store, IK_B, ack_signer=lambda m: ed.sign(SEED_B, m))

    def verified(self, ack):
        import wire_verify
        return wire_verify.verify_ack_bundle(ack, IK_A)

    def test_new_ack_on_successful_delivery(self):
        pkt = self.sender.envelope(1, b"hello", init=True)
        d = self.accept(pkt)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))
        ack = self.verified(d.ack)
        self.assertEqual((ack.ack_kind, ack.msg_id), (0x00, d.packet.msg_id))

    def test_duplicate_ack_on_repeat_of_accepted_envelope(self):
        pkt = self.sender.envelope(1, b"hello", init=True)
        self.accept(pkt)
        before = self.epoch_row()
        d = self.accept(pkt)
        self.assertEqual((d.action, d.reason), (Action.REPLY_ACK, Reason.DUPLICATE_MSG_ID))
        ack = self.verified(d.ack)
        self.assertEqual((ack.ack_kind, ack.msg_id), (0x01, first_msg_id(pkt)))
        self.assertEqual(self.epoch_row(), before)

    def test_key_lost_with_msg_id_in_cache_gets_ack_duplicate_not_err(self):
        first = self.sender.envelope(1, b"hello", init=True)
        self.accept(first)
        d = self.accept(self.sender.envelope(1, b"x", init=True, key_id=os.urandom(4),
                                             msg_id=first_msg_id(first)))
        self.assertEqual((d.action, d.reason), (Action.REPLY_ACK, Reason.DUPLICATE_MSG_ID))
        self.assertNotEqual(d.action, Action.REPLY_KEY_LOST)


def first_msg_id(pkt):
    """The msg_id from the header of the envelope: VER, TYPE, IK_A (32), epoch_id (16), msg_index (2) — then the msg_id."""
    return pkt[52:68]


class MsgIdCacheOnAeadFailure(EpochBase):
    """A remark of the reviewer: a failure of the AEAD with a valid IK_S does not change msg_id_cache.
    The envelope is the first one with IS_EPOCH_INIT (msg_index 1). The cache before and after the failure is empty; the same envelope
    is accepted correctly."""

    def cache_rows(self):
        return self.store.protocol_a_db().execute(
            "SELECT * FROM msg_id_cache ORDER BY msg_id").fetchall()

    def test_failed_first_envelope_leaves_cache_empty_then_valid_retry_accepted(self):
        good = self.sender.envelope(1, b"hello", init=True)
        self.assertEqual(self.cache_rows(), [])
        d = self.accept(_signed_with_flipped_body(good, self.sender))
        self.assertEqual(d.action, Action.DROP)
        self.assertEqual(d.reason, Reason.BAD_MAC)
        self.assertEqual(self.cache_rows(), [])
        self.assertEqual(self.epoch_row(), [])
        d = self.accept(good)
        self.assertEqual((d.action, d.reason), (Action.ACCEPT, Reason.OK))


if __name__ == "__main__":
    unittest.main()
