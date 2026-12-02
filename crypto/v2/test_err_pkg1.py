"""Stage 2, package 1: outgoing signed errors ERR_* (0x10-0x14, section 9).

What is checked:
  1. KAT for each type: an independent encoder (struct/bytes from the text of the specification, without the wire assemblers)
     gives the same bytes as the hex values written in advance and wire.build_error;
     parse_error returns the original fields; verify_error accepts, a damaged byte is rejected.
  2. wire.build_error: input errors (ParseError / ValueError), the input bytearray is not changed.
  3. Link.error_reply: the display string "decision -> ERR_*" and all cases of "there is no reply".
  4. core_entry._reply_bytes (priority ack > response > ERR_*) and _make_route: the signature of ERR_*
     is executed in the thread of node.run.
  5. Integration: a real ProtocolA on a temporary KeyStore -> Link.route -> error_reply ->
     wire_verify.verify_error.

All values are synthetic (the seed — SHA-256 of the labels b"myrtana-pkg1-..."); there are no onion addresses
and no real keys.
"""

import test_fastsync  # noqa: F401  the test hook synchronous (see test_fastsync.py)

import hashlib
import os
import struct
import tempfile
import threading
import unittest

import core_entry
import ed25519_lib
import link
import protocol_a as pa
import storage
import wire
import wire_verify as wv
from protocol_a import Action, Decision, Reason


def _h(label: bytes) -> bytes:
    return hashlib.sha256(label).digest()


SIGNER_SEED = _h(b"myrtana-pkg1-signer")     # the signer of the error (the receiving node)
PEER_SEED = _h(b"myrtana-pkg1-peer")         # the addressee of the error (the correspondent)
OTHER_SEED = _h(b"myrtana-pkg1-other")       # a foreign node
SIGNER = ed25519_lib.public_from_seed(SIGNER_SEED)
PEER = ed25519_lib.public_from_seed(PEER_SEED)
OTHER = ed25519_lib.public_from_seed(OTHER_SEED)

NONCE = _h(b"myrtana-pkg1-nonce")
MSG_ID = _h(b"myrtana-pkg1-msg")[:16]
EPOCH_ID = _h(b"myrtana-pkg1-epoch")[:16]
RETRY = 3600
MSG_INDEX = 51
KEY_ID = 7

DOMAIN = b"MYRTANA-v2"


def _sign_signer(message: bytes) -> bytes:
    return ed25519_lib.sign(SIGNER_SEED, message)


# ---------------------------------------------------------------- KAT

# (type, ref, signed data hex, packet hex). The hex is computed once by an independent
# encoder _indep_encode below and is inserted here; the Ed25519 signature is deterministic.
KAT = [
    (0x10, {"nonce_a": NONCE, "retry_after_s": RETRY},
     "4d595254414e412d7632103b63a2a5887d4ef62dfb2721df664861c14a0753dcfec68c339620d41ccfa3cc"
     "b25201a84fbcb87b7da059fba2e8ab139af9c02318fb6716a88e082928f980df"
     "e0c1a0fcdb9a54c58a9dd28764f03e2929ea5ed451d91035d45404f5ea7fe4c700000e10",
     "0210b25201a84fbcb87b7da059fba2e8ab139af9c02318fb6716a88e082928f980df"
     "e0c1a0fcdb9a54c58a9dd28764f03e2929ea5ed451d91035d45404f5ea7fe4c700000e10"
     "37439cebd14957e9195f5be6975603fd7b032a59b0bfe78e67330e8d1e5a5513"
     "d76817efa5ec93d522a9e3e4b5672c3a41be19f4757d0d1a118382d015da0b09"),
    (0x11, {"nonce_a": NONCE},
     "4d595254414e412d7632113b63a2a5887d4ef62dfb2721df664861c14a0753dcfec68c339620d41ccfa3cc"
     "b25201a84fbcb87b7da059fba2e8ab139af9c02318fb6716a88e082928f980df"
     "e0c1a0fcdb9a54c58a9dd28764f03e2929ea5ed451d91035d45404f5ea7fe4c7",
     "0211b25201a84fbcb87b7da059fba2e8ab139af9c02318fb6716a88e082928f980df"
     "e0c1a0fcdb9a54c58a9dd28764f03e2929ea5ed451d91035d45404f5ea7fe4c7"
     "980a3519c009e7c0e18b16f2e1e9c43c5d95732b2292251530b85961aad164cf"
     "661772bb144d641aad438a21c37c9ba0d80e90f45d4354b5a154375959744c04"),
    (0x12, {"msg_id": MSG_ID, "epoch_id": EPOCH_ID, "msg_index": MSG_INDEX},
     "4d595254414e412d763212b25201a84fbcb87b7da059fba2e8ab139af9c02318fb6716a88e082928f980df"
     "3b63a2a5887d4ef62dfb2721df664861c14a0753dcfec68c339620d41ccfa3cc"
     "98a5db7fe255c179de3f5697545a389ca7264e30a7d8c17aa28d8a44f7b421d30033",
     "0212b25201a84fbcb87b7da059fba2e8ab139af9c02318fb6716a88e082928f980df"
     "98a5db7fe255c179de3f5697545a389ca7264e30a7d8c17aa28d8a44f7b421d30033"
     "359cddfbfccecbcf1537e3b835987cf43968a7288a1939362d2764156169d28c"
     "23d63b16872b44d63f2257d2ea802084eab0ac4fb6d26ba9146d54a29b92ae03"),
    (0x13, {"msg_id": MSG_ID, "epoch_id": EPOCH_ID, "key_id": KEY_ID},
     "4d595254414e412d763213b25201a84fbcb87b7da059fba2e8ab139af9c02318fb6716a88e082928f980df"
     "3b63a2a5887d4ef62dfb2721df664861c14a0753dcfec68c339620d41ccfa3cc"
     "98a5db7fe255c179de3f5697545a389ca7264e30a7d8c17aa28d8a44f7b421d300000007",
     "0213b25201a84fbcb87b7da059fba2e8ab139af9c02318fb6716a88e082928f980df"
     "98a5db7fe255c179de3f5697545a389ca7264e30a7d8c17aa28d8a44f7b421d300000007"
     "f441552e0dbef1d78d881c562b558a833784134368623b890c23755074d3c7e7"
     "d7b13925ea3058ab55e6dd55540baa6b40b79c720f1494da578eb5126c7c130b"),
    (0x14, {"msg_id": MSG_ID},
     "4d595254414e412d763214b25201a84fbcb87b7da059fba2e8ab139af9c02318fb6716a88e082928f980df"
     "3b63a2a5887d4ef62dfb2721df664861c14a0753dcfec68c339620d41ccfa3cc"
     "98a5db7fe255c179de3f5697545a389c",
     "0214b25201a84fbcb87b7da059fba2e8ab139af9c02318fb6716a88e082928f980df"
     "98a5db7fe255c179de3f5697545a389c"
     "6d649bdca54bc152ae121499b4839e6104b6faf7a87afd71aaed157d996487e3"
     "b5d1055ef2e9cadf3c0e2b7ea5fd17926d10b53b62c56af67fe3b132a9c66201"),
]

ERR_LEN_SPEC = {0x10: 134, 0x11: 130, 0x12: 132, 0x13: 134, 0x14: 114}   # section 9, the table


def _indep_encode(ptype: int, ref: dict, signer_pub: bytes, addressee: bytes):
    """An independent encoder from the text of section 9 (struct/bytes, without the wire assemblers).

    Returns (the signed data without the signature, the packet without the signature)."""
    if ptype in (0x10, 0x11):
        # the signed data: the addressee IK_A, then the signer IK_B
        keys = addressee + signer_pub
        body = ref["nonce_a"]
        if ptype == 0x10:
            body += struct.pack(">I", ref["retry_after_s"])
    else:
        # the signed data: the signer IK_S, then the addressee IK_R
        keys = signer_pub + addressee
        body = ref["msg_id"]
        if ptype == 0x12:
            body += ref["epoch_id"] + struct.pack(">H", ref["msg_index"])
        elif ptype == 0x13:
            body += ref["epoch_id"] + struct.pack(">I", ref["key_id"])
    signed = DOMAIN + bytes([ptype]) + keys + body
    packet_no_sig = bytes([0x02, ptype]) + signer_pub + body
    return signed, packet_no_sig


class KatPerType(unittest.TestCase):
    def test_kat_all_types(self):
        for ptype, ref, signed_hex, packet_hex in KAT:
            with self.subTest(ptype=hex(ptype)):
                signed, no_sig = _indep_encode(ptype, ref, SIGNER, PEER)
                self.assertEqual(signed.hex(), signed_hex)
                sig = ed25519_lib.sign(SIGNER_SEED, signed)
                packet = no_sig + sig
                self.assertEqual(packet.hex(), packet_hex)
                self.assertEqual(len(packet), ERR_LEN_SPEC[ptype])
                self.assertEqual(wire.ERR_LEN[ptype], ERR_LEN_SPEC[ptype])

                # wire.signed_error matches the independent encoder
                self.assertEqual(
                    wire.signed_error(ptype, ik_a=PEER, ik_b=SIGNER, ik_s=SIGNER, ik_r=PEER,
                                      ref=ref).hex(), signed_hex)
                # wire.build_error gives the same bytes
                built = wire.build_error(ptype, SIGNER, ref, sig)
                self.assertEqual(built.hex(), packet_hex)
                self.assertIsInstance(built, bytes)

    def test_parse_roundtrip(self):
        for ptype, ref, _signed_hex, packet_hex in KAT:
            with self.subTest(ptype=hex(ptype)):
                packet = bytes.fromhex(packet_hex)
                p = wire.parse_error(packet)
                self.assertEqual(p.ptype, ptype)
                self.assertEqual(p.signer, SIGNER)
                self.assertEqual(p.sig, packet[-64:])
                self.assertEqual(p.ref, ref)
                self.assertEqual(wire.build_error(p.ptype, p.signer, p.ref, p.sig), packet)

    def test_verify_accepts_and_rejects_tamper(self):
        for ptype, _ref, _signed_hex, packet_hex in KAT:
            packet = bytes.fromhex(packet_hex)
            with self.subTest(ptype=hex(ptype)):
                p = wv.verify_error(packet, PEER)
                self.assertEqual(p.ptype, ptype)
                # a foreign addressee: the signature does not match
                with self.assertRaises(wv.SignatureError):
                    wv.verify_error(packet, OTHER)
                # damage of one byte: the signer, the start of ref, the end of ref, the signature (start/end)
                for pos in (2, 20, 34, len(packet) - 65, len(packet) - 64, len(packet) - 1):
                    bad = bytearray(packet)
                    bad[pos] ^= 0x01
                    with self.subTest(ptype=hex(ptype), pos=pos):
                        with self.assertRaises((wire.ParseError, wv.SignatureError)):
                            wv.verify_error(bytes(bad), PEER)

    def test_kat_signatures_are_checkable_independently(self):
        # the signature from the KAT is accepted by the library itself on independently assembled data
        for ptype, ref, _s, packet_hex in KAT:
            signed, _ = _indep_encode(ptype, ref, SIGNER, PEER)
            packet = bytes.fromhex(packet_hex)
            ed25519_lib.check_signature(SIGNER, signed, packet[-64:])


# ---------------------------------------------------------------- build_error: input errors

class BuildErrorInput(unittest.TestCase):
    SIG = b"\x00" * 64

    def test_unknown_type(self):
        for t in (0x00, 0x0f, 0x15, 0x03, 0xff):
            with self.subTest(t=t):
                with self.assertRaises(wire.ParseError):
                    wire.build_error(t, SIGNER, {"msg_id": MSG_ID}, self.SIG)

    def test_wrong_sizes(self):
        cases = [
            (0x10, SIGNER[:31], {"nonce_a": NONCE, "retry_after_s": 1}, self.SIG),
            (0x10, SIGNER, {"nonce_a": NONCE[:31], "retry_after_s": 1}, self.SIG),
            (0x10, SIGNER, {"nonce_a": NONCE, "retry_after_s": 1}, self.SIG[:63]),
            (0x11, SIGNER + b"\x00", {"nonce_a": NONCE}, self.SIG),
            (0x11, SIGNER, {"nonce_a": NONCE + b"\x00"}, self.SIG),
            (0x12, SIGNER, {"msg_id": MSG_ID[:15], "epoch_id": EPOCH_ID, "msg_index": 1}, self.SIG),
            (0x12, SIGNER, {"msg_id": MSG_ID, "epoch_id": EPOCH_ID[:15], "msg_index": 1}, self.SIG),
            (0x13, SIGNER, {"msg_id": MSG_ID + b"\x00", "epoch_id": EPOCH_ID, "key_id": 1}, self.SIG),
            (0x13, SIGNER, {"msg_id": MSG_ID, "epoch_id": EPOCH_ID + b"\x00", "key_id": 1}, self.SIG),
            (0x14, SIGNER, {"msg_id": MSG_ID[:15]}, self.SIG),
            (0x14, SIGNER, {"msg_id": MSG_ID}, self.SIG + b"\x00"),
        ]
        for ptype, signer, ref, sig in cases:
            with self.subTest(ptype=hex(ptype), signer=len(signer), sig=len(sig)):
                with self.assertRaises(wire.ParseError):
                    wire.build_error(ptype, signer, ref, sig)

    def test_int_overflow_is_value_error_not_parse_error(self):
        cases = [
            (0x10, {"nonce_a": NONCE, "retry_after_s": 2 ** 32}),
            (0x10, {"nonce_a": NONCE, "retry_after_s": -1}),
            (0x12, {"msg_id": MSG_ID, "epoch_id": EPOCH_ID, "msg_index": 65536}),
            (0x12, {"msg_id": MSG_ID, "epoch_id": EPOCH_ID, "msg_index": -1}),
            (0x13, {"msg_id": MSG_ID, "epoch_id": EPOCH_ID, "key_id": 2 ** 32}),
        ]
        for ptype, ref in cases:
            with self.subTest(ptype=hex(ptype), ref=ref.get("retry_after_s", ref.get("msg_index", ref.get("key_id")))):
                try:
                    wire.build_error(ptype, SIGNER, ref, self.SIG)
                except wire.ParseError:
                    self.fail("ValueError for overflow expected, ParseError received")
                except ValueError:
                    pass
                else:
                    self.fail("integer overflow not rejected")

    def test_integer_boundaries_accepted(self):
        p = wire.build_error(0x10, SIGNER, {"nonce_a": NONCE, "retry_after_s": 2 ** 32 - 1}, self.SIG)
        self.assertEqual(wire.parse_error(p).ref["retry_after_s"], 2 ** 32 - 1)
        p = wire.build_error(0x12, SIGNER, {"msg_id": MSG_ID, "epoch_id": EPOCH_ID, "msg_index": 65535}, self.SIG)
        self.assertEqual(wire.parse_error(p).ref["msg_index"], 65535)
        p = wire.build_error(0x13, SIGNER, {"msg_id": MSG_ID, "epoch_id": EPOCH_ID, "key_id": 0}, self.SIG)
        self.assertEqual(wire.parse_error(p).ref["key_id"], 0)

    def test_bytearray_input_not_mutated_and_result_is_bytes(self):
        signer = bytearray(SIGNER)
        sig = bytearray(self.SIG)
        ref = {"msg_id": bytearray(MSG_ID), "epoch_id": bytearray(EPOCH_ID), "key_id": KEY_ID}
        before = (bytes(signer), bytes(sig), bytes(ref["msg_id"]), bytes(ref["epoch_id"]))
        out = wire.build_error(0x13, signer, ref, sig)
        self.assertIsInstance(out, bytes)
        self.assertEqual(before, (bytes(signer), bytes(sig), bytes(ref["msg_id"]), bytes(ref["epoch_id"])))
        self.assertEqual(wire.parse_error(out).ref["msg_id"], MSG_ID)
        # a change of the input buffer after the assembly does not affect the result
        copy = bytes(out)
        signer[0] ^= 0xff
        ref["msg_id"][0] ^= 0xff
        self.assertEqual(out, copy)


# ---------------------------------------------------------------- Link.error_reply

class FakeNode:
    """A stub node: Link is needed only for own_ik."""

    def __init__(self, own_ik=SIGNER):
        self.own_ik = own_ik


def make_link(err_signer=_sign_signer, node=None):
    return link.Link(node=node or FakeNode(), store=None, bob=None,
                     is_known=lambda ik: True, err_signer=err_signer)


def req_bundle(seed=PEER_SEED, nonce=NONCE, created_at=1_800_000_000_000, to=SIGNER):
    """REQ_BUNDLE from the peer to the node SIGNER (the recipient IK_B, M1)."""
    ik = ed25519_lib.public_from_seed(seed)
    sig = ed25519_lib.sign(seed, wire.signed_req_bundle(ik, to, created_at, nonce, 0))
    return wire.build_req_bundle(ik, to, created_at, nonce, 0, sig)


def envelope(ik_seed=PEER_SEED, msg_index=MSG_INDEX, flags=0, key_id=None, created_at=1_800_000_000_000,
             msg_id=MSG_ID, epoch_id=EPOCH_ID):
    """A signed DATA_ENVELOPE; with flags=1 (IS_EPOCH_INIT) the payload starts with KEY_ID."""
    ik = ed25519_lib.public_from_seed(ik_seed)
    header = (bytes([wire.VER, wire.T_DATA_ENVELOPE]) + ik + epoch_id + msg_index.to_bytes(2, "big")
              + msg_id + created_at.to_bytes(8, "big") + bytes([flags]))
    if flags:
        payload = (0 if key_id is None else key_id).to_bytes(4, "big") + _h(b"myrtana-pkg1-encap") + b"\x00" * 16
    else:
        payload = b"\x00" * 40
    sig = ed25519_lib.sign(ik_seed, wire.signed_envelope(header, payload))
    return header + payload + sig


class ErrorReplyMapping(unittest.TestCase):
    def setUp(self):
        self.lnk = make_link()

    def _check(self, reply, ptype, ref, addressee=PEER):
        self.assertIsNotNone(reply)
        self.assertEqual(len(reply), ERR_LEN_SPEC[ptype])
        p = wv.verify_error(reply, addressee)          # the signature of the node of the signer
        self.assertEqual(p.ptype, ptype)
        self.assertEqual(p.signer, SIGNER)
        self.assertEqual(p.ref, ref)

    def test_reply_stale(self):
        data = req_bundle()
        d = Decision(Action.REPLY_STALE, Reason.EXPIRED, wire.parse_req_bundle(data))
        self._check(self.lnk.error_reply(d, data), 0x11, {"nonce_a": NONCE})

    def test_reply_stale_packet_type_mismatch(self):
        d = Decision(Action.REPLY_STALE, Reason.EXPIRED, wire.parse_envelope(envelope()))
        self.assertIsNone(self.lnk.error_reply(d, envelope()))
        self.assertIsNone(self.lnk.error_reply(Decision(Action.REPLY_STALE, Reason.EXPIRED, None), req_bundle()))

    def test_reply_rate_limited(self):
        data = req_bundle()
        d = Decision(Action.REPLY_RATE_LIMITED, Reason.RATE_LIMITED, pa.RateLimited(NONCE, RETRY, PEER))
        self._check(self.lnk.error_reply(d, data), 0x10, {"nonce_a": NONCE, "retry_after_s": RETRY})

    def test_rate_limited_addressee_from_ik_a_not_from_data(self):
        # the addressee — RateLimited.ik_a; data (REQ_BUNDLE from PEER) does not affect the addressee
        d = Decision(Action.REPLY_RATE_LIMITED, Reason.RATE_LIMITED, pa.RateLimited(NONCE, RETRY, OTHER))
        reply = self.lnk.error_reply(d, req_bundle())
        self._check(reply, 0x10, {"nonce_a": NONCE, "retry_after_s": RETRY}, addressee=OTHER)
        with self.assertRaises(Exception):
            wv.verify_error(reply, PEER)

    def test_rate_limited_data_is_ignored(self):
        d = Decision(Action.REPLY_RATE_LIMITED, Reason.RATE_LIMITED, pa.RateLimited(NONCE, RETRY, PEER))
        base = self.lnk.error_reply(d, req_bundle())
        self._check(base, 0x10, {"nonce_a": NONCE, "retry_after_s": RETRY})
        for data in (envelope(), b"", b"\x02\x01" + b"\x00" * 10, req_bundle(nonce=_h(b"myrtana-pkg1-nonce-other")),
                     os.urandom(64)):
            with self.subTest(data=data[:4]):
                self.assertEqual(self.lnk.error_reply(d, data), base)   # Ed25519 is deterministic

    def test_rate_limited_invalid_ik_a_is_none(self):
        for bad in (PEER[:31], PEER + b"\x00", b"", None, PEER.hex()):
            with self.subTest(ik_a=bad if not isinstance(bad, bytes) else len(bad)):
                d = Decision(Action.REPLY_RATE_LIMITED, Reason.RATE_LIMITED, pa.RateLimited(NONCE, RETRY, bad))
                self.assertIsNone(self.lnk.error_reply(d, req_bundle()))

    def test_rate_limited_wrong_packet_type_is_none(self):
        d = Decision(Action.REPLY_RATE_LIMITED, Reason.RATE_LIMITED, wire.parse_req_bundle(req_bundle()))
        self.assertIsNone(self.lnk.error_reply(d, req_bundle()))

    def test_reply_epoch_exceeded(self):
        data = envelope()
        d = Decision(Action.REPLY_EPOCH_EXCEEDED, Reason.EPOCH_EXCEEDED, wire.parse_envelope(data))
        self._check(self.lnk.error_reply(d, data), 0x12,
                    {"msg_id": MSG_ID, "epoch_id": EPOCH_ID, "msg_index": MSG_INDEX})

    def test_reply_key_lost_with_key_id(self):
        data = envelope(msg_index=1, flags=wire.FLAG_EPOCH_INIT, key_id=KEY_ID)
        env = wire.parse_envelope(data)
        self.assertEqual(env.key_id, KEY_ID)
        d = Decision(Action.REPLY_KEY_LOST, Reason.KEY_LOST, env)
        self._check(self.lnk.error_reply(d, data), 0x13,
                    {"msg_id": MSG_ID, "epoch_id": EPOCH_ID, "key_id": KEY_ID})

    def test_reply_key_lost_without_key_id_is_none(self):
        # The specification, sections 9 and 17.3: ERR_KEY_LOST is sent
        # ONLY for DATA_ENVELOPE with IS_EPOCH_INIT = 1 (key_id = the KEY_ID of the envelope). For
        # IS_EPOCH_INIT = 0 the KEY_ID is not defined, and there is no network reply (this is not a gap of the specification).
        data = envelope(msg_index=2, flags=0)
        env = wire.parse_envelope(data)
        self.assertIsNone(env.key_id)
        d = Decision(Action.REPLY_KEY_LOST, Reason.KEY_LOST, env)
        self.assertIsNone(self.lnk.error_reply(d, data))

    def test_reply_expired(self):
        data = envelope()
        d = Decision(Action.REPLY_EXPIRED, Reason.EXPIRED, wire.parse_envelope(data))
        self._check(self.lnk.error_reply(d, data), 0x14, {"msg_id": MSG_ID})

    def test_envelope_replies_with_non_envelope_packet_are_none(self):
        data = envelope()
        for action, reason in ((Action.REPLY_EXPIRED, Reason.EXPIRED),
                               (Action.REPLY_EPOCH_EXCEEDED, Reason.EPOCH_EXCEEDED),
                               (Action.REPLY_KEY_LOST, Reason.KEY_LOST)):
            with self.subTest(action=action):
                d = Decision(action, reason, wire.parse_req_bundle(req_bundle()))
                self.assertIsNone(self.lnk.error_reply(d, data))
                self.assertIsNone(self.lnk.error_reply(Decision(action, reason, None), data))

    def test_non_error_decisions_are_none(self):
        data = envelope()
        env = wire.parse_envelope(data)
        for action, reason in ((Action.ACCEPT, Reason.OK),
                               (Action.DROP, Reason.BAD_SIGNATURE),
                               (Action.REPLY_ACK, Reason.DUPLICATE_MSG_ID)):
            with self.subTest(action=action):
                self.assertIsNone(self.lnk.error_reply(Decision(action, reason, env), data))
        self.assertIsNone(self.lnk.error_reply(None, data))

    def test_addressee_per_type(self):
        # 0x10-0x11: the addressee is the IK_A of the request; 0x12-0x14: the IK_S of the envelope; not a foreign key
        data = req_bundle()
        d = Decision(Action.REPLY_STALE, Reason.EXPIRED, wire.parse_req_bundle(data))
        reply = self.lnk.error_reply(d, data)
        with self.assertRaises(wv.SignatureError):
            wv.verify_error(reply, OTHER)
        env_data = envelope()
        d = Decision(Action.REPLY_EXPIRED, Reason.EXPIRED, wire.parse_envelope(env_data))
        reply = self.lnk.error_reply(d, env_data)
        with self.assertRaises(wv.SignatureError):
            wv.verify_error(reply, OTHER)

    def test_signed_bytes_given_to_signer_match_independent_encoder(self):
        seen = []

        def spy(message):
            seen.append(bytes(message))
            return _sign_signer(message)

        lnk = make_link(err_signer=spy)
        data = envelope()
        d = Decision(Action.REPLY_EPOCH_EXCEEDED, Reason.EPOCH_EXCEEDED, wire.parse_envelope(data))
        self.assertIsNotNone(lnk.error_reply(d, data))
        expected, _ = _indep_encode(0x12, {"msg_id": MSG_ID, "epoch_id": EPOCH_ID, "msg_index": MSG_INDEX},
                                    SIGNER, PEER)
        self.assertEqual(seen, [expected])

    def test_bytearray_data_accepted(self):
        data = req_bundle()
        d = Decision(Action.REPLY_STALE, Reason.EXPIRED, wire.parse_req_bundle(data))
        self.assertIsNotNone(self.lnk.error_reply(d, bytearray(data)))


class ErrorReplyNoSigner(unittest.TestCase):
    def _decision(self):
        data = envelope()
        return Decision(Action.REPLY_EXPIRED, Reason.EXPIRED, wire.parse_envelope(data)), data

    def test_no_err_signer_is_none(self):
        d, data = self._decision()
        self.assertIsNone(make_link(err_signer=None).error_reply(d, data))

    def test_non_callable_err_signer_is_type_error(self):
        for bad in (b"x" * 64, "sig", 5, object()):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(TypeError):
                    make_link(err_signer=bad)

    def test_no_own_ik_is_none(self):
        d, data = self._decision()
        for own in (None, b"\x00" * 31, "x"):
            with self.subTest(own=own):
                lnk = make_link(node=FakeNode(own_ik=own))
                self.assertIsNone(lnk.error_reply(d, data))

    def test_signer_raising_is_none_and_logs_code_only(self):
        secret_marker = "SECRET-MARKER-" + _h(b"myrtana-pkg1-marker").hex()

        def broken(message):
            raise RuntimeError(secret_marker)

        lnk = make_link(err_signer=broken)
        data = req_bundle()
        cases = [
            Decision(Action.REPLY_STALE, Reason.EXPIRED, wire.parse_req_bundle(data)),
        ]
        for d in cases:
            with self.assertLogs("myrtana.link", level="INFO") as cm:
                self.assertIsNone(lnk.error_reply(d, data))
            out = "\n".join(cm.output)
            self.assertIn("ERR_REPLY_FAILED", out)
            self.assertEqual(link.ERR_REPLY_FAILED, "ERR_REPLY_FAILED")
            self.assertNotIn(secret_marker, out)
            # neither the IK (own and the correspondent's), nor the nonce, nor the msg_id — neither as hex nor as bytes repr
            for secret in (SIGNER, PEER, NONCE, MSG_ID, EPOCH_ID):
                self.assertNotIn(secret.hex(), out.lower())
                self.assertNotIn(repr(secret), out)

    def test_signer_raising_on_envelope_reply_logs_code_only(self):
        def broken(message):
            raise RuntimeError("boom")

        lnk = make_link(err_signer=broken)
        data = envelope()
        d = Decision(Action.REPLY_EXPIRED, Reason.EXPIRED, wire.parse_envelope(data))
        with self.assertLogs("myrtana.link", level="INFO") as cm:
            self.assertIsNone(lnk.error_reply(d, data))
        out = "\n".join(cm.output).lower()
        self.assertIn("err_reply_failed", out)
        for secret in (SIGNER, PEER, MSG_ID, EPOCH_ID):
            self.assertNotIn(secret.hex(), out)

    def test_signer_returning_bad_size_is_none_with_event(self):
        lnk = make_link(err_signer=lambda m: b"\x00" * 10)
        data = envelope()
        d = Decision(Action.REPLY_EXPIRED, Reason.EXPIRED, wire.parse_envelope(data))
        with self.assertLogs("myrtana.link", level="INFO") as cm:
            self.assertIsNone(lnk.error_reply(d, data))
        self.assertIn("ERR_REPLY_FAILED", "\n".join(cm.output))

    def test_success_does_not_log_failure(self):
        lnk = make_link()
        data = envelope()
        d = Decision(Action.REPLY_EXPIRED, Reason.EXPIRED, wire.parse_envelope(data))
        with self.assertNoLogs("myrtana.link", level="INFO"):
            self.assertIsNotNone(lnk.error_reply(d, data))


# ---------------------------------------------------------------- core_entry

class FakeLink:
    """A Link stub: records the calls of error_reply."""

    def __init__(self, reply=b"ERR-BYTES"):
        self.reply = reply
        self.calls = []

    def error_reply(self, decision, packet):
        self.calls.append((decision, packet))
        return self.reply


class ReplyBytesPriority(unittest.TestCase):
    def setUp(self):
        self.env = wire.parse_envelope(envelope())
        self.err_decision = Decision(Action.REPLY_EXPIRED, Reason.EXPIRED, self.env)

    def test_ack_wins_over_error(self):
        lnk = FakeLink()
        d = Decision(Action.REPLY_ACK, Reason.DUPLICATE_MSG_ID, self.env, ack=b"ACK-BYTES")
        self.assertEqual(core_entry._reply_bytes(d, lnk, b"pkt"), b"ACK-BYTES")
        self.assertEqual(lnk.calls, [])

    def test_response_wins_over_error(self):
        lnk = FakeLink()

        class Issued:
            response = b"RES-BYTES"

        d = Decision(Action.ACCEPT, Reason.OK, Issued())
        self.assertEqual(core_entry._reply_bytes(d, lnk, b"pkt"), b"RES-BYTES")
        self.assertEqual(lnk.calls, [])

    def test_error_used_when_no_ack_or_response(self):
        lnk = FakeLink()
        self.assertEqual(core_entry._reply_bytes(self.err_decision, lnk, b"pkt"), b"ERR-BYTES")
        self.assertEqual(lnk.calls, [(self.err_decision, b"pkt")])

    def test_error_reply_returning_none_gives_none(self):
        lnk = FakeLink(reply=None)
        self.assertIsNone(core_entry._reply_bytes(self.err_decision, lnk, b"pkt"))

    def test_error_reply_bytearray_is_converted_to_bytes(self):
        lnk = FakeLink(reply=bytearray(b"ERR"))
        out = core_entry._reply_bytes(self.err_decision, lnk, b"pkt")
        self.assertEqual(out, b"ERR")
        self.assertIsInstance(out, bytes)

    def test_decision_only_call_behaves_as_before(self):
        # without lnk/packet an ERR_* is not assembled
        self.assertIsNone(core_entry._reply_bytes(self.err_decision))
        self.assertIsNone(core_entry._reply_bytes(None))
        d = Decision(Action.REPLY_ACK, Reason.DUPLICATE_MSG_ID, self.env, ack=b"ACK-BYTES")
        self.assertEqual(core_entry._reply_bytes(d), b"ACK-BYTES")
        lnk = FakeLink()
        self.assertIsNone(core_entry._reply_bytes(self.err_decision, lnk, None))   # packet was not passed
        self.assertEqual(lnk.calls, [])

    def test_link_without_error_reply_gives_none(self):
        self.assertIsNone(core_entry._reply_bytes(self.err_decision, object(), b"pkt"))

    def test_none_decision_never_calls_error_reply(self):
        lnk = FakeLink()
        self.assertIsNone(core_entry._reply_bytes(None, lnk, b"pkt"))
        self.assertEqual(lnk.calls, [])


class ThreadedNode:
    """node.run executes fn in one dedicated thread and remembers it."""

    def __init__(self):
        self.thread = None
        self.run_calls = 0
        self._store = object()

    def run(self, fn):
        self.run_calls += 1
        box = {}

        def target():
            self.thread = threading.current_thread()
            try:
                box["value"] = fn(self._store)
            except BaseException as e:   # noqa: BLE001 - passed to the caller
                box["error"] = e

        t = threading.Thread(target=target, name="fake-node-thread")
        t.start()
        t.join()
        if "error" in box:
            raise box["error"]
        return box["value"]


class FakeState:
    def __init__(self, node, now=1_800_000_000_000):
        self.node = node
        self.clock = lambda: now


class RoutingLink(link.Link):
    """The real Link.error_reply; route is replaced and returns the given decision."""

    def __init__(self, decision, **kw):
        super().__init__(**kw)
        self._decision = decision
        self.route_threads = []
        self.route_args = []

    def route(self, data, system_time):
        self.route_threads.append(threading.current_thread())
        self.route_args.append((bytes(data), system_time))
        return self._decision


class MakeRouteInNode(unittest.TestCase):
    def test_signing_happens_inside_node_run(self):
        sign_threads = []

        def signer(message):
            sign_threads.append(threading.current_thread())
            return _sign_signer(message)

        data = envelope()
        d = Decision(Action.REPLY_EXPIRED, Reason.EXPIRED, wire.parse_envelope(data))
        node = ThreadedNode()
        lnk = RoutingLink(d, node=FakeNode(), store=None, bob=None,
                          is_known=lambda ik: True, err_signer=signer)
        route = core_entry._make_route(FakeState(node, now=1_234), lnk)

        caller = threading.current_thread()
        reply = route(data)

        self.assertEqual(node.run_calls, 1)
        self.assertIsNotNone(node.thread)
        self.assertIsNot(node.thread, caller)
        self.assertEqual(sign_threads, [node.thread])            # the signature — in the thread of node.run
        self.assertEqual(lnk.route_threads, [node.thread])
        self.assertEqual(lnk.route_args, [(data, 1_234)])        # system_time = state.clock()
        self.assertEqual(wv.verify_error(reply, PEER).ptype, wire.T_ERR_EXPIRED)

    def test_no_signature_when_decision_has_no_error(self):
        sign_calls = []
        data = envelope()
        d = Decision(Action.DROP, Reason.BAD_SIGNATURE, None)
        node = ThreadedNode()
        lnk = RoutingLink(d, node=FakeNode(), store=None, bob=None, is_known=lambda ik: True,
                          err_signer=lambda m: sign_calls.append(m) or _sign_signer(m))
        self.assertIsNone(core_entry._make_route(FakeState(node), lnk)(data))
        self.assertEqual(sign_calls, [])

    def test_ack_has_priority_through_make_route(self):
        sign_calls = []
        data = envelope()
        d = Decision(Action.REPLY_ACK, Reason.DUPLICATE_MSG_ID, wire.parse_envelope(data), ack=b"ACK")
        node = ThreadedNode()
        lnk = RoutingLink(d, node=FakeNode(), store=None, bob=None, is_known=lambda ik: True,
                          err_signer=lambda m: sign_calls.append(m) or _sign_signer(m))
        self.assertEqual(core_entry._make_route(FakeState(node), lnk)(data), b"ACK")
        self.assertEqual(sign_calls, [])


# ---------------------------------------------------------------- integration

T0 = 1_794_700_000_000


class IntegrationRealNode(unittest.TestCase):
    """A real ProtocolA (the recipient SIGNER) on a temporary KeyStore; the sender PEER."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        path = os.path.join(self._tmp.name, "keys.sqlite")
        self.store = storage.KeyStore.create(path, os.urandom(24).hex())
        self.addCleanup(self._close)
        self.node = pa.ProtocolA(self.store, SIGNER)
        self.lnk = link.Link(node=self.node, store=self.store, bob=None,
                             is_known=lambda ik: True, err_signer=_sign_signer)

    def _close(self):
        try:
            self.store.close()
        except Exception:
            pass

    def test_epoch_exceeded_through_route(self):
        data = envelope(msg_index=MSG_INDEX, created_at=T0)
        d = self.lnk.route(data, T0)
        self.assertEqual((d.action, d.reason), (Action.REPLY_EPOCH_EXCEEDED, Reason.EPOCH_EXCEEDED))
        reply = self.lnk.error_reply(d, data)
        p = wv.verify_error(reply, PEER)
        self.assertEqual(p.ptype, wire.T_ERR_EPOCH_EXCEEDED)
        self.assertEqual(p.signer, SIGNER)
        self.assertEqual(p.ref, {"msg_id": MSG_ID, "epoch_id": EPOCH_ID, "msg_index": MSG_INDEX})

    def test_expired_through_route(self):
        created = T0 - pa.W_MS - 60_000                       # older than the window of 7 days
        data = envelope(msg_index=1, created_at=created)
        d = self.lnk.route(data, T0)
        self.assertEqual((d.action, d.reason), (Action.REPLY_EXPIRED, Reason.EXPIRED))
        reply = self.lnk.error_reply(d, data)
        p = wv.verify_error(reply, PEER)
        self.assertEqual(p.ptype, wire.T_ERR_EXPIRED)
        self.assertEqual(p.ref, {"msg_id": MSG_ID})
        # reply — the same result that core_entry._reply_bytes gives
        self.assertEqual(core_entry._reply_bytes(d, self.lnk, data), reply)

    def test_expired_second_time_is_throttled_no_reply(self):
        # the throttling (one window per IK) is decided by crypto\v2: a second REPLY is not issued -> there is no reply
        created = T0 - pa.W_MS - 60_000
        d1 = self.lnk.route(envelope(msg_index=1, created_at=created), T0)
        self.assertEqual(d1.action, Action.REPLY_EXPIRED)
        data2 = envelope(msg_index=1, created_at=created, msg_id=_h(b"myrtana-pkg1-msg2")[:16])
        d2 = self.lnk.route(data2, T0 + 1_000)
        self.assertEqual(d2.action, Action.DROP)
        self.assertIsNone(self.lnk.error_reply(d2, data2))

    def test_rate_limited_ik_a_from_real_node(self):
        # the real path: the cooldown on PEER -> check_req_bundle puts the ik_a of the request into RateLimited
        data = req_bundle(created_at=T0)
        self.store.bob_cooldown_put(PEER, T0)
        d = self.node.check_req_bundle(data, T0 + 1_000, lambda ik: True)
        self.assertEqual((d.action, d.reason), (Action.REPLY_RATE_LIMITED, Reason.RATE_LIMITED))
        self.assertIsInstance(d.packet, pa.RateLimited)
        self.assertEqual(d.packet.ik_a, wire.parse_req_bundle(data).ik_a)
        self.assertEqual(d.packet.ik_a, PEER)
        self.assertEqual(d.packet.nonce_a, NONCE)
        reply = self.lnk.error_reply(d, data)
        p = wv.verify_error(reply, PEER)
        self.assertEqual(p.ptype, wire.T_ERR_RATE_LIMITED)
        self.assertEqual(p.signer, SIGNER)
        self.assertEqual(p.ref["nonce_a"], NONCE)
        self.assertEqual(p.ref["retry_after_s"], d.packet.retry_after_s)

    def test_key_lost_non_init_silent_does_not_consume_err_window(self):
        # Sections 9 and 17.3: for IS_EPOCH_INIT = 0 without epoch_keys
        # the decision REPLY_KEY_LOST exists, but there is no network reply, and the window _err_allowed (10 minutes)
        # for the IK is NOT spent. Only an ERR_KEY_LOST that was really sent (init = 1) spends the window.
        # (a) non-init without epoch_keys
        data1 = envelope(msg_index=2, flags=0, created_at=T0)
        d1 = self.lnk.route(data1, T0)
        self.assertEqual((d1.action, d1.reason), (Action.REPLY_KEY_LOST, Reason.KEY_LOST))
        self.assertIsNone(self.lnk.error_reply(d1, data1))
        # (b) a second one of the same kind (another msg_id) after 1 s — again REPLY_KEY_LOST, not throttling
        data2 = envelope(msg_index=2, flags=0, created_at=T0, msg_id=_h(b"myrtana-pkg1-msg2")[:16])
        d2 = self.lnk.route(data2, T0 + 1_000)
        self.assertEqual((d2.action, d2.reason), (Action.REPLY_KEY_LOST, Reason.KEY_LOST))
        self.assertIsNone(self.lnk.error_reply(d2, data2))
        # (c) IS_EPOCH_INIT = 1 with a missing pre-key — REPLY_KEY_LOST and the real ERR_KEY_LOST
        msg3, epoch3 = _h(b"myrtana-pkg1-msg3")[:16], _h(b"myrtana-pkg1-epoch3")[:16]
        data3 = envelope(msg_index=1, flags=wire.FLAG_EPOCH_INIT, key_id=KEY_ID, created_at=T0,
                         msg_id=msg3, epoch_id=epoch3)
        d3 = self.lnk.route(data3, T0 + 2_000)
        self.assertEqual((d3.action, d3.reason), (Action.REPLY_KEY_LOST, Reason.KEY_LOST))
        reply3 = self.lnk.error_reply(d3, data3)
        self.assertIsNotNone(reply3)
        p = wv.verify_error(reply3, PEER)
        self.assertEqual(p.ptype, 0x13)
        self.assertEqual(p.signer, SIGNER)
        self.assertEqual(p.ref, {"msg_id": msg3, "epoch_id": epoch3, "key_id": KEY_ID})
        # (d) one more init with a missing pre-key — the window is already spent by the real ERR
        data4 = envelope(msg_index=1, flags=wire.FLAG_EPOCH_INIT, key_id=KEY_ID, created_at=T0,
                         msg_id=_h(b"myrtana-pkg1-msg4")[:16], epoch_id=_h(b"myrtana-pkg1-epoch4")[:16])
        d4 = self.lnk.route(data4, T0 + 3_000)
        self.assertEqual((d4.action, d4.reason), (Action.DROP, Reason.ERR_THROTTLED))
        self.assertIsNone(self.lnk.error_reply(d4, data4))
        # (e) non-init without epoch_keys after that — still REPLY_KEY_LOST (the window does not apply to it)
        data5 = envelope(msg_index=2, flags=0, created_at=T0, msg_id=_h(b"myrtana-pkg1-msg5")[:16])
        d5 = self.lnk.route(data5, T0 + 4_000)
        self.assertEqual((d5.action, d5.reason), (Action.REPLY_KEY_LOST, Reason.KEY_LOST))
        self.assertIsNone(self.lnk.error_reply(d5, data5))

    def test_unknown_sender_has_no_reply(self):
        lnk = link.Link(node=self.node, store=self.store, bob=None,
                        is_known=lambda ik: False, err_signer=_sign_signer)
        data = envelope(msg_index=MSG_INDEX, created_at=T0)
        d = lnk.route(data, T0)
        self.assertIsNone(d)
        self.assertIsNone(lnk.error_reply(d, data))


if __name__ == "__main__":
    unittest.main()
